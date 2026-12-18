//! psyup integration — let the agent scaffold, write and BUILD Psy-lang
//! contracts through the installed PSY toolchain (`psyup new/build`), and let
//! the OWNER deploy them (`psyup deploy`, owner-gated, signing with the loaded
//! wallet).
//!
//! Why subprocess and not a re-implementation: `psyup` already IS the
//! write→compile→deploy chain (`dargo compile`, `psy_user_cli deploy-contract`
//! with auto-filled rpc-config/contract-path). Wrapping it keeps the tools
//! honest — the same compiler the humans use, the same deploy path — and the
//! only new surface here is the validation around the subprocess boundary.
//!
//! The one judgement call: DEPLOY is owner-only. `psy_user_cli` signs with a
//! PRIVATE_KEY env var; we hand it the loaded wallet's own key, so a deployed
//! contract is paid for by THIS wallet and only by the owner's explicit action.
//! An agent can iterate on code freely; it cannot put code on chain by itself.

use std::path::{Component, Path, PathBuf};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// Max bytes of combined stdout+stderr returned to the caller. Compilers can
/// be chatty; the tail is what the agent fixes against.
const OUTPUT_CAP: usize = 16 * 1024;

/// Largest file `write_source` accepts. Contract sources are a few kilobytes;
/// the cap only stops a caller from filling the disk one call at a time.
pub const MAX_SOURCE_BYTES: usize = 1024 * 1024;

/// How long one psyup run may take before it is killed. Generous on purpose:
/// a first build compiles the whole contract and a deploy proves and submits
/// it, and either can legitimately take minutes.
const PSYUP_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// How often a running child is checked for exit.
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// How long to wait for the output pipes to close after the child is gone.
const OUTPUT_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// A project name is a single path component of letters, digits, `_`, `-`,
/// starting with a letter or digit. Anything else (slashes, dots, spaces,
/// shell metacharacters) is rejected BEFORE it can reach the subprocess
/// boundary — the tool must never hand a caller-controlled string to a shell.
/// The first character matters because the name is passed to psyup as an
/// argument: a leading `-` would be parsed as an option.
pub fn valid_project_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Root directory all contract projects live under.
/// `PSY_MCP_CONTRACTS_ROOT` env, else `$HOME/psy-mcp-contracts`.
pub fn contracts_root() -> Result<PathBuf, String> {
    if let Ok(root) = std::env::var("PSY_MCP_CONTRACTS_ROOT") {
        if !root.trim().is_empty() {
            return Ok(PathBuf::from(root.trim()));
        }
    }
    let home = std::env::var("HOME").map_err(|_| "HOME is not set".to_string())?;
    Ok(PathBuf::from(home).join("psy-mcp-contracts"))
}

/// Resolve a validated project name to its directory under the root.
/// Callers then check existence themselves (`new` needs it absent,
/// build/deploy/write need it present).
pub fn project_dir(root: &Path, name: &str) -> Result<PathBuf, String> {
    if !valid_project_name(name) {
        return Err(format!(
            "invalid project name `{name}` — use letters, digits, `_` or `-` only"
        ));
    }
    Ok(root.join(name))
}

/// Locate the directory that actually contains the contract source.
///
/// `psyup new` scaffolds a dapp-style project (`<name>/` with a frontend and a
/// `<name>/contract/` sub-project), so Dargo.toml is NOT at the project root.
/// Search the project root and its direct children for Dargo.toml — the agent
/// writes source and the tools build/deploy from wherever it actually lives.
pub fn find_contract_dir(project: &Path) -> Result<PathBuf, String> {
    for candidate in [project.to_path_buf(), project.join("contract"), project.join("src")] {
        if candidate.join("Dargo.toml").is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "no Dargo.toml under {} — create the project with psyup_new first",
        project.display()
    ))
}

/// The psyup binary to invoke. `PSYUP_BIN` env, else `$HOME/.psy/bin/psyup`.
pub fn psyup_bin() -> Result<PathBuf, String> {
    if let Ok(bin) = std::env::var("PSYUP_BIN") {
        if !bin.trim().is_empty() {
            return Ok(PathBuf::from(bin.trim()));
        }
    }
    let home = std::env::var("HOME").map_err(|_| "HOME is not set".to_string())?;
    Ok(PathBuf::from(home).join(".psy/bin/psyup"))
}

/// A file path INSIDE a project, for `write_source`.
///
/// The caller supplies a relative path; we resolve it and refuse anything
/// that escapes the project directory. A `..` or absolute path is a hard
/// error, not a silent clamp — the agent should hear that it tried to write
/// outside its project rather than have the write land somewhere surprising.
pub fn safe_project_file(project: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel = rel.trim();
    if rel.is_empty() {
        return Err("empty file path".to_string());
    }
    let candidate = Path::new(rel);
    if candidate.is_absolute() {
        return Err(format!("absolute paths are not allowed: `{rel}`"));
    }
    let mut out = project.to_path_buf();
    for comp in candidate.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!("path escapes the project directory: `{rel}`"))
            }
            _ => return Err(format!("unsupported path component in `{rel}`")),
        }
    }
    // Must stay strictly inside the project root.
    if !out.starts_with(project) {
        return Err(format!("path escapes the project directory: `{rel}`"));
    }
    Ok(out)
}

/// Why a psyup run produced no exit status.
#[derive(Debug)]
pub enum PsyupError {
    /// psyup was never started, so it changed nothing.
    NotStarted(String),
    /// psyup was started and did not finish: it ran past the time limit and
    /// was killed, or waiting for it failed. What it did before that is unknown.
    Abandoned(String),
}

impl PsyupError {
    /// True when psyup may have acted before it was given up on.
    pub fn may_have_run(&self) -> bool {
        matches!(self, PsyupError::Abandoned(_))
    }
}

impl std::fmt::Display for PsyupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PsyupError::NotStarted(message) | PsyupError::Abandoned(message) => f.write_str(message),
        }
    }
}

/// Refuse a `write_source` payload larger than `MAX_SOURCE_BYTES`.
pub fn check_source_size(bytes: usize) -> Result<(), String> {
    if bytes > MAX_SOURCE_BYTES {
        return Err(format!(
            "source is {bytes} bytes; write_source accepts at most {MAX_SOURCE_BYTES} bytes per file"
        ));
    }
    Ok(())
}

/// Run psyup with `args` in `cwd`, optionally adding env vars (used for
/// PRIVATE_KEY on deploy). Returns the combined stdout+stderr, tail-capped.
///
/// The child runs on the blocking pool so a long build does not stall the
/// async runtime, and is killed once it runs past `PSYUP_TIMEOUT`.
pub async fn run_psyup(
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, String)],
) -> Result<(bool, String), PsyupError> {
    let bin = psyup_bin().map_err(PsyupError::NotStarted)?;
    if !bin.exists() {
        return Err(PsyupError::NotStarted(format!(
            "psyup not found at {} — install the toolchain first (`psyup install`), \
             or set PSYUP_BIN",
            bin.display()
        )));
    }
    let mut cmd = Command::new(&bin);
    cmd.args(args).current_dir(cwd);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.env_remove("PSY_MCP_OWNER_TOKEN").env_remove("PSY_MCP_L1_KEY");
    match tokio::task::spawn_blocking(move || run_blocking(cmd, PSYUP_TIMEOUT)).await {
        Ok(result) => result,
        // The child may already be running when the blocking task dies.
        Err(e) => Err(PsyupError::Abandoned(format!("psyup runner task failed: {e}"))),
    }
}

/// Run `cmd` to completion or until `timeout`, whichever comes first.
fn run_blocking(mut cmd: Command, timeout: Duration) -> Result<(bool, String), PsyupError> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    // stdin is closed: the server's own stdin carries the MCP protocol stream.
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // The child leads its own process group so that a timeout can stop the
    // compiler or CLI it starts, not only psyup itself.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd
        .spawn()
        .map_err(|e| PsyupError::NotStarted(format!("failed to run {program}: {e}")))?;
    let (done_tx, done_rx) = mpsc::channel();
    let stdout = collect_tail(child.stdout.take(), done_tx.clone());
    let stderr = collect_tail(child.stderr.take(), done_tx);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(EXIT_POLL_INTERVAL),
            Ok(None) => break Err(format!("timed out after {}s and was killed", timeout.as_secs_f32())),
            Err(e) => break Err(format!("could not be waited for ({e}) and was killed")),
        }
    };
    if status.is_err() {
        kill_group(&mut child);
    }
    // Both readers finish when the pipes close. A process the child left
    // behind can hold them open, so this wait is bounded too.
    let readers_deadline = Instant::now() + OUTPUT_DRAIN_GRACE;
    for _ in 0..2 {
        let _ = done_rx.recv_timeout(readers_deadline.saturating_duration_since(Instant::now()));
    }
    let text = render_output(&stdout.lock().unwrap(), &stderr.lock().unwrap());
    match status {
        Ok(status) => Ok((status.success(), text)),
        Err(why) => Err(PsyupError::Abandoned(format!("{program} {why}; output so far:\n{text}"))),
    }
}

/// Kill `child` and, on unix, every process in the group it leads.
fn kill_group(child: &mut Child) {
    // std has no call that signals a process group; kill(1) does.
    #[cfg(unix)]
    let _ = Command::new("kill")
        .args(["-s", "KILL", "--", &format!("-{}", child.id())])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// The end of one output stream, plus how many bytes it produced in total.
#[derive(Default)]
struct OutputTail {
    total: usize,
    bytes: Vec<u8>,
}

impl OutputTail {
    fn push(&mut self, chunk: &[u8]) {
        self.total += chunk.len();
        self.bytes.extend_from_slice(chunk);
        // Only the last OUTPUT_CAP bytes can be returned; drop the rest so a
        // child that never stops printing cannot grow this without bound.
        if self.bytes.len() > 2 * OUTPUT_CAP {
            let excess = self.bytes.len() - OUTPUT_CAP;
            self.bytes.drain(..excess);
        }
    }
}

/// Read `stream` to its end on a thread, keeping its tail. Sends on `done`
/// when the stream closes.
fn collect_tail(stream: Option<impl Read + Send + 'static>, done: mpsc::Sender<()>) -> Arc<Mutex<OutputTail>> {
    let tail = Arc::new(Mutex::new(OutputTail::default()));
    let sink = tail.clone();
    std::thread::spawn(move || {
        if let Some(mut stream) = stream {
            let mut chunk = [0u8; 8192];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => sink.lock().unwrap().push(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
        let _ = done.send(());
    });
    tail
}

/// stdout followed by stderr, cut to the last `OUTPUT_CAP` bytes.
fn render_output(stdout: &OutputTail, stderr: &OutputTail) -> String {
    let mut text = String::from_utf8_lossy(&stdout.bytes).into_owned();
    text.push_str(&String::from_utf8_lossy(&stderr.bytes));
    let total = stdout.total + stderr.total;
    if total > OUTPUT_CAP {
        text = format!("…(truncated, {total} bytes)…\n{}", tail_within(&text, OUTPUT_CAP));
    }
    text.trim_end().to_string()
}

/// The longest suffix of `text` that is at most `cap` bytes and starts on a
/// character boundary: a character straddling the cut is dropped, not split.
fn tail_within(text: &str, cap: usize) -> &str {
    if text.len() <= cap {
        return text;
    }
    let mut start = text.len() - cap;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_names_are_strictly_validated() {
        for good in ["demo", "my-contract", "a_b", "C1", "x-", "9lives"] {
            assert!(valid_project_name(good), "should accept {good}");
        }
        for bad in ["a/b", ".", "..", "a b", "a;rm", "$(x)", "a.b", "", "a\x00b", "x".repeat(65).as_str()] {
            assert!(!valid_project_name(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn a_project_name_cannot_be_read_as_an_option() {
        // The name is passed to psyup as an argument.
        for bad in ["-x", "--help", "-", "_x"] {
            assert!(!valid_project_name(bad), "should reject {bad:?}");
        }
    }

    #[test]
    fn source_size_is_capped() {
        assert!(check_source_size(0).is_ok());
        assert!(check_source_size(MAX_SOURCE_BYTES).is_ok());
        let err = check_source_size(MAX_SOURCE_BYTES + 1).expect_err("one byte over the cap is refused");
        assert!(err.contains(&MAX_SOURCE_BYTES.to_string()), "{err}");
    }

    #[cfg(unix)]
    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[cfg(unix)]
    #[test]
    fn output_and_exit_status_are_captured() {
        let (ok, text) = run_blocking(sh("echo out; echo err >&2; exit 3"), Duration::from_secs(30)).unwrap();
        assert!(!ok);
        assert!(text.contains("out") && text.contains("err"), "{text}");
        let (ok, text) = run_blocking(sh("echo fine"), Duration::from_secs(30)).unwrap();
        assert!(ok);
        assert_eq!(text, "fine");
    }

    #[cfg(unix)]
    #[test]
    fn long_output_keeps_only_the_tail() {
        let script = "i=0; while [ $i -lt 4000 ]; do echo \"line $i of the build output\"; i=$((i+1)); done";
        let (ok, text) = run_blocking(sh(script), Duration::from_secs(30)).unwrap();
        assert!(ok);
        assert!(text.starts_with("…(truncated, "), "{}", &text[..40]);
        assert!(text.ends_with("line 3999 of the build output"));
        assert!(text.len() <= OUTPUT_CAP + 64);
    }

    #[cfg(unix)]
    #[test]
    fn the_child_does_not_read_the_servers_stdin() {
        // The server's stdin carries the MCP protocol stream.
        let (ok, text) = run_blocking(sh("cat; echo done"), Duration::from_secs(30)).unwrap();
        assert!(ok);
        assert_eq!(text, "done");
    }

    #[cfg(unix)]
    #[test]
    fn a_run_past_the_limit_is_killed_and_reported() {
        let started = std::time::Instant::now();
        let err = run_blocking(sh("echo begun; sleep 3"), Duration::from_millis(200))
            .expect_err("a run past the limit must not be reported as finished");
        assert!(started.elapsed() < Duration::from_secs(2), "returned after {:?}", started.elapsed());
        assert!(err.may_have_run());
        let message = err.to_string();
        assert!(message.contains("timed out"), "{message}");
        assert!(message.contains("begun"), "output produced before the limit is kept: {message}");
    }

    #[cfg(unix)]
    #[test]
    fn a_timed_out_run_stops_the_processes_it_started() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        // The background `sleep` stands in for the compiler or CLI psyup starts.
        let script = format!("sleep 5 & echo $! > '{}'; wait", pid_file.display());
        let started = std::time::Instant::now();
        let err = run_blocking(sh(&script), Duration::from_millis(300)).expect_err("must time out");
        assert!(err.may_have_run());
        assert!(started.elapsed() < Duration::from_secs(3), "returned after {:?}", started.elapsed());
        let pid = std::fs::read_to_string(&pid_file).unwrap().trim().to_string();
        let alive = || Command::new("kill").args(["-0", &pid]).stderr(std::process::Stdio::null()).status().unwrap().success();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while alive() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!alive(), "process {pid} started by the timed-out run is still alive");
    }

    #[test]
    fn a_program_that_cannot_start_is_not_reported_as_run() {
        let err = run_blocking(Command::new("/nonexistent/psyup"), Duration::from_secs(1)).expect_err("cannot start");
        assert!(!err.may_have_run());
    }

    #[test]
    fn output_tail_never_splits_a_multi_byte_character() {
        // 3-byte characters with a cap that is not a multiple of 3: the byte
        // offset `len - cap` lands inside a character.
        let text = format!("{}END", "€".repeat(OUTPUT_CAP));
        let tail = tail_within(&text, OUTPUT_CAP);
        assert!(tail.len() <= OUTPUT_CAP);
        assert!(tail.len() > OUTPUT_CAP - 4, "at most one partial character is dropped");
        assert!(tail.ends_with("€END"), "the end of the output is kept");
        assert!(text.ends_with(tail));
    }

    #[test]
    fn output_tail_keeps_short_and_ascii_output_exact() {
        assert_eq!(tail_within("short", 16), "short");
        assert_eq!(tail_within("0123456789", 4), "6789");
        assert_eq!(tail_within("", 4), "");
        assert_eq!(tail_within("€", 1), "", "a character wider than the cap is dropped whole");
    }

    #[test]
    fn find_contract_dir_handles_dapp_layout() {
        let root = std::env::temp_dir().join("psyup-test-dapp");
        std::fs::create_dir_all(root.join("contract")).unwrap();
        std::fs::write(root.join("contract/Dargo.toml"), "name = \"x\"\n").unwrap();
        assert_eq!(
            find_contract_dir(&root).unwrap(),
            root.join("contract")
        );
        // Flat layout (project root has Dargo.toml) also works.
        std::fs::write(root.join("Dargo.toml"), "name = \"x\"\n").unwrap();
        assert_eq!(find_contract_dir(&root).unwrap(), root);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn safe_project_file_blocks_escapes() {
        let root = PathBuf::from("/contracts/demo");
        assert_eq!(
            safe_project_file(&root, "src/main.psy").unwrap(),
            PathBuf::from("/contracts/demo/src/main.psy")
        );
        assert_eq!(safe_project_file(&root, "./Dargo.toml").unwrap(), root.join("Dargo.toml"));
        for evil in ["../escape.psy", "a/../../escape.psy", "/etc/passwd", "..", "a/.."] {
            assert!(safe_project_file(&root, evil).is_err(), "should block {evil:?}");
        }
    }
}
