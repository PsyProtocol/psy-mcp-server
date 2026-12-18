import assert from "node:assert/strict";
import { test } from "node:test";
import { chmod, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as delay } from "node:timers/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

test("contract tools refuse flag-like names and .git paths and stop a psyup run that overruns", async () => {
  const dir = await mkdtemp(join(tmpdir(), "psy-contracts-"));
  const client = new Client({ name: "contracts-test", version: "1" });
  const log = join(dir, "psyup.log"), pids = join(dir, "psyup.pids"), root = join(dir, "contracts");
  try {
    // "build" leaves a grandchild holding the output pipes, as a compiler started by psyup would.
    await writeFile(join(dir, "psyup"), `#!/bin/sh
echo "$*" >> "$PSYUP_LOG"
case "$1" in
  new) mkdir "$2" && printf '[package]\\nname = "%s"\\n' "$2" > "$2/Dargo.toml" ;;
  build) sleep 30 & echo "$$ $!" > "$PSYUP_PIDS"; echo started; wait ;;
esac
`);
    await chmod(join(dir, "psyup"), 0o755);
    await client.connect(new StdioClientTransport({ command: process.execPath, args: ["dist/server.js"],
      env: { PATH: process.env.PATH, PSY_MCP_KEYSTORE_DIR: join(dir, "keys"), PSY_MCP_CONTRACTS_ROOT: root,
        PSYUP_BIN: join(dir, "psyup"), PSYUP_LOG: log, PSYUP_PIDS: pids, PSY_MCP_PSYUP_TIMEOUT_SECONDS: "1" } }));
    const raw = (name, args) => client.callTool({ name, arguments: args });
    const call = async (name, args) => JSON.parse((await raw(name, args)).content[0].text);

    for (const name of ["-h", "--help", "-", "_x", ""]) assert.equal((await raw("psyup_new", { name })).isError, true, name);
    assert.equal(existsSync(log), false, "psyup ran for a refused name");
    const created = await call("psyup_new", { name: "demo-1_a" });
    assert.equal(created.status, "ok", JSON.stringify(created));
    assert.equal((await readFile(log, "utf8")).trim(), "new demo-1_a");

    const write = path => call("write_source", { project: "demo-1_a", path, source: "fn main() {}\n" });
    for (const path of [".git/config", ".GIT/config", ".Git/hooks/pre-commit", "src/.gIT/x"]) {
      const refused = await write(path);
      assert.equal(refused.status, "error", path);
      assert.match(refused.error, /Invalid project-relative source path/);
    }
    assert.equal((await write("src/main.psy")).status, "ok");
    assert.equal((await write(".github/notes.md")).status, "ok");
    assert.equal(await readFile(join(root, "demo-1_a", "src", "main.psy"), "utf8"), "fn main() {}\n");
    assert.deepEqual((await readdir(join(root, "demo-1_a"))).sort(), [".github", "Dargo.toml", "src"]);
    assert.deepEqual(await readdir(join(root, "demo-1_a", "src")), ["main.psy"]);

    const started = Date.now();
    const build = await call("psyup_build", { project: "demo-1_a" });
    assert.ok(Date.now() - started < 10000, "psyup_build did not return at the timeout");
    assert.equal(build.status, "error");
    assert.match(build.error, /timed out after 1 s/);
    assert.match(build.output, /started/);
    const running = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };
    const children = (await readFile(pids, "utf8")).trim().split(" ").map(Number);
    assert.equal(children.length, 2);
    for (let i = 0; i < 50 && children.some(running); i++) await delay(20);
    assert.deepEqual(children.map(running), [false, false]);
  } finally {
    await client.close();
    await rm(dir, { recursive: true, force: true });
  }
});
