import { createHash, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { lstat, mkdir, readFile, realpath, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

// A leading "-" would reach psyup as a flag.
export const projectName = z.string().min(1).max(64).regex(/^[A-Za-z0-9][A-Za-z0-9_-]*$/);
const root = resolve(process.env.PSY_MCP_CONTRACTS_ROOT?.trim() || join(homedir(), "psy-mcp-contracts"));
const binary = resolve(process.env.PSYUP_BIN?.trim() || join(homedir(), ".psy/bin/psyup"));
const configuredLimit = Number(process.env.PSY_MCP_PSYUP_TIMEOUT_SECONDS);
const limitSeconds = Number.isFinite(configuredLimit) && configuredLimit > 0 ? configuredLimit : 600;
const result = (data: object, isError = false) => ({
  isError, content: [{ type: "text" as const, text: JSON.stringify({ status: isError ? "error" : "ok", ...data }) }],
});

async function statIfPresent(path: string) {
  try { return await lstat(path); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
}

async function contractDir(project: string) {
  const projectPath = join(await realpath(root), project);
  if (!(await statIfPresent(projectPath))?.isDirectory()) throw new Error("Project directory not found");
  for (const path of [projectPath, join(projectPath, "contract"), join(projectPath, "src")]) {
    if ((await statIfPresent(path))?.isDirectory() && (await statIfPresent(join(path, "Dargo.toml")))?.isFile()) return path;
  }
  throw new Error("No Dargo.toml in project " + project);
}

export async function deploymentArtifact(project: string) {
  const base = await contractDir(projectName.parse(project));
  const manifest = await readFile(join(base, "Dargo.toml"), "utf8");
  const section = manifest.split(/^\s*\[package\]\s*$/m)[1]?.split(/^\s*\[/m)[0];
  const name = section?.match(/^\s*name\s*=\s*["']([A-Za-z0-9_-]+)["']/m)?.[1];
  if (!name) throw new Error("Missing package name in Dargo.toml");
  for (const dir of [join(base, "target"), base, join(base, "build")]) {
    if (!(await statIfPresent(dir))?.isDirectory()) continue;
    const file = join(dir, name + ".json");
    if (!(await statIfPresent(file))?.isFile()) continue;
    const bytes = await readFile(file);
    return { bytes, hash: createHash("sha256").update(bytes).digest("hex") };
  }
  throw new Error("Compiled artifact missing. Run psyup_build first");
}

async function run(args: string[], cwd: string) {
  const env = { ...process.env };
  for (const key of ["PSY_MCP_OWNER_TOKEN", "PSY_MCP_L1_KEY", "PSY_MCP_WALLET_KEY", "PRIVATE_KEY"]) delete env[key];
  // Its own process group, so a run that overruns is stopped together with the compilers it started.
  const child = spawn(binary, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
  const cap = 16384;
  let tail = Buffer.alloc(0);
  let total = 0;
  function capture(chunk: Buffer) {
    total += chunk.length;
    tail = Buffer.concat([tail, chunk]).subarray(-cap);
  }
  child.stdout.on("data", capture);
  child.stderr.on("data", capture);
  let timedOut = false;
  const code = await new Promise<number | null>((done, reject) => {
    const timer = setTimeout(() => {
      timedOut = true;
      try { process.kill(-child.pid!, "SIGKILL"); } catch { child.kill("SIGKILL"); }
      // A surviving descendant can hold the pipes open, so "close" may never come.
      child.stdout.destroy();
      child.stderr.destroy();
      done(null);
    }, limitSeconds * 1000);
    child.once("error", error => { clearTimeout(timer); reject(error); });
    child.once("close", status => { clearTimeout(timer); done(status); });
  });
  const output = (total > cap ? "…(truncated, " + total + " bytes)…\n" : "") + tail.toString().trimEnd();
  return { ok: code === 0 && !timedOut, output, timeout: timedOut ? "psyup timed out after " + limitSeconds + " s and was stopped" : undefined };
}

export function registerContracts(server: McpServer) {
  server.registerTool("psyup_new", { description: "Create a Psy contract project with the installed psyup toolchain.",
    inputSchema: { name: projectName } }, async ({ name }) => {
    try {
      await mkdir(root, { recursive: true });
      const path = join(root, name);
      if (await statIfPresent(path)) throw new Error("Project already exists");
      const build = await run(["new", name], root);
      return build.ok ? result({ ...build, project: name, path }) : result({ error: build.timeout ?? "psyup new failed", output: build.output }, true);
    } catch (error) { return result({ error: String(error) }, true); }
  });

  server.registerTool("write_source", { description: "Write a source file inside an existing Psy contract project.",
    inputSchema: { project: projectName, path: z.string(), source: z.string() } }, async ({ project, path, source }) => {
    try {
      const base = await contractDir(project);
      const parts = path.trim().split(sep).filter(p => p && p !== ".");
      // Case-insensitive filesystems resolve ".GIT" to the repository directory.
      if (!parts.length || isAbsolute(path.trim()) || parts.includes("..") || parts.some(p => p.toLowerCase() === ".git")) throw new Error("Invalid project-relative source path");
      let parent = base;
      for (const part of parts.slice(0, -1)) {
        parent = join(parent, part);
        await mkdir(parent, { recursive: true });
        if (!(await lstat(parent)).isDirectory()) throw new Error("Source parent must be a project directory");
      }
      const target = join(base, ...parts);
      const existing = await statIfPresent(target);
      if (existing && !existing.isFile()) throw new Error("Source target must be a regular file");
      const temp = join(dirname(target), "." + randomUUID() + ".tmp");
      try {
        await writeFile(temp, source, { flag: "wx", mode: existing?.mode ?? 0o644 });
        await rename(temp, target);
      } finally { await rm(temp, { force: true }); }
      return result({ ok: true, project, path: target, bytes: Buffer.byteLength(source) });
    } catch (error) { return result({ error: String(error) }, true); }
  });

  server.registerTool("psyup_build", { description: "Compile a Psy contract project and return compiler output.",
    inputSchema: { project: projectName } }, async ({ project }) => {
    try {
      const build = await run(["build"], await contractDir(project));
      return build.ok ? result({ ...build, project }) : result({ error: build.timeout ?? "build failed", output: build.output }, true);
    } catch (error) { return result({ error: String(error) }, true); }
  });
}
