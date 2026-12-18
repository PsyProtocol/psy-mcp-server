import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

if (process.argv[2] === "--wallet-backend") {
  const binary = process.env.PSY_MCP_WALLET_BINARY ??
    fileURLToPath(new URL("../../target/release/psy-mcp-server", import.meta.url));
  const child = spawn(binary, process.argv.slice(3), {
    stdio: "inherit",
    env: {
      ...process.env,
      PSY_CONFIG: process.env.PSY_CONFIG ?? fileURLToPath(new URL("../../config.json", import.meta.url)),
    },
  });
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.once(signal, () => child.kill(signal));
  }
  child.once("error", error => {
    console.error("Could not start the Psy wallet backend:", error.message);
    process.exitCode = 1;
  });
  child.once("exit", (code, signal) => {
    process.exitCode = code ?? (signal === "SIGINT" ? 130 : 1);
  });
} else {
  // The SDK WASM logger uses the JS console. Reserve stdout for MCP frames.
  console.log = console.info = console.debug = console.error.bind(console);
  await import("./read-server.js");
}
