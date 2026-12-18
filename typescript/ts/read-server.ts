import { registerPsyLang } from "./psy-lang.js";
import { registerContracts } from "./contracts.js";
import { registerWalletReads } from "./wallet-reads.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import type { PsyConfig } from "./sdk.js";

const { values } = parseArgs({ options: { config: { type: "string" }, network: { type: "string" } } });
const path = values.config ?? process.env.PSY_CONFIG ?? new URL("../../config.json", import.meta.url);
const config: PsyConfig = JSON.parse(readFileSync(path, "utf8"));
config.defaultNetwork = values.network ?? (process.env.PSY_MCP_NETWORK?.trim() || config.defaultNetwork);
if (!Object.hasOwn(config.networks, config.defaultNetwork)) {
  throw new Error("Unknown default network: " + config.defaultNetwork);
}
const server = new McpServer({ name: "psy-mcp-server-ts", version: "0.1.0" });
registerWalletReads(server, config);
registerContracts(server);
registerPsyLang(server);
await server.connect(new StdioServerTransport());
