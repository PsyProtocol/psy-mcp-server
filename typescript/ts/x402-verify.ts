import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

import fsExt from "fs-ext";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { PsyJSON, type PsyConfig, type JsonRpcProvider } from "./sdk.js";
import { directory } from "./keystore.js";


export async function consumeReceipt(dir: string, network: string, hash: string) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, "consumed_payments.json");
  const lock = await open(path + ".lock", "a+", 0o600);
  const tmp = path + "." + randomUUID();
  try {
    // Nonblocking requests leave libuv workers available to the current lock holder.
    const deadline = Date.now() + 15000;
    for (;;) {
      try { fsExt.flockSync(lock.fd, "exnb"); break; }
      catch (error) {
        if (!["EAGAIN","EWOULDBLOCK"].includes((error as NodeJS.ErrnoException).code ?? "") || Date.now() >= deadline) throw error;
        await new Promise(resolve => setTimeout(resolve, 20));
      }
    }
    let keys: string[] = [];
    try { keys = z.array(z.string()).parse(JSON.parse(await readFile(path, "utf8"))); }
    catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
    const key = network + ":" + hash;
    if (keys.includes(key) || keys.includes(hash)) return false;
    await writeFile(tmp, JSON.stringify([...keys, key]), { flag: "wx", mode: 0o600, flush: true });
    await rename(tmp, path);
    const parent = await open(dir, "r");
    try { await parent.sync(); } finally { await parent.close(); }
    return true;
  } finally { try { await rm(tmp, { force: true }); } finally { await lock.close(); } }
}
const uint = z.union([z.number().int().nonnegative(), z.bigint().nonnegative(), z.string().regex(/^\d{1,20}$/)])
  .transform(BigInt).pipe(z.bigint().max(0xffffffffffffffffn));
const header = z.object({ x402Version: z.literal(1), scheme: z.literal("exact"), network: z.string(), payload: z.object({
  txHash: z.string().trim().min(1), payerUserId: uint, recipientUserId: uint, amount: uint.optional(), amountNano: uint.optional(),
  contractId: uint, resource: z.string().optional(),
}) });
// The price and its asset come from the seller. The header is the presenter's claim and is only compared with them.
const tokenContracts: Record<string, bigint> = { PSY: 0n, USDT: 4n, USDT_P: 4n };
const args = z.object({ psy_network: z.string().optional(), x_payment: z.string(),
  settlement_wait_seconds: z.number().int().nonnegative().default(90), expectedAmount: z.number().int().positive(),
  expectedAsset: z.union([z.string(), z.number().int().nonnegative()]),
  services_url: z.string().optional(), max_age_checkpoints: z.number().int().nonnegative().default(240) }).strict();
const rowSchema = z.object({ tx_hash: z.string().trim().min(1), sender_user_id: uint, recipient_user_id: uint,
  amount: uint, contract_id: uint, checkpoint_id: uint, kind: z.literal("public_transfer") });
export function registerVerifier(server: McpServer, config: PsyConfig, currentUser: (network: string) => Promise<number>,
  provider: (network: string) => JsonRpcProvider) {
  server.registerTool("x402_verify", { description: "Verify a settled public transfer and consume its receipt once.", inputSchema: args }, async a => {
    let gate = "decode";
    try {
      const network = a.psy_network ?? config.defaultNetwork;
      if (!Object.hasOwn(config.networks, network)) throw new Error("Unknown network");
      const raw = a.x_payment.trim();
      const decoded = header.parse(PsyJSON.parse(raw.startsWith("{") ? raw : Buffer.from(raw, "base64").toString("utf8")));
      if (decoded.network.toLowerCase() !== (process.env.PSY_MCP_X402_NETWORK ?? network).toLowerCase()) throw new Error("Receipt network mismatch");
      const p = decoded.payload;
      const amount = p.amount ?? p.amountNano;
      gate = "amount";
      if (amount === undefined || amount < BigInt(a.expectedAmount)) throw new Error("Receipt does not cover the price");
      gate = "asset";
      const asset = typeof a.expectedAsset === "number" ? BigInt(a.expectedAsset) : tokenContracts[a.expectedAsset.trim().toUpperCase()];
      if (asset === undefined) throw new Error("Unknown expected asset. Use PSY, USDT, USDT_P or a contract ID");
      if (p.contractId !== asset) throw new Error("Receipt pays a different asset");
      gate = "recipient";
      if (BigInt(await currentUser(network)) !== p.recipientUserId) throw new Error("Receipt is for another wallet");
      gate = "url";
      const bases = config.networks[network].api_services_url ?? [];
      const base = a.services_url ?? bases[0];
      if (!base || !bases.includes(base)) throw new Error("Select a configured services URL");
      const url = new URL(base.replace(/\/+$/, "") + "/api/v1/get/user/activity");
      url.searchParams.set("user_id", String(p.payerUserId));
      url.searchParams.set("limit", "100");
      const deadline = Date.now() + Math.min(600, a.settlement_wait_seconds) * 1000;
      for (;;) {
        gate = "indexer";
        const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15000) });
        if (!response.ok) throw new Error("Activity request failed");
        const data = PsyJSON.parse(await response.text());
        if (!data.success || !Array.isArray(data.data?.items)) throw new Error("Invalid activity response");
        gate = "stale";
        const latest = BigInt(await provider(network).coordinatorEdgeRpcProvider.getLatestCheckpointId());
        const matches = data.data.items.flatMap((rawRow: unknown) => {
          const parsed = rowSchema.safeParse(rawRow);
          if (!parsed.success) return [];
          const r = parsed.data;
          return r.sender_user_id === p.payerUserId && r.recipient_user_id === p.recipientUserId && r.contract_id === asset &&
            r.amount >= amount && r.checkpoint_id <= latest && latest - r.checkpoint_id <= BigInt(a.max_age_checkpoints) ? [r] : [];
        }) as z.infer<typeof rowSchema>[];
        const row = matches.find(r => r.tx_hash === p.txHash) ?? matches[0];
        if (row) {
          gate = "replay";
          if (!await consumeReceipt(directory, network, row.tx_hash)) throw new Error("Payment was already consumed");
          return { content: [{ type: "text", text: PsyJSON.stringify({ status: "ok", valid: true, txHash: p.txHash,
            payerUserId: p.payerUserId, recipientUserId: p.recipientUserId, amount: row.amount, contractId: row.contract_id,
            checkpointId: row.checkpoint_id, resource: p.resource }) }] };
        }
        gate = "unsettled";
        if (Date.now() >= deadline) throw new Error("No matching recent settled transfer");
        await new Promise(resolve => setTimeout(resolve, Math.min(10000, deadline - Date.now())));
      }
    } catch (error) { return { isError: true, content: [{ type: "text", text: JSON.stringify({ status: "error", valid: false, gate, error: String(error) }) }] }; }
  });
}
