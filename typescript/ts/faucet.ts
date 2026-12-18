import { randomBytes } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { PsyJSON, type PsyConfig, type PsyNetworkConfig } from "./sdk.js";
import { z } from "zod";
import type { WalletInfo } from "./keystore.js";
import type { Policies } from "./policy.js";

const ticketLifetime = 300_000;
const operation = "claim_faucet";
type Preview = { network: string, userId: number, publicKey: string, faucet_url: string };
const response = (body: object, isError = false) => ({ isError, content: [{ type: "text" as const, text: PsyJSON.stringify(body) }] });
const failure = (error: string, gate: string, submitted: false | null = false) =>
  response({ status: "error", error, gate, submitted }, true);

export function registerFaucet(server: McpServer, config: PsyConfig, approve: Policies["approve"],
  active: (network: string) => Promise<{ pkHash: string, wallet: WalletInfo }>,
  exclusive: <T>(run: () => Promise<T>) => Promise<T>) {
  const tickets = new Map<string, { preview: Preview, expires: number }>();
  server.registerTool("prepare_claim_faucet", { description: "Check the active wallet's faucet. On verification_required, open verificationUrl for the owner. The page submits the grant. Never request a Turnstile token or repeat the grant.",
    inputSchema: z.object({ network: z.string().optional(), faucet_url: z.string().optional() }).strict() },
  async ({ network = config.defaultNetwork, faucet_url }) => {
    if (!process.env.PSY_MCP_OWNER_TOKEN?.trim()) return failure("Owner credential is not configured", "owner-config");
    if (!Object.hasOwn(config.networks, network)) return failure("Unknown network", "network");
    const settings: PsyNetworkConfig & { faucet_rpc_url?: string[] } = config.networks[network];
    const urls = settings.faucet_rpc_url?.map(u => u.trim()).filter(Boolean) ?? [];
    const endpoint = faucet_url ?? urls[0];
    if (!endpoint || !urls.includes(endpoint) || !URL.canParse(endpoint) || !["http:", "https:"].includes(new URL(endpoint).protocol)) {
      return failure("Select an HTTP faucet from this network's faucet_rpc_url configuration", "url");
    }
    let selected: Awaited<ReturnType<typeof active>>;
    try { selected = await active(network); }
    catch { return failure("Select a wallet on this network first", "wallet"); }
    const { wallet, pkHash } = selected;
    const preview = { network, userId: wallet.userId, publicKey: pkHash, faucet_url: endpoint };
    let required: boolean;
    try {
      const res = await fetch(endpoint, { method: "POST", redirect: "error", signal: AbortSignal.timeout(10000),
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "psy_get_psy_faucet_config", params: [] }) });
      const reply = PsyJSON.parse(await res.text());
      if (!res.ok || reply.id !== 1 || !reply.result || (reply.result.turnstile_required !== undefined && typeof reply.result.turnstile_required !== "boolean"))
        return failure("Invalid faucet configuration response", "config");
      if (reply.result.enabled !== true) return failure("Faucet disabled", "config");
      required = reply.result.turnstile_required;
    } catch { return failure("Could not read faucet configuration", "config"); }
    if (required) {
      if (network !== "testnet" || endpoint.replace(/\/+$/, "") !== "https://faucet-stg.psy-protocol.xyz")
        return failure("This faucet needs browser verification on its own network.", "verification");
      return response({ status: "verification_required", submitted: false, recipientUserId: wallet.userId,
        verificationUrl: "https://account.psy.xyz/#/mcp/faucet?user_id=" + wallet.userId,
        next: "Check the Psy ID and complete verification in the browser. The page requests the grant. After settlement use prepare_claim_all with the displayed operator ID." });
    }
    const token = randomBytes(32).toString("hex");
    const now = Date.now();
    const expires = now + ticketLifetime;
    for (const [id, t] of tickets) if (t.expires <= now) tickets.delete(id);
    tickets.set(token, { preview, expires });
    return response({ status: "prepared", submitted: false, operation, confirmation_token: token,
      expiresInSeconds: ticketLifetime / 1000, transaction: preview });
  });

  server.registerTool("execute_claim_faucet", { description: "Confirm the saved request and ask the configured faucet for a grant.",
    inputSchema: z.object({ confirmation_token: z.string() }).strict() }, async ({ confirmation_token }) => {
    const t = tickets.get(confirmation_token);
    tickets.delete(confirmation_token);
    if (!t || t.expires <= Date.now()) return failure("Invalid, expired or consumed faucet ticket", "confirmation");
    const p = t.preview;
    return exclusive(async () => {
      const { wallet, pkHash } = await active(p.network);
      if (pkHash !== p.publicKey || wallet.userId !== p.userId) return failure("Active wallet changed", "wallet");
      if (!await approve("Request a faucet grant?", p)) return failure("Request was not approved", "confirmation");
      if (t.expires <= Date.now()) return failure("Faucet ticket expired", "confirmation");
      try {
        const res = await fetch(p.faucet_url, { method: "POST", redirect: "error", signal: AbortSignal.timeout(30000),
          headers: { "content-type": "application/json" }, body: JSON.stringify({
            jsonrpc: "2.0", id: 1, method: "psy_claim_faucet", params: [{ recipient_user_id: p.userId }],
          }) });
        const reply = PsyJSON.parse(await res.text());
        if (reply?.jsonrpc !== "2.0" || reply.id !== 1) throw new Error("Invalid faucet RPC response");
        if (reply.error) return failure("Faucet refused: " + PsyJSON.stringify(reply.error), "faucet");
        if (!res.ok || !reply.result || typeof reply.result !== "object" || Array.isArray(reply.result)) throw new Error("Invalid faucet result");
        const grant = reply.result;
        return response({ status: "ok", recipientUserId: p.userId, operatorUserId: grant.operator_user_id ?? null,
          amount: grant.amount ?? null, txHash: grant.tx_hash ?? null, alreadySubmitted: grant.already_submitted ?? null,
          next: "Once the grant settles, use prepare_claim_all with sender_user_ids containing the operatorUserId." });
      } catch {
        return failure("Faucet request outcome is unknown. Check wallet activity and claimables before retrying.", "faucet", null);
      }
    }).catch(error => failure(String(error), "confirmation"));
  });
}
