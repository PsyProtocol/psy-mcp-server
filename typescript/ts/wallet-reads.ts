import { registerVerifier } from "./x402-verify.js";
import { registerChainStatus } from "./chain-status.js";
import { registerWallets } from "./wallets.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { JsonRpcProvider, PsyJSON, type PsyConfig } from "./sdk.js";
import { z } from "zod";

export function registerWalletReads(server: McpServer, config: PsyConfig) {
  const { active, ready, walletState } = registerWallets(server, config);
  const network = z.string().optional();
  const annotations = { readOnlyHint: true };
  const providers = new Map<string, JsonRpcProvider>();

  function provider(selected: string) {
    if (!Object.hasOwn(config.networks, selected)) throw new Error("Unknown network: " + selected);
    let rpc = providers.get(selected);
    if (!rpc) {
      rpc = new JsonRpcProvider(config.networks[selected]);
      providers.set(selected, rpc);
    }
    return rpc;
  }

  registerVerifier(server, config, async network => {
    await ready;
    const key = active.get(network);
    if (!key) throw new Error("No active selling wallet");
    return provider(network).getUserId(key);
  }, provider);
  registerChainStatus(server, config, provider, walletState);

  server.registerTool("get_latest_checkpoint_id", {
    description: "Read the latest checkpoint ID from the selected network's coordinator.",
    inputSchema: { network }, annotations,
  }, async ({ network }) => {
    const rpc = provider(network ?? config.defaultNetwork);
    const id = await rpc.coordinatorEdgeRpcProvider.getLatestCheckpointId();
    return { content: [{ type: "text", text: String(id) }] };
  });

  async function read(requested: string | undefined, run: (rpc: JsonRpcProvider, user: number, network: string) => Promise<object>) {
    const selected = requested ?? config.defaultNetwork;
    try {
      if (!Object.hasOwn(config.networks, selected)) throw new Error("unknown network: " + selected);
      await ready;
      const key = active.get(selected) ?? process.env.PSY_MCP_PUBLIC_KEY;
      if (!key) throw new Error("no wallet loaded");
      const rpc = provider(selected);
      const value = await run(rpc, await rpc.getUserId(key), selected);
      const text = PsyJSON.stringify({ status: "ok", network: selected, ...value });
      return { content: [{ type: "text" as const, text }] };
    } catch (error) {
      const text = JSON.stringify({ status: "error", error: error instanceof Error ? error.message : String(error) });
      return { isError: true, content: [{ type: "text" as const, text }] };
    }
  }

  server.registerTool("get_user_info", { inputSchema: { network }, annotations },
    ({ network }) => read(network, async (_, userId) => ({ userId, psyId: "Psy-" + String(userId).padStart(8, "0") })));

  server.registerTool("get_balance", { inputSchema: { network, token: z.string().default("PSY") }, annotations },
    ({ network, token }) => read(network, async (rpc, user) => {
      const contract = new Map([["PSY", 0], ["USDT", 4], ["USDT_P", 4]]).get(token.toUpperCase());
      if (contract === undefined) throw new Error("unknown token " + token);
      const realm = rpc.getRealmForUser(user);
      const block = await realm.getLatestBlockState();
      return { token, balance: await realm.getSlotValue(block.checkpoint_id, user, contract, 0) };
    }));

  server.registerTool("get_activity", {
    description: "Read recent wallet activity from the selected network's configured indexer.",
    inputSchema: { network, limit: z.number().int().nonnegative().default(20), services_url: z.string().optional() },
    annotations,
  }, ({ network, limit, services_url }) => read(network, async (_, userId, selected) => {
    const endpoints = config.networks[selected].api_services_url ?? [];
    const base = services_url ?? endpoints[0];
    if (!base || !endpoints.includes(base)) throw new Error("Select a configured services URL for this network");
    const url = new URL(base.replace(/\/+$/, "") + "/api/v1/get/user/activity");
    url.searchParams.set("user_id", String(userId));
    url.searchParams.set("limit", String(Math.max(1, Math.min(limit, 200))));
    const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw new Error("Indexer returned HTTP " + response.status);
    const body = PsyJSON.parse(await response.text());
    if (body?.success !== true) throw new Error("Indexer rejected the activity query");
    const rows = body.data?.items ?? [];
    if (!Array.isArray(rows)) throw new Error("Invalid indexer activity response");
    const items = rows.map(row => Object.fromEntries(Object.entries(row).map(([key, value]) =>
      [key.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase()), value])));
    return {
      userId, psyId: "Psy-" + String(userId).padStart(8, "0"),
      count: items.length, items, nextCursor: body.data?.next_cursor ?? null,
      note: items.length ? "Newest first." : "No activity recorded yet. Settled transactions appear once the indexer has ingested their checkpoint.",
    };
  }));

  server.registerTool("get_claimable", { inputSchema: { network, sender_user_id: z.number().int().nonnegative() }, annotations },
    ({ network, sender_user_id }) => read(network, async (rpc, user) => {
      const [recipient, sender] = await Promise.all([user, sender_user_id].map(
        id => rpc.getRealmForUser(id).getLatestBlockState()));
      const cp = BigInt(recipient.checkpoint_id) < BigInt(sender.checkpoint_id) ? recipient.checkpoint_id : sender.checkpoint_id;
      return { senderUserId: sender_user_id, claimable: await rpc.getClaimAmount(cp, user, sender_user_id) };
    }));
}
