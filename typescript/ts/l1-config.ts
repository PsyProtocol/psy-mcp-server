import { PsyJSON } from "./sdk.js";
import { z } from "zod";

const address = z.string().regex(/^(?:0x)?[0-9a-fA-F]{40}$/);
const contracts = z.object({ Bridge: address, Router: address, ERC20Gateway: address });
const bounded = z.bigint().min(0n).max(0xffffffffffffffffn);
const uint64 = z.union([z.number().int().nonnegative(), z.bigint()]).transform(v => BigInt(v)).pipe(bounded);
const idString = z.string().regex(/^(?:[0-9]+|0x[0-9a-fA-F]+)$/).transform(v => BigInt(v)).pipe(bounded);
const token = z.object({ symbol: z.string(), l1_address: address, decimals: z.number().int().optional(), l2_contract_id: idString.optional() });
const multi = z.object({
  chain_index: z.number().int().min(0).max(255), chain_id: uint64, name: z.string().nullish(),
  rpc_url: z.url(), contracts, tokens: z.array(token).min(1),
});
const legacy = z.object({
  network: z.string().optional(), chainId: z.union([uint64, idString]).optional(),
  l1: z.object({ chain_id: z.union([uint64, idString]).optional(), chain_name: z.string().optional() }).optional(),
  core: contracts.partial().optional(), contracts: z.array(z.object({ name: z.string(), address: z.string() })).optional(),
  protocol: z.object({ tokens: z.record(z.string(), z.object({ symbol: z.string().optional(), l1Address: address })).optional() }).optional(),
  tokens: z.array(z.object({ symbol: z.string(), address })).optional(),
});

export type Chain = z.infer<typeof multi>;

function parseChains(raw: unknown, network: string, legacyRpc?: string): Chain[] {
  if (raw && typeof raw === "object" && "l1_chains" in raw) {
    const chains = z.array(multi).min(1).parse(raw.l1_chains);
    if (new Set(chains.map(c => c.chain_index)).size !== chains.length ||
        new Set(chains.map(c => c.chain_id)).size !== chains.length) throw new Error("Duplicate L1 chain ID or index");
    for (const c of chains) {
      if (new Set(c.tokens.map(t => t.symbol)).size !== c.tokens.length) throw new Error("Duplicate L1 token");
    }
    return chains;
  }
  const doc = legacy.parse(raw);
  if (doc.network !== undefined && doc.network !== network) throw new Error("L1 config network mismatch");
  const addresses = { ...Object.fromEntries((doc.contracts ?? []).map(c => [c.name, c.address])), ...doc.core };
  const tokens = doc.protocol?.tokens
    ? Object.entries(doc.protocol.tokens).map(([name, t]) => ({ symbol: t.symbol ?? name, l1_address: t.l1Address }))
    : doc.tokens?.map(t => ({ symbol: t.symbol, l1_address: t.address }));
  return [multi.parse({ chain_index: 0, chain_id: doc.chainId ?? doc.l1?.chain_id, name: doc.l1?.chain_name,
    rpc_url: legacyRpc, contracts: addresses, tokens })];
}

export type BridgeConfig = { l1_config_url?: string, bridge_url?: string[], l1_rpc_urls?: string[], api_services_url?: string[], nostr_relay_url?: string };
export async function loadChains(network: string, config: BridgeConfig) {
  if (!config.l1_config_url) return [];
  const signal = AbortSignal.timeout(15000);
  const url = URL.canParse(config.l1_config_url) ? new URL(config.l1_config_url) : new URL(config.l1_config_url, config.bridge_url?.[0]);
  const response = await fetch(url, { signal, redirect: "error" });
  if (!response.ok) throw new Error("L1 config returned HTTP " + response.status);
  return parseChains(PsyJSON.parse(await response.text()), network, config.l1_rpc_urls?.[0]);
}

export async function l1Summaries(network: string, config: BridgeConfig) {
  const chains = await loadChains(network, config);
  const signal = AbortSignal.timeout(15000);
  return Promise.all(chains.map(async c => {
    const res = await fetch(c.rpc_url, { method: "POST", signal, headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }) });
    if (!res.ok) throw new Error("L1 RPC returned HTTP " + res.status);
    const reply = z.object({ jsonrpc: z.literal("2.0"), id: z.literal(1), result: z.string().regex(/^0x[0-9a-fA-F]+$/) }).parse(await res.json());
    if (BigInt(reply.result) !== c.chain_id) throw new Error("L1 config/RPC chain mismatch");
    return { chainIndex: c.chain_index, chainId: c.chain_id, name: c.name ?? null, tokens: [...new Set(c.tokens.map(t => t.symbol))] };
  }));
}
