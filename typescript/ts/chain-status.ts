import { l1Summaries } from "./l1-config.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { JsonRpcProvider, PsyJSON, type PsyConfig, type PsyNetworkConfig } from "./sdk.js";
import { z } from "zod";

type Network = PsyNetworkConfig & {
  faucet_rpc_url?: string[];
  indexer_graphql_url?: string[];
  explorer_url?: string[];
  nostr_relay_url?: string;
  l1_rpc_urls?: string[];
  l1_config_url?: string;
};

function endpoints(config: Network) {
  return {
    coordinator: config.coordinator_configs.flatMap(c => c.rpc_url),
    realm: config.realm_configs.flatMap(r => r.rpc_url),
    proveProxy: config.prove_proxy_url ?? [],
    faucet: config.faucet_rpc_url ?? [],
    apiServices: config.api_services_url ?? [],
    indexerGraphql: config.indexer_graphql_url ?? [],
    explorer: config.explorer_url ?? [],
    nostrRelay: config.nostr_relay_url ? [config.nostr_relay_url] : [],
    l1Rpc: config.l1_rpc_urls ?? [],
    bridge: config.bridge_url ?? [],
    l1Config: config.l1_config_url ? [config.l1_config_url] : [],
  };
}

async function probe(kind: string, url: string) {
  const start = performance.now();
  try {
    const { protocol } = new URL(url);
    if (protocol !== "http:" && protocol !== "https:") {
      return { kind, url, reachable: null, httpStatus: null, error: protocol.slice(0, -1) + " endpoint is configured but not HTTP-probed" };
    }
    const response = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(5000) });
    const latencyMs = Math.round(performance.now() - start);
    await response.body?.cancel();
    return { kind, url, reachable: true, httpStatus: response.status, latencyMs, error: null };
  } catch (error) {
    return { kind, url, reachable: false, httpStatus: null, latencyMs: Math.round(performance.now() - start), error: String(error) };
  }
}

async function probeNetwork(config: Network) {
  try {
    return await Promise.all(Object.entries(endpoints(config)).flatMap(
      ([kind, urls]) => urls.map(url => probe(kind, url))));
  } catch (error) {
    return [{ kind: "config", url: null, reachable: false, error: String(error) }];
  }
}

type WalletState = {
  activeWallet: { userId: number, pkHash: string } | null,
  walletCount: number,
};

export function registerChainStatus(server: McpServer, config: PsyConfig, provider: (network: string) => JsonRpcProvider,
  walletState: (network: string) => Promise<WalletState>) {
  server.registerTool("wallet_status", {
    description: "Show the selected network, active wallet, configured endpoints and verified L1 chains.",
    inputSchema: { network: z.string().optional() }, annotations: { readOnlyHint: true },
  }, async ({ network = config.defaultNetwork }) => {
    if (!Object.hasOwn(config.networks, network)) {
      return { isError: true, content: [{ type: "text", text: JSON.stringify({ status: "error", gate: "network", error: "Unknown network: " + network }) }] };
    }
    const settings: Network = config.networks[network];
    const [wallet, l1Chains] = await Promise.all([walletState(network), l1Summaries(network, settings).catch(() => {
      console.error("L1 chain metadata unavailable for", network);
      return [];
    })]);
    return { content: [{ type: "text", text: PsyJSON.stringify({ status: "ok", network, defaultNetwork: config.defaultNetwork,
      ...wallet, l1Chains, endpoints: endpoints(settings) }) }] };
  });

  async function state(network: string) {
    let timer: NodeJS.Timeout | undefined;
    try {
      const deadline = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error("network probe timed out after 15 seconds"));
        }, 15000);
      });
      const [block, wallet] = await Promise.race([deadline, Promise.all([
        provider(network).coordinatorEdgeRpcProvider.getLatestBlockState(),
        walletState(network),
      ])]);
      return { connected: true, latestBlockState: block, checkpointId: block.checkpoint_id, ...wallet,
        activePublicKey: wallet.activeWallet?.pkHash ?? null, activeUserId: wallet.activeWallet?.userId ?? null, error: null };
    } catch (error) {
      return { connected: false, latestBlockState: null, checkpointId: null, walletCount: null, activeWallet: null,
        activePublicKey: null, activeUserId: null, error: String(error) };
    } finally { clearTimeout(timer); }
  }

  server.registerTool("get_chain_status", {
    description: "Read coordinator block state, active wallet and configured endpoint reachability for one or all networks.",
    inputSchema: { network: z.string().optional() }, annotations: { readOnlyHint: true },
  }, async ({ network }) => {
    if (network !== undefined && !Object.hasOwn(config.networks, network)) {
      return { isError: true, content: [{ type: "text", text: JSON.stringify({ status: "error", gate: "network", error: "Unknown network: " + network }) }] };
    }
    const chains = await Promise.all((network === undefined ? Object.keys(config.networks) : [network]).map(async name => {
      const [status, probes] = await Promise.all([state(name), probeNetwork(config.networks[name])]);
      return { network: name, ...status, endpoints: probes };
    }));
    const connected = chains.filter(chain => chain.connected).length;
    return { content: [{ type: "text", text: PsyJSON.stringify({ status: "ok", connected, total: chains.length,
      allConnected: connected === chains.length, chains }) }] };
  });
}
