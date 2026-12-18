import { registerBridge } from "./bridge.js";
import { diagnostic } from "./diagnostic.js";
import { setTimeout as delay } from "node:timers/promises";
import { registerFaucet } from "./faucet.js";
import { registerTransfers } from "./transfer.js";
import { creationLimits, registerPolicies } from "./policy.js";
import { receiveAddress } from "./receive-address.js";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdir, open } from "node:fs/promises";
import { type WalletInfo, directory, loadKeyFile, signingCircuit, restoreWallets, saveEnvWallet, saveSelection } from "./keystore.js";
import { join } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { type PsyConfig, getSignatureCircuitVersions, PsyProvider, SignType } from "./sdk.js";
import { z } from "zod";

const input = z.object({
  ...creationLimits,
  network: z.string().optional(), name: z.string().trim().min(1).max(64).regex(/^[^\p{Cc}]+$/u).default("Wallet"),
  mode: z.enum(["generate", "load"]).default("generate"),
  private_key_env: z.literal("PSY_MCP_WALLET_KEY").optional(),
  key_file: z.string().trim().min(1).optional(), fingerprint: z.string().trim().regex(/^(?:0x)?[0-9a-f]{64}$/i).optional(),
  sign_type: z.enum([SignType.ZKSign, SignType.SECP256K1Sign, SignType.EthPersonalSECP256K1Sign]).optional(),
}).strict();
const result = (body: object, isError = false) => ({ isError, content: [{ type: "text" as const, text: JSON.stringify(body) }] });
const failure = (message: string) => result({ status: "error", error: message }, true);

async function confirmRegistration(provider: PsyProvider, publicKey: string) {
  for (const wait of [0, 500, 1000, 2000, 4000, 8000]) {
    if (wait) await delay(wait);
    try {
      const userId = await provider.getUserId(publicKey);
      if (!Number.isSafeInteger(userId) || userId < 0) throw new Error("Invalid coordinator user ID");
      return userId;
    } catch (error) {
      const { code } = diagnostic(error);
      if (wait === 8000 || (typeof code === "string" && !["USER_NOT_REGISTERED", "NETWORK_ERROR", "TIMEOUT", "RPC_ERROR"].includes(code))) throw error;
    }
  }
  throw new Error("Registration confirmation timed out");
}

export function registerWallets(server: McpServer, config: PsyConfig) {
  const pending = new Map<string, { args: z.infer<typeof input>, expires: number }>();
  const active = new Map<string, string>();
  const wallets = new Map<string, Map<string, WalletInfo>>();
  const ready = restoreWallets(config, wallets, active);
  // Keep startup tool discovery available while resolving on-chain identities.
  ready.catch(() => console.error("Wallet restoration failed"));
  let busy = false;

  async function selectedWallet(network: string) {
    await ready;
    const pkHash = active.get(network);
    const wallet = pkHash ? wallets.get(network)?.get(pkHash) : undefined;
    if (!pkHash || !wallet) throw new Error("Select a wallet first");
    return { pkHash, wallet };
  }
  async function exclusive<T>(run: () => Promise<T>) {
    if (busy) throw new Error("Another wallet operation is in progress");
    busy = true;
    try { return await run(); } finally { busy = false; }
  }
  const policies = registerPolicies(server, async network => {
    const { wallet, pkHash } = await selectedWallet(network);
    const versions = getSignatureCircuitVersions(wallet.signType as SignType)?.versions;
    if (!versions?.some(v => v.fingerprint === wallet.fingerprint.toLowerCase().replace(/^0x/, ""))) {
      throw new Error("Wallet signing circuit does not support automatic operations");
    }
    return { userId: wallet.userId, pkHash };
  }, exclusive);
  registerTransfers(server, config, policies, selectedWallet, exclusive);
  registerBridge(server, config, policies, selectedWallet, exclusive);
  registerFaucet(server, config, policies.approve, selectedWallet, exclusive);

  server.registerTool("prepare_create_wallet", { inputSchema: input }, args => {
    if (!process.env.PSY_MCP_OWNER_TOKEN?.trim()) return failure("Owner authorization is not configured");
    const network = args.network ?? config.defaultNetwork;
    if (!Object.hasOwn(config.networks, network)) return failure("Unknown network");
    const sources = Number(!!args.private_key_env) + Number(!!args.key_file);
    if (sources !== (args.mode === "load" ? 1 : 0)) return failure("Load mode requires one key source; generate mode takes none");
    if ((args.fingerprint && args.sign_type) || (args.key_file && (args.sign_type || args.fingerprint)))
      return failure("Select one signing identity. A key file supplies its own fingerprint");
    for (const [ticket, item] of pending) if (item.expires <= Date.now()) pending.delete(ticket);
    const token = randomBytes(32).toString("hex");
    const transaction = { ...args, network, ...(args.mode === "load" ? { existingPolicy:
      "A policy already bound to this wallet is kept. No policy is created and the limits in this request are ignored." } : {}) };
    pending.set(token, { args: transaction, expires: Date.now() + 300000 });
    return result({ status: "prepared", operation: "create_wallet", submitted: false,
      confirmation_token: token, expiresInSeconds: 300, transaction });
  });

  server.registerTool("execute_create_wallet", { inputSchema: z.object({ confirmation_token: z.string() }).strict() }, async ({ confirmation_token }) => {
    const item = pending.get(confirmation_token);
    pending.delete(confirmation_token);
    if (!item || item.expires <= Date.now()) return failure("Unknown, expired or consumed confirmation token");
    if (busy) return failure("Another wallet operation is in progress");
    busy = true;
    let provider: PsyProvider | undefined;
    let backupPath: string | undefined;
    let gate = "restore";
    let publicKey: string | undefined;
    let registrationError: ReturnType<typeof diagnostic> | undefined;
    let confirmed = false;
    try {
      await ready;
      const args = item.args;
      const network = args.network!;
      gate = "approval";
      const approval = await server.server.elicitInput({ mode: "form",
        message: "Approve wallet operation? " + JSON.stringify(args),
        requestedSchema: { type: "object", properties: { approve: { type: "boolean", title: "Approve" } }, required: ["approve"] } });
      if (approval.action !== "accept" || approval.content?.approve !== true || item.expires <= Date.now()) return failure("Wallet operation was not approved or expired");
      gate = "initialization";
      provider = new PsyProvider(config.networks[network]);
      const { accounts, prover } = await provider.getWalletServices();
      const backup = args.key_file ? await loadKeyFile(args.key_file, network) : undefined;
      const circuit = backup?.circuit ?? (args.fingerprint ? signingCircuit(args.fingerprint) : undefined);
      const signType = circuit?.type ?? args.sign_type ?? SignType.ZKSign;
      const name = backup?.name ?? args.name;
      const key = backup?.private_key ?? (args.private_key_env ? process.env[args.private_key_env]?.trim() : undefined);
      if (args.mode === "load" && !key) return failure("Wallet key is unavailable");
      const account = key ? await accounts.importPrivateKey!(key, signType, circuit?.fingerprint) :
        await accounts.addRandomPrivateKey!(signType, circuit?.version);
      publicKey = await account.getPublicKeyHex();
      if (backup?.public_key && backup.public_key.replace(/^0x/i,"").toLowerCase() !== publicKey.replace(/^0x/i,"").toLowerCase())
        return failure("Backup public key mismatch");
      if (args.mode === "generate") {
        gate = "backup";
        await mkdir(directory, { recursive: true, mode: 0o700 });
        const fingerprint = await account.getFingerprint!();
        const privateKey = await account.getPrivateKeyHex!();
        const path = join(directory, "wallet-" + randomUUID() + ".json");
        const file = await open(path, "wx", 0o600);
        try {
          await file.writeFile(JSON.stringify({ kind: "psy-wallet-key-v2", name, network, fingerprint,
            private_key: privateKey, public_key: publicKey, sign_type: signType, created_at: Math.floor(Date.now() / 1000) }));
          await file.sync();
        } finally { await file.close(); }
        backupPath = path;
        console.error("Wallet key backup saved:", path);
        gate = "registration";
        let registered: string | undefined;
        try {
          registered = await prover.registerUser(privateKey, signType, fingerprint ?? undefined);
        } catch (error) {
          // A lost reply can follow a successful submission. Only query the original key.
          registrationError = diagnostic(error);
        }
        if (registered !== undefined && registered.toLowerCase().replace(/^0x/, "") !== publicKey.toLowerCase().replace(/^0x/, ""))
          throw new Error("Registration identity mismatch");
      }
      gate = "user_lookup";
      const userId = backupPath ? await confirmRegistration(provider, publicKey) : await provider.getUserId(publicKey);
      confirmed = true;
      gate = "activation";
      if (backup?.user_id != null && backup.user_id !== userId) return failure("Backup user ID mismatch");
      const signingKey = key ?? await account.getPrivateKeyHex!();
      const receive = receiveAddress(signingKey, userId);
      if (args.private_key_env) await saveEnvWallet(network, name, publicKey, signType, (await account.getFingerprint!())!);
      await saveSelection(network, publicKey);
      const entries = wallets.get(network) ?? new Map();
      entries.set(publicKey, { name, userId, receive, signingKey: () => signingKey, signType, fingerprint: (await account.getFingerprint!())! });
      wallets.set(network, entries);
      active.set(network, publicKey);
      gate = "policy";
      // Loading must not widen a governed wallet: a second policy would bring open defaults and fresh counters.
      const existing = args.mode === "load" ? policies.bound(network, userId) : [];
      const policyId = existing.length ? (existing.length === 1 ? existing[0].policyId : undefined) : policies.create(network, userId, args);
      const reuse = args.mode !== "load" ? {} : { policyReused: existing.length > 0,
        ...(existing.length > 1 ? { policyIds: existing.map(p => p.policyId) } : {}) };
      const allowedRecipientCount = existing.length > 1 ? undefined :
        existing.length ? existing[0].allowed_recipients?.length ?? null : args.allowed_recipients?.length ?? null;
      return result({ status: "ok", policyId, ...reuse, registrationError, allowedRecipientCount, network, name, signType, fingerprint: await account.getFingerprint!(), userId, psyId: "Psy-" + String(userId).padStart(8, "0"), publicKey, keyBackedUp: Boolean(backupPath) });
    } catch (error) {
      const detail = diagnostic(error);
      return result({ status: "error", gate, error: detail.message, code: detail.code, registrationError,
        network: item.args.network, publicKey, policyCreated: false, keyBackedUp: Boolean(backupPath),
        registrationConfirmed: confirmed, recovery: backupPath ?
          "Keep the saved backup. Check this public key on the selected network and use load mode with the same key_file after confirmation." : undefined }, true);
    } finally {
      try { await provider?.destroy(); } finally { busy = false; }
    }
  });

  server.registerTool("get_receive_address", {
    description: "Return the active wallet's shielded receive address and Nostr public key.",
    inputSchema: { network: z.string().optional() }, annotations: { readOnlyHint: true },
  }, async ({ network = config.defaultNetwork }) => {
    if (!Object.hasOwn(config.networks, network)) return failure("Unknown network");
    await ready;
    const pkHash = active.get(network);
    const wallet = pkHash ? wallets.get(network)?.get(pkHash) : undefined;
    if (!wallet) return failure("No active wallet on the selected network");
    return result({ status: "ok", ...wallet.receive,
      note: "Give BOTH to the payer: the shielded address owns the note, the npub receives it." });
  });

  server.registerTool("list_wallets", { inputSchema: { network: z.string().optional() }, annotations: { readOnlyHint: true } }, async args => {
    await ready;
    const network = args.network ?? config.defaultNetwork;
    if (!Object.hasOwn(config.networks, network)) return failure("Unknown network");
    const entries = Array.from(wallets.get(network) ?? [], ([pkHash, { receive, signingKey, ...info }]) => ({ ...info, pkHash,
      psyId: "Psy-" + String(info.userId).padStart(8, "0"), active: pkHash === active.get(network), softwareDefined: false }));
    return result({ status: "ok", network, count: entries.length, wallets: entries });
  });
  server.registerTool("select_wallet", { inputSchema: z.object({ network: z.string().optional(), user: z.string() }).strict() }, async args => {
    await ready;
    if (!process.env.PSY_MCP_OWNER_TOKEN?.trim()) return failure("Owner credential is not configured");
    const network = args.network ?? config.defaultNetwork;
    const selected = [...(wallets.get(network) ?? [])].find(([key, w]) => key === args.user || String(w.userId) === args.user);
    if (!selected) return failure("Selected wallet is not loaded");
    if (busy) return failure("Another wallet operation is in progress");
    busy = true;
    try {
      const [pkHash, { receive, signingKey, ...info }] = selected;
      const approval = await server.server.elicitInput({ mode: "form", message: "Select active wallet? " + JSON.stringify({network, pkHash, ...info}),
        requestedSchema: { type: "object", properties: { approve: { type: "boolean", title: "Approve" } }, required: ["approve"] } });
      if (approval.action !== "accept" || approval.content?.approve !== true) return failure("Selection was not approved");
      await saveSelection(network, pkHash);
      active.set(network, pkHash);
      return result({ status: "ok", network, pkHash, ...info, psyId: "Psy-" + String(info.userId).padStart(8, "0"), active: true });
    } finally { busy = false; }
  });
  async function walletState(network: string) {
    await ready;
    const entries = wallets.get(network);
    const pkHash = active.get(network);
    const user = pkHash ? entries?.get(pkHash) : undefined;
    return { walletCount: entries?.size ?? 0, activeWallet: user && pkHash ? {
      name: user.name, userId: user.userId, signType: user.signType, fingerprint: user.fingerprint, pkHash, psyId: "Psy-" + String(user.userId).padStart(8, "0"),
      accountType: "standard", softwareDefined: false, mandate: null,
    } : null };
  }
  return { active, ready, walletState };
}
