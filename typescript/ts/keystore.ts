import { receiveAddress } from "./receive-address.js";
import { mkdir, readdir, readFile, rename, writeFile, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { type PsyConfig, getSignatureCircuitVersions, SignType, PsyProvider } from "./sdk.js";
import { z } from "zod";

export const directory = process.env.PSY_MCP_KEYSTORE_DIR?.trim() || join(homedir(), ".psy-mcp-keys");
export type WalletInfo = { name: string, userId: number, signType: string, fingerprint: string, signingKey: () => string, receive: ReturnType<typeof receiveAddress> };
const types = [SignType.ZKSign, SignType.SECP256K1Sign, SignType.EthPersonalSECP256K1Sign] as const;
const backup = z.object({
  kind: z.enum(["psy-wallet-key-v1", "psy-wallet-key-v2", "psy-ts-env-wallet"]),
  private_key: z.string().min(1).optional(), network: z.string().nullish(), name: z.string(),
  public_key: z.string().nullish(), user_id: z.number().int().nonnegative().nullish(), sign_type: z.enum([...types, "custom"]).nullish(), fingerprint: z.string().min(1),
  mandate: z.null().optional(),
});
const hex = (value: string) => value.toLowerCase().replace(/^0x/, "");
export function signingCircuit(fingerprint: string, expected?: SignType | "custom" | null) {
  const fp = hex(fingerprint.trim());
  for (const type of types) {
    if (expected && expected !== "custom" && expected !== type) continue;
    const circuit = getSignatureCircuitVersions(type)?.versions.find(v => v.fingerprint === fp);
    if (circuit) return { type, ...circuit };
  }
  throw new Error("Unsupported wallet signing fingerprint");
}
export async function loadKeyFile(path: string, network: string) {
  const data = backup.parse(JSON.parse(await readFile(path, "utf8")));
  if (data.kind === "psy-ts-env-wallet" || !data.private_key || (data.network && data.network !== network))
    throw new Error("Invalid wallet backup for this network");
  return { ...data, private_key: data.private_key, circuit: signingCircuit(data.fingerprint, data.sign_type) };
}
const tag = (network: string) => Buffer.from(network).toString("base64url");
async function atomicWrite(path: string, contents: string) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const tmp = join(directory, "." + randomUUID() + ".tmp");
  try {
    await writeFile(tmp, contents, { flag: "wx", mode: 0o600, flush: true });
    await rename(tmp, path);
  } finally { await rm(tmp, { force: true }); }
}
export function saveSelection(network: string, key: string) {
  return atomicWrite(join(directory, "active-ts-" + tag(network)), key);
}
export function saveEnvWallet(network: string, name: string, publicKey: string, signType: SignType, fingerprint: string) {
  return atomicWrite(join(directory, "env-wallet-" + tag(network) + "-" + Buffer.from(publicKey).toString("base64url") + ".json"),
    JSON.stringify({ kind: "psy-ts-env-wallet", name, network, public_key: publicKey, sign_type: signType, fingerprint }));
}

async function optionalRead(path: string) {
  try { return await readFile(path, "utf8"); }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
}
export async function restoreWallets(config: PsyConfig, wallets: Map<string, Map<string, WalletInfo>>, active: Map<string, string>) {
  let names: string[] = [];
  try { names = (await readdir(directory, { withFileTypes: true })).filter(e => e.isFile()).map(e => e.name); }
  catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  const explicit = process.env.PSY_MCP_KEY_FILE?.trim();
  const paths = new Set(names.sort().filter(n => /^(env-)?wallet-.*\.json$/.test(n)).map(n => resolve(directory, n)));
  if (explicit) paths.add(resolve(explicit));
  const chosen = new Map<string, string>();
  for (const path of paths) {
    let rpc: PsyProvider | undefined;
    try {
      const data = backup.parse(JSON.parse(await readFile(path, "utf8")));
      const network = data.network ?? config.defaultNetwork;
      if (!Object.hasOwn(config.networks, network)) throw new Error("Unknown network");
      const fp = hex(data.fingerprint);
      const signType = signingCircuit(fp, data.sign_type).type;
      const secret = data.kind === "psy-ts-env-wallet" ? process.env.PSY_MCP_WALLET_KEY : data.private_key;
      if (!signType || !secret || (data.kind === "psy-ts-env-wallet" && !data.public_key)) throw new Error("Missing wallet identity");
      rpc = new PsyProvider(config.networks[network]);
      await rpc.initialize();
      const publicKey = rpc.wasm.get_builtin_public_key_hash(secret, signType, fp);
      if (data.public_key && hex(publicKey) !== hex(data.public_key)) throw new Error("Identity mismatch");
      const userId = await rpc.getUserId(publicKey);
      if (data.user_id != null && data.user_id !== userId) throw new Error("Backup user ID mismatch");
      const entries = wallets.get(network) ?? new Map<string, WalletInfo>();
      entries.set(publicKey, { name: data.name, userId, signType, fingerprint: fp, signingKey: () => secret, receive: receiveAddress(secret, userId) });
      wallets.set(network, entries);
      if (explicit && path === resolve(explicit)) chosen.set(network, publicKey);
    } catch {
      if (explicit && path === resolve(explicit)) throw new Error("Could not restore PSY_MCP_KEY_FILE");
      console.error("Skipped an unavailable or unsupported wallet backup:", path);
    } finally { rpc?.destroy(); }
  }
  const legacy = await optionalRead(join(directory, "active-wallets.json"));
  const rustSelections = legacy ? JSON.parse(legacy).active : {};
  for (const [network, entries] of wallets) {
    const key = chosen.get(network) ?? await optionalRead(join(directory, "active-ts-" + tag(network))) ?? rustSelections?.[network];
    if (typeof key === "string") {
      const match = [...entries.keys()].find(k => hex(k) === hex(key));
      if (match) active.set(network, match);
    }
  }
}
