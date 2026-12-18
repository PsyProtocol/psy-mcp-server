import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { nip19 } from "nostr-tools";
import poseidon from "poseidon-goldilocks-lite";
import type { DepositInclusionClaimRaw } from "@psy-protocol/psy-sdk";
import { z } from "zod";
import { PsyJSON, type PsyProvider } from "./sdk.js";
import { directory, type WalletInfo } from "./keystore.js";
import { claimRandomness } from "./receive-address.js";
import { hexLimbs, publishPair, secrets } from "./private-transfer.js";
import { address, asset, chainIndex, depositIndex, L1, word, words } from "./bridge-l1.js";
import type { BridgeConfig } from "./l1-config.js";

const index = z.number().int().nonnegative();
export const reference = z.object({ deposit_index: index.optional(), source_chain_index: chainIndex.optional(),
  backup_path: z.string().min(1).optional() }).strict();
type Ref = z.infer<typeof reference>;
const limbs = z.array(z.union([index,z.bigint()]).transform(BigInt).pipe(z.bigint().nonnegative().lt(0xffffffff00000001n))).length(4);
const schema = z.object({
  network: z.string().optional(), note_secret: limbs, nullifier_secret: limbs, shield_address_hex: z.string(),
  l1_token_address: z.string(), l2_token_contract_id: z.union([z.literal(0),z.literal(4)]),
  amount_base_units: z.number().int().positive(), source_chain_index: chainIndex, expected_deposit_index: index,
  index_confirmed: z.boolean().default(true), l1_tx_hash: z.string().regex(/^0x[a-f0-9]{64}$/i).nullish(),
  claimed: z.boolean(), delivered: z.boolean().default(false), deposit_proof_json: z.string().nullish(),
  nostr_event_ids: z.array(z.string()).default([]),
});
export type Note = z.infer<typeof schema> & { network: string };
export function newDeposit(network: string, wallet: WalletInfo, l1: L1, token: string, amount: number, expected: number): Note {
  const t = asset(l1.chain, token);
  return { network, note_secret: secrets(), nullifier_secret: secrets(), shield_address_hex: wallet.receive.shieldedAddressHex,
    l1_token_address: t.tokenAddress, l2_token_contract_id: t.contractId, amount_base_units: amount,
    source_chain_index: l1.chain.chain_index, expected_deposit_index: index.parse(expected),
    index_confirmed: false, l1_tx_hash: null, claimed: false, delivered: false, nostr_event_ids: [] };
}
const commitment = (n: Note) => poseidon.hashNoPad([...n.nullifier_secret,...n.note_secret]);
export const noteId = (n: Note) => hexLimbs(commitment(n));
export const shield = (n: Note) => n.shield_address_hex.split(":").map(x => BigInt("0x" + x));
function folder(network: string) {
  if (!/^[a-z0-9_-]+$/i.test(network)) throw Error("Invalid network path");
  return resolve(directory,"networks",network,"deposits");
}
export function pathFor(n: Note) {
  return join(folder(n.network), String(n.source_chain_index),
    n.index_confirmed ? "deposit-" + n.expected_deposit_index + ".json" : "pending-" + noteId(n) + ".json");
}
async function read(path: string, network: string): Promise<Note> {
  const note = schema.parse(PsyJSON.parse(await readFile(path,"utf8")));
  if (note.network && note.network !== network) throw Error("Deposit network mismatch");
  return { ...note, network };
}
const missing = (e: unknown) => (e as NodeJS.ErrnoException)?.code === "ENOENT";
export async function persist(n: Note) {
  const path = pathFor(n), dir = dirname(path), tmp = join(dir, randomUUID()+".tmp");
  await mkdir(dir, { recursive:true, mode:0o700 });
  const old = await read(path,n.network).catch(e => { if (!missing(e)) throw e; });
  if (old && (noteId(old) !== noteId(n) || (old.claimed && !n.claimed))) throw Error("Conflicting deposit backup");
  try {
    await writeFile(tmp, PsyJSON.stringify(n), { mode:0o600, flag:"wx", flush:true });
    await rename(tmp,path);
    const handle = await open(dir,"r");
    try { await handle.sync(); } finally { await handle.close(); }
  } finally { await rm(tmp,{force:true}); }
  if (n.index_confirmed) await rm(pathFor({...n,index_confirmed:false}),{force:true});
  return path;
}
export async function loadDeposit(network: string, ref: Ref, wallet: WalletInfo) {
  const root = folder(network), chain = ref.source_chain_index ?? 0;
  if ((ref.deposit_index === undefined) === !ref.backup_path) throw Error("Choose deposit_index or backup_path");
  const name = "deposit-" + ref.deposit_index + ".json";
  const path = ref.backup_path ? resolve(ref.backup_path) : join(root,String(chain),name);
  if (!path.startsWith(root + "/") || !/^(?:\d+\/)?(?:deposit-\d+|pending-[0-9a-f]{64})\.json$/.test(path.slice(root.length+1)))
    throw Error("Use a deposit backup in this network's keystore");
  let n: Note;
  try { n = await read(path,network); }
  catch (e) {
    if (!missing(e)) throw Error("Invalid deposit backup");
    if (!ref.backup_path && chain === 0) n = await read(join(root,name),network);
    else if (path.includes("/pending-")) {
      const dir = dirname(path);
      let found;
      for (const file of await readdir(dir)) if (/^deposit-\d+\.json$/.test(file)) {
        const candidate = await read(join(dir,file),network);
        if (pathFor({...candidate,index_confirmed:false}) === path) { found = candidate; break; }
      }
      if (!found) throw Error("Unknown pending backup");
      n = found;
    } else throw Error("Deposit backup not found");
  }
  if (n.shield_address_hex !== wallet.receive.shieldedAddressHex ||
      ((ref.source_chain_index != null || !ref.backup_path) && chain !== n.source_chain_index) ||
      (ref.deposit_index != null && (!n.index_confirmed || ref.deposit_index !== n.expected_deposit_index)))
    throw Error("Deposit backup does not match wallet, chain or index");
  return n;
}
export async function confirm(n: Note, l1: L1) {
  if (n.index_confirmed) return;
  if (!n.l1_tx_hash) throw Error("No submitted L1 deposit in backup");
  const tx = await l1.receipt(n.l1_tx_hash);
  const actual = depositIndex(tx.logs,address(l1.chain.contracts.Bridge),noteId(n));
  const confirmed = {...n,expected_deposit_index:actual,index_confirmed:true};
  await persist(confirmed);
  Object.assign(n,confirmed);
}
export function describe(n: Note) {
  return { sourceChainIndex:n.source_chain_index, depositIndex:n.index_confirmed ? n.expected_deposit_index : null,
    amountBaseUnits:n.amount_base_units, tokenAddress:n.l1_token_address, contractId:n.l2_token_contract_id,
    commitment:noteId(n), l1TxHash:n.l1_tx_hash };
}

const hex32 = z.string().regex(/^(?:0x)?[0-9a-f]{64}$/i);
function chunks(s: string) { return hex32.parse(s).replace(/^0x/,"").match(/.{16}/g)!; }
// psy-services encodes roots/siblings low u32 first, but leaf hashes in reverse limb order.
export function internalHash(s: string) {
  return chunks(s).map(x => BigInt("0x"+x.slice(8)+x.slice(0,8)).toString());
}
export function leafHash(s: string) { return chunks(s).reverse().map(x => BigInt("0x"+x).toString()); }
export function depositLeaf(n: Note) {
  return poseidon.hashNoPad([...words("0x"+hexLimbs(shield(n))), ...words(n.l1_token_address),
    ...words(n.l2_token_contract_id), ...words(n.amount_base_units), BigInt(n.source_chain_index), ...words("0x"+noteId(n))]);
}
export class PendingDeposit extends Error {}
export async function proofFor(n: Note, cfg: BridgeConfig, provider: PsyProvider, l1: L1, services?: string) {
  const token = asset(l1.chain,n.l2_token_contract_id === 0 ? "PSY" : "USDT");
  if (n.claimed || l1.chain.chain_index !== n.source_chain_index || token.tokenAddress !== address(n.l1_token_address))
    throw Error("Already claimed or mismatched deposit");
  await confirm(n,l1);
  const count = await l1.call(address(l1.chain.contracts.Bridge),"provedDepositCount()");
  if (count <= BigInt(n.expected_deposit_index)) throw new PendingDeposit("Deposit not yet proved");
  const base = services ?? cfg.api_services_url?.[0];
  if (!base || !cfg.api_services_url?.includes(base)) throw Error("Select a configured services URL");
  const url = new URL(base.replace(/\/$/,"")+"/api/v1/bridge/deposit-claim-proof");
  url.search = new URLSearchParams({deposit_index:String(n.expected_deposit_index),source_chain_index:String(n.source_chain_index),
    proved_deposit_count:String(count)}).toString();
  const response = await fetch(url,{redirect:"error",signal:AbortSignal.timeout(15000)});
  if (!response.ok) throw Error("Deposit proof service unavailable");
  const data = PsyJSON.parse(await response.text()).data;
  if (data?.found !== true) throw new PendingDeposit("Deposit proof not yet available");
  const local = index.parse(data.chain_local_deposit_index ?? data.deposit_index);
  const leaf = leafHash(data.leaf_hash);
  if (BigInt(local) >= count || (data.source_chain_index != null && data.source_chain_index !== n.source_chain_index) ||
      leaf.join() !== depositLeaf(n).join()) throw Error("Deposit leaf or source mismatch");
  const root = internalHash(data.deposit_root);
  const siblings = z.array(hex32).max(64).parse(data.siblings).map(internalHash);
  const json = (a: bigint[]) => JSON.stringify(a.map(String));
  await provider.initialize();
  const raw = await provider.wasm.prove_deposit_inclusion_json(json(shield(n)),json(n.nullifier_secret),json(n.note_secret),
    json(words(n.l1_token_address)),json(words(n.l2_token_contract_id)),json(words(n.amount_base_units)),
    String(n.source_chain_index),String(local),JSON.stringify(root),JSON.stringify(siblings));
  const field = z.string().regex(/^\d+$/);
  const hash = z.tuple([field,field,field,field]);
  const vector = z.tuple([field,field,field,field,field,field,field,field]);
  const proof = z.object({
    deposit_proof_bincode_b64:z.string().min(1), deposit_proof_fingerprint:hash,
    shield_address:hash, nullifier_hash:hash, note_commitment:hash, deposit_root:hash,
    amount_u32x8:vector, token_address_u32x8:vector, l2_token_contract_id:vector,
    deposit_index:field, source_chain_index:field,
  }).parse(PsyJSON.parse(raw));
  if (proof.deposit_index !== String(local) || proof.source_chain_index !== String(n.source_chain_index)
    || proof.amount_u32x8.join() !== words(n.amount_base_units).join()
    || proof.token_address_u32x8.join() !== words(n.l1_token_address).join()
    || proof.l2_token_contract_id.join() !== words(n.l2_token_contract_id).join())
    throw Error("Deposit proof terms mismatch");
  if (proof.note_commitment.join() !== commitment(n).join() || proof.nullifier_hash.join() !== poseidon.hashNoPad(n.nullifier_secret).join()
    || proof.deposit_root.join() !== root.join() || proof.shield_address.join() !== shield(n).join()
    || !proof.deposit_proof_bincode_b64 || !proof.deposit_proof_fingerprint) throw Error("Invalid deposit proof identity");
  return { ...proof, type:"deposit_inclusion_proof", version:1, nullifier:proof.nullifier_hash,
    deposit_leaf:leaf, proved_deposit_count:String(data.snapshot_deposit_count ?? data.tree_count ?? count),
    checkpoint_id:data.checkpoint_id == null ? null : String(data.checkpoint_id) };
}
export async function depositItem(n: Note, cfg: BridgeConfig, provider: PsyProvider, wallet: WalletInfo, services?: string) {
  const l1 = await L1.connect(n.network,cfg,n.source_chain_index);
  const proof = await proofFor(n,cfg,provider,l1,services);
  const data: DepositInclusionClaimRaw = { user_id:String(wallet.userId), contract_id:String(n.l2_token_contract_id),
    ...claimRandomness(wallet.signingKey()), nullifier_hash:proof.nullifier_hash, note_commitment:proof.note_commitment,
    amount_u32x8:proof.amount_u32x8, token_address_u32x8:proof.token_address_u32x8, l2_token_contract_id:proof.l2_token_contract_id,
    deposit_index:proof.deposit_index, source_chain_index:proof.source_chain_index, deposit_root:proof.deposit_root,
    deposit_proof_fingerprint:proof.deposit_proof_fingerprint, deposit_proof_bincode_b64:proof.deposit_proof_bincode_b64 };
  return {type:"claim_shield_deposit" as const,data};
}

export async function deliverDeposit(n: Note, wallet: WalletInfo, relay: string, proof: Awaited<ReturnType<typeof proofFor>>) {
  const key = nip19.decode(wallet.receive.npub);
  if (key.type !== "npub" || n.shield_address_hex !== wallet.receive.shieldedAddressHex) throw Error("Invalid deposit recipient");
  const recipient = key.data, backup_id = noteId(n), global = String(n.expected_deposit_index);
  const token = "0x"+word(n.l2_token_contract_id), owner = shield(n).map(String);
  const metadata = { note_commitment:backup_id, shield_address:owner.join(":"), token_address:n.l1_token_address,
    amount:String(n.amount_base_units), source_chain_index:String(n.source_chain_index), tx_hash:n.l1_tx_hash,
    global_deposit_index:global, chain_local_deposit_index:proof.deposit_index, deposit_index:proof.deposit_index,
    contract_id:String(n.l2_token_contract_id), token_contract_id:token, deposit_root:proof.deposit_root,
    nullifier_hash:proof.nullifier_hash, proved_deposit_count:proof.proved_deposit_count };
  const tags = (type:string) => [["p",recipient],["t",type],["backup_id",backup_id]];
  n.deposit_proof_json = PsyJSON.stringify(proof);
  await persist(n);
  n.nostr_event_ids = await publishPair(relay,recipient,
    {type:"psy_deposit_proof",backup_id,timestamp:Math.floor(Date.now()/1000),deposit_proof:proof,metadata},
    [...tags("psy_deposit_proof"),["shield_address",...owner],["nullifier",...proof.nullifier_hash],
      ["deposit_index",global],["global_deposit_index",global],["chain_local_deposit_index",proof.deposit_index],["token_contract_id",token]],
    {type:"psy_deposit_secrets",version:2,backup_id,nullifier_secret:n.nullifier_secret.map(String),note_secret:n.note_secret.map(String)},
    tags("psy_deposit_secrets"));
  n.delivered = true;
  await persist(n);
  return n.nostr_event_ids;
}
