import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdir, open, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { base58 } from "@scure/base";
import { finalizeEvent, generateSecretKey, nip19, nip44, Relay } from "nostr-tools";
import poseidon from "poseidon-goldilocks-lite";
import { PsyJSON, type PsyProvider } from "./sdk.js";
import { z } from "zod";
import { directory } from "./keystore.js";
import { parsePrivateNote } from "./private-note.js";

const modulus = 0xffffffff00000001n;
export const privateArgs = z.object({ to_shielded_address: z.string().min(1), recipient_npub: z.string().min(1),
  amount: z.number().int().positive(), relay: z.string().optional(), dry_run: z.boolean().default(false) });
function shield(raw: string) {
  const hex = raw.trim().replace(/^0x/i, "");
  let limbs: string[];
  if (/^[a-f0-9]{64}$/i.test(hex)) limbs = hex.match(/.{16}/g)!;
  else if (hex.includes(":")) limbs = hex.split(":").map(s => s.trim().replace(/^0x/i, ""));
  else {
    const data = Buffer.from(base58.decode(raw));
    const sha = (v: Buffer) => createHash("sha256").update(v).digest();
    if (data.length !== 38 || data.readUInt16BE() !== 0x05d4 || !sha(sha(data.subarray(0,34))).subarray(0,4).equals(data.subarray(34)))
      throw new Error("Invalid shielded address checksum");
    limbs = data.subarray(2,34).toString("hex").match(/.{16}/g)!;
  }
  if (limbs.length !== 4 || limbs.some(s => !/^[0-9a-f]{1,16}$/i.test(s) || BigInt("0x"+s) >= modulus))
    throw new Error("Invalid shielded address");
  return limbs.map(s => BigInt("0x"+s));
}
export function secrets() {
  return Array.from({ length: 4 }, () => {
    for (;;) { const n = randomBytes(8).readBigUInt64BE(); if (n < modulus) return n; }
  });
}
export const hexLimbs = (v: bigint[]) => v.map(n => n.toString(16).padStart(16, "0")).join("");
export function newPrivateNote(args: z.infer<typeof privateArgs>, configuredRelay: string | undefined) {
  const owner = shield(args.to_shielded_address);
  const decoded = /^[0-9a-f]{64}$/i.test(args.recipient_npub) ? { type: "npub", data: args.recipient_npub } : nip19.decode(args.recipient_npub);
  if (decoded.type !== "npub" || typeof decoded.data !== "string") throw new Error("Invalid recipient npub");
  // Derive an ephemeral conversation key to reject invalid curve points before settlement.
  nip44.v2.utils.getConversationKey(generateSecretKey(), decoded.data);
  const relay = configuredRelay?.trim();
  if (!relay || (args.relay && args.relay !== relay) || !["ws:", "wss:"].includes(new URL(relay).protocol))
    throw new Error("Select the network's configured nostr_relay_url");
  const noteSecret = secrets(), nullifierSecret = secrets();
  return { owner, recipient: decoded.data, npub: args.recipient_npub, address: args.to_shielded_address, amount: args.amount, relay,
    noteSecret, nullifierSecret, commitment: poseidon.hashNoPad([...nullifierSecret, ...noteSecret]) };
}
export type PrivateNote = ReturnType<typeof newPrivateNote>;
export function privatePreview(n: PrivateNote) {
  return { toShielded: n.address, recipientNpub: n.npub, amount: n.amount, relay: n.relay, noteCommitment: n.commitment.map(String) };
}
export async function saveRecovery(network: string, n: PrivateNote, contract: number, hash: string, proof?: string, delivered = false, root = directory) {
  if (!/^[a-z0-9_-]+$/i.test(network)) throw new Error("Invalid keystore network");
  const dir = join(root, "networks", network, "private-notes");
  await mkdir(dir, { mode: 0o700, recursive: true });
  const path = join(dir, "note-" + hexLimbs(n.commitment) + ".json");
  const tmp = path + "." + randomUUID();
  try {
    await writeFile(tmp, PsyJSON.stringify({ network, note_secret: n.noteSecret, nullifier_secret: n.nullifierSecret,
      note_commitment: n.commitment, recipient_shielded_hex: n.address, recipient_npub: n.npub, amount_nano: n.amount,
      contract_id: contract, tx_hash: hash, checkpoint_id: proof ? BigInt(parsePrivateNote(proof).checkpoint_id) : null,
      note_proof_json: proof ?? null, delivered }), { mode: 0o600, flag: "wx", flush: true });
    await rename(tmp, path);
    const parent = await open(dir, "r");
    try { await parent.sync(); } finally { await parent.close(); }
  } finally { await rm(tmp, { force: true }); }
}
const noteRootSlot = 2147483649n;
// Rust private_note_inclusion.rs reads element 3 of the leaf preceding the root.
// The SDK addresses individual fields, four per leaf.
const noteCountSlot = (noteRootSlot - 1n) * 4n + 3n;
const PRIVATE_NOTE_NULLIFIER_V2 = 0x50534e4f54455632n;

export async function inclusionProver(provider: PsyProvider, pk: string, sender: number) {
  const prover = await provider.getProver(pk);
  return {
    ...prover,
    async nullifier(contract: number, from: bigint, secret: bigint[]) {
      // The count before the append is the new note's index, even if more notes have since landed.
      const index = BigInt(await provider.getRealmForUser(sender).getSlotValue(from, sender, contract, noteCountSlot));
      if (index < 0n || index >= 1n << 20n) throw new Error("Private note index outside the 20-level tree");
      return poseidon.hashNoPad([PRIVATE_NOTE_NULLIFIER_V2, BigInt(contract), BigInt(sender), index, ...secret]);
    },
  };
}
type NoteProver = Awaited<ReturnType<typeof inclusionProver>>;
export async function deliverPrivate(network: string, n: PrivateNote, contract: number, pk: string, prover: NoteProver, hash: string, from: bigint, root = directory) {
  const nullifier = await prover.nullifier(contract, from, n.nullifierSecret);
  const proof = await prover.runWasmServerCall(server => server.prove_private_note_inclusion_json(pk, JSON.stringify(n.owner.map(String)),
    String(n.amount), JSON.stringify(n.noteSecret.map(String)), JSON.stringify(n.nullifierSecret.map(String)), String(contract), String(noteRootSlot), String(from), hash));
  const parsed = parsePrivateNote(proof);
  if (parsed.owner.join() !== n.owner.join() || parsed.note_commitment.join() !== n.commitment.join() ||
      parsed.nullifier.join() !== nullifier.join() || parsed.amount !== String(n.amount) || parsed.token_contract_id !== String(contract) ||
      parsed.note_root_slot !== String(noteRootSlot))
    throw new Error("Unexpected note proof identity");
  await saveRecovery(network, n, contract, hash, proof, false, root);
  const backup_id = hexLimbs(n.commitment), token = String(contract);
  const fields = { backup_id, note_commitment: backup_id, shield_address: n.owner.map(String), amount: String(n.amount),
    token_contract_id: token, contract_id: token, tx_hash: hash };
  const tags = (type: string) => [["p", n.recipient], ["t", type], ["backup_id", backup_id], ["shield_address", ...fields.shield_address],
    ["nullifier", ...nullifier.map(String)], ["nullifier_hex", "0x" + hexLimbs(nullifier)], ["token_contract_id", token], ["contract_id", token]];
  const proofType = "psy_private_transfer_proof", secretsType = "psy_private_transfer_secrets";
  const note_proof = JSON.parse(proof, (_k: string, v: unknown, ctx?: { source: string }) => typeof v === "number" ? ctx?.source ?? String(v) : v);
  const ids = await publishPair(n.relay, n.recipient,
    { ...fields, type: proofType, nullifier: nullifier.map(String), note_proof, note_proof_raw: JSON.stringify(note_proof) }, tags(proofType),
    { ...fields, type: secretsType, nullifier_secret: n.nullifierSecret.map(String), note_secret: n.noteSecret.map(String) }, tags(secretsType));
  await saveRecovery(network, n, contract, hash, proof, true, root);
  return { checkpointId: parsed.checkpoint_id, nostrEventIds: ids, chunks: 2, relay: n.relay, relayAttempts: 1 };
}

export async function publishPair(url: string, recipient: string, proof: object, proofTags: string[][],
  secret: object, secretTags: string[][]) {
  const created_at = Math.floor(Date.now()/1000);
  const signed = (kind: number, content: string, tags: string[][], key = generateSecretKey()) => finalizeEvent({ kind, content, tags, created_at }, key);
  const first = signed(1059, JSON.stringify(proof), proofTags);
  const encrypt = (key: Uint8Array, text: string) => nip44.v2.encrypt(text, nip44.v2.utils.getConversationKey(key, recipient));
  const sender = generateSecretKey(), wrapper = generateSecretKey();
  const seal = signed(13, encrypt(sender, JSON.stringify(secret)), [], sender);
  const second = signed(1059, encrypt(wrapper, JSON.stringify(seal)), secretTags, wrapper);
  const relay = await Relay.connect(url, { timeout: 15000 });
  relay.publishTimeout = 15000;
  try { await relay.publish(first); await relay.publish(second); } finally { relay.close(); }
  return [first.id, second.id];
}
