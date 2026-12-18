import { withdrawalArgs, withdrawal, withdrawalCall, nano } from "./bridge-l1.js";
import { describe, loadDeposit, noteId, reference } from "./bridge-note.js";
import type { BridgeConfig } from "./l1-config.js";
import { z } from "zod";
import { claimRandomness } from "./receive-address.js";
import { parsePrivateNote } from "./private-note.js";
import type { WalletInfo } from "./keystore.js";

const token = z.string().toUpperCase().pipe(z.enum(["PSY", "USDT", "USDT_P"])).default("PSY");
const id = z.number().int().nonnegative();
export const batchArgs = z.object({
  withdraws: z.array(withdrawalArgs).default([]),
  deposit_indices: z.array(z.number().int().nonnegative()).default([]),
  deposit_refs: z.array(reference.pick({source_chain_index:true,deposit_index:true}).required()).default([]),
  backup_paths: z.array(z.string().min(1)).default([]),
  public_claims: z.array(z.object({ sender_user_id: id, token }).strict()).default([]),
  transfers: z.array(z.object({ to_user_id: id, amount: z.number().int().positive(), token }).strict()).default([]),
  private_notes: z.array(z.object({ note: z.string(), token }).strict()).default([]),
});
export async function claimBatch(args: z.infer<typeof batchArgs> & { services_url?: string }, network:string,
  cfg:BridgeConfig, wallet:WalletInfo) {
  const refs = [...args.deposit_refs, ...args.deposit_indices.map(deposit_index => ({deposit_index})),
    ...args.backup_paths.map(backup_path => ({backup_path}))];
  const loaded = await Promise.all(refs.map(ref => loadDeposit(network,ref,wallet)));
  const deposits = loaded.filter(n => !n.claimed);
  if (new Set(deposits.map(noteId)).size !== deposits.length) throw Error("Duplicate deposit");
  const withdraws = await Promise.all(args.withdraws.map(w => withdrawal(network,cfg,w)));
  if (!args.public_claims.length && !args.transfers.length && !args.private_notes.length && !withdraws.length && !deposits.length)
    throw Error(loaded.length ? "Deposits already claimed" : "Empty claim batch");
  return { public_claims: args.public_claims, transfers: args.transfers, deposits, withdraws,
    skippedClaimed: loaded.filter(n=>n.claimed).map(describe), services:args.services_url,
    private_notes: args.private_notes.map(n => ({ token: n.token, note: parsePrivateNote(n.note) })) };
}
export type Batch = Awaited<ReturnType<typeof claimBatch>>;
export function batchLegs(batch: Batch) {
  return [
    ...batch.deposits.map(() => ({ method:"claim_deposit" as const,recipient:"self",charge:0 })),
    ...batch.withdraws.map(w => ({ method:"withdraw" as const,recipient:w.l1Recipient,charge:nano(w.token,w.amount) })),
    ...batch.public_claims.map(() => ({ method: "claim" as const, recipient: "self", charge: 0 })),
    ...batch.private_notes.map(() => ({ method: "private_claim" as const, recipient: "self", charge: 0 })),
    ...batch.transfers.map(t => ({ method: "transfer" as const, recipient: String(t.to_user_id), charge: t.amount * (t.token === "PSY" ? 1 : 1000) })),
  ];
}
export function batchPreview(batch: Batch) {
  return { public_claims:batch.public_claims, transfers:batch.transfers,
    ...(batch.deposits.length ? {deposits:batch.deposits.map(describe)} : {}),
    ...(batch.skippedClaimed.length ? {skippedClaimed:batch.skippedClaimed} : {}),
    ...(batch.withdraws.length ? {withdraws:batch.withdraws} : {}), private_notes: batch.private_notes.map(({ token, note }) =>
    ({ token, amount: note.amount, noteCommitment: note.note_commitment, checkpointId: note.checkpoint_id })) };
}
export function validateOwner(note: ReturnType<typeof parsePrivateNote>, token: string, wallet: WalletInfo) {
  const owner = note.owner.map(v => BigInt(v).toString(16).padStart(16, "0")).join(":");
  if (owner !== wallet.receive.shieldedAddressHex) throw new Error("Private note belongs to a different wallet");
  if (note.token_contract_id !== undefined && note.token_contract_id !== (token === "PSY" ? "0" : "4"))
    throw new Error("Private note token differs from selected token");
}
export function batchItems(batch: Batch, wallet: WalletInfo) {
  const contract = (token: string) => token === "PSY" ? 0n : 4n;
  return [
    ...batch.public_claims.map(c => ({ type: "public" as const,
      data: { contract_id: contract(c.token), method_name: "claim", inputs: [BigInt(c.sender_user_id)] } })),
    ...batch.transfers.map(t => ({ type: "public" as const,
      data: { contract_id: contract(t.token), method_name: "transfer", inputs: [BigInt(t.to_user_id), BigInt(t.amount)] } })),
    ...batch.withdraws.map(w=>({type:"public" as const,data:withdrawalCall(w)})),
    ...batch.private_notes.map(({ note, token }) => {
      const contract_id = String(contract(token));
      return { type: "private_transfer" as const, data: { contract_id,
        claim: { ...note, token_contract_id: contract_id, ...claimRandomness(wallet.signingKey()) } } };
    }),
  ];
}
