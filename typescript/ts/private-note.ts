import { PsyJSON } from "./sdk.js";
import { z } from "zod";

const u64 = z.union([z.bigint(), z.number().int(), z.string().regex(/^\d{1,20}$/)])
  .transform(v => BigInt(v)).refine(v => v >= 0n && v <= 0xffffffffffffffffn).transform(String);
const limbs = z.tuple([u64, u64, u64, u64]);
const envelope = z.object({
  nullifier: limbs, note_commitment: limbs, owner: limbs, user_tree_root: limbs,
  amount: u64.refine(v => BigInt(v) < 0xffffffff00000001n),
  checkpoint_id: u64, note_root_slot: u64, token_contract_id: u64.optional(),
  note_proof_bincode_b64: z.base64().min(1),
});
export function parsePrivateNote(raw: string) {
  const packet = PsyJSON.parse(raw);
  const nested = packet?.noteProofRaw;
  const parsed = envelope.safeParse(typeof nested === "string" ? PsyJSON.parse(nested) : nested ?? packet);
  if (!parsed.success) throw new Error("Invalid private note envelope");
  return parsed.data;
}
