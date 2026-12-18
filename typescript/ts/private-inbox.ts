import { nip44, verifyEvent } from "nostr-tools";
import { PsyJSON } from "./sdk.js";
import type { WalletInfo } from "./keystore.js";
import { parsePrivateNote } from "./private-note.js";
import { nostrSecret } from "./receive-address.js";
import { validateOwner } from "./claim-batch.js";

export async function inbox(wallet: WalletInfo, base: string, token: string) {
  const url = new URL(base.replace(/\/+$/, "") + "/api/v1/get/user/notes");
  url.search = new URLSearchParams({ nostr_pubkey: wallet.receive.npub, claimed: "false", limit: "100" }).toString();
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Private inbox request failed");
  const body = PsyJSON.parse(await response.text());
  if (body.success !== true || !Array.isArray(body.data?.items)) throw new Error("Invalid inbox response");
  const key = nostrSecret(wallet.signingKey());
  const texts: string[] = [], failed: string[] = [];
  const groups = new Map<string, { parts: Map<number,string>, total: number }>();
  for (const row of body.data.items) {
    try {
      const event = typeof row.wrapped_note === "string" ? PsyJSON.parse(row.wrapped_note) : row.wrapped_note;
      let payload = event;
      if (event?.kind !== undefined) {
        if (!verifyEvent(event)) throw new Error("Invalid event");
        if (event.tags.some((t: string[]) => t[0] === "t" && ["psy_private_transfer_secrets","psy_deposit_proof","psy_deposit_secrets"].includes(t[1]))) continue;
        if (event.tags.some((t: string[]) => t[0] === "t" && t[1] === "psy_private_transfer_proof")) payload = PsyJSON.parse(event.content);
        else {
          payload = PsyJSON.parse(nip44.v2.decrypt(event.content, nip44.v2.utils.getConversationKey(key, event.pubkey)));
          if (payload.kind === 13) {
            if (!verifyEvent(payload)) throw new Error("Invalid seal");
            payload = PsyJSON.parse(nip44.v2.decrypt(payload.content, nip44.v2.utils.getConversationKey(key, payload.pubkey)));
          }
        }
      }
      if (payload.type === "psy_private_payment_chunk") {
        const { gid, index, total, body } = payload;
        if (typeof gid !== "string" || typeof body !== "string" || !Number.isSafeInteger(index) ||
            !Number.isSafeInteger(total) || total > 100 || index < 0 || index >= total) throw new Error("Invalid chunk");
        const group = groups.get(gid) ?? { parts: new Map<number,string>(), total };
        if (total !== group.total || group.parts.has(index)) throw new Error("Inconsistent chunk");
        group.parts.set(index, body);
        groups.set(gid, group);
      } else texts.push(payload.note_proof_raw ?? PsyJSON.stringify(payload.note_proof ?? payload));
    } catch { failed.push(String(row?.event_id ?? "unknown")); }
  }
  for (const [id, group] of groups) {
    if (group.parts.size === group.total) texts.push(Array.from({ length: group.total }, (_, i) => group.parts.get(i)).join(""));
    else failed.push(id);
  }
  const seen = new Set<string>();
  const notes = texts.flatMap((raw, i) => {
    try {
      const note = parsePrivateNote(raw);
      validateOwner(note, token.toUpperCase(), wallet);
      const id = note.nullifier.join(":");
      if (seen.has(id)) return [];
      seen.add(id);
      return [note];
    } catch { failed.push("payload-" + i); return []; }
  });
  return { notes, failed, found: body.data.items.length as number };
}
