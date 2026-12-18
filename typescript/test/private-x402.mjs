import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Relay, verifyEvent, nip44 } from "nostr-tools";
import { quote, resource } from "../dist/x402.js";
import { consumeReceipt } from "../dist/x402-verify.js";
import { receiveAddress, nostrSecret } from "../dist/receive-address.js";
import poseidon from "poseidon-goldilocks-lite";
import { newPrivateNote, deliverPrivate, inclusionProver } from "../dist/private-transfer.js";
import { inbox } from "../dist/private-inbox.js";

test("seller receipt consumption shares the Rust journal and only one concurrent verifier wins", async () => {
  const dir = await mkdtemp(join(tmpdir(), "psy-receipts-"));
  try {
    await writeFile(join(dir, "consumed_payments.json"), '["oldhash"]');
    assert.equal(await consumeReceipt(dir, "test", "oldhash"), false);
    const results = await Promise.all(Array.from({length: 12}, () => consumeReceipt(dir, "test", "hash")));
    assert.equal(results.filter(Boolean).length, 1);
    assert.deepEqual(JSON.parse(await readFile(join(dir,"consumed_payments.json"),"utf8")), ["oldhash","test:hash"]);
    assert.equal(await consumeReceipt(dir, "main", "hash"), true);
    await writeFile(join(dir, "consumed_payments.json"), "bad");
    await assert.rejects(consumeReceipt(dir, "test", "new"));
  } finally { await rm(dir, {recursive:true,force:true}); }
});
test("x402 quotes bind the cheapest eligible exact price and reject private network destinations", async () => {
  const offer = { scheme:"exact",network:"test",payTo:"Psy-00000007",asset:"PSY",maxAmountRequired:"100" };
  const result = quote(JSON.stringify({accepts:[offer,{...offer,network:"other",maxAmountRequired:"1"},
    {...offer,maxAmountRequired:"4"}, {...offer,asset:"unknown",maxAmountRequired:"2"}]}),"test");
  assert.equal(result.amount,4);
  assert.equal(result.to_user_id,7);
  await assert.rejects(resource("http://127.0.0.1"), /Private resource/);
});
test("private proof and secrets events are signed, decryptable and readable from the configured inbox", async t => {
  const secret = "01".repeat(32), receive = receiveAddress(secret,42);
  const note = newPrivateNote({ to_shielded_address:receive.shieldedAddress,recipient_npub:receive.npub,amount:11 }, "wss://relay.example");
  const nullifier = poseidon.hashNoPad([0x50534e4f54455632n, 0n, 42n, 7n, ...note.nullifierSecret]).map(String);
  const events = [];
  t.mock.method(Relay,"connect",async () => ({ publish: async e => events.push(e), close() {} }));
  const proof = { owner:note.owner.map(String), amount:"11", token_contract_id:"0", checkpoint_id:"10", note_root_slot:"2147483649",
    nullifier, note_commitment:note.commitment.map(String), user_tree_root:["1","2","3","4"], note_proof_bincode_b64:"AA==" };
  const dir = await mkdtemp(join(tmpdir(), "psy-private-"));
  try {
    let index = 7n;
    const prover = await inclusionProver({
      getProver: async () => ({ runWasmServerCall: async fn => fn({prove_private_note_inclusion_json:async () => JSON.stringify(proof)}) }),
      getRealmForUser: sender => {
        assert.equal(sender, 42);
        return { getSlotValue: async (...args) => {
          assert.deepEqual(args, [9n, 42, 0, 8589934595n]);
          return index;
        } };
      },
    }, "fixture", 42);
    const send = () => deliverPrivate("test",note,0,"fixture",prover,"fixturehash",9n,dir);
    proof.nullifier = poseidon.hashNoPad(note.nullifierSecret).map(String);
    await assert.rejects(send(), /Unexpected note proof identity/);
    proof.nullifier = nullifier;
    index = 8n;
    await assert.rejects(send(), /Unexpected note proof identity/);
    index = 1n << 20n;
    await assert.rejects(send(), /index outside/);
    assert.equal(events.length, 0);
    index = 7n;
    await send();
    for (const event of events) {
      assert.deepEqual(event.tags.find(tag => tag[0] === "nullifier").slice(1), nullifier);
    }
    assert.deepEqual(JSON.parse(events[0].content).nullifier, nullifier);
    assert.equal(events.length,2);
    assert.ok(events.every(e => verifyEvent(e)));
    const decrypt = e => JSON.parse(nip44.v2.decrypt(e.content,nip44.v2.utils.getConversationKey(nostrSecret(secret),e.pubkey)));
    assert.deepEqual(decrypt(decrypt(events[1])).note_secret,note.noteSecret.map(String));
    t.mock.method(globalThis,"fetch", async url => {
      assert.equal(url.searchParams.get("nostr_pubkey"),receive.npub);
      return Response.json({success:true,data:{items:events.map(e => ({event_id:e.id,wrapped_note:e}))}});
    });
    const loaded = await inbox({ receive, signingKey: () => secret }, "https://services.example","PSY");
    assert.equal(loaded.notes.length,1);
    assert.deepEqual(loaded.failed,[]);
    assert.equal(loaded.notes[0].amount,"11");
  } finally { await rm(dir,{recursive:true,force:true}); }
});
