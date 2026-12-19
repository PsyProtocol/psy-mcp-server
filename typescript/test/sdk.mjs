import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Wallet, PsyProvider, SignType } from "../dist/sdk.js";

test("SDK proves without broadcasting and checks the receipt against the trace", async () => {
  const config = JSON.parse(readFileSync(new URL("../../config.json", import.meta.url)));
  const provider = new PsyProvider(config.networks.testnet);
  const pk = "11".repeat(32), leaf = "22".repeat(32), trace = "33".repeat(32);
  const calls = [{ contract_id: 0n, method_name: "claim", inputs: [7n] }];
  let submissions = 0;
  provider.getRealmForUser = () => ({ getLatestBlockState: async () => ({ checkpoint_id: 42 }) });
  provider.server = {
    free() {},
    get_builtin_public_key_hash: () => pk,
    add_user: async () => pk,
    generate_tx_trace_json: async (key, data) => {
      assert.equal(key, pk);
      assert.deepEqual(JSON.parse(data).contract_calls, [{ contract_id: 0, method_name: "claim", inputs: [7] }]);
      const payload = JSON.stringify({ finalization: { submit_end_cap_input: { core: {
        state_transition: { end_user_leaf_hash: leaf },
      } } } });
      return JSON.stringify({ pk_hash: pk, user_id: "5", tx_hash: trace, trace: { encoding: "json", payload } });
    },
    prove_zksign_job_json: async () => "signature",
    prepare_trace_proof_schedule_json: async () => "schedule",
    trace_proof_job_step_indices_json: () => JSON.stringify({ cfc_step_indices: [1], external_step_indices: [2] }),
    prove_ups_start_job_json: async () => "start",
    prove_cfc_job_with_schedule_step_json: async (_, _e, _s, index) => "cfc" + index,
    prove_external_proof_job_json: async (_, index) => "external" + index,
    prove_endcap_job_from_output_jsons_json: async (_, _e, _s, outputs) => {
      assert.deepEqual(outputs, ["signature", "start", "cfc1", "external2"]);
      return "proof";
    },
    submit_endcap_job_json: async (_, proof) => {
      assert.equal(proof, "proof");
      submissions++;
      return JSON.stringify({ type: "submit", data: { tx_hash: trace } });
    },
  };
  try {
    const signer = new Wallet("fixture", provider, SignType.ZKSign, "fixture");
    const tx = await signer.prepareTransaction(calls);
    const proof = await signer.proveTransaction(await signer.signTransaction(tx));
    assert.equal(submissions, 0);
    assert.deepEqual(await provider.broadcastTransaction(proof), { hash: leaf, fromCheckpoint: 42n });
    assert.equal(submissions, 1);
    provider.server.submit_endcap_job_json = async () => JSON.stringify({ type: "submit", data: { tx_hash: leaf } });
    await assert.rejects(provider.broadcastTransaction(proof), { code: "SUBMISSION_UNKNOWN" });
  } finally {
    provider.destroy();
  }
});

test("broadcast marks only the SDK's definite rejection shapes as rejected", async () => {
  const config = JSON.parse(readFileSync(new URL("../../config.json", import.meta.url)));
  const provider = new PsyProvider(config.networks.testnet);
  const proof = { userId: 5n, envelope: "envelope", endcap: "proof", hash: "22".repeat(32), traceHash: "33".repeat(32) };
  provider.getRealmForUser = () => ({ getLatestBlockState: async () => ({ checkpoint_id: 42 }) });
  let thrown;
  provider.server = { free() {}, submit_endcap_job_json: async () => { throw thrown; } };
  // The wasm entry point rejects with Error("Error submitting endcap job: " + the outermost Rust error).
  const sdk = text => Error("Error submitting endcap job: " + text);
  const rpc = (code, message) => "submit_end_cap_proof rpc call failed `RpcError { code: ServerError(" + code +
    "), message: " + JSON.stringify(message) + ", data: None }`";
  const anchor = "stale trace anchor: user 5 start_user_leaf_hash changed while proving; rebuild the trace against the latest state 0xaa 0xbb";
  const mismatch = "Invalid start_user_leaf_hash, left: HashOut { elements: [1, 2, 3, 4] }, right: HashOut { elements: [5, 6, 7, 8] }";
  try {
    for (const error of [
      sdk(anchor),
      sdk("stale nonce: chain state advanced while building this tx, please rebuild the tx with the latest state"),
    ]) {
      thrown = error;
      await assert.rejects(provider.broadcastTransaction(proof), { code: "TRANSACTION_REJECTED", cause: error }, error.message);
    }
    for (const error of [
      // An edge's own "start leaf changed" reply can follow delivery to another edge, so it proves nothing.
      sdk(rpc(-32001, mismatch)),
      sdk(rpc(-32009, "end cap submitter is busy: delivery is not confirmed")),
      sdk(rpc(-32009, mismatch)),
      sdk(rpc(-32603, mismatch)),
      sdk("end cap for user_id 5 at unique_pending_id 675 has already been submitted"),
      sdk("end cap submitter busy before storage: gathering generation changed before storage"),
      sdk("another similar tx is pending, please wait for it to be confirmed"),
      sdk("end cap confirmation unresolved after HTTP 200 admission for user 5 nonce 9 leaf 0xcc (will not rebuild trace; trigger_error=" + anchor + ")"),
      sdk("error sending request for url (https://edge.example/)"),
      sdk("submit_end_cap_proof returned a response that did not decode"),
      Error(mismatch),
      Error(anchor),
      Object.assign(new TypeError("fetch failed"), { cause: Object.assign(Error("read ECONNRESET"), { code: "ECONNRESET" }) }),
      "Error submitting endcap job: " + rpc(-32001, mismatch),
      { message: "Error submitting endcap job: " + anchor },
      undefined,
    ]) {
      thrown = error;
      await assert.rejects(provider.broadcastTransaction(proof), { code: "SUBMISSION_UNKNOWN" }, String(error?.message ?? error));
    }
  } finally {
    provider.destroy();
  }
});
