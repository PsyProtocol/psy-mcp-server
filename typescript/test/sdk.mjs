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
