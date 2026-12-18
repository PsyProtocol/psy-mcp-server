import {
  PsyJSON, RpcProvider, WasmRpcServer, initWasmSync, getSignatureCircuit, cryptoRandomHashOutHex,
  type PsyWasmWebProverProvider, type SignType, type ContractCallArgs, type ClaimBatchItem,
  type GeneratedTxTraceJson, type TraceProofJobStepIndices, type DPNFunctionCircuitDefinition, type QBCDeployContractV2,
} from "@psy-protocol/psy-sdk";
export { PsyJSON, SignType, getSignatureCircuitVersions } from "@psy-protocol/psy-sdk";

export type PsyNetworkConfig = ConstructorParameters<typeof PsyWasmWebProverProvider>[0];
export type PsyConfig = { networks: Record<string, PsyNetworkConfig>, defaultNetwork: string };

export class JsonRpcProvider extends RpcProvider {
  constructor(protected readonly config: PsyNetworkConfig) {
    super(config.coordinator_configs, config.realm_configs, config.users_per_realm);
  }
  get coordinatorEdgeRpcProvider() { return this.coordinatorRpcProvider; }
  getUserId(pk: string) { return this.coordinatorRpcProvider.getUserId(pk); }
  getRealmForUser(id: number) { return this.realmRpcProvider.getRpcProviderByUserId(id); }
  destroy() {
    for (const rpc of [...this.realmRpcProvider.rpcs.values(), ...this.coordinatorRpcProvider.rpcs.values()]) {
      if ("destroy" in rpc && typeof rpc.destroy === "function") rpc.destroy();
    }
  }
}

function hash(value: unknown) {
  if (typeof value !== "string" || !/^(0x)?[a-f0-9]{64}$/i.test(value)) throw Error("Invalid transaction hash");
  return value.replace(/^0x/i, "").toLowerCase();
}

type Prepared = { publicKey: string, userId: bigint, envelope: string, traceHash: string, hash: string };
type Signed = Prepared & { signature: string };
type Proof = Signed & { endcap: string };

// submit_endcap_job_json rejects with Error("Error submitting endcap job: " + the outermost Rust error).
// Only these shapes mean the EndCap was not delivered: the SDK's two state checks, which run before it
// sends, and the Realm edge's JSON-RPC reply that the start leaf no longer matches, which the edge
// raises before it stores anything. A busy reply (-32009), a duplicate ("has already been submitted"),
// a transport failure and every other error can follow delivery and stay unknown.
const definiteRejections = [
  /^Error submitting endcap job: stale trace anchor: user \d+ start_user_leaf_hash changed while proving; /,
  /^Error submitting endcap job: stale nonce: chain state advanced while building this tx, /,
  /^Error submitting endcap job: submit_end_cap_proof rpc call failed `RpcError \{ code: ServerError\(-32001\), message: "Invalid start_user_leaf_hash, left: /,
];

// The SDK's high-level prover is a process singleton. Each operation needs its own network and key lifetime.
export class PsyProvider extends JsonRpcProvider {
  private server?: WasmRpcServer;
  async initialize() {
    initWasmSync();
    // wasm-bindgen's declaration omits the Promise returned by this async constructor.
    this.server ??= await new WasmRpcServer(PsyJSON.stringify(this.config));
  }
  get wasm() {
    if (!this.server) throw Error("WASM wallet not initialized");
    return this.server;
  }
  override destroy() {
    this.server?.free();
    this.server = undefined;
    super.destroy();
  }
  async getWalletServices() {
    await this.initialize();
    const server = this.wasm;
    const derive = async (key: string, type: SignType, fp = getSignatureCircuit(type).fingerprint) => {
      const pk = server.get_builtin_public_key_hash(key, type, fp);
      return { getPublicKeyHex: () => pk, getPrivateKeyHex: () => key, getFingerprint: () => fp };
    };
    return {
      accounts: { importPrivateKey: derive, addRandomPrivateKey: (type: SignType, version?: number) =>
        derive(cryptoRandomHashOutHex(), type, getSignatureCircuit(type, version).fingerprint) },
      prover: { registerUser: server.register_user.bind(server) },
    };
  }
  async getProver(_pk: string) {
    return { runWasmServerCall: <T>(fn: (server: WasmRpcServer) => Promise<T>) => fn(this.wasm) };
  }
  async broadcastTransaction(tx: Proof) {
    const fromCheckpoint = BigInt((await this.getRealmForUser(Number(tx.userId)).getLatestBlockState()).checkpoint_id);
    try {
      const output = JSON.parse(await this.wasm.submit_endcap_job_json(tx.envelope, tx.endcap));
      if (output?.type !== "submit" || hash(output.data?.tx_hash) !== tx.traceHash) throw Error("Unexpected EndCap receipt");
    } catch (cause) {
      if (cause instanceof Error && definiteRejections.some(shape => shape.test(cause.message)))
        throw Object.assign(new Error("Transaction rejected: wallet state changed before submission. Prepare it again", { cause }), { code: "TRANSACTION_REJECTED" });
      throw Object.assign(new Error("Check inclusion before retrying", { cause }), { code: "SUBMISSION_UNKNOWN" });
    }
    return { hash: tx.hash, fromCheckpoint };
  }
}

export class Wallet {
  readonly publicKey: string;
  constructor(private key: string, private provider: PsyProvider, private type: SignType, private fingerprint: string) {
    this.publicKey = provider.wasm.get_builtin_public_key_hash(key, type, fingerprint);
  }
  private async session() {
    const server = this.provider.wasm;
    if (await server.add_user(this.key, this.type, this.fingerprint) !== this.publicKey) throw Error("Signing identity changed");
    return server;
  }
  async claimBatch(items: ClaimBatchItem[]) {
    return (await this.session()).exec_claim_batch_json(this.publicKey, PsyJSON.stringify(items));
  }
  async getDeployTransaction(definitions: DPNFunctionCircuitDefinition[], abi: unknown): Promise<QBCDeployContractV2> {
    const id = BigInt(await this.provider.getUserId(this.publicKey));
    return PsyJSON.parse(await (await this.session()).get_layout_aware_deploy_contract_cmd_json(
      id, PsyJSON.stringify(definitions), PsyJSON.stringify(abi)));
  }
  async prepareTransaction(calls: ContractCallArgs | ContractCallArgs[]): Promise<Prepared> {
    const envelope = await (await this.session()).generate_tx_trace_json(this.publicKey, PsyJSON.stringify({
      contract_calls: Array.isArray(calls) ? calls : [calls], software_defined_call: { inputs: [] },
    }));
    const trace: GeneratedTxTraceJson = PsyJSON.parse(envelope);
    if (trace.pk_hash !== this.publicKey || !/^\d+$/.test(trace.user_id) || trace.trace.encoding !== "json")
      throw Error("Invalid transaction trace");
    const core = PsyJSON.parse(trace.trace.payload).finalization.submit_end_cap_input.core;
    return { publicKey: this.publicKey, userId: BigInt(trace.user_id), envelope,
      traceHash: hash(trace.tx_hash), hash: hash(core.state_transition.end_user_leaf_hash) };
  }
  async signTransaction(tx: Prepared): Promise<Signed> {
    return { ...tx, signature: await this.provider.wasm.prove_zksign_job_json(this.publicKey, tx.envelope) };
  }
  // The SDK's proveTraceJobsConcurrent also submits. Keep submission after the MCP budget recheck.
  async proveTransaction(tx: Signed): Promise<Proof> {
    const p = this.provider.wasm, pk = this.publicKey, e = tx.envelope;
    const schedule = await p.prepare_trace_proof_schedule_json(e);
    const indices: TraceProofJobStepIndices = PsyJSON.parse(p.trace_proof_job_step_indices_json(e));
    const outputs = [tx.signature, await p.prove_ups_start_job_json(pk, e)];
    for (const i of indices.cfc_step_indices) outputs.push(await p.prove_cfc_job_with_schedule_step_json(pk, e, schedule, i));
    for (const i of indices.external_step_indices) outputs.push(await p.prove_external_proof_job_json(e, i));
    return { ...tx, endcap: await p.prove_endcap_job_from_output_jsons_json(pk, e, schedule, outputs) };
  }
}
