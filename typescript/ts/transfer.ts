import { withdrawal, withdrawalArgs, withdrawalCall, reserveWithdrawals, type Withdrawal } from "./bridge-l1.js";
import { reference, depositItem, describe, persist, pathFor, loadDeposit, noteId, type Note } from "./bridge-note.js";
import { errorChain } from "./diagnostic.js";
import { inbox } from "./private-inbox.js";
import { deliverPrivate, inclusionProver, newPrivateNote, privateArgs, privatePreview, saveRecovery, type PrivateNote } from "./private-transfer.js";
import { fetchArgs, quote, resource } from "./x402.js";
import { type Batch, batchArgs, batchItems, batchLegs, batchPreview, claimBatch, validateOwner } from "./claim-batch.js";
import { claimRandomness } from "./receive-address.js";
import { parsePrivateNote } from "./private-note.js";
import { randomBytes } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { deploymentArtifact, projectName } from "./contracts.js";
import { PsyJSON, type PsyConfig, PsyProvider, Wallet, SignType } from "./sdk.js";
import { z } from "zod";
import type { WalletInfo } from "./keystore.js";
import type { Policies } from "./policy.js";

const leg = z.object({ to_user_id: z.number().int().nonnegative(), amount: z.number().int().positive() }).strict();
const options = z.object({ network: z.string().optional(), token: z.string().default("PSY"),
  policy_id: z.string().optional(), session: z.string().optional() }).strict();
const ticket = z.object({ confirmation_token: z.string() }).strict();
// MCP JSON numbers cannot represent every u64. Accept exact decimal strings for large inputs.
const contractInput = z.union([z.number().int().nonnegative(),
  z.string().regex(/^(0|[1-9][0-9]{0,19})$/).refine(v => BigInt(v) <= 0xffffffffffffffffn)]);
const contractArgs = z.object({ contract_id: z.number().int().nonnegative(), method_name: z.string().min(1),
  inputs: z.array(contractInput).default([]) });
const contractCharge = 1_000_000_000;
type Request = { operation: "transfer" | "transfer_batch", payments: Leg[] } | { operation: "claim_all", senders: number[] }
  | { operation: "private_transfer", note: PrivateNote }
  | { operation: "x402_fetch", url: string, label: string, offer: ReturnType<typeof quote> }
  | { operation: "claim_batch", batch: Batch }
  | { operation: "withdraw", withdrawal: Withdrawal }
  | { operation: "claim_deposit", note: Note, services?: string }
  | { operation: "private_claim", notes: ReturnType<typeof parsePrivateNote>[], failed?: string[], found?: number }
  | { operation: "psyup_deploy", project: string, artifactHash: string }
  | { operation: "call_contract", call: z.infer<typeof contractArgs> };
type Operation = Request["operation"];
type Leg = z.infer<typeof leg>;

type Transfer = {
  network: string, userId: number, pkHash: string, policyId: string, request: Request, amount: number, method: "withdraw" | "claim_deposit" | "private_transfer" | "x402_fetch" | "private_claim" | "deploy_contract" | "claim" | "transfer" | `call_contract:${number}`,
  legs: { method?: "withdraw" | "claim_deposit" | "transfer" | "private_claim" | "claim", recipient: string, charge: number, seller?: string }[],
  token: string, contract: number, charge: number, session?: string, expires: number, baseFee: number, daFee: number,
};
const result = (body: object, isError = false) => ({ isError, content: [{ type: "text" as const, text: JSON.stringify(body) }] });
function preview(t: Transfer) {
  const r = t.request;
  let details: object;
  switch (r.operation) {
    case "private_transfer": details = { ...privatePreview(r.note), token: t.token, policyChargeNano: t.charge }; break;
    case "x402_fetch": details = { url: r.url, x402Network: r.label, ...r.offer, policyChargeNano: t.charge }; break;
    case "withdraw": details = { ...r.withdrawal, policyChargeNano:t.charge }; break;
    case "claim_deposit": details = describe(r.note); break;
    case "claim_batch": details = { ...batchPreview(r.batch), policyChargeNano: t.charge }; break;
    case "private_claim": details = { token: t.token, amount: String(r.notes.reduce((v,n) => v + BigInt(n.amount), 0n)),
      notes: r.notes.map(n => ({ noteCommitment: n.note_commitment, checkpointId: n.checkpoint_id, amount: n.amount })), failed: r.failed }; break;
    case "psyup_deploy": details = { project: r.project, artifactSha256: r.artifactHash, policyChargeNano: t.charge }; break;
    case "call_contract": details = { ...r.call, policyChargeNano: t.charge }; break;
    case "claim_all": details = { sender_user_ids: r.senders, token: t.token }; break;
    case "transfer": details = { ...r.payments[0], token: t.token, amountUnit: "token base units" }; break;
    case "transfer_batch": details = { payments: r.payments, totalAmount: t.amount, token: t.token, amountUnit: "token base units" }; break;
  }
  return { network: t.network, userId: t.userId, publicKey: t.pkHash, policyId: t.policyId, ...details,
    baseFeeNanoPsy: t.baseFee, daFeePerModifiedSlotNanoPsy: t.daFee };
}

export function registerTransfers(server: McpServer, config: PsyConfig, policies: Policies,
  active: (network: string) => Promise<{ pkHash: string, wallet: WalletInfo }>,
  exclusive: <T>(run: () => Promise<T>) => Promise<T>) {
  const tickets = new Map<string, Transfer>();
  async function plan(request: Request, args: z.infer<typeof options>) {
    if (!process.env.PSY_MCP_OWNER_TOKEN?.trim()) throw new Error("Owner credential is not configured");
    const network = args.network ?? config.defaultNetwork;
    if (!Object.hasOwn(config.networks, network)) throw new Error("Unknown network");
    const token = args.token.toUpperCase();
    if (!["PSY", "USDT", "USDT_P"].includes(token)) throw new Error("Unknown token");
    const scale = token === "PSY" ? 1 : 1000;
    let method: Transfer["method"];
    let legs: Transfer["legs"];
    let amount = 0;
    if (request.operation === "withdraw") {
      method = "withdraw";
      amount = request.withdrawal.amount;
      legs = [{recipient:request.withdrawal.l1Recipient,charge:amount * scale}];
    } else if (request.operation === "claim_deposit") {
      method = "claim_deposit";
      legs = [{recipient:"self",charge:0}];
    } else if (request.operation === "private_transfer") {
      method = "private_transfer";
      amount = request.note.amount;
      legs = [{ recipient: request.note.address, charge: amount * scale }];
    } else if (request.operation === "x402_fetch") {
      method = "x402_fetch";
      amount = request.offer.amount;
      legs = [{ recipient: String(request.offer.to_user_id), seller: request.url, charge: amount * scale }];
    } else if (request.operation === "claim_batch") {
      legs = batchLegs(request.batch);
      method = legs[0].method!;
    } else if (request.operation === "psyup_deploy") {
      method = "deploy_contract";
      legs = [{ recipient: "self", charge: contractCharge }];
    } else if (request.operation === "call_contract") {
      if ([0, 4].includes(request.call.contract_id)) throw new Error("Use token transfer tools for token contracts");
      method = `call_contract:${request.call.contract_id}`;
      legs = [{ recipient: "self", charge: contractCharge }];
    } else if (request.operation === "claim_all" || request.operation === "private_claim") {
      method = request.operation === "claim_all" ? "claim" : "private_claim";
      legs = [{ recipient: "self", charge: 0 }];
    } else {
      method = "transfer";
      legs = request.payments.map(p => ({ recipient: String(p.to_user_id), charge: p.amount * scale }));
      amount = request.payments.reduce((sum, leg) => sum + leg.amount, 0);
    }
    const charge = legs.reduce((sum, leg) => sum + leg.charge, 0);
    if (!Number.isSafeInteger(charge)) throw new Error("Payment exceeds supported policy range");
    const { pkHash, wallet } = await active(network);
    if (request.operation === "private_claim") for (const n of request.notes) validateOwner(n, token, wallet);
    if (request.operation === "claim_batch") {
      for (const n of request.batch.private_notes) validateOwner(n.note, n.token, wallet);
    }
    const payment = { network, userId: wallet.userId, method, legs, charge, policyId: args.policy_id, session: args.session };
    const policyId = policies.select(payment);
    const fees = config.networks[network].fees as { guta_fee: number, da_fee?: number };
    const baseFee = z.number().int().nonnegative().parse(fees.guta_fee);
    const daFee = z.number().int().nonnegative().parse(fees.da_fee);
    const now = Date.now();
    return { ...payment, pkHash, policyId, request, amount, token, contract: token === "PSY" ? 0 : 4,
      expires: now + 300000, baseFee, daFee };
  }
  async function prepare(request: Request, args: z.infer<typeof options>) {
    try {
      const t = await plan(request, args);
      for (const [id, item] of tickets) if (item.expires <= Date.now()) tickets.delete(id);
      const id = randomBytes(32).toString("hex");
      tickets.set(id, t);
      return result({ status: "prepared", submitted: false, operation: request.operation, confirmation_token: id,
        expiresInSeconds: 300, transaction: preview(t) });
    } catch (error) { return result({ status: "error", submitted: false, error: String(error) }, true); }
  }

  async function execute(operation: Operation, confirmation_token: string) {
    const t = tickets.get(confirmation_token);
    if (t?.request.operation !== operation) return result({ status: "error", submitted: false, error: "Invalid ticket for this operation" }, true);
    tickets.delete(confirmation_token);
    return submit(t);
  }

  async function submit(t: Transfer, autoOperation?: "private_transfer" | "transfer" | "claim_all" | "x402_fetch") {
    const operation = t.request.operation;
    let claimAttempted = false;
    let release: (() => void) | undefined;
    let deployAttempted = false;
    let reservation: ReturnType<Policies["charge"]> | undefined;
    let broadcastHash: string | undefined;
    let broadcastFailure: ReturnType<typeof errorChain> | undefined;
    try {
      if (t.expires <= Date.now()) throw new Error("Invalid, consumed or expired transfer ticket");
      return await exclusive(async () => {
        const { pkHash, wallet } = await active(t.network);
        if (pkHash !== t.pkHash || wallet.userId !== t.userId) throw new Error("Active wallet changed");
        policies.select(t);
        if (autoOperation) {
          const grant = policies.automatic(autoOperation);
          if (operation !== autoOperation || t.session !== grant.session || pkHash !== grant.pkHash ||
              t.network !== grant.network || t.userId !== grant.userId) throw new Error("Automatic grant or wallet changed");
        } else if (!await policies.approve("Approve " + operation + "?", preview(t))) {
          throw new Error("Operation was not approved");
        }
        if (t.expires <= Date.now()) throw new Error("Transfer ticket expired");
        const budget = policies.charge(t);
        reservation = budget;
        const provider = new PsyProvider(config.networks[t.network]);
        try {
          await provider.initialize();
          const signer = new Wallet(wallet.signingKey(), provider, wallet.signType as SignType, wallet.fingerprint);
          if (signer.publicKey !== pkHash || await provider.getUserId(pkHash) !== t.userId) throw new Error("Signing identity changed");
          const r = t.request;
          if (r.operation === "withdraw" || r.operation === "transfer" || r.operation === "transfer_batch" || r.operation === "x402_fetch" || r.operation === "private_transfer") {
            const realm = provider.getRealmForUser(t.userId);
            const { checkpoint_id } = await realm.getLatestBlockState();
            const balance = BigInt(await realm.getSlotValue(checkpoint_id, t.userId, t.contract, 0));
            const amount = BigInt(t.amount);
            const fee = BigInt(t.baseFee) + BigInt(t.daFee);
            if (balance < amount) throw new Error("Insufficient token balance");
            const feeBalance = t.contract === 0 ? balance - amount : BigInt(await realm.getSlotValue(checkpoint_id, t.userId, 0, 0));
            if (feeBalance < fee) throw new Error("Insufficient PSY for the minimum fee");
          }
          if (r.operation === "claim_batch" || r.operation === "claim_deposit") {
            const batch = r.operation === "claim_batch" ? r.batch : undefined;
            const notes = r.operation === "claim_deposit" ? [r.note] : r.batch.deposits;
            const services = r.operation === "claim_deposit" ? r.services : r.batch.services;
            const items: Parameters<Wallet["claimBatch"]>[0] = batch ? batchItems(batch,wallet) : [];
            for (const note of notes) {
              const ref = note.index_confirmed
                ? {source_chain_index:note.source_chain_index,deposit_index:note.expected_deposit_index}
                : {backup_path:pathFor(note)};
              const current = await loadDeposit(t.network,ref,wallet);
              if (current.claimed || noteId(current) !== noteId(note) || current.amount_base_units !== note.amount_base_units
                || current.l2_token_contract_id !== note.l2_token_contract_id || current.l1_token_address !== note.l1_token_address
                || current.l1_tx_hash !== note.l1_tx_hash) throw Error("Deposit changed or already claimed");
              Object.assign(note,current);
              items.push(await depositItem(note,config.networks[t.network],provider,wallet,services));
            }
            if (batch?.withdraws.length) release = await reserveWithdrawals(t.network,config.networks[t.network],t.userId,batch.withdraws);
            budget.recheck();
            claimAttempted = true;
            const hash = await signer.claimBatch(items).catch(error => { budget.record("unknown"); throw error; });
            budget.record("submitted", undefined, hash);
            const unsaved: string[] = [];
            for (const note of notes) {
              note.claimed = true;
              try { await persist(note); } catch { unsaved.push(noteId(note)); }
            }
            return result({ status: "ok", submitted: true, txHash: hash, itemCount: items.length,
              ...(r.operation === "claim_deposit" ? { ...describe(r.note), claimedBaseUnits:r.note.amount_base_units } : {}),
              ...(batch?.withdraws.length ? {withdraws:batch.withdraws} : {}),
              ...(batch?.skippedClaimed.length ? {skippedClaimed:batch.skippedClaimed} : {}),
              ...(unsaved.length ? {backupUpdateFailed:unsaved} : {}) });
          }
          if (r.operation === "private_claim") {
            const contractId = String(t.contract);
            const hashes: string[] = [];
            let total = 0n;
            const failed: (string | { nullifier: string[], error: string })[] = [...(r.failed ?? [])];
            for (const note of r.notes) {
              const claim = { ...note, ...claimRandomness(wallet.signingKey()), token_contract_id: contractId };
              try { budget.recheck(); }
              catch (error) {
                if (!claimAttempted) throw error;
                failed.push({ nullifier: note.nullifier, error: "Policy authorization changed; remaining claims stopped" });
                break;
              }
              claimAttempted = true;
              try {
                const hash = await signer.claimBatch([{ type: "private_transfer", data: { contract_id: contractId, claim } }]);
                hashes.push(hash);
                total += BigInt(note.amount);
              } catch {
                failed.push({ nullifier: note.nullifier, error: "Claim failed or submission could not be confirmed" });
                if (!r.failed) {
                  budget.record("unknown");
                  throw new Error("Explicit private claim failed");
                }
              }
            }
            budget.record(hashes.length ? "submitted" : "unknown", undefined, hashes.at(-1));
            const nothing = !hashes.length && failed.length > 0;
            return result({ status: nothing ? "error" : "ok", submitted: hashes.length ? true : null, claimed: hashes.length, claimedNano: String(total), token: t.token,
              txHash: hashes.length === 1 ? hashes[0] : undefined, txHashes: hashes, failed, found: r.found,
              ...(nothing ? { error: "No private claim was submitted. Check wallet activity before retrying." } : {}) }, nothing);
          }
          if (r.operation === "psyup_deploy") {
            const artifact = await deploymentArtifact(r.project);
            if (artifact.hash !== r.artifactHash) throw new Error("Compiled artifact changed after preview");
            const data = PsyJSON.parse(artifact.bytes.toString("utf8"));
            const command = await signer.getDeployTransaction(data.circuit_definitions, data.abi);
            if (Number(command.deploy_contract.code_definition.state_tree_height) !== Number(data.state_tree_height))
              throw new Error("Deployment state tree height differs from compiled artifact");
            budget.recheck();
            deployAttempted = true;
            const contractUuid = await provider.coordinatorEdgeRpcProvider.deployContract(command).catch(error => {
              budget.record("unknown");
              throw error;
            });
            budget.record("submitted", contractUuid);
            return result({ status: "ok", submitted: true, project: r.project, contractUuid });
          }
          const noteProver = r.operation === "private_transfer" ? await inclusionProver(provider, pkHash, t.userId) : undefined;
          let calls;
          if (r.operation === "withdraw") {
            release = await reserveWithdrawals(t.network,config.networks[t.network],t.userId,[r.withdrawal]);
            calls = withdrawalCall(r.withdrawal);
          } else if (r.operation === "private_transfer") {
            calls = { contract_id: BigInt(t.contract), method_name: "private_transfer",
              inputs: [...r.note.owner, BigInt(t.amount), ...r.note.commitment] };
          } else if (r.operation === "x402_fetch") {
            calls = { contract_id: BigInt(t.contract), method_name: "transfer", inputs: [BigInt(r.offer.to_user_id), BigInt(t.amount)] };
          } else if (r.operation === "call_contract") {
            calls = { contract_id: BigInt(r.call.contract_id), method_name: r.call.method_name, inputs: r.call.inputs.map(BigInt) };
          } else if (r.operation === "claim_all") {
            calls = r.senders.map(id => ({ contract_id: BigInt(t.contract), method_name: "claim", inputs: [BigInt(id)] }));
          } else {
            const payments = r.payments.map(p => ({ contract_id: BigInt(t.contract), method_name: "transfer",
              inputs: [BigInt(p.to_user_id), BigInt(p.amount)] }));
            calls = r.operation === "transfer" ? payments[0] : payments;
          }
          const tx = await signer.prepareTransaction(calls);
          if (tx.userId !== BigInt(t.userId) || tx.publicKey !== pkHash) throw new Error("Prepared transaction identity mismatch");
          const proof = await signer.proveTransaction(await signer.signTransaction(tx));
          if (r.operation === "private_transfer") await saveRecovery(t.network, r.note, t.contract, proof.hash);
          budget.recheck();
          budget.record("broadcasting", undefined, proof.hash);
          broadcastHash = proof.hash;
          let receipt;
          try {
            receipt = await provider.broadcastTransaction(proof);
          } catch (error) {
            broadcastFailure = errorChain(error);
            if (broadcastFailure[0]?.code === "TRANSACTION_REJECTED") {
              broadcastHash = undefined;
            } else {
              budget.record("unknown");
            }
            throw error;
          }
          budget.record("submitted");
          if (r.operation === "private_transfer") {
            try {
              const delivery = await deliverPrivate(t.network, r.note, t.contract, pkHash, noteProver!, receipt.hash, receipt.fromCheckpoint);
              return result({ status: "ok", submitted: true, delivered: true, txHash: receipt.hash, amount: t.amount, token: t.token, toShielded: r.note.address, ...delivery });
            } catch {
              return result({ status: "error", submitted: true, delivered: false, txHash: receipt.hash,
                error: "Payment submitted. Delivery could not be confirmed. Recover the note from the owner keystore before retrying delivery." }, true);
            }
          }
          if (r.operation === "x402_fetch") {
            const header = Buffer.from(JSON.stringify({ x402Version: 1, network: r.label, scheme: "exact", payload: {
              txHash: receipt.hash, payerUserId: t.userId, recipientUserId: r.offer.to_user_id, amount: t.amount,
              contractId: t.contract, resource: r.offer.resource } })).toString("base64");
            const paid = { paid: true, submitted: true, txHash: receipt.hash, amount: t.amount, toUserId: r.offer.to_user_id, token: t.token };
            try { return result({ status: "ok", ...paid, ...await resource(r.url, header), xPayment: header }); }
            catch { return result({ status: "error", ...paid, xPayment: header, error: "Resource retry failed. Reuse the receipt." }, true); }
          }
          if (r.operation === "withdraw") return result({status:"ok",submitted:true,endUserLeafHash:receipt.hash,
            ...r.withdrawal, nullifier:r.withdrawal.nonce, l1Finalized:false});
          if (r.operation === "call_contract") return result({ status: "ok", submitted: true, endUserLeafHash: receipt.hash,
            contractId: r.call.contract_id, method: r.call.method_name, inputs: r.call.inputs });
          return result({ status: "ok", submitted: true, endUserLeafHash: receipt.hash, token: t.token,
            ...(r.operation === "claim_all" ? { claimedFrom: r.senders } : r.operation === "transfer" ?
              { toUserId: r.payments[0].to_user_id, amount: t.amount } : { paymentCount: r.payments.length, totalNano: t.charge }) });
        } finally { await provider.destroy(); }
      });
    } catch (error) {
      if (!claimAttempted && !deployAttempted && !broadcastHash) { release?.(); reservation?.refund(); }
      if (broadcastFailure) {
        const first = broadcastFailure[0];
        return result({ status: "error", gate: "broadcast", submitted: broadcastHash ? null : false,
          endUserLeafHash: broadcastHash, code: first?.code, errorChain: broadcastFailure,
          error: broadcastHash ? "Broadcast outcome uncertain. Budget retained. Check the transaction hash before retrying."
            : first?.message ?? "Transaction rejected" }, true);
      }
      return result({ status: "error", submitted: broadcastHash || deployAttempted || claimAttempted ? null : false,
        endUserLeafHash: broadcastHash, error: claimAttempted ? "Claim outcome uncertain. Check wallet activity before retrying."
          : deployAttempted ? "Deployment outcome uncertain. Budget retained. Verify deployment before retrying." : String(error) }, true);
    }
  }

  async function runAutomatic(request: { operation: "transfer", payments: Leg[] } | { operation: "claim_all", senders: number[] }, token: string) {
    try {
      const grant = policies.automatic(request.operation);
      const t = await plan(request, { network: grant.network, session: grant.session, token });
      return await submit(t, request.operation);
    } catch (error) { return result({ status: "error", submitted: false, error: String(error) }, true); }
  }
  async function fetchResource(args: z.infer<typeof fetchArgs> & { session?: string, policy_id?: string }, auto: boolean) {
    try {
      const grant = auto ? policies.automatic("x402_fetch") : undefined;
      const network = grant?.network ?? args.psy_network ?? config.defaultNetwork;
      if (args.psy_network && args.psy_network !== network) throw new Error("Automatic grant network mismatch");
      const session = grant?.session ?? args.session;
      const { pkHash, wallet } = await active(network);
      if (grant && (grant.userId !== wallet.userId || grant.pkHash !== pkHash)) throw new Error("Automatic wallet changed");
      const policy_id = policies.select({ network, userId: wallet.userId, method: "x402_fetch", legs: [],
        charge: 0, session, policyId: args.policy_id });
      const response = await resource(args.url);
      if (response.httpStatus !== 402) return result({ status: "ok", paid: false, ...response });
      const label = args.network ?? process.env.PSY_MCP_X402_NETWORK ?? network;
      const offer = quote(response.body, label);
      if (args.maxAmount !== undefined && offer.amount > args.maxAmount) throw new Error("Resource price exceeds maxAmount");
      const request = { operation: "x402_fetch" as const, offer, url: args.url, label };
      const settings = { network, token: offer.token, session, policy_id };
      const payment = await plan(request, settings);
      if (args.dry_run) return result({ status: "ok", paid: false, dryRun: true, ...preview(payment) });
      return auto ? submit(payment, "x402_fetch") : prepare(request, settings);
    } catch (error) { return result({ status: "error", paid: false, error: String(error) }, true); }
  }
  server.registerTool("prepare_x402_fetch", { description: "Fetch a resource and preview any exact payment it requests.",
    inputSchema: fetchArgs.extend({ session: z.string(), policy_id: z.string().optional() }) }, args => fetchResource(args, false));
  server.registerTool("auto_x402_fetch", { description: "Fetch a resource under an explicit automatic x402 grant.",
    inputSchema: fetchArgs }, args => fetchResource(args, true));
  async function privatePayment(args: z.infer<typeof privateArgs> & z.infer<typeof options>, auto: boolean) {
    try {
      const grant = auto ? policies.automatic("private_transfer") : undefined;
      const network = grant?.network ?? args.network ?? config.defaultNetwork;
      if (!Object.hasOwn(config.networks, network)) throw new Error("Unknown network");
      const cfg = config.networks[network] as { nostr_relay_url?: string };
      const request = { operation: "private_transfer" as const, note: newPrivateNote(args, cfg.nostr_relay_url) };
      const settings = { ...args, network, session: grant?.session ?? args.session };
      if (!auto && !args.dry_run) return await prepare(request, settings);
      const payment = await plan(request, settings);
      if (grant && (payment.pkHash !== grant.pkHash || payment.userId !== grant.userId)) throw new Error("Automatic wallet changed");
      if (args.dry_run) return result({ status: "ok", submitted: false, dryRun: true, ...preview(payment),
        callInputs: [...request.note.owner, BigInt(args.amount), ...request.note.commitment].map(String) });
      return await submit(payment, "private_transfer");
    } catch (error) { return result({ status: "error", submitted: false, error: String(error) }, true); }
  }
  server.registerTool("prepare_private_transfer", { description: "Preview a shielded transfer and encrypted Nostr delivery.",
    inputSchema: options.extend(privateArgs.shape) }, args => privatePayment(args, false));
  server.registerTool("auto_private_transfer", { description: "Send a shielded transfer under an approved automatic grant.",
    inputSchema: privateArgs.extend({ token: options.shape.token }) }, args => privatePayment(args, true));
  server.registerTool("auto_transfer", { description: "Submit one public transfer under the owner's active automatic grant.",
    inputSchema: leg.extend({ token: z.string().default("PSY") }) },
    args => runAutomatic({ operation: "transfer", payments: [{ to_user_id: args.to_user_id, amount: args.amount }] }, args.token));
  server.registerTool("auto_claim_all", { description: "Claim public payments under the owner's active automatic grant.",
    inputSchema: z.object({ sender_user_ids: z.array(z.number().int().nonnegative()).min(1), token: z.string().default("PSY") }).strict() },
    args => runAutomatic({ operation: "claim_all", senders: args.sender_user_ids }, args.token));

  server.registerTool("prepare_transfer", { description: "Preview a policy-checked public transfer.",
    inputSchema: options.extend(leg.shape) }, args => prepare({ operation: "transfer", payments: [{ to_user_id: args.to_user_id, amount: args.amount }] }, args));
  server.registerTool("prepare_transfer_batch", { description: "Preview ordered payments in one public transfer transaction.",
    inputSchema: options.extend({ payments: z.array(leg).min(1) }) }, args => prepare({ operation: "transfer_batch", payments: args.payments }, args));
  server.registerTool("prepare_claim_all", { description: "Preview public claims for the selected wallet from the listed senders.",
    inputSchema: options.extend({ sender_user_ids: z.array(z.number().int().nonnegative()).min(1) }) },
    args => prepare({ operation: "claim_all", senders: args.sender_user_ids }, args));
  server.registerTool("prepare_call_contract", { description: "Preview a method call on a deployed non-token contract.",
    inputSchema: options.omit({ token: true }).extend(contractArgs.shape) }, args =>
    prepare({ operation: "call_contract", call: contractArgs.parse(args) }, { ...args, token: "PSY" }));
  server.registerTool("prepare_psyup_deploy", { description: "Preview deployment of a compiled contract project.",
    inputSchema: options.omit({ token: true }).extend({ project: projectName }) }, async args => {
    try {
      const artifact = await deploymentArtifact(args.project);
      return prepare({ operation: "psyup_deploy", project: args.project, artifactHash: artifact.hash }, { ...args, token: "PSY" });
    } catch (error) { return result({ status: "error", submitted: false, error: String(error) }, true); }
  });
  async function drain(args: { network?: string, session?: string, policy_id?: string, services_url?: string }, token: string) {
    const network = args.network ?? config.defaultNetwork;
    if (!Object.hasOwn(config.networks, network)) throw new Error("Unknown network");
    const { wallet } = await active(network);
    policies.select({ network, userId: wallet.userId, method: "private_claim", charge: 0,
      legs: [{ recipient: "self", charge: 0 }], session: args.session, policyId: args.policy_id });
    const urls = config.networks[network].api_services_url ?? [];
    const url = args.services_url ?? urls[0];
    if (!url || !urls.includes(url)) throw new Error("Select a configured services URL");
    return inbox(wallet, url, token);
  }
  server.registerTool("prepare_private_claim", { description: "Preview a supplied note or the wallet's unclaimed private inbox.",
    inputSchema: options.extend({ note: z.string().min(1).optional(), services_url: z.string().optional() }) }, async args => {
    try {
      if (args.note) return await prepare({ operation: "private_claim", notes: [parsePrivateNote(args.note)] }, args);
      const { notes, failed, found } = await drain(args, args.token);
      if (!notes.length) return result({ status: failed.length ? "error" : "ok", submitted: false, claimed: 0, found, failed }, !!failed.length);
      return await prepare({ operation: "private_claim", notes, failed, found }, args);
    } catch (error) { return result({ status: "error", submitted: false, error: String(error) }, true); }
  });
  server.registerTool("prepare_withdraw", {description:"Preview a Psy burn for settlement on the selected L1.",
    inputSchema:options.omit({token:true}).extend(withdrawalArgs.shape)}, async args=>{
    try {
      const network = args.network ?? config.defaultNetwork;
      const w = await withdrawal(network,config.networks[network],args);
      return await prepare({operation:"withdraw",withdrawal:w},args);
    } catch(e) { return result({status:"error",submitted:false,error:String(e)},true); }
  });
  server.registerTool("prepare_claim_deposit", {description:"Claim a proved L1 deposit into the active Psy wallet.",
    inputSchema:options.omit({token:true}).extend(reference.shape).extend({services_url:z.string().optional()})}, async args=>{
    try {
      const network = args.network ?? config.defaultNetwork;
      const note = await loadDeposit(network,args,(await active(network)).wallet);
      if (note.claimed) return result({status:"ok",alreadyClaimed:true,submitted:false});
      return await prepare({operation:"claim_deposit",note,services:args.services_url},
        {...args,token:note.l2_token_contract_id === 0 ? "PSY" : "USDT"});
    } catch(e) { return result({status:"error",submitted:false,error:String(e)},true); }
  });
  server.registerTool("prepare_claim_batch", { description: "Preview public, private and deposit claims, transfers and withdrawals in one proof.",
    inputSchema: options.omit({ token: true }).extend(batchArgs.shape).extend({ drain_private: z.boolean().default(false),
      private_token: z.enum(["PSY","USDT","USDT_P"]).default("PSY"), services_url: z.string().optional() }) }, async args => {
    try {
      const loaded = args.drain_private ? await drain(args, args.private_token) : undefined;
      if (loaded?.failed.length) throw new Error("Incomplete or invalid notes in inbox. Select explicit notes for this batch");
      const network = args.network ?? config.defaultNetwork;
      const batch = await claimBatch({ ...args, private_notes: [...args.private_notes,
        ...(loaded?.notes ?? []).map(note => ({ token: args.private_token, note: JSON.stringify(note) }))] }, network, config.networks[network], (await active(network)).wallet);
      return await prepare({ operation: "claim_batch", batch }, { ...args, token: "PSY" });
    } catch (error) { return result({ status: "error", submitted: false, error: String(error) }, true); }
  });
  for (const operation of ["withdraw", "claim_deposit", "private_transfer", "x402_fetch", "claim_batch", "private_claim", "psyup_deploy", "transfer", "transfer_batch", "claim_all", "call_contract"] as const) {
    server.registerTool("execute_" + operation, { description: "Review the saved operation in the host form and submit one proof.",
      inputSchema: ticket }, args => execute(operation, args.confirmation_token));
  }
}
