import assert from "node:assert/strict";
import { test } from "node:test";
import { access, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

test("wallet policies persist across clients and sessions require host approval", async () => {
  const dir = await mkdtemp(join(tmpdir(), "psy-policy-test-"));
  const clients = [];
  let accept = true;
  let prompts = 0;
  async function start() {
    const client = new Client({ name: "policy-test", version: "1" }, { capabilities: { elicitation: { form: {} } } });
    clients.push(client);
    client.setRequestHandler(ElicitRequestSchema, async () => {
      prompts++;
      return accept ? { action: "accept", content: { approve: true } } : { action: "decline" };
    });
    await client.connect(new StdioClientTransport({ command: process.execPath,
      args: ["--import", new URL("./fixtures/prover.mjs", import.meta.url).href, "--import", join(dir, "fixture.mjs"), "dist/server.js"],
      env: { PSY_MCP_KEYSTORE_DIR: dir, PSY_MCP_OWNER_TOKEN: "fixture", PSY_MCP_X402_ALLOW_PRIVATE: "1", PSY_MCP_WALLET_KEY: "01".repeat(32) } }));
    return async (name, args) => {
      const r = await client.callTool({ name, arguments: args });
      return JSON.parse(r.content[0].text);
    };
  }
  try {
    const walletModule = new URL("../dist/sdk.js", import.meta.url).href;
    await writeFile(join(dir, "fixture.mjs"), `
      import { readFile, writeFile, access } from "node:fs/promises";
      import { Wallet, PsyProvider } from ${JSON.stringify(walletModule)};
      import http from "node:http";
      import { Readable } from "node:stream";
      import { EventEmitter } from "node:events";
      http.get = (url, opts, cb) => {
        if (url.href !== "http://127.0.0.1/item") throw Error("Unexpected URL");
        const receipt = opts.headers["X-PAYMENT"];
        const data = receipt ? "unlocked" : JSON.stringify({accepts:[{scheme:"exact",network:"localhost",
          maxAmountRequired:"9",asset:"PSY",payTo:"Psy-00000007"}]});
        const res = Readable.from([data]);
        res.statusCode = receipt ? 200 : 402;
        res.headers = {};
        cb(res);
        return new EventEmitter();
      };
      globalThis.fetch = async (url, o) => {
        if (String(url).includes("/api/v1/get/user/notes")) {
          const items = JSON.parse(await readFile(${JSON.stringify(join(dir,"inbox.json"))},"utf8"));
          return Response.json({success:true,data:{items}});
        }
        if (String(url).includes("/api/v1/get/user/activity")) return Response.json({success:true,data:{items:[{
          kind:"public_transfer", sender_user_id:7, recipient_user_id:42, amount:"9", contract_id:0, checkpoint_id:40, tx_hash:"row-hash"}]}});
        const request = JSON.parse(o.body);
        return Response.json({jsonrpc:"2.0",id:request.id,result:request.method.toLowerCase().includes("checkpoint") ? 42 : [42]});
      };
      const originalServices = PsyProvider.prototype.getWalletServices;
      let registrations = 0;
      PsyProvider.prototype.getWalletServices = async function() {
        const services = await originalServices.call(this);
        services.prover.registerUser = async privateKey => {
          registrations++;
          if (registrations > 1) throw Error("duplicate registration");
          let queries = 0;
          this.getUserId = async () => {
            if (++queries === 1) throw Object.assign(Error("Pending"), {code:"USER_NOT_REGISTERED"});
            return 43;
          };
          throw Object.assign(Error("Lost response " + privateKey), {code:"NETWORK_ERROR"});
        };
        return services;
      };
      PsyProvider.prototype.getRealmForUser = () => ({
        getLatestBlockState: async () => ({ checkpoint_id: 1 }), getSlotValue: async () => 10000000000n
      });
      Wallet.prototype.claimBatch = async items => {
        const [item] = items;
        if (item.type === "public") {
          if (items.length !== 2 || item.data.method_name !== "claim" || items[1].data.method_name !== "transfer" ||
              items[1].data.inputs.join() !== "7,9") throw Error("Invalid mixed batch");
          return "batch-hash";
        }
        const { claim, contract_id } = item.data;
        if (item.type !== "private_transfer" || contract_id !== "4" || claim.token_contract_id !== "4" ||
            !claim.random0 || !claim.random1 || claim.amount !== "18446744069414584320") throw Error("Unexpected private claim");
        return "fixture-private-claim";
      };
      PsyProvider.prototype.getProver = async () => ({ runWasmServerCall: async () => { throw Error("Fixture proving service unavailable"); } });
      Wallet.prototype.prepareTransaction = async function(call) {
        if (call.method_name === "private_transfer") {
          if (call.inputs.length !== 9 || call.inputs[4] !== 5n) throw Error("Invalid note call");
          return {publicKey:this.publicKey,userId:42n,hash:"fixture-shielded"};
        }
        if (call.method_name === "set_value") {
          if (call.contract_id !== 17n || call.inputs.join() !== "18446744069414584320,3") throw Error("Unexpected contract call");
          return {publicKey: this.publicKey, userId: 42n, hash: "fixture-contract"};
        }
        if (Array.isArray(call) && call[0].method_name === "claim") {
          if (call.length !== 2 || call.some(c => c.contract_id !== 4n || c.method_name !== "claim") ||
              call[0].inputs.join() !== "12" || call[1].inputs.join() !== "13") throw Error("Unexpected claims");
          return {publicKey: this.publicKey, userId: 42n, hash: "fixture-claim"};
        }
        if (Array.isArray(call)) {
          if (call.length !== 2 || call.some(c => c.contract_id !== 0n || c.method_name !== "transfer") ||
            call[0].inputs.join() !== "7,30" || call[1].inputs.join() !== "8,31") throw Error("Unexpected batch calls");
          return {publicKey: this.publicKey, userId: 42n, hash: "fixture-batch"};
        }
        if (call.method_name !== "transfer" || call.contract_id !== 0n || call.inputs[0] !== 7n) throw Error("Unexpected transfer");
        return {publicKey: this.publicKey, userId: 42n, hash: "fixture-" + call.inputs[1]};
      };
      Wallet.prototype.signTransaction = async tx => tx;
      Wallet.prototype.proveTransaction = async tx => {
        if (tx.hash === "fixture-12") {
          await writeFile(${JSON.stringify(join(dir,"proving"))}, "");
          for (let i = 0; i < 200; i++) {
            try { await access(${JSON.stringify(join(dir,"resume-proof"))}); break; }
            catch { await new Promise(resolve => setTimeout(resolve, 10)); }
          }
        }
        if (tx.hash === "fixture-6") throw Error("Proof failed");
        return tx;
      };
      PsyProvider.prototype.broadcastTransaction = async tx => {
        if (tx.hash === "fixture-5") {
          const cause = Object.assign(Error("Socket timeout https://rpc.example/secret?key=abc"), { code:"ETIMEDOUT" });
          const rpc = Object.assign(Error("RPC failure Authorization: Bearer sensitive", { cause }), { code:-32000 });
          throw Object.assign(Error("Response lost", { cause:rpc }), { code:"SUBMISSION_UNKNOWN", recovery:{ body:"private" } });
        }
        if (tx.hash === "fixture-3") throw Object.assign(Error("Invalid nonce"), {code:"TRANSACTION_REJECTED"});
        return {hash: tx.hash,fromCheckpoint:1n};
      };
    `);
    const one = await start();
    const preview = await one("prepare_create_wallet", { mode: "load", private_key_env: "PSY_MCP_WALLET_KEY",
      perDay: 250, perTransaction: 40, totalBudget: 600, allowed_recipients: [] });
    assert.equal(preview.transaction.perDay, 250);
    const loaded = await one("execute_create_wallet", { confirmation_token: preview.confirmation_token });
    assert.equal(loaded.status, "ok", loaded.error);
    const id = { policy_id: loaded.policyId };
    const two = await start();
    let policy = (await two("describe_policy", id)).policy;
    assert.equal(policy.perDay, 250);
    assert.equal(policy.allowedRecipientCount, 0);
    accept = false;
    assert.equal((await one("issue_session", id)).status, "error");
    assert.equal((await two("update_policy", { ...id, perDay: 500 })).status, "error");
    accept = true;
    const { token } = await one("issue_session", { ...id, maxSessionTotal: 100 });
    assert.equal((await one("describe_policy", { session: token })).policy.activeSessions, 1);
    await two("pause_policy", id);
    assert.equal((await one("check_budget", { session: token })).remainingDay, 0);
    accept = false;
    assert.equal((await one("resume_policy", id)).status, "error");
    accept = true;
    await two("resume_policy", id);
    policy = (await two("update_policy", { ...id, perDay: 150 })).policy;
    assert.equal(policy.allowedRecipientCount, 0);
    assert.equal(policy.totalBudget, 600);
    assert.equal((await one("check_budget", { session: token })).remainingDay, 150);
    const payment = { to_user_id: 7, amount: 30, session: token };
    assert.equal((await one("prepare_transfer", payment)).status, "error");
    await two("update_policy", { ...id, allowed_recipients: ["Psy-00000007"] });
    assert.equal((await one("prepare_transfer", { ...payment, amount: 1, token: "USDT" })).status, "error");
    async function prepare(amount) {
      const prepared = await one("prepare_transfer", { ...payment, amount });
      assert.equal(prepared.status, "prepared", JSON.stringify(prepared));
      assert.ok(!JSON.stringify(prepared).includes(token));
      return { confirmation_token: prepared.confirmation_token };
    }
    const refused = await prepare(30);
    accept = false;
    assert.equal((await one("execute_transfer", refused)).submitted, false);
    accept = true;
    assert.equal((await one("execute_transfer", refused)).submitted, false);
    const stale = await prepare(30);
    await two("pause_policy", id);
    assert.equal((await one("execute_transfer", stale)).submitted, false);
    await two("resume_policy", id);
    assert.equal((await one("execute_transfer", await prepare(6))).submitted, false);
    assert.equal((await one("check_budget", { session: token })).spentTotal, 0);
    const sent = await one("execute_transfer", await prepare(30));
    assert.equal(sent.endUserLeafHash, "fixture-30", JSON.stringify(sent));
    assert.equal(sent.submitted, true);
    const unknown = await one("execute_transfer", await prepare(5));
    assert.equal(unknown.submitted, null);
    assert.equal(unknown.endUserLeafHash, "fixture-5");
    assert.equal(unknown.code, "SUBMISSION_UNKNOWN");
    assert.deepEqual(unknown.errorChain, [
      { code:"SUBMISSION_UNKNOWN", message:"Response lost" },
      { code:-32000, message:"RPC failure [redacted]" },
      { code:"ETIMEDOUT", message:"Socket timeout [path]" },
    ]);
    assert.ok(!JSON.stringify(unknown).includes("private"));
    assert.equal((await two("describe_policy", id)).policy.spentTotal, 35);
    const batch = { payments: [{ to_user_id: 7, amount: 30 }, { to_user_id: 8, amount: 31 }], session: token };
    assert.equal((await one("prepare_transfer_batch", batch)).status, "error");
    await two("update_policy", { ...id, allowed_recipients: ["7", "8"] });
    assert.equal((await one("prepare_transfer_batch", { ...batch, payments: [{ to_user_id: 7, amount: 41 }] })).status, "error");
    assert.equal((await one("prepare_transfer_batch", { ...batch, payments: batch.payments.map(p => ({ ...p, amount: 33 })) })).status, "error");
    const preparedBatch = await one("prepare_transfer_batch", batch);
    assert.deepEqual(preparedBatch.transaction.payments, batch.payments);
    const batchTicket = { confirmation_token: preparedBatch.confirmation_token };
    assert.equal((await one("execute_transfer", batchTicket)).status, "error");
    await two("update_policy", { ...id, perDay: 95 });
    assert.equal((await one("execute_transfer_batch", batchTicket)).submitted, false);
    assert.equal((await one("check_budget", { session: token })).spentTotal, 35);
    await two("update_policy", { ...id, perDay: 150 });
    const nextBatch = await one("prepare_transfer_batch", batch);
    const ticket = { confirmation_token: nextBatch.confirmation_token };
    const receipt = await one("execute_transfer_batch", ticket);
    assert.equal(receipt.submitted, true);
    assert.equal(receipt.totalNano, 61);
    assert.equal(receipt.paymentCount, 2);
    assert.equal(receipt.endUserLeafHash, "fixture-batch");
    assert.equal((await one("execute_transfer_batch", ticket)).submitted, false);
    assert.equal((await two("describe_policy", id)).policy.spentTotal, 96);
    const audit = await one("get_spend_log", id);
    assert.equal(audit.totalNanoInThisView, 96);
    assert.equal(audit.notSentCount, 1);
    assert.deepEqual(audit.entries.map(e => [e.recipient, e.amount, e.outcome, e.endUserLeafHash]), [
      ["8", 31, "submitted", "fixture-batch"], ["7", 30, "submitted", "fixture-batch"],
      ["7", 5, "unknown", "fixture-5"], ["7", 30, "submitted", "fixture-30"], ["7", 6, "not_sent", undefined],
    ]);
    const recent = await one("get_spend_log", { ...id, limit: 1 });
    assert.equal(recent.retained, 5);
    assert.equal(recent.totalNanoInThisView, 31);
    assert.equal((await one("get_spend_log", { policy_id: "other" })).count, 0);
    assert.equal((await two("get_spend_log", {})).count, 0);
    const denied = await one("get_blocked", id);
    assert.ok(denied.entries.some(e => e.reason === "Recipient is not allowed" && e.recipient === "8" && e.amount === 31));
    assert.ok(denied.entries.some(e => e.reason === "Session budget exceeded"));
    assert.ok(!JSON.stringify(denied).includes(token));
    const claims = { ...id, sender_user_ids: [12, 13], token: "USDT" };
    await two("update_policy", { ...id, allowed_methods: ["transfer"], allowed_recipients: [] });
    assert.equal((await one("prepare_claim_all", claims)).status, "error");
    await two("update_policy", { ...id, allowed_methods: ["claim"] });
    const cp = await one("prepare_claim_all", claims);
    assert.deepEqual(cp.transaction.sender_user_ids, [12, 13]);
    const ct = { confirmation_token: cp.confirmation_token };
    assert.equal((await one("execute_transfer_batch", ct)).status, "error");
    const claimed = await one("execute_claim_all", ct);
    assert.equal(claimed.endUserLeafHash, "fixture-claim");
    assert.deepEqual(claimed.claimedFrom, [12, 13]);
    assert.equal((await one("execute_claim_all", ct)).submitted, false);
    const claimEntry = (await one("get_spend_log", { ...id, limit: 1 })).entries[0];
    assert.equal(claimEntry.amount, 0);
    assert.equal(claimEntry.method, "claim");
    assert.equal(claimEntry.recipient, "self");
    assert.equal((await two("describe_policy", id)).policy.spentTotal, 96);
    await one("revoke_session", { session: token });
    const receive = await one("get_receive_address", {});
    const owner = receive.shieldedAddressHex.split(":").map(v => BigInt("0x" + v).toString());
    const note = { owner, nullifier: owner, user_tree_root: owner, note_commitment: owner, amount: "18446744069414584320",
      checkpoint_id: 7, note_root_slot: 0, token_contract_id: 4, note_proof_bincode_b64: "AA==" };
    const args = { ...id, token: "USDT", note: JSON.stringify({ noteProofRaw: JSON.stringify(note) }) };
    assert.equal((await one("prepare_private_claim", args)).status, "error");
    await two("update_policy", { ...id, allowed_methods: ["private_claim"] });
    assert.equal((await one("prepare_private_claim", { ...args, token: "PSY" })).status, "error");
    const prepared = await one("prepare_private_claim", args);
    assert.equal(prepared.transaction.amount, note.amount);
    assert.ok(!JSON.stringify(prepared).includes("note_proof_bincode_b64"));
    const privateTicket = { confirmation_token: prepared.confirmation_token };
    const privateReceipt = await one("execute_private_claim", privateTicket);
    assert.equal(privateReceipt.txHash, "fixture-private-claim");
    assert.equal((await one("execute_private_claim", privateTicket)).submitted, false);
    assert.equal((await one("get_spend_log", { ...id, limit: 1 })).entries[0].endUserLeafHash, privateReceipt.txHash);
    const bad = { ...note, amount:"2", nullifier:["1","2","3","4"] };
    await writeFile(join(dir,"inbox.json"),JSON.stringify([bad,note].map((n,i) => ({event_id:String(i),wrapped_note:n}))));
    const drain = await one("prepare_private_claim",{...id,token:"USDT"});
    const drained = await one("execute_private_claim",{confirmation_token:drain.confirmation_token});
    assert.equal(drained.found,2);
    assert.equal(drained.claimed,1);
    assert.equal(drained.claimedNano,note.amount);
    assert.deepEqual(drained.failed[0].nullifier,bad.nullifier);
    assert.equal(drained.status,"ok");
    await writeFile(join(dir,"inbox.json"),JSON.stringify([{event_id:"0",wrapped_note:bad}]));
    const emptyDrain = await one("prepare_private_claim",{...id,token:"USDT"});
    const failedDrain = await clients[0].callTool({name:"execute_private_claim",arguments:{confirmation_token:emptyDrain.confirmation_token}});
    assert.equal(failedDrain.isError,true);
    const nothing = JSON.parse(failedDrain.content[0].text);
    assert.equal(nothing.status,"error",JSON.stringify(nothing));
    assert.equal(nothing.submitted,null);
    assert.equal(nothing.claimed,0);
    assert.deepEqual(nothing.failed[0].nullifier,bad.nullifier);
    assert.equal((await one("get_spend_log",{...id,limit:1})).entries[0].outcome,"unknown");
    const previous = (await one("get_blocked", {})).retained;
    for (let i = 0; i < 101; i++) await one("prepare_transfer", payment);
    const bounded = await one("get_blocked", { limit: 100 });
    assert.equal(bounded.retained, 100);
    assert.equal(bounded.dropped, previous + 1);
    assert.ok(bounded.entries.every(e => e.policyId === "-" && e.reason === "Invalid or expired session"));
    assert.equal((await one("get_spend_log", id)).retained, 9);
    assert.equal((await one("check_budget", { session: token })).status, "error");
    const invoke = { ...id, contract_id: 17, method_name: "set_value", inputs: ["18446744069414584320", 3] };
    assert.equal((await one("prepare_call_contract", invoke)).status, "error");
    await two("update_policy", { ...id, allowed_methods: ["call_contract:17"], perDay: 2000000000,
      perTransaction: 1000000000, totalBudget: null });
    for (const contract_id of [0, 4, 18]) {
      assert.equal((await one("prepare_call_contract", { ...invoke, contract_id })).status, "error");
    }
    const cpCall = await one("prepare_call_contract", invoke);
    assert.equal(cpCall.transaction.policyChargeNano, 1000000000);
    assert.deepEqual(cpCall.transaction.inputs, invoke.inputs);
    const callTicket = { confirmation_token: cpCall.confirmation_token };
    assert.equal((await one("execute_transfer", callTicket)).submitted, false);
    const called = await one("execute_call_contract", callTicket);
    assert.equal(called.endUserLeafHash, "fixture-contract");
    assert.equal(called.method, "set_value");
    assert.equal((await one("execute_call_contract", callTicket)).submitted, false);
    assert.equal((await two("describe_policy", id)).policy.spentTotal, 1000000096);
    await two("update_policy", { ...id, allowed_methods: ["transfer", "claim"], allowed_recipients: ["7"] });
    const auth = { ...id, network: "localhost", user_id: 42, ttl_minutes: 10, maxSessionTotal: 40, operations: ["transfer"] };
    const autoPay = amount => one("auto_transfer", { to_user_id: 7, amount });
    assert.equal((await autoPay(30)).submitted, false);
    assert.equal((await one("authorize_auto_session", { ...auth, user_id: 41 })).status, "error");
    accept = false;
    assert.equal((await one("authorize_auto_session", auth)).status, "error");
    accept = true;
    const grant = await one("authorize_auto_session", auth);
    assert.equal(grant.connected, true);
    assert.equal(grant.maxSessionTotal, 40);
    assert.equal(grant.session, undefined);
    assert.equal((await two("auto_session_status", {})).connected, false);
    const promptCount = prompts;
    assert.equal((await one("auto_claim_all", { sender_user_ids: [12, 13] })).submitted, false);
    assert.equal((await autoPay(30)).submitted, true);
    assert.equal((await autoPay(11)).submitted, false);
    assert.equal((await one("auto_session_status", {})).spent, 30);
    assert.equal(prompts, promptCount);
    await two("pause_policy", id);
    assert.equal((await one("auto_session_status", {})).paused, true);
    assert.equal((await autoPay(1)).submitted, false);
    await two("resume_policy", id);
    await one("authorize_auto_session", { ...auth, operations: ["claim_all"] });
    assert.equal((await autoPay(1)).submitted, false);
    assert.equal((await one("auto_claim_all", { sender_user_ids: [12, 13], token: "USDT" })).submitted, true);
    assert.equal((await one("auto_session_status", {})).spent, 0);
    await one("authorize_auto_session", auth);
    const rejected = await autoPay(3);
    assert.equal(rejected.submitted, false);
    assert.equal(rejected.code, "TRANSACTION_REJECTED");
    assert.equal(rejected.error, "Invalid nonce");
    assert.equal((await one("auto_session_status",{})).spent,0);
    const inFlight = autoPay(12);
    for (let i = 0; i < 100; i++) {
      try { await access(join(dir, "proving")); break; }
      catch { await new Promise(resolve => setTimeout(resolve, 10)); }
    }
    await access(join(dir, "proving"));
    assert.equal((await one("revoke_auto_session", {})).disconnected, true);
    await writeFile(join(dir, "resume-proof"), "");
    assert.equal((await inFlight).submitted, false);
    assert.equal((await one("auto_session_status", {})).connected, false);
    assert.equal((await two("describe_policy", id)).policy.spentTotal, 1000000126);
    const mixed = { ...id, public_claims: [{sender_user_id:2,token:"USDT"}], transfers:[{to_user_id:7,amount:9}] };
    await two("update_policy", { ...id, allowed_methods:["claim"] });
    assert.equal((await one("prepare_claim_batch", mixed)).status, "error");
    await two("update_policy", { ...id, allowed_methods:["claim","transfer","x402_fetch","private_transfer"] });
    const mixedPreview = await one("prepare_claim_batch", mixed);
    assert.equal(mixedPreview.transaction.policyChargeNano,9);
    assert.equal((await one("execute_claim_batch", {confirmation_token:mixedPreview.confirmation_token})).txHash,"batch-hash");
    const session = (await one("issue_session", { ...id, maxSessionTotal:100 })).token;
    const fetchArgs = {session,url:"http://127.0.0.1/item",maxAmount:9};
    assert.equal((await one("prepare_x402_fetch",{...fetchArgs,maxAmount:8})).paid,false);
    const quoted = await one("prepare_x402_fetch",fetchArgs);
    assert.equal(quoted.transaction.to_user_id,7);
    accept = false;
    assert.equal((await one("execute_x402_fetch",{confirmation_token:quoted.confirmation_token})).submitted,false);
    accept = true;
    const retryQuote = await one("prepare_x402_fetch",fetchArgs);
    const paid = await one("execute_x402_fetch",{confirmation_token:retryQuote.confirmation_token});
    assert.equal(paid.body,"unlocked");
    assert.equal(JSON.parse(Buffer.from(paid.xPayment,"base64")).payload.amount,9);
    const receipt402 = contractId => JSON.stringify({x402Version:1,scheme:"exact",network:"localhost",
      payload:{txHash:"row-hash",payerUserId:7,recipientUserId:42,amount:9,contractId}});
    const verify = {x_payment:receipt402(0),expectedAmount:9,expectedAsset:"PSY",settlement_wait_seconds:0};
    // A PSY payment must not settle a USDT price, whichever contract the presenter's header names.
    assert.equal((await one("x402_verify",{...verify,expectedAsset:"USDT"})).gate,"asset");
    assert.equal((await one("x402_verify",{...verify,expectedAsset:4})).gate,"asset");
    assert.equal((await one("x402_verify",{...verify,expectedAsset:"usdt_p",x_payment:receipt402(4)})).gate,"unsettled");
    assert.equal((await one("x402_verify",{...verify,expectedAsset:"DOGE"})).gate,"asset");
    assert.equal((await one("x402_verify",{...verify,expectedAmount:10})).gate,"amount");
    const invalid = async args => {
      const r = await clients[0].callTool({name:"x402_verify",arguments:args});
      assert.equal(r.isError,true,JSON.stringify(args));
      assert.match(r.content[0].text,/validation/i);
    };
    const { expectedAmount, expectedAsset, ...bare } = verify;
    await invalid({...bare,expectedAsset});
    await invalid({...bare,expectedAmount});
    await invalid({...verify,expectedAmount:0});
    await invalid({...verify,expected_amount:9});
    const verified = await one("x402_verify",verify);
    assert.equal(verified.valid,true,JSON.stringify(verified));
    assert.equal(verified.contractId,0);
    assert.equal((await two("x402_verify",{...verify,expectedAsset:0})).gate,"replay");
    await one("authorize_auto_session",{...auth,operations:["x402_fetch"]});
    assert.equal((await one("auto_x402_fetch",{url:fetchArgs.url,maxAmount:9})).paid,true);
    assert.equal((await one("auto_session_status",{})).spent,9);
    const destination = {to_shielded_address:receive.shieldedAddress, recipient_npub:receive.npub, amount:5};
    assert.equal((await one("prepare_private_transfer",{...destination,...id})).status,"error");
    await two("update_policy",{...id,allowed_recipients:[receive.shieldedAddress]});
    const privatePreview = await one("prepare_private_transfer",{...destination,...id});
    assert.equal(privatePreview.transaction.amount,5);
    assert.equal(privatePreview.transaction.noteCommitment.length,4);
    assert.ok(!JSON.stringify(privatePreview).includes("noteSecret"));
    accept = false;
    assert.equal((await one("execute_private_transfer",{confirmation_token:privatePreview.confirmation_token})).submitted,false);
    accept = true;
    await one("authorize_auto_session",{...auth,operations:["private_transfer"]});
    const shielded = await one("auto_private_transfer",destination);
    assert.equal(shielded.submitted,true);
    assert.equal(shielded.delivered,false);
    assert.equal(shielded.txHash,"fixture-shielded");
    assert.equal((await one("auto_session_status",{})).spent,5);
    const folder = join(dir,"networks","localhost","private-notes");
    const [backup] = await readdir(folder);
    const path = join(folder,backup);
    assert.equal((await stat(path)).mode & 0o777,0o600);
    const saved = JSON.parse(await readFile(path,"utf8"));
    assert.equal(saved.tx_hash,shielded.txHash);
    assert.equal(saved.note_secret.length,4);
    assert.equal(saved.delivered,false);
    const changed = await two("update_policy",{...id,per_month_nano:2000000001,total_budget_nano:3000000000});
    assert.equal(changed.policy.perMonth,2000000001);
    const shared = JSON.parse(await readFile(join(dir,"policies.json"),"utf8"));
    assert.equal(shared[id.policy_id].limits.total_budget,3000000000);
    const fp = loaded.fingerprint;
    const keyFile = join(dir,"owner-backup.json");
    const keyData = {kind:"psy-wallet-key-v2",name:"Restored",network:"localhost",private_key:"01".repeat(32),
      sign_type:"custom",fingerprint:fp,public_key:loaded.publicKey,user_id:42};
    await writeFile(keyFile,JSON.stringify(keyData));
    const restore = {mode:"load",key_file:keyFile};
    assert.equal((await one("prepare_create_wallet",{...restore,fingerprint:fp})).status,"error");
    const pendingKey = await one("prepare_create_wallet",restore);
    const restored = await one("execute_create_wallet",{confirmation_token:pendingKey.confirmation_token});
    assert.equal(restored.publicKey,loaded.publicKey);
    assert.equal(restored.name,"Restored");
    const envLoad = await one("prepare_create_wallet",{mode:"load",private_key_env:"PSY_MCP_WALLET_KEY",fingerprint:fp});
    assert.equal((await one("execute_create_wallet",{confirmation_token:envLoad.confirmation_token})).fingerprint,fp);
    const methodsBefore = (await two("describe_policy",id)).policy.allowedMethods;
    assert.deepEqual((await two("update_policy",{...id,perDay:2000000000})).policy.allowedMethods,methodsBefore);
    assert.equal((await one("prepare_claim_all",{...id,sender_user_ids:[12]})).status,"prepared");
    assert.deepEqual((await two("update_policy",{...id,allowed_methods:[]})).policy.allowedMethods,[]);
    assert.match((await one("prepare_claim_all",{...id,sender_user_ids:[12]})).error,/Policy does not allow claim/);
    await Promise.all(clients.splice(0).map(c => c.close()));
    const restarted = await start();
    assert.equal((await restarted("describe_policy", id)).policy.perDay, 2000000000);
    assert.equal((await restarted("get_spend_log", {})).retained, 0);
    assert.equal((await restarted("get_blocked", {})).dropped, 0);
    const generation = await restarted("prepare_create_wallet",{mode:"generate",network:"localhost"});
    const generated = await restarted("execute_create_wallet",{confirmation_token:generation.confirmation_token});
    assert.equal(generated.status,"ok",JSON.stringify(generated));
    assert.equal(generated.userId,43);
    assert.equal(generated.registrationError.code,"NETWORK_ERROR");
    assert.equal(generated.registrationError.message,"Lost response [redacted]");
    assert.equal(generated.keyBackedUp,true);
    assert.ok(generated.policyId);
    assert.equal((await readdir(dir)).filter(f => f.startsWith("wallet-")).length,1);
    assert.equal((await restarted("execute_create_wallet",{confirmation_token:generation.confirmation_token})).status,"error");
  } finally {
    await Promise.all(clients.map(c => c.close()));
    await rm(dir, { recursive: true, force: true });
  }
});
