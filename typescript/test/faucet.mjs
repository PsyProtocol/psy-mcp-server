import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

test("faucet binds the configured endpoint and wallet to a single confirmed POST", async () => {
  const dir = await mkdtemp(join(tmpdir(), "psy-faucet-"));
  const client = new Client({ name: "faucet-test", version: "1" }, { capabilities: { elicitation: { form: {} } } });
  let accept = true;
  let form;
  client.setRequestHandler(ElicitRequestSchema, async r => {
    form = r.params.message;
    return accept ? { action: "accept", content: { approve: true } } : { action: "decline" };
  });
  try {
    const config = JSON.parse(await readFile("../config.json"));
    const url = "https://faucet.fixture.invalid/grant";
    config.defaultNetwork = "testnet";
    config.networks.testnet.faucet_rpc_url = ["", url, "https://faucet-stg.psy-protocol.xyz/"];
    await writeFile(join(dir, "config.json"), JSON.stringify(config));
    const log = join(dir, "calls.jsonl");
    await writeFile(log, "");
    await writeFile(join(dir, "fixture.mjs"), `
      import { appendFile } from "node:fs/promises";
      let sent = 0;
      globalThis.fetch = async (url, opts) => {
        const body = JSON.parse(opts.body);
        if (body.method === "psy_get_psy_faucet_config") return Response.json({jsonrpc:"2.0",id:1,result:{enabled:true,turnstile_required:sent >= 3}});
        if (body.method !== "psy_claim_faucet") return Response.json({ jsonrpc:"2.0", id:body.id, result:[42] });
        await appendFile(${JSON.stringify(log)}, JSON.stringify({url:String(url),method:opts.method,body})+"\\n");
        if (++sent === 2) return Response.json({jsonrpc:"2.0",id:1,error:{code:-1,message:"rate limited"}});
        if (sent === 3) throw Error("Response lost");
        return Response.json({jsonrpc:"2.0",id:1,result:{operator_user_id:8,amount:90,tx_hash:"fixture-hash",already_submitted:true}});
      };
    `);
    await client.connect(new StdioClientTransport({ command: process.execPath,
      args: ["--import", new URL("./fixtures/prover.mjs", import.meta.url).href, "--import", join(dir, "fixture.mjs"), "dist/server.js", "--config", join(dir, "config.json")],
      env: { PSY_MCP_KEYSTORE_DIR: dir, PSY_MCP_OWNER_TOKEN: "fixture", PSY_MCP_WALLET_KEY: "01".repeat(32) } }));
    const call = async (name, args) => JSON.parse((await client.callTool({ name, arguments: args })).content[0].text);
    const prepare = async () => {
      const p = await call("prepare_claim_faucet", {});
      assert.equal(p.transaction.userId, 42);
      assert.equal(p.transaction.faucet_url, url);
      return { confirmation_token: p.confirmation_token };
    };
    assert.equal((await call("prepare_claim_faucet", {})).gate, "wallet");
    const load = await call("prepare_create_wallet", { mode: "load", private_key_env: "PSY_MCP_WALLET_KEY" });
    const loaded = await call("execute_create_wallet", { confirmation_token: load.confirmation_token });
    assert.equal(loaded.status, "ok", loaded.error);
    assert.equal((await call("prepare_claim_faucet", { faucet_url: "https://other.invalid" })).gate, "url");
    const denied = await prepare();
    accept = false;
    assert.equal((await call("execute_claim_faucet", denied)).gate, "confirmation");
    accept = true;
    assert.equal((await call("execute_claim_faucet", denied)).submitted, false);
    const ticket = await prepare();
    assert.equal(await readFile(log, "utf8"), "");
    const grant = await call("execute_claim_faucet", ticket);
    assert.ok(form.includes(url) && form.includes(loaded.publicKey));
    assert.deepEqual([grant.recipientUserId,grant.operatorUserId,grant.amount,grant.txHash,grant.alreadySubmitted],
      [42,8,90,"fixture-hash",true]);
    assert.equal((await call("execute_claim_faucet", ticket)).submitted, false);
    assert.deepEqual(JSON.parse(await readFile(log, "utf8")), {url,method:"POST",body:{jsonrpc:"2.0",id:1,method:"psy_claim_faucet",params:[{recipient_user_id:42}]}});
    assert.equal((await call("execute_claim_faucet", await prepare())).gate, "faucet");
    assert.equal((await call("execute_claim_faucet", await prepare())).submitted, null);
    assert.equal((await call("prepare_claim_faucet", {})).gate, "verification");
    const gated = await call("prepare_claim_faucet", { faucet_url: "https://faucet-stg.psy-protocol.xyz/" });
    assert.equal(gated.status, "verification_required");
    assert.equal(gated.verificationUrl, "https://account.psy.xyz/#/mcp/faucet?user_id=42");
    assert.equal(gated.submitted, false);
    assert.equal(gated.confirmation_token, undefined);
    assert.equal((await readFile(log, "utf8")).trim().split("\n").length, 3);
    assert.equal((await call("describe_policy", { policy_id: loaded.policyId })).policy.spentTotal, 0);
  } finally { await client.close(); await rm(dir, { recursive: true, force: true }); }
});
