import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

test("loading a wallet that already has a policy keeps it and creates none", async () => {
  const dir = await mkdtemp(join(tmpdir(), "psy-wallet-load-"));
  const client = new Client({ name: "wallet-load-test", version: "1" }, { capabilities: { elicitation: { form: {} } } });
  const forms = [];
  client.setRequestHandler(ElicitRequestSchema, async request => {
    forms.push(request.params.message);
    return { action: "accept", content: { approve: true } };
  });
  try {
    await writeFile(join(dir, "fixture.mjs"), `
      globalThis.fetch = async (url, o) => {
        const request = JSON.parse(o.body);
        return Response.json({jsonrpc:"2.0",id:request.id,result:[42]});
      };
    `);
    await client.connect(new StdioClientTransport({ command: process.execPath,
      args: ["--import", new URL("./fixtures/prover.mjs", import.meta.url).href, "--import", join(dir, "fixture.mjs"), "dist/server.js"],
      env: { PSY_MCP_KEYSTORE_DIR: dir, PSY_MCP_OWNER_TOKEN: "fixture", PSY_MCP_WALLET_KEY: "01".repeat(32) } }));
    const call = async (name, args) => JSON.parse((await client.callTool({ name, arguments: args })).content[0].text);
    const stored = async () => JSON.parse(await readFile(join(dir, "policies.json"), "utf8"));
    const source = { mode: "load", private_key_env: "PSY_MCP_WALLET_KEY" };
    async function load(limits) {
      const preview = await call("prepare_create_wallet", { ...source, ...limits });
      assert.equal(preview.status, "prepared", JSON.stringify(preview));
      assert.match(preview.transaction.existingPolicy, /already bound to this wallet is kept/);
      const loaded = await call("execute_create_wallet", { confirmation_token: preview.confirmation_token });
      assert.equal(loaded.status, "ok", JSON.stringify(loaded));
      assert.match(forms.at(-1), /already bound to this wallet is kept/);
      return loaded;
    }

    const first = await load({ perDay: 250, perTransaction: 40, totalBudget: 600, allowed_recipients: ["7"] });
    assert.equal(first.policyReused, false);
    assert.equal(first.allowedRecipientCount, 1);
    const id = { policy_id: first.policyId };
    const session = (await call("issue_session", id)).token;
    const paid = await call("prepare_transfer", { to_user_id: 7, amount: 30, session });
    assert.equal(paid.status, "prepared", JSON.stringify(paid));

    // A second load asks for wider limits and no recipient list. None of it applies.
    const again = await load({ perDay: 5000, perTransaction: 4000 });
    assert.equal(again.policyReused, true);
    assert.equal(again.policyId, first.policyId);
    assert.equal(again.policyIds, undefined);
    assert.equal(again.allowedRecipientCount, 1);
    assert.deepEqual(Object.keys(await stored()), [first.policyId]);
    const kept = (await call("describe_policy", id)).policy;
    assert.deepEqual([kept.perDay, kept.perTransaction, kept.totalBudget, kept.allowedRecipientCount], [250, 40, 600, 1]);
    assert.equal((await call("prepare_transfer", { to_user_id: 8, amount: 30, session })).status, "error");
    assert.equal((await call("prepare_transfer", { to_user_id: 7, amount: 41, session })).status, "error");

    // The other server, or an earlier version, may have left several policies on one wallet.
    const rows = await stored();
    rows.second = { ...rows[first.policyId], agent_id: "other" };
    rows.elsewhere = { ...rows[first.policyId], bound_user_id: 43 };
    await writeFile(join(dir, "policies.json"), JSON.stringify(rows));
    const several = await load({ perDay: 5000 });
    assert.equal(several.policyReused, true);
    assert.equal(several.policyId, undefined);
    assert.deepEqual(several.policyIds, [first.policyId, "second"].sort());
    assert.deepEqual(Object.keys(await stored()).sort(), [first.policyId, "second", "elsewhere"].sort());

    const generate = await call("prepare_create_wallet", { mode: "generate" });
    assert.equal(generate.transaction.existingPolicy, undefined);
  } finally {
    await client.close();
    await rm(dir, { recursive: true, force: true });
  }
});
