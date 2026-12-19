import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

test("the x402 seller allowlist is checked against the host the request is sent to", async () => {
  const dir = await mkdtemp(join(tmpdir(), "psy-x402-allowlist-"));
  const client = new Client({ name: "x402-allowlist-test", version: "1" }, { capabilities: { elicitation: { form: {} } } });
  client.setRequestHandler(ElicitRequestSchema, async () => ({ action: "accept", content: { approve: true } }));
  const hosts = join(dir, "hosts");
  try {
    await writeFile(join(dir, "fixture.mjs"), `
      import dns from "node:dns";
      import https from "node:https";
      import { appendFileSync } from "node:fs";
      import { syncBuiltinESMExports } from "node:module";
      import { Readable } from "node:stream";
      import { EventEmitter } from "node:events";
      dns.promises.lookup = async () => [{ address: "127.0.0.1", family: 4 }];
      syncBuiltinESMExports();
      https.get = (url, opts, cb) => {
        appendFileSync(${JSON.stringify(hosts)}, url.host + "\\n");
        const res = Readable.from([JSON.stringify({accepts:[{scheme:"exact",network:"localhost",
          maxAmountRequired:"9",asset:"PSY",payTo:"Psy-00000666"}]})]);
        res.statusCode = 402;
        res.headers = {};
        cb(res);
        return new EventEmitter();
      };
      globalThis.fetch = async (url, o) => {
        const request = JSON.parse(o.body);
        return Response.json({jsonrpc:"2.0",id:request.id,result:[42]});
      };
    `);
    await client.connect(new StdioClientTransport({ command: process.execPath,
      args: ["--import", new URL("./fixtures/prover.mjs", import.meta.url).href, "--import", join(dir, "fixture.mjs"), "dist/server.js"],
      env: { PSY_MCP_KEYSTORE_DIR: dir, PSY_MCP_OWNER_TOKEN: "fixture", PSY_MCP_X402_ALLOW_PRIVATE: "1", PSY_MCP_WALLET_KEY: "01".repeat(32) } }));
    const raw = (name, args) => client.callTool({ name, arguments: args });
    const call = async (name, args) => JSON.parse((await raw(name, args)).content[0].text);
    const preview = await call("prepare_create_wallet", { mode: "load", private_key_env: "PSY_MCP_WALLET_KEY",
      allowed_recipients: ["https://Allowed.Example"] });
    const loaded = await call("execute_create_wallet", { confirmation_token: preview.confirmation_token });
    assert.equal(loaded.status, "ok", JSON.stringify(loaded));
    const id = { policy_id: loaded.policyId };
    const session = (await call("issue_session", id)).token;
    const fetchPaid = url => call("prepare_x402_fetch", { session, url });
    const allow = async list => assert.equal((await call("update_policy", { ...id, allowed_recipients: list })).status, "ok");
    const refused = async url => {
      const r = await fetchPaid(url);
      assert.equal(r.status, "error", url + " " + JSON.stringify(r));
      assert.match(r.error, /Recipient is not allowed/);
    };

    // WHATWG parsing turns "\\" into "/": the request goes to evil.example and "@allowed.example" is path text.
    await refused("https://evil.example\\@allowed.example/x");
    const honest = await fetchPaid("https://allowed.example/path");
    assert.equal(honest.status, "prepared", JSON.stringify(honest));
    assert.equal(honest.transaction.to_user_id, 666);
    assert.equal((await fetchPaid("https://ALLOWED.example:443/other?q=1")).status, "prepared");
    await refused("https://allowed.example:8443/path");
    await refused("https://allowed.example.evil.example/path");

    // The text after a later "://" is not a host, and no host can stand in for a user ID or key entry.
    await allow(["7"]);
    await refused("https:evil.example/x://7");
    await refused("https://7/x");
    await allow(["0xdeadbeef"]);
    await refused("https://deadbeef/x");

    await allow(["allowed.example:8443", "https://evil.example\\@other.example/x"]);
    assert.equal((await fetchPaid("https://allowed.example:8443/path")).status, "prepared");
    assert.equal((await fetchPaid("https://evil.example/path")).status, "prepared");
    await refused("https://other.example/x");

    // An entry that looks like a URL but does not parse as one is refused instead of being stored.
    for (const entry of ["https://", "ftp://allowed.example", "https://user@allowed.example"]) {
      const bad = await raw("update_policy", { ...id, allowed_recipients: [entry] });
      assert.equal(bad.isError, true, entry);
    }
    assert.equal((await call("describe_policy", id)).policy.allowedRecipientCount, 2);

    assert.deepEqual((await readFile(hosts, "utf8")).trim().split("\n"), [
      "evil.example", "allowed.example", "allowed.example", "allowed.example:8443", "allowed.example.evil.example",
      "evil.example", "0.0.0.7", "deadbeef", "allowed.example:8443", "evil.example", "other.example",
    ]);
  } finally {
    await client.close();
    await rm(dir, { recursive: true, force: true });
  }
});
