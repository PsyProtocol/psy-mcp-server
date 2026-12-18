import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("Rust policies and legacy SQLite counters survive migration and subsequent external updates", async () => {
  const dir = await mkdtemp(join(tmpdir(),"psy-shared-policy-"));
  process.env.PSY_MCP_KEYSTORE_DIR = dir;
  const day = Math.floor(Date.now()/86400000), month = Math.floor(day/30);
  const rust = { agent_id:"agent", bound_network:"localhost", bound_user_id:42, limits:{
    per_transaction:100,per_day:500,per_month:null,total_budget:900 },
    allowed_recipients:[],allowed_methods:["transfer"],active:false,spent_today:2,spent_this_month:4,spent_total:8,
    last_day:day,last_month:month };
  const legacy = { agent_id:"legacy", network:"localhost",userId:43,perTransaction:10,perDay:50,perMonth:null,totalBudget:90,
    allowed_recipients:null,allowed_methods:["claim"],active:true,spentToday:1,spentThisMonth:3,spentTotal:9,day,month };
  try {
    const path = join(dir,"policies.json");
    await writeFile(path,JSON.stringify({ existing:rust }));
    const db = new DatabaseSync(join(dir,"policies-ts.sqlite"));
    db.exec("CREATE TABLE policies(id TEXT PRIMARY KEY,data TEXT NOT NULL)");
    const add = db.prepare("INSERT INTO policies VALUES(?,?)");
    add.run("existing",JSON.stringify(legacy));
    add.run("old",JSON.stringify(legacy));
    db.close();
    const { policyIds,get,change } = await import("../dist/policy-store.js");
    assert.deepEqual(policyIds(),["existing","old"]);
    assert.equal(get("old").spentTotal,9);
    assert.equal(get("existing").active,false);
    const file = JSON.parse(await readFile(path,"utf8"));
    file.existing.spent_total = 44;
    await writeFile(path,JSON.stringify(file));
    change("existing",p => {p.active = true;});
    const updated = JSON.parse(await readFile(path,"utf8"));
    assert.equal(updated.existing.spent_total,44);
    assert.equal(updated.old.bound_user_id,43);
    delete updated.old;
    await writeFile(path,JSON.stringify(updated));
    assert.deepEqual(policyIds(),["existing"]);
    await writeFile(path,"broken");
    assert.throws(() => change("existing",p => {p.active=false;}));
    assert.equal(await readFile(path,"utf8"),"broken");
  } finally { delete process.env.PSY_MCP_KEYSTORE_DIR; await rm(dir,{recursive:true,force:true}); }
});
