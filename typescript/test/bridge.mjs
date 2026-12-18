import assert from "node:assert/strict";
import { test, after } from "node:test";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keccak256, toHex, parseTransaction } from "viem";
import { generatePrivateKey } from "viem/accounts";

const dir = await mkdtemp(join(tmpdir(),"psy-bridge-"));
after(() => rm(dir,{recursive:true,force:true}));
process.env.PSY_MCP_KEYSTORE_DIR = dir;
process.env.PSY_MCP_L1_KEY = generatePrivateKey();
process.env.PSY_MCP_OWNER_TOKEN = "fixture";
const { L1, withdrawalCall, reserveWithdrawals, withdrawal, calldata, word, l1Account, depositIndex } = await import("../dist/bridge-l1.js");
const { persist, loadDeposit, newDeposit, noteId, proofFor, depositLeaf } = await import("../dist/bridge-note.js");
const { registerBridge } = await import("../dist/bridge.js");
const { batchPreview, batchLegs } = await import("../dist/claim-batch.js");
const addr = n => "0x"+String(n).repeat(40);
const chain = {chain_index:2,chain_id:97,rpc_url:"https://rpc.invalid",contracts:{Bridge:addr(1),Router:addr(2),ERC20Gateway:addr(3)},
  tokens:[{symbol:"USDT",l1_address:addr(4),decimals:6}]};
const cfg = {l1_config_url:"https://cfg.invalid",nostr_relay_url:"wss://relay.invalid",api_services_url:["https://services.invalid"]};
const wallet = {userId:42,receive:{shieldedAddressHex:[1,2,3,4].map(n=>String(n).padStart(16,"0")).join(":")}};
const client = new L1({...chain,chain_id:97n});
const mock = (t,rpc) => t.mock.method(globalThis,"fetch",async (url,opts)=>{
  if (String(url) === "https://cfg.invalid/") return Response.json({l1_chains:[chain]});
  const {method,params} = JSON.parse(opts.body);
  return Response.json({jsonrpc:"2.0",id:1,result:await rpc(method,params)});
});

test("withdraw uses destination index, raw nonce and 33 BE words; reserve and release",async t=>{
  const nonce = "0x"+word(7);
  let used = 0;
  mock(t,(method,params)=>{
    if(method==="eth_chainId") return "0x61";
    assert.equal(params[0].data,calldata("claimedNullifiers(bytes32)",nonce));
    return "0x"+word(used);
  });
  const w = await withdrawal("test",cfg,{token:"USDT",dest_chain_index:2,l1_recipient:addr(5),amount:6,nonce});
  const {inputs} = withdrawalCall(w);
  assert.equal(inputs.length,33);
  assert.deepEqual([0,8,16,24,32].map(i=>inputs[i]),[2n,0x44444444n,6n,0x55555555n,7n]);
  const reserve = ()=>reserveWithdrawals("test",cfg,42,[w]);
  const release = await reserve();
  await assert.rejects(reserve(),/reserved/);
  release();
  used = 1;
  await assert.rejects(reserve(),/claimed/);
  used = 0;
  (await reserve())();
});

test("deposit backup round trip, claim guards and mixed policy charges",async t=>{
  const n = newDeposit("test",wallet,client,"USDT",6,9);
  const pending = await persist(n);
  assert.equal((await stat(pending)).mode & 0o777,0o600);
  n.index_confirmed = true;
  await persist(n);
  assert.deepEqual(await loadDeposit("test",{backup_path:pending},wallet),n);
  await assert.rejects(loadDeposit("test",{backup_path:pending,source_chain_index:0},wallet),/match/);
  const b = {public_claims:[],private_notes:[],transfers:[],deposits:[n],withdraws:[{token:"USDT",amount:6,l1Recipient:addr(5)}],skippedClaimed:[]};
  assert.deepEqual(batchLegs(b).map(x=>x.charge),[0,6000]);
  assert.doesNotMatch(JSON.stringify(batchPreview(b)),/secret/);
  t.mock.method(client,"call",async()=>10n);
  t.mock.method(globalThis,"fetch",async()=>Response.json({data:{found:true,deposit_index:9,leaf_hash:word(0)}}));
  await assert.rejects(proofFor(n,cfg,{},client),/leaf/);
  assert.equal(depositLeaf(n).length,4);
  await persist({...n,claimed:true});
  await assert.rejects(persist(n),/Conflicting/);
});

test("deposit ticket is single-use and persists the signed hash before uncertain broadcast",async t=>{
  const handlers = {};
  const server = {registerTool(name,{inputSchema},fn){handlers[name]=async args=>JSON.parse((await fn(inputSchema.parse(args))).content[0].text)}};
  const budget = {record(){},recheck(){},refund(){}};
  registerBridge(server,{defaultNetwork:"test",networks:{test:cfg}},
    {select:()=>"fixture",approve:async()=>true,charge:()=>budget},async()=>({pkHash:"pk",wallet}),fn=>fn());
  let sent = 0, backup;
  mock(t,async(method,params)=>{
    switch(method){
      case "eth_chainId":return "0x61";
      case "eth_call":return "0x"+word(100);
      case "eth_getTransactionCount":return "0x1";
      case "eth_estimateGas":return "0x10000";
      case "eth_feeHistory":return {baseFeePerGas:["0x1","0x2"],reward:[["0x1"]]};
      case "eth_sendRawTransaction":{
        sent++;
        const tx = parseTransaction(params[0]);
        assert.equal(tx.to,addr(2));
        assert.equal(tx.data.slice(0,10),"0x7dcc9f07");
        backup = join(dir,"networks","test","deposits","2","pending-"+tx.data.slice(-64)+".json");
        const note = await loadDeposit("test",{backup_path:backup},wallet);
        assert.equal(note.l1_tx_hash,keccak256(params[0]));
        throw Error("connection lost");
      }
      default:throw Error(method);
    }
  });
  const p = await handlers.prepare_deposit({source_chain_index:2,amount_base_units:10});
  assert.equal(p.status,"prepared",JSON.stringify(p));
  assert.equal(sent,0);
  const run = ()=>handlers.execute_deposit({confirmation_token:p.confirmation_token});
  const result = await run();
  assert.equal(result.submitted,null,JSON.stringify(result));
  assert.match(result.error,/connection lost/);
  assert.equal(result.backupPath,backup);
  assert.equal((await run()).status,"error");
  assert.equal(sent,1);
});

test("DepositRecorded must match bridge and commitment exactly once",()=>{
  const topic = keccak256(toHex("DepositRecorded(uint32,bytes32,address,bytes32,uint256,uint8,bytes32,bytes32)"));
  const log = {address:addr(1),topics:[topic,"0x"+word(77),"0x"+word(0)],data:"0x"+word(0).repeat(4)+word(42)+word(0)};
  assert.equal(depositIndex([log],addr(1),word(42)),77);
  assert.throws(()=>depositIndex([log,log],addr(1),word(42)));
  assert.throws(()=>depositIndex([log],addr(1),word(11)));
});
