import { randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { address, asset, calldata, chainIndex, depositIndex, L1, l1Account, nano, tokenName } from "./bridge-l1.js";
import { deliverDeposit, describe, loadDeposit, newDeposit, noteId, pathFor, PendingDeposit, persist, proofFor, reference, shield, type Note } from "./bridge-note.js";
import { diagnostic } from "./diagnostic.js";
import type { WalletInfo } from "./keystore.js";
import { loadChains, type BridgeConfig } from "./l1-config.js";
import type { Policies } from "./policy.js";
import { hexLimbs } from "./private-transfer.js";
import { PsyProvider, type PsyConfig } from "./sdk.js";

const network = z.string().optional();
const auth = { network, policy_id:z.string().optional(), session:z.string().optional() };
const deposit = z.object({ ...auth, source_chain_index:chainIndex.default(0), token:tokenName.default("USDT"),
  amount_base_units:z.number().int().positive() }).strict();
const retry = reference.extend({ ...auth, services_url:z.string().optional() });
type Method = "deposit" | "retry_deposit_delivery";
const result = (data:object, isError = false) => ({ isError, content:[{ type:"text" as const,
  text:JSON.stringify(data, (_, v) => typeof v === "bigint" ? v.toString() : v) }] });
const fail = (e:unknown) => result({status:"error",submitted:false,error:diagnostic(e).message},true);

async function depositPlan(network:string, cfg:BridgeConfig, args:z.infer<typeof deposit>) {
  const owner = l1Account().address;
  const l1 = await L1.connect(network,cfg,args.source_chain_index);
  const t = asset(l1.chain,args.token), amount = args.amount_base_units;
  const router = address(l1.chain.contracts.Router), spender = address(l1.chain.contracts.ERC20Gateway);
  const [balance,allowance] = await Promise.all([l1.call(t.tokenAddress,"balanceOf(address)",owner),
    l1.call(t.tokenAddress,"allowance(address,address)",owner,spender)]);
  if (balance < BigInt(amount)) throw Error("Insufficient L1 token balance");
  return { l1, plan:{ ...t, owner, amountBaseUnits:amount, sourceChainIndex:args.source_chain_index,
    chainId:String(l1.chain.chain_id), router, bridge:address(l1.chain.contracts.Bridge), spender,
    approvalRequired:allowance < BigInt(amount), policyChargeNano:nano(t.token,amount) } };
}

export function registerBridge(server:McpServer, config:PsyConfig, policies:Policies,
  active:(network:string)=>Promise<{pkHash:string,wallet:WalletInfo}>, exclusive:<T>(run:()=>Promise<T>)=>Promise<T>) {
  function settings(name = config.defaultNetwork) {
    if (!Object.hasOwn(config.networks,name)) throw Error("Unknown network");
    return config.networks[name];
  }
  server.registerTool("get_bridge_config",{inputSchema:z.object({network}).strict(),annotations:{readOnlyHint:true}},async a=>{
    try {
      const name = a.network ?? config.defaultNetwork;
      const chains = await loadChains(name,settings(name));
      return result({status:"ok",network:name,chains:chains.map(c=>({chainIndex:c.chain_index,chainId:c.chain_id,
        name:c.name,contracts:c.contracts,tokens:c.tokens}))});
    } catch(e) { return fail(e); }
  });
  server.registerTool("get_l1_balance",{inputSchema:z.object({network,source_chain_index:chainIndex.default(0),
    token:tokenName.default("USDT"),address:z.string().optional()}).strict(),annotations:{readOnlyHint:true}},async a=>{
    try {
      const name = a.network ?? config.defaultNetwork;
      const owner = a.address ? address(a.address) : l1Account().address;
      const l1 = await L1.connect(name,settings(name),a.source_chain_index);
      const token = asset(l1.chain,a.token);
      const balance = await l1.call(token.tokenAddress,"balanceOf(address)",owner);
      return result({status:"ok",network:name,sourceChainIndex:a.source_chain_index,owner,...token,balanceBaseUnits:String(balance)});
    } catch(e) { return fail(e); }
  });

  async function prepare(args:z.infer<typeof deposit>|z.infer<typeof retry>) {
    if (!process.env.PSY_MCP_OWNER_TOKEN?.trim()) throw Error("Owner credential is not configured");
    const name = args.network ?? config.defaultNetwork, cfg = settings(name);
    const {pkHash,wallet} = await active(name);
    const method:Method = "amount_base_units" in args ? "deposit" : "retry_deposit_delivery";
    const charge = "amount_base_units" in args ? nano(args.token,args.amount_base_units) : 0;
    const pay = {network:name,userId:wallet.userId,method,charge,legs:[{recipient:"self",charge}],
      session:args.session,policyId:args.policy_id};
    const policyId = policies.select(pay);
    const relay = (cfg as BridgeConfig).nostr_relay_url;
    if (!relay || !["wss:","ws:"].includes(new URL(relay).protocol)) throw Error("Missing Nostr relay");
    const details = "amount_base_units" in args ? (await depositPlan(name,cfg,args)).plan :
      describe(await loadDeposit(name,args,wallet));
    const preview = {network:name,userId:wallet.userId,publicKey:pkHash,policyId,shieldedAddress:wallet.receive.shieldedAddress,
      recipientNpub:wallet.receive.npub,relay,...details};
    return {method,preview,pay:{...pay,policyId},args,expires:Date.now()+300000};
  }
  type Ticket = Awaited<ReturnType<typeof prepare>>;
  const tickets = new Map<string,Ticket>();
  async function issue(args:Ticket["args"]) {
    try {
      const t = await prepare(args);
      for (const [id,item] of tickets) if (item.expires <= Date.now()) tickets.delete(id);
      const id = randomBytes(32).toString("hex");
      tickets.set(id,t);
      return result({status:"prepared",submitted:false,operation:t.method,transaction:t.preview,confirmation_token:id,expiresInSeconds:300});
    } catch(e) { return fail(e); }
  }
  server.registerTool("prepare_deposit",{description:"Preview an L1 ERC-20 deposit to this wallet, including approval if needed.",inputSchema:deposit},issue);
  server.registerTool("prepare_retry_deposit_delivery",{description:"Rebuild and deliver a saved deposit without another L1 payment.",inputSchema:retry},issue);

  async function execute(t:Ticket) {
    const {pay,preview,args,method} = t, name = pay.network;
    const cfg = settings(name), {pkHash,wallet} = await active(name);
    if (pkHash !== preview.publicKey || wallet.userId !== pay.userId) throw Error("Active wallet changed");
    policies.select(pay);
    if (!await policies.approve("Approve "+method+"?",preview)) throw Error("Operation was not approved");
    if (Date.now() >= t.expires) throw Error("Ticket expired");
    const budget = policies.charge(pay);
    let note:Note|undefined, approvalHash:string|undefined, depositHash:string|undefined;
    let confirmed = false, stage = "preflight";
    try {
      let l1:L1;
      if ("amount_base_units" in args) {
        const fresh = await depositPlan(name,cfg,args);
        l1 = fresh.l1;
        const plan = fresh.plan;
        if (Object.entries(plan).some(([k,v]) => Reflect.get(preview,k) !== v)) throw Error("Deposit terms changed after preview");
        const pending = await l1.call(plan.bridge,"pendingDepositCount()");
        const n = note = newDeposit(name,wallet,l1,plan.token,plan.amountBaseUnits,Number(pending));
        stage = "backup";
        await persist(n);
        if (plan.approvalRequired) {
          stage = "approval";
          await l1.send(plan.owner,plan.tokenAddress,calldata("approve(address,uint256)",plan.spender,plan.amountBaseUnits),
            async hash => { budget.recheck(); approvalHash = hash; });
          if (await l1.call(plan.tokenAddress,"allowance(address,address)",plan.owner,plan.spender) < BigInt(plan.amountBaseUnits))
            throw Error("Allowance insufficient after approval");
        }
        stage = "deposit";
        const tx = await l1.send(plan.owner,plan.router,calldata("deposit(address,uint256,bytes32,bytes32)",
          plan.tokenAddress,plan.amountBaseUnits,"0x"+hexLimbs(shield(n)),"0x"+noteId(n)),async hash=>{
            budget.recheck();
            n.l1_tx_hash = hash;
            await persist(n);
            budget.record("broadcasting",undefined,hash);
            depositHash = hash;
          });
        confirmed = true;
        budget.record("submitted",undefined,depositHash);
        stage = "receipt";
        const actual = depositIndex(tx.logs,plan.bridge,noteId(n));
        const confirmedNote = {...n,index_confirmed:true,expected_deposit_index:actual};
        await persist(confirmedNote);
        note = confirmedNote;
      } else {
        note = await loadDeposit(name,args,wallet);
        if (!("commitment" in preview) || noteId(note) !== preview.commitment || note.claimed) throw Error("Deposit changed or already claimed");
        if (note.delivered) { budget.refund(); return result({status:"ok",alreadyDelivered:true,submitted:false}); }
        l1 = await L1.connect(name,cfg,note.source_chain_index);
      }
      const provider = new PsyProvider(cfg);
      try {
        stage = "proof";
        const deadline = Date.now() + (method === "deposit" ? 600000 : 0);
        let proof;
        for (;;) {
          try { proof = await proofFor(note,cfg,provider,l1,"services_url" in args ? args.services_url : undefined); break; }
          catch(e) {
            if (!(e instanceof PendingDeposit) || Date.now() >= deadline) throw e;
            await delay(3000);
          }
        }
        stage = "delivery";
        if (method !== "deposit") budget.recheck();
        const ids = await deliverDeposit(note,wallet,preview.relay,proof);
        if (method !== "deposit") budget.record("submitted");
        return result({status:"ok",submitted:confirmed,delivered:true,...describe(note),approvalHash,backupPath:pathFor(note),nostrEventIds:ids});
      } finally { provider.destroy(); }
    } catch(e) {
      if (!depositHash) budget.refund();
      else if (!confirmed) budget.record("unknown",undefined,depositHash);
      return result({status:"error",gate:stage,submitted:confirmed ? true : depositHash ? null : false,approvalHash,
        l1TxHash:depositHash ?? note?.l1_tx_hash,backupPath:note && pathFor(note),delivered:false,
        error:diagnostic(e).message,next:depositHash || method !== "deposit" ? "Check the receipt. Retry delivery using the backup, do not deposit again." : undefined},true);
    }
  }
  for (const method of ["deposit","retry_deposit_delivery"] as const) {
    server.registerTool("execute_"+method,{inputSchema:z.object({confirmation_token:z.string()}).strict()},async args=>{
      const t = tickets.get(args.confirmation_token);
      if (!t || t.method !== method || t.expires <= Date.now()) return fail(Error("Invalid or expired ticket"));
      tickets.delete(args.confirmation_token);
      try { return await exclusive(()=>execute(t)); } catch(e) { return fail(e); }
    });
  }
}
