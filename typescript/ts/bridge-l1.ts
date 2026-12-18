import { randomBytes } from "node:crypto";
import { getAddress, isAddress, keccak256, toHex, toFunctionSelector, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { z } from "zod";
import { loadChains, type BridgeConfig, type Chain } from "./l1-config.js";

export const chainIndex = z.number().int().min(0).max(255);
export const tokenName = z.string().toUpperCase().pipe(z.enum(["PSY","USDT","USDT_P"]));
export function address(s: string): Address {
  const hex = s.startsWith("0x") ? s : "0x" + s;
  if (!isAddress(hex) || BigInt(hex) === 0n) throw Error("Invalid or zero EVM address");
  return getAddress(hex);
}
export function asset(chain: Chain, symbol: string) {
  const name = symbol === "USDT_P" ? "USDT" : tokenName.parse(symbol);
  const t = chain.tokens.find(t => t.symbol === name);
  const id = name === "PSY" ? 0 : 4, decimals = id === 0 ? 9 : 6;
  if (!t || !["PSY","USDT"].includes(name) || (t.decimals != null && t.decimals !== decimals)
    || (t.l2_contract_id != null && t.l2_contract_id !== BigInt(id))) throw Error("Unsupported bridge token or inconsistent token configuration");
  return { token: name, tokenAddress: address(t.l1_address), contractId: id, decimals } as const;
}
export function nano(token: string, amount: number) {
  const n = token === "PSY" ? amount : amount * 1000;
  if (!Number.isSafeInteger(n) || n <= 0) throw Error("Invalid amount or policy range exceeded");
  return n;
}
export const word = (v: string | bigint | number) => toHex(BigInt(v), { size: 32 }).slice(2);
export const words = (v: string | bigint | number) => word(v).match(/.{8}/g)!.map(x => BigInt("0x" + x));
export function calldata(signature: string, ...args: (string | bigint | number)[]): Hex {
  return (toFunctionSelector(signature) + args.map(word).join("")) as Hex;
}
export function l1Account() {
  const key = process.env.PSY_MCP_L1_KEY?.trim().replace(/^0x/, "");
  if (!key || !/^[a-f0-9]{64}$/i.test(key)) throw Error("Configure PSY_MCP_L1_KEY in the server environment");
  try { return privateKeyToAccount(`0x${key}`); } catch { throw Error("Invalid L1 key"); }
}
const quantity = z.string().regex(/^0x[\da-f]+$/i).transform(v => BigInt(v));
const receipt = z.object({ status: quantity, transactionHash: z.string(), logs: z.array(z.object({
  address: z.string(), topics: z.array(z.string()), data: z.string() })) });
const event = keccak256(toHex("DepositRecorded(uint32,bytes32,address,bytes32,uint256,uint8,bytes32,bytes32)"));
export function depositIndex(logs: z.infer<typeof receipt>["logs"], bridge: Address, commitment: string) {
  const matches = logs.filter(l => l.address.toLowerCase() === bridge.toLowerCase() && l.topics.length === 3 &&
    l.topics[0].toLowerCase() === event && /^0x[0-9a-f]{384}$/i.test(l.data) &&
    l.data.slice(258,322).toLowerCase() === commitment);
  if (matches.length !== 1 || !/^0x0{56}[a-f0-9]{8}$/i.test(matches[0].topics[1])) throw Error("Missing or ambiguous DepositRecorded event");
  return Number(BigInt(matches[0].topics[1]));
}

export class L1 {
  constructor(readonly chain: Chain) {}
  static async connect(network: string, config: BridgeConfig, index: number) {
    const chain = (await loadChains(network, config)).find(c => c.chain_index === index);
    if (!chain) throw Error("Unknown L1 chain index");
    const client = new L1(chain);
    await client.verify();
    return client;
  }
  async rpc(method: string, params: unknown[] = []) {
    const res = await fetch(this.chain.rpc_url, { method: "POST", headers: { "content-type": "application/json" },
      signal: AbortSignal.timeout(method === "eth_sendRawTransaction" ? 60000 : 15000), redirect: "error", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    if (!res.ok) throw Error(method + " HTTP " + res.status);
    const reply = await res.json();
    if (reply?.jsonrpc !== "2.0" || reply.id !== 1 || reply.error || !("result" in reply)) throw Error(method + " failed");
    return reply.result as unknown;
  }
  async verify() {
    if (quantity.parse(await this.rpc("eth_chainId")) !== this.chain.chain_id) throw Error("L1 chain ID mismatch");
  }
  async call(to: Address, signature: string, ...args: string[]) {
    const value = await this.rpc("eth_call", [{ to, data: calldata(signature, ...args) }, "latest"]);
    return BigInt(z.string().regex(/^0x[a-f0-9]{64}$/i).parse(value));
  }
  async unclaimed(nonce: string) {
    const claimed = await this.call(address(this.chain.contracts.Bridge), "claimedNullifiers(bytes32)", nonce);
    if (claimed !== 0n) throw Error(claimed === 1n ? "Withdrawal nonce already claimed" : "Invalid claimedNullifiers response");
  }
  async receipt(hash: string, wait = false) {
    for (let i = 0; i < (wait ? 40 : 1); i++) {
      const raw = await this.rpc("eth_getTransactionReceipt", [hash]);
      if (raw !== null) {
        const tx = receipt.parse(raw);
        if (tx.transactionHash.toLowerCase() !== hash.toLowerCase() || tx.status !== 1n) throw Error("L1 receipt mismatch or transaction reverted");
        return tx;
      }
      if (wait) await new Promise(resolve => setTimeout(resolve, 3000));
    }
    throw Error("L1 receipt pending");
  }
  async send(owner: Address, to: Address, data: Hex, beforeSend: (hash: Hex) => Promise<void>) {
    const signer = l1Account();
    if (signer.address !== owner) throw Error("L1 signer changed");
    await this.verify();
    const [count, estimate, history] = await Promise.all([
      this.rpc("eth_getTransactionCount", [owner, "pending"]),
      this.rpc("eth_estimateGas", [{ from: owner, to, data, value: "0x0" }]),
      this.rpc("eth_feeHistory", ["0x1","latest",[50]]),
    ]);
    const fees = z.object({ baseFeePerGas: z.array(quantity).min(2), reward: z.array(z.array(quantity).min(1)).min(1) }).parse(history);
    const tip = fees.reward[0][0];
    const chainId = z.number().int().positive().parse(Number(this.chain.chain_id));
    const signed = await signer.signTransaction({ type: "eip1559", chainId, to, data, value: 0n,
      nonce: z.number().int().nonnegative().parse(Number(quantity.parse(count))), gas: (quantity.parse(estimate)*12n+9n)/10n,
      maxPriorityFeePerGas: tip, maxFeePerGas: fees.baseFeePerGas.at(-1)!*2n + tip });
    const hash = keccak256(signed);
    await beforeSend(hash);
    if (await this.rpc("eth_sendRawTransaction", [signed]) !== hash) throw Error("L1 transaction hash mismatch");
    return this.receipt(hash, true);
  }
}

export const withdrawalArgs = z.object({
  amount: z.number().int().positive(), token: tokenName.default("PSY"), dest_chain_index: chainIndex.default(0),
  l1_recipient: z.string(), l1_token_address: z.string().optional(),
  nonce: z.string().regex(/^(?:0x)?[0-9a-fA-F]{64}$/).optional(),
}).strict();
export async function withdrawal(network: string, cfg: BridgeConfig, args: z.infer<typeof withdrawalArgs>) {
  const nonce = "0x" + (args.nonce?.replace(/^0x/, "").toLowerCase() ?? randomBytes(32).toString("hex"));
  if (!BigInt(nonce)) throw Error("Zero withdrawal nonce");
  const recipient = address(args.l1_recipient);
  const l1 = await L1.connect(network, cfg, args.dest_chain_index);
  const token = asset(l1.chain, args.token);
  if (args.l1_token_address && address(args.l1_token_address) !== token.tokenAddress) throw Error("L1 token differs from configuration");
  await l1.unclaimed(nonce);
  return { ...token, nonce, l1Recipient: recipient, amount: args.amount, destChainIndex: args.dest_chain_index,
    chainId: String(l1.chain.chain_id), bridge: address(l1.chain.contracts.Bridge) };
}
export type Withdrawal = Awaited<ReturnType<typeof withdrawal>>;
export function withdrawalCall(w: Withdrawal) {
  return { contract_id: BigInt(w.contractId), method_name: "withdraw", inputs: [BigInt(w.destChainIndex),
    ...words(w.tokenAddress), ...words(w.amount), ...words(w.l1Recipient), ...words(w.nonce)] };
}
const reserved = new Set<string>();
export async function reserveWithdrawals(network: string, cfg: BridgeConfig, sender: number, items: Withdrawal[]) {
  const keys = items.map(w => [network,w.destChainIndex,sender,w.nonce].join(":"));
  if (new Set(keys).size !== keys.length || keys.some(k => reserved.has(k))) throw Error("Withdrawal nonce already reserved");
  keys.forEach(k => reserved.add(k));
  const release = () => keys.forEach(k => reserved.delete(k));
  try {
    for (const w of items) {
      const live = await withdrawal(network, cfg, { amount: w.amount, token: w.token, dest_chain_index: w.destChainIndex,
        nonce: w.nonce, l1_recipient: w.l1Recipient, l1_token_address: w.tokenAddress });
      if (live.bridge !== w.bridge || live.chainId !== w.chainId) throw Error("Destination changed after preview");
    }
    return release;
  } catch (e) { release(); throw e; }
}
