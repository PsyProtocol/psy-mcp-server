import { registerAudit } from "./audit.js";
import { randomBytes } from "node:crypto";
import { change, get, insert, policyIds, type Policy } from "./policy-store.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const amount = z.number().int().nonnegative();
const defaultMethods = ["transfer", "private_transfer", "claim", "private_claim", "withdraw", "deposit", "claim_deposit", "x402_fetch"];
const idArgs = z.object({ policy_id: z.string() }).strict();
const ok = (body: object) => ({ content: [{ type: "text" as const, text: JSON.stringify({ status: "ok", ...body }) }] });
const fail = (error: string, extra?: object) => ({ isError: true, content: [{ type: "text" as const, text: JSON.stringify({ status: "error", error, ...extra }) }] });

// The seller is the host the request is sent to, so it comes from the same WHATWG parse as the request.
// A bare hex or decimal host could equal a user ID or key entry and names no seller.
function sellerHost(raw: string) {
  let url: URL;
  try { url = new URL(raw); } catch { return; }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return;
  const host = url.host.toLowerCase();
  return /^[0-9a-f]*$/.test(host) ? undefined : host;
}
function normalize(raw: string) {
  const s = raw.trim().toLowerCase();
  if (s.includes("://") || /^https?:/.test(s)) return sellerHost(raw.trim());
  const digits = s.replace(/^psy-/, "");
  if (/^\d+$/.test(digits)) return BigInt(digits).toString();
  if (/^0x[0-9a-f]+$/.test(s) && /[a-f]/.test(s.slice(2))) return s.slice(2);
  return s;
}

const recipients = z.array(z.string().refine(v => normalize(v) !== undefined, "Invalid recipient URL"));
const normalizeAll = (list: string[]) => list.flatMap(v => normalize(v) ?? []);
export const creationLimits = {
  agent_id: z.string().default("default-agent"),
  perTransaction: amount.default(5_000_000_000), perDay: amount.default(50_000_000_000),
  perMonth: amount.nullable().default(null), totalBudget: amount.nullable().default(null),
  allowed_recipients: recipients.nullable().default(null),
};
const limitsSchema = z.object(creationLimits);
type Limits = z.infer<typeof limitsSchema>;

type AutoOperation = "private_transfer" | "x402_fetch" | "transfer" | "claim_all";
export function registerPolicies(server: McpServer, selectedIdentity: (network: string) => Promise<{ userId: number, pkHash: string }>,
  exclusive: <T>(run: () => Promise<T>) => Promise<T>) {
  const audit = registerAudit(server);
  const sessions = new Map<string, { policyId: string, expiresAt: number, maxSessionTotal: number | null, spent: number }>();
  function purgeExpired(now: number) {
    for (const [token, s] of sessions) if (s.expiresAt <= now) sessions.delete(token);
  }
  function describe(p: Policy) {
    const now = Math.floor(Date.now() / 1000);
    purgeExpired(now);
    const live = [...sessions.values()].filter(s => s.policyId === p.policyId);
    const summary = p.agent_id + " has a per-payment limit of " + p.perTransaction + " Nano and a daily limit of " + p.perDay + " Nano.";
    return { policyId: p.policyId, agentId: p.agent_id, active: p.active, perTransaction: p.perTransaction, perDay: p.perDay,
      perMonth: p.perMonth, totalBudget: p.totalBudget, spentToday: p.spentToday, spentThisMonth: p.spentThisMonth,
      spentTotal: p.spentTotal, remainingDay: Math.max(0, p.perDay - p.spentToday),
      remainingMonth: p.perMonth === null ? null : Math.max(0, p.perMonth - p.spentThisMonth),
      remainingTotal: p.totalBudget === null ? null : Math.max(0, p.totalBudget - p.spentTotal),
      allowedRecipientCount: p.allowed_recipients?.length ?? null, allowedMethods: p.allowed_methods,
      activeSessions: live.length, sessionExpiresInSeconds: live.reduce<number | null>((max, s) => Math.max(max ?? 0, s.expiresAt - now), null), summary };
  }
  async function approve(action: string, details: object) {
    if (!process.env.PSY_MCP_OWNER_TOKEN?.trim()) return false;
    const reply = await server.server.elicitInput({ mode: "form", message: action + " " + JSON.stringify(details),
      requestedSchema: { type: "object", properties: { approve: { type: "boolean", title: "Approve" } }, required: ["approve"] } });
    return reply.action === "accept" && reply.content?.approve === true;
  }
  server.registerTool("describe_policy", { inputSchema: { policy_id: z.string().optional(), session: z.string().optional() },
    annotations: { readOnlyHint: true } }, ({ policy_id, session }) => {
    purgeExpired(Math.floor(Date.now() / 1000));
    policy_id ??= session ? sessions.get(session)?.policyId : undefined;
    if (!policy_id) {
      const ids = policyIds();
      if (ids.length !== 1) return fail(ids.length ? "Select a policy by ID" : "No policy exists", { gate: "args", policyIds: ids });
      policy_id = ids[0];
    }
    const policy = describe(get(policy_id));
    return ok({ summary: policy.summary, policy });
  });
  server.registerTool("pause_policy", { inputSchema: idArgs }, ({ policy_id }) => {
    change(policy_id, p => { p.active = false; });
    return ok({ paused: policy_id });
  });
  server.registerTool("resume_policy", { inputSchema: idArgs }, async args => {
    get(args.policy_id);
    if (!await approve("Resume spending policy?", args)) return fail("Owner approval required");
    change(args.policy_id, p => { p.active = true; });
    return ok({ resumed: args.policy_id });
  });
  server.registerTool("issue_session", { inputSchema: idArgs.extend({ ttl_minutes: amount.positive().default(60),
    maxSessionTotal: amount.optional() }) }, async args => {
    if (!get(args.policy_id).active) return fail("Policy is paused");
    const ttl = Math.min(1440, args.ttl_minutes);
    if (!await approve("Issue spending session?", { ...args, ttl_minutes: ttl })) return fail("Owner approval required");
    return ok(issue(args.policy_id, ttl, args.maxSessionTotal));
  });
  function issue(policyId: string, ttl: number, requested?: number) {
    const p = get(policyId);
    if (!p.active) throw new Error("Policy is paused");
    const token = randomBytes(32).toString("hex");
    const now = Math.floor(Date.now() / 1000);
    purgeExpired(now);
    const expiresAt = now + ttl * 60;
    const maxSessionTotal = requested === undefined ? null : Math.min(requested,
      p.perDay * (Math.floor(ttl / 1440) + 1), p.perMonth ?? Infinity,
      p.totalBudget === null ? Infinity : Math.max(0, p.totalBudget - p.spentTotal));
    sessions.set(token, { policyId, expiresAt, maxSessionTotal, spent: 0 });
    return { token, expiresAt };
  }

  const autoMethods = { private_transfer: "private_transfer", x402_fetch: "x402_fetch", transfer: "transfer", claim_all: "claim" } as const;
  let auto: { network: string, userId: number, pkHash: string, operations: AutoOperation[], session: string } | undefined;
  let revision = 0;
  function disconnect() {
    revision++;
    if (!auto) return false;
    sessions.delete(auto.session);
    auto = undefined;
    return true;
  }
  function status() {
    purgeExpired(Math.floor(Date.now() / 1000));
    const session = auto && sessions.get(auto.session);
    if (!auto || !session) return { connected: false };
    return { connected: true, paused: !get(session.policyId).active, network: auto.network, userId: auto.userId,
      policyId: session.policyId, operations: auto.operations, expiresAt: session.expiresAt,
      maxSessionTotal: session.maxSessionTotal, spent: session.spent };
  }
  function automatic(operation: AutoOperation) {
    if (!status().connected || !auto?.operations.includes(operation)) throw new Error("No live automatic session for this operation");
    return auto;
  }
  server.registerTool("auto_session_status", { annotations: { readOnlyHint: true } }, () => ok(status()));
  server.registerTool("revoke_auto_session", {}, () => ok({ disconnected: disconnect() }));
  server.registerTool("authorize_auto_session", { inputSchema: idArgs.extend({
    network: z.string(), user_id: amount, operations: z.array(z.enum(["transfer", "claim_all", "x402_fetch", "private_transfer"])).min(1).optional(),
    ttl_minutes: amount.min(1).max(1440), maxSessionTotal: amount.positive(),
  }) }, async args => exclusive(async () => {
    const startRevision = revision;
    const identity = await selectedIdentity(args.network);
    const policy = get(args.policy_id);
    const operations = args.operations ?? (Object.keys(autoMethods) as AutoOperation[]).filter(op => policy.allowed_methods.includes(autoMethods[op]));
    function eligible(p: Policy) {
      return p.active && p.network === args.network && p.userId === args.user_id && identity.userId === args.user_id &&
        operations.length > 0 && operations.every(op => p.allowed_methods.includes(autoMethods[op]));
    }
    if (!eligible(policy)) return fail("Policy must bind the selected wallet and requested operations");
    if (!await approve("Authorize automatic operations without individual confirmation?", {
      ...args, operations, publicKey: identity.pkHash, budgetUnit: "Nano, subject to tighter policy limits",
    })) return fail("Owner approval required");
    if (startRevision !== revision || !eligible(get(args.policy_id))) return fail("Grant or policy changed during approval");
    const { token } = issue(args.policy_id, args.ttl_minutes, args.maxSessionTotal);
    disconnect();
    auto = { network: args.network, userId: args.user_id, pkHash: identity.pkHash, operations, session: token };
    return ok(status());
  }));
  const sessionArgs = z.object({ session: z.string() }).strict();
  server.registerTool("revoke_session", { inputSchema: sessionArgs }, ({ session }) =>
    sessions.delete(session) ? ok({ revoked: true }) : fail("Token not found"));
  server.registerTool("check_budget", { inputSchema: sessionArgs, annotations: { readOnlyHint: true } }, ({ session }) => {
    purgeExpired(Math.floor(Date.now() / 1000));
    const grant = sessions.get(session);
    if (!grant) return fail("Invalid or expired session");
    const p = describe(get(grant.policyId));
    return ok({ remainingDay: p.active ? p.remainingDay : 0,
      remainingMonth: !p.active && p.perMonth !== null ? 0 : p.remainingMonth,
      remainingTotal: !p.active && p.totalBudget !== null ? 0 : p.remainingTotal,
      spentToday: p.spentToday, spentThisMonth: p.spentThisMonth, spentTotal: p.spentTotal,
      maxPerTx: p.perTransaction, paused: !p.active });
  });
  const removal = z.enum(["perMonth", "totalBudget", "allowedRecipients"]);
  server.registerTool("update_policy", { inputSchema: idArgs.extend({
    perTransaction: amount.optional(), perDay: amount.optional(), perMonth: amount.nullish(), totalBudget: amount.nullish(),
    per_month_nano: amount.nullish(), total_budget_nano: amount.nullish(),
    allowed_recipients: recipients.nullish(), allowed_methods: z.array(z.string()).optional(), remove_limits: z.array(removal).optional(),
  }) }, async args => {
    get(args.policy_id);
    if ((args.perMonth !== undefined && args.per_month_nano !== undefined) ||
        (args.totalBudget !== undefined && args.total_budget_nano !== undefined)) return fail("Duplicate spending limit");
    if (!await approve("Update spending policy?", args)) return fail("Owner approval required");
    const policy = describe(change(args.policy_id, p => {
      if (args.perTransaction !== undefined) p.perTransaction = args.perTransaction;
      if (args.perDay !== undefined) p.perDay = args.perDay;
      if (args.per_month_nano !== undefined) p.perMonth = args.per_month_nano;
      if (args.total_budget_nano !== undefined) p.totalBudget = args.total_budget_nano;
      if (args.perMonth !== undefined) p.perMonth = args.perMonth;
      if (args.totalBudget !== undefined) p.totalBudget = args.totalBudget;
      if (args.allowed_methods !== undefined) p.allowed_methods = args.allowed_methods;
      if (args.allowed_recipients !== undefined) p.allowed_recipients = args.allowed_recipients ? normalizeAll(args.allowed_recipients) : null;
      for (const field of args.remove_limits ?? []) p[field === "allowedRecipients" ? "allowed_recipients" : field] = null;
    }));
    return ok({ updated: args.policy_id, summary: policy.summary, policy });
  });
  function create(network: string, userId: number, args: Limits) {
    const policyId = randomBytes(8).toString("hex");
    const limits = limitsSchema.parse(args);
    const policy: Policy = { ...limits, policyId, network, userId, active: true,
      allowed_recipients: limits.allowed_recipients ? normalizeAll(limits.allowed_recipients) : null, allowed_methods: defaultMethods,
      day: Math.floor(Date.now()/86400000), month: Math.floor(Date.now()/2592000000), spentToday: 0, spentThisMonth: 0, spentTotal: 0 };
    insert(policy);
    return policyId;
  };
  const bound = (network: string, userId: number) => policyIds().map(get).filter(p => p.network === network && p.userId === userId);

  type Payment = { network: string, userId: number, method: "withdraw" | "deposit" | "claim_deposit" | "retry_deposit_delivery" | "private_transfer" | "x402_fetch" | "private_claim" | "deploy_contract" | "transfer" | "claim" | `call_contract:${number}`, legs: { method?: "claim_deposit" | "withdraw" | "claim" | "private_claim" | "transfer", recipient: string, seller?: string, charge: number }[], charge: number, session?: string, policyId?: string };
  type Leg = Payment["legs"][number];
  function reject(pay: Payment, reason: string, policy?: Policy, leg?: Leg): never {
    audit.deny({ network: pay.network, method: leg?.method ?? pay.method, policyId: policy?.policyId ?? "-", agentId: policy?.agent_id ?? "-",
      recipient: String((leg ?? pay.legs[0])?.recipient ?? "self"), amount: leg?.charge ?? pay.charge }, reason);
    throw new Error(reason);
  }
  function grantFor(payment: Payment) {
    if (payment.session === undefined) return;
    purgeExpired(Math.floor(Date.now() / 1000));
    const grant = sessions.get(payment.session);
    if (!grant) return reject(payment, "Invalid or expired session");
    if (payment.policyId && grant.policyId !== payment.policyId) return reject(payment, "Session belongs to another policy", get(grant.policyId));
    if (grant.maxSessionTotal !== null && payment.charge > grant.maxSessionTotal - grant.spent) {
      return reject(payment, "Session budget exceeded", get(grant.policyId));
    }
    return grant;
  }
  function denial(p: Policy, pay: Payment): { reason: string, leg?: Leg } | undefined {
    if ((p.network !== null && p.network !== pay.network) || (p.userId !== null && p.userId !== pay.userId)) return { reason: "Policy belongs to another wallet" };
    if (!p.active) return { reason: "Policy is paused" };
    if (!p.allowed_methods.includes(pay.method)) return { reason: "Policy does not allow " + pay.method };
    for (const leg of pay.legs) {
      const method = leg.method ?? pay.method;
      if (!p.allowed_methods.includes(method)) return { leg, reason: "Policy does not allow " + method };
      if (leg.charge > p.perTransaction) return { leg, reason: "Per-payment limit exceeded" };
      if ((method === "withdraw" || method === "transfer" || method === "private_transfer" || method === "x402_fetch") && p.allowed_recipients !== null) {
        const names = [method === "private_transfer" || method === "withdraw" ? normalize(leg.recipient) : leg.recipient,
          leg.seller === undefined ? undefined : sellerHost(leg.seller)];
        if (!names.some(name => name !== undefined && p.allowed_recipients!.includes(name))) return { leg, reason: "Recipient is not allowed" };
      }
    }
    if (pay.charge > p.perDay - p.spentToday) return { reason: "Daily limit exceeded" };
    if (p.perMonth !== null && pay.charge > p.perMonth - p.spentThisMonth) return { reason: "30-day limit exceeded" };
    if (pay.charge > (p.totalBudget ?? Number.MAX_SAFE_INTEGER) - p.spentTotal) return { reason: "Total budget or supported amount range exceeded" };
  }
  function select(pay: Payment) {
    const id = grantFor(pay)?.policyId ?? pay.policyId;
    const ids = id !== undefined ? [id] : policyIds();
    const candidates = ids.map(get).filter(p => id !== undefined || ((p.network === null || p.network === pay.network) && (p.userId === null || p.userId === pay.userId)));
    const matching = candidates.filter(p => !denial(p, pay));
    if (!matching.length) {
      const policy = candidates.length === 1 ? candidates[0] : undefined;
      const refused = policy && denial(policy, pay);
      return reject(pay, refused?.reason ?? "No active wallet policy permits this payment", policy, refused?.leg);
    }
    if (matching.length > 1) throw new Error("Multiple policies permit payment. Specify policy_id");
    return matching[0].policyId;
  }
  function charge(pay: Payment & { policyId: string }, hash?: string) {
    const grant = grantFor(pay);
    const policy = change(pay.policyId, p => {
      const refused = denial(p, pay);
      if (refused) reject(pay, refused.reason, p, refused.leg);
      p.network ??= pay.network;
      p.userId ??= pay.userId;
      p.spentToday += pay.charge;
      p.spentThisMonth += pay.charge;
      p.spentTotal += pay.charge;
    });
    if (grant) grant.spent += pay.charge;
    const record = audit.authorize(pay.legs.map(leg => ({ policyId: policy.policyId, agentId: policy.agent_id, network: pay.network,
      method: leg.method ?? pay.method, recipient: leg.recipient, amount: leg.charge })), hash);
    let settled = false;
    return {
      record(outcome: "submitted" | "unknown" | "broadcasting", contractUuid?: string, txHash?: string) {
        record(outcome, contractUuid, txHash);
        if (outcome !== "broadcasting") settled = true;
      },
      recheck() {
        if (pay.session) grantFor({ ...pay, charge: 0 });
        const current = get(pay.policyId);
        if (current.day !== policy.day || current.month !== policy.month) throw new Error("Budget period changed during preparation");
        current.spentToday -= pay.charge;
        current.spentThisMonth -= pay.charge;
        current.spentTotal -= pay.charge;
        const refused = denial(current, pay);
        if (refused) reject(pay, refused.reason, current, refused.leg);
      },
      refund() {
        if (settled) return;
        change(pay.policyId, p => {
          if (p.day === policy.day) p.spentToday = Math.max(0, p.spentToday - pay.charge);
          if (p.month === policy.month) p.spentThisMonth = Math.max(0, p.spentThisMonth - pay.charge);
          p.spentTotal = Math.max(0, p.spentTotal - pay.charge);
        });
        if (grant) grant.spent = Math.max(0, grant.spent - pay.charge);
        record("not_sent");
        settled = true;
      },
    };
  }
  return { create, bound, select, charge, approve, automatic };
}
export type Policies = ReturnType<typeof registerPolicies>;
