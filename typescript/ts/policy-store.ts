import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import fsExt from "fs-ext";
import { PsyJSON } from "./sdk.js";
import { z } from "zod";
import { directory } from "./keystore.js";

const amount = z.number().int().nonnegative();
const stored = z.object({ agent_id: z.string(), bound_network: z.string().nullish(), bound_user_id: amount.nullish(),
  limits: z.object({ per_transaction: amount, per_day: amount, per_month: amount.nullish(), total_budget: amount.nullish() }),
  allowed_recipients: z.array(z.string()).nullish(), allowed_methods: z.array(z.string()), active: z.boolean(),
  spent_today: amount, spent_this_month: amount, spent_total: amount, last_day: amount, last_month: amount });
function decode(policyId: string, value: unknown) {
  const p = stored.parse(value);
  const day = Math.floor(Date.now() / 86400000), month = Math.floor(day / 30);
  return { policyId, agent_id: p.agent_id, network: p.bound_network ?? null, userId: p.bound_user_id ?? null,
    perTransaction: p.limits.per_transaction, perDay: p.limits.per_day, perMonth: p.limits.per_month ?? null,
    totalBudget: p.limits.total_budget ?? null, allowed_recipients: p.allowed_recipients ?? null, allowed_methods: p.allowed_methods,
    active: p.active, spentToday: day === p.last_day ? p.spent_today : 0, spentThisMonth: month === p.last_month ? p.spent_this_month : 0,
    spentTotal: p.spent_total, day, month };
}
export type Policy = ReturnType<typeof decode>;
function encode(p: Policy) {
  return stored.parse({ agent_id: p.agent_id, bound_network: p.network, bound_user_id: p.userId,
    limits: { per_transaction: p.perTransaction, per_day: p.perDay, per_month: p.perMonth, total_budget: p.totalBudget },
    allowed_recipients: p.allowed_recipients, allowed_methods: p.allowed_methods, active: p.active, spent_today: p.spentToday,
    spent_this_month: p.spentThisMonth, spent_total: p.spentTotal, last_day: p.day ?? 0, last_month: p.month ?? 0 });
}
const path = join(directory, "policies.json");
function save(rows: Record<string, unknown>) {
  const tmp = path + ".tmp." + randomUUID();
  try {
    writeFileSync(tmp, PsyJSON.stringify(rows), { flag: "wx", mode: 0o600, flush: true });
    renameSync(tmp, path);
    const fd = openSync(directory, "r");
    try { fsyncSync(fd); } finally { closeSync(fd); }
  } finally { rmSync(tmp, { force: true }); }
}
function access<T>(fn: (rows: Record<string,unknown>) => T, write = false) {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const lock = openSync(join(directory, "policies.lock"), "a", 0o600);
  try {
    fsExt.flockSync(lock, "ex");
    let rows: Record<string,unknown> = Object.create(null);
    try { rows = z.record(z.string(), z.unknown()).parse(PsyJSON.parse(readFileSync(path, "utf8"))); }
    catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
    const old = join(directory, "policies-ts.sqlite");
    if (existsSync(old) && !existsSync(old + ".migrated")) {
      const db = new DatabaseSync(old, { readOnly: true });
      try {
        for (const row of db.prepare("SELECT id,data FROM policies").all()) {
          const id = String(row.id);
          if (!Object.hasOwn(rows,id)) rows[id] = encode(JSON.parse(String(row.data)));
        }
        save(rows);
        writeFileSync(old + ".migrated", "", { flag: "wx", mode: 0o600, flush: true });
      } finally { db.close(); }
    }
    const result = fn(rows);
    if (write) save(rows);
    return result;
  } finally { closeSync(lock); }
}
export const policyIds = () => access(rows => Object.keys(rows).sort());
export const get = (id: string) => access(rows => decode(id, rows[id]));
export function change(id: string, edit: (p: Policy) => void) {
  return access(rows => {
    const p = decode(id, rows[id]);
    edit(p);
    rows[id] = encode(p);
    return p;
  }, true);
}
export function insert(p: Policy) {
  access(rows => {
    if (Object.hasOwn(rows,p.policyId)) throw new Error("Policy ID already exists");
    rows[p.policyId] = encode(p);
  }, true);
}
