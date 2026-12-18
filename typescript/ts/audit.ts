import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { PsyJSON } from "./sdk.js";
import { z } from "zod";

export type AuditEntry = { policyId: string, agentId: string, network: string, method: string, recipient: string, amount: number };
type Timestamped = AuditEntry & { timestamp: number };
type Outcome = "broadcasting" | "submitted" | "unknown" | "not_sent";
type Authorized = Timestamped & { id: number, refunded: boolean, outcome: Outcome, endUserLeafHash?: string, contractUuid?: string };

class Recent<T extends Timestamped> {
  private rows: T[] = [];
  dropped = 0;
  constructor(private evictFirst?: (row: T) => boolean) {}
  add(row: T) {
    this.rows.push(row);
    if (this.rows.length > 100) {
      const index = this.evictFirst ? this.rows.findIndex(this.evictFirst) : 0;
      this.rows.splice(Math.max(0, index), 1);
      this.dropped++;
    }
  }
  view(limit: number, policy?: string) {
    const now = Math.floor(Date.now() / 1000);
    const entries = this.rows.filter(r => policy === undefined || r.policyId === policy)
      .slice(-Math.max(1, Math.min(limit, 100))).reverse()
      .map(row => ({ ...row, ageSeconds: Math.max(0, now - row.timestamp) }));
    return { entries, count: entries.length, retained: this.rows.length, dropped: this.dropped };
  }
}

export function registerAudit(server: McpServer) {
  const spends = new Recent<Authorized>(row => row.amount === 0 || row.refunded);
  const blocked = new Recent<Timestamped & { reason: string }>();
  let nextId = 1;
  const inputSchema = { limit: z.number().int().nonnegative().default(20), policy_id: z.string().optional() };
  const annotations = { readOnlyHint: true };
  const response = (data: object) => ({ content: [{ type: "text" as const, text: PsyJSON.stringify({ status: "ok", ...data }) }] });
  server.registerTool("get_spend_log", { inputSchema, annotations, description: "Read authorized spends from this server process, newest first." },
    ({ limit, policy_id }) => {
      const view = spends.view(limit, policy_id);
      return response({ ...view, totalNanoInThisView: view.entries.reduce((n, r) => n + (r.refunded ? 0n : BigInt(r.amount)), 0n),
        notSentCount: view.entries.filter(r => r.refunded).length, note: "Amounts are authorized policy charges in Nano. Submitted payments may still be awaiting inclusion." });
    });
  server.registerTool("get_blocked", { inputSchema, annotations, description: "Read recent policy refusals and their reasons." },
    ({ limit, policy_id }) => response({ ...blocked.view(limit, policy_id), note: "Policy refusals are listed newest first." }));
  return {
    deny(entry: AuditEntry, reason: string) {
      blocked.add({ ...entry, reason, timestamp: Math.floor(Date.now() / 1000) });
    },
    authorize(entries: AuditEntry[], endUserLeafHash?: string) {
      const timestamp = Math.floor(Date.now() / 1000);
      const rows = entries.map((entry): Authorized => ({ ...entry, id: nextId++, timestamp, endUserLeafHash, refunded: false, outcome: "broadcasting" }));
      for (const row of rows) spends.add(row);
      return (outcome: Outcome, contractUuid?: string, hash?: string) => {
        for (const row of rows) {
          row.outcome = outcome;
          row.refunded = outcome === "not_sent";
          if (hash !== undefined) row.endUserLeafHash = hash;
          if (contractUuid !== undefined) row.contractUuid = contractUuid;
        }
      };
    },
  };
}
