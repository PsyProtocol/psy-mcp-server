import { lookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import ipaddr from "ipaddr.js";
import { z } from "zod";

export const fetchArgs = z.object({ url: z.string().url(), psy_network: z.string().optional(),
  network: z.string().optional(), maxAmount: z.number().int().nonnegative().optional(), dry_run: z.boolean().default(false) }).strict();

export async function resource(raw: string, payment?: string) {
  const url = new URL(raw);
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new Error("Invalid resource URL");
  const addresses = await lookup(url.hostname.replace(/^\[|\]$/g, ""), { all: true });
  if (!addresses.length || (process.env.PSY_MCP_X402_ALLOW_PRIVATE !== "1" &&
    addresses.some(a => ipaddr.process(a.address).range() !== "unicast"))) throw new Error("Private resource address refused");
  const address = addresses[0];
  // Pin the validated address while retaining the URL hostname for TLS and Host.
  const get = url.protocol === "https:" ? https.get : http.get;
  const response = await new Promise<http.IncomingMessage>((resolve, reject) => {
    get(url, { agent: false, family: address.family, lookup: (_, __, cb) => cb(null, address.address, address.family),
      signal: AbortSignal.timeout(15000), headers: payment ? { "X-PAYMENT": payment } : {} }, resolve).on("error", reject);
  });
  const limit = response.statusCode === 402 ? 65536 : 8192;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of response) {
    const b = Buffer.from(chunk);
    chunks.push(b.subarray(0, limit - size));
    size += b.length;
    if (size >= limit) break;
  }
  return { httpStatus: response.statusCode, body: Buffer.concat(chunks).toString("utf8"),
    paymentResponse: response.headers["x-payment-response"] ?? null };
}

const requirement = z.object({ scheme: z.string(), network: z.string(), maxAmountRequired: z.union([z.number().int(), z.string()]),
  payTo: z.string(), asset: z.string().default("PSY"), resource: z.string().optional(), description: z.string().optional() });
export function quote(body: string, network: string) {
  const offers = z.object({ accepts: z.array(z.unknown()) }).parse(JSON.parse(body)).accepts;
  const valid = offers.flatMap(raw => {
    const parsed = requirement.safeParse(raw);
    if (!parsed.success) return [];
    const r = parsed.data;
    const token = r.asset.toUpperCase();
    const payee = r.payTo.trim().replace(/^psy-/i, "");
    const price = String(r.maxAmountRequired).trim();
    if (r.network.toLowerCase() !== network.toLowerCase() || r.scheme.toLowerCase() !== "exact" ||
        !["PSY", "USDT", "USDT_P"].includes(token) || !/^\d+$/.test(payee) || !/^\d+$/.test(price)) return [];
    const amount = Number(price), to_user_id = Number(payee);
    if (!Number.isSafeInteger(amount) || amount <= 0 || !Number.isSafeInteger(to_user_id)) return [];
    return [{ token, amount, to_user_id, resource: r.resource, description: r.description }];
  });
  if (!valid.length) throw new Error("No supported x402 payment requirement on the requested network");
  return valid.sort((a, b) => a.amount - b.amount)[0];
}
