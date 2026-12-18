import { createECDH, createHash, createHmac } from "node:crypto";
import { base58, bech32 } from "@scure/base";
import poseidon from "poseidon-goldilocks-lite";

function privacyKeys(privateKey: string) {
  const hex = privateKey.replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/i.test(hex)) {
    throw new Error("Invalid wallet identity for receive address");
  }
  const key = Buffer.from(hex, "hex");
  const mac = (label: string, data: Buffer) => createHmac("sha256", key).update(label).update(data).digest();
  const index = Buffer.alloc(32);
  const scalar = (label: string) => mac(label, index).readBigUInt64BE() % 0xffffffff00000001n;
  const r0 = scalar("psy-privacy-v0-r0");
  const r1 = scalar("psy-privacy-v0-r1");
  return { mac, r0, r1 };
}

export function claimRandomness(privateKey: string) {
  const { r0, r1 } = privacyKeys(privateKey);
  return { random0: String(r0), random1: String(r1) };
}

export function nostrSecret(privateKey: string) {
  const { mac, r0, r1 } = privacyKeys(privateKey);
  const pair = Buffer.alloc(16);
  pair.writeBigUInt64BE(r0);
  pair.writeBigUInt64BE(r1, 8);
  return mac("psy-privacy-v0-nostr", pair);
}

export function receiveAddress(privateKey: string, userId: number) {
  if (!Number.isSafeInteger(userId) || userId < 0) throw new Error("Invalid user ID");
  const { r0, r1 } = privacyKeys(privateKey);
  const nostr = createECDH("secp256k1");
  nostr.setPrivateKey(nostrSecret(privateKey));
  const publicX = nostr.getPublicKey(undefined, "compressed").subarray(1);
  const limbs = poseidon.hashNoPad([BigInt(userId), 1337n, r0, r1]).map(n => n.toString(16).padStart(16, "0"));
  const payload = Buffer.from("05d4" + limbs.join(""), "hex");
  const sha256 = (data: Buffer) => createHash("sha256").update(data).digest();
  const checksum = sha256(sha256(payload)).subarray(0, 4);
  return { shieldedAddress: base58.encode(Buffer.concat([payload, checksum])),
    shieldedAddressHex: limbs.join(":"), npub: bech32.encode("npub", bech32.toWords(publicX)) };
}
