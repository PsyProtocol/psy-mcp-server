import assert from "node:assert/strict";
import { createECDH, createHash } from "node:crypto";
import { test } from "node:test";
import { bech32, base58 } from "@scure/base";
import poseidon from "poseidon-goldilocks-lite";
import { receiveAddress } from "../dist/receive-address.js";

test("receive address uses the Rust privacy-v0 vector and element-order encoding", () => {
  const key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
  const result = receiveAddress(key, 42);
  // Independent intermediate values from receive_secrets_match_wallet_privacy_v0_vector.
  const limbs = poseidon.hashNoPad([42n, 1337n, 13645174993047148726n, 4511703442179585548n]);
  assert.equal(result.shieldedAddressHex, limbs.map(n => n.toString(16).padStart(16, "0")).join(":"));
  const raw = Buffer.from(base58.decode(result.shieldedAddress));
  assert.equal(raw.subarray(0, 2).toString("hex"), "05d4");
  limbs.forEach((limb, i) => assert.equal(raw.readBigUInt64BE(2 + i * 8), limb));
  const digest = bytes => createHash("sha256").update(bytes).digest();
  assert.deepEqual(raw.subarray(34), digest(digest(raw.subarray(0, 34))).subarray(0, 4));
  const reference = createECDH("secp256k1");
  reference.setPrivateKey(Buffer.from("e8ac6b144dd32898bb614e516aa79b678f1687456c62db410be4397ab97f11fc", "hex"));
  const decoded = bech32.decode(result.npub);
  assert.equal(decoded.prefix, "npub");
  assert.deepEqual(Buffer.from(bech32.fromWords(decoded.words)), reference.getPublicKey(undefined, "compressed").subarray(1));
});
