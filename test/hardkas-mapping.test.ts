import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeAddress, VERSION } from "../src/kaspa/address.ts";
import { scriptPublicKeyForAddress, toHardkasEscrowFull } from "../src/kaspa/hardkas-mapping.ts";
import { hex } from "../src/kaspa/script.ts";

const k = (b: number): string => hex.to(new Uint8Array(32).fill(b));
const addr = (b: number, version: number = VERSION.PubKey): string => encodeAddress("kaspatest", version, new Uint8Array(32).fill(b));

const base = {
  specSha256: "ab".repeat(32),
  clientPubKey: k(1),
  contractorPubKey: k(2),
  verifierPubKey: k(3),
  clientPayoutAddress: addr(4),
  contractorPayoutAddress: addr(5),
  principalSompi: 100_000_000n,
};

test("maps roles, spec hash as nonce, and principal", () => {
  const c = toHardkasEscrowFull(base, { acceptNoTimeoutRefund: true });
  assert.equal(c.version, "v2");
  assert.equal(c.mode, "full");
  assert.equal(c.buyer.publicKeyHex, k(1));
  assert.equal(c.seller.publicKeyHex, k(2));
  assert.equal(c.arbiter.publicKeyHex, k(3));
  assert.equal(c.escrowNonce, base.specSha256);
  assert.equal(c.principal, "100000000");
  assert.equal(c.buyerDestinationSpk, "20" + k(4) + "ac");
  assert.equal(c.sellerDestinationSpk, "20" + k(5) + "ac");
  assert.equal(c.feeBudgetSompi, undefined);
});

test("refuses to drop the timeout refund silently", () => {
  assert.throws(() => toHardkasEscrowFull(base, { acceptNoTimeoutRefund: false }), /timeout refund/);
});

test("P2SH payout address maps to OP_BLAKE2B <hash> OP_EQUAL", () => {
  assert.equal(scriptPublicKeyForAddress(addr(6, VERSION.ScriptHash)), "aa20" + k(6) + "87");
});

test("refuses mainnet addresses", () => {
  const main = encodeAddress("kaspa", VERSION.PubKey, new Uint8Array(32).fill(7));
  assert.throws(() => scriptPublicKeyForAddress(main), /testnet only/);
});

test("refuses bad input", () => {
  const ok = { acceptNoTimeoutRefund: true };
  assert.throws(() => toHardkasEscrowFull({ ...base, specSha256: "xyz" }, ok), /specSha256/);
  assert.throws(() => toHardkasEscrowFull({ ...base, contractorPubKey: k(1) }, ok), /must all differ/);
  assert.throws(() => toHardkasEscrowFull({ ...base, principalSompi: 0n }, ok), /positive/);
  assert.throws(() => toHardkasEscrowFull({ ...base, contractorPayoutAddress: addr(4) }, ok), /must differ/);
});
