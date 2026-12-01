import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { encodeAddress, VERSION } from "../src/kaspa/address.ts";
import {
  scriptPublicKeyForAddress,
  serializeSilverArgs,
  STIMULI_ESCROW_CONTRACT,
  stimuliEscrowConstructorArgs,
  toHardkasEscrowFull,
} from "../src/kaspa/hardkas-mapping.ts";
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

test("StimuliEscrow constructor args: order, destinations with version, refund time", () => {
  const args = stimuliEscrowConstructorArgs(base, 1_798_761_600_000n);
  assert.equal(args.length, 8);
  assert.deepEqual(args[3], { kind: "bytes", value: [0, 0, 0x20, ...new Array(32).fill(4), 0xac] });
  assert.deepEqual(args[5], { kind: "int", value: "100000000" });
  assert.deepEqual(args[6], { kind: "bytes", value: new Array(32).fill(0xab) });
  assert.deepEqual(args[7], { kind: "int", value: "1798761600000" });
  assert.match(serializeSilverArgs(args), /\{"kind":"int","value":1798761600000\}\]$/);
});

test("StimuliEscrow refuses a DAA-score deadline", () => {
  assert.throws(() => stimuliEscrowConstructorArgs(base, 1_000_000n), /milliseconds/);
});

test("contracts/stimuli-escrow.sil keeps EscrowFull's branches and adds the deadline refund", () => {
  const src = readFileSync(new URL("../contracts/stimuli-escrow.sil", import.meta.url), "utf8");
  for (const entry of ["releaseToContractor", "refundClient", "mutualSettle", "refundAfterDeadline"]) {
    assert.match(src, new RegExp(`entry ${entry}\\(`));
  }
  assert.match(src, /temporal refundAt/);
  assert.match(src, /require\(tx\.time >= refundAt\);/);
});

// Compiles the contract when a pinned silverc v1.0.0 is available (SILVERC=/path/to/silverc).
test("StimuliEscrow compiles with silverc v1.0.0", { skip: !process.env.SILVERC }, () => {
  const dir = mkdtempSync(join(tmpdir(), "stimuli-escrow-"));
  const ctor = join(dir, "ctor.json");
  const out = join(dir, "out.json");
  writeFileSync(ctor, serializeSilverArgs(stimuliEscrowConstructorArgs(base, 1_798_761_600_000n)));
  execFileSync(process.env.SILVERC!, ["contracts/stimuli-escrow.sil", "--constructor-args", ctor, "-o", out]);
  const artifact = JSON.parse(readFileSync(out, "utf8")) as { contracts: Record<string, { entries: object }> };
  const entries = Object.keys(artifact.contracts[STIMULI_ESCROW_CONTRACT]!.entries).sort();
  assert.deepEqual(entries, ["mutualSettle", "refundAfterDeadline", "refundClient", "releaseToContractor"]);
});
