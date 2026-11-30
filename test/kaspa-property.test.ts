// Property-based tests for the hand-rolled Kaspa primitives (issue #16,
// docs/adr/0001-kaspa-transaction-approach.md): BLAKE2b, address encoding,
// script building and the escrow builder.
//
// No new dependency: inputs come from a small seeded PRNG so every run is
// reproducible. Set STIMULI_PROPERTY_SEED to try another seed and
// STIMULI_PROPERTY_RUNS to change the number of cases per property; a failure
// message always names the seed and the case that failed.
//
// These check invariants (round trips, canonical encoding, error detection)
// and agreement with independent references already available offline (Node's
// blake2b512). Cross-checks against the official Kaspa WASM SDK / rusty-kaspa
// are planned in the ADR and are not part of this file.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { decodeAddress, encodeAddress, VERSION } from "../src/kaspa/address.ts";
import { blake2b } from "../src/kaspa/blake2b.ts";
import { buildEscrow, buildRedeemScript, LOCK_TIME_THRESHOLD } from "../src/kaspa/escrow.ts";
import { disassemble, hex, OP, ScriptBuilder } from "../src/kaspa/script.ts";
import { LEGAL_GATES, mainnetAllowed } from "../src/compliance/gates.ts";

const SEED = Number(process.env.STIMULI_PROPERTY_SEED ?? 0x5717_0016) >>> 0;
const RUNS = Number(process.env.STIMULI_PROPERTY_RUNS ?? 200);

// mulberry32: tiny, fast, good enough for test-input generation (not crypto).
function prng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1)); // inclusive
  const bytes = (n: number) => Uint8Array.from({ length: n }, () => int(0, 255));
  const pick = <T>(xs: readonly T[]): T => xs[int(0, xs.length - 1)];
  const u64 = () => (BigInt(int(0, 0xffffffff)) << 32n) | BigInt(int(0, 0xffffffff));
  return { next, int, bytes, pick, u64 };
}

// Runs `prop` RUNS times with a fresh generator per case, so a failing case
// can be replayed from (seed, case index) alone.
function forAll(name: string, prop: (r: ReturnType<typeof prng>, i: number) => void, runs = RUNS): void {
  for (let i = 0; i < runs; i++) {
    const r = prng((SEED ^ Math.imul(i + 1, 0x9e3779b1)) >>> 0);
    try {
      prop(r, i);
    } catch (err) {
      throw new Error(`${name}: failed on case ${i} (STIMULI_PROPERTY_SEED=${SEED})`, { cause: err });
    }
  }
}

// Lengths around BLAKE2b's 128-byte block and the script push-size boundaries.
const BLAKE_EDGES = [0, 1, 63, 64, 65, 127, 128, 129, 255, 256, 257, 383, 384, 385];
const PUSH_EDGES = [0, 1, 2, 74, 75, 76, 254, 255, 256, 257, 520, 65_535, 65_536];

test("property: blake2b-512 agrees with Node's blake2b512 on random and boundary inputs", () => {
  for (const n of BLAKE_EDGES) {
    const data = prng(SEED + n).bytes(n);
    assert.equal(hex.to(blake2b(data, 64)), createHash("blake2b512").update(data).digest("hex"), `length ${n}`);
  }
  forAll("blake2b vs node", (r) => {
    const data = r.bytes(r.int(0, 1024));
    assert.equal(hex.to(blake2b(data, 64)), createHash("blake2b512").update(data).digest("hex"));
  });
});

test("property: blake2b output length, determinism, input sensitivity and no input mutation", () => {
  forAll("blake2b invariants", (r) => {
    const data = r.bytes(r.int(1, 400));
    const copy = Uint8Array.from(data);
    const outLen = r.int(1, 64);
    const d = blake2b(data, outLen);
    assert.equal(d.length, outLen);
    assert.deepEqual(blake2b(data, outLen), d);
    assert.deepEqual(data, copy, "input must not be mutated");
    // Digest length is part of BLAKE2b's parameter block, so a 32-byte digest
    // is not a prefix of the 64-byte one (checked from 8 bytes up so a chance
    // collision on a tiny digest cannot make the test flaky).
    if (outLen >= 8 && outLen < 64) assert.notDeepEqual(d, blake2b(data, 64).slice(0, outLen));
    // Flipping any one bit changes the 32-byte digest.
    const flipped = Uint8Array.from(data);
    flipped[r.int(0, flipped.length - 1)] ^= 1 << r.int(0, 7);
    assert.notDeepEqual(blake2b(flipped, 32), blake2b(data, 32));
    // Works on a subarray view with a non-zero byteOffset.
    const padded = new Uint8Array(data.length + 7);
    padded.set(data, 3);
    assert.deepEqual(blake2b(padded.subarray(3, 3 + data.length), outLen), d);
  });
  for (const bad of [0, 65, -1]) assert.throws(() => blake2b(new Uint8Array(1), bad), /outLen/);
});

const PREFIXES = ["kaspa", "kaspatest", "kaspasim", "kaspadev"] as const;
const VERSIONS = [
  [VERSION.PubKey, 32],
  [VERSION.PubKeyECDSA, 33],
  [VERSION.ScriptHash, 32],
] as const;
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

test("property: address encode/decode round-trips for every version and prefix", () => {
  forAll("address round trip", (r) => {
    const prefix = r.pick(PREFIXES);
    const [version, len] = r.pick(VERSIONS);
    const payload = r.bytes(len);
    const a = encodeAddress(prefix, version, payload);
    assert.equal(a, a.toLowerCase());
    assert.ok(a.startsWith(prefix + ":"));
    assert.match(a.slice(prefix.length + 1), new RegExp(`^[${CHARSET}]+$`));
    assert.deepEqual(decodeAddress(a), { prefix, version, payload });
    // Decoding accepts an all-uppercase address (bech32 is case-insensitive).
    assert.deepEqual(decodeAddress(a.toUpperCase()), { prefix, version, payload });
  });
});

test("property: address checksum catches any single-character substitution and a changed prefix", () => {
  forAll("address error detection", (r) => {
    const prefix = r.pick(PREFIXES);
    const [version, len] = r.pick(VERSIONS);
    const a = encodeAddress(prefix, version, r.bytes(len));
    const body = a.slice(prefix.length + 1);
    const pos = r.int(0, body.length - 1);
    const replacement = r.pick([...CHARSET].filter((c) => c !== body[pos]));
    const mutated = `${prefix}:${body.slice(0, pos)}${replacement}${body.slice(pos + 1)}`;
    assert.throws(() => decodeAddress(mutated), /checksum|payload length/);
    const otherPrefix = r.pick(PREFIXES.filter((p) => p !== prefix));
    assert.throws(() => decodeAddress(`${otherPrefix}:${body}`), /checksum/);
  });
});

test("property: address encoding refuses a payload length that does not fit the version", () => {
  forAll("address payload length", (r) => {
    const [version, len] = r.pick(VERSIONS);
    let wrong = r.int(0, 64);
    if (wrong === len) wrong = len + 1;
    assert.throws(() => encodeAddress("kaspatest", version, new Uint8Array(wrong)), /payload/);
  });
});

test("fuzz: decodeAddress on random strings only ever throws a plain Error", () => {
  forAll("address fuzz", (r) => {
    const alphabet = CHARSET + "bio1QPZ:-";
    const s = r.pick(PREFIXES) + ":" + Array.from({ length: r.int(0, 70) }, () => alphabet[r.int(0, alphabet.length - 1)]).join("");
    try {
      const d = decodeAddress(s);
      // Anything accepted must re-encode to the same (lowercased) string.
      assert.equal(encodeAddress(d.prefix, d.version, d.payload), s.toLowerCase());
    } catch (err) {
      assert.ok(err instanceof Error && !(err instanceof TypeError) && !(err instanceof RangeError), String(err));
    }
  });
});

// Expected push encoding per rusty-kaspa ScriptBuilder::add_data (canonical).
function expectedPush(data: Uint8Array): string {
  const n = data.length;
  if (n === 0) return "00";
  if (n === 1 && data[0] >= 1 && data[0] <= 16) return (OP.OP_1 - 1 + data[0]).toString(16);
  if (n === 1 && data[0] === 0x81) return "4f";
  const le = (v: number, w: number) => hex.to(Uint8Array.from({ length: w }, (_, i) => (v >>> (8 * i)) & 0xff));
  const prefix = n <= 75 ? le(n, 1) : n <= 0xff ? "4c" + le(n, 1) : n <= 0xffff ? "4d" + le(n, 2) : "4e" + le(n, 4);
  return prefix + hex.to(data);
}

test("property: script data pushes use the smallest canonical opcode at every size boundary", () => {
  for (const n of PUSH_EDGES) {
    const data = prng(SEED + n).bytes(n);
    assert.equal(hex.to(new ScriptBuilder().addData(data).build()), expectedPush(data), `length ${n}`);
  }
  forAll("script push", (r) => {
    const data = r.next() < 0.2 ? Uint8Array.of(r.pick([0, 1, 16, 17, 0x81, 0x80])) : r.bytes(r.int(0, 600));
    assert.equal(hex.to(new ScriptBuilder().addData(data).build()), expectedPush(data));
  });
});

test("property: disassemble(build(pushes)) recovers each pushed item", () => {
  forAll("script round trip", (r) => {
    const b = new ScriptBuilder();
    const want: string[] = [];
    for (let k = r.int(1, 8); k > 0; k--) {
      // Two bytes or more so no push collapses into OP_n / OP_0.
      const data = r.bytes(r.pick([2, 32, 33, 75, 76, 300]));
      b.addData(data);
      want.push(hex.to(data));
      if (r.next() < 0.5) {
        const op = r.pick([OP.OP_DROP, OP.OP_IF, OP.OP_ELSE, OP.OP_ENDIF, OP.OP_CHECKSIG, OP.OP_CHECKMULTISIG, OP.OP_CHECKLOCKTIMEVERIFY]);
        b.addOp(op);
        want.push(Object.entries(OP).find(([, v]) => v === op)![0]);
      }
    }
    assert.equal(disassemble(b.build()), want.join(" "));
  });
});

test("property: lock times are trimmed little-endian u64 pushes that decode back to the value", () => {
  forAll("lock time", (r) => {
    const v = r.pick([r.u64(), BigInt(r.int(17, 0xffff)), LOCK_TIME_THRESHOLD + BigInt(r.int(0, 1e9)), (1n << 64n) - 1n]);
    const script = new ScriptBuilder().addLockTime(v).build();
    const len = script[0];
    assert.ok(len >= 1 && len <= 8, "pushes 1..8 bytes");
    assert.equal(script.length, 1 + len);
    assert.notEqual(script[len], 0, "no trailing zero byte");
    let back = 0n;
    for (let i = len; i >= 1; i--) back = (back << 8n) | BigInt(script[i]);
    assert.equal(back, v);
  });
  assert.throws(() => new ScriptBuilder().addLockTime(-1n), /u64/);
  assert.throws(() => new ScriptBuilder().addLockTime(1n << 64n), /u64/);
});

test("fuzz: disassemble on random bytes returns text or throws a plain Error", () => {
  forAll("disassemble fuzz", (r) => {
    const s = r.bytes(r.int(0, 80));
    try {
      assert.equal(typeof disassemble(s), "string");
    } catch (err) {
      assert.ok(err instanceof Error && /malformed push/.test(err.message), String(err));
    }
  });
});

const key32 = (r: ReturnType<typeof prng>) => hex.to(r.bytes(32));

test("property: escrow address, script public key and redeem script stay consistent", () => {
  forAll(
    "escrow invariants",
    (r) => {
      const [c, k] = [key32(r), key32(r)];
      let v = key32(r);
      while (new Set([c, k, v]).size < 3) v = key32(r);
      const p = {
        specSha256: hex.to(r.bytes(32)),
        clientPubKey: c,
        contractorPubKey: k,
        verifierPubKey: v,
        refundLockTime: BigInt(r.int(1, 2 ** 40)),
        network: r.pick(["kaspa-testnet-10", "kaspa-testnet-11"] as const),
      };
      const e = buildEscrow(p);
      const redeem = hex.from(e.redeemScript);
      assert.deepEqual(redeem, buildRedeemScript(p));
      const hash = blake2b(redeem, 32);
      assert.deepEqual(decodeAddress(e.address), { prefix: "kaspatest", version: VERSION.ScriptHash, payload: hash });
      assert.equal(e.scriptPublicKey, "aa20" + hex.to(hash) + "87");
      assert.equal(e.asm, disassemble(redeem));
      // Keys appear in the fixed order client, contractor, verifier, and the client again in the refund branch.
      assert.ok(e.asm.startsWith(`${p.specSha256} OP_DROP OP_IF OP_2 ${c} ${k} ${v} OP_3 OP_CHECKMULTISIG OP_ELSE `));
      assert.ok(e.asm.endsWith(`OP_CHECKLOCKTIMEVERIFY ${c} OP_CHECKSIG OP_ENDIF`));
      // Mainnet stays refused with the repository's own gates, opt-in or not.
      assert.throws(() => buildEscrow({ ...p, network: "kaspa-mainnet" }), /testnet-only/);
      assert.throws(() => buildEscrow({ ...p, network: "kaspa-mainnet", allowMainnet: true }), /testnet-only/);
    },
    100,
  );
});

test("mainnet legal gates are hard-coded off and frozen", () => {
  assert.equal(LEGAL_GATES.mainnetLegalReviewComplete, false);
  assert.equal(LEGAL_GATES.feesAttorneySignoff, false);
  assert.ok(Object.isFrozen(LEGAL_GATES));
  assert.equal(mainnetAllowed(true), false);
  assert.equal(mainnetAllowed(undefined), false);
});
