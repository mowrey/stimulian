// Regression vectors for the decoding quirks logged in
// docs/adr/0001-kaspa-transaction-approach.md (issue #16): non-canonical address
// padding, upper/mixed case, a second ':' in an address, and `disassemble` on
// scripts whose PUSHDATA length field is cut off. Offline, fixed strings only.
//
// Case handling matches rusty-kaspa: `TryFrom<&str> for Prefix` matches the
// prefix exactly in lowercase and REV_CHARSET in crypto/addresses/src/bech32.rs
// maps only lowercase characters, so any uppercase character is refused.
// Padding is stricter than rusty-kaspa, whose conv5to8 drops the padding bits
// without checking them; refusing them only rejects strings no encoder emits.
import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeAddress, encodeAddress, VERSION } from "../src/kaspa/address.ts";
import { disassemble, hex } from "../src/kaspa/script.ts";

// Version 0 (PubKey), payload 00 01 02 ... 1f on the testnet prefix.
const PAYLOAD = Uint8Array.from({ length: 32 }, (_, i) => i);
const CANONICAL = "kaspatest:qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7an5vlrr8";
// Same 53 payload characters with the one unused padding bit of the last group
// set ('7' -> 'l'), checksum recomputed. The old decoder returned PAYLOAD.
const PADDING_BIT_SET = "kaspatest:qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50plwsd8xqsx";
// Canonical payload characters plus one extra zero group ('q'), checksum
// recomputed. The old decoder dropped the extra group and returned PAYLOAD.
const EXTRA_GROUP = "kaspatest:qqqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7qg6604dau";

test("regression vectors: canonical vector still encodes and decodes", () => {
  assert.equal(encodeAddress("kaspatest", VERSION.PubKey, PAYLOAD), CANONICAL);
  assert.deepEqual(decodeAddress(CANONICAL), { prefix: "kaspatest", version: VERSION.PubKey, payload: PAYLOAD });
});

test("regression: non-canonical padding is rejected", () => {
  assert.throws(() => decodeAddress(PADDING_BIT_SET), /non-canonical address: padding bits are not zero/);
  assert.throws(() => decodeAddress(EXTRA_GROUP), /non-canonical address: extra 5-bit group/);
});

test("regression: all-uppercase and mixed-case addresses are rejected (rusty-kaspa is lowercase-only)", () => {
  const body = CANONICAL.slice("kaspatest:".length);
  for (const a of [
    CANONICAL.toUpperCase(),
    `KASPATEST:${body}`,
    `kaspatest:${body.toUpperCase()}`,
    `Kaspatest:${body}`,
    `kaspatest:${body.slice(0, 10)}${body.slice(10, 11).toUpperCase()}${body.slice(11)}`,
  ]) {
    assert.throws(() => decodeAddress(a), /must be lowercase/, a);
  }
});

test("regression: a second ':' is part of the body, not silently dropped", () => {
  assert.throws(() => decodeAddress(`${CANONICAL}:junk`), /invalid character ":"/);
  assert.throws(() => decodeAddress(`kaspatest::${CANONICAL.slice("kaspatest:".length)}`), /invalid character ":"/);
});

test("regression: disassemble throws on a truncated PUSHDATA length instead of printing a bare opcode or empty push", () => {
  for (const s of ["4c", "4d", "4d05", "4e", "4e0100", "aa4c", "4d0000ac4e000000"]) {
    assert.throws(() => disassemble(hex.from(s)), /malformed push: truncated length/, s);
  }
  // Truncated data after a complete length field still throws as before.
  assert.throws(() => disassemble(hex.from("4c03aabb")), /malformed push/);
  // Complete PUSHDATA length fields (here zero-length pushes) do not throw.
  for (const s of ["4c00", "4d0000ac", "4e00000000"]) assert.doesNotThrow(() => disassemble(hex.from(s)), s);
});
