// Verification of a Kaspa party's signed message (BIP-340 Schnorr over
// secp256k1), so the verifier can check the client's and the contractor's
// signatures on a dispute resolution record (src/kaspa/policy.ts) without
// loading the WASM SDK.
//
// What is checked is exactly what the official Kaspa SDK's signMessage()
// produces and verifyMessage() accepts (rusty-kaspa wallet/core/src/message.rs):
// a BIP-340 Schnorr signature by the x-only key, over the personal message hash
// BLAKE2b-256(key = "PersonalMessageSigningHash", message as UTF-8). The
// personal-message key keeps such a signature from ever being valid as a
// transaction signature. test/kaspa-sdk.test.ts cross-checks this module
// against the pinned SDK in both directions; test/schnorr.test.ts runs the
// BIP-340 reference vectors.
//
// This module only VERIFIES. It holds no private key and never signs:
// signatures come from the parties' own wallets (the Kaspa SDK's signMessage),
// in keeping with ADR 0001. Verification uses no secret, so plain bigint
// arithmetic (not constant time) is fine here.
import { createHash } from "node:crypto";
import { blake2b } from "./blake2b.ts";
import { decodeAddress, VERSION } from "./address.ts";

export const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const G: Point = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};

/** An affine secp256k1 point; null is the point at infinity. */
export type Point = { x: bigint; y: bigint } | null;

export const mod = (a: bigint, m = P): bigint => ((a % m) + m) % m;

function powMod(b: bigint, e: bigint, m = P): bigint {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

export function pointAdd(a: Point, b: Point): Point {
  if (a === null) return b;
  if (b === null) return a;
  if (a.x === b.x && mod(a.y + b.y) === 0n) return null;
  const l = a.x === b.x && a.y === b.y ? mod(3n * a.x * a.x * powMod(2n * a.y, P - 2n)) : mod((b.y - a.y) * powMod(b.x - a.x, P - 2n));
  const x = mod(l * l - a.x - b.x);
  return { x, y: mod(l * (a.x - x) - a.y) };
}

export function pointMul(p: Point, k: bigint): Point {
  let r: Point = null;
  let q = p;
  k = mod(k, N);
  while (k > 0n) {
    if (k & 1n) r = pointAdd(r, q);
    q = pointAdd(q, q);
    k >>= 1n;
  }
  return r;
}

/** The point with this x coordinate and even y (BIP-340 lift_x), or null if none. */
export function liftX(x: bigint): Point {
  if (x <= 0n || x >= P) return null;
  const c = mod(x * x * x + 7n);
  const y = powMod(c, (P + 1n) / 4n);
  if (mod(y * y) !== c) return null;
  return { x, y: y % 2n === 0n ? y : P - y };
}

export const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
export const bigFrom = (b: Uint8Array): bigint => (b.length === 0 ? 0n : BigInt("0x" + toHex(b)));
export const bytes32 = (n: bigint): Uint8Array => Buffer.from(n.toString(16).padStart(64, "0"), "hex");

/** BIP-340 tagged hash: SHA-256(SHA-256(tag) || SHA-256(tag) || data...). */
export function taggedHash(tag: string, ...data: Uint8Array[]): Uint8Array {
  const t = createHash("sha256").update(tag).digest();
  const h = createHash("sha256").update(t).update(t);
  for (const d of data) h.update(d);
  return h.digest();
}

const HEX64 = /^[0-9a-fA-F]{64}$/;
const HEX128 = /^[0-9a-fA-F]{128}$/;

/**
 * BIP-340 verify of a 64-byte signature (hex) by a 32-byte x-only key (hex) on
 * a 32-byte message. Returns false (never throws) on anything malformed.
 */
export function schnorrVerify(publicKeyHex: string, msg: Uint8Array, signatureHex: string): boolean {
  if (typeof publicKeyHex !== "string" || !HEX64.test(publicKeyHex)) return false;
  if (typeof signatureHex !== "string" || !HEX128.test(signatureHex)) return false;
  if (!(msg instanceof Uint8Array) || msg.length !== 32) return false;
  const pk = Buffer.from(publicKeyHex, "hex");
  const sig = Buffer.from(signatureHex, "hex");
  const pub = liftX(bigFrom(pk));
  if (pub === null) return false;
  const r = bigFrom(sig.subarray(0, 32));
  const s = bigFrom(sig.subarray(32));
  if (r >= P || s >= N) return false;
  const e = mod(bigFrom(taggedHash("BIP0340/challenge", sig.subarray(0, 32), pk, msg)), N);
  const R = pointAdd(pointMul(G, s), pointMul(pub, N - e));
  return R !== null && R.y % 2n === 0n && R.x === r;
}

const PERSONAL_MESSAGE_KEY = new TextEncoder().encode("PersonalMessageSigningHash");

/** The hash a Kaspa wallet's signMessage() signs: BLAKE2b-256 keyed by "PersonalMessageSigningHash". */
export function personalMessageHash(message: string): Uint8Array {
  return blake2b(new TextEncoder().encode(message), 32, PERSONAL_MESSAGE_KEY);
}

/** Does `signatureHex` verify as the Kaspa SDK's signMessage(message) by this x-only key? */
export function verifyKaspaMessage(message: string, signatureHex: string, publicKeyHex: string): boolean {
  if (typeof message !== "string") return false;
  return schnorrVerify(publicKeyHex, personalMessageHash(message), signatureHex);
}

/**
 * The x-only Schnorr key a Kaspa P2PK address pays (version PubKey). Throws for
 * anything else: an ECDSA or script-hash address has no Schnorr key a message
 * signature could be checked against.
 */
export function addressSchnorrKey(address: string): string {
  const d = decodeAddress(address);
  if (d.version !== VERSION.PubKey)
    throw new Error(
      d.version === VERSION.ScriptHash
        ? "it is a script-hash address, which has no single key to check a signature against"
        : "it is not a Schnorr pay-to-public-key address",
    );
  return toHex(d.payload);
}
