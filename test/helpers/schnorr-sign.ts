// TEST-ONLY BIP-340 signer, so policy tests can produce the parties' message
// signatures without the WASM SDK. Production code never signs messages for a
// party (src/kaspa/schnorr.ts only verifies); test/kaspa-sdk.test.ts checks
// that the SDK's verifyMessage() accepts what this produces and vice versa.
import { createHash, randomBytes } from "node:crypto";
import { encodeAddress, VERSION } from "../../src/kaspa/address.ts";
import { bigFrom, bytes32, G, mod, N, personalMessageHash, pointMul, taggedHash, toHex } from "../../src/kaspa/schnorr.ts";

export interface TestParty {
  secretHex: string;
  xOnlyPublicKey: string;
  address: (prefix?: string) => string;
  signMessage: (message: string) => string;
}

export function schnorrSign(secretHex: string, msg: Uint8Array, aux: Uint8Array = new Uint8Array(32)): string {
  const d0 = bigFrom(Buffer.from(secretHex, "hex"));
  if (d0 <= 0n || d0 >= N) throw new Error("secret out of range");
  const Pt = pointMul(G, d0)!;
  const d = Pt.y % 2n === 0n ? d0 : N - d0;
  const px = bytes32(Pt.x);
  const t = bytes32(d ^ bigFrom(taggedHash("BIP0340/aux", aux)));
  const k0 = mod(bigFrom(taggedHash("BIP0340/nonce", t, px, msg)), N);
  if (k0 === 0n) throw new Error("nonce is zero");
  const R = pointMul(G, k0)!;
  const k = R.y % 2n === 0n ? k0 : N - k0;
  const rx = bytes32(R.x);
  const e = mod(bigFrom(taggedHash("BIP0340/challenge", rx, px, msg)), N);
  return toHex(rx) + toHex(bytes32(mod(k + e * d, N)));
}

/** A party with a fixed secret derived from `seed` (or a random one). */
export function testParty(seed?: string): TestParty {
  const secretHex = seed === undefined ? randomBytes(32).toString("hex") : createHash("sha256").update(seed).digest("hex");
  const xOnlyPublicKey = toHex(bytes32(pointMul(G, bigFrom(Buffer.from(secretHex, "hex")))!.x));
  return {
    secretHex,
    xOnlyPublicKey,
    address: (prefix = "kaspatest") => encodeAddress(prefix, VERSION.PubKey, Buffer.from(xOnlyPublicKey, "hex")),
    signMessage: (message) => schnorrSign(secretHex, personalMessageHash(message)),
  };
}
