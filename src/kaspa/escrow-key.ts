// The verifier's escrow co-signing key (issue #30).
//
// Kaspa escrows (the P2SH escrow in ./escrow.ts and StimuliEscrow in
// contracts/stimuli-escrow.sil) take a 32-byte x-only secp256k1 Schnorr key for
// the verifier. That key is a different key, of a different type, from the
// Ed25519 key that signs milestone proofs (src/proof.ts); the proof key only
// vouches for it with an attestation (src/attestation.ts).
//
// This file only generates and loads the key, with node:crypto's secp256k1 (an
// OpenSSL curve), and reads the x-only public key off it: x-only is the X
// coordinate of the public point, which is what BIP-340 and Kaspa use whatever
// the parity of Y. It never signs. Escrow signatures come from the pinned Kaspa
// WASM SDK (ADR 0001): pass `privateKeyHex` to `new sdk.PrivateKey(...)` and
// sign with src/kaspa/transactions.ts. test/kaspa-sdk.test.ts checks that the
// SDK derives the same x-only key from it.
//
// Custody: docs/key-custody.md. Testnet keys are 0600 PEM files that are never
// committed; on mainnet the key lives on a hardware signer and only its public
// key is ever attested, so nothing here is used for mainnet keys.
import { createPrivateKey, generateKeyPairSync, type KeyObject } from "node:crypto";

export const ESCROW_KEY_CURVE = "secp256k1";

export interface EscrowKey {
  /** 32-byte secp256k1 secret, hex: what the Kaspa SDK's PrivateKey takes. Keep it secret. */
  privateKeyHex: string;
  /** 32-byte x-only Schnorr public key, lowercase hex: what goes in the escrow script. */
  xOnlyPublicKey: string;
}

export function isXOnlyPublicKey(h: unknown): h is string {
  return typeof h === "string" && /^[0-9a-f]{64}$/.test(h);
}

function jwkHex(b64url: string | undefined, what: string): string {
  const b = Buffer.from(b64url ?? "", "base64url");
  if (b.length !== 32) throw new Error(`escrow key ${what} is not 32 bytes`);
  return b.toString("hex");
}

function fromKeyObject(k: KeyObject): EscrowKey {
  if (k.type !== "private") throw new Error("escrow key must be a private key");
  if (k.asymmetricKeyType !== "ec" || k.asymmetricKeyDetails?.namedCurve !== ESCROW_KEY_CURVE) {
    const kind = k.asymmetricKeyType === "ec" ? `ec ${k.asymmetricKeyDetails?.namedCurve}` : k.asymmetricKeyType;
    throw new Error(
      `escrow key must be a secp256k1 key, got ${kind}; the escrow key is separate from the Ed25519 proof key (stimulian escrow-keygen)`,
    );
  }
  const jwk = k.export({ format: "jwk" });
  return { privateKeyHex: jwkHex(jwk.d, "secret"), xOnlyPublicKey: jwkHex(jwk.x, "public key") };
}

/** A new secp256k1 escrow key as PKCS#8 PEM (write it 0600), and its x-only public key. */
export function generateEscrowKey(): { privatePem: string; xOnlyPublicKey: string } {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: ESCROW_KEY_CURVE });
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    xOnlyPublicKey: fromKeyObject(privateKey).xOnlyPublicKey,
  };
}

/** Load an escrow key PEM. Refuses anything but a secp256k1 private key (an Ed25519 proof key included). */
export function loadEscrowKey(pem: string): EscrowKey {
  let k: KeyObject;
  try {
    k = createPrivateKey(pem);
  } catch (e) {
    throw new Error(`escrow key is not a readable private key PEM (${(e as Error).message})`, { cause: e });
  }
  return fromKeyObject(k);
}
