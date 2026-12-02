// Escrow key attestation (issue #30): the verifier's Ed25519 proof key signs a
// statement naming the secp256k1 x-only Schnorr key it co-signs escrows with.
//
// Why: clients and contractors trust a verifier by its proof key (the
// `--trusted-key` list). The escrow, though, holds a different key, of a
// different type. Without a link between the two, anyone could put any key in
// the verifier's slot of an escrow and claim it is Stimuli Network's. The
// attestation is that link, checkable offline with node:crypto alone (no Kaspa
// SDK): a trusted proof key says "this x-only key is my escrow co-signing key on
// this network". Proofs carry it and name the escrow key they authorise
// (src/proof.ts), and the verifier refuses to co-sign for an escrow whose
// verifier key has no attestation from a trusted proof key (src/kaspa/policy.ts).
//
// Signed message: canonicalJson(statement), the same convention as proofs. The
// `schema` field keeps the two apart: a proof is only accepted with schema
// stimuli.proof/v1 and an attestation only with the schema below, so a
// signature over one can never be read as the other.
//
// The attestation does not prove that the attester holds the escrow private
// key; it is the proof-key holder's statement that the key is theirs. That is
// enough for the check that matters (an escrow's verifier key is one this
// verifier stands behind), and it lets the escrow key stay on a hardware
// signer: attesting needs only its public key (docs/key-custody.md).
import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { canonicalJson } from "./canonical.ts";
import { PREFIX, type Network } from "./kaspa/address.ts";
import { isXOnlyPublicKey } from "./kaspa/escrow-key.ts";
import { mainnetAllowed, MAINNET_REFUSED, type LegalGates } from "./compliance/gates.ts";

export const ESCROW_KEY_ATTESTATION_SCHEMA = "stimuli.escrow-key-attestation/v1";
export const ESCROW_KEY_PURPOSE = "kaspa-escrow-cosign";
export const ESCROW_KEY_TYPE = "secp256k1-schnorr-xonly";

export interface EscrowKeyStatement {
  schema: typeof ESCROW_KEY_ATTESTATION_SCHEMA;
  purpose: typeof ESCROW_KEY_PURPOSE;
  keyType: typeof ESCROW_KEY_TYPE;
  escrowPublicKey: string; // 32-byte x-only secp256k1 Schnorr key, lowercase hex
  network: Network;
  verifierPublicKey: string; // the attesting Ed25519 proof key, SPKI base64
  issuedAt: string; // ISO 8601
}

export interface EscrowKeyAttestation {
  statement: EscrowKeyStatement;
  signature: string; // Ed25519 over canonicalJson(statement), base64
}

export interface AttestationCheck {
  valid: boolean;
  reasons: string[];
}

/** Ed25519 public key (SPKI DER, base64) of a private key PEM or key object; refuses other key types. */
export function ed25519PublicKey(key: string | KeyObject): string {
  const k = typeof key === "string" ? createPrivateKey(key) : key;
  if (k.asymmetricKeyType !== "ed25519") throw new Error(`proof key must be an Ed25519 key, got ${k.asymmetricKeyType}`);
  const pub = k.type === "private" ? createPublicKey(k) : k;
  return (pub.export({ type: "spki", format: "der" }) as Buffer).toString("base64");
}

export function importEd25519Public(b64: string): KeyObject {
  return createPublicKey({ key: Buffer.from(b64, "base64"), format: "der", type: "spki" });
}

export function isNetwork(n: unknown): n is Network {
  return typeof n === "string" && Object.hasOwn(PREFIX, n);
}

/** The proof key (Ed25519 PEM) attests `escrowPublicKey` as its escrow co-signing key on `network`. */
export function attestEscrowKey(
  escrowPublicKey: string,
  network: Network,
  proofKeyPem: string,
  now = new Date(),
  opts: { allowMainnet?: boolean; gates?: LegalGates } = {},
): EscrowKeyAttestation {
  if (!isXOnlyPublicKey(escrowPublicKey)) throw new Error("escrow public key must be a 32-byte x-only key in lowercase hex");
  if (!isNetwork(network)) throw new Error(`unknown network ${String(network)}`);
  if (network === "kaspa-mainnet" && !mainnetAllowed(opts.allowMainnet, opts.gates)) {
    throw new Error(`refusing to attest a mainnet escrow key: ${MAINNET_REFUSED}`);
  }
  const key = createPrivateKey(proofKeyPem);
  const statement: EscrowKeyStatement = {
    schema: ESCROW_KEY_ATTESTATION_SCHEMA,
    purpose: ESCROW_KEY_PURPOSE,
    keyType: ESCROW_KEY_TYPE,
    escrowPublicKey,
    network,
    verifierPublicKey: ed25519PublicKey(key),
    issuedAt: now.toISOString(),
  };
  return { statement, signature: sign(null, Buffer.from(canonicalJson(statement)), key).toString("base64") };
}

export interface AttestationExpectations {
  /** Ed25519 proof keys allowed to attest (SPKI base64). When given, the signer must be one. */
  trustedKeys?: Iterable<string>;
  /** The signer must be exactly this proof key (e.g. the key that signed a proof). */
  verifierPublicKey?: string;
  /** The attested key must be this one (e.g. the verifier key in an escrow script). */
  escrowPublicKey?: string;
  network?: Network;
}

/** Everything to check before treating `escrowPublicKey` as the verifier's escrow key. Offline. */
export function verifyEscrowKeyAttestation(att: EscrowKeyAttestation, expect: AttestationExpectations = {}): AttestationCheck {
  const s = att?.statement;
  if (!s || s.schema !== ESCROW_KEY_ATTESTATION_SCHEMA)
    return { valid: false, reasons: [`not a ${ESCROW_KEY_ATTESTATION_SCHEMA} document`] };
  const reasons: string[] = [];
  if (s.purpose !== ESCROW_KEY_PURPOSE) reasons.push(`purpose must be ${ESCROW_KEY_PURPOSE}`);
  if (s.keyType !== ESCROW_KEY_TYPE) reasons.push(`keyType must be ${ESCROW_KEY_TYPE}`);
  if (!isXOnlyPublicKey(s.escrowPublicKey)) reasons.push("escrowPublicKey must be a 32-byte x-only key in lowercase hex");
  if (!isNetwork(s.network)) reasons.push("network is invalid");
  if (typeof s.issuedAt !== "string" || Number.isNaN(Date.parse(s.issuedAt))) reasons.push("issuedAt is not a date");
  try {
    const ok =
      typeof s.verifierPublicKey === "string" &&
      typeof att.signature === "string" &&
      verify(null, Buffer.from(canonicalJson(s)), importEd25519Public(s.verifierPublicKey), Buffer.from(att.signature, "base64"));
    if (!ok) reasons.push("signature is invalid");
  } catch {
    reasons.push("signature or public key is malformed");
  }
  if (expect.trustedKeys && ![...expect.trustedKeys].includes(s.verifierPublicKey)) reasons.push("attesting proof key is not trusted");
  if (expect.verifierPublicKey !== undefined && s.verifierPublicKey !== expect.verifierPublicKey)
    reasons.push("attested by a different proof key");
  if (expect.escrowPublicKey !== undefined && s.escrowPublicKey !== expect.escrowPublicKey.toLowerCase())
    reasons.push(`attests escrow key ${s.escrowPublicKey}, not ${expect.escrowPublicKey}`);
  if (expect.network !== undefined && s.network !== expect.network) reasons.push(`attested for ${s.network}, not ${expect.network}`);
  return { valid: reasons.length === 0, reasons };
}
