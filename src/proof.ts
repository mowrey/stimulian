import { createHash, createPrivateKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { ed25519PublicKey, importEd25519Public, verifyEscrowKeyAttestation, type EscrowKeyAttestation } from "./attestation.ts";
import { canonicalJson } from "./canonical.ts";
import { isXOnlyPublicKey } from "./kaspa/escrow-key.ts";
import type { CriterionResult } from "./criteria.ts";
import { specHash, type MilestoneSpec } from "./spec.ts";
import { mainnetAllowed, MAINNET_REFUSED, type LegalGates } from "./compliance/gates.ts";

export const PROOF_SCHEMA = "stimuli.proof/v1";

export interface ProofPayload {
  schema: typeof PROOF_SCHEMA;
  milestoneId: string;
  specSha256: string;
  repo: string;
  commit: string;
  contractor: string;
  payout: MilestoneSpec["payout"];
  results: CriterionResult[];
  passed: boolean;
  verifiedAt: string;
  verifierPublicKey: string; // Ed25519 SPKI, base64
  // The verifier's x-only secp256k1 Schnorr escrow key (hex) this proof
  // authorises a release with. Optional in v1 (older proofs have none); when
  // present the proof must carry an escrowKeyAttestation for it from
  // verifierPublicKey, and the co-signer requires it (src/kaspa/policy.ts).
  verifierEscrowKey?: string;
}

export interface MilestoneProof {
  payload: ProofPayload;
  digest: string; // sha256 of canonical payload, hex: what an escrow oracle co-signs against
  signature: string; // Ed25519 over the canonical payload, base64
  // The proof key's attestation of payload.verifierEscrowKey (src/attestation.ts).
  // Self-authenticating, so it sits outside the signed payload; the payload
  // binds it by naming the key.
  escrowKeyAttestation?: EscrowKeyAttestation;
}

export function generateVerifierKey(): { privatePem: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKey: ed25519PublicKey(publicKey),
  };
}

/** The Ed25519 proof public key (SPKI base64) of a proof private key PEM. */
export function proofPublicKey(privatePem: string): string {
  return ed25519PublicKey(privatePem);
}

export function buildPayload(
  spec: MilestoneSpec,
  commit: string,
  results: CriterionResult[],
  publicKey: string,
  now = new Date(),
  opts: { allowMainnet?: boolean; gates?: LegalGates; verifierEscrowKey?: string } = {},
): ProofPayload {
  // The verifier does not sign proofs for mainnet payouts until legal review.
  if (spec.payout.network === "kaspa-mainnet" && !mainnetAllowed(opts.allowMainnet, opts.gates)) {
    throw new Error(`refusing to sign a proof for a mainnet payout: ${MAINNET_REFUSED}`);
  }
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error("commit must be a full 40-character SHA");
  const ids = new Set(results.map((r) => r.id));
  const missing = spec.criteria.filter((c) => !ids.has(c.id)).map((c) => c.id);
  if (missing.length) throw new Error(`results missing for criteria: ${missing.join(", ")}`);
  if (opts.verifierEscrowKey !== undefined && !isXOnlyPublicKey(opts.verifierEscrowKey))
    throw new Error("verifierEscrowKey must be a 32-byte x-only key in lowercase hex");
  return {
    schema: PROOF_SCHEMA,
    milestoneId: spec.id,
    specSha256: specHash(spec),
    repo: spec.repo,
    commit,
    contractor: spec.contractor.github,
    payout: spec.payout,
    results,
    passed: results.every((r) => r.passed),
    verifiedAt: now.toISOString(),
    verifierPublicKey: publicKey,
    verifierEscrowKey: opts.verifierEscrowKey,
  };
}

// A proof that names an escrow key must ship with that key's attestation from
// the same proof key, for the payout network.
function escrowKeyReasons(proof: MilestoneProof): string[] {
  const p = proof.payload;
  const att = proof.escrowKeyAttestation;
  if (p.verifierEscrowKey === undefined)
    return att === undefined ? [] : ["escrow key attestation is not bound by the proof (no verifierEscrowKey)"];
  if (att === undefined) return ["proof names an escrow key but carries no escrow key attestation"];
  const check = verifyEscrowKeyAttestation(att, {
    verifierPublicKey: p.verifierPublicKey,
    escrowPublicKey: p.verifierEscrowKey,
    network: p.payout?.network,
  });
  return check.reasons.map((r) => `escrow key attestation: ${r}`);
}

export function signProof(payload: ProofPayload, privatePem: string, escrowKeyAttestation?: EscrowKeyAttestation): MilestoneProof {
  const key = createPrivateKey(privatePem);
  if (ed25519PublicKey(key) !== payload.verifierPublicKey) throw new Error("private key does not match verifierPublicKey");
  const msg = Buffer.from(canonicalJson(payload));
  const proof: MilestoneProof = {
    payload,
    digest: createHash("sha256").update(msg).digest("hex"),
    signature: sign(null, msg, key).toString("base64"),
  };
  if (escrowKeyAttestation !== undefined) proof.escrowKeyAttestation = escrowKeyAttestation;
  const bad = escrowKeyReasons(proof);
  if (bad.length) throw new Error(`refusing to sign: ${bad.join("; ")}`);
  return proof;
}

export interface ProofCheck {
  valid: boolean;
  reasons: string[];
}

// Everything a client, contractor, or escrow oracle must check before trusting a proof.
// `escrowKey`: the verifier key of the escrow the proof is meant to release
// (x-only hex). When given, the proof must name exactly that key, attested.
export function verifyProof(
  proof: MilestoneProof,
  opts: { spec?: MilestoneSpec; trustedKeys?: string[]; escrowKey?: string } = {},
): ProofCheck {
  const reasons: string[] = [];
  const p = proof?.payload;
  if (!p || p.schema !== PROOF_SCHEMA) return { valid: false, reasons: ["not a stimuli.proof/v1 document"] };
  const msg = Buffer.from(canonicalJson(p));
  if (createHash("sha256").update(msg).digest("hex") !== proof.digest) reasons.push("digest does not match payload");
  try {
    if (!verify(null, msg, importEd25519Public(p.verifierPublicKey), Buffer.from(proof.signature, "base64")))
      reasons.push("signature is invalid");
  } catch {
    reasons.push("signature or public key is malformed");
  }
  if (opts.trustedKeys && !opts.trustedKeys.includes(p.verifierPublicKey)) reasons.push("verifier key is not trusted");
  if (!p.passed || !p.results.every((r) => r.passed)) reasons.push("milestone did not pass every criterion");
  reasons.push(...escrowKeyReasons(proof));
  if (opts.escrowKey !== undefined) {
    if (p.verifierEscrowKey === undefined) reasons.push("proof does not name the verifier's escrow key");
    else if (p.verifierEscrowKey !== opts.escrowKey.toLowerCase())
      reasons.push(`proof authorises escrow key ${p.verifierEscrowKey}, not ${opts.escrowKey}`);
  }
  if (opts.spec) {
    if (specHash(opts.spec) !== p.specSha256) reasons.push("proof is for a different milestone spec");
    const ids = new Set(p.results.map((r) => r.id));
    for (const c of opts.spec.criteria) if (!ids.has(c.id)) reasons.push(`criterion ${c.id} has no result`);
  }
  return { valid: reasons.length === 0, reasons };
}
