// The verifier's secp256k1 escrow key and its attestation by the Ed25519 proof
// key (issue #30). Offline, node:crypto only; the SDK cross-check that the SDK
// derives the same x-only key is in test/kaspa-sdk.test.ts.
import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import {
  attestEscrowKey,
  ed25519PublicKey,
  ESCROW_KEY_ATTESTATION_SCHEMA,
  verifyEscrowKeyAttestation,
  type EscrowKeyAttestation,
} from "../src/attestation.ts";
import { canonicalJson } from "../src/canonical.ts";
import type { CriterionResult } from "../src/criteria.ts";
import { generateEscrowKey, isXOnlyPublicKey, loadEscrowKey } from "../src/kaspa/escrow-key.ts";
import { buildPayload, generateVerifierKey, signProof, verifyProof } from "../src/proof.ts";
import { validateSpec, type MilestoneSpec } from "../src/spec.ts";

const NOW = new Date("2026-12-01T12:00:00Z");
const PROOF_KEY = generateVerifierKey();
const ESCROW = generateEscrowKey();

test("escrow key: secp256k1, x-only public key is 32 bytes hex, loads back to the same key", () => {
  assert.ok(isXOnlyPublicKey(ESCROW.xOnlyPublicKey));
  assert.match(ESCROW.privatePem, /BEGIN PRIVATE KEY/);
  const loaded = loadEscrowKey(ESCROW.privatePem);
  assert.equal(loaded.xOnlyPublicKey, ESCROW.xOnlyPublicKey);
  assert.match(loaded.privateKeyHex, /^[0-9a-f]{64}$/);
  // x-only = X coordinate of the public point, whatever the parity of Y.
  const spki = createPublicKey(ESCROW.privatePem).export({ type: "spki", format: "der" }) as Buffer;
  const point = spki.subarray(spki.length - 65); // 0x04 || X || Y
  assert.equal(point[0], 0x04);
  assert.equal(point.subarray(1, 33).toString("hex"), ESCROW.xOnlyPublicKey);
  assert.notEqual(generateEscrowKey().xOnlyPublicKey, ESCROW.xOnlyPublicKey);
});

test("escrow key: refuses the Ed25519 proof key, other curves, public keys and junk", () => {
  assert.throws(() => loadEscrowKey(PROOF_KEY.privatePem), /must be a secp256k1 key, got ed25519; the escrow key is separate/);
  const p256 = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  assert.throws(() => loadEscrowKey(p256), /got ec prime256v1/);
  const pub = createPublicKey(ESCROW.privatePem).export({ type: "spki", format: "pem" }).toString();
  assert.throws(() => loadEscrowKey(pub), /not a readable private key/);
  assert.throws(() => loadEscrowKey("nope"), /not a readable private key/);
  assert.equal(isXOnlyPublicKey("02" + ESCROW.xOnlyPublicKey), false);
  assert.equal(isXOnlyPublicKey(ESCROW.xOnlyPublicKey.toUpperCase()), false);
});

test("attestation: the proof key signs a canonical statement binding key, network and purpose", () => {
  const att = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-10", PROOF_KEY.privatePem, NOW);
  assert.deepEqual(att.statement, {
    schema: ESCROW_KEY_ATTESTATION_SCHEMA,
    purpose: "kaspa-escrow-cosign",
    keyType: "secp256k1-schnorr-xonly",
    escrowPublicKey: ESCROW.xOnlyPublicKey,
    network: "kaspa-testnet-10",
    verifierPublicKey: PROOF_KEY.publicKey,
    issuedAt: NOW.toISOString(),
  });
  assert.equal(ed25519PublicKey(PROOF_KEY.privatePem), PROOF_KEY.publicKey);
  // Canonical form: key order does not change the signed message.
  const reordered = Object.fromEntries(Object.entries(att.statement).reverse()) as EscrowKeyAttestation["statement"];
  assert.equal(canonicalJson(reordered), canonicalJson(att.statement));
  assert.deepEqual(verifyEscrowKeyAttestation({ ...att, statement: reordered }), { valid: true, reasons: [] });
  assert.deepEqual(
    verifyEscrowKeyAttestation(att, {
      trustedKeys: [PROOF_KEY.publicKey],
      verifierPublicKey: PROOF_KEY.publicKey,
      escrowPublicKey: ESCROW.xOnlyPublicKey,
      network: "kaspa-testnet-10",
    }),
    { valid: true, reasons: [] },
  );
  // Survives a JSON round trip (it is stored as a file).
  assert.equal(verifyEscrowKeyAttestation(JSON.parse(JSON.stringify(att))).valid, true);
});

test("attestation: tampering, wrong signer, wrong key, wrong network and bad input are caught", () => {
  const att = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-10", PROOF_KEY.privatePem, NOW);
  const other = generateVerifierKey();
  const otherEscrow = generateEscrowKey().xOnlyPublicKey;
  const edit = (over: Partial<EscrowKeyAttestation["statement"]>) =>
    verifyEscrowKeyAttestation({ ...att, statement: { ...att.statement, ...over } });
  assert.match(edit({ escrowPublicKey: otherEscrow }).reasons.join(), /signature is invalid/);
  assert.match(edit({ network: "kaspa-testnet-11" }).reasons.join(), /signature is invalid/);
  assert.match(edit({ verifierPublicKey: other.publicKey }).reasons.join(), /signature is invalid/);
  assert.match(edit({ verifierPublicKey: "AAAA" }).reasons.join(), /malformed/);
  assert.match(edit({ purpose: "x" as "kaspa-escrow-cosign" }).reasons.join(), /purpose must be/);
  assert.match(edit({ keyType: "ed25519" as "secp256k1-schnorr-xonly" }).reasons.join(), /keyType must be/);
  assert.match(edit({ escrowPublicKey: "zz" }).reasons.join(), /escrowPublicKey must be/);
  assert.match(edit({ issuedAt: "yesterday" }).reasons.join(), /issuedAt is not a date/);
  assert.match(edit({ network: "kaspa-devnet" as "kaspa-testnet-10" }).reasons.join(), /network is invalid/);
  assert.deepEqual(verifyEscrowKeyAttestation({} as EscrowKeyAttestation).reasons, [`not a ${ESCROW_KEY_ATTESTATION_SCHEMA} document`]);
  assert.match(verifyEscrowKeyAttestation({ ...att, signature: "" }).reasons.join(), /signature is invalid/);

  assert.match(verifyEscrowKeyAttestation(att, { trustedKeys: [other.publicKey] }).reasons.join(), /not trusted/);
  assert.match(verifyEscrowKeyAttestation(att, { verifierPublicKey: other.publicKey }).reasons.join(), /different proof key/);
  assert.match(verifyEscrowKeyAttestation(att, { escrowPublicKey: otherEscrow }).reasons.join(), /not [0-9a-f]{64}/);
  assert.match(verifyEscrowKeyAttestation(att, { network: "kaspa-testnet-11" }).reasons.join(), /attested for kaspa-testnet-10/);

  // A proof signature cannot be passed off as an attestation, nor the reverse: the schemas differ.
  assert.throws(() => attestEscrowKey("AB".repeat(32), "kaspa-testnet-10", PROOF_KEY.privatePem), /lowercase hex/);
  assert.throws(
    () => attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-devnet" as "kaspa-testnet-10", PROOF_KEY.privatePem),
    /unknown network/,
  );
  assert.throws(() => attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-mainnet", PROOF_KEY.privatePem), /refusing to attest a mainnet/);
  // The escrow key cannot attest: it is not an Ed25519 key.
  assert.throws(() => attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-10", ESCROW.privatePem), /must be an Ed25519 key/);
});

function spec(network: MilestoneSpec["payout"]["network"] = "kaspa-testnet-10"): MilestoneSpec {
  return validateSpec({
    schema: "stimuli.milestone/v1",
    id: "m30",
    title: "Escrow key",
    repo: "client/app",
    client: { name: "Client" },
    contractor: { github: "student" },
    payout: { amountSompi: "100000000", network },
    criteria: [{ id: "readme", type: "file_exists", path: "README.md" }],
  });
}
const RESULTS: CriterionResult[] = [{ id: "readme", type: "file_exists", passed: true, detail: "ok" }];
const SHA = "a".repeat(40);

test("proof: names the attested escrow key it authorises; verifyProof checks the attestation", () => {
  const att = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-10", PROOF_KEY.privatePem, NOW);
  const payload = buildPayload(spec(), SHA, RESULTS, PROOF_KEY.publicKey, NOW, { verifierEscrowKey: ESCROW.xOnlyPublicKey });
  const proof = signProof(payload, PROOF_KEY.privatePem, att);
  assert.equal(proof.payload.verifierEscrowKey, ESCROW.xOnlyPublicKey);
  assert.deepEqual(proof.escrowKeyAttestation, att);
  assert.deepEqual(verifyProof(proof, { spec: spec(), trustedKeys: [PROOF_KEY.publicKey], escrowKey: ESCROW.xOnlyPublicKey }), {
    valid: true,
    reasons: [],
  });

  // The proof is bound to the key: another escrow key is refused.
  const otherEscrow = generateEscrowKey().xOnlyPublicKey;
  assert.match(verifyProof(proof, { escrowKey: otherEscrow }).reasons.join(), /authorises escrow key/);
  // Dropping or swapping the attestation is caught.
  assert.match(verifyProof({ ...proof, escrowKeyAttestation: undefined }).reasons.join(), /carries no escrow key attestation/);
  const forOther = attestEscrowKey(otherEscrow, "kaspa-testnet-10", PROOF_KEY.privatePem, NOW);
  assert.match(verifyProof({ ...proof, escrowKeyAttestation: forOther }).reasons.join(), /escrow key attestation: attests escrow key/);
  const byOther = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-10", generateVerifierKey().privatePem, NOW);
  assert.match(verifyProof({ ...proof, escrowKeyAttestation: byOther }).reasons.join(), /different proof key/);
  const tn11 = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-11", PROOF_KEY.privatePem, NOW);
  assert.match(verifyProof({ ...proof, escrowKeyAttestation: tn11 }).reasons.join(), /attested for kaspa-testnet-11/);
  // Changing the named key breaks the proof signature.
  const edited = { ...proof, payload: { ...proof.payload, verifierEscrowKey: otherEscrow }, escrowKeyAttestation: forOther };
  assert.match(verifyProof(edited).reasons.join(), /signature is invalid/);
});

test("proof: older proofs without an escrow key still verify, but cannot satisfy an escrow key check", () => {
  const plain = signProof(buildPayload(spec(), SHA, RESULTS, PROOF_KEY.publicKey, NOW), PROOF_KEY.privatePem);
  assert.equal("verifierEscrowKey" in plain.payload && plain.payload.verifierEscrowKey !== undefined, false);
  assert.equal(verifyProof(plain).valid, true);
  assert.match(verifyProof(plain, { escrowKey: ESCROW.xOnlyPublicKey }).reasons.join(), /does not name the verifier's escrow key/);
  const att = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-10", PROOF_KEY.privatePem, NOW);
  assert.match(verifyProof({ ...plain, escrowKeyAttestation: att }).reasons.join(), /not bound by the proof/);
});

test("proof: signProof refuses a missing, foreign or mismatched attestation, and a malformed key", () => {
  const payload = buildPayload(spec(), SHA, RESULTS, PROOF_KEY.publicKey, NOW, { verifierEscrowKey: ESCROW.xOnlyPublicKey });
  assert.throws(() => signProof(payload, PROOF_KEY.privatePem), /carries no escrow key attestation/);
  const byOther = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-10", generateVerifierKey().privatePem, NOW);
  assert.throws(() => signProof(payload, PROOF_KEY.privatePem, byOther), /different proof key/);
  const tn11 = attestEscrowKey(ESCROW.xOnlyPublicKey, "kaspa-testnet-11", PROOF_KEY.privatePem, NOW);
  assert.throws(() => signProof(payload, PROOF_KEY.privatePem, tn11), /attested for kaspa-testnet-11/);
  assert.throws(
    () => buildPayload(spec(), SHA, RESULTS, PROOF_KEY.publicKey, NOW, { verifierEscrowKey: "02" + ESCROW.xOnlyPublicKey }),
    /verifierEscrowKey must be/,
  );
  // The secp256k1 escrow key cannot sign proofs.
  assert.throws(() => signProof(payload, ESCROW.privatePem), /must be an Ed25519 key/);
});
