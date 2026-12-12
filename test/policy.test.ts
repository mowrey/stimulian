import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeAddress, VERSION } from "../src/kaspa/address.ts";
import { PLATFORM_FEE_FROM_ESCROW, verifierCosignDecision, type CosignPolicy, type CosignRequest } from "../src/kaspa/policy.ts";
import { generateEscrowKey } from "../src/kaspa/escrow-key.ts";
import { attestEscrowKey } from "../src/attestation.ts";
import { generateVerifierKey } from "../src/proof.ts";
import { parseDenylist, screenAddresses } from "../src/compliance/screening.ts";

const addr = (n: number, prefix = "kaspatest") => encodeAddress(prefix, VERSION.PubKey, new Uint8Array(32).fill(n));
const CONTRACTOR = addr(1);
const CLIENT = addr(2);
const STIMULI = addr(3);
const STRANGER = addr(4);
const SPEC = "ab".repeat(32);

// The verifier's Ed25519 proof key attests its secp256k1 escrow key (issue #30).
const PROOF_KEY = generateVerifierKey();
const ESCROW_KEY = generateEscrowKey().xOnlyPublicKey;
const ATTESTATION = attestEscrowKey(ESCROW_KEY, "kaspa-testnet-10", PROOF_KEY.privatePem);

const release = (over: Partial<CosignRequest> = {}): CosignRequest => ({
  network: "kaspa-testnet-10",
  specSha256: SPEC,
  cosignWith: "contractor",
  outputs: [{ address: CONTRACTOR, amountSompi: 100_000_000n }],
  contractorAddress: CONTRACTOR,
  clientAddress: CLIENT,
  proof: { valid: true, specSha256: SPEC, verifierEscrowKey: ESCROW_KEY },
  verifierEscrowKey: ESCROW_KEY,
  escrowKeyAttestation: ATTESTATION,
  ...over,
});

// Every decision runs with the verifier's own proof key trusted.
const decide = (req: CosignRequest, policy: CosignPolicy = {}) =>
  verifierCosignDecision(req, { trustedProofKeys: [PROOF_KEY.publicKey], ...policy });

test("proof-backed release to the contractor is allowed", () => {
  assert.deepEqual(decide(release()), { allow: true, reasons: [] });
  // change back to the client is fine
  const d = decide(
    release({
      outputs: [
        { address: CONTRACTOR, amountSompi: 5n },
        { address: CLIENT, amountSompi: 5n },
      ],
    }),
  );
  assert.equal(d.allow, true);
});

test("contractor release needs a valid proof for the bound spec", () => {
  assert.match(decide(release({ proof: undefined })).reasons.join(), /valid milestone proof/);
  assert.match(
    decide(release({ proof: { valid: false, specSha256: SPEC, verifierEscrowKey: ESCROW_KEY } })).reasons.join(),
    /valid milestone proof/,
  );
  assert.match(
    decide(release({ proof: { valid: true, specSha256: "cd".repeat(32), verifierEscrowKey: ESCROW_KEY } })).reasons.join(),
    /different spec/,
  );
  assert.match(decide(release({ outputs: [{ address: CLIENT, amountSompi: 5n }] })).reasons.join(), /must pay the contractor/);
});

test("never pays an operator or a stranger from escrow", () => {
  assert.equal(PLATFORM_FEE_FROM_ESCROW, false);
  const fee = decide(
    release({
      outputs: [
        { address: CONTRACTOR, amountSompi: 95n },
        { address: STIMULI, amountSompi: 5n },
      ],
    }),
    { operatorAddresses: [STIMULI] },
  );
  assert.equal(fee.allow, false);
  assert.match(fee.reasons.join(), /fees are never taken from escrow/);
  const other = decide(
    release({
      outputs: [
        { address: CONTRACTOR, amountSompi: 95n },
        { address: STRANGER, amountSompi: 5n },
      ],
    }),
  );
  assert.match(other.reasons.join(), /neither the agreed contractor nor client/);
  const asParty = decide(release({ contractorAddress: STIMULI, outputs: [{ address: STIMULI, amountSompi: 5n }] }), {
    operatorAddresses: [STIMULI],
  });
  assert.match(asParty.reasons.join(), /operator address is listed as a party/);
});

test("client + verifier needs a signed dispute resolution", () => {
  const early = decide(release({ cosignWith: "client", proof: undefined, outputs: [{ address: CLIENT, amountSompi: 5n }] }));
  assert.equal(early.allow, false);
  assert.match(early.reasons.join(), /dispute resolution/);
  const ruled = decide(
    release({
      cosignWith: "client",
      proof: undefined,
      disputeResolutionId: "DR-1",
      outputs: [
        { address: CLIENT, amountSompi: 3n },
        { address: CONTRACTOR, amountSompi: 2n },
      ],
    }),
  );
  assert.deepEqual(ruled, { allow: true, reasons: [] });
});

test("mainnet, wrong-network and malformed addresses are refused", () => {
  const main = decide(release({ network: "kaspa-mainnet" }));
  assert.match(main.reasons.join(), /mainnet co-signing is disabled/);
  const wrongNet = decide(release({ outputs: [{ address: addr(1, "kaspa"), amountSompi: 5n }] }));
  assert.match(wrongNet.reasons.join(), /not a kaspa-testnet-10 address/);
  const bad = decide(release({ contractorAddress: "kaspatest:nope" }));
  assert.match(bad.reasons.join(), /not a valid Kaspa address/);
  assert.match(decide(release({ outputs: [] })).reasons.join(), /no outputs/);
  assert.match(decide(release({ outputs: [{ address: CONTRACTOR, amountSompi: 0n }] })).reasons.join(), /positive/);
});

test("sanctions denylist hook", () => {
  const list = parseDenylist(`# test list\n${CONTRACTOR.toUpperCase()}\n\n`);
  assert.equal(list.size, 1);
  assert.deepEqual(parseDenylist(JSON.stringify([STRANGER])), new Set([STRANGER]));
  assert.deepEqual(parseDenylist(""), new Set());
  assert.throws(() => parseDenylist("[1]"), /array of strings/);
  assert.deepEqual(screenAddresses([CONTRACTOR, CLIENT, CONTRACTOR], list), { screened: 2, hits: [CONTRACTOR], listSize: 1 });
  const d = decide(release(), { denylist: list });
  assert.equal(d.allow, false);
  assert.match(d.reasons.join(), /sanctions screening hit/);
});

test("co-signs only for an escrow key attested by a trusted proof key", () => {
  // No trusted proof key configured: nothing is co-signed.
  assert.match(verifierCosignDecision(release()).reasons.join(), /no trusted verifier proof key/);
  // No attestation, or one from a proof key the verifier does not trust.
  assert.match(decide(release({ escrowKeyAttestation: undefined })).reasons.join(), /has no attestation/);
  const stranger = generateVerifierKey();
  const foreign = attestEscrowKey(ESCROW_KEY, "kaspa-testnet-10", stranger.privatePem);
  assert.match(decide(release({ escrowKeyAttestation: foreign })).reasons.join(), /attesting proof key is not trusted/);
  // The escrow's verifier key is not the attested one.
  const other = generateEscrowKey().xOnlyPublicKey;
  const swapped = decide(release({ verifierEscrowKey: other, proof: { valid: true, specSha256: SPEC, verifierEscrowKey: other } }));
  assert.equal(swapped.allow, false);
  assert.match(swapped.reasons.join(), /attests escrow key .*, not /);
  // Attested for another network.
  const tn11 = attestEscrowKey(ESCROW_KEY, "kaspa-testnet-11", PROOF_KEY.privatePem);
  assert.match(decide(release({ escrowKeyAttestation: tn11 })).reasons.join(), /attested for kaspa-testnet-11, not kaspa-testnet-10/);
  // A tampered statement fails the signature.
  const tampered = { ...ATTESTATION, statement: { ...ATTESTATION.statement, escrowPublicKey: other } };
  const t = decide(
    release({
      verifierEscrowKey: other,
      escrowKeyAttestation: tampered,
      proof: { valid: true, specSha256: SPEC, verifierEscrowKey: other },
    }),
  );
  assert.match(t.reasons.join(), /signature is invalid/);
  // A malformed escrow key.
  assert.match(decide(release({ verifierEscrowKey: "02" + ESCROW_KEY })).reasons.join(), /verifierEscrowKey must be/);
  // Upper-case hex in the request is the same key.
  assert.equal(decide(release({ verifierEscrowKey: ESCROW_KEY.toUpperCase() })).allow, true);
});

test("a contractor release needs the proof to name the escrow's verifier key", () => {
  assert.match(
    decide(release({ proof: { valid: true, specSha256: SPEC } })).reasons.join(),
    /proof does not name the verifier's escrow key/,
  );
  const other = generateEscrowKey().xOnlyPublicKey;
  assert.match(
    decide(release({ proof: { valid: true, specSha256: SPEC, verifierEscrowKey: other } })).reasons.join(),
    /proof authorises a different escrow key/,
  );
  // Client + verifier (dispute resolution) has no proof, but still needs the attested key.
  const dispute = release({
    cosignWith: "client",
    proof: undefined,
    disputeResolutionId: "DR-2",
    outputs: [{ address: CLIENT, amountSompi: 5n }],
  });
  assert.equal(decide(dispute).allow, true);
  assert.match(decide({ ...dispute, escrowKeyAttestation: undefined }).reasons.join(), /has no attestation/);
});

test("a release at or after the refund time is allowed but warned: both branches are spendable", () => {
  const T = 1_800_000_000_000n;
  const hour = 3_600_000n;
  const early = decide(release({ refundLockTime: T, nowMs: T - 48n * hour }));
  assert.deepEqual(early, { allow: true, reasons: [] });
  const near = decide(release({ refundLockTime: T, nowMs: T - hour / 2n }));
  assert.equal(near.allow, true);
  assert.match(near.warnings?.[0] ?? "", /less than an hour away/);
  const after = decide(release({ refundLockTime: T, nowMs: T + 1n }));
  assert.equal(after.allow, true);
  assert.match(after.warnings?.[0] ?? "", /both spendable now and can race/);
});

test("a DAA-score refund time is judged against the current DAA score, and flagged when that is missing", () => {
  const T = 1_000_000n;
  assert.deepEqual(decide(release({ refundLockTime: T, currentDaaScore: T - 100_000n })), { allow: true, reasons: [] });
  assert.match(decide(release({ refundLockTime: T, currentDaaScore: T - 100n })).warnings?.[0] ?? "", /less than an hour/);
  assert.match(decide(release({ refundLockTime: T, currentDaaScore: T })).warnings?.[0] ?? "", /both spendable/);
  assert.match(decide(release({ refundLockTime: T })).warnings?.[0] ?? "", /was not given/);
});

test("the refund-race warning never turns a refusal into an allow", () => {
  const d = decide(release({ proof: undefined, refundLockTime: 1n, currentDaaScore: 5n }));
  assert.equal(d.allow, false);
  assert.ok(d.warnings?.length);
});
