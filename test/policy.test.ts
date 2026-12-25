import assert from "node:assert/strict";
import { test } from "node:test";
import { encodeAddress, VERSION } from "../src/kaspa/address.ts";
import {
  DEFAULT_MAX_RELEASE_FEE_SOMPI,
  DISPUTE_RESOLUTION_SCHEMA,
  disputeResolutionId,
  disputeResolutionMessage,
  PLATFORM_FEE_FROM_ESCROW,
  verifierCosignDecision,
  type CosignPolicy,
  type CosignRequest,
  type DisputeResolution,
} from "../src/kaspa/policy.ts";
import { generateEscrowKey } from "../src/kaspa/escrow-key.ts";
import { attestEscrowKey } from "../src/attestation.ts";
import { generateVerifierKey } from "../src/proof.ts";
import { parseDenylist, screenAddresses } from "../src/compliance/screening.ts";
import { testParty } from "./helpers/schnorr-sign.ts";

const addr = (n: number, prefix = "kaspatest") => encodeAddress(prefix, VERSION.PubKey, new Uint8Array(32).fill(n));
// The client and contractor hold real secp256k1 keys: a dispute release must
// carry both parties' signatures, checked against their addresses' keys.
const CONTRACTOR_KEY = testParty("policy-contractor");
const CLIENT_KEY = testParty("policy-client");
const CONTRACTOR = CONTRACTOR_KEY.address();
const CLIENT = CLIENT_KEY.address();
const STIMULI = addr(3);
const STRANGER = addr(4);
const SPEC = "ab".repeat(32);
const PAYOUT = 100_000_000n;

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
  proof: { valid: true, specSha256: SPEC, verifierEscrowKey: ESCROW_KEY, payoutSompi: PAYOUT },
  verifierEscrowKey: ESCROW_KEY,
  escrowKeyAttestation: ATTESTATION,
  ...over,
});

// A dispute resolution record for a split, and the client + verifier request that carries it.
const resolution = (toClient: bigint, toContractor: bigint, over: Partial<DisputeResolution> = {}): DisputeResolution => ({
  schema: DISPUTE_RESOLUTION_SCHEMA,
  reference: "DR-1",
  specSha256: SPEC,
  network: "kaspa-testnet-10",
  clientAddress: CLIENT,
  contractorAddress: CONTRACTOR,
  toClientSompi: toClient.toString(),
  toContractorSompi: toContractor.toString(),
  ...over,
});
// Both parties' signatures on a record, as their wallets' signMessage() makes them.
const signedBy = (record: DisputeResolution) => ({
  client: CLIENT_KEY.signMessage(disputeResolutionMessage(record)),
  contractor: CONTRACTOR_KEY.signMessage(disputeResolutionMessage(record)),
});
const disputeRelease = (record: DisputeResolution, outputs: CosignRequest["outputs"], over: Partial<CosignRequest> = {}) =>
  release({
    cosignWith: "client",
    proof: undefined,
    disputeResolution: record,
    disputeResolutionId: disputeResolutionId(record),
    disputeResolutionSignatures: signedBy(record),
    outputs,
    ...over,
  });

// Every decision runs with the verifier's own proof key trusted.
const decide = (req: CosignRequest, policy: CosignPolicy = {}) =>
  verifierCosignDecision(req, { trustedProofKeys: [PROOF_KEY.publicKey], ...policy });

test("proof-backed release to the contractor is allowed", () => {
  assert.deepEqual(decide(release()), { allow: true, reasons: [] });
  // change back to the client is fine, once the contractor gets the payout less at most the fee
  const d = decide(
    release({
      outputs: [
        { address: CONTRACTOR, amountSompi: PAYOUT - 500_000n },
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
    disputeRelease(resolution(3n, 2n), [
      { address: CLIENT, amountSompi: 3n },
      { address: CONTRACTOR, amountSompi: 2n },
    ]),
  );
  assert.deepEqual(ruled, { allow: true, reasons: [] });
  // An id with no record behind it (the old, unbound form) is refused.
  const idOnly = decide(
    release({ cosignWith: "client", proof: undefined, disputeResolutionId: "DR-1", outputs: [{ address: CLIENT, amountSompi: 5n }] }),
  );
  assert.equal(idOnly.allow, false);
  assert.match(idOnly.reasons.join(), /record is missing/);
});

test("regression: a dispute release must pay exactly the split its resolution commits to, for this spec", () => {
  const record = resolution(60_000_000n, 40_000_000n);
  const exact = [
    { address: CLIENT, amountSompi: 60_000_000n },
    { address: CONTRACTOR, amountSompi: 40_000_000n },
  ];
  assert.equal(decide(disputeRelease(record, exact)).allow, true);
  // Split across several outputs per party is fine if each party's total is exact.
  assert.equal(
    decide(
      disputeRelease(record, [
        { address: CLIENT, amountSompi: 30_000_000n },
        { address: CONTRACTOR, amountSompi: 40_000_000n },
        { address: CLIENT, amountSompi: 30_000_000n },
      ]),
    ).allow,
    true,
  );

  // The transaction shifts money from one party to the other.
  const shifted = decide(
    disputeRelease(record, [
      { address: CLIENT, amountSompi: 99_000_000n },
      { address: CONTRACTOR, amountSompi: 1_000_000n },
    ]),
  );
  assert.equal(shifted.allow, false);
  assert.match(shifted.reasons.join(), /pay the client 99000000 sompi; the dispute resolution says exactly 60000000/);
  assert.match(shifted.reasons.join(), /pay the contractor 1000000 sompi; the dispute resolution says exactly 40000000/);
  // Leaving a party out entirely.
  assert.match(
    decide(disputeRelease(record, [{ address: CLIENT, amountSompi: 60_000_000n }])).reasons.join(),
    /pay the contractor 0 sompi/,
  );

  // A resolution for another spec, network or set of addresses.
  const otherSpec = resolution(60_000_000n, 40_000_000n, { specSha256: "cd".repeat(32) });
  assert.match(decide(disputeRelease(otherSpec, exact)).reasons.join(), /different spec than the escrow is bound to/);
  const otherNet = resolution(60_000_000n, 40_000_000n, { network: "kaspa-testnet-11" });
  assert.match(decide(disputeRelease(otherNet, exact)).reasons.join(), /is for kaspa-testnet-11, not kaspa-testnet-10/);
  const otherClient = resolution(60_000_000n, 40_000_000n, { clientAddress: STRANGER });
  assert.match(decide(disputeRelease(otherClient, exact)).reasons.join(), /different client address/);
  const otherContractor = resolution(60_000_000n, 40_000_000n, { contractorAddress: STRANGER });
  assert.match(decide(disputeRelease(otherContractor, exact)).reasons.join(), /different contractor address/);

  // The id must be the record's hash: a record edited after both parties signed its id is refused.
  const edited = decide(
    disputeRelease(record, exact, { disputeResolution: { ...record, toClientSompi: "99000000", toContractorSompi: "1000000" } }),
  );
  assert.equal(edited.allow, false);
  assert.match(edited.reasons.join(), /does not match the SHA-256 of the dispute resolution record/);
  assert.match(decide(disputeRelease(record, exact, { disputeResolutionId: "DR-1" })).reasons.join(), /does not match the SHA-256/);
  // Upper-case hex for the id is the same id.
  assert.equal(decide(disputeRelease(record, exact, { disputeResolutionId: disputeResolutionId(record).toUpperCase() })).allow, true);

  // Malformed amounts, nothing to anyone, wrong schema, no client address.
  const bad = resolution(0n, 0n, { toClientSompi: "-5" });
  assert.match(decide(disputeRelease(bad, exact)).reasons.join(), /toClientSompi must be a non-negative integer string/);
  assert.match(decide(disputeRelease(resolution(0n, 0n), exact)).reasons.join(), /pays nothing to either party/);
  const schema = { ...record, schema: "something/v0" } as unknown as DisputeResolution;
  assert.match(decide(disputeRelease(schema, exact)).reasons.join(), /must be a stimuli.dispute-resolution\/v1 record/);
  assert.match(decide(disputeRelease(record, exact, { clientAddress: undefined })).reasons.join(), /needs the agreed client address/);
});

test("regression: a dispute release needs valid signatures from BOTH client and contractor on the record", () => {
  const record = resolution(60_000_000n, 40_000_000n);
  const exact = [
    { address: CLIENT, amountSompi: 60_000_000n },
    { address: CONTRACTOR, amountSompi: 40_000_000n },
  ];
  const sigs = signedBy(record);
  const withSigs = (s: CosignRequest["disputeResolutionSignatures"]) =>
    decide(disputeRelease(record, exact, { disputeResolutionSignatures: s }));
  const refused = (s: CosignRequest["disputeResolutionSignatures"], re: RegExp) => {
    const d = withSigs(s);
    assert.equal(d.allow, false);
    assert.match(d.reasons.join("; "), re);
    return d;
  };

  // Valid: both parties signed this exact record with the keys of the addresses it names.
  assert.deepEqual(withSigs(sigs), { allow: true, reasons: [] });
  // Upper-case hex is the same signature.
  assert.equal(withSigs({ client: sigs.client.toUpperCase(), contractor: sigs.contractor.toUpperCase() }).allow, true);

  // Missing: no signatures, or only one party's.
  refused(undefined, /not signed by the client.*not signed by the contractor/);
  refused({}, /not signed by the client.*not signed by the contractor/);
  const clientOnly = refused({ client: sigs.client }, /not signed by the contractor/);
  assert.doesNotMatch(clientOnly.reasons.join(), /not signed by the client/);
  refused({ contractor: sigs.contractor, client: "" }, /not signed by the client/);

  // Malformed: wrong length, not hex, not a string.
  refused({ ...sigs, client: sigs.client.slice(0, 126) }, /client's signature on the dispute resolution is malformed/);
  refused({ ...sigs, contractor: "zz".repeat(64) }, /contractor's signature on the dispute resolution is malformed/);
  refused({ ...sigs, contractor: 42 as unknown as string }, /contractor's signature on the dispute resolution is malformed/);

  // Invalid: one bit flipped in r, in s; s out of range; all zeros.
  const flip = (h: string, i: number) => h.slice(0, i) + (parseInt(h[i], 16) ^ 1).toString(16) + h.slice(i + 1);
  refused({ ...sigs, client: flip(sigs.client, 10) }, /client's signature does not verify/);
  refused({ ...sigs, contractor: flip(sigs.contractor, 100) }, /contractor's signature does not verify/);
  refused({ ...sigs, client: sigs.client.slice(0, 64) + "f".repeat(64) }, /client's signature does not verify/);
  refused({ ...sigs, client: "0".repeat(128) }, /client's signature does not verify/);

  // Swapped: each party's signature in the other's slot.
  const swapped = refused({ client: sigs.contractor, contractor: sigs.client }, /client's signature slot holds the contractor's signature/);
  assert.match(swapped.reasons.join(), /contractor's signature slot holds the client's signature/);
  // One party signing both slots (the client "signing for" the contractor).
  refused({ client: sigs.client, contractor: sigs.client }, /contractor's signature slot holds the client's signature/);

  // Wrong key: a stranger (or the verifier, or Stimuli) signs in a party's place.
  const stranger = testParty("policy-stranger");
  const strangerSig = stranger.signMessage(disputeResolutionMessage(record));
  refused({ ...sigs, contractor: strangerSig }, /contractor's signature does not verify against the contractor address's key/);
  refused({ ...sigs, client: strangerSig }, /client's signature does not verify against the client address's key/);

  // Right keys, wrong thing signed: a signature on another record (a 50/50 the
  // contractor agreed to), on the bare id without the schema name, or on the record JSON.
  const other = resolution(50_000_000n, 50_000_000n);
  refused({ ...sigs, contractor: CONTRACTOR_KEY.signMessage(disputeResolutionMessage(other)) }, /contractor's signature does not verify/);
  refused({ ...sigs, contractor: CONTRACTOR_KEY.signMessage(disputeResolutionId(record)) }, /contractor's signature does not verify/);
  refused({ ...sigs, client: CLIENT_KEY.signMessage(JSON.stringify(record)) }, /client's signature does not verify/);

  // Signatures on the original record do not carry over to an edited one.
  const edited = { ...record, toClientSompi: "99000000", toContractorSompi: "1000000" };
  const e = decide(
    disputeRelease(
      edited,
      [
        { address: CLIENT, amountSompi: 99_000_000n },
        { address: CONTRACTOR, amountSompi: 1_000_000n },
      ],
      { disputeResolutionSignatures: sigs },
    ),
  );
  assert.equal(e.allow, false);
  assert.match(e.reasons.join(), /client's signature does not verify.*contractor's signature does not verify/);

  // A party address with no single Schnorr key (script hash, ECDSA) cannot be checked, so it is refused.
  const p2sh = encodeAddress("kaspatest", VERSION.ScriptHash, new Uint8Array(32).fill(9));
  const p2shRecord = resolution(60_000_000n, 40_000_000n, { contractorAddress: p2sh });
  const p2shDecision = decide(
    disputeRelease(
      p2shRecord,
      [
        { address: CLIENT, amountSompi: 60_000_000n },
        { address: p2sh, amountSompi: 40_000_000n },
      ],
      { contractorAddress: p2sh, disputeResolutionSignatures: signedBy(p2shRecord) },
    ),
  );
  assert.equal(p2shDecision.allow, false);
  assert.match(
    p2shDecision.reasons.join(),
    /contractor address cannot be checked for the contractor's signature \(it is a script-hash address/,
  );
  const ecdsa = encodeAddress("kaspatest", VERSION.PubKeyECDSA, new Uint8Array(33).fill(2));
  const ecdsaRecord = resolution(60_000_000n, 40_000_000n, { clientAddress: ecdsa });
  const ecdsaDecision = decide(
    disputeRelease(
      ecdsaRecord,
      [
        { address: ecdsa, amountSompi: 60_000_000n },
        { address: CONTRACTOR, amountSompi: 40_000_000n },
      ],
      { clientAddress: ecdsa, disputeResolutionSignatures: signedBy(ecdsaRecord) },
    ),
  );
  assert.equal(ecdsaDecision.allow, false);
  assert.match(ecdsaDecision.reasons.join(), /client address cannot be checked for the client's signature \(it is not a Schnorr/);
});

test("regression: a contractor release cannot pay the contractor 1 sompi and return the rest to the client", () => {
  const attack = decide(
    release({
      outputs: [
        { address: CONTRACTOR, amountSompi: 1n },
        { address: CLIENT, amountSompi: PAYOUT - 1n - 400_000n },
      ],
    }),
  );
  assert.equal(attack.allow, false);
  assert.match(attack.reasons.join(), /contractor outputs total 1 sompi, below the agreed payout 100000000/);

  // Exactly payout - max fee is allowed; one sompi less is not.
  const floor = PAYOUT - DEFAULT_MAX_RELEASE_FEE_SOMPI;
  assert.equal(decide(release({ outputs: [{ address: CONTRACTOR, amountSompi: floor }] })).allow, true);
  assert.match(decide(release({ outputs: [{ address: CONTRACTOR, amountSompi: floor - 1n }] })).reasons.join(), /below the agreed payout/);
  // The fee allowance is the verifier's policy, not the requester's.
  assert.equal(
    decide(release({ outputs: [{ address: CONTRACTOR, amountSompi: PAYOUT - 1_000n }] }), { maxReleaseFeeSompi: 1_000n }).allow,
    true,
  );
  assert.match(
    decide(release({ outputs: [{ address: CONTRACTOR, amountSompi: PAYOUT - 1_001n }] }), { maxReleaseFeeSompi: 1_000n }).reasons.join(),
    /below the agreed payout/,
  );
  // Several contractor outputs count together.
  assert.equal(
    decide(
      release({
        outputs: [
          { address: CONTRACTOR, amountSompi: PAYOUT / 2n },
          { address: CONTRACTOR, amountSompi: PAYOUT / 2n - 1_000n },
        ],
      }),
    ).allow,
    true,
  );
  // A proof without its payout amount is refused.
  const noPayout = decide(release({ proof: { valid: true, specSha256: SPEC, verifierEscrowKey: ESCROW_KEY } }));
  assert.match(noPayout.reasons.join(), /needs the payout amount from the proof's signed payload/);
  assert.match(decide(release(), { maxReleaseFeeSompi: -1n }).reasons.join(), /maxReleaseFeeSompi must be a non-negative bigint/);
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
  const dispute = disputeRelease(resolution(5n, 0n, { reference: "DR-2" }), [{ address: CLIENT, amountSompi: 5n }]);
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
