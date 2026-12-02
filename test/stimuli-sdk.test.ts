// StimuliEscrow transactions (issue #31) built and signed with the pinned Kaspa
// WASM SDK from fixed UTXO fixtures, offline: funding, the four entry spends,
// the verifier policy on co-signatures (rule 6 included), and the testnet-only
// guards. Like test/kaspa-sdk.test.ts, these cannot show a node's script engine
// accepting the spends; that is the simnet run (simnet/stimuli-escrow.simnet.test.ts)
// and the testnet steps in docs/testnet-runbook.md.
//
// Keys are derived from SHA-256 of fixed labels: public, test-only, worthless.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { attestEscrowKey } from "../src/attestation.ts";
import { disassemble, hex } from "../src/kaspa/script.ts";
import { loadKaspaSdk, SDK_PIN, sdkInstalled, type KaspaSdk } from "../src/kaspa/sdk.ts";
import { buildStimuliEscrow, stimuliSignatureScript, type StimuliEscrowParams } from "../src/kaspa/stimuli-escrow.ts";
import {
  assertEarlyStimuliRefundNegativeTest,
  buildStimuliFundingTransaction,
  buildStimuliSpend,
  DEFAULT_FEE_RESERVE_SOMPI,
  finalizeStimuliSpend,
  signStimuliInput,
  stimuliEntryOutputs,
  stimuliVerifierCosign,
  TX_VERSION,
  type StimuliSpendRequest,
} from "../src/kaspa/stimuli-transactions.ts";
import { MAX_SEQUENCE, signFundingTransaction, transactionPayments, type EscrowUtxo, type P2pkUtxo } from "../src/kaspa/transactions.ts";
import { generateVerifierKey } from "../src/proof.ts";

const installed = sdkInstalled();
if (!installed && process.env.STIMULI_REQUIRE_SDK === "1") {
  throw new Error(`Kaspa WASM SDK v${SDK_PIN.version} is required (STIMULI_REQUIRE_SDK=1) but not installed; run \`npm run sdk:fetch\``);
}
const skip = installed ? false : "Kaspa WASM SDK not installed (npm run sdk:fetch)";
const sdk = (): KaspaSdk => loadKaspaSdk();

const testKey = (label: string): string => createHash("sha256").update(`stimuli-test-only:${label}`).digest("hex");
const NET = "kaspa-testnet-10" as const;
const SPEC = createHash("sha256").update("issue-31 fixture spec").digest("hex");
const PRINCIPAL = 10_000_000_000n; // 100 TKAS
const REFUND_AT = 1_798_761_600_000n; // 2027-01-01T00:00:00Z

function parties(k: KaspaSdk) {
  const client = new k.PrivateKey(testKey("client"));
  const contractor = new k.PrivateKey(testKey("contractor"));
  const verifier = new k.PrivateKey(testKey("verifier"));
  const clientAddress = client.toAddress("testnet-10").toString();
  const contractorAddress = contractor.toAddress("testnet-10").toString();
  const params: StimuliEscrowParams = {
    specSha256: SPEC,
    clientPubKey: client.toKeypair().xOnlyPublicKey,
    contractorPubKey: contractor.toKeypair().xOnlyPublicKey,
    verifierPubKey: verifier.toKeypair().xOnlyPublicKey,
    clientPayoutAddress: clientAddress,
    contractorPayoutAddress: contractorAddress,
    principalSompi: PRINCIPAL,
    refundAtMs: REFUND_AT,
    network: NET,
  };
  return {
    client,
    contractor,
    verifier,
    params,
    escrow: buildStimuliEscrow(params),
    clientAddress,
    contractorAddress,
    verifierAddress: verifier.toAddress("testnet-10").toString(),
  };
}

const ESCROW_UTXO: EscrowUtxo = {
  transactionId: "b1".repeat(32),
  index: 0,
  amountSompi: PRINCIPAL + DEFAULT_FEE_RESERVE_SOMPI,
  blockDaaScore: 637_100_000n,
};

const PROOF_KEY = generateVerifierKey();
const TRUST = { trustedProofKeys: [PROOF_KEY.publicKey] };
const attestation = (p: ReturnType<typeof parties>) => attestEscrowKey(p.params.verifierPubKey, NET, PROOF_KEY.privatePem);
const proofFor = (p: ReturnType<typeof parties>) => ({ valid: true, specSha256: SPEC, verifierEscrowKey: p.params.verifierPubKey });

const req = (p: ReturnType<typeof parties>, over: Partial<StimuliSpendRequest> = {}): StimuliSpendRequest => ({
  escrow: p.escrow,
  params: p.params,
  utxo: ESCROW_UTXO,
  entry: "releaseToContractor",
  ...over,
});

// ---------------------------------------------------------------- cross-checks

test("stimuli cross-check: the SDK's P2SH script, address and signature script equal ours", { skip }, () => {
  const k = sdk();
  const { escrow } = parties(k);
  const spk = k.payToScriptHashScript(escrow.redeemScript);
  assert.equal(spk.script, escrow.scriptPublicKey);
  assert.equal(k.addressFromScriptPublicKey(spk, "testnet-10")?.toString(), escrow.address);
  // HardKAS's unlock: SDK ScriptBuilder pushes (args, dispatch tag), then payToScriptHashSignatureScript
  const sigs = ["11".repeat(64) + "01", "22".repeat(64) + "01"];
  const args = new k.ScriptBuilder().addData(sigs[0]).addData(sigs[1]).addData(escrow.entries.releaseToContractor.dispatchTag).drain();
  assert.equal(
    stimuliSignatureScript(escrow, "releaseToContractor", { contractor: sigs[0], verifier: sigs[1] }),
    k.payToScriptHashSignatureScript(escrow.redeemScript, args),
  );
});

// ---------------------------------------------------------------- funding

test("stimuli funding: pays exactly principal + fee reserve to the escrow, change to the client, signed by the client", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const utxos: P2pkUtxo[] = [
    { address: p.clientAddress, transactionId: "c1".repeat(32), index: 1, amountSompi: 12_000_000_000n, blockDaaScore: 1n },
  ];
  const { tx, feeSompi, amountSompi } = buildStimuliFundingTransaction(k, {
    escrow: p.escrow,
    params: p.params,
    utxos,
    changeAddress: p.clientAddress,
  });
  assert.equal(amountSompi, PRINCIPAL + DEFAULT_FEE_RESERVE_SOMPI);
  assert.equal(tx.outputs[0].value, amountSompi);
  assert.equal(tx.outputs[0].scriptPublicKey.script, p.escrow.scriptPublicKey);
  assert.deepEqual(
    transactionPayments(k, NET, tx).map((o) => o.address),
    [p.escrow.address, p.clientAddress],
  );
  assert.equal(tx.outputs[1].value, 12_000_000_000n - amountSompi - feeSompi);
  const signed = signFundingTransaction(k, tx, [p.client]);
  assert.match(signed.inputs[0].signatureScript ?? "", /^41[0-9a-f]{128}01$/);
  const base = { escrow: p.escrow, params: p.params, utxos, changeAddress: p.clientAddress };
  assert.throws(() => buildStimuliFundingTransaction(k, { ...base, feeReserveSompi: 0n }), /must be positive/);
  assert.throws(() => buildStimuliFundingTransaction(k, { ...base, feeReserveSompi: 20_000_000n }), /above the fee cap/);
  assert.throws(
    () => buildStimuliFundingTransaction(k, { ...base, params: { ...p.params, principalSompi: 1n } }),
    /do not produce this escrow/,
  );
});

// ---------------------------------------------------------------- spends

test(
  "releaseToContractor: v1, compute budget, sequence 0, principal to the contractor; contractor + verifier (policy) sign",
  { skip },
  () => {
    const k = sdk();
    const p = parties(k);
    const built = buildStimuliSpend(k, req(p));
    const { tx } = built;
    assert.equal(tx.version, TX_VERSION);
    assert.equal(tx.lockTime, 0n);
    assert.equal(tx.inputs.length, 1);
    assert.equal(tx.inputs[0].sigOpCount, 0);
    assert.equal(tx.inputs[0].sequence, 0n);
    assert.equal(tx.inputs[0].computeBudget, built.computeBudget);
    assert.ok(built.computeBudget >= 70, `budget ${built.computeBudget} covers 7 signature operations`);
    assert.equal(tx.storageMass, built.mass.storageMass);
    assert.deepEqual(transactionPayments(k, NET, tx), [{ address: p.contractorAddress, amountSompi: PRINCIPAL }]);
    assert.equal(built.feeSompi, DEFAULT_FEE_RESERVE_SOMPI);
    assert.ok(built.feeSompi >= built.mass.minimumFeeSompi, `fee ${built.feeSompi} >= floor ${built.mass.minimumFeeSompi}`);

    const id = tx.id;
    const contractor = signStimuliInput(k, built, p.params, "contractor", p.contractor);
    const verifier = stimuliVerifierCosign(
      k,
      built,
      p.escrow,
      p.params,
      p.verifier,
      { proof: proofFor(p), escrowKeyAttestation: attestation(p) },
      TRUST,
    );
    for (const s of [contractor, verifier]) assert.match(s, /^[0-9a-f]{128}01$/);
    finalizeStimuliSpend(built, p.escrow, { contractor, verifier });
    assert.equal(tx.id, id, "signature scripts are not part of the transaction id");
    assert.equal(
      disassemble(hex.from(tx.inputs[0].signatureScript ?? "")),
      `${contractor} ${verifier} ${p.escrow.entries.releaseToContractor.dispatchTag} ${p.escrow.redeemScript}`,
    );
  },
);

test(
  "releaseToContractor: the verifier refuses without a trusted proof key, an attestation, or a valid proof for this spec",
  { skip },
  () => {
    const k = sdk();
    const p = parties(k);
    const built = buildStimuliSpend(k, req(p));
    const ok = { proof: proofFor(p), escrowKeyAttestation: attestation(p) };
    const cosign = (r: Parameters<typeof stimuliVerifierCosign>[5], policy: Parameters<typeof stimuliVerifierCosign>[6] = TRUST) =>
      stimuliVerifierCosign(k, built, p.escrow, p.params, p.verifier, r, policy);
    assert.throws(() => cosign(ok, {}), /no trusted verifier proof key/);
    assert.throws(() => cosign({ proof: ok.proof }), /has no attestation/);
    const foreign = attestEscrowKey(p.params.verifierPubKey, NET, generateVerifierKey().privatePem);
    assert.throws(() => cosign({ ...ok, escrowKeyAttestation: foreign }), /attesting proof key is not trusted/);
    assert.throws(() => cosign({ escrowKeyAttestation: ok.escrowKeyAttestation }), /needs a valid milestone proof/);
    assert.throws(() => cosign({ ...ok, proof: { ...ok.proof, specSha256: "0".repeat(64) } }), /different spec/);
    assert.throws(() => cosign({ ...ok, proof: { ...ok.proof, verifierEscrowKey: "ee".repeat(32) } }), /different escrow key/);
    assert.throws(() => cosign(ok, { ...TRUST, denylist: new Set([p.contractorAddress]) }), /sanctions screening hit/);
    // nor will the parties' own helper sign for the verifier, or for someone the entry does not name
    assert.throws(() => signStimuliInput(k, built, p.params, "verifier" as "client", p.verifier), /only through stimuliVerifierCosign/);
    assert.throws(() => signStimuliInput(k, built, p.params, "client", p.client), /not signed by the client/);
    assert.throws(() => signStimuliInput(k, built, p.params, "contractor", p.verifier), /does not match the escrow's contractor/);
  },
);

test(
  "refundClient: client + verifier; the policy refuses it without a written dispute resolution (the contract would allow it)",
  { skip },
  () => {
    const k = sdk();
    const p = parties(k);
    const built = buildStimuliSpend(k, req(p, { entry: "refundClient" }));
    assert.deepEqual(transactionPayments(k, NET, built.tx), [{ address: p.clientAddress, amountSompi: PRINCIPAL }]);
    assert.equal(built.tx.lockTime, 0n);
    const att = { escrowKeyAttestation: attestation(p) };
    assert.throws(() => stimuliVerifierCosign(k, built, p.escrow, p.params, p.verifier, att, TRUST), /written dispute resolution/);
    const verifier = stimuliVerifierCosign(
      k,
      built,
      p.escrow,
      p.params,
      p.verifier,
      { ...att, disputeResolutionId: "DR-2026-12-01-1" },
      TRUST,
    );
    const client = signStimuliInput(k, built, p.params, "client", p.client);
    finalizeStimuliSpend(built, p.escrow, { client, verifier });
    assert.equal(
      disassemble(hex.from(built.tx.inputs[0].signatureScript ?? "")),
      `${client} ${verifier} ${p.escrow.entries.refundClient.dispatchTag} ${p.escrow.redeemScript}`,
    );
  },
);

test("mutualSettle: client + contractor, no verifier; one side or a split, client output first", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const split = buildStimuliSpend(k, req(p, { entry: "mutualSettle", toContractorSompi: 6_000_000_000n }));
  assert.deepEqual(transactionPayments(k, NET, split.tx), [
    { address: p.clientAddress, amountSompi: 4_000_000_000n },
    { address: p.contractorAddress, amountSompi: 6_000_000_000n },
  ]);
  const sigs = {
    client: signStimuliInput(k, split, p.params, "client", p.client),
    contractor: signStimuliInput(k, split, p.params, "contractor", p.contractor),
  };
  finalizeStimuliSpend(split, p.escrow, sigs);
  assert.equal(
    disassemble(hex.from(split.tx.inputs[0].signatureScript ?? "")),
    `${sigs.client} ${sigs.contractor} ${p.escrow.entries.mutualSettle.dispatchTag} ${p.escrow.redeemScript}`,
  );
  assert.deepEqual(stimuliEntryOutputs(p.params, "mutualSettle", 0n), [{ address: p.clientAddress, amountSompi: PRINCIPAL }]);
  assert.deepEqual(stimuliEntryOutputs(p.params, "mutualSettle", PRINCIPAL), [{ address: p.contractorAddress, amountSompi: PRINCIPAL }]);
  assert.throws(() => buildStimuliSpend(k, req(p, { entry: "mutualSettle" })), /needs toContractorSompi/);
  assert.throws(
    () => buildStimuliSpend(k, req(p, { entry: "mutualSettle", toContractorSompi: PRINCIPAL + 1n })),
    /between 0 and the principal/,
  );
  assert.throws(() => buildStimuliSpend(k, req(p, { toContractorSompi: 1n })), /mutualSettle only/);
  // the verifier is not a signer of a settlement
  assert.throws(
    () => stimuliVerifierCosign(k, split, p.escrow, p.params, p.verifier, { escrowKeyAttestation: attestation(p) }, TRUST),
    /does not sign mutualSettle/,
  );
});

test("refundAfterDeadline: client alone, lock time at or after refundAt (Unix ms), input not final", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const built = buildStimuliSpend(k, req(p, { entry: "refundAfterDeadline" }));
  assert.equal(built.tx.lockTime, REFUND_AT);
  assert.notEqual(built.tx.inputs[0].sequence, MAX_SEQUENCE);
  assert.deepEqual(transactionPayments(k, NET, built.tx), [{ address: p.clientAddress, amountSompi: PRINCIPAL }]);
  const client = signStimuliInput(k, built, p.params, "client", p.client);
  finalizeStimuliSpend(built, p.escrow, { client });
  assert.equal(
    disassemble(hex.from(built.tx.inputs[0].signatureScript ?? "")),
    `${client} ${p.escrow.entries.refundAfterDeadline.dispatchTag} ${p.escrow.redeemScript}`,
  );
  assert.equal(
    buildStimuliSpend(k, req(p, { entry: "refundAfterDeadline", lockTime: REFUND_AT + 60_000n })).tx.lockTime,
    REFUND_AT + 60_000n,
  );
  assert.throws(() => buildStimuliSpend(k, req(p, { entry: "refundAfterDeadline", lockTime: REFUND_AT - 1n })), /before refundAt/);
  assert.throws(() => buildStimuliSpend(k, req(p, { entry: "refundAfterDeadline", lockTime: 637_200_000n })), /not a DAA score/);
  assert.throws(() => buildStimuliSpend(k, req(p, { lockTime: REFUND_AT })), /only refundAfterDeadline uses a lock time/);
  assert.throws(() => signStimuliInput(k, built, p.params, "contractor", p.contractor), /not signed by the contractor/);
  assert.throws(
    () => stimuliVerifierCosign(k, built, p.escrow, p.params, p.verifier, { escrowKeyAttestation: attestation(p) }, TRUST),
    /does not sign refundAfterDeadline/,
  );
  const tx = buildStimuliSpend(k, req(p, { entry: "refundAfterDeadline" }));
  tx.tx.inputs[0].sequence = MAX_SEQUENCE;
  assert.throws(() => finalizeStimuliSpend(tx, p.escrow, { client }), /must not be final/);
});

test("fees: below principal, below the node's floor, or above the cap are refused", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const at = (amountSompi: bigint) => req(p, { utxo: { ...ESCROW_UTXO, amountSompi } });
  assert.throws(() => buildStimuliSpend(k, at(PRINCIPAL - 1n)), /less than the principal .* no entry can spend it/);
  assert.throws(() => buildStimuliSpend(k, at(PRINCIPAL + 1_000n)), /fee too low/);
  assert.throws(() => buildStimuliSpend(k, at(PRINCIPAL + 20_000_000n)), /above the cap/);
  assert.equal(buildStimuliSpend(k, { ...at(PRINCIPAL + 20_000_000n), maxFeeSompi: 20_000_000n }).feeSompi, 20_000_000n);
  // a signature of the wrong size would change the fee the spend was sized for
  const built = buildStimuliSpend(k, req(p, { entry: "refundAfterDeadline" }));
  assert.throws(() => finalizeStimuliSpend(built, p.escrow, { client: "00".repeat(64) }), /65 bytes/);
});

test(
  "stimuli testnet only: mainnet escrows and payouts are refused; the early-refund guard is testnet and pre-deadline only",
  { skip },
  () => {
    const k = sdk();
    const p = parties(k);
    assert.throws(() => buildStimuliEscrow({ ...p.params, network: "kaspa-mainnet" }), /testnet-only/);
    assert.throws(() => buildStimuliSpend(k, req(p, { params: { ...p.params, network: "kaspa-mainnet" } })), /testnet-only/);
    const main = p.client.toAddress("mainnet").toString();
    assert.throws(() => buildStimuliEscrow({ ...p.params, clientPayoutAddress: main }), /not a kaspa-testnet-10 address/);
    // an escrow whose stated terms are not its script is refused before anything is built
    assert.throws(
      () =>
        buildStimuliSpend(
          k,
          req(p, {
            escrow: {
              ...p.escrow,
              principalSompi: "1",
              redeemScript: buildStimuliEscrow({ ...p.params, principalSompi: 1n }).redeemScript,
            },
          }),
        ),
      /do not produce this escrow/,
    );

    assert.doesNotThrow(() => assertEarlyStimuliRefundNegativeTest("testnet-10", p.params, REFUND_AT - 1n));
    for (const net of ["mainnet", "devnet", "simnet", ""]) {
      assert.throws(() => assertEarlyStimuliRefundNegativeTest(net, p.params, REFUND_AT - 1n), /testnet only/, net);
    }
    assert.throws(() => assertEarlyStimuliRefundNegativeTest("testnet-10", p.params, REFUND_AT), /real refund/);
    assert.throws(() => assertEarlyStimuliRefundNegativeTest("testnet-10", { ...p.params, network: "kaspa-mainnet" }, 0n), /testnet-only/);
  },
);
