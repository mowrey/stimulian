// Offline tests against the pinned official Kaspa WASM SDK (ADR 0001, issue #17).
//
// Two groups, no network access in either:
//   1. Cross-checks: our hand-rolled address, script and escrow encodings equal
//      what the SDK (rusty-kaspa) produces for the same inputs.
//   2. Transactions: funding, release and refund built and signed with the SDK
//      from fixed UTXO fixtures, checked for structure, fees, key handling,
//      the verifier policy and the testnet-only guards.
//
// What these cannot prove offline: that a node's script engine accepts the
// signatures (the SDK exposes no script engine, and Schnorr signatures are
// randomized, so there are no fixed signature vectors). That is what the
// testnet run in docs/testnet-runbook.md is for.
//
// The SDK is not committed; `npm run sdk:fetch` installs it (CI does). Without
// it these tests are skipped locally, and fail when STIMULI_REQUIRE_SDK=1 (CI).
//
// Keys: derived at run time from SHA-256 of fixed labels. They are public,
// test-only and worthless; never send coins to their addresses.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { attestEscrowKey } from "../src/attestation.ts";
import { encodeAddress, PREFIX, VERSION } from "../src/kaspa/address.ts";
import { generateEscrowKey, loadEscrowKey } from "../src/kaspa/escrow-key.ts";
import { generateVerifierKey } from "../src/proof.ts";
import { blake2b } from "../src/kaspa/blake2b.ts";
import { DISPUTE_RESOLUTION_SCHEMA, disputeResolutionId, disputeResolutionMessage, type DisputeResolution } from "../src/kaspa/policy.ts";
import { verifyKaspaMessage } from "../src/kaspa/schnorr.ts";
import { testParty } from "./helpers/schnorr-sign.ts";
import { buildEscrow, buildRedeemScript, refundSignatureScript, releaseSignatureScript, type EscrowParams } from "../src/kaspa/escrow.ts";
import { disassemble, hex, OP, ScriptBuilder } from "../src/kaspa/script.ts";
import { loadKaspaSdk, SDK_PIN, sdkDir, sdkInstalled, verifySdkFiles, type KaspaSdk } from "../src/kaspa/sdk.ts";
import {
  assertEarlyRefundNegativeTest,
  assertTestnetAddress,
  buildDisputeSettlement,
  buildFundingTransaction,
  buildRefundTransaction,
  buildReleaseTransaction,
  ESCROW_SIG_OP_COUNT,
  estimateSpendFee,
  finalizeRefund,
  finalizeRelease,
  MAX_SEQUENCE,
  sdkNetworkId,
  signEscrowInput,
  signFundingTransaction,
  transactionPayments,
  verifierCosign,
  type EscrowUtxo,
  type P2pkUtxo,
  type SpendRequest,
} from "../src/kaspa/transactions.ts";

const installed = sdkInstalled();
if (!installed && process.env.STIMULI_REQUIRE_SDK === "1") {
  throw new Error(`Kaspa WASM SDK v${SDK_PIN.version} is required (STIMULI_REQUIRE_SDK=1) but not installed; run \`npm run sdk:fetch\``);
}
const skip = installed ? false : "Kaspa WASM SDK not installed (npm run sdk:fetch)";
const sdk = (): KaspaSdk => loadKaspaSdk();

// Seeded PRNG (same mulberry32 as test/kaspa-property.test.ts).
function prng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1));
  const bytes = (n: number) => Uint8Array.from({ length: n }, () => int(0, 255));
  return { int, bytes };
}
const SEED = Number(process.env.STIMULI_PROPERTY_SEED ?? 0x5717_0017) >>> 0;
const RUNS = Number(process.env.STIMULI_PROPERTY_RUNS ?? 100);

const testKey = (label: string): string => createHash("sha256").update(`stimuli-test-only:${label}`).digest("hex");
const NET = "kaspa-testnet-10" as const;
const SPEC = createHash("sha256").update("issue-17 fixture spec").digest("hex");
const LOCK = 637_200_000n; // DAA score

function parties(k: KaspaSdk) {
  const client = new k.PrivateKey(testKey("client"));
  const contractor = new k.PrivateKey(testKey("contractor"));
  const verifier = new k.PrivateKey(testKey("verifier"));
  const params: EscrowParams = {
    specSha256: SPEC,
    clientPubKey: client.toKeypair().xOnlyPublicKey,
    contractorPubKey: contractor.toKeypair().xOnlyPublicKey,
    verifierPubKey: verifier.toKeypair().xOnlyPublicKey,
    refundLockTime: LOCK,
    network: NET,
  };
  const escrow = buildEscrow(params);
  return {
    client,
    contractor,
    verifier,
    params,
    escrow,
    clientAddress: client.toAddress("testnet-10").toString(),
    contractorAddress: contractor.toAddress("testnet-10").toString(),
    verifierAddress: verifier.toAddress("testnet-10").toString(),
  };
}

const ESCROW_UTXO: EscrowUtxo = {
  transactionId: "a1".repeat(32),
  index: 0,
  amountSompi: 10_000_000_000n, // 100 TKAS
  blockDaaScore: 637_100_000n,
};

// ---------------------------------------------------------------- SDK pin

test("SDK: pinned version loads and every file matches its recorded SHA-256", { skip }, () => {
  verifySdkFiles();
  assert.equal(sdk().version(), SDK_PIN.version);
  assert.match(SDK_PIN.zipSha256, /^[0-9a-f]{64}$/);
  assert.ok(SDK_PIN.url.endsWith(`/v${SDK_PIN.version}/${SDK_PIN.asset}`));
});

test("SDK: a tampered or missing file is refused before anything runs", { skip }, () => {
  const dir = mkdtempSync(join(tmpdir(), "kaspa-sdk-tamper-"));
  try {
    for (const f of Object.keys(SDK_PIN.files)) copyFileSync(join(sdkDir(), f), join(dir, f));
    verifySdkFiles(dir); // intact copy passes
    const js = readFileSync(join(dir, "kaspa.js"), "utf8");
    writeFileSync(join(dir, "kaspa.js"), js + "\n// tampered\n");
    assert.throws(() => loadKaspaSdk(dir), /kaspa\.js has SHA-256 .* refusing to load/);
    rmSync(join(dir, "kaspa_bg.wasm"));
    assert.throws(() => verifySdkFiles(dir, ["kaspa_bg.wasm"]), /missing/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- cross-checks (ADR 0001 plan)

const SDK_NETS: [string, string][] = [
  ["kaspa", "mainnet"],
  ["kaspatest", "testnet-10"],
  ["kaspadev", "devnet"],
  ["kaspasim", "simnet"],
];

test("cross-check: our addresses equal the SDK's for random payloads, versions 0/1/8, every prefix", { skip }, () => {
  const k = sdk();
  const r = prng(SEED);
  for (let i = 0; i < RUNS; i++) {
    const [prefix, net] = SDK_NETS[i % SDK_NETS.length];
    const v = [VERSION.PubKey, VERSION.PubKeyECDSA, VERSION.ScriptHash][r.int(0, 2)];
    const payload = r.bytes(v === VERSION.PubKeyECDSA ? 33 : 32);
    const p = hex.to(payload);
    // The SDK derives the address from a standard script public key on its own.
    const script = v === VERSION.PubKey ? `20${p}ac` : v === VERSION.PubKeyECDSA ? `21${p}ab` : `aa20${p}87`;
    const theirs = k.addressFromScriptPublicKey(new k.ScriptPublicKey(0, script), net)?.toString();
    const ours = encodeAddress(prefix, v, payload);
    assert.equal(ours, theirs, `seed ${SEED} case ${i}: version ${v} prefix ${prefix}`);
    assert.equal(new k.Address(ours).toString(), ours, `SDK parses our address back, case ${i}`);
  }
});

test("cross-check: P2SH script public key and address of random redeem scripts match the SDK", { skip }, () => {
  const k = sdk();
  const r = prng(SEED + 1);
  for (let i = 0; i < RUNS; i++) {
    const redeem = r.bytes(r.int(1, 300));
    const ours = new ScriptBuilder().addOp(OP.OP_BLAKE2B).addData(blake2b(redeem, 32)).addOp(OP.OP_EQUAL).build();
    const spk = k.payToScriptHashScript(redeem);
    assert.equal(spk.version, 0);
    assert.equal(spk.script, hex.to(ours), `seed ${SEED + 1} case ${i}`);
    assert.equal(
      k.addressFromScriptPublicKey(spk, "testnet-10")?.toString(),
      encodeAddress(PREFIX[NET], VERSION.ScriptHash, blake2b(redeem, 32)),
    );
  }
});

test("cross-check: data pushes at every size boundary and lock times match the SDK ScriptBuilder", { skip }, () => {
  const k = sdk();
  const r = prng(SEED + 2);
  const sizes = [0, 1, 2, 74, 75, 76, 254, 255, 256, 520];
  for (const n of sizes) {
    for (const fill of [0x00, 0x01, 0x10, 0x81, 0xff]) {
      const data = new Uint8Array(n).fill(fill);
      assert.equal(new ScriptBuilder().addData(data).build().length > 0, true);
      assert.equal(hex.to(new ScriptBuilder().addData(data).build()), new k.ScriptBuilder().addData(data).drain(), `push ${n}x${fill}`);
    }
  }
  for (let i = 0; i < RUNS; i++) {
    const n = r.int(0, 600);
    const data = r.bytes(n);
    if (n > 520) continue; // above the script element limit the SDK leaves the script unchanged
    assert.equal(
      hex.to(new ScriptBuilder().addData(data).build()),
      new k.ScriptBuilder().addData(data).drain(),
      `seed ${SEED + 2} case ${i}`,
    );
  }
  const locks = [1n, 16n, 17n, 255n, 256n, 65_535n, 637_200_000n, 499_999_999_999n, 500_000_000_000n, 1_800_000_000_000n, (1n << 62n) - 1n];
  for (let i = 0; i < RUNS; i++) locks.push(BigInt(r.int(1, 0x7fffffff)) * BigInt(r.int(1, 0xffff)));
  for (const t of locks) {
    assert.equal(hex.to(new ScriptBuilder().addLockTime(t).build()), new k.ScriptBuilder().addLockTime(t).drain(), `lock time ${t}`);
  }
});

test("cross-check: the escrow redeem script rebuilt with the SDK ScriptBuilder is byte-identical", { skip }, () => {
  const k = sdk();
  const { params, escrow } = parties(k);
  const O = k.Opcodes;
  // prettier-ignore
  const theirs = new k.ScriptBuilder()
    .addData(params.specSha256).addOp(O.OpDrop)
    .addOp(O.OpIf)
      .addI64(2n).addData(params.clientPubKey).addData(params.contractorPubKey).addData(params.verifierPubKey).addI64(3n).addOp(O.OpCheckMultiSig)
    .addOp(O.OpElse)
      .addLockTime(params.refundLockTime).addOp(O.OpCheckLockTimeVerify).addData(params.clientPubKey).addOp(O.OpCheckSig)
    .addOp(O.OpEndIf)
    .drain();
  assert.equal(hex.to(buildRedeemScript(params)), theirs);
  assert.equal(escrow.redeemScript, theirs);
  assert.equal(k.payToScriptHashScript(theirs).script, escrow.scriptPublicKey);
  assert.equal(k.addressFromScriptPublicKey(k.payToScriptHashScript(theirs), "testnet-10")?.toString(), escrow.address);
  // Kaspa counts 3 sig ops for OP_3 OP_CHECKMULTISIG and 1 for OP_CHECKSIG.
  const asm = disassemble(hex.from(theirs));
  assert.match(asm, /OP_3 OP_CHECKMULTISIG/);
  assert.equal(asm.match(/OP_CHECKSIG\b/g)?.length, 1);
  assert.equal(ESCROW_SIG_OP_COUNT, 3 + 1);
});

test("cross-check: the SDK's key derivation gives the x-only keys and P2PK addresses we expect", { skip }, () => {
  const k = sdk();
  const { client, clientAddress } = parties(k);
  const xonly = client.toKeypair().xOnlyPublicKey;
  assert.match(xonly, /^[0-9a-f]{64}$/);
  assert.equal(clientAddress, encodeAddress("kaspatest", VERSION.PubKey, hex.from(xonly)));
  assert.equal(k.payToAddressScript(clientAddress).script, `20${xonly}ac`);
});

// ---------------------------------------------------------------- funding

function clientUtxos(address: string): P2pkUtxo[] {
  return [
    { address, transactionId: "c1".repeat(32), index: 1, amountSompi: 6_000_000_000n, blockDaaScore: 637_000_000n },
    { address, transactionId: "c2".repeat(32), index: 0, amountSompi: 5_000_000_000n, blockDaaScore: 637_000_100n },
  ];
}

test("funding: pays the exact escrow script, returns change, pays the SDK's minimum fee, signs every input", { skip }, () => {
  const k = sdk();
  const { client, params, escrow, clientAddress } = parties(k);
  const amount = 10_000_000_000n;
  const { tx, feeSompi } = buildFundingTransaction(k, {
    escrow,
    params,
    amountSompi: amount,
    utxos: clientUtxos(clientAddress),
    changeAddress: clientAddress,
  });
  assert.equal(tx.outputs[0].value, amount);
  assert.equal(tx.outputs[0].scriptPublicKey.script, escrow.scriptPublicKey);
  assert.equal(tx.outputs[1].scriptPublicKey.script, k.payToAddressScript(clientAddress).script);
  assert.equal(tx.outputs[1].value, 11_000_000_000n - amount - feeSompi);
  assert.ok(feeSompi > 0n);
  assert.deepEqual(
    transactionPayments(k, NET, tx).map((p) => p.address),
    [escrow.address, clientAddress],
  );
  const idBefore = tx.id;
  const signed = signFundingTransaction(k, tx, [client]);
  assert.equal(signed.id, idBefore, "signature scripts are not part of the Kaspa transaction id");
  for (const input of signed.inputs) {
    assert.match(input.signatureScript ?? "", /^41[0-9a-f]{128}01$/, "OP_DATA_65 <64-byte Schnorr sig> SIGHASH_ALL");
    assert.equal(input.sigOpCount, 1);
  }
  // The fee we paid covers the SDK's requirement for the signed transaction.
  const need = k.calculateTransactionFee("testnet-10", signed);
  assert.ok(need !== undefined && feeSompi >= need, `paid ${feeSompi}, SDK needs ${need}`);
});

test("funding: refuses insufficient funds, a mainnet change address, and mainnet UTXOs", { skip }, () => {
  const k = sdk();
  const { params, escrow, clientAddress, client } = parties(k);
  const utxos = clientUtxos(clientAddress);
  assert.throws(
    () => buildFundingTransaction(k, { escrow, params, amountSompi: 11_000_000_000n, utxos, changeAddress: clientAddress }),
    /need .* \(amount \+ fee\)/,
  );
  const mainnetAddr = client.toAddress("mainnet").toString();
  assert.throws(
    () => buildFundingTransaction(k, { escrow, params, amountSompi: 1_000_000_000n, utxos, changeAddress: mainnetAddr }),
    /not a testnet \(kaspatest:\) address/,
  );
  assert.throws(
    () =>
      buildFundingTransaction(k, {
        escrow,
        params,
        amountSompi: 1_000_000_000n,
        utxos: [{ ...utxos[0], address: mainnetAddr }],
        changeAddress: clientAddress,
      }),
    /funding UTXO 0 .* not a testnet/,
  );
});

// ---------------------------------------------------------------- release

function releaseRequest(p: ReturnType<typeof parties>, k: KaspaSdk, to = p.contractorAddress): SpendRequest {
  const probe: SpendRequest = {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    outputs: [{ address: to, amountSompi: ESCROW_UTXO.amountSompi - 1_000_000n }],
  };
  const fee = estimateSpendFee(k, probe, "release");
  return { ...probe, outputs: [{ address: to, amountSompi: ESCROW_UTXO.amountSompi - fee }] };
}

// The verifier's Ed25519 proof key attests its escrow key (issue #30); the
// co-signer trusts only that proof key.
const PROOF_KEY = generateVerifierKey();
const TRUST = { trustedProofKeys: [PROOF_KEY.publicKey] };
const attested = (p: ReturnType<typeof parties>) => ({
  proof: { valid: true, specSha256: SPEC, verifierEscrowKey: p.params.verifierPubKey, payoutSompi: ESCROW_UTXO.amountSompi },
  escrowKeyAttestation: attestEscrowKey(p.params.verifierPubKey, NET, PROOF_KEY.privatePem),
});

test("release: contractor + verifier co-sign; signature script is <sig_contractor> <sig_verifier> OP_1 <redeem>", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const req = releaseRequest(p, k);
  const { tx, feeSompi } = buildReleaseTransaction(k, req);
  assert.equal(tx.lockTime, 0n);
  assert.equal(tx.inputs.length, 1);
  assert.equal(tx.inputs[0].sigOpCount, ESCROW_SIG_OP_COUNT);
  assert.equal(tx.inputs[0].sequence, 0n);
  assert.equal(tx.outputs[0].value + feeSompi, ESCROW_UTXO.amountSompi);
  assert.deepEqual(transactionPayments(k, NET, tx), [{ address: p.contractorAddress, amountSompi: ESCROW_UTXO.amountSompi - feeSompi }]);

  const sigContractor = signEscrowInput(k, tx, p.params, "contractor", p.contractor);
  const sigVerifier = verifierCosign(
    k,
    tx,
    p.params,
    p.verifier,
    {
      cosignWith: "contractor",
      contractorAddress: p.contractorAddress,
      clientAddress: p.clientAddress,
      ...attested(p),
    },
    TRUST,
  );
  for (const s of [sigContractor, sigVerifier]) assert.match(s, /^[0-9a-f]{128}01$/);
  assert.notEqual(sigContractor, sigVerifier);

  const id = tx.id;
  finalizeRelease(tx, p.escrow, { verifier: sigVerifier, contractor: sigContractor });
  assert.equal(tx.id, id);
  const script = tx.inputs[0].signatureScript ?? "";
  assert.equal(script, releaseSignatureScript(p.escrow.redeemScript, { contractor: sigContractor, verifier: sigVerifier }));
  assert.equal(disassemble(hex.from(script)), `${sigContractor} ${sigVerifier} OP_1 ${p.escrow.redeemScript}`);
  const need = k.calculateTransactionFee("testnet-10", tx);
  assert.ok(need !== undefined && feeSompi >= need, `paid ${feeSompi}, SDK needs ${need} for the signed release`);
});

test("release: client + contractor can settle a dispute without the verifier", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const half = ESCROW_UTXO.amountSompi / 2n;
  const probe: SpendRequest = {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    outputs: [
      { address: p.contractorAddress, amountSompi: half },
      { address: p.clientAddress, amountSompi: half - 1_000_000n },
    ],
  };
  const fee = estimateSpendFee(k, probe, "release");
  probe.outputs[1].amountSompi = half - fee;
  const { tx } = buildReleaseTransaction(k, probe);
  const sigs = {
    client: signEscrowInput(k, tx, p.params, "client", p.client),
    contractor: signEscrowInput(k, tx, p.params, "contractor", p.contractor),
  };
  finalizeRelease(tx, p.escrow, sigs);
  assert.equal(
    disassemble(hex.from(tx.inputs[0].signatureScript ?? "")),
    `${sigs.client} ${sigs.contractor} OP_1 ${p.escrow.redeemScript}`,
  );
});

test("settlement: buildDisputeSettlement splits between contractor and client, fee from the client's share", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const base = {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    contractorAddress: p.contractorAddress,
    clientAddress: p.clientAddress,
  };
  const { tx, feeSompi } = buildDisputeSettlement(k, { ...base, toContractorSompi: 6_000_000_000n });
  assert.equal(tx.lockTime, 0n);
  assert.deepEqual(transactionPayments(k, NET, tx), [
    { address: p.contractorAddress, amountSompi: 6_000_000_000n },
    { address: p.clientAddress, amountSompi: ESCROW_UTXO.amountSompi - 6_000_000_000n - feeSompi },
  ]);
  const sigs = {
    client: signEscrowInput(k, tx, p.params, "client", p.client),
    contractor: signEscrowInput(k, tx, p.params, "contractor", p.contractor),
  };
  finalizeRelease(tx, p.escrow, sigs);
  assert.equal(
    disassemble(hex.from(tx.inputs[0].signatureScript ?? "")),
    `${sigs.client} ${sigs.contractor} OP_1 ${p.escrow.redeemScript}`,
  );
  const need = k.calculateTransactionFee("testnet-10", tx);
  assert.ok(need !== undefined && feeSompi >= need, `paid ${feeSompi}, SDK needs ${need} for the signed settlement`);

  // Everything back to the client: one output; nothing to the client: refused (no room for the fee).
  const allBack = buildDisputeSettlement(k, { ...base, toContractorSompi: 0n });
  assert.deepEqual(
    transactionPayments(k, NET, allBack.tx).map((o) => o.address),
    [p.clientAddress],
  );
  assert.throws(() => buildDisputeSettlement(k, { ...base, toContractorSompi: ESCROW_UTXO.amountSompi }), /nothing for the fee/);
  assert.throws(() => buildDisputeSettlement(k, { ...base, toContractorSompi: -1n }), /between 0 and/);
  assert.throws(() => buildDisputeSettlement(k, { ...base, clientAddress: p.contractorAddress, toContractorSompi: 1n }), /must differ/);
  const main = p.client.toAddress("mainnet").toString();
  assert.throws(() => buildDisputeSettlement(k, { ...base, clientAddress: main, toContractorSompi: 1n }), /not a testnet/);
  // The verifier's key cannot stand in for the client on a settlement.
  assert.throws(() => signEscrowInput(k, allBack.tx, p.params, "client", p.verifier), /does not match the escrow's client/);
});

test("negative test guard: early refund only on a testnet node, testnet escrow, DAA lock time not yet reached", () => {
  const params: EscrowParams = {
    specSha256: SPEC,
    clientPubKey: "11".repeat(32),
    contractorPubKey: "22".repeat(32),
    verifierPubKey: "33".repeat(32),
    refundLockTime: LOCK,
    network: NET,
  };
  assert.doesNotThrow(() => assertEarlyRefundNegativeTest("testnet-10", params, LOCK - 1n));
  for (const net of ["mainnet", "devnet", "simnet", "testnet-12", ""]) {
    assert.throws(() => assertEarlyRefundNegativeTest(net, params, LOCK - 1n), /testnet only/, net);
  }
  assert.throws(() => assertEarlyRefundNegativeTest("testnet-10", { ...params, network: "kaspa-mainnet" }, LOCK - 1n), /testnet-only/);
  assert.throws(() => assertEarlyRefundNegativeTest("testnet-10", params, LOCK), /already been reached/);
  assert.throws(() => assertEarlyRefundNegativeTest("testnet-10", params, LOCK + 5n), /real refund/);
  assert.throws(
    () => assertEarlyRefundNegativeTest("testnet-10", { ...params, refundLockTime: 1_900_000_000_000n }, 0n),
    /DAA-score lock time/,
  );
});

test("release: the verifier refuses without a valid proof, or when an output pays anyone else", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const { tx } = buildReleaseTransaction(k, releaseRequest(p, k));
  const { proof, escrowKeyAttestation } = attested(p);
  const base = {
    cosignWith: "contractor" as const,
    contractorAddress: p.contractorAddress,
    clientAddress: p.clientAddress,
    escrowKeyAttestation,
  };
  assert.throws(() => verifierCosign(k, tx, p.params, p.verifier, base, TRUST), /needs a valid milestone proof/);
  assert.throws(
    () => verifierCosign(k, tx, p.params, p.verifier, { ...base, proof: { ...proof, specSha256: "0".repeat(64) } }, TRUST),
    /different spec/,
  );
  // A release to the verifier's own address: the policy reads the real outputs.
  const { tx: toVerifier } = buildReleaseTransaction(k, releaseRequest(p, k, p.verifierAddress));
  assert.throws(
    () => verifierCosign(k, toVerifier, p.params, p.verifier, { ...base, proof }, { ...TRUST, operatorAddresses: [p.verifierAddress] }),
    /operator address/,
  );
  assert.throws(
    () => verifierCosign(k, toVerifier, p.params, p.verifier, { ...base, proof }, TRUST),
    /neither the agreed contractor nor client/,
  );
});

test("escrow key (issue #30): the SDK derives the same x-only key as node:crypto for generated verifier keys", { skip }, () => {
  const k = sdk();
  for (let i = 0; i < 64; i++) {
    const g = generateEscrowKey();
    const loaded = loadEscrowKey(g.privatePem);
    assert.equal(new k.PrivateKey(loaded.privateKeyHex).toKeypair().xOnlyPublicKey, g.xOnlyPublicKey, `key ${i}`);
  }
});

test("release (issue #30): the verifier co-signs only for an escrow whose verifier key its proof key attested", { skip }, () => {
  const k = sdk();
  // A verifier escrow key generated and loaded the way `stimulian escrow-keygen` does, signed with by the SDK.
  const g = loadEscrowKey(generateEscrowKey().privatePem);
  const verifier = new k.PrivateKey(g.privateKeyHex);
  const base = parties(k);
  const params: EscrowParams = { ...base.params, verifierPubKey: g.xOnlyPublicKey };
  const p = { ...base, verifier, params, escrow: buildEscrow(params) };
  const { tx } = buildReleaseTransaction(k, releaseRequest(p, k));
  const req = { cosignWith: "contractor" as const, contractorAddress: p.contractorAddress, clientAddress: p.clientAddress };
  const ok = attested(p);
  assert.match(verifierCosign(k, tx, p.params, p.verifier, { ...req, ...ok }, TRUST), /^[0-9a-f]{128}01$/);

  // No trusted proof key, no attestation, or an attestation of another key: refused before any signing.
  assert.throws(() => verifierCosign(k, tx, p.params, p.verifier, { ...req, ...ok }), /no trusted verifier proof key/);
  assert.throws(() => verifierCosign(k, tx, p.params, p.verifier, { ...req, proof: ok.proof }, TRUST), /has no attestation/);
  const elsewhere = attested(base); // attests the fixture verifier key, not this escrow's
  assert.throws(
    () =>
      verifierCosign(k, tx, p.params, p.verifier, { ...req, proof: ok.proof, escrowKeyAttestation: elsewhere.escrowKeyAttestation }, TRUST),
    /escrow key attestation: attests escrow key/,
  );
  // A proof that authorises another escrow key is refused even with a good attestation.
  assert.throws(
    () => verifierCosign(k, tx, p.params, p.verifier, { ...req, ...ok, proof: elsewhere.proof }, TRUST),
    /proof authorises a different escrow key/,
  );
  // An attestation by an untrusted proof key.
  const foreign = attestEscrowKey(g.xOnlyPublicKey, NET, generateVerifierKey().privatePem);
  assert.throws(
    () => verifierCosign(k, tx, p.params, p.verifier, { ...req, proof: ok.proof, escrowKeyAttestation: foreign }, TRUST),
    /attesting proof key is not trusted/,
  );
});

test("release: keys must match the party, fees must cover the SDK minimum, outputs cannot exceed the escrow", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const { tx } = buildReleaseTransaction(k, releaseRequest(p, k));
  assert.throws(() => signEscrowInput(k, tx, p.params, "contractor", p.verifier), /does not match the escrow's contractor/);
  assert.throws(() => signEscrowInput(k, tx, p.params, "verifier", new k.PrivateKey(testKey("stranger"))), /does not match/);
  assert.throws(
    () =>
      buildReleaseTransaction(k, {
        escrow: p.escrow,
        params: p.params,
        utxo: ESCROW_UTXO,
        outputs: [{ address: p.contractorAddress, amountSompi: ESCROW_UTXO.amountSompi }],
      }),
    /fee too low/,
  );
  assert.throws(
    () =>
      buildReleaseTransaction(k, {
        escrow: p.escrow,
        params: p.params,
        utxo: ESCROW_UTXO,
        outputs: [{ address: p.contractorAddress, amountSompi: ESCROW_UTXO.amountSompi + 1n }],
      }),
    /more than the escrow UTXO holds/,
  );
  assert.throws(() => finalizeRelease(tx, p.escrow, { contractor: "00".repeat(65) }), /exactly two signatures/);
  // Escrow params that do not produce this escrow are refused.
  assert.throws(
    () => buildReleaseTransaction(k, { ...releaseRequest(p, k), params: { ...p.params, refundLockTime: LOCK + 1n } }),
    /do not produce this escrow/,
  );
});

// ---------------------------------------------------------------- escrow/fee regressions

test("regression: the verifier refuses a release that pays the contractor a token amount and the rest to the client", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  // 1 KAS to the contractor (1 sompi would already break the storage-mass limit), the rest back to the client.
  const probe: SpendRequest = {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    outputs: [
      { address: p.contractorAddress, amountSompi: 100_000_000n },
      { address: p.clientAddress, amountSompi: ESCROW_UTXO.amountSompi - 100_000_000n - 1_000_000n },
    ],
  };
  const fee = estimateSpendFee(k, probe, "release");
  probe.outputs[1].amountSompi = ESCROW_UTXO.amountSompi - 100_000_000n - fee;
  const { tx } = buildReleaseTransaction(k, probe);
  const req = { cosignWith: "contractor" as const, contractorAddress: p.contractorAddress, clientAddress: p.clientAddress, ...attested(p) };
  assert.throws(
    () => verifierCosign(k, tx, p.params, p.verifier, req, TRUST),
    /contractor outputs total 100000000 sompi, below the agreed payout/,
  );
  // The honest release of the same escrow is co-signed.
  const honest = buildReleaseTransaction(k, releaseRequest(p, k)).tx;
  assert.match(verifierCosign(k, honest, p.params, p.verifier, req, TRUST), /^[0-9a-f]{128}01$/);
});

test("regression: client + verifier co-signs only the exact split and spec its dispute resolution commits to", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const { tx, feeSompi } = buildDisputeSettlement(k, {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    contractorAddress: p.contractorAddress,
    clientAddress: p.clientAddress,
    toContractorSompi: 4_000_000_000n,
  });
  const record = (over: Partial<DisputeResolution> = {}): DisputeResolution => ({
    schema: DISPUTE_RESOLUTION_SCHEMA,
    reference: "DR-sdk",
    specSha256: SPEC,
    network: NET,
    clientAddress: p.clientAddress,
    contractorAddress: p.contractorAddress,
    toClientSompi: (ESCROW_UTXO.amountSompi - 4_000_000_000n - feeSompi).toString(),
    toContractorSompi: "4000000000",
    ...over,
  });
  const { escrowKeyAttestation } = attested(p);
  // Each party signs the record with its own wallet (the SDK's signMessage).
  const sign = (r: DisputeResolution) => ({
    client: k.signMessage({ message: disputeResolutionMessage(r), privateKey: p.client }),
    contractor: k.signMessage({ message: disputeResolutionMessage(r), privateKey: p.contractor }),
  });
  const req = (r: DisputeResolution) => ({
    cosignWith: "client" as const,
    contractorAddress: p.contractorAddress,
    clientAddress: p.clientAddress,
    escrowKeyAttestation,
    disputeResolution: r,
    disputeResolutionId: disputeResolutionId(r),
    disputeResolutionSignatures: sign(r),
  });
  assert.match(verifierCosign(k, tx, p.params, p.verifier, req(record()), TRUST), /^[0-9a-f]{128}01$/);
  // The parties agreed 50/50, but the transaction pays 40/60.
  const agreed = record({
    toContractorSompi: "5000000000",
    toClientSompi: (ESCROW_UTXO.amountSompi - 5_000_000_000n - feeSompi).toString(),
  });
  assert.throws(() => verifierCosign(k, tx, p.params, p.verifier, req(agreed), TRUST), /the dispute resolution says exactly 5000000000/);
  // A resolution for another spec.
  assert.throws(
    () => verifierCosign(k, tx, p.params, p.verifier, req(record({ specSha256: "0".repeat(64) })), TRUST),
    /different spec than the escrow is bound to/,
  );
  // A bare id, as before, is no longer enough.
  assert.throws(
    () => verifierCosign(k, tx, p.params, p.verifier, { ...req(record()), disputeResolution: undefined }, TRUST),
    /record is missing/,
  );
});

test("regression: client + verifier co-signs only with both parties' own SDK signatures on the dispute resolution", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const { tx, feeSompi } = buildDisputeSettlement(k, {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    contractorAddress: p.contractorAddress,
    clientAddress: p.clientAddress,
    toContractorSompi: 4_000_000_000n,
  });
  const record: DisputeResolution = {
    schema: DISPUTE_RESOLUTION_SCHEMA,
    reference: "DR-sdk-sig",
    specSha256: SPEC,
    network: NET,
    clientAddress: p.clientAddress,
    contractorAddress: p.contractorAddress,
    toClientSompi: (ESCROW_UTXO.amountSompi - 4_000_000_000n - feeSompi).toString(),
    toContractorSompi: "4000000000",
  };
  const message = disputeResolutionMessage(record);
  const signBy = (key: typeof p.client) => k.signMessage({ message, privateKey: key });
  const client = signBy(p.client);
  const contractor = signBy(p.contractor);
  const { escrowKeyAttestation } = attested(p);
  const cosign = (disputeResolutionSignatures: { client?: string; contractor?: string }) =>
    verifierCosign(
      k,
      tx,
      p.params,
      p.verifier,
      {
        cosignWith: "client",
        contractorAddress: p.contractorAddress,
        clientAddress: p.clientAddress,
        escrowKeyAttestation,
        disputeResolution: record,
        disputeResolutionId: disputeResolutionId(record),
        disputeResolutionSignatures,
      },
      TRUST,
    );
  assert.match(cosign({ client, contractor }), /^[0-9a-f]{128}01$/);
  assert.throws(() => cosign({ client }), /not signed by the contractor/);
  assert.throws(() => cosign({ contractor }), /not signed by the client/);
  assert.throws(() => cosign({ client, contractor: "ab" }), /contractor's signature on the dispute resolution is malformed/);
  assert.throws(() => cosign({ client: contractor, contractor: client }), /signatures swapped/);
  // The verifier's own key (or anyone else's) cannot stand in for a party.
  assert.throws(
    () => cosign({ client, contractor: signBy(p.verifier) }),
    /contractor's signature does not verify against the contractor address's key/,
  );
  // A signature over a transaction-style digest, not the personal message, is refused.
  const raw = k.signMessage({ message: disputeResolutionId(record), privateKey: p.contractor });
  assert.throws(() => cosign({ client, contractor: raw }), /contractor's signature does not verify/);
});

test("cross-check: src/kaspa/schnorr.ts agrees with the SDK's signMessage / verifyMessage both ways", { skip }, () => {
  const k = sdk();
  for (const [i, message] of ["", "hello", "stimuli.dispute-resolution/v1:" + "ab".repeat(32), "é".repeat(150)].entries()) {
    const party = testParty(`sdk-cross-${i}`);
    const key = new k.PrivateKey(party.secretHex);
    assert.equal(key.toKeypair().xOnlyPublicKey, party.xOnlyPublicKey);
    // SDK signs (with random aux) -> our verifier accepts, and rejects for another message or key.
    const sdkSig = k.signMessage({ message, privateKey: key });
    assert.equal(verifyKaspaMessage(message, sdkSig, party.xOnlyPublicKey), true);
    assert.equal(verifyKaspaMessage(message + "x", sdkSig, party.xOnlyPublicKey), false);
    assert.equal(verifyKaspaMessage(message, sdkSig, testParty("other").xOnlyPublicKey), false);
    // The test signer (zero aux) is byte-identical to the SDK with noAuxRand, and the SDK verifies it.
    assert.equal(party.signMessage(message), k.signMessage({ message, privateKey: key, noAuxRand: true }));
    assert.equal(k.verifyMessage({ message, signature: party.signMessage(message), publicKey: party.xOnlyPublicKey }), true);
  }
});

// The SDK with calculateTransactionFee replaced, to drive the fee loops.
function withFee(k: KaspaSdk, fee: (real: bigint | undefined, call: number) => bigint | undefined): KaspaSdk {
  let calls = 0;
  const wrapped = Object.create(k) as KaspaSdk;
  Object.defineProperty(wrapped, "calculateTransactionFee", {
    value: (net: string, tx: Parameters<KaspaSdk["calculateTransactionFee"]>[1]) => fee(k.calculateTransactionFee(net, tx), calls++),
  });
  return wrapped;
}

test("regression: a fee that never settles is refused, never under-paid (funding, settlement, release)", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  // Every fee query asks for more than the last: the 3-round loop must throw, not return an under-funded tx.
  const rising = withFee(k, (real, call) => (real ?? 0n) + BigInt(call + 1) * 100_000n);
  assert.throws(
    () =>
      buildFundingTransaction(rising, {
        escrow: p.escrow,
        params: p.params,
        amountSompi: 1_000_000_000n,
        utxos: clientUtxos(p.clientAddress),
        changeAddress: p.clientAddress,
      }),
    /could not settle the funding fee/,
  );
  assert.throws(
    () =>
      buildDisputeSettlement(rising, {
        escrow: p.escrow,
        params: p.params,
        utxo: ESCROW_UTXO,
        contractorAddress: p.contractorAddress,
        clientAddress: p.clientAddress,
        toContractorSompi: 4_000_000_000n,
      }),
    /could not settle the dispute settlement fee|fee too low/,
  );
  // When the fee settles, what is paid always covers what the SDK requires for that exact transaction.
  const once = withFee(k, (real, call) => (real ?? 0n) + (call === 1 ? 50_000n : 0n));
  const funded = buildFundingTransaction(once, {
    escrow: p.escrow,
    params: p.params,
    amountSompi: 1_000_000_000n,
    utxos: clientUtxos(p.clientAddress),
    changeAddress: p.clientAddress,
  });
  for (const input of funded.tx.inputs) input.signatureScript = "41" + "00".repeat(64) + "01";
  const need = k.calculateTransactionFee("testnet-10", funded.tx);
  assert.ok(need !== undefined && funded.feeSompi >= need, `paid ${funded.feeSompi}, SDK needs ${need}`);
  // A release whose outputs leave less than the required fee is refused.
  const req = releaseRequest(p, k);
  assert.throws(
    () => buildReleaseTransaction(k, { ...req, outputs: [{ ...req.outputs[0], amountSompi: req.outputs[0].amountSompi + 1n }] }),
    /fee too low: .* lower an output by 1/,
  );
});

test("regression: sub-dust change and dispute remainders are refused, never built or folded into the fee", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const utxos = clientUtxos(p.clientAddress);
  const total = utxos.reduce((a, u) => a + u.amountSompi, 0n);
  const probe = buildFundingTransaction(k, {
    escrow: p.escrow,
    params: p.params,
    amountSompi: 1_000_000_000n,
    utxos,
    changeAddress: p.clientAddress,
  });
  for (const leftover of [1n, 500n, 600n]) {
    assert.throws(
      () =>
        buildFundingTransaction(k, {
          escrow: p.escrow,
          params: p.params,
          amountSompi: total - probe.feeSompi - leftover,
          utxos,
          changeAddress: p.clientAddress,
        }),
      /change of \d+ sompi is too small to carry under Kaspa's storage-mass limit/,
      `leftover ${leftover}`,
    );
  }
  const base = {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    contractorAddress: p.contractorAddress,
    clientAddress: p.clientAddress,
  };
  const releaseFee = estimateSpendFee(k, releaseRequest(p, k), "release");
  for (const leftover of [1n, 500n]) {
    assert.throws(
      () => buildDisputeSettlement(k, { ...base, toContractorSompi: ESCROW_UTXO.amountSompi - releaseFee - leftover }),
      /the client's remainder of \d+ sompi is too small to carry/,
      `leftover ${leftover}`,
    );
  }
  assert.throws(
    () => buildDisputeSettlement(k, { ...base, toContractorSompi: 1n }),
    /the contractor's share of 1 sompi is too small to carry/,
  );
});

// ---------------------------------------------------------------- refund

function refundRequest(p: ReturnType<typeof parties>, k: KaspaSdk): SpendRequest {
  const probe: SpendRequest = {
    escrow: p.escrow,
    params: p.params,
    utxo: ESCROW_UTXO,
    outputs: [{ address: p.clientAddress, amountSompi: ESCROW_UTXO.amountSompi - 1_000_000n }],
  };
  const fee = estimateSpendFee(k, probe, "refund");
  return { ...probe, outputs: [{ address: p.clientAddress, amountSompi: ESCROW_UTXO.amountSompi - fee }] };
}

test("refund: lock time is the escrow's, input is not final, signature script is <sig_client> OP_0 <redeem>", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  const { tx, feeSompi } = buildRefundTransaction(k, refundRequest(p, k));
  assert.equal(tx.lockTime, LOCK);
  assert.notEqual(tx.inputs[0].sequence, MAX_SEQUENCE);
  assert.equal(tx.inputs[0].sigOpCount, ESCROW_SIG_OP_COUNT);
  const sig = signEscrowInput(k, tx, p.params, "client", p.client);
  finalizeRefund(tx, p.escrow, sig);
  assert.equal(tx.inputs[0].signatureScript, refundSignatureScript(p.escrow.redeemScript, sig));
  assert.equal(disassemble(hex.from(tx.inputs[0].signatureScript ?? "")), `${sig} OP_0 ${p.escrow.redeemScript}`);
  const need = k.calculateTransactionFee("testnet-10", tx);
  assert.ok(need !== undefined && feeSompi >= need);
  // A later lock time of the same unit is allowed (still satisfies CLTV).
  assert.equal(buildRefundTransaction(k, refundRequest(p, k), LOCK + 10n).tx.lockTime, LOCK + 10n);
});

test("refund: an earlier lock time or a different lock-time unit is refused", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  assert.throws(() => buildRefundTransaction(k, refundRequest(p, k), LOCK - 1n), /before the escrow's/);
  assert.throws(() => buildRefundTransaction(k, refundRequest(p, k), 1_900_000_000_000n), /same unit/);
  const { tx } = buildRefundTransaction(k, refundRequest(p, k));
  tx.inputs[0].sequence = MAX_SEQUENCE;
  assert.throws(() => finalizeRefund(tx, p.escrow, "00".repeat(65)), /must not be final/);
});

// ---------------------------------------------------------------- testnet only

test("testnet only: mainnet and non-testnet prefixes are refused everywhere", { skip }, () => {
  const k = sdk();
  const p = parties(k);
  assert.throws(() => sdkNetworkId("kaspa-mainnet"), /testnet-only/);
  assert.equal(sdkNetworkId("kaspa-testnet-10"), "testnet-10");
  for (const net of ["mainnet", "devnet", "simnet"]) {
    const a = p.contractor.toAddress(net).toString();
    assert.throws(() => assertTestnetAddress(a), /not a testnet/, net);
    assert.throws(
      () => buildReleaseTransaction(k, { ...releaseRequest(p, k), outputs: [{ address: a, amountSompi: 1_000_000_000n }] }),
      /not a testnet/,
      net,
    );
  }
  // Even an escrow built for mainnet under test-only "reviewed" gates cannot be spent here.
  const reviewed = { mainnetLegalReviewComplete: true, feesAttorneySignoff: false };
  const mainParams: EscrowParams = { ...p.params, network: "kaspa-mainnet", allowMainnet: true, gates: reviewed };
  const mainEscrow = buildEscrow(mainParams);
  assert.throws(
    () =>
      buildReleaseTransaction(k, {
        escrow: mainEscrow,
        params: mainParams,
        utxo: ESCROW_UTXO,
        outputs: [{ address: p.contractorAddress, amountSompi: 1n }],
      }),
    /testnet-only/,
  );
  assert.throws(
    () => signEscrowInput(k, buildReleaseTransaction(k, releaseRequest(p, k)).tx, mainParams, "contractor", p.contractor),
    /testnet-only/,
  );
});

// Last on purpose: the SDK reports an invalid address with a WASM panic
// ("unreachable"), so untrusted strings are always checked by our decoder first.
test("cross-check: the SDK, like our decoder, rejects upper/mixed-case and bad-checksum addresses", { skip }, () => {
  const k = sdk();
  const { clientAddress } = parties(k);
  const variants = [
    clientAddress.toUpperCase(),
    clientAddress.replace(":q", ":Q"),
    clientAddress.slice(0, -1) + (clientAddress.endsWith("q") ? "p" : "q"),
  ];
  for (const v of variants) {
    assert.throws(() => assertTestnetAddress(v), /not a valid Kaspa address/);
    assert.throws(() => new k.Address(v));
  }
});
