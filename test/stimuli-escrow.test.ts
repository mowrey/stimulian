// StimuliEscrow script, address, signature scripts and terms comparison (issue #31),
// offline and without the SDK. The compiled artifact is checked against the
// contract source here, and against the pinned silverc when it is available
// (SILVERC, or `npm run silverc:fetch`; CI sets STIMULI_REQUIRE_SILVERC=1).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { encodeAddress, VERSION } from "../src/kaspa/address.ts";
import { buildEscrow } from "../src/kaspa/escrow.ts";
import { stimuliEscrowConstructorArgs, type SilverArg } from "../src/kaspa/hardkas-mapping.ts";
import { decodeScriptNum, disassemble, hex, ScriptBuilder, scriptNum, tokenize } from "../src/kaspa/script.ts";
import { compileArtifact, findSilverc, runSilverc } from "../src/kaspa/silverc.ts";
import {
  argsFromBytecode,
  buildStimuliEscrow,
  bytecodeForArgs,
  checkStimuliEscrow,
  compareEscrowTerms,
  fixtureConstructorArgs,
  p2shTermsFromRedeemScript,
  serializeArtifact,
  STIMULI_ESCROW_ARTIFACT,
  STIMULI_ESCROW_SOURCE,
  stimuliSignatureScript,
  stimuliTemplate,
  stimuliTermsFromScript,
  templateFromArtifact,
  type CompiledArtifact,
  type StimuliEscrowParams,
} from "../src/kaspa/stimuli-escrow.ts";
import { countSigOps, estimateComputeBudget, measureV1Mass, v1SerializedSize, v1StorageMass } from "../src/kaspa/v1-mass.ts";

const k = (b: number): string => hex.to(new Uint8Array(32).fill(b));
const addr = (b: number, version: number = VERSION.PubKey): string => encodeAddress("kaspatest", version, new Uint8Array(32).fill(b));
const REFUND_AT = 1_798_761_600_000n; // 2027-01-01T00:00:00Z

const params: StimuliEscrowParams = {
  specSha256: "ab".repeat(32),
  clientPubKey: k(1),
  contractorPubKey: k(2),
  verifierPubKey: k(3),
  clientPayoutAddress: addr(4),
  contractorPayoutAddress: addr(5),
  principalSompi: 100_000_000n,
  refundAtMs: REFUND_AT,
  network: "kaspa-testnet-10",
};
const SIG = (b: number): string => hex.to(new Uint8Array(64).fill(b)) + "01";

const artifactText = readFileSync(STIMULI_ESCROW_ARTIFACT, "utf8");
const artifact = JSON.parse(artifactText) as CompiledArtifact;

// ---------------------------------------------------------------- artifact and template

test("artifact: compiled from the committed contract source with the pinned silverc and the fixture arguments", () => {
  const source = readFileSync(STIMULI_ESCROW_SOURCE, "utf8");
  assert.equal(artifact.sourceSha256, createHash("sha256").update(source).digest("hex"), "run `npm run silverc:compile`");
  assert.equal(artifact.compiler.releaseTag, "v1.0.0");
  assert.equal(artifact.compiler.languageVersion, "0.1.0");
  assert.deepEqual(Object.keys(artifact.entries).sort(), ["mutualSettle", "refundAfterDeadline", "refundClient", "releaseToContractor"]);
  // the template rebuilds the artifact's own bytecode from the fixture arguments
  assert.equal(hex.to(bytecodeForArgs(fixtureConstructorArgs())), artifact.bytecode);
  assert.doesNotThrow(() => stimuliTemplate());
});

test("artifact: a changed source, compiler or fixture is refused", () => {
  const source = readFileSync(STIMULI_ESCROW_SOURCE, "utf8");
  assert.throws(() => templateFromArtifact(artifact, artifactText, source + "\n// edit"), /changed since the artifact was compiled/);
  assert.throws(
    () => templateFromArtifact({ ...artifact, compiler: { ...artifact.compiler, releaseTag: "v0.9.0" } }, artifactText),
    /not the pinned v1\.0\.0/,
  );
  const otherArgs = artifact.constructorArgs.map((a, i) => (i === 5 ? { kind: "int" as const, value: "1" } : a));
  assert.throws(() => templateFromArtifact({ ...artifact, constructorArgs: otherArgs }, artifactText), /other constructor arguments/);
  // a contract that no longer reads an argument has no slot for it
  const fixtureSpec = "5a".repeat(32);
  const dropped = { ...artifact, bytecode: artifact.bytecode.split(`20${fixtureSpec}`).join("00") };
  assert.throws(() => templateFromArtifact(dropped, artifactText), /argument 6 is not pushed/);
});

test("escrow: address is the P2SH of the script; each term changes the script; args read back exactly", () => {
  const e = buildStimuliEscrow(params);
  assert.equal(e.kind, "stimuli");
  assert.match(e.address, /^kaspatest:p/);
  assert.match(e.scriptPublicKey, /^aa20[0-9a-f]{64}87$/);
  assert.equal(e.entries.releaseToContractor.dispatchTag, artifact.entries.releaseToContractor.dispatchTag);
  assert.deepEqual(e.entries.releaseToContractor.signers, ["contractor", "verifier"]);
  assert.deepEqual(e.entries.refundClient.signers, ["client", "verifier"]);
  assert.deepEqual(e.entries.mutualSettle.signers, ["client", "contractor"]);
  assert.deepEqual(e.entries.refundAfterDeadline.signers, ["client"]);
  assert.deepEqual(argsFromBytecode(hex.from(e.redeemScript)), stimuliEscrowConstructorArgs(params, REFUND_AT));
  assert.deepEqual(stimuliTermsFromScript(e.redeemScript, "kaspa-testnet-10"), {
    specSha256: params.specSha256,
    clientPubKey: k(1),
    contractorPubKey: k(2),
    verifierPubKey: k(3),
    clientPayoutAddress: addr(4),
    contractorPayoutAddress: addr(5),
    principalSompi: 100_000_000n,
    refundAtMs: REFUND_AT,
  });
  const variants: Partial<StimuliEscrowParams>[] = [
    { specSha256: "cd".repeat(32) },
    { clientPubKey: k(6) },
    { contractorPubKey: k(6) },
    { verifierPubKey: k(6) },
    { clientPayoutAddress: addr(6) },
    { contractorPayoutAddress: addr(6, VERSION.ScriptHash) },
    { principalSompi: 100_000_001n },
    { refundAtMs: REFUND_AT + 1n },
  ];
  const seen = new Set([e.address]);
  for (const v of variants) {
    const other = buildStimuliEscrow({ ...params, ...v });
    assert.ok(
      !seen.has(other.address),
      JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x)),
    );
    seen.add(other.address);
    assert.doesNotThrow(() => checkStimuliEscrow(other, { ...params, ...v }));
  }
  // small principals collapse to OP_n, P2SH payouts are one byte longer: still read back exactly
  for (const principalSompi of [1n, 16n, 17n, 127n, 128n, 255n, 256n, 2n ** 31n, 2n ** 55n]) {
    const p = { ...params, principalSompi, contractorPayoutAddress: addr(7, VERSION.ScriptHash) };
    const t = stimuliTermsFromScript(buildStimuliEscrow(p).redeemScript, "kaspa-testnet-10");
    assert.equal(t.principalSompi, principalSompi);
    assert.equal(t.contractorPayoutAddress, p.contractorPayoutAddress);
  }
});

test("escrow: testnet only, Unix-ms deadline, distinct keys and payout addresses", () => {
  assert.throws(() => buildStimuliEscrow({ ...params, network: "kaspa-mainnet" }), /testnet-only/);
  assert.throws(() => buildStimuliEscrow({ ...params, refundAtMs: 637_200_000n }), /milliseconds/);
  const main = encodeAddress("kaspa", VERSION.PubKey, new Uint8Array(32).fill(4));
  assert.throws(() => buildStimuliEscrow({ ...params, clientPayoutAddress: main }), /not a kaspa-testnet-10 address/);
  assert.throws(() => buildStimuliEscrow({ ...params, contractorPubKey: k(1) }), /must all differ/);
  assert.throws(() => buildStimuliEscrow({ ...params, contractorPayoutAddress: addr(4) }), /must differ/);
  assert.throws(() => buildStimuliEscrow({ ...params, principalSompi: 0n }), /positive/);
  assert.throws(() => stimuliTermsFromScript(buildStimuliEscrow(params).redeemScript, "kaspa-mainnet"), /testnet-only/);
});

test("escrow: a script that is not exactly the template is refused when read back or checked", () => {
  const e = buildStimuliEscrow(params);
  const script = hex.from(e.redeemScript);
  const flipped = script.slice();
  flipped[0] ^= 1; // OP_DUP -> something else
  assert.throws(() => argsFromBytecode(flipped), /not a StimuliEscrow script/);
  // the same argument with two different values in two places
  const t = tokenize(script);
  const firstClientKey = t.findIndex((x) => x.data && hex.to(x.data) === k(1));
  const tampered = t.map((x, i) => (i === firstClientKey ? new ScriptBuilder().addData(hex.from(k(9))).build() : x.raw));
  const joined = Uint8Array.from(tampered.flatMap((b) => [...b]));
  assert.throws(() => argsFromBytecode(joined), /constructor argument 0 differs between its uses/);
  assert.throws(() => argsFromBytecode(script.slice(0, -1)), /not a StimuliEscrow script|malformed/);
  assert.throws(() => checkStimuliEscrow({ ...e, redeemScript: hex.to(joined) }, params), /do not produce this escrow/);
  assert.throws(() => checkStimuliEscrow(e, { ...params, principalSompi: 2n }), /do not produce this escrow/);
  assert.throws(
    () => checkStimuliEscrow({ ...e, address: buildStimuliEscrow({ ...params, principalSompi: 2n }).address }, params),
    /address/,
  );
});

// ---------------------------------------------------------------- signature scripts

test("signature scripts: <sigs in parameter order> <dispatch tag> <script>, exactly the entry's signers", () => {
  const e = buildStimuliEscrow(params);
  const tag = (n: keyof typeof e.entries) => e.entries[n].dispatchTag;
  assert.equal(
    disassemble(hex.from(stimuliSignatureScript(e, "releaseToContractor", { verifier: SIG(3), contractor: SIG(2) }))),
    `${SIG(2)} ${SIG(3)} ${tag("releaseToContractor")} ${e.redeemScript}`,
  );
  assert.equal(
    disassemble(hex.from(stimuliSignatureScript(e, "refundClient", { client: SIG(1), verifier: SIG(3) }))),
    `${SIG(1)} ${SIG(3)} ${tag("refundClient")} ${e.redeemScript}`,
  );
  assert.equal(
    disassemble(hex.from(stimuliSignatureScript(e, "mutualSettle", { contractor: SIG(2), client: SIG(1) }))),
    `${SIG(1)} ${SIG(2)} ${tag("mutualSettle")} ${e.redeemScript}`,
  );
  assert.equal(
    disassemble(hex.from(stimuliSignatureScript(e, "refundAfterDeadline", { client: SIG(1) }))),
    `${SIG(1)} ${tag("refundAfterDeadline")} ${e.redeemScript}`,
  );
  // the script dispatches on the tag it finds on top of the stack
  assert.ok(e.redeemScript.startsWith(`7604${tag("releaseToContractor")}87`));
  assert.throws(() => stimuliSignatureScript(e, "refundAfterDeadline", { client: SIG(1), verifier: SIG(3) }), /not signed by the verifier/);
  assert.throws(() => stimuliSignatureScript(e, "releaseToContractor", { contractor: SIG(2) }), /missing the verifier signature/);
  assert.throws(() => stimuliSignatureScript(e, "mutualSettle", { client: SIG(1), contractor: "00".repeat(64) }), /65 bytes/);
});

// ---------------------------------------------------------------- terms comparison

test("compare: the P2SH escrow and StimuliEscrow for one milestone bind the same parties, spec, amount and deadline", () => {
  const p2shParams = {
    specSha256: params.specSha256,
    clientPubKey: k(1),
    contractorPubKey: k(2),
    verifierPubKey: k(3),
    refundLockTime: REFUND_AT,
    network: "kaspa-testnet-10" as const,
  };
  const p2sh = buildEscrow(p2shParams);
  const read = p2shTermsFromRedeemScript(p2sh.redeemScript);
  assert.deepEqual(read, {
    specSha256: params.specSha256,
    clientPubKey: k(1),
    contractorPubKey: k(2),
    verifierPubKey: k(3),
    refundLockTime: REFUND_AT,
  });
  const stimuli = buildStimuliEscrow(params);
  const same = compareEscrowTerms({ network: "kaspa-testnet-10", amountSompi: 100_000_000n, ...read }, stimuli);
  assert.equal(same.same, true, JSON.stringify(same.terms));
  assert.deepEqual(
    same.terms.map((t) => t.term),
    ["network", "specSha256", "clientPubKey", "contractorPubKey", "verifierPubKey", "amountSompi", "refundDeadline"],
  );
  assert.deepEqual(
    same.stimuliOnly.map((t) => t.value),
    [addr(4), addr(5)],
  );

  const differs = (over: Partial<StimuliEscrowParams>, term: string) => {
    const c = compareEscrowTerms(
      { network: "kaspa-testnet-10", amountSompi: 100_000_000n, ...read },
      buildStimuliEscrow({ ...params, ...over }),
    );
    assert.equal(c.same, false);
    assert.deepEqual(
      c.terms.filter((t) => !t.same).map((t) => t.term),
      [term],
    );
  };
  differs({ principalSompi: 99_999_999n }, "amountSompi");
  differs({ refundAtMs: REFUND_AT + 1n }, "refundDeadline");
  differs({ verifierPubKey: k(9) }, "verifierPubKey");
  differs({ specSha256: "00".repeat(32) }, "specSha256");
  differs({ network: "kaspa-testnet-11" }, "network");

  // a DAA-score P2SH deadline never matches a Unix-ms refundAt
  const daa = p2shTermsFromRedeemScript(buildEscrow({ ...p2shParams, refundLockTime: 637_200_000n }).redeemScript);
  const c = compareEscrowTerms({ network: "kaspa-testnet-10", amountSompi: 100_000_000n, ...daa }, stimuli);
  assert.equal(c.same, false);
  assert.match(c.notes.join(" "), /DAA score/);
  assert.throws(() => p2shTermsFromRedeemScript(stimuli.redeemScript), /not a Stimuli P2SH escrow/);
});

// ---------------------------------------------------------------- script numbers and tokens

test("script numbers: minimal encoding round trip, rejects non-minimal", () => {
  for (const n of [0n, 1n, -1n, 16n, 127n, 128n, -128n, 255n, 256n, 32767n, 32768n, 100_000_000n, REFUND_AT, 2n ** 62n, -(2n ** 62n)]) {
    assert.equal(decodeScriptNum(scriptNum(n)), n, n.toString());
  }
  assert.equal(hex.to(scriptNum(100_000_000n)), "00e1f505");
  assert.equal(hex.to(scriptNum(128n)), "8000");
  assert.equal(hex.to(scriptNum(-1n)), "81");
  assert.throws(() => decodeScriptNum(Uint8Array.of(1, 0)), /minimally/);
  assert.throws(() => decodeScriptNum(Uint8Array.of(0x80)), /minimally/);
  const t = tokenize(hex.from("00 51 60 4f 0201ff 4c0100 4d0100aa ac".replaceAll(" ", "")));
  assert.deepEqual(
    t.map((x) => [x.op, x.data ? hex.to(x.data) : null]),
    [
      [0x00, ""],
      [0x51, "01"],
      [0x60, "10"],
      [0x4f, "81"],
      [0x02, "01ff"],
      [0x4c, "00"],
      [0x4d, "aa"],
      [0xac, null],
    ],
  );
  assert.throws(() => tokenize(hex.from("4d01")), /truncated/);
});

// ---------------------------------------------------------------- v1 mass

test("v1 mass: serialized size, storage mass and fee floor follow the node formulas", () => {
  const shape = { inputs: [{ signatureScriptBytes: 1032, computeBudget: 80 }], outputs: [{ scriptBytes: 34 }], payloadBytes: 0 };
  // 10 + (36 + 8 + 1032 + 8 + 2) + 8 + (8 + 2 + 8 + 34) + 8 + 20 + 8 + 32 + 8
  assert.equal(v1SerializedSize(shape), 1232n);
  const m = measureV1Mass(shape, {
    inputs: [{ amountSompi: 103_000_000n, scriptBytes: 35 }],
    outputs: [{ amountSompi: 100_000_000n, scriptBytes: 34 }],
  });
  assert.equal(m.computeMass, 1232n + 36n * 10n + 8000n);
  assert.equal(m.minimumFeeSompi, (m.computeMass * 100_000n) / 1000n);
  // relaxed KIP-9: C/out - C/in for one plurality-1 output
  assert.equal(v1StorageMass([{ amountSompi: 200_000_000n, scriptBytes: 35 }], [{ amountSompi: 100_000_000n, scriptBytes: 34 }]), 5_000n);
  assert.throws(
    () =>
      measureV1Mass(shape, {
        inputs: [{ amountSompi: 103_000_000n, scriptBytes: 35 }],
        outputs: [{ amountSompi: 1_000n, scriptBytes: 34 }],
      }),
    /block limit/,
  );
  // the escrow script's signature operations, and the budget rusty-kaspa's estimate gives a release spend
  const ops = tokenize(hex.from(buildStimuliEscrow(params).redeemScript)).map((t) => t.op);
  assert.equal(countSigOps(ops), 7);
  assert.equal(estimateComputeBudget(7, 1032, 35), 80);
  assert.equal(estimateComputeBudget(0, 10, 0), 0);
  assert.equal(countSigOps([0x52, 0xae]), 2);
  assert.equal(countSigOps([0x02, 0xae]), 20);
});

// ---------------------------------------------------------------- against the pinned silverc

const silverc = findSilverc();
if (!silverc && process.env.STIMULI_REQUIRE_SILVERC === "1") {
  throw new Error("silverc is required (STIMULI_REQUIRE_SILVERC=1) but not found; run `npm run silverc:fetch` or set SILVERC");
}
const noSilverc = silverc ? false : "silverc not installed (npm run silverc:fetch, or SILVERC=...)";

test("silverc: recompiling the contract reproduces the committed artifact byte for byte", { skip: noSilverc }, () => {
  const dir = mkdtempSync(join(tmpdir(), "stimuli-escrow-"));
  try {
    assert.equal(
      serializeArtifact(compileArtifact(silverc!, fixtureConstructorArgs(), dir)),
      artifactText,
      "run `npm run silverc:compile`",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// Seeded PRNG (mulberry32, as test/kaspa-property.test.ts).
function prng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test(
  "silverc: the template equals silverc's bytecode for random terms (push widths, P2SH payouts, small ints)",
  { skip: noSilverc },
  () => {
    const rand = prng(Number(process.env.STIMULI_PROPERTY_SEED ?? 0x5717_0031));
    const runs = Number(process.env.STIMULI_SILVERC_RUNS ?? 12);
    const bytes = () => Uint8Array.from({ length: 32 }, () => Math.floor(rand() * 256));
    const principals = [1n, 2n, 16n, 17n, 127n, 128n, 255n, 256n, 65_535n, 65_536n, 2n ** 31n - 1n, 2n ** 31n, 2n ** 53n + 1n];
    const dir = mkdtempSync(join(tmpdir(), "stimuli-escrow-"));
    try {
      for (let i = 0; i < runs; i++) {
        const p: StimuliEscrowParams = {
          ...params,
          specSha256: hex.to(bytes()),
          clientPubKey: hex.to(bytes()),
          contractorPubKey: hex.to(bytes()),
          verifierPubKey: hex.to(bytes()),
          clientPayoutAddress: encodeAddress("kaspatest", i % 2 ? VERSION.ScriptHash : VERSION.PubKey, bytes()),
          contractorPayoutAddress: encodeAddress("kaspatest", i % 3 ? VERSION.PubKey : VERSION.ScriptHash, bytes()),
          principalSompi: i < principals.length ? principals[i] : BigInt(Math.floor(rand() * 2 ** 40)) + 1n,
          refundAtMs: REFUND_AT + BigInt(Math.floor(rand() * 2 ** 40)),
        };
        const args: SilverArg[] = stimuliEscrowConstructorArgs(p, p.refundAtMs);
        const compiled = JSON.parse(runSilverc(silverc!, args, dir)) as {
          contracts: { StimuliEscrow: { compiled: { bytecode: number[] } } };
        };
        const theirs = hex.to(Uint8Array.from(compiled.contracts.StimuliEscrow.compiled.bytecode));
        assert.equal(buildStimuliEscrow(p).redeemScript, theirs, `case ${i}`);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
);
