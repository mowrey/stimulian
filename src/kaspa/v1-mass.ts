// Mass, fee floor and compute budget of a version-1 Kaspa transaction, as
// rusty-kaspa 2.1.0's node computes them.
//
// Why this exists: StimuliEscrow spends are v1 transactions (an input commits a
// compute budget instead of a sig-op count, as HardKAS's v1 engine builds them,
// and as the simnet run in simnet/stimuli-escrow.simnet.test.ts was accepted),
// and kaspa-wasm 2.1.0's own mass calculator does not count v1 compute budgets.
// These are fee and size formulas only: no sighash, no signing (those stay in the
// SDK, ADR 0001).
//
// Ported from HardKAS (KasLabDevs/HardKas @ 1ac75a6, MIT, packages/tx-builder/src/
// v1-mass.ts and v1-budgets.ts), which cites the rusty-kaspa 2.1.0 source of each
// term. As there, the relay fee floor is charged on the larger of compute mass
// and normalized transient mass (mempool check_transaction_standard.rs); storage
// mass has no relay-fee floor of its own but must stay within the block limit.

export const V1_PARAMS = Object.freeze({
  massPerTxByte: 1n,
  massPerScriptPubKeyByte: 10n,
  gramsPerComputeBudgetUnit: 100n,
  transientByteToMassFactor: 4n,
  storageMassParameter: 1_000_000_000_000n, // SOMPI_PER_KASPA x 10,000 (KIP-9 C)
  blockLimits: Object.freeze({ compute: 500_000n, storage: 500_000n, transient: 1_000_000n }),
  minimumRelayTransactionFee: 100_000n, // sompi per 1000 grams
  utxoConstStorage: 63n,
  utxoUnitSize: 100n,
  computeUnitsPerBudget: 10_000n,
  computeUnitsBase: 9_999n,
  scriptUnitsPerSigOp: 100_000n,
  scriptUnitsPerScriptByte: 100n,
  // mempool standardness: signature operations per P2SH input
  maxStandardP2shSigOps: 15,
});

export interface V1TxShape {
  inputs: { signatureScriptBytes: number; computeBudget: number }[];
  outputs: { scriptBytes: number }[];
  payloadBytes: number;
}

/** transaction_estimated_serialized_size for a v1 transaction without covenant bindings. */
export function v1SerializedSize(shape: V1TxShape): bigint {
  let size = 2n + 8n; // version, input count
  for (const i of shape.inputs) size += 32n + 4n + 8n + BigInt(i.signatureScriptBytes) + 8n + 2n; // outpoint, script, sequence, compute budget
  size += 8n; // output count
  for (const o of shape.outputs) size += 8n + 2n + 8n + BigInt(o.scriptBytes); // value, spk version, spk
  size += 8n + 20n + 8n + 32n + 8n + BigInt(shape.payloadBytes); // lock time, subnetwork, gas, payload hash, payload
  return size;
}

export interface V1StorageCell {
  amountSompi: bigint;
  scriptBytes: number;
}

function plurality(scriptBytes: number): bigint {
  const p = V1_PARAMS;
  return (p.utxoConstStorage + BigInt(scriptBytes) + p.utxoUnitSize - 1n) / p.utxoUnitSize;
}

/** calc_storage_mass (KIP-9 with plurality), integer arithmetic as the node does it. undefined = overflow (the node refuses). */
export function v1StorageMass(inputs: V1StorageCell[], outputs: V1StorageCell[]): bigint | undefined {
  const C = V1_PARAMS.storageMassParameter;
  const U64_MAX = 2n ** 64n - 1n;
  if (inputs.length === 0) throw new Error("a transaction without inputs has no storage mass");
  for (const c of [...inputs, ...outputs]) if (c.amountSompi <= 0n) throw new Error("storage mass needs positive amounts");
  let outsPlurality = 0n;
  let harmonicOuts = 0n;
  for (const o of outputs) {
    const p = plurality(o.scriptBytes);
    if (C * p * p > U64_MAX) return undefined;
    outsPlurality += p;
    harmonicOuts += (C * p * p) / o.amountSompi;
    if (harmonicOuts > U64_MAX) return undefined;
  }
  const insPlurality = inputs.reduce((s, i) => s + plurality(i.scriptBytes), 0n);
  const sub = (a: bigint, b: bigint) => (a > b ? a - b : 0n);
  if (outsPlurality === 1n || (inputs.length <= 2 && (insPlurality === 1n || (outsPlurality === 2n && insPlurality === 2n)))) {
    let harmonicIns = 0n;
    for (const i of inputs) {
      const p = plurality(i.scriptBytes);
      harmonicIns += (C * p * p) / i.amountSompi;
      if (harmonicIns > U64_MAX) harmonicIns = U64_MAX;
    }
    return sub(harmonicOuts, harmonicIns);
  }
  let mean = inputs.reduce((s, i) => s + i.amountSompi, 0n) / insPlurality;
  if (mean < 1n) mean = 1n;
  let arithmeticIns = insPlurality * (C / mean);
  if (arithmeticIns > U64_MAX) arithmeticIns = U64_MAX;
  return sub(harmonicOuts, arithmeticIns);
}

export interface V1Mass {
  size: bigint;
  computeMass: bigint;
  transientMass: bigint;
  storageMass: bigint;
  feeMass: bigint;
  minimumFeeSompi: bigint;
}

export function measureV1Mass(shape: V1TxShape, storage: { inputs: V1StorageCell[]; outputs: V1StorageCell[] }): V1Mass {
  const p = V1_PARAMS;
  const size = v1SerializedSize(shape);
  const spkBytes = shape.outputs.reduce((s, o) => s + 2n + BigInt(o.scriptBytes), 0n);
  const budget = shape.inputs.reduce((s, i) => {
    if (!Number.isInteger(i.computeBudget) || i.computeBudget < 0 || i.computeBudget > 0xffff)
      throw new Error("compute budget must be a u16");
    return s + BigInt(i.computeBudget) * p.gramsPerComputeBudgetUnit;
  }, 0n);
  const computeMass = size * p.massPerTxByte + spkBytes * p.massPerScriptPubKeyByte + budget;
  const transientMass = size * p.transientByteToMassFactor;
  const storageMass = v1StorageMass(storage.inputs, storage.outputs);
  if (storageMass === undefined) throw new Error("storage mass overflows: an output is far too small");
  const { compute, transient, storage: storageLimit } = p.blockLimits;
  if (computeMass > compute || transientMass > transient || storageMass > storageLimit) {
    throw new Error(
      `transaction mass above the block limit (compute ${computeMass}/${compute}, storage ${storageMass}/${storageLimit}, transient ${transientMass}/${transient}); an output is too small`,
    );
  }
  const normalizedTransient = (transientMass * compute + transient - 1n) / transient;
  const feeMass = computeMass > normalizedTransient ? computeMass : normalizedTransient;
  let minimumFeeSompi = (feeMass * p.minimumRelayTransactionFee) / 1000n;
  if (minimumFeeSompi === 0n) minimumFeeSompi = p.minimumRelayTransactionFee;
  return { size, computeMass, transientMass, storageMass, feeMass, minimumFeeSompi };
}

// ---------------------------------------------------------------- compute budget

const SIG_OPS = new Set([0xab, 0xac, 0xad, 0xd7, 0xd8]); // CheckSigECDSA, CheckSig, CheckSigVerify, CheckSigFromStack[ECDSA]
const MULTISIG_OPS = new Set([0xa9, 0xae, 0xaf]);

/** Signature operations a static scan of `ops` finds (multisig with an unknown key count counts 20). */
export function countSigOps(ops: number[]): number {
  let n = 0;
  ops.forEach((op, i) => {
    if (SIG_OPS.has(op)) n += 1;
    else if (MULTISIG_OPS.has(op)) {
      const prev = ops[i - 1];
      n += prev !== undefined && prev >= 0x51 && prev <= 0x60 ? prev - 0x50 : 20;
    }
  });
  return n;
}

/**
 * rusty-kaspa estimate_script_units_upper_bound for a P2SH input (sig ops of the
 * redeem script x 100,000 + 100 per byte of signature script and script public
 * key), and the smallest u16 budget whose allowance (budget x 10,000 + 9,999)
 * covers it. The same estimate HardKAS's `computeBudget: "estimate"` uses.
 */
export function estimateComputeBudget(sigOps: number, signatureScriptBytes: number, scriptPublicKeyBytes: number): number {
  const p = V1_PARAMS;
  const units = BigInt(sigOps) * p.scriptUnitsPerSigOp + BigInt(signatureScriptBytes + scriptPublicKeyBytes) * p.scriptUnitsPerScriptByte;
  if (units <= p.computeUnitsBase) return 0;
  const budget = (units - p.computeUnitsBase + p.computeUnitsPerBudget - 1n) / p.computeUnitsPerBudget;
  if (budget > 0xffffn) throw new Error("compute budget above u16");
  return Number(budget);
}
