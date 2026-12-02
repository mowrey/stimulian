// StimuliEscrow transactions on Kaspa TESTNET (ADR 0002, issue #31), built and
// signed with the pinned Kaspa WASM SDK (ADR 0001): this file never computes a
// sighash or a signature.
//
//   funding              client P2PK UTXOs -> StimuliEscrow P2SH output of principal + fee reserve
//   releaseToContractor  contractor + verifier: principal to the contractor's payout address
//   refundClient         client + verifier: principal to the client's payout address
//   mutualSettle         client + contractor: principal to one side, or split (client first)
//   refundAfterDeadline  client alone, lock time >= refundAt: principal to the client
//
// Every entry pays exactly `principal` (the contract checks it), so the fee is
// what the escrow UTXO holds above principal. The builders refuse a fee below
// the node's floor, and above `maxFeeSompi`, since that excess can only go to
// miners.
//
// Spends are version-1 transactions, as HardKAS's v1 engine builds contract
// spends (and as rusty-kaspad 2.1.0 accepted on simnet,
// simnet/stimuli-escrow.simnet.test.ts): sig-op count 0, a compute budget per
// input (rusty-kaspa's upper-bound estimate), storage mass set, sequence 0.
// Mass and fee follow the node's rules (./v1-mass.ts), because the SDK's fee
// calculator does not count v1 compute budgets.
//
// Signing: each party signs only with its own key (checked against the escrow's
// key). The verifier never signs through signStimuliInput: its co-signature goes
// through stimuliVerifierCosign, which runs src/kaspa/policy.ts (rule 6
// included: the escrow's verifier key must be attested by a trusted proof key)
// against the transaction's actual outputs and the escrow's own terms.
//
// Testnet only: non-testnet networks and addresses are refused everywhere.
import { verifierCosignDecision, type CosignPolicy, type CosignRequest } from "./policy.ts";
import { hex, tokenize } from "./script.ts";
import { LOCK_TIME_THRESHOLD_MS } from "./hardkas-mapping.ts";
import {
  checkStimuliEscrow,
  stimuliSignatureScript,
  type StimuliEntry,
  type StimuliEscrow,
  type StimuliEscrowParams,
  type StimuliSigner,
} from "./stimuli-escrow.ts";
import {
  assertTestnetAddress,
  buildPaymentFromUtxos,
  MAX_SEQUENCE,
  SIGHASH_ALL_BYTE,
  sdkNetworkId,
  transactionPayments,
  type BuiltTransaction,
  type EscrowUtxo,
  type P2pkUtxo,
  type Payment,
} from "./transactions.ts";
import { countSigOps, estimateComputeBudget, measureV1Mass, V1_PARAMS, type V1Mass } from "./v1-mass.ts";
import type { KaspaSdk, SdkPrivateKey, SdkTransaction } from "./sdk.ts";

/** Fee left in the escrow by default: principal + this is what the client funds (as the simnet run: 0.03 TKAS). */
export const DEFAULT_FEE_RESERVE_SOMPI = 3_000_000n;
/** Largest fee a spend may pay by default (what the escrow holds above principal goes to miners). */
export const DEFAULT_MAX_FEE_SOMPI = 10_000_000n;
export const TX_VERSION = 1;
const PLACEHOLDER_SIG = "00".repeat(64) + "01";
const SUBNETWORK_NATIVE = "00".repeat(20);

// ---------------------------------------------------------------- checks

function checkEscrow(sdk: KaspaSdk, escrow: StimuliEscrow, params: StimuliEscrowParams): string {
  sdkNetworkId(params.network);
  const net = sdkNetworkId(escrow.network);
  checkStimuliEscrow(escrow, params);
  assertTestnetAddress(escrow.address, "escrow address");
  const spk = sdk.payToScriptHashScript(escrow.redeemScript);
  if (spk.version !== 0 || spk.script !== escrow.scriptPublicKey) {
    throw new Error("SDK P2SH script public key differs from ours; refusing to build (see ADR 0001 cross-checks)");
  }
  const sdkAddress = sdk.addressFromScriptPublicKey(spk, net)?.toString();
  if (sdkAddress !== escrow.address)
    throw new Error(`SDK escrow address ${sdkAddress} differs from ours ${escrow.address}; refusing to build`);
  return net;
}

// ---------------------------------------------------------------- funding

export interface StimuliFundingRequest {
  escrow: StimuliEscrow;
  params: StimuliEscrowParams;
  utxos: P2pkUtxo[]; // client UTXOs
  changeAddress: string;
  /** Escrow value above principal, which pays the spend fee. Default DEFAULT_FEE_RESERVE_SOMPI. */
  feeReserveSompi?: bigint;
  maxFeeSompi?: bigint;
}

/** What the escrow output must hold: principal + fee reserve. */
export function stimuliFundingAmount(
  params: StimuliEscrowParams,
  feeReserveSompi = DEFAULT_FEE_RESERVE_SOMPI,
  maxFee = DEFAULT_MAX_FEE_SOMPI,
): bigint {
  if (feeReserveSompi <= 0n) throw new Error("fee reserve must be positive: every StimuliEscrow entry pays exactly the principal");
  if (feeReserveSompi > maxFee)
    throw new Error(`fee reserve ${feeReserveSompi} is above the fee cap ${maxFee}; the excess would go to miners`);
  return params.principalSompi + feeReserveSompi;
}

/**
 * Unsigned funding transaction (version 0, as the P2SH escrow's; a P2PK spend):
 * one output of exactly principal + fee reserve to the escrow, change to the
 * client. Sign it with signFundingTransaction from ./transactions.ts.
 */
export function buildStimuliFundingTransaction(sdk: KaspaSdk, req: StimuliFundingRequest): BuiltTransaction & { amountSompi: bigint } {
  checkEscrow(sdk, req.escrow, req.params);
  const amountSompi = stimuliFundingAmount(req.params, req.feeReserveSompi, req.maxFeeSompi);
  return { ...buildPaymentFromUtxos(sdk, req.escrow.network, req.escrow.address, amountSompi, req.utxos, req.changeAddress), amountSompi };
}

// ---------------------------------------------------------------- spends

export interface StimuliSpendRequest {
  escrow: StimuliEscrow;
  params: StimuliEscrowParams;
  utxo: EscrowUtxo;
  entry: StimuliEntry;
  /** mutualSettle only: what the contractor gets (0..principal); the client gets the rest. */
  toContractorSompi?: bigint;
  /** refundAfterDeadline only: the transaction lock time (Unix ms), at least refundAt. Default refundAt. */
  lockTime?: bigint;
  maxFeeSompi?: bigint;
}

export interface BuiltStimuliSpend {
  tx: SdkTransaction;
  entry: StimuliEntry;
  signers: StimuliSigner[];
  outputs: Payment[];
  feeSompi: bigint;
  computeBudget: number;
  mass: V1Mass;
}

/** The outputs an entry must pay, as the contract checks them. */
export function stimuliEntryOutputs(params: StimuliEscrowParams, entry: StimuliEntry, toContractorSompi?: bigint): Payment[] {
  const principal = params.principalSompi;
  if (entry !== "mutualSettle" && toContractorSompi !== undefined) throw new Error("toContractorSompi is for mutualSettle only");
  if (entry === "releaseToContractor") return [{ address: params.contractorPayoutAddress, amountSompi: principal }];
  if (entry === "refundClient" || entry === "refundAfterDeadline") return [{ address: params.clientPayoutAddress, amountSompi: principal }];
  if (entry !== "mutualSettle") throw new Error(`unknown entry ${entry as string}`);
  const c = toContractorSompi;
  if (c === undefined) throw new Error("mutualSettle needs toContractorSompi (0 to principal)");
  if (c < 0n || c > principal) throw new Error(`contractor share must be between 0 and the principal (${principal} sompi)`);
  if (c === 0n) return [{ address: params.clientPayoutAddress, amountSompi: principal }];
  if (c === principal) return [{ address: params.contractorPayoutAddress, amountSompi: principal }];
  // two outputs: client first, then contractor (the contract's order)
  return [
    { address: params.clientPayoutAddress, amountSompi: principal - c },
    { address: params.contractorPayoutAddress, amountSompi: c },
  ];
}

function makeTx(sdk: KaspaSdk, req: StimuliSpendRequest, outputs: Payment[], lockTime: bigint, budget: number, storageMass: bigint) {
  const tx = new sdk.Transaction({
    version: TX_VERSION,
    inputs: [
      {
        previousOutpoint: { transactionId: req.utxo.transactionId, index: req.utxo.index },
        signatureScript: "",
        sequence: 0n,
        sigOpCount: 0,
        computeBudget: budget,
        utxo: {
          address: req.escrow.address,
          outpoint: { transactionId: req.utxo.transactionId, index: req.utxo.index },
          amount: req.utxo.amountSompi,
          scriptPublicKey: new sdk.ScriptPublicKey(0, req.escrow.scriptPublicKey),
          blockDaaScore: req.utxo.blockDaaScore,
          isCoinbase: false,
        },
      },
    ],
    outputs: outputs.map((o) => ({ value: o.amountSompi, scriptPublicKey: sdk.payToAddressScript(o.address) })),
    lockTime,
    subnetworkId: SUBNETWORK_NATIVE,
    gas: 0n,
    payload: "",
  });
  tx.storageMass = storageMass;
  tx.finalize();
  return tx;
}

/**
 * Unsigned spend of a funded StimuliEscrow through `entry`. Outputs are the
 * ones the contract requires; the fee is the escrow value above principal and
 * must cover the node's floor for the signed transaction, and stay at or under
 * maxFeeSompi.
 */
export function buildStimuliSpend(sdk: KaspaSdk, req: StimuliSpendRequest): BuiltStimuliSpend {
  checkEscrow(sdk, req.escrow, req.params);
  if (!/^[0-9a-f]{64}$/.test(req.utxo.transactionId)) throw new Error("escrow UTXO transactionId must be 64 lowercase hex chars");
  if (!Number.isInteger(req.utxo.index) || req.utxo.index < 0) throw new Error("escrow UTXO index must be a non-negative integer");
  const outputs = stimuliEntryOutputs(req.params, req.entry, req.toContractorSompi);
  for (const [i, o] of outputs.entries()) assertTestnetAddress(o.address, `${req.entry} output ${i}`);

  let lockTime = 0n;
  if (req.entry === "refundAfterDeadline") {
    lockTime = req.lockTime ?? req.params.refundAtMs;
    if (lockTime < LOCK_TIME_THRESHOLD_MS) throw new Error("refundAfterDeadline lock time must be Unix ms (tx.time), not a DAA score");
    if (lockTime < req.params.refundAtMs) {
      throw new Error(`lock time ${lockTime} is before refundAt ${req.params.refundAtMs}; the contract would reject it`);
    }
  } else if (req.lockTime !== undefined && req.lockTime !== 0n) {
    throw new Error(`${req.entry} has lock time 0; only refundAfterDeadline uses a lock time`);
  }

  const paid = outputs.reduce((s, o) => s + o.amountSompi, 0n);
  const fee = req.utxo.amountSompi - paid;
  if (fee < 0n) throw new Error(`escrow UTXO holds ${req.utxo.amountSompi} sompi, less than the principal ${paid}; no entry can spend it`);
  const maxFee = req.maxFeeSompi ?? DEFAULT_MAX_FEE_SOMPI;

  const signers = req.escrow.entries[req.entry].signers;
  const placeholder = stimuliSignatureScript(req.escrow, req.entry, Object.fromEntries(signers.map((s) => [s, PLACEHOLDER_SIG])));
  const sigScriptBytes = placeholder.length / 2;
  const redeemOps = tokenize(hex.from(req.escrow.redeemScript)).map((t) => t.op);
  const sigOps = countSigOps(redeemOps);
  if (sigOps > V1_PARAMS.maxStandardP2shSigOps) throw new Error(`escrow script has ${sigOps} signature operations; the mempool allows 15`);
  const spkBytes = req.escrow.scriptPublicKey.length / 2;
  const computeBudget = estimateComputeBudget(sigOps, sigScriptBytes, spkBytes);
  const mass = measureV1Mass(
    {
      inputs: [{ signatureScriptBytes: sigScriptBytes, computeBudget }],
      outputs: outputs.map((o) => ({ scriptBytes: sdk.payToAddressScript(o.address).script.length / 2 })),
      payloadBytes: 0,
    },
    {
      inputs: [{ amountSompi: req.utxo.amountSompi, scriptBytes: spkBytes }],
      outputs: outputs.map((o) => ({ amountSompi: o.amountSompi, scriptBytes: sdk.payToAddressScript(o.address).script.length / 2 })),
    },
  );
  if (fee < mass.minimumFeeSompi) {
    throw new Error(
      `fee too low: the escrow holds ${fee} sompi above the principal, the node requires at least ${mass.minimumFeeSompi} for this spend`,
    );
  }
  if (fee > maxFee) {
    throw new Error(
      `fee ${fee} sompi is above the cap ${maxFee}: the escrow holds more than principal + fee, and the excess would go to miners`,
    );
  }

  const tx = makeTx(sdk, req, outputs, lockTime, computeBudget, mass.storageMass);
  return { tx, entry: req.entry, signers: [...signers], outputs, feeSompi: fee, computeBudget, mass };
}

// ---------------------------------------------------------------- signing

function partyKey(params: StimuliEscrowParams, who: StimuliSigner): string {
  return (who === "client" ? params.clientPubKey : who === "contractor" ? params.contractorPubKey : params.verifierPubKey).toLowerCase();
}

function signInput(sdk: KaspaSdk, built: BuiltStimuliSpend, params: StimuliEscrowParams, who: StimuliSigner, key: SdkPrivateKey): string {
  sdkNetworkId(params.network);
  if (!built.signers.includes(who)) throw new Error(`${built.entry} is not signed by the ${who}`);
  if (built.tx.version !== TX_VERSION || built.tx.inputs.length !== 1) throw new Error("not a StimuliEscrow spend");
  const xonly = key.toKeypair().xOnlyPublicKey.toLowerCase();
  if (xonly !== partyKey(params, who)) throw new Error(`key does not match the escrow's ${who} public key`);
  const push = sdk.createInputSignature(built.tx, 0, key, sdk.SighashType.All);
  if (!/^41[0-9a-f]{130}$/.test(push)) throw new Error("unexpected signature format from the SDK");
  const sig = push.slice(2);
  if (parseInt(sig.slice(128), 16) !== SIGHASH_ALL_BYTE) throw new Error("SDK signature is not SIGHASH_ALL");
  return sig;
}

/**
 * The client's or contractor's signature (65 bytes hex) for the escrow input,
 * produced by the SDK with that party's own key. The verifier signs only through
 * stimuliVerifierCosign.
 */
export function signStimuliInput(
  sdk: KaspaSdk,
  built: BuiltStimuliSpend,
  params: StimuliEscrowParams,
  who: "client" | "contractor",
  key: SdkPrivateKey,
): string {
  if ((who as StimuliSigner) === "verifier") throw new Error("the verifier co-signs only through stimuliVerifierCosign (policy.ts)");
  return signInput(sdk, built, params, who, key);
}

/**
 * The verifier's co-signature on releaseToContractor (with the contractor) or
 * refundClient (with the client, under a written dispute resolution). Runs the
 * verifier policy on the transaction's ACTUAL outputs, with the network, spec,
 * verifier key and party addresses taken from the escrow, never the requester.
 * `policy.trustedProofKeys` must include the proof key that attested the
 * escrow's verifier key (rule 6).
 */
export function stimuliVerifierCosign(
  sdk: KaspaSdk,
  built: BuiltStimuliSpend,
  escrow: StimuliEscrow,
  params: StimuliEscrowParams,
  key: SdkPrivateKey,
  request: Pick<CosignRequest, "proof" | "escrowKeyAttestation" | "disputeResolutionId">,
  policy: Omit<CosignPolicy, "allowMainnet" | "gates"> = {},
): string {
  checkEscrow(sdk, escrow, params);
  const cosignWith = built.entry === "releaseToContractor" ? "contractor" : built.entry === "refundClient" ? "client" : undefined;
  if (!cosignWith) throw new Error(`the verifier does not sign ${built.entry}`);
  if (built.tx.lockTime !== 0n) throw new Error("verifier co-signs spends with lock time 0 only");
  const outputs = transactionPayments(sdk, params.network, built.tx);
  const decision = verifierCosignDecision(
    {
      ...request,
      cosignWith,
      network: params.network,
      specSha256: params.specSha256,
      verifierEscrowKey: params.verifierPubKey,
      contractorAddress: params.contractorPayoutAddress,
      clientAddress: params.clientPayoutAddress,
      outputs,
    },
    policy,
  );
  if (!decision.allow) throw new Error(`verifier policy refused to co-sign: ${decision.reasons.join("; ")}`);
  return signInput(sdk, built, params, "verifier", key);
}

/** Puts the entry's signatures (and dispatch tag and script) into the escrow input. */
export function finalizeStimuliSpend(
  built: BuiltStimuliSpend,
  escrow: StimuliEscrow,
  sigs: Partial<Record<StimuliSigner, string>>,
): SdkTransaction {
  const input = built.tx.inputs[0];
  if (input.sequence === MAX_SEQUENCE) throw new Error("escrow input sequence must not be final (CLTV would fail)");
  const script = stimuliSignatureScript(escrow, built.entry, sigs);
  const expected = stimuliSignatureScript(escrow, built.entry, Object.fromEntries(built.signers.map((s) => [s, PLACEHOLDER_SIG])));
  if (script.length !== expected.length) throw new Error("signature script size differs from the one the fee was sized for");
  input.signatureScript = script;
  return built.tx;
}

// ---------------------------------------------------------------- negative test guard

/**
 * Guard for the testnet-only negative check that submits refundAfterDeadline
 * BEFORE refundAt, to see the node reject it. Refuses unless the node reports a
 * testnet network id, the escrow is a testnet escrow, and the node's past median
 * time has not reached refundAt (otherwise it would be a real refund).
 */
export function assertEarlyStimuliRefundNegativeTest(nodeNetworkId: string, params: StimuliEscrowParams, pastMedianTimeMs: bigint): void {
  if (nodeNetworkId !== "testnet-10" && nodeNetworkId !== "testnet-11") {
    throw new Error(`refusing the early-refund negative test on ${nodeNetworkId}: testnet only`);
  }
  sdkNetworkId(params.network);
  if (pastMedianTimeMs >= params.refundAtMs) {
    throw new Error(
      `refundAt ${params.refundAtMs} has already been reached (past median time ${pastMedianTimeMs}); this would be a real refund, not a negative test`,
    );
  }
}
