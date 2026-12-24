// Escrow transactions on Kaspa TESTNET, built and signed with the official
// Kaspa WASM SDK (ADR 0001). This file never computes a sighash or a Schnorr
// signature: every signature comes from the SDK's createInputSignature /
// signTransaction, which run rusty-kaspa's own consensus code.
//
// Three transactions:
//   funding  client P2PK UTXOs -> escrow P2SH output (+ change to the client)
//   release  escrow UTXO -> agreed outputs, signed by two of client / contractor /
//            verifier; the verifier signs only what its policy allows
//   refund   escrow UTXO -> client, signed by the client alone, valid only once
//            the escrow's lock time has passed (OP_CHECKLOCKTIMEVERIFY)
//
// Testnet only. There is no mainnet code path: every network id, address and
// output is checked to be a `kaspatest:` testnet value, and mainnet is refused
// whatever src/compliance/gates.ts says. Opening mainnet would be a separate,
// reviewed change after the steps in ADR 0001 ("Required before any mainnet use").
//
// Cross-checks at build time: the SDK's P2SH script public key and address for
// our redeem script must equal ours (src/kaspa/escrow.ts); if they ever differ,
// nothing is built.
import { decodeAddress, type Network } from "./address.ts";
import {
  buildRedeemScript,
  LOCK_TIME_THRESHOLD,
  refundSignatureScript,
  releaseSignatureScript,
  type Escrow,
  type EscrowParams,
  type Signer,
} from "./escrow.ts";
import { verifierCosignDecision, type CosignPolicy, type CosignRequest } from "./policy.ts";
import { hex } from "./script.ts";
import { MAINNET_REFUSED } from "../compliance/gates.ts";
import type { KaspaSdk, SdkPrivateKey, SdkTransaction, SdkUtxoEntry } from "./sdk.ts";

export const TESTNET_PREFIX = "kaspatest";

/** SDK network ids we will build for. Mainnet is deliberately absent. */
const SDK_NETWORK_ID: Partial<Record<Network, string>> = {
  "kaspa-testnet-10": "testnet-10",
  "kaspa-testnet-11": "testnet-11",
};

/**
 * Signature operations in the escrow redeem script as Kaspa counts them for a
 * P2SH input: OP_CHECKMULTISIG after OP_3 counts 3, OP_CHECKSIG counts 1.
 * Consensus requires each input's declared sigOpCount to equal this.
 */
export const ESCROW_SIG_OP_COUNT = 4;
/** A P2PK (Schnorr) input has one signature operation. */
export const P2PK_SIG_OP_COUNT = 1;
/** u64::MAX: an input with this sequence makes OP_CHECKLOCKTIMEVERIFY fail. */
export const MAX_SEQUENCE = 0xffff_ffff_ffff_ffffn;
/** Kaspa SIGHASH_ALL, appended by the SDK as the 65th signature byte. */
export const SIGHASH_ALL_BYTE = 0x01;
/** A 65-byte stand-in signature, used only to size fees before real signing. */
const PLACEHOLDER_SIG = "00".repeat(64) + "01";

export function sdkNetworkId(network: Network): string {
  const id = SDK_NETWORK_ID[network];
  if (!id) throw new Error(`refusing ${network}: escrow transactions are testnet-only. ${MAINNET_REFUSED}`);
  return id;
}

/** Throws unless `address` is a valid, canonical `kaspatest:` address. */
export function assertTestnetAddress(address: string, label = "address"): void {
  let prefix: string;
  try {
    prefix = decodeAddress(address).prefix;
  } catch (e) {
    throw new Error(`${label} ${address} is not a valid Kaspa address (${(e as Error).message})`, { cause: e });
  }
  if (prefix !== TESTNET_PREFIX) throw new Error(`${label} ${address} is not a testnet (${TESTNET_PREFIX}:) address; testnet only`);
}

export interface Payment {
  address: string;
  amountSompi: bigint;
}

/** An escrow UTXO as returned by a node (getUtxosByAddresses) or a fixture. */
export interface EscrowUtxo {
  transactionId: string;
  index: number;
  amountSompi: bigint;
  blockDaaScore: bigint;
}

/** A plain P2PK UTXO owned by the funding party. */
export interface P2pkUtxo extends EscrowUtxo {
  address: string;
}

function checkEscrow(sdk: KaspaSdk, escrow: Escrow, params: EscrowParams): string {
  const net = sdkNetworkId(escrow.network);
  if (params.network !== escrow.network) throw new Error("escrow params and escrow are for different networks");
  assertTestnetAddress(escrow.address, "escrow address");
  const redeem = hex.to(buildRedeemScript(params));
  if (redeem !== escrow.redeemScript) throw new Error("escrow params do not produce this escrow's redeem script");
  const spk = sdk.payToScriptHashScript(redeem);
  if (spk.version !== 0 || spk.script !== escrow.scriptPublicKey) {
    throw new Error("SDK P2SH script public key differs from ours; refusing to build (see ADR 0001 cross-checks)");
  }
  const sdkAddress = sdk.addressFromScriptPublicKey(spk, net)?.toString();
  if (sdkAddress !== escrow.address)
    throw new Error(`SDK escrow address ${sdkAddress} differs from ours ${escrow.address}; refusing to build`);
  return net;
}

function checkPayments(payments: Payment[], label: string): void {
  if (payments.length === 0) throw new Error(`${label} needs at least one output`);
  for (const [i, p] of payments.entries()) {
    assertTestnetAddress(p.address, `${label} output ${i}`);
    if (p.amountSompi <= 0n) throw new Error(`${label} output ${i} amount must be positive`);
  }
}

function sum(xs: bigint[]): bigint {
  return xs.reduce((a, b) => a + b, 0n);
}

export const MASS_LIMIT_ERROR = "transaction exceeds the standard mass limit (an output is too small, or too many inputs)";

/** Minimum fee for `tx` as the SDK computes it (compute + storage mass). */
export function requiredFee(sdk: KaspaSdk, network: Network, tx: SdkTransaction): bigint {
  const fee = sdk.calculateTransactionFee(sdkNetworkId(network), tx);
  if (fee === undefined) throw new Error(MASS_LIMIT_ERROR);
  return fee;
}

// Kaspa (rusty-kaspa v2.1.0, the pinned SDK) has no separate dust-output rule:
// KIP-9 storage mass is what prices small outputs, and an output small enough
// to be "dust" pushes the transaction past the standard mass limit, where the
// SDK returns no fee and requiredFee throws. So sub-dust change or remainders
// are never built; this names the output that caused it.
function explainMassLimit<T>(what: string, amount: bigint, f: () => T): T {
  try {
    return f();
  } catch (e) {
    if ((e as Error).message === MASS_LIMIT_ERROR && amount > 0n)
      throw new Error(
        `${what} of ${amount} sompi is too small to carry under Kaspa's storage-mass limit (KIP-9); it is refused, not given to fees. ${MASS_LIMIT_ERROR}`,
        { cause: e },
      );
    throw e;
  }
}

function paidFee(tx: SdkTransaction, inputTotal: bigint): bigint {
  return inputTotal - sum(tx.outputs.map((o) => o.value));
}

// ---------------------------------------------------------------- funding

export interface FundingRequest {
  escrow: Escrow;
  params: EscrowParams;
  amountSompi: bigint; // escrow output value
  utxos: P2pkUtxo[]; // client UTXOs to spend
  changeAddress: string; // client address for change
}

export interface BuiltTransaction {
  tx: SdkTransaction;
  feeSompi: bigint;
}

/**
 * Build (unsigned) the client's funding transaction: escrow output first, then
 * change. The fee is the SDK's minimum for the signed transaction. Change of
 * exactly zero is left out; change so small that its storage mass breaks the
 * standard mass limit is refused (pick another amount) rather than given to fees.
 */
export function buildFundingTransaction(sdk: KaspaSdk, req: FundingRequest): BuiltTransaction {
  checkEscrow(sdk, req.escrow, req.params);
  assertTestnetAddress(req.changeAddress, "change address");
  if (req.amountSompi <= 0n) throw new Error("funding amount must be positive");
  if (req.utxos.length === 0) throw new Error("funding needs at least one UTXO");
  const entries: SdkUtxoEntry[] = req.utxos.map((u, i) => {
    assertTestnetAddress(u.address, `funding UTXO ${i}`);
    return {
      address: u.address,
      outpoint: { transactionId: u.transactionId, index: u.index },
      amount: u.amountSompi,
      scriptPublicKey: sdk.payToAddressScript(u.address),
      blockDaaScore: u.blockDaaScore,
      isCoinbase: false,
    };
  });
  const total = sum(req.utxos.map((u) => u.amountSompi));
  const build = (change: bigint): SdkTransaction => {
    const outs = [{ address: req.escrow.address, amount: req.amountSompi }];
    if (change > 0n) outs.push({ address: req.changeAddress, amount: change });
    return sdk.createTransaction(entries, outs, 0n, "", P2PK_SIG_OP_COUNT);
  };
  // Mass (and so the fee) depends on the change value (storage mass), so size
  // the fee on the real change amount and confirm it still covers itself.
  let fee = explainMassLimit("change", total - req.amountSompi, () =>
    feeWithPlaceholderSigs(sdk, req.escrow.network, build(total - req.amountSompi)),
  );
  for (let i = 0; i < 3; i++) {
    const change = total - req.amountSompi - fee;
    if (change < 0n) throw new Error(`UTXOs hold ${total} sompi; need ${req.amountSompi + fee} (amount + fee)`);
    const tx = build(change);
    const need = explainMassLimit("change", change, () => feeWithPlaceholderSigs(sdk, req.escrow.network, tx));
    if (need <= fee) return { tx, feeSompi: paidFee(tx, total) };
    fee = need;
  }
  throw new Error("could not settle the funding fee; try one larger UTXO or a round amount");
}

// Fee for a P2PK-spending transaction once signed: every input gets a
// signature script of the final length (OP_DATA_65 + 65 bytes), the fee is
// measured, and the scripts are cleared again for signing.
function feeWithPlaceholderSigs(sdk: KaspaSdk, network: Network, tx: SdkTransaction): bigint {
  for (const input of tx.inputs) input.signatureScript = "41" + PLACEHOLDER_SIG;
  const fee = requiredFee(sdk, network, tx);
  for (const input of tx.inputs) input.signatureScript = "";
  return fee;
}

/** Sign the funding transaction with the client's key(s) via the SDK, verifying each signature. */
export function signFundingTransaction(sdk: KaspaSdk, tx: SdkTransaction, keys: SdkPrivateKey[]): SdkTransaction {
  return sdk.signTransaction(tx, keys, true);
}

// ---------------------------------------------------------------- escrow spends

export interface SpendRequest {
  escrow: Escrow;
  params: EscrowParams;
  utxo: EscrowUtxo; // the funded escrow output
  outputs: Payment[];
}

function escrowEntry(escrow: Escrow, u: EscrowUtxo): SdkUtxoEntry {
  return {
    address: escrow.address,
    outpoint: { transactionId: u.transactionId, index: u.index },
    amount: u.amountSompi,
    scriptPublicKey: { version: 0, script: escrow.scriptPublicKey },
    blockDaaScore: u.blockDaaScore,
    isCoinbase: false,
  };
}

function assembleSpend(
  sdk: KaspaSdk,
  req: SpendRequest,
  kind: "release" | "refund",
  lockTime: bigint,
): { tx: SdkTransaction; need: bigint } {
  checkEscrow(sdk, req.escrow, req.params);
  checkPayments(req.outputs, kind);
  if (!/^[0-9a-f]{64}$/.test(req.utxo.transactionId)) throw new Error("escrow UTXO transactionId must be 64 lowercase hex chars");
  if (req.utxo.amountSompi <= 0n) throw new Error("escrow UTXO amount must be positive");
  const tx = sdk.createTransaction(
    [escrowEntry(req.escrow, req.utxo)],
    req.outputs.map((o) => ({ address: o.address, amount: o.amountSompi })),
    0n,
    "",
    ESCROW_SIG_OP_COUNT,
  );
  tx.lockTime = lockTime;
  tx.inputs[0].sequence = 0n;
  // Size the fee with a signature script of the final length (signatures are
  // always 65 bytes), then clear it so signing starts from an empty script.
  tx.inputs[0].signatureScript =
    kind === "release"
      ? releaseSignatureScript(req.escrow.redeemScript, { contractor: PLACEHOLDER_SIG, verifier: PLACEHOLDER_SIG })
      : refundSignatureScript(req.escrow.redeemScript, PLACEHOLDER_SIG);
  const need = requiredFee(sdk, req.escrow.network, tx);
  tx.inputs[0].signatureScript = "";
  tx.finalize();
  return { tx, need };
}

function buildSpend(sdk: KaspaSdk, req: SpendRequest, kind: "release" | "refund", lockTime: bigint): BuiltTransaction {
  const { tx, need } = assembleSpend(sdk, req, kind, lockTime);
  const fee = paidFee(tx, req.utxo.amountSompi);
  if (fee < 0n) throw new Error(`outputs total more than the escrow UTXO holds (${req.utxo.amountSompi} sompi)`);
  if (fee < need)
    throw new Error(`fee too low: outputs leave ${fee} sompi, the SDK requires at least ${need}; lower an output by ${need - fee}`);
  return { tx, feeSompi: fee };
}

/**
 * Minimum fee for spending the escrow to `outputs` (release or refund), so a
 * caller can size its outputs as escrow value minus this fee. Output values
 * affect storage mass, so pass outputs close to the final ones.
 */
export function estimateSpendFee(sdk: KaspaSdk, req: SpendRequest, kind: "release" | "refund"): bigint {
  return assembleSpend(sdk, req, kind, kind === "refund" ? req.params.refundLockTime : 0n).need;
}

/** Unsigned release transaction (lock time 0). Fee = escrow value - outputs. */
export function buildReleaseTransaction(sdk: KaspaSdk, req: SpendRequest): BuiltTransaction {
  return buildSpend(sdk, req, "release", 0n);
}

/**
 * Unsigned refund transaction. Its lock time is the escrow's refund lock time
 * (same unit), so the node accepts it only once that DAA score / time has
 * passed, and OP_CHECKLOCKTIMEVERIFY in the redeem script is satisfied.
 * All outputs must pay the client's own testnet address(es) the caller passes.
 */
export function buildRefundTransaction(sdk: KaspaSdk, req: SpendRequest, lockTime: bigint = req.params.refundLockTime): BuiltTransaction {
  const escrowLock = req.params.refundLockTime;
  if (escrowLock >= LOCK_TIME_THRESHOLD !== lockTime >= LOCK_TIME_THRESHOLD) {
    throw new Error("refund lock time must use the same unit as the escrow's (DAA score vs Unix ms)");
  }
  if (lockTime < escrowLock)
    throw new Error(`refund lock time ${lockTime} is before the escrow's ${escrowLock}; the script would reject it`);
  return buildSpend(sdk, req, "refund", lockTime);
}

// ---------------------------------------------------------------- signing

function partyKey(params: EscrowParams, who: Signer): string {
  return (who === "client" ? params.clientPubKey : who === "contractor" ? params.contractorPubKey : params.verifierPubKey).toLowerCase();
}

/**
 * One party's signature for the escrow input (65 bytes hex: 64-byte Schnorr +
 * SIGHASH_ALL), produced by the SDK. Refuses a key that is not the party's.
 */
export function signEscrowInput(
  sdk: KaspaSdk,
  tx: SdkTransaction,
  params: EscrowParams,
  who: Signer,
  key: SdkPrivateKey,
  inputIndex = 0,
): string {
  sdkNetworkId(params.network);
  const xonly = key.toKeypair().xOnlyPublicKey.toLowerCase();
  if (xonly !== partyKey(params, who)) throw new Error(`key does not match the escrow's ${who} public key`);
  const push = sdk.createInputSignature(tx, inputIndex, key, sdk.SighashType.All);
  // The SDK returns the signature as a script push: OP_DATA_65 <sig || sighash type>.
  if (!/^41[0-9a-f]{130}$/.test(push)) throw new Error("unexpected signature format from the SDK");
  const sig = push.slice(2);
  if (parseInt(sig.slice(128), 16) !== SIGHASH_ALL_BYTE) throw new Error("SDK signature is not SIGHASH_ALL");
  return sig;
}

/** The outputs of a built transaction, decoded back to testnet addresses with the SDK. */
export function transactionPayments(sdk: KaspaSdk, network: Network, tx: SdkTransaction): Payment[] {
  const net = sdkNetworkId(network);
  return tx.outputs.map((o, i) => {
    const a = sdk.addressFromScriptPublicKey(o.scriptPublicKey, net)?.toString();
    if (!a) throw new Error(`output ${i} is not a standard address output`);
    return { address: a, amountSompi: o.value };
  });
}

/**
 * The verifier's co-signature on a release. Runs the verifier policy
 * (src/kaspa/policy.ts) against the transaction's ACTUAL outputs and the
 * escrow's ACTUAL verifier key, not what the requester claims, and signs only
 * if it allows the release. `policy.trustedProofKeys` (the verifier's own
 * Ed25519 proof keys) must include the key that attested the escrow key.
 */
export function verifierCosign(
  sdk: KaspaSdk,
  tx: SdkTransaction,
  params: EscrowParams,
  key: SdkPrivateKey,
  request: Omit<CosignRequest, "outputs" | "network" | "specSha256" | "verifierEscrowKey">,
  policy: Omit<CosignPolicy, "allowMainnet" | "gates"> = {},
): string {
  if (tx.lockTime !== 0n) throw new Error("verifier co-signs releases only (lock time 0)");
  const outputs = transactionPayments(sdk, params.network, tx);
  const decision = verifierCosignDecision(
    { ...request, network: params.network, specSha256: params.specSha256, verifierEscrowKey: params.verifierPubKey, outputs },
    policy,
  );
  if (!decision.allow) throw new Error(`verifier policy refused to co-sign: ${decision.reasons.join("; ")}`);
  return signEscrowInput(sdk, tx, params, "verifier", key);
}

/** Put two parties' signatures into the release input's signature script. */
export function finalizeRelease(tx: SdkTransaction, escrow: Escrow, sigs: Partial<Record<Signer, string>>): SdkTransaction {
  if (tx.lockTime !== 0n) throw new Error("release transactions have lock time 0");
  tx.inputs[0].signatureScript = releaseSignatureScript(escrow.redeemScript, sigs);
  return tx;
}

/** Put the client's signature into the refund input's signature script. */
export function finalizeRefund(tx: SdkTransaction, escrow: Escrow, clientSig: string): SdkTransaction {
  if (tx.inputs[0].sequence === MAX_SEQUENCE) throw new Error("refund input sequence must not be final (CLTV would fail)");
  tx.inputs[0].signatureScript = refundSignatureScript(escrow.redeemScript, clientSig);
  return tx;
}

// ---------------------------------------------------------------- dispute settlement

export interface SettlementRequest {
  escrow: Escrow;
  params: EscrowParams;
  utxo: EscrowUtxo;
  contractorAddress: string;
  clientAddress: string;
  /** What the contractor gets; the client gets the rest minus the fee. */
  toContractorSompi: bigint;
}

/**
 * Unsigned dispute settlement: the client and the contractor agree a split
 * between themselves and both sign (no verifier). The contractor gets
 * `toContractorSompi`, the client the remainder minus the SDK's minimum fee; an
 * output of zero is left out. Same transaction shape as a release (lock time 0),
 * so it is signed with signEscrowInput by "client" and "contractor" and put
 * together with finalizeRelease.
 */
export function buildDisputeSettlement(sdk: KaspaSdk, req: SettlementRequest): BuiltTransaction {
  assertTestnetAddress(req.contractorAddress, "contractor address");
  assertTestnetAddress(req.clientAddress, "client address");
  if (req.contractorAddress === req.clientAddress) throw new Error("contractor and client addresses must differ");
  const total = req.utxo.amountSompi;
  if (req.toContractorSompi < 0n || req.toContractorSompi > total) {
    throw new Error(`contractor share must be between 0 and the escrow value (${total} sompi)`);
  }
  const outputs = (fee: bigint): Payment[] => {
    const toClient = total - req.toContractorSompi - fee;
    const out: Payment[] = [];
    if (req.toContractorSompi > 0n) out.push({ address: req.contractorAddress, amountSompi: req.toContractorSompi });
    if (toClient > 0n) out.push({ address: req.clientAddress, amountSompi: toClient });
    if (toClient < 0n || out.length === 0) {
      throw new Error(`escrow holds ${total} sompi; contractor share ${req.toContractorSompi} leaves nothing for the fee (${fee})`);
    }
    return out;
  };
  const base = { escrow: req.escrow, params: req.params, utxo: req.utxo };
  // Name the smaller output if the split hits the storage-mass limit.
  const smaller = (toClient: bigint): [string, bigint] =>
    req.toContractorSompi > 0n && (toClient <= 0n || req.toContractorSompi < toClient)
      ? ["the contractor's share", req.toContractorSompi]
      : ["the client's remainder", toClient];
  // Storage mass depends on the output values, so settle the fee on the real split.
  let fee = explainMassLimit(...smaller(total - req.toContractorSompi), () =>
    estimateSpendFee(sdk, { ...base, outputs: outputs(0n) }, "release"),
  );
  for (let i = 0; i < 3; i++) {
    const toClient = total - req.toContractorSompi - fee;
    const need = explainMassLimit(...smaller(toClient), () => estimateSpendFee(sdk, { ...base, outputs: outputs(fee) }, "release"));
    if (need <= fee) return buildReleaseTransaction(sdk, { ...base, outputs: outputs(fee) });
    fee = need;
  }
  throw new Error("could not settle the dispute settlement fee; try a rounder split");
}

// ---------------------------------------------------------------- negative test guard

const NEGATIVE_TEST_NODE_NETWORKS = new Set(["testnet-10", "testnet-11"]);

/**
 * Guard for the testnet-only negative check that submits a refund BEFORE its
 * lock time, to see the node reject it. Refuses unless the node reports a
 * testnet network id, the escrow is a testnet escrow, the lock time is a DAA
 * score, and that score has not been reached (otherwise the "negative" test
 * would be a real refund).
 */
export function assertEarlyRefundNegativeTest(nodeNetworkId: string, params: EscrowParams, virtualDaaScore: bigint): void {
  if (!NEGATIVE_TEST_NODE_NETWORKS.has(nodeNetworkId)) {
    throw new Error(`refusing the early-refund negative test on ${nodeNetworkId}: testnet only. ${MAINNET_REFUSED}`);
  }
  sdkNetworkId(params.network);
  if (params.refundLockTime >= LOCK_TIME_THRESHOLD) {
    throw new Error("early-refund negative test needs a DAA-score lock time");
  }
  if (virtualDaaScore >= params.refundLockTime) {
    throw new Error(
      `lock time ${params.refundLockTime} has already been reached (DAA ${virtualDaaScore}); this would be a real refund, not a negative test`,
    );
  }
}
