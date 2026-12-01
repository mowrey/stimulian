// Mapping from a Stimuli Network milestone escrow to HardKAS 1.0's EscrowFull
// terms (@hardkas/sdk `createEscrow`, v2 "full" mode). See docs/adr/0002.
//
// This module only builds the config object HardKAS expects. It adds no
// dependency: @hardkas/sdk is not imported here, so the verifier and CLI stay
// dependency-free. The spike that compiles and sends is a separate step.
//
// Role mapping:
//   client     -> buyer   (refund destination)
//   contractor -> seller  (release destination)
//   verifier   -> arbiter (co-signs releaseToSeller / refundBuyer)
// Spec binding: the milestone's specSha256 is passed as HardKAS's 32-byte
// escrowNonce, so changing the spec still changes the escrow address.
//
// Known gap (ADR 0002): EscrowFull has no timeout branch. Our client-alone
// OP_CHECKLOCKTIMEVERIFY refund has no equivalent there; refundBuyer needs the
// arbiter (verifier). The mapping refuses to drop it silently: callers must
// pass acceptNoTimeoutRefund: true.
import { decodeAddress, VERSION } from "./address.ts";
import { hex, OP, ScriptBuilder } from "./script.ts";

export interface StimuliMilestoneEscrow {
  specSha256: string; // 64 lowercase hex
  clientPubKey: string; // 32-byte x-only Schnorr key, hex
  contractorPubKey: string;
  verifierPubKey: string;
  clientPayoutAddress: string; // kaspatest: address the refund pays
  contractorPayoutAddress: string; // kaspatest: address the release pays
  principalSompi: bigint;
  feeBudgetSompi?: bigint;
}

// Shape of @hardkas/sdk EscrowConfig (v2, mode "full"), kept local on purpose.
export interface HardkasEscrowFullConfig {
  version: "v2";
  mode: "full";
  buyer: { publicKeyHex: string };
  seller: { publicKeyHex: string };
  arbiter: { publicKeyHex: string };
  buyerDestinationSpk: string; // script public key hex, without version
  sellerDestinationSpk: string;
  principal: string; // sompi, decimal
  escrowNonce: string; // 32-byte hex
  feeBudgetSompi?: string;
}

const KEY = /^[0-9a-f]{64}$/;

// Script public key (without version) that pays a testnet address.
export function scriptPublicKeyForAddress(address: string): string {
  const { prefix, version, payload } = decodeAddress(address);
  if (prefix !== "kaspatest") throw new Error(`${address} is not a testnet (kaspatest:) address; testnet only`);
  if (version === VERSION.PubKey) {
    if (payload.length !== 32) throw new Error("Schnorr address payload must be 32 bytes");
    return hex.to(new ScriptBuilder().addData(payload).addOp(OP.OP_CHECKSIG).build());
  }
  if (version === VERSION.ScriptHash) {
    if (payload.length !== 32) throw new Error("P2SH address payload must be 32 bytes");
    return hex.to(new ScriptBuilder().addOp(OP.OP_BLAKE2B).addData(payload).addOp(OP.OP_EQUAL).build());
  }
  throw new Error(`unsupported address version ${version}; use a Schnorr or P2SH testnet address`);
}

export function toHardkasEscrowFull(m: StimuliMilestoneEscrow, opts: { acceptNoTimeoutRefund: boolean }): HardkasEscrowFullConfig {
  if (!opts.acceptNoTimeoutRefund) {
    throw new Error("EscrowFull has no client-alone timeout refund (see docs/adr/0002); pass acceptNoTimeoutRefund: true to map anyway");
  }
  if (!KEY.test(m.specSha256)) throw new Error("specSha256 must be 64 lowercase hex chars");
  for (const [name, k] of [
    ["clientPubKey", m.clientPubKey],
    ["contractorPubKey", m.contractorPubKey],
    ["verifierPubKey", m.verifierPubKey],
  ] as const) {
    if (!KEY.test(k.toLowerCase())) throw new Error(`${name} must be a 32-byte x-only public key in hex`);
  }
  const keys = [m.clientPubKey, m.contractorPubKey, m.verifierPubKey].map((k) => k.toLowerCase());
  if (new Set(keys).size !== 3) throw new Error("client, contractor and verifier keys must all differ");
  if (m.principalSompi <= 0n) throw new Error("principalSompi must be positive");
  const buyerSpk = scriptPublicKeyForAddress(m.clientPayoutAddress);
  const sellerSpk = scriptPublicKeyForAddress(m.contractorPayoutAddress);
  if (buyerSpk === sellerSpk) throw new Error("client and contractor payout addresses must differ");
  const config: HardkasEscrowFullConfig = {
    version: "v2",
    mode: "full",
    buyer: { publicKeyHex: keys[0]! },
    seller: { publicKeyHex: keys[1]! },
    arbiter: { publicKeyHex: keys[2]! },
    buyerDestinationSpk: buyerSpk,
    sellerDestinationSpk: sellerSpk,
    principal: m.principalSompi.toString(),
    escrowNonce: m.specSha256,
  };
  if (m.feeBudgetSompi !== undefined) {
    if (m.feeBudgetSompi <= 0n) throw new Error("feeBudgetSompi must be positive");
    config.feeBudgetSompi = m.feeBudgetSompi.toString();
  }
  return config;
}

// ---------------------------------------------------------------------------
// StimuliEscrow (contracts/stimuli-escrow.sil): EscrowFull plus a client-alone
// refund after the deadline. Constructor arguments in silverscript-abi's
// {kind, value} form, for `silverc --constructor-args`.
// ---------------------------------------------------------------------------

export const STIMULI_ESCROW_CONTRACT = "StimuliEscrow";
export const LOCK_TIME_THRESHOLD_MS = 500_000_000_000n;

export type SilverArg = { kind: "bytes"; value: number[] } | { kind: "int"; value: string };

// Destinations as the contract compares them: the 2-byte script version (0) then the script,
// matching HardKAS's destinationArg.
function destination(spkHex: string): number[] {
  return [0, 0, ...hex.from(spkHex)];
}

export function stimuliEscrowConstructorArgs(m: StimuliMilestoneEscrow, refundAtMs: bigint): SilverArg[] {
  if (refundAtMs < LOCK_TIME_THRESHOLD_MS) {
    throw new Error("refundAtMs must be a Unix timestamp in milliseconds (tx.time), not a DAA score");
  }
  const c = toHardkasEscrowFull(m, { acceptNoTimeoutRefund: true });
  const bytes = (h: string): SilverArg => ({ kind: "bytes", value: [...hex.from(h)] });
  return [
    bytes(c.buyer.publicKeyHex),
    bytes(c.seller.publicKeyHex),
    bytes(c.arbiter.publicKeyHex),
    { kind: "bytes", value: destination(c.buyerDestinationSpk) },
    { kind: "bytes", value: destination(c.sellerDestinationSpk) },
    { kind: "int", value: c.principal },
    bytes(c.escrowNonce),
    { kind: "int", value: refundAtMs.toString() },
  ];
}

// Exact JSON for silverc: ints are written as integer literals so values above 2^53 stay exact.
export function serializeSilverArgs(args: SilverArg[]): string {
  return `[${args
    .map((a) => (a.kind === "int" ? `{"kind":"int","value":${a.value}}` : `{"kind":"bytes","value":${JSON.stringify(a.value)}}`))
    .join(",")}]`;
}
