// Verifier co-signing policy.
//
// The escrow script lets any two of client, contractor and verifier release
// funds. That means the verifier plus ONE other party can move them, so the
// verifier's own rules are what stop it from being the deciding vote in an
// unfair release. This module is the check a verifier runs before it signs.
//
// Invariants (see docs/compliance.md):
//   1. Contractor + verifier: only after a valid milestone proof for the exact
//      spec the escrow is bound to, and only paying the agreed contractor
//      address (change may return to the agreed client address). The
//      contractor output(s) must total at least the proof's signed payout
//      amount minus the verifier's maximum network fee, so a release cannot pay
//      the contractor a token amount and hand the rest back to the client.
//   2. Client + verifier: only under a written dispute resolution both parties
//      signed, paying only the agreed client and/or contractor addresses. The
//      resolution is a record (DisputeResolution) that commits to the spec, the
//      network, both addresses and the exact per-party amounts; its id is the
//      SHA-256 of its canonical JSON, and the transaction's outputs must pay
//      exactly those amounts. The request must carry BOTH parties' signatures
//      on it: each a Kaspa signMessage() signature over
//      disputeResolutionMessage(record), verified against the x-only key of
//      the record's client (resp. contractor) address (src/kaspa/schnorr.ts).
//      Missing, malformed, swapped or wrong-key signatures are refused, so the
//      client and the verifier cannot release under a "resolution" the
//      contractor never agreed to. Otherwise the client waits for the
//      timelocked refund, which needs no one else.
//   3. Never pay the verifier, Stimuli Network, or any other operator address
//      from escrow. Fees, if ever charged, are invoiced separately; taking
//      them as an escrow output would make the operator a recipient of the
//      client's funds (an attorney question before any mainnet fees). This
//      holds even if the fee gate in src/compliance/gates.ts is ever set:
//      no fees during testnet/beta, and any future fee is a separate invoice.
//   4. Never co-sign on mainnet unless explicitly allowed AND the legal-review
//      gate in src/compliance/gates.ts is set (it is false: testnet-only).
//   5. Refuse if any party or output address is on the operator's sanctions
//      denylist (src/compliance/screening.ts).
//   6. Only co-sign for an escrow whose verifier key is one the verifier's own
//      (trusted) Ed25519 proof key attested, for this network and purpose
//      (src/attestation.ts, issue #30). A contractor release also needs the
//      proof to name that same escrow key. Otherwise anyone could put an
//      arbitrary key in the verifier slot and present it as the verifier's.
// The verifier never needs, and must never hold, the client's or contractor's
// private keys.
import { decodeAddress, PREFIX, type Network } from "./address.ts";
import { normalizeAddress, screenAddresses } from "../compliance/screening.ts";
import { mainnetAllowed, type LegalGates } from "../compliance/gates.ts";
import { LOCK_TIME_THRESHOLD } from "./escrow.ts";
import { verifyEscrowKeyAttestation, type EscrowKeyAttestation } from "../attestation.ts";
import { canonicalJson } from "../canonical.ts";
import { createHash } from "node:crypto";
import { addressSchnorrKey, verifyKaspaMessage } from "./schnorr.ts";

export const PLATFORM_FEE_FROM_ESCROW = false as const;

/**
 * The most the verifier lets a contractor release leave to the network fee by
 * default (0.1 KAS; a one-output escrow release needs well under 0.01 KAS).
 * The contractor output(s) must total at least payout - this.
 */
export const DEFAULT_MAX_RELEASE_FEE_SOMPI = 10_000_000n;

export const DISPUTE_RESOLUTION_SCHEMA = "stimuli.dispute-resolution/v1";

/**
 * A written dispute resolution both parties signed, as the verifier checks it.
 * Amounts are decimal sompi strings (canonical JSON has no bigint). Its id is
 * disputeResolutionId(record): the commitment the parties sign and the
 * co-sign request names, binding the spec, both addresses and the exact split.
 */
export interface DisputeResolution {
  schema: typeof DISPUTE_RESOLUTION_SCHEMA;
  reference: string; // the parties' own label for it, e.g. "DR-2026-004"
  specSha256: string;
  network: Network;
  clientAddress: string;
  contractorAddress: string;
  toClientSompi: string;
  toContractorSompi: string;
}

/** SHA-256 (hex) of the record's canonical JSON: the dispute resolution id. */
export function disputeResolutionId(record: DisputeResolution): string {
  return createHash("sha256").update(canonicalJson(record)).digest("hex");
}

/**
 * The exact message each party signs (Kaspa signMessage) to agree to a dispute
 * resolution: the schema name and the record's id. Naming the schema keeps a
 * signature over this from being read as agreement to any other 64-hex value.
 */
export function disputeResolutionMessage(record: DisputeResolution): string {
  return `${DISPUTE_RESOLUTION_SCHEMA}:${disputeResolutionId(record)}`;
}

/**
 * Both parties' signatures on a dispute resolution: 64-byte BIP-340 Schnorr
 * signatures (hex) as the Kaspa SDK's signMessage({ message:
 * disputeResolutionMessage(record), privateKey }) returns them, by the key of
 * the record's client and contractor address respectively.
 */
export interface DisputeResolutionSignatures {
  client?: string;
  contractor?: string;
}

export interface TxOutput {
  address: string;
  amountSompi: bigint;
}

export interface CosignRequest {
  network: Network;
  specSha256: string; // the spec the escrow script is bound to
  cosignWith: "contractor" | "client";
  outputs: TxOutput[];
  contractorAddress: string; // agreed payout address
  clientAddress?: string; // agreed refund / change address
  // The verifier key in the escrow script (32-byte x-only Schnorr, hex): the
  // key that would sign. Take it from the escrow, never from the requester
  // (verifierCosign in ./transactions.ts does).
  verifierEscrowKey: string;
  // The proof key's attestation of verifierEscrowKey (src/attestation.ts).
  escrowKeyAttestation?: EscrowKeyAttestation;
  // A checked proof (verifyProof): valid, its spec, the escrow key it names,
  // and the payout amount its signed payload states (payload.payout.amountSompi).
  proof?: { valid: boolean; specSha256: string; verifierEscrowKey?: string; payoutSompi?: bigint };
  // Client + verifier: the dispute resolution record, its id
  // (disputeResolutionId(record)) and both parties' signatures on it; all are required.
  disputeResolutionId?: string;
  disputeResolution?: DisputeResolution;
  disputeResolutionSignatures?: DisputeResolutionSignatures;
  // The escrow's refund time T (DAA score or Unix ms) and the chain's present
  // (Unix ms, and the DAA score for a DAA-score T). When given, a release at or
  // near T carries a warning: from T on, release and the client's refund are
  // both spendable and race, and the verifier's signature cannot prevent that.
  refundLockTime?: bigint;
  nowMs?: bigint;
  currentDaaScore?: bigint;
}

export interface CosignPolicy {
  operatorAddresses?: Iterable<string>; // verifier / Stimuli addresses: never paid from escrow
  denylist?: ReadonlySet<string>;
  // The verifier's own Ed25519 proof keys (SPKI base64) whose escrow key
  // attestations it accepts. Required: with none, nothing is co-signed.
  trustedProofKeys?: Iterable<string>;
  allowMainnet?: boolean;
  gates?: LegalGates; // defaults to LEGAL_GATES (mainnet locked)
  // Most of the payout a contractor release may leave to the network fee
  // (default DEFAULT_MAX_RELEASE_FEE_SOMPI). The verifier's rule, not the requester's.
  maxReleaseFeeSompi?: bigint;
}

export interface CosignDecision {
  allow: boolean;
  reasons: string[];
  warnings?: string[]; // present only when non-empty; never changes `allow`
}

// A release this close to T may still be unconfirmed when the refund becomes valid.
export const REFUND_RACE_WINDOW_MS = 60n * 60n * 1000n;

function refundRaceWarning(req: CosignRequest): string | undefined {
  const t = req.refundLockTime;
  if (t === undefined) return undefined;
  let leadMs: bigint;
  if (t >= LOCK_TIME_THRESHOLD) {
    if (req.nowMs === undefined) return undefined;
    leadMs = t - req.nowMs;
  } else {
    if (req.currentDaaScore === undefined)
      return "refund time is a DAA score and the current DAA score was not given, so the distance to it was not checked";
    leadMs = ((t - req.currentDaaScore) * 1000n) / 10n;
  }
  if (leadMs <= 0n)
    return "refund time has passed: release and the client's refund are both spendable now and can race; the client may already have refunded";
  if (leadMs < REFUND_RACE_WINDOW_MS)
    return "refund time is less than an hour away: this release may not confirm before the client's refund becomes spendable";
  return undefined;
}

function checkAddress(a: string, network: Network, label: string, reasons: string[]): void {
  try {
    const d = decodeAddress(a);
    if (d.prefix !== PREFIX[network]) reasons.push(`${label} ${a} is not a ${network} address`);
  } catch (e) {
    reasons.push(`${label} ${a} is not a valid Kaspa address (${(e as Error).message})`);
  }
}

const totalTo = (outputs: TxOutput[], address: string): bigint =>
  outputs.filter((o) => normalizeAddress(o.address) === address).reduce((a, o) => a + o.amountSompi, 0n);

// Invariant 1: the contractor gets the agreed payout, less at most the allowed fee.
function checkPayoutAmount(req: CosignRequest, policy: CosignPolicy, contractor: string, reasons: string[]): void {
  const payout = req.proof?.payoutSompi;
  if (typeof payout !== "bigint" || payout <= 0n) {
    reasons.push("contractor release needs the payout amount from the proof's signed payload (proof.payoutSompi)");
    return;
  }
  const maxFee = policy.maxReleaseFeeSompi ?? DEFAULT_MAX_RELEASE_FEE_SOMPI;
  if (typeof maxFee !== "bigint" || maxFee < 0n) {
    reasons.push("maxReleaseFeeSompi must be a non-negative bigint");
    return;
  }
  const paid = totalTo(req.outputs, contractor);
  const floor = payout - maxFee;
  if (paid < floor)
    reasons.push(
      `contractor outputs total ${paid} sompi, below the agreed payout ${payout} minus the allowed fee ${maxFee} (at least ${floor} required)`,
    );
}

// Invariant 2: the release pays exactly the split a dispute resolution record
// commits to, for this spec, network and these parties.
function checkDisputeResolution(req: CosignRequest, contractor: string, client: string | undefined, reasons: string[]): void {
  const missing =
    "client + verifier release needs a written dispute resolution signed by both parties; otherwise the client uses the timelocked refund";
  const id = req.disputeResolutionId?.trim().toLowerCase();
  const r = req.disputeResolution;
  if (!id || !r) {
    reasons.push(id ? `${missing} (the dispute resolution record is missing)` : missing);
    return;
  }
  if (!client) {
    reasons.push("a dispute resolution release needs the agreed client address");
    return;
  }
  if (client === contractor) {
    reasons.push("a dispute resolution release needs distinct client and contractor addresses");
    return;
  }
  if (r.schema !== DISPUTE_RESOLUTION_SCHEMA) {
    reasons.push(`dispute resolution must be a ${DISPUTE_RESOLUTION_SCHEMA} record`);
    return;
  }
  let committed: string;
  try {
    committed = disputeResolutionId(r);
  } catch (e) {
    reasons.push(`dispute resolution record is malformed (${(e as Error).message})`);
    return;
  }
  if (id !== committed) reasons.push("disputeResolutionId does not match the SHA-256 of the dispute resolution record");
  if (r.specSha256 !== req.specSha256) reasons.push("dispute resolution is for a different spec than the escrow is bound to");
  if (r.network !== req.network) reasons.push(`dispute resolution is for ${String(r.network)}, not ${req.network}`);
  if (typeof r.clientAddress !== "string" || normalizeAddress(r.clientAddress) !== client)
    reasons.push("dispute resolution names a different client address");
  if (typeof r.contractorAddress !== "string" || normalizeAddress(r.contractorAddress) !== contractor)
    reasons.push("dispute resolution names a different contractor address");
  const amount = (v: unknown, label: string): bigint | undefined => {
    if (typeof v === "string" && /^(0|[1-9]\d*)$/.test(v)) return BigInt(v);
    reasons.push(`dispute resolution ${label} must be a non-negative integer string of sompi`);
    return undefined;
  };
  checkPartySignatures(r, req.disputeResolutionSignatures, reasons);
  const toClient = amount(r.toClientSompi, "toClientSompi");
  const toContractor = amount(r.toContractorSompi, "toContractorSompi");
  if (toClient === undefined || toContractor === undefined) return;
  if (toClient + toContractor === 0n) reasons.push("dispute resolution pays nothing to either party");
  const paidClient = totalTo(req.outputs, client);
  const paidContractor = totalTo(req.outputs, contractor);
  if (paidClient !== toClient) reasons.push(`outputs pay the client ${paidClient} sompi; the dispute resolution says exactly ${toClient}`);
  if (paidContractor !== toContractor)
    reasons.push(`outputs pay the contractor ${paidContractor} sompi; the dispute resolution says exactly ${toContractor}`);
}

// Invariant 2, signed: each party's own signature on the record, by the key of
// the address the record names for it.
function checkPartySignatures(r: DisputeResolution, sigs: DisputeResolutionSignatures | undefined, reasons: string[]): void {
  const message = disputeResolutionMessage(r);
  const keys: Partial<Record<"client" | "contractor", string>> = {};
  for (const party of ["client", "contractor"] as const) {
    const address = party === "client" ? r.clientAddress : r.contractorAddress;
    try {
      keys[party] = addressSchnorrKey(address);
    } catch (e) {
      reasons.push(`dispute resolution ${party} address cannot be checked for the ${party}'s signature (${(e as Error).message})`);
    }
  }
  for (const party of ["client", "contractor"] as const) {
    const other = party === "client" ? "contractor" : "client";
    const sig: unknown = sigs?.[party];
    const key = keys[party];
    if (sig === undefined || sig === null || sig === "") {
      reasons.push(`dispute resolution is not signed by the ${party} (disputeResolutionSignatures.${party} is missing)`);
      continue;
    }
    if (typeof sig !== "string" || !/^[0-9a-fA-F]{128}$/.test(sig)) {
      reasons.push(`the ${party}'s signature on the dispute resolution is malformed (expected 64 bytes of hex)`);
      continue;
    }
    if (key === undefined) continue;
    if (verifyKaspaMessage(message, sig, key)) continue;
    const otherKey = keys[other];
    if (otherKey !== undefined && verifyKaspaMessage(message, sig, otherKey))
      reasons.push(`the ${party}'s signature slot holds the ${other}'s signature (signatures swapped); the ${party} has not signed`);
    else
      reasons.push(
        `the ${party}'s signature does not verify against the ${party} address's key for this dispute resolution (wrong key, other record, or invalid)`,
      );
  }
}

export function verifierCosignDecision(req: CosignRequest, policy: CosignPolicy = {}): CosignDecision {
  const reasons: string[] = [];
  if (req.network === "kaspa-mainnet" && !mainnetAllowed(policy.allowMainnet, policy.gates))
    reasons.push("mainnet co-signing is disabled (testnet-only until legal review)");
  if (!/^[0-9a-f]{64}$/.test(req.specSha256)) reasons.push("specSha256 must be 64 lowercase hex chars");
  if (req.outputs.length === 0) reasons.push("transaction has no outputs");

  checkAddress(req.contractorAddress, req.network, "contractor address", reasons);
  if (req.clientAddress) checkAddress(req.clientAddress, req.network, "client address", reasons);
  const contractor = normalizeAddress(req.contractorAddress);
  const client = req.clientAddress ? normalizeAddress(req.clientAddress) : undefined;
  const operators = new Set([...(policy.operatorAddresses ?? [])].map(normalizeAddress));
  if (operators.has(contractor) || (client && operators.has(client))) reasons.push("an operator address is listed as a party address");

  for (const [i, o] of req.outputs.entries()) {
    checkAddress(o.address, req.network, `output ${i}`, reasons);
    if (o.amountSompi <= 0n) reasons.push(`output ${i} amount must be positive`);
    const a = normalizeAddress(o.address);
    if (operators.has(a)) reasons.push(`output ${i} pays an operator address; fees are never taken from escrow`);
    else if (a !== contractor && a !== client)
      reasons.push(`output ${i} pays ${o.address}, which is neither the agreed contractor nor client address`);
  }

  if (policy.denylist) {
    const r = screenAddresses([req.contractorAddress, req.clientAddress ?? "", ...req.outputs.map((o) => o.address)], policy.denylist);
    for (const h of r.hits) reasons.push(`sanctions screening hit: ${h}`);
  }

  const trusted = [...(policy.trustedProofKeys ?? [])];
  const escrowKey = typeof req.verifierEscrowKey === "string" ? req.verifierEscrowKey.toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(escrowKey)) reasons.push("verifierEscrowKey must be the escrow's 32-byte x-only verifier key in hex");
  else if (trusted.length === 0) reasons.push("no trusted verifier proof key is configured to check the escrow key attestation");
  else if (!req.escrowKeyAttestation) reasons.push("the escrow's verifier key has no attestation from the verifier's proof key");
  else {
    const att = verifyEscrowKeyAttestation(req.escrowKeyAttestation, {
      trustedKeys: trusted,
      escrowPublicKey: escrowKey,
      network: req.network,
    });
    for (const r of att.reasons) reasons.push(`escrow key attestation: ${r}`);
  }

  if (req.cosignWith === "contractor") {
    if (!req.proof?.valid) reasons.push("contractor release needs a valid milestone proof");
    else if (req.proof.specSha256 !== req.specSha256) reasons.push("proof is for a different spec than the escrow is bound to");
    else if (req.proof.verifierEscrowKey?.toLowerCase() !== escrowKey)
      reasons.push(
        req.proof.verifierEscrowKey === undefined
          ? "proof does not name the verifier's escrow key"
          : "proof authorises a different escrow key than the escrow's verifier key",
      );
    if (!req.outputs.some((o) => normalizeAddress(o.address) === contractor))
      reasons.push("contractor release must pay the contractor address");
    else checkPayoutAmount(req, policy, contractor, reasons);
  } else if (req.cosignWith === "client") {
    checkDisputeResolution(req, contractor, client, reasons);
  } else {
    reasons.push("cosignWith must be contractor or client");
  }

  const race = refundRaceWarning(req);
  return { allow: reasons.length === 0, reasons, ...(race ? { warnings: [race] } : {}) };
}
