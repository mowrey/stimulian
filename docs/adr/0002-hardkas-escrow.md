# ADR 0002: Adopting HardKAS 1.0's escrow and covenant tooling

- **Status:** Accepted (option 1, StimuliEscrow), 2026-12-01. Testnet plan step 1
  implemented behind `--escrow stimuli` (issue #31); steps 2-4 open
- **Date:** 2026-11-30
- **Decided by:** Adrian Mowrey (owner), 2026-12-01
- **Scope:** decision and testnet plan only. No mainnet gate changes; Stimuli
  Network stays testnet-only (`src/compliance/gates.ts`).

## Context

HardKAS ([KasLabDevs/HardKas](https://github.com/KasLabDevs/HardKas)) released
1.0.0 on 2026-11-24 (GitHub release and npm). Its main branch carried
`@hardkas/*` 1.0.1 on 2026-11-30 (the commit the simnet job pins); 1.0.1 was not
yet a GitHub release or on npm as of 2026-12-01. Its escrow module is now part of
`@hardkas/sdk` (`createEscrow`, `sdk.escrow`, `hardkas escrow create|fund|status|prepare|sign|release|reconcile`).
Its escrows are SilverScript contracts compiled with a pinned `silverc` v1.0.0.

`EscrowFull` (v2) is a two-of-three escrow on one P2SH output:

| Entry | Signers | Pays |
| --- | --- | --- |
| `releaseToSeller` | seller + arbiter | exactly `principal` to `sellerSpk`, one output |
| `refundBuyer` | buyer + arbiter | exactly `principal` to `buyerSpk`, one output |
| `mutualRelease` | buyer + seller | `principal` to one side, or split across both, summing to `principal` |

Every branch pins the payout script and amount in the contract. That is the
in-script enforcement ADR 0001 left open ("KIP-10 introspection"): today payout
correctness rests on the verifier's co-signing policy (`src/kaspa/policy.ts`).

## Proposal

1. **Contract.** Use `EscrowFull` with client -> buyer, contractor -> seller,
   verifier -> arbiter. `src/kaspa/hardkas-mapping.ts` builds the config.
2. **Spec binding.** Pass the milestone's `specSha256` as the 32-byte
   `escrowNonce`, so changing the spec still changes the address. HardKAS
   refuses a second active escrow at one address, so a deterministic address per
   milestone is fine.
3. **Lifecycle.** Use `sdk.escrow` for create, fund, status, prepare, sign,
   release and reconcile in place of most of `src/kaspa/transactions.ts`: remote
   signers sign a release request file checked against the escrow's terms, fees
   have a floor and a cap, and a release is sent only once the funding is seen
   unspent.
4. **Keep.** The milestone verifier and signed proof, `cosign-check` and
   `policy.ts`, OFAC screening, the compliance gates, and the current P2SH escrow
   with the pinned kaspa-wasm v2.1.0 until the new path is proven. `@hardkas/sdk`
   is isolated to the transaction step, as ADR 0001 isolated the WASM SDK; the
   verifier stays dependency-free.

## The open decision: the deadline refund

HardKAS's escrow contracts have **no timeout or recovery branch**
(HardKAS `docs/status/limitations.md`). `refundBuyer` needs the arbiter. Our
escrow lets the client recover alone after `OP_CHECKLOCKTIMEVERIFY`, which is
what keeps the verifier from blocking funds indefinitely (`checkRefundLockTime`).
Options:

1. **Fork `EscrowFull` into a `StimuliEscrow` contract** with a lock-time refund
   entry for the client alone. **Recommended, and drafted in this PR**
   (`contracts/stimuli-escrow.sil`). Keeps our guarantee and gains in-script payout
   enforcement, but the contract loses HardKAS's evidence and needs its own tests;
   whether `sdk.escrow` accepts a custom contract is unconfirmed.
2. **Adopt `EscrowFull` as-is** and drop the client-alone refund. Simpler, weaker
   for clients. `toHardkasEscrowFull` refuses unless `acceptNoTimeoutRefund: true`.
3. **Keep our P2SH escrow** and use HardKAS only for tooling (`watch`, localnet).

## Decision

Option 1. Adrian Mowrey (2026-12-01): he wants the client to be able to get its
money back when things aren't working and the client wants out of the contract.
`StimuliEscrow` keeps three ways to do that: `refundClient` with the verifier
before the deadline, `mutualSettle` with the contractor at any time, and
`refundAfterDeadline` alone once `refundAt` has passed. Until the testnet plan
below passes, the current P2SH escrow stays in use and nothing is swapped.

## StimuliEscrow (option 1, drafted)

`contracts/stimuli-escrow.sil` is `EscrowFull` with our names and one more entry:

| Entry | Signers | Pays |
| --- | --- | --- |
| `releaseToContractor` | contractor + verifier | exactly `principal` to the contractor |
| `refundClient` | client + verifier | exactly `principal` to the client (written dispute resolution) |
| `mutualSettle` | client + contractor | `principal` to one side, or split across both |
| `refundAfterDeadline` | client alone, once `tx.time >= refundAt` | exactly `principal` to the client |

`refundAt` is a `temporal` in Unix milliseconds; silverc v1.0.0 compiles
`require(tx.time >= refundAt)` to `OP_CHECKLOCKTIMEVERIFY`, so a spend needs a
timestamp lock time at or past the deadline. `specSha256` replaces
`escrowNonce`. `stimuliEscrowConstructorArgs` builds the constructor arguments,
and a test compiles the contract when `SILVERC` points at the pinned silverc
v1.0.0 (SHA-256 per HardKAS `packages/core/src/toolchains.ts`).

Costs: this contract has none of HardKAS's escrow evidence, so it needs its own
simnet runs of every entry, including a deadline refund refused before
`refundAt`. Whether `sdk.escrow` accepts a custom contract is unconfirmed; if
not, the spike uses HardKAS's generic SilverScript deploy and spend path.

## Testnet plan

1. Spike behind a flag: compile `StimuliEscrow` with the pinned silverc and
   compare its terms against our P2SH escrow for the same milestone.
   **Done (issue #31)**, see "Implementation" below.
2. Run fund -> `releaseToContractor`, fund -> `refundClient`, a two-output
   `mutualSettle`, and `refundAfterDeadline` before and after `refundAt` on `hardkas localnet` (simnet), where HardKAS's escrow and
   covenants are evidenced.
3. Repeat on testnet-10 behind HardKAS's payments opt-in. HardKAS reports
   covenants as not yet evidenced on testnet-10, so record transaction IDs in
   `docs/testnet-runbook.md`.
4. Add a test that `policy.ts` still refuses a co-sign the contract would allow.

## Implementation (issue #31, step 1)

- `--escrow stimuli` on `stimulian escrow` and on `npm run testnet -- escrow`
  (then `fund`, `release`, `refund-client`, `settle`, `refund`); the default
  stays `p2sh`. `stimulian escrow-compare` compares the terms of both escrows for
  one milestone, read back from both scripts.
- Not through `@hardkas/sdk`: no new dependency. The contract is compiled once
  with the pinned silverc v1.0.0 into `contracts/stimuli-escrow.compiled.json`;
  `src/kaspa/stimuli-escrow.ts` builds each escrow's script from it as a
  template (constructor arguments are inlined pushes). CI fetches the pinned
  silverc (SHA-256 checked) and requires the committed artifact, and the
  template for random arguments, to equal silverc's output byte for byte.
- Lock and unlock as HardKAS: P2SH of the script; signature script =
  signatures, dispatch tag, script. Spends are version-1 transactions shaped as
  HardKAS's v1 engine builds them (the shape the simnet job runs), signed with
  the pinned kaspa-wasm v2.1.0; v1 mass and fee floor are ported from HardKAS
  (`src/kaspa/v1-mass.ts`).
- The verifier co-signs `releaseToContractor` and `refundClient` only through
  `policy.ts`; the policy still refuses spends the contract allows, e.g. a
  `refundClient` without a written dispute resolution or a release without a
  proof naming the attested escrow key (`test/stimuli-sdk.test.ts`; plan step 4
  in part).
- Funding is exactly principal + a fee reserve (default 0.03 TKAS): each entry
  pays exactly `principal`, so anything above goes to miners and an output below
  principal + the fee floor can never be spent. The builders refuse both.
- Open: steps 2 and 3. The node has accepted these spends only through HardKAS on
  simnet; our own builders' transactions have not been sent to a node yet.

## Not decided here

Mainnet, fees, legal review and verifier key custody stay as in ADR 0001 and
`docs/compliance.md`.
