# ADR 0002: Adopting HardKAS 1.0's escrow and covenant tooling (proposed)

- **Status:** Proposed
- **Date:** 2026-11-30
- **Decided by:** Adrian Mowrey (owner), pending
- **Scope:** decision and testnet plan only. No mainnet gate changes; Stimuli
  Network stays testnet-only (`src/compliance/gates.ts`).

## Context

HardKAS ([KasLabDevs/HardKas](https://github.com/KasLabDevs/HardKas)) shipped
1.0.0 on 2026-11-24 and 1.0.1 on 2026-11-30. Its escrow module is now part of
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
   entry for the client alone. Keeps our guarantee and gains in-script payout
   enforcement, but the contract loses HardKAS's evidence and needs its own tests;
   whether `sdk.escrow` accepts a custom contract is unconfirmed.
2. **Adopt `EscrowFull` as-is** and drop the client-alone refund. Simpler, weaker
   for clients. `toHardkasEscrowFull` refuses unless `acceptNoTimeoutRefund: true`.
3. **Keep our P2SH escrow** and use HardKAS only for tooling (`watch`, localnet).

## Testnet plan

1. Spike behind a flag: compile `EscrowFull` from the mapped config with
   `createEscrow` and compare terms against our escrow for the same milestone.
2. Run fund -> `releaseToSeller`, fund -> `refundBuyer`, and a two-output
   `mutualRelease` on `hardkas localnet` (simnet), where HardKAS's escrow and
   covenants are evidenced.
3. Repeat on testnet-10 behind HardKAS's payments opt-in. HardKAS reports
   covenants as not yet evidenced on testnet-10, so record transaction IDs in
   `docs/testnet-runbook.md`.
4. Add a test that `policy.ts` still refuses a co-sign the contract would allow.

## Not decided here

Mainnet, fees, legal review and verifier key custody stay as in ADR 0001 and
`docs/compliance.md`.
