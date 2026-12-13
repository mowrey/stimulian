# Bonded verifier: design note (not implemented)

Status: proposal only. Nothing in this note changes the escrow script, the CLI or the policy.
Testnet only, like the rest of the repository.

## The gap

The Proof in the Open paper (v2) lists two limitations of the escrow in `src/kaspa/escrow.ts`:

1. The verifier posts no bond. Its signature is one of the three keys in the 2-of-3 release branch,
   and nothing in the script costs it anything if it signs a wrong release or refuses to sign.
2. The verifier can stall a release. Release needs two of client, contractor and verifier. If the
   client and contractor disagree, the verifier's refusal leaves the funds locked until the refund
   time T, after which the client alone can refund.

Related, already documented in code (`src/kaspa/policy.ts`, `refundRaceWarning`): after T both
branches are spendable, so a release and the client's refund can race. The verifier's policy warns
about this; it cannot prevent it, because the script has no way to disable the release branch.

Proposition 3 holds today and must keep holding: no single party, the verifier included, can move
funds alone. Any bond design has to preserve that.

## Constraints

- The verifier must never be able to take escrowed funds, and must never be paid from escrow.
- The client's unilateral refund after T must stay.
- The script stays a P2SH redeem script checked by Kaspa's current txscript unless a covenant
  feature is verified available on the testnet in use. Do not assume covenant opcodes exist.
- No custody by Stimuli Network, no keys or wallets handled by this repository.

## Options to evaluate

A. A separate bond output. The verifier locks a bond in its own script (a refund for the verifier
   after a long timeout, a forfeit path needing the client's and contractor's signatures together,
   so that only the two parties who bore the loss can claim it). Pro: no change to the escrow
   script, Proposition 3 untouched. Con: forfeiture is a signed agreement between two parties, so a
   colluding client and contractor could claim a bond without a real fault; the bond amount must
   be chosen by someone and tied to the escrow only by convention.

B. A bond enforced by a covenant on the bond output (the bond may only move to a specific forfeit
   address or back to the verifier once the escrow has settled). Pro: enforceable on chain. Con:
   needs covenant support that is not verified here; deferred until it is confirmed on testnet.

C. Replace the single verifier with a small quorum of verifiers. Pro: removes one stalling party.
   Con: changes the script and Proposition 3's key set, and is a larger protocol change.

## Recommendation

Prototype option A off-chain first (a documented bond convention plus a CLI check that a bond
output exists and meets a minimum agreed in the milestone spec), and only then consider B once a
covenant feature is verified on testnet. Each step needs its own tests, a Proposition 3 check, and
a green simnet job before merging.

## Open questions

- What evidence decides that a verifier is at fault, and who may present it?
- Should the minimum bond be part of the milestone spec hash, so both parties see it before funding?
- Does a stalled release deserve an earlier, separate dispute path than waiting for T?
