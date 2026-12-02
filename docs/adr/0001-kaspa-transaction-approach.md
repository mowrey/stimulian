# ADR 0001: Kaspa transaction approach and audit plan for hand-rolled crypto

- **Status:** Accepted
- **Date:** 2026-11-30
- **Decided by:** Adrian Mowrey (owner)
- **Issue:** #16
- **Scope:** decision and test plan only. No mainnet gate changes; Stimuli
  Network stays testnet-only (`src/compliance/gates.ts`).

## Context

Stimuli Network settles milestones through a non-custodial 2-of-3 P2SH escrow on
Kaspa (`src/kaspa/escrow.ts`, see [architecture.md](../architecture.md#escrow-testnet)).
Today the repository contains hand-rolled code for:

| Piece | File | Tested against |
| --- | --- | --- |
| BLAKE2b (RFC 7693, variable digest length) | `src/kaspa/blake2b.ts` | Node's `blake2b512`, RFC/Python vectors |
| Address encoding (Kaspa cashaddr-style bech32) | `src/kaspa/address.ts` | rusty-kaspa `crypto/addresses` vectors |
| Script building and disassembly | `src/kaspa/script.ts` | rusty-kaspa `ScriptBuilder` push rules |
| Escrow redeem script, P2SH script public key, signature scripts | `src/kaspa/escrow.ts` | shape and vector tests |
| Verifier co-signing policy | `src/kaspa/policy.ts` | unit tests |

What is **not** built yet: the funding, release and refund transactions
themselves, which means computing Kaspa's signature hash (sighash) for each input
and producing Schnorr (secp256k1) signatures. That is the step where a subtle bug
can lose or lock funds, and it was undecided whether to write it ourselves or use
the official SDK.

The official Kaspa WASM SDK is compiled from the rusty-kaspa codebase
(`wasm/` in [kaspanet/rusty-kaspa](https://github.com/kaspanet/rusty-kaspa/blob/master/wasm/README.md))
and exposes transaction building, script building (`ScriptBuilder`,
`payToScriptHashScript`, `addressFromScriptPublicKey`) and input signing
(`createInputSignature`, `signTransaction`)
([SDK docs](https://kaspa.aspectron.org/docs/)). Its maintainers recommend the
GitHub release builds or building from source over NPM packages when security
matters ([aspectron.org](https://aspectron.org/en/projects/kaspa-wasm.html)).

## Decision

1. **Transactions use the official Kaspa WASM SDK.** Funding, release and refund
   transactions are built and signed with the SDK. We do **not** hand-roll the
   sighash, transaction serialization, or Schnorr signing.
2. **Existing hand-rolled primitives stay**, namely BLAKE2b, address encoding and
   script building (including the escrow redeem script and signature scripts),
   because they are small, readable, already vector-tested, and keep the
   verifier and CLI dependency-free. They are held to a higher bar:
   - property-based / fuzz tests now (`test/kaspa-property.test.ts`, this ADR);
   - cross-check tests against the SDK / rusty-kaspa once the SDK is added
     (plan below);
   - an **independent outside review** before any mainnet use.
3. **Mainnet stays off.** Nothing in this decision unlocks mainnet. The gates in
   `src/compliance/gates.ts` remain hard-coded `false` and can only change in a
   reviewed pull request, as that file already requires.

## Reasons

- **Sighash and signing are where funds are lost.** A wrong sighash produces
  signatures the network rejects (funds stuck until the refund deadline) or, worse,
  signatures that commit to less than intended. The SDK's implementation is the
  same Rust code the node uses, so it agrees with consensus by construction.
- **Schnorr signing needs a vetted secp256k1 implementation.** Writing one (nonce
  generation, side channels, BIP-340-style encoding) is out of proportion to what
  this project needs and is exactly what an audit would flag.
- **The hand-rolled parts are deterministic encodings with public test vectors.**
  A bug there shows up as a different address or script hash, which tests and an
  SDK cross-check catch before any coins move. That risk profile is different
  from signing.
- **Smaller attack surface for the verifier.** The proof and co-sign path can
  stay free of a large WASM dependency; only the transaction-building step needs
  the SDK.

## Consequences

- A future PR adds the SDK as a pinned dependency for the transaction step only:
  an exact release from the rusty-kaspa GitHub releases (or a source build), with
  its checksum recorded, a version matching the node we test against, and
  updates only in reviewed PRs. Done in the issue #17 PR: rusty-kaspa
  **v2.1.0** (`kaspa-wasm32-sdk-v2.1.0.zip`, SHA-256
  `ba674e109ff5dd8bedc4dc2ee8a5ecdf4b600b1178a541d77888ec58310b6124`), fetched
  and verified by `npm run sdk:fetch`, per-file hashes in `src/kaspa/sdk.ts`,
  re-checked on every load. Public testnet-10 nodes ran kaspad 2.1.0 on
  2026-11-30. The SDK is not committed (about 12 MB of WASM); `vendor/` is
  gitignored.
- Two implementations of address and script encoding exist (ours and the SDK's).
  The cross-check tests below are what keep them from drifting; if they ever
  disagree, the SDK/rusty-kaspa result wins until the difference is understood.
- Testnet first: the full fund → release and fund → refund flows run on testnet
  through the SDK before mainnet is even discussed.
  Done 2026-11-30 on testnet-10 (kaspad 2.1.0), first attempt, no code changes;
  dispute settlement (client + contractor) and the early-refund rejection done
  the same day; transaction IDs in [testnet-runbook.md](../testnet-runbook.md#results).
- The SDK becomes part of the audit scope as a supply-chain item (pinning,
  checksum, provenance), not as code we review line by line.

## Open items (not solved by this ADR)

- **Verifier Schnorr key.** Done (issue #30) for testnet: `stimulian
  escrow-keygen` makes a secp256k1 key with node:crypto (no hand-rolled curve
  code; signing stays in the SDK), the Ed25519 proof key attests it
  (`src/attestation.ts`), and the co-signing policy requires that attestation.
  Mainnet custody per [key-custody.md](../key-custody.md) is still open.
- **KIP-10 introspection on mainnet.** Whether Kaspa's introspection opcodes are
  usable on mainnet, so the script itself could enforce the payout address and
  amount, is unconfirmed. Until it is, payout correctness rests on the verifier's
  co-signing policy (`src/kaspa/policy.ts`). Not done.
- **Legal review** of the escrow flow (money transmission) with counsel, as in
  [compliance.md](../compliance.md). Not done.
- **Dispute settlement on testnet.** Done 2026-11-30: a client + contractor
  settlement (no verifier, two outputs) was accepted by kaspad 2.1.0 on
  testnet-10. The client + verifier release under a written dispute resolution
  is still offline-only.
- **Early-refund rejection on a node.** Done 2026-11-30: a client refund
  submitted about a day before its DAA-score lock time was rejected by kaspad
  2.1.0 with `transaction input #0 is not finalized` (transaction finality, which
  the node checks before the script). Not checked live: a refund whose
  transaction lock time is below the escrow's, so finality passes and only the
  script's `OP_CHECKLOCKTIMEVERIFY` should fail; `buildRefundTransaction`
  refuses to build one.
- **Address decoding findings from the new fuzz work**:
  - Fixed in PR #24: `decodeAddress` now rejects non-canonical padding (unused
    padding bits set, or an extra 5-bit group), so each payload has exactly one
    string form. This is stricter than rusty-kaspa, whose `conv5to8` drops the
    padding bits without checking them
    ([crypto/addresses/src/bech32.rs](https://github.com/kaspanet/rusty-kaspa/blob/68cf8a51ff7c39a82b85d85c85eb818a51c2b6d1/crypto/addresses/src/bech32.rs#L80-L99)).
  - Fixed in PR #24: `decodeAddress` no longer lowercases its input. Like
    rusty-kaspa, it accepts lowercase only and rejects mixed-case and
    all-uppercase addresses (rusty-kaspa matches the prefix exactly and its
    `REV_CHARSET` maps only lowercase characters:
    [lib.rs](https://github.com/kaspanet/rusty-kaspa/blob/68cf8a51ff7c39a82b85d85c85eb818a51c2b6d1/crypto/addresses/src/lib.rs#L117-L133),
    [bech32.rs](https://github.com/kaspanet/rusty-kaspa/blob/68cf8a51ff7c39a82b85d85c85eb818a51c2b6d1/crypto/addresses/src/bech32.rs#L6-L12)).
    It also splits on the first `:` only, as rusty-kaspa's `split_once` does,
    so text after a second `:` is no longer silently dropped.
  - `decodeAddress` does not check the prefix against an expected network; each
    caller must.
- **`disassemble` on truncated scripts**: fixed in PR #24. A `OP_PUSHDATA1`,
  `OP_PUSHDATA2` or `OP_PUSHDATA4` whose length field is cut off by the end of
  the script now throws `malformed push` instead of printing a bare opcode or an
  empty push.

## Threat model and audit plan for hand-rolled crypto

### Assets and what can go wrong

| Failure | Effect on funds | Caught by |
| --- | --- | --- |
| BLAKE2b wrong for some length | Escrow address no one can spend from (script hash mismatch) | Vector + property tests vs Node; SDK cross-check |
| Address encoding wrong / accepts a mistyped address | Client funds an address that is not the escrow; release pays the wrong address | Round-trip and checksum property tests; SDK cross-check |
| Non-canonical push or lock-time encoding | Redeem script hash differs from what the SDK/node computes; refund branch fails | Push-boundary and lock-time property tests; SDK cross-check |
| Wrong key order or signature-script layout | Valid signatures rejected; funds wait for the refund deadline | Escrow shape tests; testnet spend through the SDK |
| Refund lock time wrong unit (DAA score vs ms) | Refund unlocks far too early or effectively never | `checkRefundLockTime` bounds; testnet refund |
| Verifier co-signs something it should not | Verifier + one party move funds to the wrong place | `policy.ts` tests; outside review |
| Sighash / signing bug | Funds lost or stuck | **Out of our code:** the SDK does this |
| SDK supply chain (tampered or mismatched build) | Any of the above | Pinned release, checksum, reviewed updates |

Adversaries considered: a malicious contractor (tries to get a release without a
valid proof, or to make the signing job run their code), a malicious client
(tries to reclaim funds early), a compromised verifier key (can only move funds
together with one party, and policy limits what it co-signs), and a tampered
dependency.

### In scope for review

- `src/kaspa/blake2b.ts`, `src/kaspa/address.ts`, `src/kaspa/script.ts`,
  `src/kaspa/escrow.ts`, `src/kaspa/policy.ts`, and `src/compliance/gates.ts`.
- `src/proof.ts` where a proof's digest is what the verifier co-signs.
- `src/attestation.ts` and `src/kaspa/escrow-key.ts` (issue #30): the escrow key
  attestation format and checks, and how the verifier's secp256k1 key is
  generated and loaded.
- The SDK integration code (once written): which SDK calls are used, what is
  passed in, and how the pinned build is verified.
- StimuliEscrow (ADR 0002, issue #31): the artifact-as-template script builder
  (`src/kaspa/stimuli-escrow.ts`), its v1 spends (`src/kaspa/stimuli-transactions.ts`)
  and the v1 mass and fee formulas (`src/kaspa/v1-mass.ts`).
- Out of scope: the SDK's own internals (relied on as the reference
  implementation; covered by provenance checks instead).

### Required before any mainnet use

All of these, in addition to the existing legal gates:

1. Property-based tests in CI (done in this PR) and SDK/rusty-kaspa cross-check
   tests in CI (planned below), all passing.
2. Full fund → release and fund → refund flows run successfully on testnet
   through the SDK, including a dispute settlement (client + contractor).
   Fund → release, fund → refund and dispute settlement (client + contractor):
   done 2026-11-30 (runbook), plus a node rejecting an early refund.
3. An **independent outside review** of the in-scope code by a reviewer with
   Kaspa/Bitcoin-script and cryptography experience who did not write it, with a
   written report; all high and medium findings fixed or explicitly accepted by
   the owner in writing.
4. The open items above resolved.
5. Mainnet gates in `src/compliance/gates.ts` stay hard-coded off until 1-4 are
   done and legal review is complete; changing them is its own reviewed PR that
   links the review report and the attorney sign-off.

## Test plan

### Now (this PR): `test/kaspa-property.test.ts`

No new dependency: a seeded PRNG drives `node:test`, so runs are reproducible
(`STIMULI_PROPERTY_SEED`, `STIMULI_PROPERTY_RUNS`; failures print the seed and
case).

- **BLAKE2b:** agrees with Node's `blake2b512` on random inputs and on lengths
  around the 128-byte block boundary; correct output length, deterministic,
  one-bit input change changes the digest, input not mutated, works on
  `subarray` views, digest length is part of the parameter block.
- **Address:** encode → decode round trip for every version and prefix;
  all-uppercase and mixed case rejected, non-canonical padding rejected (PR
  #24); every single-character substitution and a changed prefix
  rejected; wrong payload length refused; random strings either throw a plain
  `Error` or decode to something that re-encodes to the same string.
- **Script:** pushes use the smallest canonical opcode at every size boundary
  (0, 1, 75/76, 255/256, 65535/65536, including `OP_n` and `OP_1NEGATE`
  collapses); `disassemble(build(...))` recovers pushed items; lock times are
  trimmed little-endian u64 that decode back to the value; random bytes never
  crash `disassemble`.
- **Escrow:** for random keys, specs and lock times, the address decodes to the
  BLAKE2b-256 of the redeem script, the script public key is
  `OP_BLAKE2B <hash> OP_EQUAL`, keys sit in client/contractor/verifier order,
  and mainnet is refused under the repository's own gates.
- **Gates:** `LEGAL_GATES` is frozen and both flags are `false`.

### SDK cross-checks (done in the issue #17 PR: `test/kaspa-sdk.test.ts`)

Items 1-4 below are implemented and run in CI against the pinned SDK, offline.
Results: our addresses (versions 0/1/8, every prefix), P2SH script public keys,
data pushes at every size boundary, lock times, and the escrow redeem script are
byte-identical to the SDK's. The SDK, like our decoder, rejects all-uppercase,
mixed-case and bad-checksum addresses; it does so with a WASM panic
("unreachable"), so untrusted address strings always go through our decoder
first. Item 4 is limited: the SDK exposes no script engine, and its Schnorr
signatures are randomized, so offline tests check structure, fees and key
handling, and the script engine check is the testnet run
([testnet-runbook.md](../testnet-runbook.md)), which passed on 2026-11-30: the
node accepted the co-signed release (key order, no dummy element,
`ESCROW_SIG_OP_COUNT = 4`), the CLTV refund (DAA-score lock time, sequence 0),
the client + contractor dispute settlement, and rejected a refund sent before
its lock time. Item 5 (an independent BLAKE2b)
is still open; BLAKE2b is cross-checked indirectly through the P2SH hashes.

Original plan:

Run offline against the pinned SDK, no network:

1. For random 32-byte payloads, versions 0/1/8 and every prefix: our
   `encodeAddress` equals the SDK's `Address` string, and both decode each other's
   output. Include the non-canonical-padding and mixed-case strings from the open
   items to see what rusty-kaspa does.
2. For random redeem scripts: our `p2shScriptPublicKey` equals
   `payToScriptHashScript`, and our P2SH address equals
   `addressFromScriptPublicKey`.
3. For random push sequences and lock times: our `ScriptBuilder` bytes equal the
   SDK `ScriptBuilder` (`addData`, `addLockTime`/`addI64` as applicable).
4. Escrow end to end: build the escrow with our code, build a spending
   transaction with the SDK, sign with test keys, and verify with the SDK's script
   engine if exposed (otherwise on testnet in step 2 of the mainnet requirements).
5. BLAKE2b-256 against an independent implementation shipped with the SDK or a
   pinned, vetted library, on the same random inputs.

## Alternatives considered

- **Hand-roll sighash and Schnorr signing.** Smallest dependency footprint, full
  control. Rejected: highest-risk code for the least benefit, would need its own
  secp256k1 implementation and a much larger audit, and could silently diverge
  from consensus.
- **Use the SDK for everything, delete the hand-rolled primitives.** Single
  source of truth. Rejected for now: the verifier and CLI would need the WASM
  SDK even for address and proof work, and the existing code is small and
  vector-tested. Revisit if the cross-checks ever disagree or the review
  recommends it.
- **Use a third-party JS Kaspa library.** Rejected: less authoritative than the
  rusty-kaspa-built SDK, and adds a supply-chain dependency without the
  consensus-code guarantee.
- **Run a full node and its wallet RPC to build and sign.** Rejected: puts keys
  in a long-running service, conflicts with the key-custody policy, and adds
  operational burden for no gain over the SDK.
