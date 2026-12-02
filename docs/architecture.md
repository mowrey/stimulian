# Architecture

Stimuli Network's promise to both sides is simple: **clients pay only for code
that meets the agreed criteria, and contractors get paid the moment it does,**
without Stimuli Network ever holding the money.

## The milestone loop

```
 client + contractor            contractor              bots (CI)                 Kaspa
 ───────────────────            ──────────              ─────────                 ─────
 agree milestone spec  ──►  open pull request  ──►  milestone-tests (no secrets)
 hash = sha256(spec)                                         │
 client funds escrow ─────────────────────────────────────────┼──────────────►  P2SH escrow UTXO
   bound to spec hash                                         ▼                   (client | contractor | verifier)
                                                   milestone-proof (signs)
                                                   reads files + check status,
                                                   never runs contractor code
                                                             │ signed proof
                                                             ▼
                                                   verifier co-signs release ──►  funds go client → contractor
```

1. **Spec.** A milestone is a JSON document (`stimuli.milestone/v1`) committed to
   the client repo at `.stimuli/milestone.json`. Its canonical SHA-256 is what both
   parties agree to and what the escrow is bound to. See `examples/`.
2. **Tests.** The contractor's code runs in an unprivileged job on the pull request.
3. **Proof.** A second job, holding the verifier key, reads the *agreed* spec from
   the default branch, checks files at the delivered commit, asks GitHub whether the
   test check succeeded on that exact commit, and signs a `stimuli.proof/v1`.
4. **Settlement.** The proof's `digest` is what the verifier's escrow key co-signs.
   The escrow key is a secp256k1 Schnorr key, separate from the Ed25519 proof
   key, which attests it; a proof names the escrow key it authorises
   (`verifierEscrowKey`, [key-custody.md](key-custody.md)).

## Why the signing job never runs contractor code

If the job holding the key ran `npm test`, a malicious delivery could read the key
or rewrite the results. So execution and signing are split: `command` criteria
are refused unless `--allow-exec` is passed, and the proof workflow uses only
read-only criteria plus `github_check`, whose answer comes from GitHub, not from
the contractor's code.

## Criteria types (v1)

| type | passes when |
|------|-------------|
| `file_exists` | the path exists in the delivered tree |
| `file_contains` | the file matches a regex |
| `forbid_pattern` | no file under `paths` matches (secrets, keys, tokens) |
| `github_check` | the named check run concluded `success` on the delivered commit |
| `command` | a shell command exits 0 (local use only; needs `--allow-exec`) |

## Escrow (testnet)

`src/kaspa/escrow.ts` builds a P2SH escrow whose address is derived from the
milestone spec hash, the three parties' keys, and the refund deadline:

```
<specSha256> OP_DROP
OP_IF
  OP_2 <client> <contractor> <verifier> OP_3 OP_CHECKMULTISIG
OP_ELSE
  <refundLockTime> OP_CHECKLOCKTIMEVERIFY <client> OP_CHECKSIG
OP_ENDIF
```

- **Release:** contractor + verifier sign after a valid proof.
- **Dispute:** client + contractor can always settle between themselves.
- **Abandonment:** after the deadline, the client alone recovers the funds.
  The CLI refuses a deadline that has already passed or is more than two years
  away, and warns past one year or under one day.
- **Verifier policy:** the verifier plus one party can move funds, so the
  verifier only co-signs a proof-backed release to the contractor or a signed
  dispute resolution, never pays itself or Stimuli Network, never runs on
  mainnet, and only signs for an escrow whose verifier key its Ed25519 proof
  key attested (`cosign-check`, `src/kaspa/policy.ts`, `src/attestation.ts`).

No single party, Stimuli Network included, can move the funds alone: the
non-custodial property the design relies on. See [compliance.md](compliance.md). Changing any term (spec,
keys, deadline, network) changes the address, so a funded address is itself
proof of what was agreed.

```bash
node src/cli.ts escrow --spec milestone.json \
  --client-key <hex> --contractor-key <hex> --verifier-key <hex> \
  --refund-after 2027-03-01
```

Encoding follows rusty-kaspa (`crypto/txscript`, `crypto/addresses`): 32-byte
x-only Schnorr keys, BLAKE2b-256 script hash, `OP_CHECKMULTISIG` with signatures
in key order and no dummy element, `OP_CHECKLOCKTIMEVERIFY` that pops its operand,
lock times below 500,000,000,000 read as DAA scores and above as Unix ms.
Address encoding is tested against rusty-kaspa's own vectors.

**Transaction approach (decided, [ADR 0001](adr/0001-kaspa-transaction-approach.md)):**
funding, release and refund transactions are built and signed with the official
Kaspa WASM SDK; we do not hand-roll the sighash or Schnorr signing. The
hand-rolled BLAKE2b, address and script code stays, is property-tested
(`test/kaspa-property.test.ts`), will be cross-checked against the SDK, and needs
an independent outside review before any mainnet use. The ADR also holds the
threat model and audit plan.

**Escrow contract (accepted, [ADR 0002](adr/0002-hardkas-escrow.md); behind a flag, issue #31):** a
SilverScript `StimuliEscrow` (`contracts/stimuli-escrow.sil`) based on HardKAS's
`EscrowFull`, adding a client-alone refund after the deadline. Chosen 2026-12-01;
the P2SH escrow stays the default until simnet and testnet runs pass.
`--escrow stimuli` selects it:

```bash
node src/cli.ts escrow --escrow stimuli --spec milestone.json \
  --client-key <hex> --contractor-key <hex> --verifier-key <hex> \
  --client-address <kaspatest:...> --contractor-address <kaspatest:...> \
  --refund-after 2027-03-01
node src/cli.ts escrow-compare <same options>   # terms vs the P2SH escrow; exit 0 = same
```

- **Script without a compiler.** `contracts/stimuli-escrow.compiled.json` is
  the pinned silverc v1.0.0's output for fixed fixture arguments
  (`npm run silverc:compile`). silverc inlines each constructor argument as a
  push, so `src/kaspa/stimuli-escrow.ts` treats the artifact as a template and
  pushes each escrow's own arguments into those slots. CI downloads the pinned
  silverc (`npm run silverc:fetch`, SHA-256 checked), recompiles the artifact
  and requires byte equality with the committed file and with the template for
  random argument sets. Building an escrow never runs silverc. The lock is P2SH
  of the script, as HardKAS deploys it.
- **Entries.** Signature script = signatures in parameter order, the entry's
  dispatch tag, the script (silverscript-abi, as HardKAS encodes it).
  `releaseToContractor` (contractor + verifier) and `refundClient` (client +
  verifier) pay exactly the principal to the pinned payout script;
  `mutualSettle` (client + contractor) pays one side or splits, client first;
  `refundAfterDeadline` (client alone) needs a transaction lock time at or past
  `refundAt` (Unix ms; silverc compiles `tx.time` to `OP_CHECKLOCKTIMEVERIFY`).
- **Transactions** (`src/kaspa/stimuli-transactions.ts`). Funding is the same
  SDK-built P2PK spend as the P2SH escrow's, paying exactly principal + a fee
  reserve (default 0.03 TKAS). Spends are version-1 transactions as HardKAS
  builds contract spends: sig-op count 0, a compute budget from rusty-kaspa's
  upper-bound estimate, storage mass set, sequence 0, mass and fee floor per the
  node's rules (`src/kaspa/v1-mass.ts`, since the SDK's calculator ignores v1
  budgets). The fee is the escrow value above principal and must sit between
  the floor and a cap (default 0.1 TKAS); below principal no entry can ever
  spend the output. Signatures come from the SDK with each party's own key; the
  verifier signs only through `stimuliVerifierCosign`, which runs
  `src/kaspa/policy.ts` (rule 6 included) on the real outputs with the parties'
  addresses, spec and verifier key taken from the escrow. Non-testnet networks
  and addresses are refused.
- **Terms comparison.** `compareEscrowTerms` reads both scripts back (P2SH redeem
  script and StimuliEscrow template slots) and compares network, spec, the three
  keys, amount (P2SH funded amount vs principal) and refund deadline (a DAA-score
  P2SH deadline never matches). StimuliEscrow additionally pins both payout scripts.

**Transactions (testnet, issue #17):** `src/kaspa/transactions.ts` builds the
funding, release (two-party co-signed) and CLTV refund transactions with the SDK,
pinned to rusty-kaspa **v2.1.0** by checksum (`src/kaspa/sdk.ts`,
`npm run sdk:fetch`). It refuses every non-testnet network id and address, checks
at build time that the SDK's P2SH script and address for our redeem script equal
ours, signs only with the party's own key, and lets the verifier co-sign only
after its policy accepts the transaction's actual outputs. Offline tests
(`test/kaspa-sdk.test.ts`) cross-check our encodings against the SDK and build
and sign all three transactions from fixed UTXO fixtures. The live testnet run
in [testnet-runbook.md](testnet-runbook.md) passed on testnet-10 on 2026-11-30
(kaspad 2.1.0): fund → co-signed release and fund → CLTV refund were both
accepted by the node, which proves the multisig signature order, the declared
sig-op count and the DAA-score refund path. A second run the same day settled a
dispute (client + contractor, no verifier) and confirmed that a node rejects a
refund submitted before its lock time (`transaction input #0 is not finalized`).
Transaction IDs are in the runbook.

Open items before any mainnet use:
- Done 2026-11-30 on testnet-10 ([testnet-runbook.md](testnet-runbook.md)):
  fund → release, fund → refund, fund → dispute settlement (client + contractor),
  and a node rejecting an early refund. Not run live: the client + verifier
  release under a dispute resolution, and a refund that passes finality but fails
  the script's CLTV (the builder refuses to make one).
- Independent outside review of the hand-rolled crypto and the SDK integration (ADR 0001).
- Verifier Schnorr key: done (issue #30). The verifier has a secp256k1
  escrow key separate from its Ed25519 proof key; the proof key attests it
  (`stimuli.escrow-key-attestation/v1`), proofs name the attested key, and the
  co-signer refuses an escrow whose verifier key is not attested by a trusted
  proof key ([key-custody.md](key-custody.md#how-the-two-keys-are-linked-issue-30)).
  Mainnet custody (hardware signer, per-escrow derivation) is still open.
- Legal review of the escrow flow (money transmission) with counsel.
- Kaspa's newer introspection opcodes (KIP-10) could let the script itself
  enforce the payout address and amount; confirm what mainnet supports first.
  StimuliEscrow does this on simnet; testnet-10 support for its v1 spends is
  not yet evidenced (ADR 0002 testnet plan).

## Roadmap

1. ✅ Milestone verifier: spec, criteria, signed proofs, GitHub workflows.
2. ✅ Kaspa escrow script and address builder.
3. ✅ Testnet transactions: fund, release, refund via the Kaspa WASM SDK. Builders,
   SDK pin, offline tests and live testnet-10 runs done (runbook), including
   dispute settlement and the early-refund rejection.
4. Client/contractor onboarding: milestone spec builder, B2B agreement and IP
   assignment templates, contractor verification.
5. Bot bounties: automated audits and test verification as operational credits.
