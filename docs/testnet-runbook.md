# Testnet runbook: fund → release and fund → refund (issue #17)

**Kaspa testnet-10 only. No real funds.** Every command here is fixed to
`testnet-10`, checks that every address is a `kaspatest:` address, and refuses
anything else (`src/kaspa/transactions.ts`). Mainnet stays locked in
`src/compliance/gates.ts`; nothing in this runbook changes that.

Transactions are built and Schnorr-signed with the official Kaspa WASM SDK
(rusty-kaspa **v2.1.0**, pinned with checksums, see [ADR 0001](adr/0001-kaspa-transaction-approach.md)
and `src/kaspa/sdk.ts`). This repository never computes a sighash or a signature.

## Status (2026-11-30)

| Step | Status |
| --- | --- |
| Funding, release (co-signed) and CLTV refund builders on the SDK | Done (`src/kaspa/transactions.ts`) |
| Offline tests: SDK cross-checks + transactions built and signed from fixed UTXO fixtures | Done (`test/kaspa-sdk.test.ts`, runs in CI, no network) |
| Connect to a public testnet-10 node, read DAA score and UTXOs, build an escrow for the live DAA score | Done (public resolver node, kaspad 2.1.0) |
| Live fund → release on testnet-10 | **Done 2026-11-30**: accepted by kaspad 2.1.0 (see [Results](#results)) |
| Live fund → refund (CLTV) on testnet-10 | **Done 2026-11-30**: accepted by kaspad 2.1.0 (see [Results](#results)) |
| Live fund → dispute settlement (client + contractor, no verifier) on testnet-10 | **Done 2026-11-30**: accepted by kaspad 2.1.0 (see [Results](#results)) |
| Live negative check: refund submitted before the lock time is rejected | **Done 2026-11-30**: rejected by kaspad 2.1.0, `input #0 is not finalized` (see [Results](#results)) |

**Live run (2026-11-30):** test coins came from the testnet-10 faucet (a
person in a browser, since the faucets sit behind a Cloudflare browser
challenge); everything after that ran from the terminal with the commands below.
Both flows were accepted by public testnet-10 nodes on the first attempt, with no
code changes. Transaction IDs are in [Results](#results).

This proves on a real node what the offline tests could not:

- signatures in `OP_CHECKMULTISIG` key order with no dummy element (release,
  contractor + verifier);
- the declared signature-operation count of escrow inputs (`ESCROW_SIG_OP_COUNT = 4`);
- the refund path: `OP_CHECKLOCKTIMEVERIFY` with a DAA-score lock time, transaction
  lock time equal to the escrow's, input sequence 0, client signature alone.

A second run the same day added the two remaining live checks, again with no
changes to the transaction builders (only the `settle` command, the
`buildDisputeSettlement` helper and the opt-in negative-test flag were added):

- the dispute settlement path: client + contractor signatures, verifier not
  involved, split into two outputs (`OP_CHECKMULTISIG` key order client before
  contractor);
- a refund submitted *before* its lock time is refused by the node with
  `transaction input #0 is not finalized`.

What that rejection does and does not show: kaspad checks the transaction's own
lock time against the virtual DAA score (finality) before it runs any script, so
the rejection comes from that finality rule, not from `OP_CHECKLOCKTIMEVERIFY`
in the redeem script. A refund whose transaction lock time is below the
escrow's (finality passes, the script's CLTV should fail) has not been sent to a
node: `buildRefundTransaction` refuses to build it, and that refusal is tested
offline.

## Prerequisites

- Node.js 22.18 or newer (has a built-in WebSocket client), `unzip`.
- `npm ci && npm run sdk:fetch` (downloads `kaspa-wasm32-sdk-v2.1.0.zip` from the
  rusty-kaspa GitHub release, checks SHA-256
  `ba674e109ff5dd8bedc4dc2ee8a5ecdf4b600b1178a541d77888ec58310b6124`, extracts the
  Node.js build to `vendor/`, gitignored, and checks each file).
- A public testnet-10 node is found automatically through the SDK's resolver. To
  use your own node: add `--rpc wss://host/...` (Borsh wRPC) to any command.

## Keys (throwaway, testnet only)

```bash
npm run testnet -- keys
```

Writes three fresh random keys (client, contractor, verifier) to
`.stimuli-testnet/keys.json` (mode 0600, gitignored) and prints their testnet
addresses and x-only public keys. Alternatively set
`STIMULI_TESTNET_CLIENT_KEY`, `STIMULI_TESTNET_CONTRACTOR_KEY`,
`STIMULI_TESTNET_VERIFIER_KEY` (64 hex chars each). Never use a key that holds
mainnet coins, and never commit keys.

## 1. Get test coins (the manual step)

Open <https://faucet-tn10.kaspanet.io/> in a browser and send about 20 TKAS to
the **client** address printed by `keys`. Check:

```bash
npm run testnet -- status
```

## 2. Fund → release

```bash
SPEC=examples/river-rescue-m1.local.json

# Escrow bound to the spec, refund deadline 1 day out (DAA score = now + 864,000)
npm run testnet -- escrow --name release-demo --spec $SPEC --lock-in 86400

# Client funds it (prints the funding tx id, waits until the node shows the UTXO)
npm run testnet -- fund --name release-demo --amount 5

# A milestone proof, as in examples/README.md (throwaway verifier proof key).
# The proof key attests the escrow's verifier key (the x-only key `keys` printed
# for the verifier), and the proof names that key (issue #30); the verifier
# refuses to co-sign otherwise.
PUB=$(node src/cli.ts keygen --out verifier.pem)
node src/cli.ts attest-escrow-key --key verifier.pem --escrow-pubkey <verifier x-only key> \
  --network kaspa-testnet-10 --out escrow-key-attestation.json
node src/cli.ts prove --spec $SPEC --repo-dir examples/river-rescue-registry --allow-exec \
  --commit "$(git rev-parse HEAD)" --key verifier.pem \
  --escrow-attestation escrow-key-attestation.json --out proof.json

# Contractor signs, the verifier checks the proof and its policy against the real
# outputs (incl. OFAC SDN screening) and co-signs; the release is submitted
npm run testnet -- release --name release-demo --proof proof.json --trusted-key "$PUB"
```

`release` pays the escrow value minus the SDK's minimum fee to the contractor
address. The verifier refuses if the proof is invalid, is for another spec,
does not name the escrow's verifier key with an attestation from the trusted
proof key, or any output pays an address other than the agreed contractor/client.
(The 2026-11-30 runs below predate the attestation check.)

## 3. Fund → refund (CLTV)

```bash
# Short deadline: 2 minutes (1,200 DAA at 10 per second). The CLI warns that it is
# under a day; that is expected for this test only.
npm run testnet -- escrow --name refund-demo --spec $SPEC --lock-in 120
npm run testnet -- fund --name refund-demo --amount 5

# Waits until the virtual DAA score passes the lock time, then the client alone
# signs the refund (tx lock time = escrow lock time, input sequence 0)
npm run testnet -- refund --name refund-demo
```

## 4. Fund → dispute settlement (client + contractor)

```bash
npm run testnet -- escrow --name dispute-demo --spec $SPEC --lock-in 86400
npm run testnet -- fund --name dispute-demo --amount 5

# The client and the contractor agree a split and both sign; no verifier, no
# proof. --to-contractor is the contractor's share in TKAS; the client gets the
# rest minus the fee (an output of zero is left out).
npm run testnet -- settle --name dispute-demo --to-contractor 3
```

## 5. Negative check: early refund is rejected (testnet only)

```bash
npm run testnet -- escrow --name early-refund-demo --spec $SPEC --lock-in 86400
npm run testnet -- fund --name early-refund-demo --amount 5

# Opt-in, testnet only: builds and signs the client refund and submits it
# BEFORE the lock time. Refused unless the node reports testnet-10/11, the escrow
# is a testnet escrow, its lock time is a DAA score and has not been reached
# (assertEarlyRefundNegativeTest). Exits 0 and stores the node's error in the
# state file when the node rejects it; exits 1 if a node ever accepts it.
npm run testnet -- refund --name early-refund-demo --submit-early-for-negative-test
```

The coins stay in the escrow until its lock time. To recover them afterwards,
run the normal `npm run testnet -- refund --name early-refund-demo` (it waits
for the lock time, then refunds to the client).

## 6. StimuliEscrow (`--escrow stimuli`, ADR 0002, issue #31)

**Not run on testnet yet.** StimuliEscrow spends are version-1 transactions
with covenant introspection; HardKAS reports covenants as not yet evidenced on
testnet-10, so the node may refuse them. Record exactly what it answers in
[Results](#results).

```bash
# Principal is set at escrow time (TKAS); refundAt = now + --lock-in seconds (Unix ms)
npm run testnet -- escrow --escrow stimuli --name stimuli-release --spec $SPEC --lock-in 86400 --amount 1
npm run testnet -- fund --name stimuli-release          # principal + 0.03 TKAS fee reserve
npm run testnet -- release --name stimuli-release --proof proof.json --trusted-key "$PUB"   # releaseToContractor

npm run testnet -- escrow --escrow stimuli --name stimuli-dispute --spec $SPEC --lock-in 86400 --amount 1
npm run testnet -- fund --name stimuli-dispute
npm run testnet -- refund-client --name stimuli-dispute --dispute-resolution DR-1 \
  --attestation escrow-key-attestation.json --trusted-key "$PUB"                            # refundClient

npm run testnet -- escrow --escrow stimuli --name stimuli-settle --spec $SPEC --lock-in 86400 --amount 1
npm run testnet -- fund --name stimuli-settle
npm run testnet -- settle --name stimuli-settle --to-contractor 0.4                         # mutualSettle, two outputs

npm run testnet -- escrow --escrow stimuli --name stimuli-deadline --spec $SPEC --lock-in 600 --amount 1
npm run testnet -- fund --name stimuli-deadline
npm run testnet -- refund --name stimuli-deadline --submit-early-for-negative-test          # must be rejected
npm run testnet -- refund --name stimuli-deadline                                           # waits for refundAt
```

Each entry pays exactly the principal; the fee is the 0.03 TKAS reserve.
`refund` waits until the node's past median time passes `refundAt` (the node
checks a Unix-ms lock time against it).

Each command prints its transaction ID and stores it in
`.stimuli-testnet/escrow-<name>.json`. Look transactions up on
<https://explorer-tn10.kaspa.org/>.

## Results

| Flow | Funding tx | Spend tx | Date | kaspad / SDK |
| --- | --- | --- | --- | --- |
| fund → release | [`8abebd298c97…`](https://explorer-tn10.kaspa.org/txs/8abebd298c9719d36f7eb92434c2ba7dd9a77522b95e3233e0eb3d19ab19fa66) | [`81a0f5a1f329…`](https://explorer-tn10.kaspa.org/txs/81a0f5a1f3297b6b457e1f77f997ba513621e46c268aa0182f5f54eafba79e64) | 2026-11-30 | 2.1.0 / 2.1.0 |
| fund → refund | [`04ad136ee733…`](https://explorer-tn10.kaspa.org/txs/04ad136ee733d37291e083d18fd3c55f1ec753a057b1d76c87f410e7905d4ff9) | [`ad0ae48213e0…`](https://explorer-tn10.kaspa.org/txs/ad0ae48213e0f26e3d3544af6c7677c7d2388b0838b817ef4c9d32437dc24e09) | 2026-11-30 | 2.1.0 / 2.1.0 |
| fund → dispute settlement | [`a27b6f83edfc…`](https://explorer-tn10.kaspa.org/txs/a27b6f83edfcf6b582f8343c0136bb6a796a101f8bff0c1a308c00b389ca4dee) | [`7416ae94c59f…`](https://explorer-tn10.kaspa.org/txs/7416ae94c59f282b873ba7f8137e12477b9cc076781ed7ac2f4216fe225c6f24) | 2026-11-30 | 2.1.0 / 2.1.0 |
| fund → early refund (must fail) | [`0946e9323d4d…`](https://explorer-tn10.kaspa.org/txs/0946e9323d4da28e28d171405a7c886dd3f13ebca1b4d233933efc40938295cf) | rejected: `8bc1739bdc39…` not finalized | 2026-11-30 | 2.1.0 / 2.1.0 |

Full transaction IDs (all `is_accepted: true` on
[api-tn10.kaspa.org](https://api-tn10.kaspa.org/docs), checked 2026-11-30):

- release-demo funding (5 TKAS to `kaspatest:prtmsp0ul5vlu2c2cldjvkkphzv8gqkwsm8al3kheztnksph37l8xn2lxzl5n`): `8abebd298c9719d36f7eb92434c2ba7dd9a77522b95e3233e0eb3d19ab19fa66`
- release-demo release (4.995062 TKAS to the contractor, co-signed by the verifier after an OFAC-screened policy check): `81a0f5a1f3297b6b457e1f77f997ba513621e46c268aa0182f5f54eafba79e64`
- refund-demo funding (5 TKAS to `kaspatest:pp9rd34s8dumqze4synft34v00pdluge73d63hgerhz478p0gy85gg9axz9kp`, lock time DAA 637116852, about 2 minutes): `04ad136ee733d37291e083d18fd3c55f1ec753a057b1d76c87f410e7905d4ff9`
- refund-demo refund (4.995128 TKAS back to the client after DAA 637116852, client signature only): `ad0ae48213e0f26e3d3544af6c7677c7d2388b0838b817ef4c9d32437dc24e09`

- dispute-demo funding (5 TKAS to `kaspatest:pq322hnlql45yhxt7tw96jpyk2ldqq3dccnpuvlua033krz995vgwglegn8sp`, lock time DAA 637984308): `a27b6f83edfcf6b582f8343c0136bb6a796a101f8bff0c1a308c00b389ca4dee`
- dispute-demo settlement (3 TKAS to the contractor, 1.993652 TKAS back to the client, fee 0.006348 TKAS; client + contractor signatures, no verifier): `7416ae94c59f282b873ba7f8137e12477b9cc076781ed7ac2f4216fe225c6f24`
- early-refund-demo funding (5 TKAS to `kaspatest:pp9k4jeq5kvznrjy65pkw2dfwn2pjznvy80m2jeczyx9f6jt2gl3uqjc84sz6`, lock time DAA 637984825, about 1 day): `0946e9323d4da28e28d171405a7c886dd3f13ebca1b4d233933efc40938295cf`
- early-refund-demo refund submitted at DAA 637121246 (about 24 hours early), client signature only, **rejected** by kaspad 2.1.0 (`wss://vector-10.kaspa.green`), never entered the mempool:

  ```
  RPC Server (remote error) -> Rejected transaction 8bc1739bdc39b820eb00fcca7b150e2f9c5117b58e4c2e1070def00d6bc45456: transaction input #0 is not finalized
  ```

  The 5 TKAS stay locked in that escrow; refund them with the normal `refund`
  command after DAA 637984825 (if ever needed; they are test coins).

If a node rejects a spend, record the exact error here and open an issue; do
not loosen a check to get a transaction through.

## What remains open after a successful testnet run

These stay open regardless of the testnet result (ADR 0001, "Required before
any mainnet use"):

- **Verifier Schnorr key**: the production verifier needs a secp256k1 Schnorr
  escrow key attested by its Ed25519 proof key, with custody per
  [key-custody.md](key-custody.md). The runbook uses throwaway keys.
- **KIP-10 on mainnet**: whether introspection opcodes can let the script itself
  enforce payout address and amount. Until then payout correctness rests on the
  verifier policy (`src/kaspa/policy.ts`).
- **Client + verifier release under a written dispute resolution** (policy path
  2): built and tested offline, not run live.
- **Script-level CLTV rejection on its own** (transaction lock time below the
  escrow's): not sent to a node, see the note under Status.
- **Legal review** of the escrow flow with counsel ([compliance.md](compliance.md)).
- **Independent outside review** of the hand-rolled crypto and of the SDK
  integration (`src/kaspa/sdk.ts`, `src/kaspa/transactions.ts`, and for
  StimuliEscrow `src/kaspa/stimuli-escrow.ts`, `stimuli-transactions.ts`,
  `v1-mass.ts`).
- **StimuliEscrow on testnet-10** (section 6): not run yet.
- Mainnet gates in `src/compliance/gates.ts` stay hard-coded `false`.
