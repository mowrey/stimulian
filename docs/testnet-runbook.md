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
| Live fund → release on testnet-10 | **Not done yet**: needs test coins (see below) |
| Live fund → refund (CLTV) on testnet-10 | **Not done yet**: needs test coins (see below) |

**Why the live run did not happen in this PR:** the testnet-10 faucets
(`faucet-tn10.kaspanet.io`, `faucet-testnet.kaspanet.io`) sit behind a
Cloudflare browser challenge, so test coins cannot be requested from a script
without a person in a browser. Everything else needed is scripted below; a
person spends about 5 minutes on the faucet, then the rest runs from the
terminal. Record the transaction IDs in the table at the end and tick the
issue's acceptance boxes in the same PR.

Until that run is done, **the offline tests prove our encodings agree with the
SDK and that transactions are well formed, but not that a node accepts the
escrow spends.** In particular these are only proven by a node:

- signatures in `OP_CHECKMULTISIG` key order with no dummy element;
- the declared signature-operation count of escrow inputs (`ESCROW_SIG_OP_COUNT = 4`);
- the refund path: `OP_CHECKLOCKTIMEVERIFY` with a DAA-score lock time, transaction
  lock time equal to the escrow's, input sequence 0.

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

# A milestone proof, as in examples/README.md (throwaway verifier proof key)
PUB=$(node src/cli.ts keygen --out verifier.pem)
node src/cli.ts prove --spec $SPEC --repo-dir examples/river-rescue-registry --allow-exec \
  --commit "$(git rev-parse HEAD)" --key verifier.pem --out proof.json

# Contractor signs, the verifier checks the proof and its policy against the real
# outputs (incl. OFAC SDN screening) and co-signs; the release is submitted
npm run testnet -- release --name release-demo --proof proof.json --trusted-key "$PUB"
```

`release` pays the escrow value minus the SDK's minimum fee to the contractor
address. The verifier refuses if the proof is invalid, is for another spec, or
any output pays an address other than the agreed contractor/client.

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

Optional negative check: run `refund` against `release-demo` before its deadline
and stop it while it waits; submitting earlier would be rejected by the node
(lock time not reached), which is the point of the refund path.

Each command prints its transaction ID and stores it in
`.stimuli-testnet/escrow-<name>.json`. Look transactions up on
<https://explorer-tn10.kaspa.org/>.

## Results

| Flow | Funding tx | Spend tx | Date | kaspad / SDK |
| --- | --- | --- | --- | --- |
| fund → release | _pending_ | _pending_ | | 2.1.0 / 2.1.0 |
| fund → refund | _pending_ | _pending_ | | 2.1.0 / 2.1.0 |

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
- **Dispute settlement on testnet** (client + contractor release): built and
  tested offline, not yet in the runbook's live steps.
- **Legal review** of the escrow flow with counsel ([compliance.md](compliance.md)).
- **Independent outside review** of the hand-rolled crypto and of the SDK
  integration (`src/kaspa/sdk.ts`, `src/kaspa/transactions.ts`).
- Mainnet gates in `src/compliance/gates.ts` stay hard-coded `false`.
