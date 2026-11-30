# Examples

- `river-rescue-m1.json`: a complete milestone spec as a client would commit it
  to `.stimuli/milestone.json`. Its `tests` criterion is a GitHub check, so it
  needs the real client repo and GitHub.
- `river-rescue-m1.local.json` + `river-rescue-registry/`: the same milestone,
  self-contained. `river-rescue-registry/` is a minimal example client delivery
  (schema, inventory API, tests), and the local spec swaps the GitHub check for
  running its tests on your machine (`command` criterion, needs `--allow-exec`).
  Every other criterion is identical to `river-rescue-m1.json`.
- `workflows/`: the GitHub Actions workflows a client repo copies in.

## Run the full loop from one clone

Node.js 22.18 or newer, from the repository root, no install needed:

```bash
SPEC=examples/river-rescue-m1.local.json
REPO=examples/river-rescue-registry

# 1. The hash both parties agree on (and the escrow is bound to)
node src/cli.ts hash-spec --spec $SPEC

# 2. Check the delivery against every criterion (runs its tests: --allow-exec)
node src/cli.ts check --spec $SPEC --repo-dir $REPO --allow-exec

# 3. Sign a proof with a throwaway verifier key (*.pem and proof*.json are git-ignored)
PUB=$(node src/cli.ts keygen --out verifier.pem)
node src/cli.ts prove --spec $SPEC --repo-dir $REPO --allow-exec \
  --commit "$(git rev-parse HEAD)" --key verifier.pem --out proof.json

# 4. Verify it as the client or an escrow oracle would
node src/cli.ts verify-proof --proof proof.json --spec $SPEC --trusted-key "$PUB"
```

Each step exits 0, and the last prints
`VALID  milestone river-rescue-m1-local at <commit>`. Locally the commit is only
a label (this clone's `HEAD`); in a real run it is the client repo's delivered
commit, and the GitHub check is read at exactly that commit.

Try breaking it: remove `/inventory` from `river-rescue-registry/src/routes.ts`
and `check` exits 1, `prove` signs a proof with `"passed": false`, and
`verify-proof` rejects it.

`test/example.test.ts` runs this loop on every `npm test`, so the example
cannot rot unnoticed.
