# Test coverage

CI runs the suite with Node's built-in coverage (`node --test
--experimental-test-coverage`, no extra dependency), limited to `src/**`, and
uploads the `coverage` artifact on every run: `coverage/lcov.info` (for any
LCOV viewer or a service such as Codecov later) and `coverage/summary.txt`
(the text table). Locally:

```bash
npm run test:coverage   # same as npm test, plus coverage/ (git-ignored)
```

There is **no coverage gate** yet. Once the baseline has held for a while,
a floor can be added with `--test-coverage-lines=` / `--test-coverage-branches=`.

Node only reports files the tests load, so modules no test imports are missing
from the table rather than shown at 0%. Today that is `src/cli.ts` (CLI tests
are tracked in #13) and `scripts/` (outside `src/**`).

## Baseline (2026-11-30, `main` at a8f2341, Node 22.23)

| file | line % | branch % | funcs % |
| ---- | -----: | -------: | ------: |
| canonical.ts | 86.67 | 81.82 | 100.00 |
| compliance/gates.ts | 100.00 | 100.00 | 100.00 |
| compliance/screening.ts | 95.56 | 83.33 | 92.31 |
| compliance/sdn.ts | 100.00 | 73.08 | 100.00 |
| criteria.ts | 98.06 | 70.00 | 88.89 |
| kaspa/address.ts | 100.00 | 90.32 | 100.00 |
| kaspa/blake2b.ts | 100.00 | 91.67 | 100.00 |
| kaspa/escrow.ts | 100.00 | 91.49 | 100.00 |
| kaspa/policy.ts | 100.00 | 93.55 | 100.00 |
| kaspa/script.ts | 97.33 | 70.73 | 100.00 |
| model/cascade.ts | 97.71 | 87.04 | 100.00 |
| model/convergence.ts | 100.00 | 90.61 | 100.00 |
| proof.ts | 98.10 | 77.78 | 91.67 |
| spec.ts | 97.14 | 76.74 | 66.67 |
| **all loaded files** | **98.90** | **84.56** | **97.74** |
