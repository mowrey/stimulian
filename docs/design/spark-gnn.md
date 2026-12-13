# Spark GNN: a learnable message-passing reading of the idea lifecycle

Status: prototype, 2026-12-12. Code: `src/model/gnn/`, `scripts/spark-gnn-eval.ts`, `scripts/spark-claims.ts`,
tests in `test/spark-gnn.test.ts`, data in `data/spark-gnn-dataset.json`. Nothing here changes Social's engine or
any absorption rule.

## 1. The mapping (our framing, not a claim of the paper)

"From Spark to Swarm" (A. Mowrey, Stimuli.Network working paper, November 2026) and Social's engine
(`server/src/socialCycle.ts`, `social.ts` in mowrey/stimuli.network) run a fixed cycle. We read it as a tiny graph
neural network whose parameters happen to be set by hand:

| Lifecycle (paper / Social)                                                  | GNN reading                                                                                                             |
| --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Validation gate `v_i >= theta`, theta = 0.6                                 | attention gate `g_i = 1[v_i >= theta]`, or `sigmoid((v_i - theta)/tau)` with learnable theta when tau > 0               |
| Capability weights `w_i = c_i / sum c_j`, effective weight `a_i = w_i v_i g_i` | attention logits before normalisation                                                                                |
| Convergence (2): `I' = I + alpha sum a_i r_i`, alpha = 0.5                  | `convergeLayer` (paper form) or `residualLayer`: `h' = (1 - alpha) h + alpha sum (a_i / sum a_j) m_i` (Social's influence) |
| Top-half cap, novelty and redundancy holds (score set to `theta - 0.05`)    | hard masks applied to the scores before the gate (`capTopHalf`)                                                         |
| Propagation to n = 2 peers, fidelity delta, up to 3 hops                    | 3 message-passing layers, each carrying `n delta` times the value in expectation (`propagate`)                          |

Learnable parameters: theta and alpha (tau is fixed while training so the gate has a gradient; evaluation uses
the hard gate). `test/spark-gnn.test.ts` proves the reduction: with tau = 0, theta = 0.6, alpha = 0.5 the paper-form
layer equals `convergeStep` bit for bit on 200 random rounds, the gate, cap and convex attention equal a verbatim
copy of Social's `capToTopHalf` and `converge`, and three expected propagation layers with n = 2 equal the paper's
`V_3`. Plain TypeScript, CPU only, no new dependencies, no model calls.

## 2. What it was trained on

The public Social API (`https://stimuli.network/api/social/posts/<id>`), fetched 2026-12-12 around 09:30 CST, **papers
only**: the From Spark to Swarm thread (v1, `653b050f1a8e`), the Proof in the Open v2 thread (`d67301926964`) and the
archived Proof v1 thread (`359683237e26`).

**Data note (2026-12-12).** The first version of this prototype also used Social's 43 community posts. Adrian removed
Social's community section on 2026-12-12 and had every community post deleted everywhere, so the community items
(317 of 386 scored items, 30 of 39 versions) were removed from `data/spark-gnn-dataset.json` and every number below was
rerun on the paper threads alone. The sample shrank by more than four fifths; read the results with that in mind.

- 69 scored items (66 replies, 3 relays, all paper to paper) in 3 posts; 32 absorbed.
- 9 lifecycle versions. Rebuilding each round from the stored rows reproduces every version's stored `responses` and
  `absorbed` counts exactly (checked in the tests).
- Per item: score, capability weight, round, depth, parent absorbed, length, relay hop and fidelity, cast slot,
  and Social's own content-word stems. No author names or handles are kept.

**What is missing.** The snapshot predates PR #148 in mowrey/stimuli.network, which since 2026-12-12 publishes each
reply's raw judge score and the rule that held it (`raw_score`, `held_by`). The stored `score` is the value after the
holds, so on this data `absorbed` is exactly `score >= 0.6` (10 items sit at the hold mark 0.55, held or judged 0.55;
we cannot tell which). On the paper threads no absorbed item would have been held by today's top-half cap.

## 3. Results

Held-out split by lifecycle round, no leakage: train on round 1, test on rounds 2 and later.
`node scripts/spark-gnn-eval.ts` reproduces every number (100 cluster-bootstrap reps, posts resampled). With only 3
posts, the cluster bootstrap can draw just a handful of distinct samples, so its intervals describe these three threads,
not Social in general.

**Absorption (30 train items, 39 test, 16 positive).** The fixed gate on the stored score is perfect (accuracy 1.000,
AUC 1.000) by construction, and so is a learned gate (theta = 0.574: any value in (0.55, 0.60] separates the data).
This is a tautology, not a result: whether a learned gate on the judge's raw score beats theta = 0.6 plus the holds
needs the raw scores. Without any score, structure alone (weight, depth, parent, length, relay, round) reaches accuracy
0.487 and AUC 0.617 against a base-rate predictor at 0.410, with worse log-loss (1.018 vs 0.707): weak, overconfident
signal, as before.

**Version movement (3 train transitions, 6 test).** Predict the next version I_v from I_{v-1} and the round's replies
with the residual layer, in a bag-of-stems space; score by cosine to the actual I_v.

| Model                          | theta | alpha | Train (round 1) | Test (rounds 2+) |
| ------------------------------ | ----- | ----- | --------------- | ---------------- |
| Copy (no update)               |       | 0     | 0.614           | 0.657            |
| Fixed rules                    | 0.6   | 0.5   | 0.627           | 0.700            |
| Learned theta and alpha        | 0.233 | 0.444 | 0.640           | 0.687            |
| Learned alpha, theta = 0.6     | 0.6   | 0.366 | 0.634           | **0.705**        |
| No gate, learned alpha         | 0     | 0.449 | 0.640           | 0.691            |

Test difference, learned theta and alpha minus fixed: -0.011 (cluster-bootstrap interval -0.014 to -0.008 over the
3 threads). Fitted on all 9 transitions: theta = 0.605 [0.598, 0.609], alpha = 0.392 [0.369, 0.414].

**What still holds, and what does not.**

- Still holds: learning theta and alpha on round 1 does not beat the fixed rules on later rounds (0.687 vs 0.700).
  On these three threads a learned theta drifts far from 0.6 (0.233) without helping, so there is no case for a
  different theta.
- Still holds: the absorption result is a tautology on stored scores, and structure alone is a weak signal.
- No longer holds: the earlier reading that first versions move further than later ones (alpha about 0.67 on round 1
  vs 0.44 later). On the papers, round 1 fits alpha = 0.366 and later rounds 0.402 (in sample); that gap came from the
  community posts. The "alpha schedule" idea in section 6 is therefore unsupported for now.
- Changed: gating now helps on the held-out rounds (0.705 with theta = 0.6 vs 0.691 with no gate) but not on round 1
  (0.634 vs 0.640). Both differences are small.
- New and weak: on papers, versions move less than alpha = 0.5 would predict (all-data fit 0.392), and keeping theta = 0.6
  with a smaller alpha scores best on the test rounds (0.705 vs 0.700 fixed). Six test transitions in three threads
  cannot support changing alpha.

**Size caveat.** 9 transitions in 3 posts, 6 of them held out. This is enough to say nothing here argues for changing
theta or alpha; it is not enough to propose different values.

## 4. Claims as experiments

`node scripts/spark-claims.ts` checks numeric claims from the paper threads by simulation (`src/model/gnn/claims.ts`).
A thread's lifecycle version is model-written; it is treated as a hypothesis.

**Spark, lifecycle version 3 (2026-12-12):** "Supercriticality is determined by the effective reproduction rate
G'(1) of a Pareto cap-distribution (exponent about 2.5), replacing fixed n delta > 1 ... hub concentration drives
growth even when global mean degree is low." Verdict: **supported only in a corrected form.** With Pareto degrees
(gamma = 2.5, d >= 1, cut off at 141; mean 2.41, mean excess degree 13.96 on a 20,000-node configuration graph),
each contact passing with probability delta, 400 runs per point:

| delta | delta E[d] | delta E[d(d-1)]/E[d] | Tree survival | Graph large outbreak (> 1% of nodes) |
| ----- | ---------- | -------------------- | ------------- | ------------------------------------ |
| 0.036 | 0.087      | 0.50                 | 0             | 0                                    |
| 0.057 | 0.138      | 0.80                 | 0             | 0                                    |
| 0.107 | 0.258      | 1.49                 | 0             | 0.025                                |
| 0.243 | 0.586      | 3.39                 | 0             | 0.145                                |
| 0.373 | 0.900      | 5.21                 | 0             | 0.293                                |
| 0.497 | 1.199      | 6.94                 | 0.073         | 0.408                                |
| 0.829 | 2.000      | 11.57                | 0.700         | 0.660                                |

On a tree, G0'(1) = delta E[d] decides survival, but it only replaces n by the mean degree, so it cannot make hubs
matter. On a network, large cascades appear while delta E[d] < 1 once delta E[d(d-1)]/E[d] > 1 (graph threshold
delta = 0.072 vs tree threshold 0.414): the hub effect is real, but it is set by the excess-degree generating
function G1'(1), not by G'(1) of the degree law. This agrees with the paper's existing Limitations item on tree-like
propagation. "Exponent about 2.5" is not testable here: Social's capabilities are bounded in [0, 1], and the claim cites no
data.

**Proof in the Open, lifecycle version 1:** "k(lambda) = 124 (lambda/10) keeps lambda delta < 0.1." Verdict:
**not testable here.** stimulian has no block-rate, delay or anticone model; the paper's own simulation lives in
mowrey/stimuli.network `scripts/paper/proof_sim.py`.

## 5. Limits

- No raw judge scores in this snapshot, so the absorption gate cannot be learned on its real input.
- Papers only since 2026-12-12: 3 threads, 9 versions. Too few for intervals that generalise.
- Bags of stems are a crude stand-in for the sentence embeddings Social uses for fit and fidelity; chosen so the
  prototype needs no model calls.
- Version texts are written by a model told to use alpha = 0.5, so "movement" partly measures how the writer follows
  that instruction, not only how the ideas moved.
- About four days of paper discussion, 3 posts; a Groq judge whose behaviour may drift.

## 6. How it could later feed Social (not done here)

1. `raw_score` and `held_by` are now read-only in the API and archive bundle (PR #148); rerun `spark-gnn-eval.ts` with
   the raw score as the gate input once enough paper rounds carry it. This is the only test that can say whether a learned theta beats 0.6 plus the holds.
2. If a learned theta then wins on held-out rounds with an interval that excludes 0.6, show it as a suggestion beside
   the fixed value behind a flag, never as the value convergence uses, and keep theta = 0.6 until the paper and code
   change together.
3. Re-check alpha as paper rounds accumulate: on the papers alone versions move less than alpha = 0.5 predicts
   (fit 0.392), and the round-1 vs later gap seen with community posts did not survive their removal.
4. Run `spark-claims.ts` on each new lifecycle version that states a number the cascade or convergence model covers.
