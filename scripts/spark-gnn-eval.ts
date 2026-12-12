#!/usr/bin/env node
// Train and evaluate the Spark GNN prototype on the Social snapshot (data/spark-gnn-dataset.json).
// Held-out split by lifecycle round: train on round 1, test on rounds 2 and later. See
// docs/design/spark-gnn.md.
//
//   node scripts/spark-gnn-eval.ts [--reps 100] [--out results.json]
import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { embedTransition, loadDataset, rounds, transitions, type DataItem } from "../src/model/gnn/data.ts";
import { capTopHalf, FIXED, gate } from "../src/model/gnn/model.ts";
import {
  clusterBootstrap,
  fitGate,
  fitLogistic,
  fitMovement,
  metrics,
  movementScore,
  predictLogistic,
  quantile,
  structuralFeatures,
  type EmbeddedTransition,
} from "../src/model/gnn/train.ts";

const { values } = parseArgs({ options: { reps: { type: "string" }, out: { type: "string" } } });
const reps = Number(values.reps ?? 100);
const r3 = (x: number) => Math.round(x * 1000) / 1000;
const ci = (xs: number[]) => [r3(quantile(xs, 0.025)), r3(quantile(xs, 0.975))];
const isTrain = (round: number) => round <= 1;

const d = loadDataset();
const groups = rounds(d);
const tr = transitions(d);

// ---- Absorption -----------------------------------------------------------------------------
const roundOf = new Map<DataItem, { size: number; capped: number }>();
for (const g of groups) {
  const capped = capTopHalf(
    g.map((it) => it.score),
    g.map((it) => it.weight),
  );
  g.forEach((it, i) => roundOf.set(it, { size: g.length, capped: capped[i] }));
}
const items = groups.flat();
const train = items.filter((it) => isTrain(it.round));
const test = items.filter((it) => !isTrain(it.round));
const y = test.map((it) => it.absorbed);
const learnedGate = fitGate(train);
const X = (xs: DataItem[]) => xs.map((it) => structuralFeatures(it, roundOf.get(it)!.size));
const wStruct = fitLogistic(
  X(train),
  train.map((it) => it.absorbed),
);
const absorption = {
  trainItems: train.length,
  testItems: test.length,
  fixedGate: metrics(
    test.map((it) => gate(it.score, FIXED.theta, 0)),
    y,
  ),
  fixedGatePlusCap: metrics(
    test.map((it) => gate(roundOf.get(it)!.capped, FIXED.theta, 0)),
    y,
  ),
  learnedGate: {
    ...learnedGate,
    ...metrics(
      test.map((it) => gate(it.score, learnedGate.theta, learnedGate.tau)),
      y,
    ),
  },
  structureOnly: metrics(predictLogistic(wStruct, X(test)), y),
  baseRate: metrics(
    test.map(() => train.filter((it) => it.absorbed).length / train.length),
    y,
  ),
  scoreGap: {
    maxNotAbsorbed: Math.max(...items.filter((it) => !it.absorbed).map((it) => it.score)),
    minAbsorbed: Math.min(...items.filter((it) => it.absorbed).map((it) => it.score)),
  },
  heldMarkAt055: items.filter((it) => Math.abs(it.score - (FIXED.theta - FIXED.capHold)) < 1e-6).length,
  capWouldHoldAbsorbed: items.filter((it) => it.absorbed && roundOf.get(it)!.capped < FIXED.theta).length,
};

// ---- Version movement -----------------------------------------------------------------------
const emb = new Map(tr.map((t) => [t, embedTransition(t)]));
const E = (ts: typeof tr): EmbeddedTransition[] => ts.map((t) => emb.get(t)!);
const trTrain = tr.filter((t) => isTrain(t.version));
const trTest = tr.filter((t) => !isTrain(t.version));
const learned = fitMovement(E(trTrain));
const hardLearned = { ...learned, tau: 0 };
const fixed = { theta: FIXED.theta, alpha: FIXED.alpha, tau: 0 };
const copy = { theta: FIXED.theta, alpha: 1e-9, tau: 0 };
const alphaOnly = fitMovement(E(trTrain), 0, 200, FIXED.theta);
const noGate = fitMovement(E(trTrain), 0, 200, 0);
// Descriptive only (fitted on the test rounds themselves): how far later versions actually moved.
const alphaLater = fitMovement(E(trTest), 0, 200, FIXED.theta);
const score = (p: { theta: number; alpha: number; tau: number }) => ({
  train: r3(movementScore(E(trTrain), p)),
  test: r3(movementScore(E(trTest), p)),
});
// Grid check of the descent on the training rounds (hard gate).
let grid = { theta: 0, alpha: 0, score: -1 };
for (let th = 0; th <= 1.0001; th += 0.01)
  for (let a = 0.01; a <= 1.0001; a += 0.01) {
    const s = movementScore(E(trTrain), { theta: th, alpha: a, tau: 0 });
    if (s > grid.score) grid = { theta: r3(th), alpha: r3(a), score: r3(s) };
  }
const byPost = (ts: typeof tr) => [...new Set(ts.map((t) => t.post))].map((p) => ts.filter((t) => t.post === p));
const diff = clusterBootstrap(byPost(trTest), (s) => movementScore(E(s), hardLearned) - movementScore(E(s), fixed), reps, 7);
const movement = {
  transitions: tr.length,
  trainTransitions: trTrain.length,
  testTransitions: trTest.length,
  copy: score(copy),
  fixed: score(fixed),
  learnedSoft: { theta: r3(learned.theta), alpha: r3(learned.alpha), tau: learned.tau, ...score(learned) },
  learnedHard: score(hardLearned),
  learnedAlphaOnly: { theta: FIXED.theta, alpha: r3(alphaOnly.alpha), ...score(alphaOnly) },
  noGateLearnedAlpha: { theta: 0, alpha: r3(noGate.alpha), ...score(noGate) },
  alphaFitOnLaterRoundsInSample: r3(alphaLater.alpha),
  gridCheckTrain: grid,
  testDiffLearnedMinusFixed: { mean: r3(diff.reduce((a, b) => a + b, 0) / diff.length), ci95: ci(diff) },
};

// ---- Uncertainty of the learned parameters (all rounds, posts resampled) ---------------------
const thetaB: number[] = [];
const alphaB: number[] = [];
clusterBootstrap(
  byPost(tr),
  (s) => {
    const p = fitMovement(E(s), 0.02, 150);
    thetaB.push(p.theta);
    alphaB.push(p.alpha);
    return 0;
  },
  reps,
  11,
);
const postsOfItems = [...new Set(items.map((it) => it.post))].map((p) => items.filter((it) => it.post === p));
const gateThetaB = clusterBootstrap(postsOfItems, (s) => fitGate(s, 200).theta, reps, 13);
const sort = (xs: number[]) => [...xs].sort((a, b) => a - b);
const fullFit = fitMovement(E(tr));
const uncertainty = {
  reps,
  movementTheta: { all: r3(fullFit.theta), ci95: ci(sort(thetaB)) },
  movementAlpha: { all: r3(fullFit.alpha), ci95: ci(sort(alphaB)) },
  gateTheta: { all: r3(fitGate(items).theta), ci95: ci(gateThetaB) },
};

const result = {
  dataset: {
    posts: d.posts.length,
    postsWithScoredItems: new Set(items.map((it) => it.post)).size,
    items: items.length,
    comments: items.filter((it) => it.kind === "comment").length,
    relays: items.filter((it) => it.kind === "relay").length,
    absorbed: items.filter((it) => it.absorbed).length,
    paperItems: items.filter((it) => it.postKind === "paper").length,
    versions: d.versions.length,
  },
  absorption,
  movement,
  uncertainty,
};
const json = JSON.stringify(result, (_k, v) => (typeof v === "number" && !Number.isInteger(v) ? r3(v) : v), 2);
console.log(json);
if (values.out) writeFileSync(values.out, json + "\n");
