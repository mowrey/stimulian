import assert from "node:assert/strict";
import { test } from "node:test";
import { mulberry32, cumulativeValue } from "../src/model/cascade.ts";
import { convergeStep, type Contribution } from "../src/model/convergence.ts";
import { degreeMoments, paretoDegree, proofLambdaDelta, sparkSupercriticality, treeSurvival } from "../src/model/gnn/claims.ts";
import {
  embedTransition,
  isCopiedVersion,
  loadDataset,
  roundInvariant,
  rounds,
  transitions,
  type Dataset,
  type DataItem,
} from "../src/model/gnn/data.ts";
import {
  attention,
  capTopHalf,
  convergeLayer,
  cosine,
  FIXED,
  gate,
  normalisedAttention,
  propagate,
  residualLayer,
  type Message,
} from "../src/model/gnn/model.ts";
import { auc, fitGate, fitMovement, metrics, movementScore } from "../src/model/gnn/train.ts";

// Verbatim copy of Social's fixed rules, mowrey/stimuli.network server/src/socialCycle.ts
// (THETA = 0.6, capToTopHalf, converge) at commit of 2026-12-11, used as the reference.
interface SResponse {
  id: string;
  capability: number;
  score: number;
}
const THETA = 0.6;
function socialCapToTopHalf<T extends SResponse>(responses: T[], theta = THETA): T[] {
  const limit = Math.ceil(responses.length / 2);
  const passing = responses.filter((r) => r.score >= theta).sort((a, b) => b.score - a.score || b.capability - a.capability);
  for (const r of passing.slice(limit)) r.score = Math.min(r.score, theta - 0.05);
  return responses;
}
function socialConverge(responses: SResponse[], theta = THETA) {
  const total = responses.reduce((s, r) => s + Math.max(r.capability, 0), 0);
  const weights = new Map<string, number>();
  for (const r of responses) weights.set(r.id, total > 0 ? Math.max(r.capability, 0) / total : 0);
  const absorbed = responses.filter((r) => r.score >= theta).map((r) => r.id);
  const mass = absorbed.reduce((s, id) => s + (weights.get(id) ?? 0) * (responses.find((r) => r.id === id)?.score ?? 0), 0);
  const influence = new Map<string, number>();
  for (const id of absorbed) {
    const r = responses.find((x) => x.id === id)!;
    influence.set(id, mass > 0 ? ((weights.get(id) ?? 0) * r.score) / mass : 1 / absorbed.length);
  }
  return { weights, absorbed, influence };
}

function randomRound(seed: number, n: number, d: number) {
  const u = mulberry32(seed);
  // Scores on Social's two-decimal grid, so ties and the theta boundary are exercised.
  const contribs: Contribution[] = Array.from({ length: n }, () => ({
    capability: 0.2 + 0.8 * u(),
    validation: Math.round(u() * 100) / 100,
    response: Array.from({ length: d }, () => u() * 2 - 1),
  }));
  const idea = Array.from({ length: d }, () => u() * 2 - 1);
  const msgs: Message[] = contribs.map((c) => ({ weight: c.capability, score: c.validation, vec: c.response }));
  return { contribs, idea, msgs };
}

test("fixed rules: the paper-form layer at theta 0.6, alpha 0.5, tau 0 is convergeStep bit for bit", () => {
  for (let seed = 1; seed <= 200; seed++) {
    const { contribs, idea, msgs } = randomRound(seed, 1 + (seed % 23), 1 + (seed % 7));
    const want = convergeStep(idea, contribs, { theta: FIXED.theta, alpha: FIXED.alpha });
    assert.deepEqual(convergeLayer(idea, msgs, { theta: FIXED.theta, alpha: FIXED.alpha, tau: 0 }), want.next);
    assert.deepEqual(attention(msgs, FIXED.theta, 0), want.effective);
  }
});

test("fixed rules: gate, top-half cap and convex attention match Social's capToTopHalf and converge", () => {
  for (let seed = 1; seed <= 200; seed++) {
    const { msgs } = randomRound(1000 + seed, 1 + (seed % 23), 1);
    const resp = msgs.map((m, i) => ({ id: String(i), capability: m.weight, score: m.score }));
    const capped = capTopHalf(
      msgs.map((m) => m.score),
      msgs.map((m) => m.weight),
    );
    socialCapToTopHalf(resp);
    assert.deepEqual(
      capped,
      resp.map((r) => r.score),
    );
    const after = msgs.map((m, i) => ({ ...m, score: capped[i] }));
    const ref = socialConverge(resp);
    const passed = after.map((m) => gate(m.score, FIXED.theta, 0)).flatMap((g, i) => (g ? [String(i)] : []));
    assert.deepEqual(passed, ref.absorbed);
    const infl = normalisedAttention(after, FIXED.theta, 0);
    infl.forEach((x, i) => assert.equal(x, ref.influence.get(String(i)) ?? 0));
  }
});

test("propagation: 3 expected message-passing layers with n = 2 give the paper's V_3", () => {
  for (const delta of [0.3, 0.5, 0.7, 0.9]) {
    const { perHop, cumulative } = propagate({ n: FIXED.fanOut, delta, hops: FIXED.maxHop });
    assert.equal(perHop.length, 4);
    assert.ok(Math.abs(cumulative - cumulativeValue({ n: 2, delta }, 3)) < 1e-12);
  }
  const noisy = propagate({ n: 2, delta: 0.5, hops: 3 }, 1, { seed: 3 });
  assert.equal(noisy.perHop[0], 1);
  assert.ok(noisy.perHop.every((x) => Number.isInteger(x) && x >= 0));
  assert.throws(() => propagate({ n: 2, delta: 0, hops: 3 }), RangeError);
});

test("gate: sigmoid approaches the hard rule as tau shrinks; residual layer is the identity when nothing passes", () => {
  assert.equal(gate(0.6, 0.6, 0), 1);
  assert.equal(gate(0.59, 0.6, 0), 0);
  assert.ok(gate(0.65, 0.6, 1e-3) > 0.999 && gate(0.55, 0.6, 1e-3) < 0.001);
  assert.throws(() => gate(0.5, 0.6, -1), RangeError);
  const h = [1, 0];
  assert.deepEqual(residualLayer(h, [{ weight: 1, score: 0.2, vec: [0, 1] }], { theta: 0.6, alpha: 0.5, tau: 0 }), h);
  assert.deepEqual(residualLayer(h, [{ weight: 1, score: 0.8, vec: [0, 1] }], { theta: 0.6, alpha: 0.5, tau: 0 }), [0.5, 0.5]);
  assert.equal(cosine([1, 0], [0, 0]), 0);
});

test("dataset: public snapshot, no names or handles, and the rounds rebuild every stored version count", () => {
  const d = loadDataset();
  const raw = JSON.stringify(d);
  for (const k of ["author", "handle", "author_name", "name"]) assert.ok(!raw.includes(`"${k}":`), `dataset must not carry ${k}`);
  const tr = transitions(d);
  assert.equal(tr.length, d.versions.filter((v) => !isCopiedVersion(v)).length);
  assert.deepEqual(roundInvariant(d), []);
  assert.equal(rounds(d).flat().length, d.items.length);
  // Social stores score after its holds, so absorbed is exactly score >= theta.
  for (const it of d.items) assert.equal(it.absorbed, it.score >= FIXED.theta);
  const e = embedTransition(tr[0]);
  assert.ok(Math.abs(cosine(e.prev, e.prev) - 1) < 1e-12);
});

test("dataset: passes that cut no version and copied round-start versions keep the check true (2d)", () => {
  const item = (id: string, round: number, score: number, createdAt: string): DataItem => ({
    post: "p",
    postKind: "paper",
    id,
    kind: "comment",
    round,
    score,
    weight: 0.25,
    absorbed: score >= FIXED.theta,
    depth: 0,
    parentAbsorbed: false,
    chars: 100,
    slot: "c1",
    hop: 0,
    fidelity: 1,
    createdAt,
    stems: ["spark", id],
  });
  const d: Dataset = {
    source: "synthetic",
    note: "",
    posts: [{ post: "p", kind: "paper", idea0: ["spark"] }],
    items: [
      // The pass that cut version 1: three responses, two absorbed.
      item("a", 1, 0.8, "2026-12-20T10:00:00Z"),
      item("b", 1, 0.7, "2026-12-20T10:01:00Z"),
      item("c", 1, 0.4, "2026-12-20T10:02:00Z"),
      // A held pass after version 1 (no version cut): its items carry round 1 too.
      item("d", 1, 0.3, "2026-12-20T11:00:00Z"),
      item("e", 1, 0.65, "2026-12-20T11:01:00Z"),
      // A straggler written while version 1 was being cut, scored in the next pass.
      item("f", 1, 0.5, "2026-12-20T10:04:00Z"),
      // Round 2 opens with a copy of version 1 as version 2 (responses 0); a quiet pass scores under 2,
      // then the pass that cuts version 3.
      item("g", 2, 0.62, "2026-12-21T09:00:00Z"),
      item("h", 3, 0.9, "2026-12-21T10:00:00Z"),
      item("i", 3, 0.2, "2026-12-21T10:01:00Z"),
    ],
    versions: [
      { post: "p", version: 1, createdAt: "2026-12-20T10:05:00Z", idea: ["spark", "a"], responses: 3, absorbed: 2, change: 0.2, fit: 0.9 },
      { post: "p", version: 2, createdAt: "2026-12-21T08:00:00Z", idea: ["spark", "a"], responses: 0, absorbed: 0, change: 0, fit: null },
      {
        post: "p",
        version: 3,
        createdAt: "2026-12-21T10:05:00Z",
        idea: ["spark", "a", "h"],
        responses: 2,
        absorbed: 1,
        change: 0.2,
        fit: 0.9,
      },
    ],
  };
  const tr = transitions(d);
  assert.deepEqual(
    tr.map((t) => t.version),
    [1, 3],
    "the copied version is no transition",
  );
  assert.deepEqual(tr[1].prev, ["spark", "a"], "the copied version is the next version's starting point");
  // Exact equality no longer holds (the straggler and the held pass's absorbed reply share round 1) ...
  assert.ok(tr[0].items.length > 3);
  // ... but the check does: at least the cutting pass's items, and nothing lost.
  assert.deepEqual(roundInvariant(d), []);
  assert.equal(rounds(d).flat().length, d.items.length);
  // A version with fewer rebuilt items than it counted is still caught.
  const lost = { ...d, items: d.items.filter((it) => !["a", "b", "c", "e", "f"].includes(it.id)) };
  assert.deepEqual(roundInvariant(lost), ["p v1: 0 items < 3 responses", "p v1: 0 absorbed < 2"]);
});

test("trainer: gradient descent recovers alpha from synthetic transitions", () => {
  const data = Array.from({ length: 12 }, (_, s) => {
    const { idea, msgs } = randomRound(500 + s, 6, 8);
    return { prev: idea, msgs, next: residualLayer(idea, msgs, { theta: 0.6, alpha: 0.3, tau: 0 }) };
  });
  const fit = fitMovement(data, 0, 300, 0.6);
  assert.ok(Math.abs(fit.alpha - 0.3) < 0.02, `alpha ${fit.alpha}`);
  assert.ok(movementScore(data, fit) > 0.999);
  const items = [0.2, 0.4, 0.55, 0.6, 0.7, 0.9].map((score) => ({ score, absorbed: score >= 0.6 }));
  const g = fitGate(items as never, 300);
  assert.ok(g.theta > 0.55 && g.theta <= 0.6, `theta ${g.theta}`);
});

test("metrics: accuracy, clipped log-loss and AUC", () => {
  const m = metrics([1, 0, 0.7, 0.2], [true, false, true, false]);
  assert.equal(m.accuracy, 1);
  assert.equal(m.auc, 1);
  assert.ok(m.logLoss > 0 && m.logLoss < 0.2);
  assert.equal(auc([0.5, 0.5], [true, false]), 0.5);
  assert.ok(Number.isNaN(auc([0.5], [true])));
});

test("claims: Pareto degrees, tree threshold at 1/E[d], and the Spark verdict is deterministic", () => {
  const u = mulberry32(5);
  const deg = Array.from({ length: 5000 }, () => paretoDegree(u, { gamma: 2.5, dMin: 1, dMax: 70 }));
  const mom = degreeMoments(deg);
  assert.ok(mom.excess > mom.mean && mom.deltaGraph < mom.deltaTree);
  assert.equal(treeSurvival({ gamma: 2.5, dMin: 1, dMax: 70, delta: 0.5 * mom.deltaTree, runs: 100, hops: 40, big: 500, seed: 2 }), 0);
  const a = sparkSupercriticality({ N: 4000, runs: 60, seed: 3 });
  const b = sparkSupercriticality({ N: 4000, runs: 60, seed: 3 });
  assert.deepEqual(a, b);
  assert.ok(["supported only in a corrected form", "not supported"].includes(a.verdict));
  assert.equal(proofLambdaDelta().verdict, "not testable here");
});
