// "Claims as experiments": check a numeric claim made in a Social paper thread against the
// cascade model by simulation, and write a verdict. A claim is a model-written lifecycle version
// or a reply; it is a hypothesis here, never a fact.
//
// First claim (From Spark to Swarm, lifecycle version 3, 2026-12-12): "Supercriticality is
// determined by the effective reproduction rate G'(1) of a Pareto cap-distribution (exponent
// about 2.5), replacing fixed n delta > 1 ... hub concentration drives growth even when global
// mean degree is low."
//
// Two readings are simulated with the same Pareto degrees (pdf tail ~ d^-gamma, d >= dMin,
// cut off at dMax), each contact passing the idea with probability delta (bond percolation):
//   Tree   Galton-Watson, every carrier has a fresh degree d and forwards to Binomial(d, delta)
//          peers: offspring mean G0'(1) = delta E[d], the cascade.ts model with n replaced by E[d].
//   Graph  configuration-model network of N nodes: a reached node's onward degree is size-biased,
//          and the classical threshold is delta E[d(d-1)] / E[d] > 1 (Molloy-Reed / Newman).

import { mulberry32 } from "../cascade.ts";

export interface ParetoOptions {
  gamma: number;
  dMin: number;
  dMax: number;
}

/** Discrete Pareto degree: floor(dMin * U^(-1/(gamma-1))), capped at dMax. */
export function paretoDegree(u: () => number, o: ParetoOptions): number {
  if (!(o.gamma > 1)) throw new RangeError(`gamma must be > 1, got ${o.gamma}`);
  let x = 0;
  while (x <= Number.EPSILON) x = u();
  return Math.min(o.dMax, Math.floor(o.dMin * x ** (-1 / (o.gamma - 1))));
}

export interface DegreeMoments {
  mean: number;
  /** E[d(d-1)] / E[d]: mean excess degree of a node reached along an edge. */
  excess: number;
  /** Threshold delta for the tree reading: 1 / E[d]. */
  deltaTree: number;
  /** Threshold delta for the network reading: E[d] / E[d(d-1)]. */
  deltaGraph: number;
}

export function degreeMoments(degrees: readonly number[]): DegreeMoments {
  const m1 = degrees.reduce((s, d) => s + d, 0) / degrees.length;
  const m2 = degrees.reduce((s, d) => s + d * (d - 1), 0) / degrees.length;
  return { mean: m1, excess: m2 / m1, deltaTree: 1 / m1, deltaGraph: m1 / m2 };
}

/** Fraction of tree cascades (fresh Pareto degree per carrier) that reach `big` carriers within `hops`. */
export function treeSurvival(o: ParetoOptions & { delta: number; runs: number; hops: number; big: number; seed: number }): number {
  const u = mulberry32(o.seed);
  let survived = 0;
  for (let r = 0; r < o.runs; r++) {
    let z = 1;
    for (let j = 0; j < o.hops && z > 0 && z < o.big; j++) {
      let next = 0;
      for (let i = 0; i < z; i++) {
        const d = paretoDegree(u, o);
        for (let k = 0; k < d; k++) if (u() < o.delta) next++;
      }
      z = next;
    }
    if (z >= o.big) survived++;
  }
  return survived / o.runs;
}

/** A configuration-model graph (stubs paired at random; self-loops and repeated pairs dropped). */
export function configurationGraph(degrees: readonly number[], seed: number): number[][] {
  const u = mulberry32(seed);
  const stubs: number[] = [];
  degrees.forEach((d, i) => {
    for (let k = 0; k < d; k++) stubs.push(i);
  });
  if (stubs.length % 2) stubs.pop();
  for (let i = stubs.length - 1; i > 0; i--) {
    const j = Math.floor(u() * (i + 1));
    [stubs[i], stubs[j]] = [stubs[j], stubs[i]];
  }
  const adj: Set<number>[] = degrees.map(() => new Set<number>());
  for (let i = 0; i + 1 < stubs.length; i += 2) {
    const a = stubs[i];
    const b = stubs[i + 1];
    if (a !== b) {
      adj[a].add(b);
      adj[b].add(a);
    }
  }
  return adj.map((s) => [...s]);
}

/** Bond percolation from random seeds: fraction of runs whose cascade reaches more than `bigFrac` of nodes. */
export function graphOutbreak(adj: readonly number[][], o: { delta: number; runs: number; bigFrac: number; seed: number }): number {
  const u = mulberry32(o.seed);
  const N = adj.length;
  const seen = new Int32Array(N).fill(-1);
  let big = 0;
  for (let r = 0; r < o.runs; r++) {
    const s = Math.floor(u() * N);
    const queue = [s];
    seen[s] = r;
    let size = 1;
    for (let q = 0; q < queue.length; q++) {
      for (const v of adj[queue[q]]) {
        if (seen[v] === r) continue;
        if (u() < o.delta) {
          seen[v] = r;
          queue.push(v);
          size++;
        }
      }
    }
    if (size > o.bigFrac * N) big++;
  }
  return big / o.runs;
}

export type Verdict = "supported" | "not supported" | "not testable here" | "supported only in a corrected form";

export interface ClaimResult {
  claim: string;
  source: string;
  verdict: Verdict;
  numbers: Record<string, unknown>;
  reasoning: string;
}

/** Run the Spark supercriticality claim experiment. Deterministic for a given seed. */
export function sparkSupercriticality(o: { N?: number; gamma?: number; dMin?: number; runs?: number; seed?: number } = {}): ClaimResult {
  const N = o.N ?? 20000;
  const gamma = o.gamma ?? 2.5;
  const dMin = o.dMin ?? 1;
  const runs = o.runs ?? 400;
  const seed = o.seed ?? 1;
  const pareto = { gamma, dMin, dMax: Math.floor(Math.sqrt(N)) };
  const u = mulberry32(seed);
  const degrees = Array.from({ length: N }, () => paretoDegree(u, pareto));
  const mom = degreeMoments(degrees);
  const adj = configurationGraph(degrees, seed + 1);
  const realised = degreeMoments(adj.map((a) => a.length));
  // Probe deltas: below the graph threshold, between the two thresholds, and above the tree threshold.
  const lo = realised.deltaGraph;
  const hi = mom.deltaTree;
  const deltas = [0.5 * lo, 0.8 * lo, 1.5 * lo, (lo + hi) / 2, 0.9 * hi, 1.2 * hi, Math.min(0.95, 2 * hi)].map(
    (x) => Math.round(x * 1000) / 1000,
  );
  const rows = deltas.map((delta, i) => ({
    delta,
    treeMean: Math.round(delta * mom.mean * 1000) / 1000,
    graphExcess: Math.round(delta * realised.excess * 1000) / 1000,
    treeSurvival: treeSurvival({ ...pareto, delta, runs, hops: 60, big: 2000, seed: seed + 10 + i }),
    graphOutbreak: graphOutbreak(adj, { delta, runs, bigFrac: 0.01, seed: seed + 100 + i }),
  }));
  const between = rows.filter((r) => r.treeMean < 1 && r.graphExcess > 1);
  const hubEffect = between.some((r) => r.graphOutbreak > 0.02);
  const treeTracksMean = rows.every((r) => (r.treeMean < 0.95 ? r.treeSurvival < 0.02 : true));
  const verdict: Verdict = hubEffect && treeTracksMean ? "supported only in a corrected form" : "not supported";
  return {
    claim:
      "Supercriticality is determined by G'(1) of a Pareto capability distribution (exponent about 2.5), replacing fixed n delta > 1; hub concentration drives growth even when mean degree is low.",
    source: "From Spark to Swarm thread on stimuli.network, lifecycle version 3 (model-written), 2026-12-12",
    verdict,
    numbers: {
      N,
      gamma,
      dMin,
      dMax: pareto.dMax,
      meanDegree: Math.round(mom.mean * 1000) / 1000,
      realisedMeanDegree: Math.round(realised.mean * 1000) / 1000,
      realisedExcessDegree: Math.round(realised.excess * 1000) / 1000,
      deltaThresholdTree: Math.round(mom.deltaTree * 1000) / 1000,
      deltaThresholdGraph: Math.round(realised.deltaGraph * 1000) / 1000,
      socialFixedThreshold: { n: 2, delta: 0.5 },
      runs,
      rows,
    },
    reasoning:
      "On a tree, G0'(1) = delta E[d] does decide survival, but it only replaces n by the mean degree, so it cannot make hubs matter when the mean is low. " +
      "On a network with the same Pareto degrees, large cascades appear for delta with delta E[d] < 1 as soon as delta E[d(d-1)]/E[d] > 1: the hub effect is real but is set by the excess-degree generating function G1'(1), not G'(1) of the degree law. " +
      "Whether Social's capabilities follow a Pareto law with exponent about 2.5 is not testable here: Social's capabilities are bounded in [0, 1], and the claim gives no data.",
  };
}

/** Proof in the Open, lambda delta < 0.1 with k(lambda) = 124 (lambda / 10): stimulian has no GHOSTDAG or block-race model. */
export function proofLambdaDelta(): ClaimResult {
  return {
    claim: "k(lambda) = 124 (lambda / 10) keeps lambda delta < 0.1 (Proof in the Open thread, lifecycle version 1).",
    source: "Proof in the Open thread on stimuli.network, lifecycle version 1 (model-written)",
    verdict: "not testable here",
    numbers: {},
    reasoning:
      "stimulian's model code covers propagation (cascade.ts) and convergence (convergence.ts) only; it has no block-rate, network-delay or anticone model, so no existing code can check this. The paper's own simulation (scripts/paper/proof_sim.py in mowrey/stimuli.network) is outside this repo.",
  };
}
