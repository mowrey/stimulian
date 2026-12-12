// A tiny graph-attention / message-passing reading of the spark-expansion-
// convergence-propagation cycle.
//
// Source: A. Mowrey, "From Spark to Swarm" (Stimuli.Network working paper,
// November 2026), and Social's engine (mowrey/stimuli.network,
// server/src/socialCycle.ts and social.ts). The mapping below is our framing,
// not a claim made by the paper:
//
//   validation gate v_i >= theta          ->  attention gate g_i = 1[v_i >= theta], or a
//                                             sigmoid((v_i - theta) / tau) when tau > 0 (learnable theta)
//   capability-weighted convergence (2)   ->  attention-weighted aggregation with a residual:
//                                             a_i = w_i v_i g_i, h' = h + alpha * sum_i a_i m_i (paper form)
//                                             or h' = (1 - alpha) h + alpha * sum_i (a_i / sum_j a_j) m_i
//                                             (convex form, Social's per-response "influence")
//   propagation to n peers, fidelity delta,
//   up to 3 hops                          ->  3 message-passing layers, each multiplying the
//                                             carried value by n * delta in expectation
//
// With tau = 0, theta = 0.6 and alpha = 0.5 the paper-form layer is exactly
// convergeStep (../convergence.ts), and the gate, cap and convex weights are
// exactly Social's capToTopHalf / converge (test/spark-gnn.test.ts checks both).
// Plain TypeScript math, CPU only, no dependencies.

import { mulberry32 } from "../cascade.ts";

export type Vec = readonly number[];

/** Social's fixed rules (server/src/socialCycle.ts). */
export const FIXED = Object.freeze({ theta: 0.6, alpha: 0.5, fanOut: 2, maxHop: 3, capHold: 0.05 });

export interface Message {
  /** Capability weight w_i = c_i / sum_j c_j, or the raw capability (weights are renormalised when asked). */
  weight: number;
  /** Validation score v_i in [0, 1]. */
  score: number;
  /** The message vector m_i (the response's representation). */
  vec: Vec;
}

export interface LayerParams {
  theta: number;
  alpha: number;
  /** Gate temperature. 0 is the hard rule v >= theta; > 0 is a sigmoid with learnable theta. */
  tau: number;
}

export function sigmoid(x: number): number {
  if (x >= 0) return 1 / (1 + Math.exp(-x));
  const e = Math.exp(x);
  return e / (1 + e);
}

/** The validation gate g(v) = 1[v >= theta] at tau = 0, sigmoid((v - theta) / tau) otherwise. */
export function gate(score: number, theta: number, tau: number): number {
  if (!(tau >= 0)) throw new RangeError(`tau must be >= 0, got ${tau}`);
  if (tau === 0) return score >= theta ? 1 : 0;
  return sigmoid((score - theta) / tau);
}

/**
 * Social's selectivity rule, restated: at most ceil(N / 2) of a round can pass, highest score
 * first (ties to the larger weight); the rest are held at min(v, theta - 0.05). Returns new scores.
 */
export function capTopHalf(scores: readonly number[], weights: readonly number[], theta: number = FIXED.theta): number[] {
  if (scores.length !== weights.length) throw new RangeError("scores and weights must have the same length");
  const limit = Math.ceil(scores.length / 2);
  const passing = scores
    .map((s, i) => ({ s, w: weights[i], i }))
    .filter((r) => r.s >= theta)
    .sort((a, b) => b.s - a.s || b.w - a.w);
  const out = [...scores];
  for (const r of passing.slice(limit)) out[r.i] = Math.min(out[r.i], theta - FIXED.capHold);
  return out;
}

/** Attention logits before normalisation: a_i = w_i v_i g(v_i). Weights are normalised to sum 1 first. */
export function attention(msgs: readonly Message[], theta: number, tau: number): number[] {
  const total = msgs.reduce((s, m) => s + Math.max(m.weight, 0), 0);
  return msgs.map((m) => (total > 0 ? Math.max(m.weight, 0) / total : 0) * m.score * gate(m.score, theta, tau));
}

/** Convex attention a_i / sum_j a_j (Social's "influence"); all zero when nothing passes. */
export function normalisedAttention(msgs: readonly Message[], theta: number, tau: number): number[] {
  const a = attention(msgs, theta, tau);
  const s = a.reduce((x, y) => x + y, 0);
  return a.map((x) => (s > 0 ? x / s : 0));
}

function checkDims(h: Vec, msgs: readonly Message[]): void {
  for (const [i, m] of msgs.entries())
    if (m.vec.length !== h.length) throw new RangeError(`message ${i} has dimension ${m.vec.length}, expected ${h.length}`);
}

/** Paper form of eq. (2): h' = h + alpha * sum_i a_i m_i. */
export function convergeLayer(h: Vec, msgs: readonly Message[], p: LayerParams): number[] {
  checkDims(h, msgs);
  const a = attention(msgs, p.theta, p.tau);
  // Same order of operations as convergeStep, so the fixed-rule case is bit-for-bit identical.
  const update = new Array<number>(h.length).fill(0);
  a.forEach((ai, i) => {
    if (ai === 0) return;
    for (let k = 0; k < update.length; k++) update[k] += p.alpha * ai * msgs[i].vec[k];
  });
  return h.map((x, k) => x + update[k]);
}

/** Convex residual form: h' = (1 - alpha) h + alpha * sum_i (a_i / sum_j a_j) m_i; h' = h when nothing passes. */
export function residualLayer(h: Vec, msgs: readonly Message[], p: LayerParams): number[] {
  checkDims(h, msgs);
  const a = normalisedAttention(msgs, p.theta, p.tau);
  if (!a.some((x) => x > 0)) return [...h];
  const out = h.map((x) => (1 - p.alpha) * x);
  a.forEach((ai, i) => {
    for (let k = 0; k < out.length; k++) out[k] += p.alpha * ai * msgs[i].vec[k];
  });
  return out;
}

export interface PropagationParams {
  /** Fan-out n per hop (Social: 2). */
  n: number;
  /** Per-hop fidelity delta in (0, 1]. */
  delta: number;
  /** Message-passing layers (hops). Social: 3. */
  hops: number;
}

/**
 * Propagation as `hops` message-passing layers. Expected mode: layer j carries vBar (n delta)^j,
 * so the cumulative value is the paper's V_k (cascade.ts cumulativeValue). Noisy mode: each carrier
 * forwards to each of n peers with probability delta (the Galton-Watson reading).
 */
export function propagate(p: PropagationParams, vBar = 1, noise?: { seed: number }): { perHop: number[]; cumulative: number } {
  if (!Number.isInteger(p.n) || p.n < 1) throw new RangeError(`n must be a positive integer, got ${p.n}`);
  if (!(p.delta > 0 && p.delta <= 1)) throw new RangeError(`delta must be in (0, 1], got ${p.delta}`);
  if (!Number.isInteger(p.hops) || p.hops < 0) throw new RangeError(`hops must be a non-negative integer, got ${p.hops}`);
  const perHop = [vBar];
  if (!noise) {
    for (let j = 1; j <= p.hops; j++) perHop.push(perHop[j - 1] * p.n * p.delta);
  } else {
    const u = mulberry32(noise.seed);
    let z = 1;
    for (let j = 1; j <= p.hops; j++) {
      let next = 0;
      for (let i = 0; i < z * p.n; i++) if (u() < p.delta) next++;
      z = next;
      perHop.push(vBar * z);
    }
  }
  return { perHop, cumulative: perHop.reduce((s, x) => s + x, 0) };
}

/** Cosine similarity (0 when either vector is zero). */
export function cosine(a: Vec, b: Vec): number {
  let ab = 0;
  let aa = 0;
  let bb = 0;
  for (let k = 0; k < a.length; k++) {
    ab += a[k] * b[k];
    aa += a[k] * a[k];
    bb += b[k] * b[k];
  }
  return aa > 0 && bb > 0 ? ab / Math.sqrt(aa * bb) : 0;
}
