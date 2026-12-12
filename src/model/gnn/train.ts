// Trainer and metrics for the Spark GNN prototype: gradient descent on a handful of scalars
// (theta, alpha, a gate temperature, or a small logistic head), with numeric or analytic
// gradients. Deterministic: every random draw comes from a seeded mulberry32.

import { mulberry32 } from "../cascade.ts";
import { cosine, FIXED, gate, residualLayer, sigmoid, type Message } from "./model.ts";
import type { DataItem } from "./data.ts";

export interface EmbeddedTransition {
  prev: number[];
  next: number[];
  msgs: Message[];
}

const logit = (p: number) => Math.log(p / (1 - p));

/** Adam on an unconstrained vector with central-difference gradients. */
export function minimise(f: (x: number[]) => number, x0: number[], opts: { steps?: number; lr?: number; h?: number } = {}): number[] {
  const steps = opts.steps ?? 300;
  const lr = opts.lr ?? 0.05;
  const h = opts.h ?? 1e-4;
  const x = [...x0];
  const m = x.map(() => 0);
  const v = x.map(() => 0);
  for (let t = 1; t <= steps; t++) {
    const g = x.map((_, i) => {
      const a = [...x];
      const b = [...x];
      a[i] += h;
      b[i] -= h;
      return (f(a) - f(b)) / (2 * h);
    });
    for (let i = 0; i < x.length; i++) {
      m[i] = 0.9 * m[i] + 0.1 * g[i];
      v[i] = 0.999 * v[i] + 0.001 * g[i] * g[i];
      const mh = m[i] / (1 - 0.9 ** t);
      const vh = v[i] / (1 - 0.999 ** t);
      x[i] -= (lr * mh) / (Math.sqrt(vh) + 1e-8);
    }
  }
  return x;
}

// --- Version movement: does I_{v} sit where the residual layer puts it? -------------------

export interface MovementParams {
  theta: number;
  alpha: number;
  tau: number;
}

/** Mean cosine between the layer's prediction and the actual next version's bag of stems. */
export function movementScore(data: readonly EmbeddedTransition[], p: MovementParams): number {
  if (!data.length) return NaN;
  return data.reduce((s, t) => s + cosine(residualLayer(t.prev, t.msgs, p), t.next), 0) / data.length;
}

/**
 * Learn theta and alpha (tau fixed for a smooth gate) by gradient descent from Social's fixed
 * values. Pass `theta` to hold the gate fixed and learn alpha alone.
 */
export function fitMovement(data: readonly EmbeddedTransition[], tau = 0.02, steps = 300, theta?: number): MovementParams {
  if (theta !== undefined) {
    const x = minimise((x) => -movementScore(data, { theta, alpha: sigmoid(x[0]), tau }), [logit(FIXED.alpha)], { steps });
    return { theta, alpha: sigmoid(x[0]), tau };
  }
  const toP = (x: number[]): MovementParams => ({ theta: sigmoid(x[0]), alpha: sigmoid(x[1]), tau });
  const x = minimise((x) => -movementScore(data, toP(x)), [logit(FIXED.theta), logit(FIXED.alpha)], { steps });
  return toP(x);
}

// --- Absorption: is each reply absorbed? -----------------------------------------------------

export interface Metrics {
  n: number;
  positives: number;
  accuracy: number;
  logLoss: number;
  auc: number;
}

/** Probabilities are clipped to [eps, 1 - eps] for log-loss, so a hard 0/1 rule is scored too. */
export function metrics(p: readonly number[], y: readonly boolean[], eps = 0.01): Metrics {
  const n = y.length;
  let correct = 0;
  let ll = 0;
  for (let i = 0; i < n; i++) {
    const q = Math.min(1 - eps, Math.max(eps, p[i]));
    if (p[i] >= 0.5 === y[i]) correct++;
    ll -= y[i] ? Math.log(q) : Math.log(1 - q);
  }
  return { n, positives: y.filter(Boolean).length, accuracy: correct / n, logLoss: ll / n, auc: auc(p, y) };
}

/** Area under the ROC curve (Mann-Whitney, ties count half). NaN when one class is missing. */
export function auc(p: readonly number[], y: readonly boolean[]): number {
  const pos = p.filter((_, i) => y[i]);
  const neg = p.filter((_, i) => !y[i]);
  if (!pos.length || !neg.length) return NaN;
  let s = 0;
  for (const a of pos) for (const b of neg) s += a > b ? 1 : a === b ? 0.5 : 0;
  return s / (pos.length * neg.length);
}

/** Learned gate p = sigmoid((v - theta) / tau); returns theta and tau. */
export function fitGate(items: readonly DataItem[], steps = 400): { theta: number; tau: number } {
  const toP = (x: number[]) => ({ theta: sigmoid(x[0]), tau: Math.exp(x[1]) });
  const loss = (x: number[]) => {
    const { theta, tau } = toP(x);
    return metrics(
      items.map((it) => gate(it.score, theta, tau)),
      items.map((it) => it.absorbed),
      1e-6,
    ).logLoss;
  };
  return toP(minimise(loss, [logit(FIXED.theta), Math.log(0.05)], { steps }));
}

/** Structural features only (no score): what the graph alone says about absorption. */
export function structuralFeatures(it: DataItem, roundSize: number): number[] {
  return [
    1,
    it.weight * roundSize,
    it.depth > 0 ? 1 : 0,
    it.parentAbsorbed ? 1 : 0,
    Math.log1p(it.chars) / 6,
    it.kind === "relay" ? 1 : 0,
    it.round,
  ];
}

/** Logistic regression by gradient descent (analytic gradient, small L2). */
export function fitLogistic(X: readonly number[][], y: readonly boolean[], steps = 3000, lr = 0.1, l2 = 1e-3): number[] {
  const d = X[0].length;
  const w = new Array<number>(d).fill(0);
  for (let t = 0; t < steps; t++) {
    const g = new Array<number>(d).fill(0);
    X.forEach((x, i) => {
      const p = sigmoid(x.reduce((s, xi, k) => s + xi * w[k], 0));
      const e = p - (y[i] ? 1 : 0);
      for (let k = 0; k < d; k++) g[k] += (e * x[k]) / X.length;
    });
    for (let k = 0; k < d; k++) w[k] -= lr * (g[k] + (k ? l2 * w[k] : 0));
  }
  return w;
}

export function predictLogistic(w: readonly number[], X: readonly number[][]): number[] {
  return X.map((x) => sigmoid(x.reduce((s, xi, k) => s + xi * w[k], 0)));
}

/** Percentile interval of a statistic over a cluster bootstrap (resampling posts with replacement). */
export function clusterBootstrap<T>(clusters: readonly T[][], stat: (sample: T[]) => number, reps: number, seed = 1): number[] {
  const u = mulberry32(seed);
  const out: number[] = [];
  for (let r = 0; r < reps; r++) {
    const sample: T[] = [];
    for (let i = 0; i < clusters.length; i++) sample.push(...clusters[Math.floor(u() * clusters.length)]);
    const s = stat(sample);
    if (Number.isFinite(s)) out.push(s);
  }
  return out.sort((a, b) => a - b);
}

export function quantile(sorted: readonly number[], q: number): number {
  if (!sorted.length) return NaN;
  const i = Math.min(sorted.length - 1, Math.max(0, Math.round(q * (sorted.length - 1))));
  return sorted[i];
}
