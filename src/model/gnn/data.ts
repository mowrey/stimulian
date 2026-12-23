// The Social dataset (data/spark-gnn-dataset.json) and the graph each lifecycle round makes.
//
// The snapshot is public data from https://stimuli.network/api/social/posts/<id>, research paper
// threads only (Social's community posts were removed on 2026-12-12 and are not here). Text is
// reduced to Social's own content-word stems (socialCycle.ts contentWords), and no author
// names or handles are kept. `score` is the value convergence used, after Social's novelty,
// redundancy and top-half holds; the judge's raw score and which rule held a reply (migration
// 016) are not in the public API or the nightly archive, so they are not here.

import { readFileSync } from "node:fs";
import type { Message, Vec } from "./model.ts";

export interface DataPost {
  post: string;
  kind: string;
  /** Stems of I_0 (the post's solution or the paper's claim). */
  idea0: string[];
}

export interface DataItem {
  post: string;
  postKind: string;
  id: string;
  kind: "comment" | "relay";
  /** Lifecycle version the round wrote (Social stores `round = version`). */
  round: number;
  score: number;
  weight: number;
  absorbed: boolean;
  /** Reply depth (0 = top level). */
  depth: number;
  parentAbsorbed: boolean;
  chars: number;
  /** Cast slot (c1..c7) for a reply, null for a relay. */
  slot: string | null;
  hop: number;
  fidelity: number;
  createdAt: string;
  stems: string[];
}

export interface DataVersion {
  post: string;
  version: number;
  createdAt: string;
  idea: string[];
  responses: number | null;
  absorbed: number | null;
  change: number | null;
  fit: number | null;
}

export interface Dataset {
  source: string;
  note: string;
  posts: DataPost[];
  items: DataItem[];
  versions: DataVersion[];
}

export const DATASET_PATH = new URL("../../../data/spark-gnn-dataset.json", import.meta.url);

export function loadDataset(path: URL | string = DATASET_PATH): Dataset {
  return JSON.parse(readFileSync(path, "utf8")) as Dataset;
}

/** One version transition I_{v-1} -> I_v with the round's responses as messages. */
export interface Transition {
  post: string;
  version: number;
  prev: string[];
  next: string[];
  items: DataItem[];
}

/**
 * A version a scoring pass did not write: each round post after a thread's first opens by copying the
 * thread's latest version with `responses` 0 (Social's openRound), and a reground or tightened version is
 * written the same way. It is the starting point of the next transition, never a transition itself.
 */
export function isCopiedVersion(v: DataVersion): boolean {
  return v.responses === 0;
}

/**
 * Rebuild each round that wrote a version: the post's scored items with round = v that were
 * absorbed or created no later than version v. Copied versions (isCopiedVersion) wrote nothing and
 * are skipped, but stay the `prev` of the next version.
 *
 * Social stores `round = version` for every scored item, and a pass that cuts no version (held,
 * quiet, refused by the grounding rules, or settled) writes the current version's number too, so a
 * version's own pass is not the only one with its round number (since about 2026-12-18). A version's
 * `responses` and `absorbed` count only the pass that cut it, so the rebuilt round holds at least
 * that many items (roundInvariant). On the 2026-12-12 snapshot the counts match exactly.
 */
export function transitions(d: Dataset): Transition[] {
  const posts = new Map(d.posts.map((p) => [p.post, p]));
  const out: Transition[] = [];
  const byPost = new Map<string, DataVersion[]>();
  for (const v of d.versions) byPost.set(v.post, [...(byPost.get(v.post) ?? []), v]);
  for (const [post, vs] of byPost) {
    vs.sort((a, b) => a.version - b.version);
    vs.forEach((v, i) => {
      if (isCopiedVersion(v)) return;
      const prev = i === 0 ? (posts.get(post)?.idea0 ?? []) : vs[i - 1].idea;
      const items = d.items.filter(
        (it) => it.post === post && it.round === v.version && (it.absorbed || Date.parse(it.createdAt) <= Date.parse(v.createdAt)),
      );
      out.push({ post, version: v.version, prev, next: v.idea, items });
    });
  }
  return out.sort((a, b) => a.post.localeCompare(b.post) || a.version - b.version);
}

/**
 * The dataset check the nightly rebuild must pass: every version a scoring pass wrote has a rebuilt
 * round with at least its stored `responses` items and `absorbed` absorbed items (passes that cut no
 * version add items with the same round number, never remove any), and every copied version is
 * skipped. Returns one line per violation; empty when the dataset is consistent.
 */
export function roundInvariant(d: Dataset): string[] {
  const out: string[] = [];
  const tr = new Map(transitions(d).map((t) => [`${t.post}/${t.version}`, t]));
  for (const v of d.versions) {
    const t = tr.get(`${v.post}/${v.version}`);
    if (isCopiedVersion(v)) {
      if (t) out.push(`${v.post} v${v.version}: a copied version must not be a transition`);
      continue;
    }
    if (!t) {
      out.push(`${v.post} v${v.version}: no transition`);
      continue;
    }
    if (v.responses != null && t.items.length < v.responses)
      out.push(`${v.post} v${v.version}: ${t.items.length} items < ${v.responses} responses`);
    const absorbed = t.items.filter((it) => it.absorbed).length;
    if (v.absorbed != null && absorbed < v.absorbed) out.push(`${v.post} v${v.version}: ${absorbed} absorbed < ${v.absorbed}`);
  }
  return out;
}

/** Every scoring round (including rounds that wrote no version), for the absorption task and the cap rule. */
export function rounds(d: Dataset): DataItem[][] {
  const tr = transitions(d);
  const inTransition = new Set(tr.flatMap((t) => t.items.map((it) => `${it.post}/${it.id}`)));
  const groups: DataItem[][] = tr.map((t) => t.items);
  const rest = new Map<string, DataItem[]>();
  for (const it of d.items) {
    if (inTransition.has(`${it.post}/${it.id}`)) continue;
    const k = `${it.post}/${it.round}`;
    rest.set(k, [...(rest.get(k) ?? []), it]);
  }
  return [...groups, ...rest.values()];
}

/** Binary bag-of-stems vectors over the transition's own vocabulary, each scaled to unit length. */
export function embedTransition(t: Transition): { prev: number[]; next: number[]; msgs: Message[] } {
  const vocab = new Map<string, number>();
  const add = (ws: string[]) => ws.forEach((w) => vocab.has(w) || vocab.set(w, vocab.size));
  add(t.prev);
  add(t.next);
  t.items.forEach((it) => add(it.stems));
  const vec = (ws: string[]): number[] => {
    const v = new Array<number>(vocab.size).fill(0);
    const s = new Set(ws);
    const scale = s.size ? 1 / Math.sqrt(s.size) : 0;
    for (const w of s) v[vocab.get(w)!] = scale;
    return v;
  };
  return {
    prev: vec(t.prev),
    next: vec(t.next),
    msgs: t.items.map((it) => ({ weight: it.weight, score: it.score, vec: vec(it.stems) as Vec })),
  };
}
