#!/usr/bin/env node
// Claims as experiments: check numeric claims from the Social paper threads by simulation.
// See docs/design/spark-gnn.md and src/model/gnn/claims.ts.
//
//   node scripts/spark-claims.ts [--runs 400] [--out claims.json]
import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { proofLambdaDelta, sparkSupercriticality } from "../src/model/gnn/claims.ts";

const { values } = parseArgs({ options: { runs: { type: "string" }, out: { type: "string" } } });
const results = [sparkSupercriticality({ runs: Number(values.runs ?? 400) }), proofLambdaDelta()];
const json = JSON.stringify(results, null, 2);
console.log(json);
if (values.out) writeFileSync(values.out, json + "\n");
