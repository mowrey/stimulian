#!/usr/bin/env node
// Scheduled freshness check for data/ofac-sdn-digital-currency-addresses.json.
// Exits 1 when cosign-check would refuse within 7 days, or when the address
// count looks wrong. Run weekly by .github/workflows/sdn-freshness.yml.
//
//   node scripts/check-sdn-freshness.ts                    # the bundled list, today
//   node scripts/check-sdn-freshness.ts --file list.json --now 2026-12-15
import { appendFileSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { sdnFreshness } from "../src/compliance/freshness.ts";
import { BUNDLED_SDN_LIST, parseSdnList } from "../src/compliance/screening.ts";

const { values } = parseArgs({ options: { file: { type: "string" }, now: { type: "string" } } });

const nowMs = values.now ? Date.parse(values.now) : Date.now();
if (Number.isNaN(nowMs)) {
  console.error(`cannot parse --now "${values.now}"`);
  process.exit(2);
}
const list = parseSdnList(readFileSync(values.file ?? BUNDLED_SDN_LIST, "utf8"));
const f = sdnFreshness(list, nowMs);

console.log(JSON.stringify(f, null, 2));
const summary = [
  `### OFAC SDN address list: ${f.ok ? "OK" : "needs attention"}`,
  "",
  `- Published ${f.publishDate} (${f.ageDays} days old); cosign-check refuses from ${f.refusedFrom} (${f.daysUntilRefused} days)`,
  `- ${f.addressCount} addresses from ${f.sdnEntryCount} SDN entries`,
  ...f.problems.map((p) => `- **${p}**`),
  ...(f.ok
    ? []
    : ["", "Refresh: `npm run sdn:update`, review `git diff --stat data/`, run `npm test`, open a PR (docs/sanctions-screening.md)."]),
].join("\n");
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + "\n");
if (!f.ok) {
  for (const p of f.problems) console.error(`::error title=OFAC SDN list::${p}`);
  process.exit(1);
}
