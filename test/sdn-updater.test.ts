// Tests for scripts/update-ofac-sdn.ts (XML extraction against a small fixture,
// run offline with --file) and the scheduled freshness check. No network.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { EXPIRY_WARNING_DAYS, MIN_ADDRESS_COUNT, sdnFreshness } from "../src/compliance/freshness.ts";
import { BUNDLED_SDN_LIST, MAX_LIST_AGE_DAYS, parseDenylist, parseSdnList, screenAddresses } from "../src/compliance/screening.ts";
import { extractDigitalCurrencyAddresses, type SdnAddressList } from "../src/compliance/sdn.ts";

const FIXTURE = fileURLToPath(new URL("./fixtures/sdn-sample.xml", import.meta.url));
const UPDATE = fileURLToPath(new URL("../scripts/update-ofac-sdn.ts", import.meta.url));
const CHECK = fileURLToPath(new URL("../scripts/check-sdn-freshness.ts", import.meta.url));
const xml = readFileSync(FIXTURE, "utf8");
const META = { source: "fixture", sourceSha256: "0".repeat(64), generatedAt: "2026-11-30T00:00:00.000Z" };
const DAY = 86_400_000;

const tmp = (): string => mkdtempSync(join(tmpdir(), "stimulian-sdn-"));
// GITHUB_STEP_SUMMARY is cleared so a CI run of these tests doesn't write to the job summary.
const run = (script: string, args: string[]) =>
  spawnSync(process.execPath, [script, ...args], { encoding: "utf8", env: { ...process.env, GITHUB_STEP_SUMMARY: "" } });

describe("SDN XML extraction (fixture)", () => {
  const list = extractDigitalCurrencyAddresses(xml, META);

  test("reads the publish date and counts every SDN entry", () => {
    assert.equal(list.schema, "stimuli.ofac-sdn-addresses/v1");
    assert.equal(list.publishDate, "2026-11-20");
    assert.equal(list.sdnEntryCount, 5);
    assert.equal(list.source, "fixture");
    assert.equal(list.generatedAt, META.generatedAt);
  });

  test("keeps only Digital Currency Address identifiers, for every chain", () => {
    assert.deepEqual(list.byCurrency, { ETH: 1, KAS: 1, TRX: 1, USDT: 1, XBT: 1 });
    assert.equal(list.addressCount, 5);
    assert.equal(list.addresses.length, 5);
    const all = list.addresses.map((a) => a.address);
    for (const notAnAddress of ["REG-123", "P0000001", "ivan@example.invalid"]) assert.ok(!all.includes(notAnAddress));
  });

  test("dedupes per currency, trims whitespace, skips empty ids, and keeps the first entry's uid and name", () => {
    const xbt = list.addresses.filter((a) => a.currency === "XBT");
    assert.deepEqual(xbt, [{ address: "1SampleXbtAddressAaaaaaaaaaaaaaaa", currency: "XBT", sdnUid: "1002", name: "Ivan SAMPLE" }]);
    assert.equal(list.addresses.find((a) => a.currency === "ETH")?.address, "0x00000000000000000000000000000000000000Ab");
    // The same address under two currencies is kept once per currency.
    assert.equal(list.addresses.filter((a) => a.address === "TSampleTrxAddressBbbbbbbbbbbbbbbbb").length, 2);
    assert.equal(list.addresses.find((a) => a.currency === "KAS")?.name, "KASPA SAMPLE");
  });

  test("sorts by currency then address, so reruns produce stable diffs", () => {
    const keys = list.addresses.map((a) => `${a.currency}:${a.address}`);
    assert.deepEqual(
      keys,
      [...keys].sort((a, b) => a.localeCompare(b)),
    );
    assert.deepEqual(extractDigitalCurrencyAddresses(xml, META), list);
  });

  test("the result screens addresses case-insensitively", () => {
    const deny = parseDenylist(JSON.stringify(list));
    assert.deepEqual(screenAddresses(["1samplexbtaddressaaaaaaaaaaaaaaaa", "clean"], deny).hits, ["1samplexbtaddressaaaaaaaaaaaaaaaa"]);
  });

  test("rejects a missing or malformed Publish_Date", () => {
    assert.throws(
      () => extractDigitalCurrencyAddresses(xml.replace("11/20/2026", "2026-11-20"), META),
      /unexpected Publish_Date: 2026-11-20/,
    );
    assert.throws(() => extractDigitalCurrencyAddresses("<sdnList></sdnList>", META), /Publish_Date: \(missing\)/);
  });
});

describe("scripts/update-ofac-sdn.ts --file (offline)", () => {
  test("writes a list that parses, with the XML's SHA-256 and a local-copy source", () => {
    const out = join(tmp(), "list.json");
    const r = run(UPDATE, ["--file", FIXTURE, "--out", out]);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /OFAC SDN published 2026-11-20: 5 addresses from 5 SDN entries/);
    assert.match(r.stdout, /ETH=1 KAS=1 TRX=1 USDT=1 XBT=1/);
    const written = parseSdnList(readFileSync(out, "utf8"));
    assert.equal(written.sourceSha256, createHash("sha256").update(xml).digest("hex"));
    assert.match(written.source, /^https:\/\/sanctionslistservice\.ofac\.treas\.gov\/.*\(local copy: .*sdn-sample\.xml\)$/);
    assert.equal(written.addressCount, 5);
    assert.ok(!Number.isNaN(Date.parse(written.generatedAt)));
  });

  test("refuses to write an empty list", () => {
    const dir = tmp();
    const empty = join(dir, "empty.xml");
    writeFileSync(empty, xml.replace(/Digital Currency Address - /g, "Other Identifier - "));
    const out = join(dir, "list.json");
    const r = run(UPDATE, ["--file", empty, "--out", out]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /refusing to write an empty list/);
    assert.equal(existsSync(out), false);
  });

  test("fails on a format change in Publish_Date without writing", () => {
    const dir = tmp();
    const bad = join(dir, "bad.xml");
    writeFileSync(bad, xml.replace("11/20/2026", "20 Nov 2026"));
    const out = join(dir, "list.json");
    const r = run(UPDATE, ["--file", bad, "--out", out]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /unexpected Publish_Date/);
    assert.equal(existsSync(out), false);
  });
});

describe("scheduled freshness check", () => {
  const fake = (publishDate: string, n: number): SdnAddressList => ({
    schema: "stimuli.ofac-sdn-addresses/v1",
    source: "fixture",
    sourceSha256: "0".repeat(64),
    publishDate,
    generatedAt: META.generatedAt,
    sdnEntryCount: n,
    addressCount: n,
    byCurrency: { XBT: n },
    addresses: Array.from({ length: n }, (_, i) => ({ address: `1addr${i}`, currency: "XBT", sdnUid: String(i), name: "X" })),
  });
  const published = Date.parse("2026-11-20T00:00:00Z");

  test("passes while more than a week remains before cosign-check refuses", () => {
    const f = sdnFreshness(fake("2026-11-20", MIN_ADDRESS_COUNT), published + 10 * DAY);
    assert.equal(f.ok, true, f.problems.join());
    assert.equal(f.ageDays, 10);
    assert.equal(f.refusedFrom, "2026-12-21");
    assert.equal(f.daysUntilRefused, MAX_LIST_AGE_DAYS + 1 - 10);
  });

  test("fails once refusal is within the warning window, and after it", () => {
    const lastOk = MAX_LIST_AGE_DAYS - EXPIRY_WARNING_DAYS;
    assert.equal(sdnFreshness(fake("2026-11-20", 600), published + lastOk * DAY).ok, true);
    const soon = sdnFreshness(fake("2026-11-20", 600), published + (lastOk + 1) * DAY);
    assert.equal(soon.ok, false);
    assert.match(soon.problems.join(), /will refuse to co-sign from 2026-12-21 \(in 7 days\)/);
    const late = sdnFreshness(fake("2026-11-20", 600), published + 40 * DAY);
    assert.match(late.problems.join(), /has refused to co-sign since 2026-12-21/);
  });

  test("fails on a suspiciously small list or a count that doesn't match", () => {
    const small = sdnFreshness(fake("2026-11-20", 3), published);
    assert.equal(small.ok, false);
    assert.match(small.problems.join(), /only 3 addresses/);
    const mismatch = { ...fake("2026-11-20", 600), addressCount: 601 };
    assert.match(sdnFreshness(mismatch, published).problems.join(), /addressCount says 601 but the list holds 600/);
  });

  test("the bundled list passes the count checks", () => {
    const bundled = parseSdnList(readFileSync(BUNDLED_SDN_LIST, "utf8"));
    const f = sdnFreshness(bundled, Date.parse(`${bundled.publishDate}T00:00:00Z`));
    assert.equal(f.ok, true, f.problems.join());
  });

  test("scripts/check-sdn-freshness.ts exits 0 when fresh and 1 when expiry is near", () => {
    const file = join(tmp(), "list.json");
    writeFileSync(file, JSON.stringify(fake("2026-11-20", 600)));
    const fresh = run(CHECK, ["--file", file, "--now", "2026-11-23"]);
    assert.equal(fresh.status, 0, fresh.stderr);
    assert.equal(JSON.parse(fresh.stdout).ok, true);
    const near = run(CHECK, ["--file", file, "--now", "2026-12-15"]);
    assert.equal(near.status, 1);
    assert.match(near.stderr, /::error title=OFAC SDN list::the list is 25 days old/);
    const badNow = run(CHECK, ["--file", file, "--now", "someday"]);
    assert.equal(badNow.status, 2);
  });
});
