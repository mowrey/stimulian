// Runs the documented end-to-end example (examples/README.md) through the CLI:
// hash-spec → check → prove → verify-proof on the bundled example client repo,
// so the example keeps working. Offline: no github_check in the local spec.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { loadSpec, specHash } from "../src/spec.ts";

const root = (p: string): string => fileURLToPath(new URL(`../${p}`, import.meta.url));
const CLI = root("src/cli.ts");
const SPEC = root("examples/river-rescue-m1.local.json");
const REPO = root("examples/river-rescue-registry");
const COMMIT = "0123456789abcdef0123456789abcdef01234567";

function cli(...args: string[]) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, GITHUB_TOKEN: "", GITHUB_API_URL: "http://127.0.0.1:9" },
  });
}

function loop(repoDir: string) {
  const dir = mkdtempSync(join(tmpdir(), "stimulian-example-"));
  const key = join(dir, "verifier.pem");
  const proof = join(dir, "proof.json");
  const keygen = cli("keygen", "--out", key);
  assert.equal(keygen.status, 0, keygen.stderr);
  const publicKey = keygen.stdout.trim();
  const check = cli("check", "--spec", SPEC, "--repo-dir", repoDir, "--allow-exec");
  const prove = cli("prove", "--spec", SPEC, "--repo-dir", repoDir, "--allow-exec", "--commit", COMMIT, "--key", key, "--out", proof);
  const verify = cli("verify-proof", "--proof", proof, "--spec", SPEC, "--trusted-key", publicKey);
  return { check, prove, verify, proof: JSON.parse(readFileSync(proof, "utf8")) };
}

test("example: hash-spec → check → prove → verify-proof passes on the example client repo", () => {
  const hash = cli("hash-spec", "--spec", SPEC);
  assert.equal(hash.status, 0, hash.stderr);
  assert.equal(hash.stdout.trim(), specHash(loadSpec(SPEC)));

  const { check, prove, verify, proof } = loop(REPO);
  assert.equal(check.status, 0, check.stderr);
  assert.match(check.stderr, /milestone PASSED/);
  for (const id of ["tests", "readme", "schema", "api-has-inventory", "no-private-keys", "no-hardcoded-tokens"]) {
    assert.match(check.stderr, new RegExp(`PASS {2}${id} `));
  }
  assert.equal(prove.status, 0, prove.stderr);
  assert.equal(proof.payload.passed, true);
  assert.equal(proof.payload.specSha256, hash.stdout.trim());
  assert.equal(proof.payload.commit, COMMIT);
  assert.equal(verify.status, 0, verify.stdout + verify.stderr);
  assert.equal(verify.stdout, `VALID  milestone river-rescue-m1-local at ${COMMIT}\n`);
});

test("example: a broken delivery fails check and its proof is rejected", () => {
  const broken = mkdtempSync(join(tmpdir(), "stimulian-example-broken-"));
  cpSync(REPO, broken, { recursive: true });
  const routes = join(broken, "src/routes.ts");
  writeFileSync(routes, readFileSync(routes, "utf8").replaceAll("/inventory", "/stock"));
  const { check, prove, verify, proof } = loop(broken);
  assert.equal(check.status, 1);
  assert.match(check.stderr, /FAIL {2}api-has-inventory/);
  assert.equal(prove.status, 1);
  assert.equal(proof.payload.passed, false);
  assert.equal(verify.status, 1);
  assert.match(verify.stdout, /milestone did not pass every criterion/);
});

test("example: the local spec matches river-rescue-m1.json except for the local test run", () => {
  const original = loadSpec(root("examples/river-rescue-m1.json"));
  const local = loadSpec(SPEC);
  assert.equal(local.repo, original.repo);
  assert.deepEqual(local.payout, original.payout);
  assert.deepEqual(local.client, original.client);
  assert.deepEqual(local.contractor, original.contractor);
  const rest = (s: typeof local) => s.criteria.filter((c) => c.id !== "tests");
  assert.deepEqual(rest(local), rest(original));
  assert.equal(original.criteria.find((c) => c.id === "tests")?.type, "github_check");
  assert.equal(local.criteria.find((c) => c.id === "tests")?.type, "command");
});
