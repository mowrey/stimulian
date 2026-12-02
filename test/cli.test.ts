// CLI surface tests: every subcommand of src/cli.ts, run as a child process,
// with a happy path and a failure path each, asserting exit codes and what
// goes to stdout vs stderr. Offline: the GitHub API is a local mock server and
// the clock is pinned where the result depends on the bundled SDN list's age.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { BUNDLED_SDN_LIST, MAX_LIST_AGE_DAYS, parseSdnList } from "../src/compliance/screening.ts";
import { attestEscrowKey } from "../src/attestation.ts";
import { encodeAddress, VERSION } from "../src/kaspa/address.ts";
import { generateEscrowKey, loadEscrowKey } from "../src/kaspa/escrow-key.ts";
import { generateVerifierKey } from "../src/proof.ts";
import { loadSpec, specHash } from "../src/spec.ts";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const SHA = "b".repeat(40);
const DAY = 86_400_000;
const SDN_PUBLISHED = Date.parse(`${parseSdnList(readFileSync(BUNDLED_SDN_LIST, "utf8")).publishDate}T00:00:00Z`);

interface Run {
  code: number | null;
  stdout: string;
  stderr: string;
}

// Async on purpose: the mock GitHub server lives in this process and must keep answering.
function cli(args: string[], opts: { env?: Record<string, string>; nowMs?: number } = {}): Promise<Run> {
  const pre =
    opts.nowMs === undefined ? [] : ["--import", `data:text/javascript,${encodeURIComponent(`const t=${opts.nowMs};Date.now=()=>t;`)}`];
  const env: Record<string, string | undefined> = {
    ...process.env,
    GITHUB_TOKEN: "",
    GITHUB_API_URL: "http://127.0.0.1:9",
    ...opts.env,
  };
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [...pre, CLI, ...args], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

const tmp = (): string => mkdtempSync(join(tmpdir(), "stimulian-cli-"));

function writeTree(files: Record<string, string>): string {
  const dir = tmp();
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(join(dir, p, ".."), { recursive: true });
    writeFileSync(join(dir, p), body);
  }
  return dir;
}

function writeJson(value: unknown): string {
  const p = join(tmp(), "file.json");
  writeFileSync(p, JSON.stringify(value, null, 2));
  return p;
}

function specJson(overrides: Record<string, unknown> = {}) {
  return {
    schema: "stimuli.milestone/v1",
    id: "cli-m1",
    title: "CLI milestone",
    repo: "client/app",
    client: { name: "Client" },
    contractor: { github: "student" },
    payout: { amountSompi: "100000000", network: "kaspa-testnet-10" },
    criteria: [
      { id: "readme", type: "file_exists", path: "README.md" },
      {
        id: "route",
        type: "file_contains",
        path: "src/routes.ts",
        pattern: "/inventory",
      },
      {
        id: "no-keys",
        type: "forbid_pattern",
        pattern: "BEGIN [A-Z ]*PRIVATE KEY",
      },
    ],
    ...overrides,
  };
}

const GOOD_TREE = {
  "README.md": "# app",
  "src/routes.ts": "app.get('/inventory', list)",
};

describe("usage", () => {
  test("no command prints usage and exits 2; --help exits 0", async () => {
    const none = await cli([]);
    assert.equal(none.code, 2);
    assert.match(none.stdout, /stimulian — Stimuli Network milestone verifier/);
    const help = await cli(["check", "--help"]);
    assert.equal(help.code, 0);
    assert.match(help.stdout, /hash-spec/);
  });

  test("an unknown command exits 2 with usage on stderr", async () => {
    const r = await cli(["frobnicate"]);
    assert.equal(r.code, 2);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /unknown command: frobnicate/);
  });
});

describe("keygen", () => {
  test("writes a private key (mode 600) and prints the public key", async () => {
    const out = join(tmp(), "key.pem");
    const r = await cli(["keygen", "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.match(readFileSync(out, "utf8"), /BEGIN PRIVATE KEY/);
    assert.equal(statSync(out).mode & 0o777, 0o600);
    assert.match(r.stdout.trim(), /^[A-Za-z0-9+/]+=*$/);
  });

  test("requires --out", async () => {
    const r = await cli(["keygen"]);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--out is required/);
  });
});

describe("escrow-keygen", () => {
  test("writes a secp256k1 escrow key (mode 600), separate from the proof key, and prints its x-only key", async () => {
    const out = join(tmp(), "escrow-key.pem");
    const r = await cli(["escrow-keygen", "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(statSync(out).mode & 0o777, 0o600);
    assert.match(r.stdout, /^[0-9a-f]{64}\n$/);
    assert.equal(loadEscrowKey(readFileSync(out, "utf8")).xOnlyPublicKey, r.stdout.trim());
  });

  test("requires --out", async () => {
    const r = await cli(["escrow-keygen"]);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--out is required/);
  });
});

async function escrowKeygen(): Promise<string> {
  const r = await cli(["escrow-keygen", "--out", join(tmp(), "escrow-key.pem")]);
  assert.equal(r.code, 0, r.stderr);
  return r.stdout.trim();
}

async function attest(key: string, escrowPub: string, network = "kaspa-testnet-10"): Promise<string> {
  const out = join(tmp(), "attestation.json");
  const r = await cli(["attest-escrow-key", "--key", key, "--escrow-pubkey", escrowPub, "--network", network, "--out", out]);
  assert.equal(r.code, 0, r.stderr);
  return out;
}

describe("attest-escrow-key / verify-escrow-key", () => {
  test("the proof key attests the escrow key; verify-escrow-key checks signer, key and network", async () => {
    const { key, publicKey } = await keygen();
    const escrowPub = await escrowKeygen();
    const toStdout = await cli([
      "attest-escrow-key",
      "--key",
      key,
      "--escrow-pubkey",
      escrowPub.toUpperCase(),
      "--network",
      "kaspa-testnet-10",
    ]);
    assert.equal(toStdout.code, 0, toStdout.stderr);
    const att = JSON.parse(toStdout.stdout);
    assert.equal(att.statement.escrowPublicKey, escrowPub);
    assert.equal(att.statement.verifierPublicKey, publicKey);
    assert.equal(att.statement.purpose, "kaspa-escrow-cosign");

    const file = await attest(key, escrowPub);
    const ok = await cli([
      "verify-escrow-key",
      "--attestation",
      file,
      "--trusted-key",
      publicKey,
      "--escrow-pubkey",
      escrowPub,
      "--network",
      "kaspa-testnet-10",
    ]);
    assert.equal(ok.code, 0, ok.stdout + ok.stderr);
    assert.equal(ok.stdout, `VALID  escrow key ${escrowPub} on kaspa-testnet-10\n`);

    const other = await keygen();
    const untrusted = await cli([
      "verify-escrow-key",
      "--attestation",
      file,
      "--trusted-key",
      other.publicKey,
      "--network",
      "kaspa-testnet-11",
    ]);
    assert.equal(untrusted.code, 1);
    assert.match(untrusted.stdout, /^INVALID\n/);
    assert.match(untrusted.stdout, /attesting proof key is not trusted/);
    assert.match(untrusted.stdout, /attested for kaspa-testnet-10, not kaspa-testnet-11/);

    const forged = JSON.parse(readFileSync(file, "utf8"));
    forged.statement.escrowPublicKey = await escrowKeygen();
    const tampered = await cli(["verify-escrow-key", "--attestation", writeJson(forged)]);
    assert.equal(tampered.code, 1);
    assert.match(tampered.stdout, /signature is invalid/);
  });

  test("exits 2 on a bad escrow key, a mainnet or unknown network, the escrow key as signer, or missing flags", async () => {
    const { key } = await keygen();
    const escrowPub = await escrowKeygen();
    const bad = await cli(["attest-escrow-key", "--key", key, "--escrow-pubkey", "02" + escrowPub, "--network", "kaspa-testnet-10"]);
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /--escrow-pubkey must be a 32-byte x-only/);
    const mainnet = await cli(["attest-escrow-key", "--key", key, "--escrow-pubkey", escrowPub, "--network", "kaspa-mainnet"]);
    assert.equal(mainnet.code, 2);
    assert.equal(mainnet.stdout, "");
    assert.match(mainnet.stderr, /refusing to attest a mainnet escrow key/);
    const unknown = await cli(["attest-escrow-key", "--key", key, "--escrow-pubkey", escrowPub, "--network", "devnet"]);
    assert.equal(unknown.code, 2);
    assert.match(unknown.stderr, /--network must be/);
    const escrowPem = join(tmp(), "escrow-key.pem");
    await cli(["escrow-keygen", "--out", escrowPem]);
    const wrongKey = await cli(["attest-escrow-key", "--key", escrowPem, "--escrow-pubkey", escrowPub, "--network", "kaspa-testnet-10"]);
    assert.equal(wrongKey.code, 2);
    assert.match(wrongKey.stderr, /must be an Ed25519 key/);
    const noNet = await cli(["attest-escrow-key", "--key", key, "--escrow-pubkey", escrowPub]);
    assert.equal(noNet.code, 2);
    assert.match(noNet.stderr, /--network is required/);
    const noFile = await cli(["verify-escrow-key"]);
    assert.equal(noFile.code, 2);
    assert.match(noFile.stderr, /--attestation is required/);
  });
});

describe("hash-spec", () => {
  test("prints the canonical spec hash on stdout", async () => {
    const p = writeJson(specJson());
    const r = await cli(["hash-spec", "--spec", p]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, specHash(loadSpec(p)) + "\n");
    assert.equal(r.stderr, "");
  });

  test("is key-order independent", async () => {
    const a = await cli(["hash-spec", "--spec", writeJson(specJson())]);
    const reversed = Object.fromEntries(Object.entries(specJson()).reverse());
    const b = await cli(["hash-spec", "--spec", writeJson(reversed)]);
    assert.equal(a.stdout, b.stdout);
  });

  test("exits 2 on a missing flag, a missing file, or an invalid spec", async () => {
    const noFlag = await cli(["hash-spec"]);
    assert.equal(noFlag.code, 2);
    assert.match(noFlag.stderr, /--spec is required/);
    const missing = await cli(["hash-spec", "--spec", join(tmp(), "nope.json")]);
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /ENOENT/);
    const invalid = await cli(["hash-spec", "--spec", writeJson({ schema: "x" })]);
    assert.equal(invalid.code, 2);
    assert.equal(invalid.stdout, "");
    assert.match(invalid.stderr, /invalid milestone spec/);
  });
});

describe("check", () => {
  test("passes a good delivery: exit 0, results on stderr, nothing on stdout", async () => {
    const r = await cli(["check", "--spec", writeJson(specJson()), "--repo-dir", writeTree(GOOD_TREE)]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /PASS {2}readme/);
    assert.match(r.stderr, /PASS {2}route/);
    assert.match(r.stderr, /milestone PASSED/);
  });

  test("fails a bad delivery with exit 1", async () => {
    const dir = writeTree({
      "src/routes.ts": "nothing",
      "src/k.pem": "-----BEGIN RSA PRIVATE KEY-----",
    });
    const r = await cli(["check", "--spec", writeJson(specJson()), "--repo-dir", dir]);
    assert.equal(r.code, 1);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /FAIL {2}readme/);
    assert.match(r.stderr, /FAIL {2}no-keys/);
    assert.match(r.stderr, /milestone FAILED/);
  });

  test("refuses command criteria without --allow-exec", async () => {
    const spec = writeJson(specJson({ criteria: [{ id: "tests", type: "command", run: "exit 0" }] }));
    const dir = writeTree(GOOD_TREE);
    const refused = await cli(["check", "--spec", spec, "--repo-dir", dir]);
    assert.equal(refused.code, 1);
    assert.match(refused.stderr, /refused without --allow-exec/);
    const allowed = await cli(["check", "--spec", spec, "--repo-dir", dir, "--allow-exec"]);
    assert.equal(allowed.code, 0, allowed.stderr);
  });

  describe("github_check against a mock GitHub API", () => {
    let server: Server;
    let api = "";
    const seen: string[] = [];
    before(async () => {
      server = createServer((req, res) => {
        seen.push(req.url ?? "");
        const sha = /\/commits\/([0-9a-f]{40})\/check-runs/.exec(req.url ?? "")?.[1];
        const conclusion = sha === SHA ? "success" : "failure";
        res.setHeader("content-type", "application/json");
        res.end(
          JSON.stringify({
            check_runs: [{ name: "milestone-tests", status: "completed", conclusion }],
          }),
        );
      });
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
      api = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });
    after(() => server.close());

    const ghSpec = () =>
      writeJson(
        specJson({
          criteria: [{ id: "tests", type: "github_check", name: "milestone-tests" }],
        }),
      );

    test("passes when the check run succeeded on the commit", async () => {
      const r = await cli(["check", "--spec", ghSpec(), "--commit", SHA], {
        env: { GITHUB_API_URL: api },
      });
      assert.equal(r.code, 0, r.stderr);
      assert.match(r.stderr, /PASS {2}tests {2}check "milestone-tests" succeeded/);
      assert.ok(seen.some((u) => u.startsWith(`/repos/client/app/commits/${SHA}/check-runs`)));
    });

    test("fails when the check run failed, or when no commit is given", async () => {
      const failed = await cli(["check", "--spec", ghSpec(), "--commit", "c".repeat(40)], { env: { GITHUB_API_URL: api } });
      assert.equal(failed.code, 1);
      assert.match(failed.stderr, /completed\/failure/);
      const noCommit = await cli(["check", "--spec", ghSpec()], {
        env: { GITHUB_API_URL: api },
      });
      assert.equal(noCommit.code, 1);
      assert.match(noCommit.stderr, /repo and commit are required/);
    });
  });
});

async function keygen(): Promise<{ key: string; publicKey: string }> {
  const key = join(tmp(), "verifier.pem");
  const r = await cli(["keygen", "--out", key]);
  assert.equal(r.code, 0, r.stderr);
  return { key, publicKey: r.stdout.trim() };
}

describe("prove", () => {
  test("writes a signed proof to --out, or to stdout without it", async () => {
    const { key, publicKey } = await keygen();
    const spec = writeJson(specJson());
    const dir = writeTree(GOOD_TREE);
    const out = join(tmp(), "proof.json");
    const r = await cli(["prove", "--spec", spec, "--repo-dir", dir, "--commit", SHA, "--key", key, "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, "");
    const proof = JSON.parse(readFileSync(out, "utf8"));
    assert.equal(proof.payload.commit, SHA);
    assert.equal(proof.payload.passed, true);
    assert.equal(proof.payload.verifierPublicKey, publicKey);
    assert.equal(proof.payload.specSha256, specHash(loadSpec(spec)));

    const toStdout = await cli(["prove", "--spec", spec, "--repo-dir", dir, "--commit", SHA, "--key", key]);
    assert.equal(toStdout.code, 0, toStdout.stderr);
    assert.equal(JSON.parse(toStdout.stdout).payload.milestoneId, "cli-m1");
  });

  test("exits 2 without --commit or --key, or with a short commit", async () => {
    const { key } = await keygen();
    const spec = writeJson(specJson());
    const dir = writeTree(GOOD_TREE);
    const noCommit = await cli(["prove", "--spec", spec, "--repo-dir", dir, "--key", key]);
    assert.equal(noCommit.code, 2);
    assert.match(noCommit.stderr, /--commit is required/);
    const noKey = await cli(["prove", "--spec", spec, "--repo-dir", dir, "--commit", SHA]);
    assert.equal(noKey.code, 2);
    assert.match(noKey.stderr, /--key is required/);
    const short = await cli(["prove", "--spec", spec, "--repo-dir", dir, "--commit", "abc123", "--key", key]);
    assert.equal(short.code, 2);
    assert.match(short.stderr, /full 40-character SHA/);
  });

  test("signs a failing milestone but exits 1, and refuses mainnet payouts", async () => {
    const { key } = await keygen();
    const out = join(tmp(), "proof.json");
    const failed = await cli(["prove", "--spec", writeJson(specJson()), "--repo-dir", tmp(), "--commit", SHA, "--key", key, "--out", out]);
    assert.equal(failed.code, 1);
    assert.match(failed.stderr, /milestone FAILED/);
    assert.equal(JSON.parse(readFileSync(out, "utf8")).payload.passed, false);

    const mainnet = writeJson(specJson({ payout: { amountSompi: "1", network: "kaspa-mainnet" } }));
    const refused = await cli(["prove", "--spec", mainnet, "--repo-dir", writeTree(GOOD_TREE), "--commit", SHA, "--key", key]);
    assert.equal(refused.code, 2);
    assert.equal(refused.stdout, "");
    assert.match(refused.stderr, /refusing to sign a proof for a mainnet payout/);
  });
});

describe("prove --escrow-attestation", () => {
  test("the proof names the attested escrow key; verify-proof --escrow-pubkey checks it", async () => {
    const { key, publicKey } = await keygen();
    const escrowPub = await escrowKeygen();
    const att = await attest(key, escrowPub);
    const spec = writeJson(specJson());
    const out = join(tmp(), "proof.json");
    const r = await cli([
      "prove",
      "--spec",
      spec,
      "--repo-dir",
      writeTree(GOOD_TREE),
      "--commit",
      SHA,
      "--key",
      key,
      "--escrow-attestation",
      att,
      "--out",
      out,
    ]);
    assert.equal(r.code, 0, r.stderr);
    const proof = JSON.parse(readFileSync(out, "utf8"));
    assert.equal(proof.payload.verifierEscrowKey, escrowPub);
    assert.equal(proof.escrowKeyAttestation.statement.escrowPublicKey, escrowPub);

    const ok = await cli(["verify-proof", "--proof", out, "--spec", spec, "--trusted-key", publicKey, "--escrow-pubkey", escrowPub]);
    assert.equal(ok.code, 0, ok.stdout + ok.stderr);
    const other = await escrowKeygen();
    const wrong = await cli(["verify-proof", "--proof", out, "--escrow-pubkey", other]);
    assert.equal(wrong.code, 1);
    assert.match(wrong.stdout, /authorises escrow key/);

    const stripped = JSON.parse(readFileSync(out, "utf8"));
    delete stripped.escrowKeyAttestation;
    const noAtt = await cli(["verify-proof", "--proof", writeJson(stripped)]);
    assert.equal(noAtt.code, 1);
    assert.match(noAtt.stdout, /carries no escrow key attestation/);
  });

  test("refuses an attestation from another proof key or for another network (exit 2)", async () => {
    const { key } = await keygen();
    const other = await keygen();
    const escrowPub = await escrowKeygen();
    const spec = writeJson(specJson());
    const dir = writeTree(GOOD_TREE);
    const foreign = await cli([
      "prove",
      "--spec",
      spec,
      "--repo-dir",
      dir,
      "--commit",
      SHA,
      "--key",
      key,
      "--escrow-attestation",
      await attest(other.key, escrowPub),
    ]);
    assert.equal(foreign.code, 2);
    assert.equal(foreign.stdout, "");
    assert.match(foreign.stderr, /refusing to sign: escrow key attestation: attested by a different proof key/);
    const tn11 = await cli([
      "prove",
      "--spec",
      spec,
      "--repo-dir",
      dir,
      "--commit",
      SHA,
      "--key",
      key,
      "--escrow-attestation",
      await attest(key, escrowPub, "kaspa-testnet-11"),
    ]);
    assert.equal(tn11.code, 2);
    assert.match(tn11.stderr, /attested for kaspa-testnet-11, not kaspa-testnet-10/);
  });
});

describe("verify-proof", () => {
  async function proveGood(): Promise<{
    spec: string;
    proof: string;
    publicKey: string;
  }> {
    const { key, publicKey } = await keygen();
    const spec = writeJson(specJson());
    const proof = join(tmp(), "proof.json");
    const r = await cli(["prove", "--spec", spec, "--repo-dir", writeTree(GOOD_TREE), "--commit", SHA, "--key", key, "--out", proof]);
    assert.equal(r.code, 0, r.stderr);
    return { spec, proof, publicKey };
  }

  test("prints VALID and exits 0 for a good proof, spec and trusted key", async () => {
    const { spec, proof, publicKey } = await proveGood();
    const r = await cli(["verify-proof", "--proof", proof, "--spec", spec, "--trusted-key", publicKey]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, `VALID  milestone cli-m1 at ${SHA}\n`);
  });

  test("prints INVALID with reasons and exits 1 for tampering, an untrusted key, or another spec", async () => {
    const { spec, proof, publicKey } = await proveGood();
    const forged = JSON.parse(readFileSync(proof, "utf8"));
    forged.payload.payout.amountSompi = "999999999999";
    const tampered = await cli(["verify-proof", "--proof", writeJson(forged), "--spec", spec, "--trusted-key", publicKey]);
    assert.equal(tampered.code, 1);
    assert.match(tampered.stdout, /^INVALID\n/);
    assert.match(tampered.stdout, /digest does not match payload/);
    assert.match(tampered.stdout, /signature is invalid/);

    const other = await keygen();
    const untrusted = await cli(["verify-proof", "--proof", proof, "--trusted-key", other.publicKey]);
    assert.equal(untrusted.code, 1);
    assert.match(untrusted.stdout, /verifier key is not trusted/);

    const otherSpec = writeJson(specJson({ title: "weakened" }));
    const wrongSpec = await cli(["verify-proof", "--proof", proof, "--spec", otherSpec]);
    assert.equal(wrongSpec.code, 1);
    assert.match(wrongSpec.stdout, /different milestone spec/);
  });

  test("exits 2 without --proof", async () => {
    const r = await cli(["verify-proof"]);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--proof is required/);
  });
});

describe("escrow", () => {
  const K = {
    client: "11".repeat(32),
    contractor: "22".repeat(32),
    verifier: "33".repeat(32),
  };
  const keys = ["--client-key", K.client, "--contractor-key", K.contractor, "--verifier-key", K.verifier];
  const NOW = Date.parse("2026-12-01T00:00:00Z");

  test("prints a testnet P2SH escrow bound to the spec hash", async () => {
    const spec = writeJson(specJson());
    const r = await cli(["escrow", "--spec", spec, ...keys, "--refund-after", "2027-03-01T00:00:00Z"], { nowMs: NOW });
    assert.equal(r.code, 0, r.stderr);
    const e = JSON.parse(r.stdout);
    assert.equal(e.milestoneId, "cli-m1");
    assert.equal(e.amountSompi, "100000000");
    assert.equal(e.network, "kaspa-testnet-10");
    assert.match(e.address, /^kaspatest:p/);
    assert.equal(e.refundLockTimeKind, "unix-ms");
    assert.ok(e.redeemScript.includes(specHash(loadSpec(spec))));
  });

  test("--verifier-attestation checks the verifier key against a trusted proof key's attestation", async () => {
    const { key, publicKey } = await keygen();
    const escrowPub = await escrowKeygen();
    const att = await attest(key, escrowPub);
    const spec = writeJson(specJson());
    const withKey = [
      "--client-key",
      K.client,
      "--contractor-key",
      K.contractor,
      "--verifier-key",
      escrowPub,
      "--refund-after",
      "2027-02-28",
    ];
    const ok = await cli(["escrow", "--spec", spec, ...withKey, "--verifier-attestation", att, "--trusted-key", publicKey], { nowMs: NOW });
    assert.equal(ok.code, 0, ok.stderr);
    assert.ok(JSON.parse(ok.stdout).redeemScript.includes(escrowPub));
    assert.doesNotMatch(ok.stderr, /not checked against an attestation/);

    const unattested = await cli(["escrow", "--spec", spec, ...keys, "--refund-after", "2027-02-28"], { nowMs: NOW });
    assert.equal(unattested.code, 0, unattested.stderr);
    assert.match(unattested.stderr, /warning: --verifier-key is not checked against an attestation/);

    const mismatch = await cli(["escrow", "--spec", spec, ...keys, "--refund-after", "2027-02-28", "--verifier-attestation", att], {
      nowMs: NOW,
    });
    assert.equal(mismatch.code, 2);
    assert.equal(mismatch.stdout, "");
    assert.match(mismatch.stderr, /verifier key attestation is not valid: attests escrow key/);

    const other = await keygen();
    const untrusted = await cli(["escrow", "--spec", spec, ...withKey, "--verifier-attestation", att, "--trusted-key", other.publicKey], {
      nowMs: NOW,
    });
    assert.equal(untrusted.code, 2);
    assert.match(untrusted.stderr, /attesting proof key is not trusted/);
  });

  test("exits 2 on a past refund deadline, a bad key, a missing key, or a mainnet spec", async () => {
    const spec = writeJson(specJson());
    const past = await cli(["escrow", "--spec", spec, ...keys, "--refund-after", "2026-01-01T00:00:00Z"], { nowMs: NOW });
    assert.equal(past.code, 2);
    assert.equal(past.stdout, "");
    assert.match(past.stderr, /already in the past/);

    const badKey = await cli(["escrow", "--spec", spec, ...keys.slice(0, 5), "02" + K.verifier, "--refund-after", "2027-03-01"], {
      nowMs: NOW,
    });
    assert.equal(badKey.code, 2);
    assert.match(badKey.stderr, /x-only public key/);

    const noKey = await cli(["escrow", "--spec", spec, ...keys.slice(0, 4), "--refund-after", "2027-03-01"], { nowMs: NOW });
    assert.equal(noKey.code, 2);
    assert.match(noKey.stderr, /--verifier-key is required/);

    const mainnet = writeJson(specJson({ payout: { amountSompi: "1", network: "kaspa-mainnet" } }));
    const refused = await cli(["escrow", "--spec", mainnet, ...keys, "--refund-after", "2027-03-01"], { nowMs: NOW });
    assert.equal(refused.code, 2);
    assert.match(refused.stderr, /mainnet escrow refused/);
  });
});

describe("escrow --escrow stimuli / escrow-compare", () => {
  const K = { client: "11".repeat(32), contractor: "22".repeat(32), verifier: "33".repeat(32) };
  const payout = (n: number) => encodeAddress("kaspatest", VERSION.PubKey, new Uint8Array(32).fill(n));
  const args = [
    "--client-key",
    K.client,
    "--contractor-key",
    K.contractor,
    "--verifier-key",
    K.verifier,
    "--client-address",
    payout(4),
    "--contractor-address",
    payout(5),
  ];
  const NOW = Date.parse("2026-12-01T00:00:00Z");

  test("prints a StimuliEscrow: P2SH of the contract, its entries, and the funding amount (principal + fee reserve)", async () => {
    const spec = writeJson(specJson());
    const r = await cli(["escrow", "--escrow", "stimuli", "--spec", spec, ...args, "--refund-after", "2027-03-01T00:00:00Z"], {
      nowMs: NOW,
    });
    assert.equal(r.code, 0, r.stderr);
    const e = JSON.parse(r.stdout);
    assert.equal(e.escrow, "stimuli");
    assert.equal(e.contract, "StimuliEscrow");
    assert.equal(e.amountSompi, "100000000");
    assert.equal(e.principalSompi, "100000000");
    assert.equal(e.fundingAmountSompi, "103000000");
    assert.equal(e.refundAtMs, String(Date.parse("2027-03-01T00:00:00Z")));
    assert.match(e.address, /^kaspatest:p/);
    assert.ok(e.redeemScript.includes(specHash(loadSpec(spec))));
    assert.deepEqual(Object.keys(e.entries).sort(), ["mutualSettle", "refundAfterDeadline", "refundClient", "releaseToContractor"]);
    assert.match(r.stderr, /fund exactly 103000000 sompi/);
    const reserve = await cli(
      ["escrow", "--escrow", "stimuli", "--spec", spec, ...args, "--refund-after", "2027-03-01", "--fee-reserve", "5000000"],
      { nowMs: NOW },
    );
    assert.equal(JSON.parse(reserve.stdout).fundingAmountSompi, "105000000");
    // the default stays the P2SH escrow
    const p2sh = await cli(["escrow", "--spec", spec, ...args, "--refund-after", "2027-03-01"], { nowMs: NOW });
    assert.equal(p2sh.code, 0, p2sh.stderr);
    assert.equal(JSON.parse(p2sh.stdout).refundLockTimeKind, "unix-ms");
    assert.notEqual(JSON.parse(p2sh.stdout).address, e.address);
  });

  test("exits 2 on a DAA-score deadline, missing payout addresses, an unknown kind, or a mainnet spec", async () => {
    const spec = writeJson(specJson());
    const daa = await cli(["escrow", "--escrow", "stimuli", "--spec", spec, ...args, "--refund-after", "637200000"], { nowMs: NOW });
    assert.equal(daa.code, 2);
    assert.equal(daa.stdout, "");
    assert.match(daa.stderr, /not a DAA score/);
    const noAddr = await cli(["escrow", "--escrow", "stimuli", "--spec", spec, ...args.slice(0, 6), "--refund-after", "2027-03-01"], {
      nowMs: NOW,
    });
    assert.equal(noAddr.code, 2);
    assert.match(noAddr.stderr, /--client-address is required/);
    const kind = await cli(["escrow", "--escrow", "hardkas", "--spec", spec, ...args, "--refund-after", "2027-03-01"], { nowMs: NOW });
    assert.equal(kind.code, 2);
    assert.match(kind.stderr, /--escrow must be p2sh or stimuli/);
    const mainnet = writeJson(specJson({ payout: { amountSompi: "1", network: "kaspa-mainnet" } }));
    const refused = await cli(["escrow", "--escrow", "stimuli", "--spec", mainnet, ...args, "--refund-after", "2027-03-01"], {
      nowMs: NOW,
    });
    assert.equal(refused.code, 2);
    assert.match(refused.stderr, /testnet-only/);
  });

  test("escrow-compare: same parties, spec, amount and deadline as the P2SH escrow (exit 0); a different P2SH escrow exits 1", async () => {
    const spec = writeJson(specJson());
    const r = await cli(["escrow-compare", "--spec", spec, ...args, "--refund-after", "2027-03-01"], { nowMs: NOW });
    assert.equal(r.code, 0, r.stderr);
    const c = JSON.parse(r.stdout);
    assert.equal(c.same, true);
    assert.match(c.p2shAddress, /^kaspatest:p/);
    assert.notEqual(c.p2shAddress, c.stimuliAddress);
    assert.equal(c.terms.length, 7);
    assert.deepEqual(
      c.stimuliOnly.map((t: { value: string }) => t.value),
      [payout(4), payout(5)],
    );

    // an existing P2SH escrow with another deadline
    const other = await cli(["escrow", "--spec", spec, ...args, "--refund-after", "2027-03-02"], { nowMs: NOW });
    const file = writeJson(JSON.parse(other.stdout));
    const diff = await cli(["escrow-compare", "--spec", spec, ...args, "--refund-after", "2027-03-01", "--p2sh-escrow", file], {
      nowMs: NOW,
    });
    assert.equal(diff.code, 1, diff.stderr);
    assert.equal(JSON.parse(diff.stdout).same, false);
    assert.match(diff.stderr, /terms differ: refundDeadline/);
    const same = await cli(["escrow-compare", "--spec", spec, ...args, "--refund-after", "2027-03-02", "--p2sh-escrow", file], {
      nowMs: NOW,
    });
    assert.equal(same.code, 0, same.stderr);

    const notP2sh = writeJson({ escrow: "stimuli", redeemScript: "00", network: "kaspa-testnet-10" });
    const bad = await cli(["escrow-compare", "--spec", spec, ...args, "--refund-after", "2027-03-01", "--p2sh-escrow", notP2sh], {
      nowMs: NOW,
    });
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /must be the JSON `stimulian escrow` prints for a P2SH escrow/);
  });
});

describe("cosign-check", () => {
  const addr = (n: number) => encodeAddress("kaspatest", VERSION.PubKey, new Uint8Array(32).fill(n));
  const SPEC_HASH = "d".repeat(64);
  const PROOF_KEY = generateVerifierKey();
  const ESCROW_KEY = generateEscrowKey().xOnlyPublicKey;
  const TRUSTED = ["--trusted-key", PROOF_KEY.publicKey];
  const request = (overrides: Record<string, unknown> = {}) =>
    writeJson({
      network: "kaspa-testnet-10",
      specSha256: SPEC_HASH,
      cosignWith: "contractor",
      contractorAddress: addr(2),
      clientAddress: addr(1),
      outputs: [{ address: addr(2), amountSompi: "150000000000" }],
      proof: { valid: true, specSha256: SPEC_HASH, verifierEscrowKey: ESCROW_KEY },
      verifierEscrowKey: ESCROW_KEY,
      escrowKeyAttestation: attestEscrowKey(ESCROW_KEY, "kaspa-testnet-10", PROOF_KEY.privatePem),
      ...overrides,
    });
  const fresh = SDN_PUBLISHED + DAY;

  test("allows a proof-backed release to the contractor (exit 0)", async () => {
    const r = await cli(["cosign-check", "--request", request(), ...TRUSTED], {
      nowMs: fresh,
    });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), { allow: true, reasons: [] });
    assert.equal(r.stderr, "");
  });

  test("refuses an operator output, a denylisted address, and a stale SDN list (exit 1)", async () => {
    const op = addr(9);
    const fee = await cli(
      [
        "cosign-check",
        "--request",
        request({
          outputs: [
            { address: addr(2), amountSompi: "1" },
            { address: op, amountSompi: "1" },
          ],
        }),
        "--operator",
        op,
        ...TRUSTED,
      ],
      { nowMs: fresh },
    );
    assert.equal(fee.code, 1);
    assert.match(fee.stdout, /fees are never taken from escrow/);

    const deny = join(tmp(), "deny.txt");
    writeFileSync(deny, `# extra list\n${addr(2).toUpperCase()}\n`);
    const hit = await cli(["cosign-check", "--request", request(), "--denylist", deny, ...TRUSTED], { nowMs: fresh });
    assert.equal(hit.code, 1);
    assert.match(hit.stdout, /sanctions screening hit/);

    const warn = await cli(["cosign-check", "--request", request(), ...TRUSTED], {
      nowMs: SDN_PUBLISHED + 8 * DAY,
    });
    assert.equal(warn.code, 0);
    assert.match(warn.stderr, /warning: the bundled OFAC SDN list is 8 days old/);

    const stale = await cli(["cosign-check", "--request", request(), ...TRUSTED], {
      nowMs: SDN_PUBLISHED + (MAX_LIST_AGE_DAYS + 1) * DAY,
    });
    assert.equal(stale.code, 1);
    const decision = JSON.parse(stale.stdout);
    assert.equal(decision.allow, false);
    assert.match(decision.reasons.join(), /refresh it with scripts\/update-ofac-sdn.ts/);
  });

  test("refuses an escrow key that is unattested, attested by an untrusted key, or not the one the proof names (exit 1)", async () => {
    const noTrust = await cli(["cosign-check", "--request", request()], { nowMs: fresh });
    assert.equal(noTrust.code, 1);
    assert.match(noTrust.stdout, /no trusted verifier proof key is configured/);
    const noAtt = await cli(["cosign-check", "--request", request({ escrowKeyAttestation: undefined }), ...TRUSTED], { nowMs: fresh });
    assert.equal(noAtt.code, 1);
    assert.match(noAtt.stdout, /has no attestation/);
    const stranger = generateVerifierKey();
    const foreign = await cli(
      [
        "cosign-check",
        "--request",
        request({ escrowKeyAttestation: attestEscrowKey(ESCROW_KEY, "kaspa-testnet-10", stranger.privatePem) }),
        ...TRUSTED,
      ],
      { nowMs: fresh },
    );
    assert.equal(foreign.code, 1);
    assert.match(foreign.stdout, /attesting proof key is not trusted/);
    const swapped = generateEscrowKey().xOnlyPublicKey;
    const other = await cli(["cosign-check", "--request", request({ verifierEscrowKey: swapped }), ...TRUSTED], { nowMs: fresh });
    assert.equal(other.code, 1);
    assert.match(other.stdout, /escrow key attestation: attests escrow key/);
    const proofOther = await cli(
      ["cosign-check", "--request", request({ proof: { valid: true, specSha256: SPEC_HASH, verifierEscrowKey: swapped } }), ...TRUSTED],
      { nowMs: fresh },
    );
    assert.equal(proofOther.code, 1);
    assert.match(proofOther.stdout, /proof authorises a different escrow key/);
  });

  test("exits 2 on a malformed request", async () => {
    const noFlag = await cli(["cosign-check"]);
    assert.equal(noFlag.code, 2);
    assert.match(noFlag.stderr, /--request is required/);
    const bad = await cli(["cosign-check", "--request", request({ outputs: [{ address: addr(2), amountSompi: "1.5" }] })], {
      nowMs: fresh,
    });
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /amountSompi must be an integer/);
  });
});

describe("sdn-status", () => {
  test("prints the bundled list's date and size; exit 0 while fresh", async () => {
    const r = await cli(["sdn-status"], { nowMs: SDN_PUBLISHED + 2 * DAY });
    assert.equal(r.code, 0, r.stderr);
    const s = JSON.parse(r.stdout);
    assert.equal(s.ageDays, 2);
    assert.equal(s.maxAgeDays, MAX_LIST_AGE_DAYS);
    assert.ok(s.addresses > 500);
  });

  test("exits 1 once the list is past its maximum age", async () => {
    const r = await cli(["sdn-status"], {
      nowMs: SDN_PUBLISHED + (MAX_LIST_AGE_DAYS + 1) * DAY,
    });
    assert.equal(r.code, 1);
    assert.equal(JSON.parse(r.stdout).ageDays, MAX_LIST_AGE_DAYS + 1);
  });
});

describe("models", () => {
  test("cascade reports the regime, and exits 2 on missing or bad input", async () => {
    const r = await cli(["cascade", "--n", "3", "--delta", "0.5", "--runs", "20"]);
    assert.equal(r.code, 0, r.stderr);
    const c = JSON.parse(r.stdout);
    assert.equal(c.regime, "compounding");
    assert.equal(c.criticalQuantity, 1.5);
    assert.ok(c.monteCarlo);
    const missing = await cli(["cascade", "--n", "3"]);
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /--delta is required/);
    const bad = await cli(["cascade", "--n", "abc", "--delta", "0.5"]);
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /n must be an integer/);
  });

  test("gate sweeps theta and reports the optimum; exits 2 without --nodes", async () => {
    const r = await cli(["gate", "--nodes", "10", "--replications", "50"]);
    assert.equal(r.code, 0, r.stderr);
    const g = JSON.parse(r.stdout);
    assert.equal(g.N, 10);
    assert.equal(g.points.length, 20);
    assert.ok(g.points.some((p: { mse: number }) => p.mse === g.optimum.mse));
    const missing = await cli(["gate"]);
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /--nodes is required/);
  });

  test("refine reports convergence; exits 2 without --alpha", async () => {
    const r = await cli(["refine", "--alpha", "0.5", "--rounds", "5", "--runs", "10"]);
    assert.equal(r.code, 0, r.stderr);
    const f = JSON.parse(r.stdout);
    assert.equal(f.alpha, 0.5);
    assert.ok(f.predictedStableBelow > 0);
    assert.equal(f.medianError.length, 6);
    const missing = await cli(["refine"]);
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /--alpha is required/);
  });
});
