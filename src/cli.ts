#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { checkAll } from "./criteria.ts";
import { buildPayload, generateVerifierKey, proofPublicKey, signProof, verifyProof, type MilestoneProof } from "./proof.ts";
import { attestEscrowKey, isNetwork, verifyEscrowKeyAttestation, type EscrowKeyAttestation } from "./attestation.ts";
import { generateEscrowKey, isXOnlyPublicKey } from "./kaspa/escrow-key.ts";
import { buildEscrow, checkRefundLockTime, LOCK_TIME_THRESHOLD, parseLockTime, type Escrow } from "./kaspa/escrow.ts";
import { buildStimuliEscrow, compareEscrowTerms, p2shTermsFromRedeemScript, type StimuliEscrowParams } from "./kaspa/stimuli-escrow.ts";
import { DEFAULT_FEE_RESERVE_SOMPI, stimuliFundingAmount } from "./kaspa/stimuli-transactions.ts";
import type { Network } from "./kaspa/address.ts";
import { verifierCosignDecision, type CosignRequest } from "./kaspa/policy.ts";
import { loadBundledSdnList, loadDenylist, MAX_LIST_AGE_DAYS, WARN_LIST_AGE_DAYS } from "./compliance/screening.ts";
import { cascadeReport, simulateCascade } from "./model/cascade.ts";
import { estimateGainPerAlpha, simulateGateSweep, simulateRefinement } from "./model/convergence.ts";
import { loadSpec, specHash } from "./spec.ts";

const USAGE = `stimulian — Stimuli Network milestone verifier

  keygen        --out <key.pem>                  (Ed25519 proof-signing key; prints its public key, base64)
  escrow-keygen --out <escrow-key.pem>           (secp256k1 escrow co-signing key; prints its x-only key, hex)
  attest-escrow-key --key <key.pem> --escrow-pubkey <hex> --network <kaspa-testnet-10|kaspa-testnet-11> [--out attestation.json]
                (the proof key attests the verifier's escrow key; needs only the escrow PUBLIC key)
  verify-escrow-key --attestation <attestation.json> [--trusted-key <base64>]... [--escrow-pubkey <hex>] [--network <net>]
  hash-spec     --spec <milestone.json>
  check         --spec <milestone.json> [--repo-dir .] [--commit <sha>] [--allow-exec]
  prove         --spec <milestone.json> --commit <sha> --key <key.pem> [--escrow-attestation <attestation.json>]
                [--repo-dir .] [--allow-exec] [--out proof.json]
                (with --escrow-attestation the proof names the attested escrow key it authorises)
  verify-proof  --proof <proof.json> [--spec <milestone.json>] [--trusted-key <base64>]... [--escrow-pubkey <hex>]
  escrow        --spec <milestone.json> --client-key <hex> --contractor-key <hex> --verifier-key <hex>
                --refund-after <DAA score | ISO date> [--current-daa <score>]
                [--verifier-attestation <attestation.json> [--trusted-key <base64>]...]
                [--escrow p2sh|stimuli]  (default p2sh; stimuli = StimuliEscrow, ADR 0002, also needs
                 --client-address <kaspatest:> --contractor-address <kaspatest:> [--fee-reserve <sompi>],
                 and an ISO date for --refund-after)
                (keys: 32-byte x-only Schnorr, hex; testnet only)
  escrow-compare  the escrow options with --client-address/--contractor-address [--p2sh-escrow <escrow.json>]
                (StimuliEscrow vs the P2SH escrow for the same milestone: parties, spec, network, amount,
                 refund deadline, read back from both scripts; exit 0 = same terms)
  cosign-check  --request <cosign.json> --trusted-key <base64>... [--denylist <file>] [--operator <address>]...
                (verifier policy check before co-signing a release; exit 0 = allowed.
                 The request's verifierEscrowKey must be attested (escrowKeyAttestation) by a --trusted-key.
                 Always screens against the bundled OFAC SDN address list, data/; --denylist adds more.
                 Refuses when that list is over ${MAX_LIST_AGE_DAYS} days old: run scripts/update-ofac-sdn.ts)
  sdn-status    (date and size of the bundled OFAC SDN address list)
  cascade       --n <fan-out> --delta <fidelity> [--hops 12] [--runs <monte carlo runs>] [--seed 1]
  gate          --nodes <N> [--alpha 2] [--replications 3000] [--seed 1]      (theta sweep of one convergence step)
  refine        --alpha <rate> [--theta 0.6] [--rounds 40] [--runs 200] [--seed 1]   (recursive refinement)

GITHUB_TOKEN is used for github_check criteria when set; GITHUB_API_URL overrides the API base
(set by GitHub Actions; defaults to https://api.github.com).`;

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    spec: { type: "string" },
    "repo-dir": { type: "string", default: "." },
    commit: { type: "string" },
    key: { type: "string" },
    out: { type: "string" },
    proof: { type: "string" },
    "trusted-key": { type: "string", multiple: true },
    "client-key": { type: "string" },
    "contractor-key": { type: "string" },
    "verifier-key": { type: "string" },
    "escrow-pubkey": { type: "string" },
    "escrow-attestation": { type: "string" },
    "verifier-attestation": { type: "string" },
    attestation: { type: "string" },
    network: { type: "string" },
    "refund-after": { type: "string" },
    "current-daa": { type: "string" },
    escrow: { type: "string", default: "p2sh" },
    "client-address": { type: "string" },
    "contractor-address": { type: "string" },
    "fee-reserve": { type: "string" },
    "p2sh-escrow": { type: "string" },
    request: { type: "string" },
    denylist: { type: "string" },
    operator: { type: "string", multiple: true },
    "allow-exec": { type: "boolean", default: false },
    n: { type: "string" },
    delta: { type: "string" },
    hops: { type: "string", default: "12" },
    runs: { type: "string" },
    seed: { type: "string", default: "1" },
    nodes: { type: "string" },
    alpha: { type: "string" },
    theta: { type: "string", default: "0.6" },
    rounds: { type: "string", default: "40" },
    replications: { type: "string", default: "3000" },
    help: { type: "boolean", short: "h" },
  },
});

function readAttestation(path: string): EscrowKeyAttestation {
  return JSON.parse(readFileSync(path, "utf8")) as EscrowKeyAttestation;
}

function escrowPubKey(v: string | undefined): string {
  const k = need("escrow-pubkey", v).toLowerCase();
  if (!isXOnlyPublicKey(k)) throw new Error("--escrow-pubkey must be a 32-byte x-only public key in hex");
  return k;
}

function sompi(name: string, v: string): string {
  if (!/^\d+$/.test(v)) throw new Error(`--${name} must be an integer number of sompi`);
  return v;
}

function need(name: string, v: string | undefined): string {
  if (!v) {
    console.error(`--${name} is required\n\n${USAGE}`);
    process.exit(2);
  }
  return v;
}

async function main(): Promise<number> {
  const cmd = positionals[0];
  if (!cmd || values.help) {
    console.log(USAGE);
    return cmd ? 0 : 2;
  }

  if (cmd === "keygen") {
    const out = need("out", values.out);
    const k = generateVerifierKey();
    writeFileSync(out, k.privatePem, { mode: 0o600 });
    console.log(k.publicKey);
    return 0;
  }

  if (cmd === "escrow-keygen") {
    const out = need("out", values.out);
    const k = generateEscrowKey();
    writeFileSync(out, k.privatePem, { mode: 0o600 });
    console.log(k.xOnlyPublicKey);
    return 0;
  }

  if (cmd === "attest-escrow-key") {
    const pem = readFileSync(need("key", values.key), "utf8");
    const escrowKey = escrowPubKey(values["escrow-pubkey"]);
    const network = need("network", values.network);
    if (!isNetwork(network)) throw new Error(`--network must be kaspa-testnet-10 or kaspa-testnet-11 (got ${network})`);
    const json = JSON.stringify(attestEscrowKey(escrowKey, network, pem), null, 2) + "\n";
    if (values.out) writeFileSync(values.out, json);
    else process.stdout.write(json);
    return 0;
  }

  if (cmd === "verify-escrow-key") {
    const att = readAttestation(need("attestation", values.attestation));
    const network = values.network;
    if (network !== undefined && !isNetwork(network)) throw new Error(`unknown --network ${network}`);
    const res = verifyEscrowKeyAttestation(att, {
      trustedKeys: values["trusted-key"],
      escrowPublicKey: values["escrow-pubkey"] === undefined ? undefined : escrowPubKey(values["escrow-pubkey"]),
      network,
    });
    console.log(
      res.valid
        ? `VALID  escrow key ${att.statement.escrowPublicKey} on ${att.statement.network}`
        : "INVALID\n  - " + res.reasons.join("\n  - "),
    );
    return res.valid ? 0 : 1;
  }

  if (cmd === "hash-spec") {
    console.log(specHash(loadSpec(need("spec", values.spec))));
    return 0;
  }

  if (cmd === "check" || cmd === "prove") {
    const spec = loadSpec(need("spec", values.spec));
    const commit = cmd === "prove" ? need("commit", values.commit) : values.commit;
    const results = await checkAll(spec.criteria, {
      repoDir: values["repo-dir"]!,
      commit,
      repo: spec.repo,
      allowExec: values["allow-exec"]!,
      github: { token: process.env.GITHUB_TOKEN, apiUrl: process.env.GITHUB_API_URL || undefined },
    });
    for (const r of results) console.error(`${r.passed ? "PASS" : "FAIL"}  ${r.id}  ${r.detail}`);
    const passed = results.every((r) => r.passed);
    if (cmd === "prove") {
      const pem = readFileSync(need("key", values.key), "utf8");
      const att = values["escrow-attestation"] ? readAttestation(values["escrow-attestation"]) : undefined;
      const payload = buildPayload(spec, commit!, results, proofPublicKey(pem), undefined, {
        verifierEscrowKey: att?.statement?.escrowPublicKey,
      });
      const proof = signProof(payload, pem, att);
      const json = JSON.stringify(proof, null, 2) + "\n";
      if (values.out) writeFileSync(values.out, json);
      else process.stdout.write(json);
    }
    console.error(passed ? "milestone PASSED" : "milestone FAILED");
    return passed ? 0 : 1;
  }

  if (cmd === "verify-proof") {
    const proof = JSON.parse(readFileSync(need("proof", values.proof), "utf8")) as MilestoneProof;
    const spec = values.spec ? loadSpec(values.spec) : undefined;
    const escrowKey = values["escrow-pubkey"] === undefined ? undefined : escrowPubKey(values["escrow-pubkey"]);
    const res = verifyProof(proof, { spec, trustedKeys: values["trusted-key"], escrowKey });
    console.log(
      res.valid ? `VALID  milestone ${proof.payload.milestoneId} at ${proof.payload.commit}` : "INVALID\n  - " + res.reasons.join("\n  - "),
    );
    return res.valid ? 0 : 1;
  }

  if (cmd === "escrow" || cmd === "escrow-compare") {
    const kind = values.escrow;
    if (kind !== "p2sh" && kind !== "stimuli") throw new Error(`--escrow must be p2sh or stimuli (got ${kind})`);
    const spec = loadSpec(need("spec", values.spec));
    const refundLockTime = parseLockTime(need("refund-after", values["refund-after"]));
    const currentDaa = values["current-daa"];
    if (currentDaa !== undefined && !/^\d+$/.test(currentDaa)) throw new Error("--current-daa must be a non-negative integer");
    for (const w of checkRefundLockTime(refundLockTime, BigInt(Date.now()), currentDaa === undefined ? undefined : BigInt(currentDaa))) {
      console.error(`warning: ${w}`);
    }
    const verifierPubKey = need("verifier-key", values["verifier-key"]);
    if (values["verifier-attestation"]) {
      const att = verifyEscrowKeyAttestation(readAttestation(values["verifier-attestation"]), {
        trustedKeys: values["trusted-key"],
        escrowPublicKey: verifierPubKey,
        network: spec.payout.network,
      });
      if (!att.valid) throw new Error(`verifier key attestation is not valid: ${att.reasons.join("; ")}`);
    } else {
      console.error(
        "warning: --verifier-key is not checked against an attestation (--verifier-attestation); the verifier will not co-sign for an unattested key",
      );
    }
    const parties = {
      specSha256: specHash(spec),
      clientPubKey: need("client-key", values["client-key"]),
      contractorPubKey: need("contractor-key", values["contractor-key"]),
      verifierPubKey,
      network: spec.payout.network,
    };
    const stimuliParams = (): StimuliEscrowParams => {
      if (refundLockTime < LOCK_TIME_THRESHOLD) {
        throw new Error("StimuliEscrow's refund deadline is a Unix time (tx.time): pass an ISO date to --refund-after, not a DAA score");
      }
      return {
        ...parties,
        clientPayoutAddress: need("client-address", values["client-address"]),
        contractorPayoutAddress: need("contractor-address", values["contractor-address"]),
        principalSompi: BigInt(spec.payout.amountSompi),
        refundAtMs: refundLockTime,
      };
    };
    const feeReserve =
      values["fee-reserve"] === undefined ? DEFAULT_FEE_RESERVE_SOMPI : BigInt(sompi("fee-reserve", values["fee-reserve"]));

    if (cmd === "escrow" && kind === "p2sh") {
      const escrow = buildEscrow({ ...parties, refundLockTime });
      console.log(JSON.stringify({ milestoneId: spec.id, amountSompi: spec.payout.amountSompi, ...escrow }, null, 2));
      return 0;
    }
    const sp = stimuliParams();
    const stimuli = buildStimuliEscrow(sp);
    if (cmd === "escrow") {
      const fundingAmountSompi = stimuliFundingAmount(sp, feeReserve).toString();
      const out = { milestoneId: spec.id, escrow: "stimuli", amountSompi: spec.payout.amountSompi, fundingAmountSompi, ...stimuli };
      console.log(JSON.stringify(out, null, 2));
      console.error(
        `note: fund exactly ${fundingAmountSompi} sompi (principal + ${feeReserve} fee reserve); every entry pays exactly the principal`,
      );
      return 0;
    }

    // escrow-compare
    let p2sh: { network: Network; redeemScript: string; amountSompi: string; address: string };
    if (values["p2sh-escrow"]) {
      const raw = JSON.parse(readFileSync(values["p2sh-escrow"], "utf8")) as Partial<Escrow> & { amountSompi?: string; escrow?: string };
      if (raw.escrow === "stimuli" || typeof raw.redeemScript !== "string" || typeof raw.network !== "string") {
        throw new Error("--p2sh-escrow must be the JSON `stimulian escrow` prints for a P2SH escrow");
      }
      p2sh = {
        network: raw.network,
        redeemScript: raw.redeemScript,
        amountSompi: sompi("p2sh escrow amountSompi", String(raw.amountSompi ?? "")),
        address: String(raw.address),
      };
    } else {
      p2sh = { ...buildEscrow({ ...parties, refundLockTime }), amountSompi: spec.payout.amountSompi };
    }
    const comparison = compareEscrowTerms(
      { network: p2sh.network, amountSompi: BigInt(p2sh.amountSompi), ...p2shTermsFromRedeemScript(p2sh.redeemScript) },
      stimuli,
    );
    console.log(
      JSON.stringify({ milestoneId: spec.id, p2shAddress: p2sh.address, stimuliAddress: stimuli.address, ...comparison }, null, 2),
    );
    if (!comparison.same)
      console.error(
        `terms differ: ${comparison.terms
          .filter((t) => !t.same)
          .map((t) => t.term)
          .join(", ")}`,
      );
    return comparison.same ? 0 : 1;
  }

  if (cmd === "cosign-check") {
    const raw = JSON.parse(readFileSync(need("request", values.request), "utf8")) as Omit<CosignRequest, "outputs"> & {
      outputs: { address: string; amountSompi: string | number }[];
    };
    if (!Array.isArray(raw.outputs)) throw new Error("request.outputs must be an array");
    const req: CosignRequest = {
      ...raw,
      outputs: raw.outputs.map((o) => {
        if (!/^\d+$/.test(String(o.amountSompi))) throw new Error("output amountSompi must be an integer");
        return { address: String(o.address), amountSompi: BigInt(o.amountSompi) };
      }),
    };
    const sdn = loadBundledSdnList();
    const denylist = new Set(sdn.denylist);
    if (values.denylist) for (const a of loadDenylist(values.denylist)) denylist.add(a);
    const decision = verifierCosignDecision(req, {
      operatorAddresses: values.operator ?? [],
      denylist,
      trustedProofKeys: values["trusted-key"] ?? [],
    });
    if (sdn.ageDays > MAX_LIST_AGE_DAYS) {
      decision.allow = false;
      decision.reasons.push(
        `the bundled OFAC SDN list (published ${sdn.publishDate}) is ${sdn.ageDays} days old; refresh it with scripts/update-ofac-sdn.ts before co-signing`,
      );
    } else if (sdn.ageDays > WARN_LIST_AGE_DAYS) {
      console.error(`warning: the bundled OFAC SDN list is ${sdn.ageDays} days old (published ${sdn.publishDate}); refresh it soon`);
    }
    console.log(JSON.stringify(decision, null, 2));
    return decision.allow ? 0 : 1;
  }

  if (cmd === "sdn-status") {
    const sdn = loadBundledSdnList();
    console.log(
      JSON.stringify(
        {
          publishDate: sdn.publishDate,
          ageDays: sdn.ageDays,
          addresses: sdn.denylist.size,
          byCurrency: sdn.byCurrency,
          maxAgeDays: MAX_LIST_AGE_DAYS,
        },
        null,
        2,
      ),
    );
    return sdn.ageDays > MAX_LIST_AGE_DAYS ? 1 : 0;
  }

  if (cmd === "cascade") {
    const p = { n: Number(need("n", values.n)), delta: Number(need("delta", values.delta)) };
    const hops = Number(values.hops);
    const report: Record<string, unknown> = { ...cascadeReport(p, hops) };
    if (values.runs) report.monteCarlo = simulateCascade(p, { hops, runs: Number(values.runs), seed: Number(values.seed) });
    console.log(JSON.stringify(report, (_, v) => (v === Infinity ? "Infinity" : v), 2));
    return 0;
  }

  if (cmd === "gate") {
    const N = Number(need("nodes", values.nodes));
    const thetas = Array.from({ length: 20 }, (_, i) => Math.round(((i * 0.95) / 19) * 1e4) / 1e4);
    const points = simulateGateSweep({
      N,
      alpha: Number(values.alpha ?? "2"),
      thetas,
      replications: Number(values.replications),
      seed: Number(values.seed),
    });
    const best = points.reduce((a, b) => (b.mse < a.mse ? b : a));
    console.log(JSON.stringify({ N, optimum: best, points }, null, 2));
    return 0;
  }

  if (cmd === "refine") {
    const alpha = Number(need("alpha", values.alpha));
    const theta = Number(values.theta);
    const rounds = Number(values.rounds);
    const sim = simulateRefinement({ alpha, theta, rounds, runs: Number(values.runs ?? "200"), seed: Number(values.seed) });
    const gain = estimateGainPerAlpha({ theta, draws: 2000, seed: Number(values.seed) });
    console.log(JSON.stringify({ alpha, theta, rounds, gainPerAlpha: gain, predictedStableBelow: 2 / gain.mean, ...sim }, null, 2));
    return 0;
  }

  console.error(`unknown command: ${cmd}\n\n${USAGE}`);
  return 2;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error((e as Error).message);
    process.exit(2);
  },
);
