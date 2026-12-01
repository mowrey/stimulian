// StimuliEscrow (contracts/stimuli-escrow.sil) against a real rusty-kaspad v2.1.0 on an isolated simnet.
//
// Runs inside a HardKAS checkout (copied to packages/sdk/test/ by .github/workflows/simnet.yml) so it can use
// HardKAS's own harness: the pinned node image, the pinned silverc and its v1 contract engine. Every transaction is
// planned and signed by HardKAS; the node decides. Refusals are probed by submitting the signed transaction raw.
//
//   S-1 releaseToContractor (contractor + verifier): principal to the contractor, mined
//   S-2 refundClient (client + verifier): principal to the client, mined
//   S-3 mutualSettle (client + contractor): a two-output split, mined
//   S-4 refundAfterDeadline (client alone): refused before refundAt (by HardKAS and by the node), accepted after, mined
//   N-1 releaseToContractor signed by the client in the verifier's slot: refused
//   N-2 refundClient paying the contractor instead of the client: refused
//   N-3 refundAfterDeadline with a lock time below refundAt: refused
//
// Evidence: JSON written to STIMULI_SIMNET_EVIDENCE (or the OS temp directory).
import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { loadManagedKaspaWasmSync } from "@hardkas/core";
import {
  fundTestAccount,
  getHardkasFixtureKey,
  mineBlocks,
  startIsolatedSimnet,
  stopIsolatedSimnet,
  waitForUtxo,
  type IsolatedSimnetSession,
} from "../../testing/src/index.js";
import { Hardkas } from "../src/index.js";

vi.setConfig({ testTimeout: 900_000, hookTimeout: 900_000 });

const repoRoot = path.resolve(__dirname, "../../..");
const cliDist = path.join(repoRoot, "packages", "cli", "dist", "index.js");
const SOURCE = process.env.STIMULI_ESCROW_SOURCE ?? path.join(__dirname, "stimuli-escrow.sil");

const SOMPI = 100_000_000n;
const DEPOSIT = 2n * SOMPI;
const FEE = 3_000_000n; // 0.03 KAS, what the exact-value output leaves to the miner
const PRINCIPAL = DEPOSIT - FEE;
const MAX_FEE = 10_000_000n;

let session: IsolatedSimnetSession;
let sdk: Hardkas;
let parent = "";
let ws = "";
let k: any;
let ALICE = "";
const KEY_OF: Record<string, string> = {};
const ADDR: Record<string, string> = {};
const keys = {
  publicKeyOf: (a: string) =>
    KEY_OF[a] ? String(new k.PrivateKey(KEY_OF[a]).toPublicKey().toXOnlyPublicKey().toString()).toLowerCase() : undefined,
  privateKeyOf: async (a: string) => {
    if (!KEY_OF[a]) throw new Error(`no key for ${a}`);
    return KEY_OF[a]!;
  },
};
const evidence: Record<string, any> = {
  schema: "stimuli.escrow.simnet.v1",
  startedAt: new Date().toISOString(),
  node: {},
  vectors: [] as any[],
};
const record = (v: Record<string, unknown>) => (evidence.vectors.push(v), v);
const json = (v: unknown) => JSON.parse(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x)));

const xonlyHex = (name: string) => String(new k.PrivateKey(KEY_OF[name]!).toPublicKey().toXOnlyPublicKey().toString()).toLowerCase();
const xonly = (name: string) => [...Buffer.from(xonlyHex(name), "hex")];
// a P2PK destination as the contract compares it: version 0 (2 bytes), then OP_DATA32 <x-only key> OP_CHECKSIG
const destination = (name: string) => [0, 0, 0x20, ...xonly(name), 0xac];

async function settle<T>(p: Promise<T>): Promise<{ ok: true; value: T } | { ok: false; code: string; message: string }> {
  try {
    return { ok: true, value: await p };
  } catch (e: any) {
    return { ok: false, code: String(e?.code ?? "UNCODED"), message: String(e?.message ?? e).slice(0, 600) };
  }
}
const accepted = (sent: Awaited<ReturnType<typeof settle>>) =>
  sent.ok && (sent.value as any)?.rejection === undefined && (sent.value as any)?.submitted !== false;

async function submit(rpcTx: unknown): Promise<{ accepted: boolean; reason?: string }> {
  try {
    const res: any = await session.rpc.submitTransaction(rpcTx as any, { allowOrphan: false });
    return { accepted: res?.accepted !== false, ...(res?.error ? { reason: String(res.error) } : {}) };
  } catch (e: any) {
    return { accepted: false, reason: String(e?.message ?? e).slice(0, 600) };
  }
}
const rpcOf = (signed: any) => {
  let tx: any = JSON.parse(signed.signedTransaction.payload);
  while (typeof tx === "string") tx = JSON.parse(tx);
  return tx;
};

async function confirm(address: string, outpoint: { transactionId: string; index: number }) {
  for (let round = 0; round < 8; round++) {
    await mineBlocks(session, 1);
    try {
      return await waitForUtxo(session, address, outpoint, 5_000);
    } catch {
      /* not yet */
    }
  }
  throw new Error(`NOT_CONFIRMED: ${outpoint.transactionId}:${outpoint.index} at ${address}`);
}

async function pastMedianTimeMs(): Promise<bigint> {
  const raw: any = await session.rpc.call("getBlockDagInfo", {});
  const d = raw?.getBlockDagInfoResponse ?? raw;
  return BigInt(d.pastMedianTime);
}

async function mineUntilTime(target: bigint): Promise<bigint> {
  for (let guard = 0; guard < 400; guard++) {
    const t = await pastMedianTimeMs();
    if (t > target) return t;
    await new Promise((r) => setTimeout(r, 250));
    await mineBlocks(session, 25);
  }
  throw new Error("mineUntilTime: past median time did not reach the deadline");
}

let ref: any;
let ctor: any[];
let REFUND_AT = 0n;
const contract = () => ({ compileRecord: ref, contract: "StimuliEscrow", constructorArgs: ctor });

/** Compiles StimuliEscrow (the pinned silverc, through `hardkas silver compile`) with this deadline; later deploys use it. */
async function compileWith(refundAt: bigint) {
  REFUND_AT = refundAt;
  const specSha256 = [...Buffer.from("ab".repeat(32), "hex")];
  ctor = [
    { kind: "bytes", value: xonly("client") },
    { kind: "bytes", value: xonly("contractor") },
    { kind: "bytes", value: xonly("verifier") },
    { kind: "bytes", value: destination("client") },
    { kind: "bytes", value: destination("contractor") },
    { kind: "int", value: PRINCIPAL.toString() },
    { kind: "bytes", value: specSha256 },
    { kind: "int", value: refundAt.toString() },
  ];
  fs.copyFileSync(SOURCE, path.join(ws, "stimuli-escrow.sil"));
  fs.writeFileSync(path.join(ws, "stimuli-escrow.args.json"), JSON.stringify(ctor));
  const c = spawnSync(
    process.execPath,
    [cliDist, "silver", "compile", "stimuli-escrow.sil", "--args", "stimuli-escrow.args.json", "--network", "simnet", "--json"],
    { cwd: ws, encoding: "utf8", env: process.env, timeout: 180_000 },
  );
  expect(c.status, `${c.stdout}\n${c.stderr}`).toBe(0);
  const rec = JSON.parse(
    c.stdout
      .trim()
      .split(/\r?\n(?=\{)/)
      .pop()!,
  );
  ref = {
    contentHash: rec.contentHash,
    artifactSha256: rec.provenance.artifactSha256,
    path: path.relative(ws, rec.recordPath).replace(/\\/g, "/"),
  };
  (evidence.contracts ??= []).push({ refundAt, principal: PRINCIPAL, deposit: DEPOSIT, artifactSha256: ref.artifactSha256 });
}

async function deploy(): Promise<{ address: string; outpoint: { transactionId: string; index: number } }> {
  const plan: any = await sdk.covenants.planContractDeploy({ contract: contract() as any, amountSompi: DEPOSIT, funder: ALICE });
  const signed = await sdk.covenants.sign(plan, { keys });
  const sent = await settle(sdk.covenants.send(signed.signed));
  expect(accepted(sent), JSON.stringify(sent)).toBe(true);
  const index = plan.outputs.findIndex((o: any) => o.role === "payment");
  const address = plan.outputs[index].address;
  const outpoint = { transactionId: String(signed.txId).toLowerCase(), index };
  await confirm(address, outpoint);
  return { address, outpoint };
}

const spendPlan = (
  outpoint: any,
  entry: string,
  signers: string[],
  payments: Array<{ address: string; amountSompi: bigint }>,
  lockTime?: any,
) =>
  sdk.covenants.planContractSpend({
    outpoint,
    contract: { ...contract(), entry, args: signers.map((s) => ({ kind: "signer", signer: s })) } as any,
    payments,
    maxFeeSompi: MAX_FEE,
    computeBudget: "estimate",
    ...(lockTime !== undefined ? { lockTime } : {}),
  });

/** Plan, sign and send through HardKAS; the payments must then be at the node, mined. */
async function spendAndConfirm(
  id: string,
  outpoint: any,
  entry: string,
  signers: string[],
  payments: Array<{ address: string; amountSompi: bigint }>,
  lockTime?: any,
) {
  const plan: any = await spendPlan(outpoint, entry, signers, payments, lockTime);
  const signed = await sdk.covenants.sign(plan, { keys });
  const sent = await settle(sdk.covenants.send(signed.signed));
  const ok = accepted(sent);
  const paid = ok
    ? await Promise.all(payments.map((p, i) => confirm(p.address, { transactionId: String(signed.txId).toLowerCase(), index: i })))
    : [];
  record({
    id,
    entry,
    signers,
    payments,
    txId: signed.txId,
    feeSompi: signed.feeSompi,
    accepted: ok,
    ...(ok ? {} : { reason: JSON.stringify(sent) }),
    mined: paid.length === payments.length,
  });
  expect(ok, JSON.stringify(sent)).toBe(true);
  paid.forEach((u, i) => expect(u.amountSompi).toBe(payments[i]!.amountSompi));
}

/** A spend HardKAS or the node must refuse: signed by HardKAS if it will, then submitted raw so the node decides. */
async function expectRefused(id: string, build: () => Promise<any>) {
  const planned = await settle(build());
  if (!planned.ok) {
    record({ id, refusedBy: "hardkas-plan", code: planned.code, message: planned.message });
    return;
  }
  const signed = await settle(sdk.covenants.sign(planned.value, { keys }));
  if (!signed.ok) {
    record({ id, refusedBy: "hardkas-sign", code: signed.code, message: signed.message });
    return;
  }
  const node = await submit(rpcOf((signed.value as any).signed));
  record({ id, refusedBy: node.accepted ? "NOBODY" : "node", node });
  expect(node.accepted, `${id}: the node accepted a spend it must refuse`).toBe(false);
}

beforeAll(async () => {
  session = await startIsolatedSimnet({ minerFixture: "alice" });
  k = loadManagedKaspaWasmSync();
  ALICE = session.minerAddress;
  KEY_OF[ALICE] = session.minerPrivateKey;
  KEY_OF.alice = session.minerPrivateKey;
  for (const [role, fixture] of [
    ["client", "bob"],
    ["contractor", "carol"],
    ["verifier", "dave"],
  ] as const) {
    KEY_OF[role] = getHardkasFixtureKey(fixture);
    ADDR[role] = String(new k.PrivateKey(KEY_OF[role]).toPublicKey().toAddress("simnet").toString());
  }
  const info: any = await session.rpc.getServerInfo();
  evidence.node = { rpcUrl: session.rpcUrl, serverVersion: info.serverVersion, networkId: info.networkId };
  await fundTestAccount(session, ALICE, 1_000_000_000n);
  await mineBlocks(session, 30);

  parent = fs.mkdtempSync(path.join(os.tmpdir(), "stimuli-escrow-"));
  const init = spawnSync(process.execPath, [cliDist, "init", "app", "--network", "simnet", "--skip-toolchain", "--json"], {
    cwd: parent,
    encoding: "utf8",
    env: process.env,
    timeout: 180_000,
  });
  expect(init.status, `${init.stdout}\n${init.stderr}`).toBe(0);
  ws = path.join(parent, "app");
  const config = {
    execution: { default: "node", targets: { node: { mode: "rpc", domain: "kaspa-l1", network: "simnet" } } },
    networks: { simnet: { kind: "kaspa-node", network: "simnet", rpcUrl: session.rpcUrl } },
  };
  fs.writeFileSync(path.join(ws, "hardkas.config.ts"), `export default ${JSON.stringify(config, null, 2)};\n`);
  sdk = await Hardkas.open({ cwd: ws, network: "simnet" });

  // S-1..S-3 never reach the deadline branch: their instance's deadline is an hour of chain time away
  await compileWith((await pastMedianTimeMs()) + 3_600_000n);
});

afterAll(async () => {
  evidence.finishedAt = new Date().toISOString();
  const file = process.env.STIMULI_SIMNET_EVIDENCE || path.join(os.tmpdir(), `stimuli-escrow-simnet-${Date.now()}.json`);
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, JSON.stringify(json(evidence), null, 2));
    console.log(`[stimuli-escrow-simnet] evidence written to ${file}`);
  } catch {
    /* diagnostic */
  }
  await sdk?.close?.();
  if (session) await stopIsolatedSimnet(session);
  if (parent) fs.rmSync(parent, { recursive: true, force: true });
});

describe("StimuliEscrow on rusty-kaspad (isolated simnet)", () => {
  it("N-1 a verifier slot signed by the client is refused", async () => {
    const d = await deploy();
    await expectRefused("N-1", async () => {
      const plan: any = await spendPlan(
        d.outpoint,
        "releaseToContractor",
        ["contractor", "client"],
        [{ address: ADDR.contractor!, amountSompi: PRINCIPAL }],
      );
      return plan;
    });
    // the same escrow then releases properly
    await spendAndConfirm(
      "S-1",
      d.outpoint,
      "releaseToContractor",
      ["contractor", "verifier"],
      [{ address: ADDR.contractor!, amountSompi: PRINCIPAL }],
    );
  });

  it("N-2 refundClient paying the contractor is refused; S-2 refundClient pays the client", async () => {
    const d = await deploy();
    await expectRefused("N-2", () =>
      spendPlan(d.outpoint, "refundClient", ["client", "verifier"], [{ address: ADDR.contractor!, amountSompi: PRINCIPAL }]),
    );
    await spendAndConfirm("S-2", d.outpoint, "refundClient", ["client", "verifier"], [{ address: ADDR.client!, amountSompi: PRINCIPAL }]);
  });

  it("S-3 mutualSettle splits the principal between client and contractor", async () => {
    const d = await deploy();
    const toClient = PRINCIPAL / 4n;
    await spendAndConfirm(
      "S-3",
      d.outpoint,
      "mutualSettle",
      ["client", "contractor"],
      [
        { address: ADDR.client!, amountSompi: toClient },
        { address: ADDR.contractor!, amountSompi: PRINCIPAL - toClient },
      ],
    );
  });

  it("S-4 refundAfterDeadline: refused before refundAt, accepted by the client alone after it", async () => {
    // simnet's past median time moves with the blocks mined, not the wall clock: a deadline a few seconds of chain time
    // ahead, compiled now, is reached by mining (as HardKAS's own CLTV vectors do)
    await compileWith((await pastMedianTimeMs()) + 5_000n);
    const d = await deploy();
    const payments = [{ address: ADDR.client!, amountSompi: PRINCIPAL }];
    // N-3: a lock time below refundAt is refused before anything is signed
    const below = await settle(spendPlan(d.outpoint, "refundAfterDeadline", ["client"], payments, { timestampMs: REFUND_AT - 1n }));
    record({ id: "N-3", refusedBy: below.ok ? "NOBODY" : "hardkas-plan", ...(below.ok ? {} : { code: below.code }) });
    expect(below.ok).toBe(false);

    // too early: the correctly locked spend is held back by HardKAS, and the node refuses it raw
    const plan: any = await spendPlan(d.outpoint, "refundAfterDeadline", ["client"], payments, { timestampMs: REFUND_AT });
    const signed = await sdk.covenants.sign(plan, { keys });
    expect(await pastMedianTimeMs()).toBeLessThan(REFUND_AT);
    const early = await settle(sdk.covenants.send(signed.signed));
    const earlyNode = await submit(rpcOf(signed.signed));
    record({
      id: "S-4a",
      vector: "refundAfterDeadline before refundAt",
      hardkas: early.ok ? { ok: true } : { ok: false, code: (early as any).code },
      node: earlyNode,
    });
    expect(accepted(early)).toBe(false);
    expect(earlyNode.accepted, earlyNode.reason).toBe(false);

    // on time: the same signed transaction goes through
    const reached = await mineUntilTime(REFUND_AT);
    const sent = await settle(sdk.covenants.send(signed.signed));
    const ok = accepted(sent);
    const out = ok ? await confirm(ADDR.client!, { transactionId: String(signed.txId).toLowerCase(), index: 0 }) : undefined;
    record({
      id: "S-4b",
      vector: "refundAfterDeadline at or after refundAt, client alone",
      pastMedianTimeMs: reached,
      txId: signed.txId,
      accepted: ok,
      mined: Boolean(out),
      ...(ok ? {} : { reason: JSON.stringify(sent) }),
    });
    expect(ok, JSON.stringify(sent)).toBe(true);
  });
});
