// Manual Kaspa TESTNET-10 run of the escrow: fund -> release and fund -> refund.
// See docs/testnet-runbook.md for the full walk-through. Testnet only: the
// network is fixed to testnet-10 and every address is checked to be kaspatest:.
//
//   npm run testnet -- keys                        make 3 throwaway testnet keys (gitignored)
//   npm run testnet -- status                      node, DAA score, client balance
//   npm run testnet -- escrow --name <n> --spec <milestone.json> --lock-in <seconds>
//   npm run testnet -- fund --name <n> --amount <TKAS>
//   npm run testnet -- release --name <n> --proof <proof.json> --trusted-key <base64>
//   npm run testnet -- settle --name <n> --to-contractor <TKAS>
//                                                  dispute settlement: client + contractor sign, no verifier
//   npm run testnet -- refund --name <n>           waits for the lock time, then refunds
//   npm run testnet -- refund --name <n> --submit-early-for-negative-test
//                                                  TESTNET ONLY: submits the refund before the lock time
//                                                  and expects the node to reject it (exits 1 if accepted)
//
// StimuliEscrow (ADR 0002, issue #31): add --escrow stimuli to `escrow`; later
// commands read the kind from the saved state.
//   npm run testnet -- escrow --escrow stimuli --name <n> --spec <milestone.json> --lock-in <seconds> --amount <TKAS principal>
//   npm run testnet -- fund --name <n>             funds principal + fee reserve (no --amount)
//   npm run testnet -- release --name <n> --proof <proof.json> --trusted-key <base64>   releaseToContractor
//   npm run testnet -- refund-client --name <n> --dispute-resolution <id> --attestation <att.json> --trusted-key <base64>
//                                                  refundClient (client + verifier, written dispute resolution)
//   npm run testnet -- settle --name <n> --to-contractor <TKAS>                          mutualSettle
//   npm run testnet -- refund --name <n> [--submit-early-for-negative-test]             refundAfterDeadline
// StimuliEscrow spends are version-1 transactions; HardKAS reports covenants as
// not yet evidenced on testnet-10, so a node may refuse them (record what happens
// in docs/testnet-runbook.md).
//
// Options: --rpc <wss://...> to use a specific testnet-10 node instead of the
// public resolver. Keys come from STIMULI_TESTNET_{CLIENT,CONTRACTOR,VERIFIER}_KEY
// or .stimuli-testnet/keys.json (created by `keys`, mode 0600, gitignored).
// Never put a key that holds mainnet coins here.
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { buildEscrow, checkRefundLockTime, type Escrow, type EscrowParams } from "../src/kaspa/escrow.ts";
import { loadKaspaSdk, type KaspaSdk, type SdkPrivateKey, type SdkTransaction } from "../src/kaspa/sdk.ts";
import {
  assertTestnetAddress,
  buildFundingTransaction,
  buildRefundTransaction,
  assertEarlyRefundNegativeTest,
  buildDisputeSettlement,
  buildReleaseTransaction,
  estimateSpendFee,
  finalizeRefund,
  finalizeRelease,
  signEscrowInput,
  signFundingTransaction,
  verifierCosign,
  type EscrowUtxo,
  type P2pkUtxo,
  type SpendRequest,
} from "../src/kaspa/transactions.ts";
import { buildStimuliEscrow, type StimuliEscrow, type StimuliEscrowParams } from "../src/kaspa/stimuli-escrow.ts";
import {
  assertEarlyStimuliRefundNegativeTest,
  buildStimuliFundingTransaction,
  buildStimuliSpend,
  finalizeStimuliSpend,
  signStimuliInput,
  stimuliVerifierCosign,
  type BuiltStimuliSpend,
} from "../src/kaspa/stimuli-transactions.ts";
import { verifyProof, type MilestoneProof } from "../src/proof.ts";
import type { EscrowKeyAttestation } from "../src/attestation.ts";
import { loadSpec, specHash } from "../src/spec.ts";
import { loadBundledSdnList } from "../src/compliance/screening.ts";

const NETWORK = "kaspa-testnet-10" as const;
const NETWORK_ID = "testnet-10";
const DIR = ".stimuli-testnet";
const SOMPI_PER_KAS = 100_000_000n;
const DAA_PER_SECOND = 10n;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    name: { type: "string" },
    spec: { type: "string" },
    "lock-in": { type: "string" },
    amount: { type: "string" },
    proof: { type: "string" },
    "trusted-key": { type: "string" },
    rpc: { type: "string" },
    "to-contractor": { type: "string" },
    "submit-early-for-negative-test": { type: "boolean", default: false },
    escrow: { type: "string", default: "p2sh" },
    "dispute-resolution": { type: "string" },
    attestation: { type: "string" },
  },
});

// Minimal typing of the SDK's RPC client (kaspa.d.ts v2.1.0).
interface RpcUtxo {
  readonly address?: { toString(): string };
  readonly outpoint: { readonly transactionId: string; readonly index: number };
  readonly amount: bigint;
  readonly blockDaaScore: bigint;
  readonly isCoinbase: boolean;
}
interface RpcClient {
  readonly url: string;
  connect(opts?: unknown): Promise<void>;
  disconnect(): Promise<void>;
  getServerInfo(): Promise<{ serverVersion: string; networkId: string; isSynced: boolean; hasUtxoIndex: boolean; virtualDaaScore: bigint }>;
  getBlockDagInfo(): Promise<{ virtualDaaScore: bigint; network: string; pastMedianTime: bigint }>;
  getUtxosByAddresses(addresses: string[]): Promise<{ entries: RpcUtxo[] }>;
  submitTransaction(req: { transaction: SdkTransaction; allowOrphan?: boolean }): Promise<{ transactionId: string }>;
}
type RpcSdk = KaspaSdk & {
  RpcClient: new (cfg: { url?: string; resolver?: unknown; networkId: string; encoding?: unknown }) => RpcClient;
  Resolver: new () => unknown;
  Encoding: { Borsh: unknown };
};

interface Keys {
  client: string;
  contractor: string;
  verifier: string;
}

function loadKeys(): Keys {
  const env = {
    client: process.env.STIMULI_TESTNET_CLIENT_KEY,
    contractor: process.env.STIMULI_TESTNET_CONTRACTOR_KEY,
    verifier: process.env.STIMULI_TESTNET_VERIFIER_KEY,
  };
  const keys: Keys =
    env.client && env.contractor && env.verifier ? (env as Keys) : (JSON.parse(readFileSync(join(DIR, "keys.json"), "utf8")) as Keys);
  for (const [k, v] of Object.entries(keys)) if (!/^[0-9a-f]{64}$/.test(v)) throw new Error(`${k} key must be 64 lowercase hex chars`);
  return keys;
}

interface StimuliState {
  kind: "stimuli";
  params: Omit<StimuliEscrowParams, "principalSompi" | "refundAtMs"> & { principalSompi: string; refundAtMs: string };
  escrow: StimuliEscrow;
  fundingTxId?: string;
  releaseTxId?: string;
  refundClientTxId?: string;
  settleTxId?: string;
  refundTxId?: string;
  earlyRefundRejection?: { at: string; pastMedianTime: string; refundAt: string; txId: string; node: string; error: string };
}

interface State {
  kind?: "p2sh";
  params: Omit<EscrowParams, "refundLockTime"> & { refundLockTime: string };
  escrow: Escrow;
  fundingTxId?: string;
  releaseTxId?: string;
  settleTxId?: string;
  refundTxId?: string;
  earlyRefundRejection?: { at: string; virtualDaaScore: string; lockTime: string; txId: string; node: string; error: string };
}

const statePath = (name: string) => join(DIR, `escrow-${name.replace(/[^a-z0-9-]/gi, "_")}.json`);
const readState = (name: string): State | StimuliState => JSON.parse(readFileSync(statePath(name), "utf8")) as State | StimuliState;
const writeState = (name: string, s: State | StimuliState) => writeFileSync(statePath(name), JSON.stringify(s, null, 2) + "\n");
const stimuliParamsOf = (s: StimuliState): StimuliEscrowParams => ({
  ...s.params,
  principalSompi: BigInt(s.params.principalSompi),
  refundAtMs: BigInt(s.params.refundAtMs),
});
const paramsOf = (s: State): EscrowParams => ({ ...s.params, refundLockTime: BigInt(s.params.refundLockTime) });

function need(name: string, v: string | undefined): string {
  if (!v) throw new Error(`--${name} is required`);
  return v;
}

async function connect(sdk: RpcSdk): Promise<RpcClient> {
  const rpc = values.rpc
    ? new sdk.RpcClient({ url: values.rpc, networkId: NETWORK_ID, encoding: sdk.Encoding.Borsh })
    : new sdk.RpcClient({ resolver: new sdk.Resolver(), networkId: NETWORK_ID, encoding: sdk.Encoding.Borsh });
  await rpc.connect({ timeoutDuration: 15000, blockAsyncConnect: true });
  const info = await rpc.getServerInfo();
  if (info.networkId !== NETWORK_ID) throw new Error(`node ${rpc.url} is on ${info.networkId}, not ${NETWORK_ID}; refusing`);
  if (!info.isSynced) throw new Error(`node ${rpc.url} is not synced`);
  if (!info.hasUtxoIndex) throw new Error(`node ${rpc.url} has no UTXO index`);
  console.error(`connected to ${rpc.url} (kaspad ${info.serverVersion}, ${info.networkId}, DAA ${info.virtualDaaScore})`);
  return rpc;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitForUtxo(rpc: RpcClient, address: string, txId: string, timeoutMs = 120_000): Promise<RpcUtxo> {
  const start = Date.now();
  for (;;) {
    const { entries } = await rpc.getUtxosByAddresses([address]);
    const hit = entries.find((e) => e.outpoint.transactionId === txId);
    if (hit) return hit;
    if (Date.now() - start > timeoutMs) throw new Error(`no UTXO from ${txId} at ${address} after ${timeoutMs / 1000}s`);
    await sleep(2000);
  }
}

function escrowUtxo(e: RpcUtxo): EscrowUtxo {
  return { transactionId: e.outpoint.transactionId, index: e.outpoint.index, amountSompi: e.amount, blockDaaScore: e.blockDaaScore };
}

async function findEscrowUtxo(rpc: RpcClient, s: State | StimuliState): Promise<EscrowUtxo> {
  if (!s.fundingTxId) throw new Error("escrow is not funded yet (run fund)");
  return escrowUtxo(await waitForUtxo(rpc, s.escrow.address, s.fundingTxId));
}

function tkas(v: string): bigint {
  if (!/^\d+(\.\d{1,8})?$/.test(v)) throw new Error(`${v} is not a TKAS amount, e.g. 2.5`);
  const [whole, frac = ""] = v.split(".");
  const sompi = BigInt(whole) * SOMPI_PER_KAS + BigInt(frac.padEnd(8, "0"));
  if (sompi <= 0n || sompi > 1000n * SOMPI_PER_KAS) throw new Error("amount must be between 0 and 1000 TKAS");
  return sompi;
}

/** fund / release / refund-client / settle / refund for a StimuliEscrow (ADR 0002). */
async function stimuliCommand(
  cmd: string,
  rpc: RpcClient,
  sdk: RpcSdk,
  priv: Record<keyof Keys, SdkPrivateKey>,
  addr: (who: keyof Keys) => string,
  name: string,
  s: StimuliState,
): Promise<void> {
  const params = stimuliParamsOf(s);
  const escrow = s.escrow;
  const submit = async (built: BuiltStimuliSpend, step: string, to: string): Promise<string> => {
    const { transactionId } = await rpc.submitTransaction({ transaction: built.tx, allowOrphan: false });
    console.log(
      JSON.stringify(
        {
          step,
          entry: built.entry,
          txId: transactionId,
          outputsSompi: built.outputs.map((o) => o.amountSompi.toString()),
          feeSompi: built.feeSompi.toString(),
        },
        null,
        2,
      ),
    );
    await waitForUtxo(rpc, to, transactionId);
    console.error(`${step}: payout UTXO visible on the node`);
    return transactionId;
  };
  const verifierRequest = (trusted: string) => ({ denylist: new Set(loadBundledSdnList().denylist), trustedProofKeys: [trusted] });

  if (cmd === "fund") {
    if (values.amount) throw new Error("a StimuliEscrow is funded with principal + fee reserve; --amount is set at `escrow`");
    const { entries } = await rpc.getUtxosByAddresses([addr("client")]);
    const utxos: P2pkUtxo[] = entries
      .filter((e) => !e.isCoinbase)
      .map((e) => ({ ...escrowUtxo(e), address: addr("client") }))
      .sort((a, b) => (b.amountSompi > a.amountSompi ? 1 : -1));
    const picked: P2pkUtxo[] = [];
    for (const u of utxos) {
      picked.push(u);
      if (picked.reduce((a, x) => a + x.amountSompi, 0n) > params.principalSompi + SOMPI_PER_KAS / 10n) break;
    }
    const { tx, feeSompi, amountSompi } = buildStimuliFundingTransaction(sdk, {
      escrow,
      params,
      utxos: picked,
      changeAddress: addr("client"),
    });
    const signed = signFundingTransaction(sdk, tx, [priv.client]);
    const { transactionId } = await rpc.submitTransaction({ transaction: signed, allowOrphan: false });
    s.fundingTxId = transactionId;
    writeState(name, s);
    console.log(
      JSON.stringify(
        { step: "fund", txId: transactionId, escrow: escrow.address, amountSompi: amountSompi.toString(), feeSompi: feeSompi.toString() },
        null,
        2,
      ),
    );
    await waitForUtxo(rpc, escrow.address, transactionId);
    console.error("escrow UTXO visible on the node");
    return;
  }

  const utxo = await findEscrowUtxo(rpc, s);

  if (cmd === "release") {
    const proof = JSON.parse(readFileSync(need("proof", values.proof), "utf8")) as MilestoneProof;
    const trusted = need("trusted-key", values["trusted-key"]);
    const check = verifyProof(proof, { trustedKeys: [trusted], escrowKey: params.verifierPubKey });
    if (!check.valid) throw new Error(`proof is not valid: ${check.reasons.join("; ")}`);
    const built = buildStimuliSpend(sdk, { escrow, params, utxo, entry: "releaseToContractor" });
    const contractor = signStimuliInput(sdk, built, params, "contractor", priv.contractor);
    const verifier = stimuliVerifierCosign(
      sdk,
      built,
      escrow,
      params,
      priv.verifier,
      {
        proof: { valid: true, specSha256: proof.payload.specSha256, verifierEscrowKey: proof.payload.verifierEscrowKey },
        escrowKeyAttestation: proof.escrowKeyAttestation,
      },
      verifierRequest(trusted),
    );
    finalizeStimuliSpend(built, escrow, { contractor, verifier });
    s.releaseTxId = await submit(built, "release", params.contractorPayoutAddress);
    writeState(name, s);
    return;
  }

  if (cmd === "refund-client") {
    const id = need("dispute-resolution", values["dispute-resolution"]);
    const trusted = need("trusted-key", values["trusted-key"]);
    // the proof key's attestation of the verifier's escrow key (`stimulian attest-escrow-key`)
    const attestation = JSON.parse(readFileSync(need("attestation", values.attestation), "utf8")) as EscrowKeyAttestation;
    const built = buildStimuliSpend(sdk, { escrow, params, utxo, entry: "refundClient" });
    const client = signStimuliInput(sdk, built, params, "client", priv.client);
    const verifier = stimuliVerifierCosign(
      sdk,
      built,
      escrow,
      params,
      priv.verifier,
      { disputeResolutionId: id, escrowKeyAttestation: attestation },
      verifierRequest(trusted),
    );
    finalizeStimuliSpend(built, escrow, { client, verifier });
    s.refundClientTxId = await submit(built, "refund-client", params.clientPayoutAddress);
    writeState(name, s);
    return;
  }

  if (cmd === "settle") {
    const toContractorSompi = BigInt(Math.round(Number(need("to-contractor", values["to-contractor"])) * 1e8));
    const built = buildStimuliSpend(sdk, { escrow, params, utxo, entry: "mutualSettle", toContractorSompi });
    finalizeStimuliSpend(built, escrow, {
      client: signStimuliInput(sdk, built, params, "client", priv.client),
      contractor: signStimuliInput(sdk, built, params, "contractor", priv.contractor),
    });
    s.settleTxId = await submit(built, "settle", built.outputs[0].address);
    writeState(name, s);
    return;
  }

  if (cmd === "refund") {
    const info = await rpc.getServerInfo();
    let { pastMedianTime } = await rpc.getBlockDagInfo();
    if (values["submit-early-for-negative-test"]) {
      assertEarlyStimuliRefundNegativeTest(info.networkId, params, pastMedianTime);
    } else {
      // The node accepts a timestamp lock time only once it is below its past median time.
      while (pastMedianTime <= params.refundAtMs + 1000n) {
        const left = (params.refundAtMs + 1000n - pastMedianTime) / 1000n;
        console.error(`waiting for refundAt ${escrow.refundAt} (past median time ${pastMedianTime}, about ${left}s)`);
        await sleep(Math.min(Number(left) * 1000 + 1000, 15_000));
        ({ pastMedianTime } = await rpc.getBlockDagInfo());
      }
    }
    const built = buildStimuliSpend(sdk, { escrow, params, utxo, entry: "refundAfterDeadline" });
    finalizeStimuliSpend(built, escrow, { client: signStimuliInput(sdk, built, params, "client", priv.client) });
    if (!values["submit-early-for-negative-test"]) {
      s.refundTxId = await submit(built, "refund", params.clientPayoutAddress);
      writeState(name, s);
      return;
    }
    let accepted: string | undefined;
    try {
      accepted = (await rpc.submitTransaction({ transaction: built.tx, allowOrphan: false })).transactionId;
    } catch (e) {
      s.earlyRefundRejection = {
        at: new Date().toISOString(),
        pastMedianTime: pastMedianTime.toString(),
        refundAt: params.refundAtMs.toString(),
        txId: built.tx.id,
        node: rpc.url,
        error: e instanceof Error ? e.message : String(e),
      };
      writeState(name, s);
      console.log(JSON.stringify({ step: "early-refund", rejected: true, ...s.earlyRefundRejection }, null, 2));
      return;
    }
    s.refundTxId = accepted;
    writeState(name, s);
    throw new Error(`node ACCEPTED refundAfterDeadline before refundAt (tx ${accepted}); this is a bug, report it`);
  }

  throw new Error(`unknown command ${cmd} for a StimuliEscrow; see the header of scripts/testnet-escrow.ts`);
}

async function main(): Promise<void> {
  const cmd = positionals[0];
  mkdirSync(DIR, { recursive: true, mode: 0o700 });

  if (cmd === "keys") {
    const path = join(DIR, "keys.json");
    if (existsSync(path)) throw new Error(`${path} already exists; delete it first to make new keys`);
    const keys: Keys = { client: "", contractor: "", verifier: "" };
    for (const k of Object.keys(keys) as (keyof Keys)[]) keys[k] = randomBytes(32).toString("hex");
    writeFileSync(path, JSON.stringify(keys, null, 2) + "\n", { mode: 0o600 });
    console.error(`wrote throwaway TESTNET keys to ${path} (gitignored); never fund these with mainnet coins`);
  }

  const sdk = loadKaspaSdk() as RpcSdk;
  const keys = loadKeys();
  const priv: Record<keyof Keys, SdkPrivateKey> = {
    client: new sdk.PrivateKey(keys.client),
    contractor: new sdk.PrivateKey(keys.contractor),
    verifier: new sdk.PrivateKey(keys.verifier),
  };
  const addr = (who: keyof Keys) => priv[who].toAddress(NETWORK_ID).toString();
  for (const who of Object.keys(priv) as (keyof Keys)[]) assertTestnetAddress(addr(who), `${who} address`);

  if (cmd === "keys") {
    for (const who of Object.keys(priv) as (keyof Keys)[]) {
      console.log(`${who.padEnd(10)} ${addr(who)}  x-only ${priv[who].toKeypair().xOnlyPublicKey}`);
    }
    console.log(`\nFund the client address from the testnet-10 faucet: ${addr("client")}`);
    return;
  }

  if (cmd === "escrow") {
    const name = need("name", values.name);
    const spec = loadSpec(need("spec", values.spec));
    if (spec.payout.network !== NETWORK) throw new Error(`spec payout network is ${spec.payout.network}; this run is ${NETWORK} only`);
    const lockIn = BigInt(need("lock-in", values["lock-in"]));
    if (lockIn <= 0n) throw new Error("--lock-in must be a positive number of seconds");
    if (values.escrow !== "p2sh" && values.escrow !== "stimuli") throw new Error("--escrow must be p2sh or stimuli");
    if (values.escrow === "stimuli") {
      // refundAt is Unix ms (tx.time), checked by the node against its past median time
      const principalSompi = tkas(need("amount", values.amount));
      const refundAtMs = BigInt(Date.now()) + lockIn * 1000n;
      for (const w of checkRefundLockTime(refundAtMs)) console.error(`warning: ${w}`);
      const params: StimuliEscrowParams = {
        specSha256: specHash(spec),
        clientPubKey: priv.client.toKeypair().xOnlyPublicKey,
        contractorPubKey: priv.contractor.toKeypair().xOnlyPublicKey,
        verifierPubKey: priv.verifier.toKeypair().xOnlyPublicKey,
        clientPayoutAddress: addr("client"),
        contractorPayoutAddress: addr("contractor"),
        principalSompi,
        refundAtMs,
        network: NETWORK,
      };
      const escrow = buildStimuliEscrow(params);
      const state: StimuliState = {
        kind: "stimuli",
        params: { ...params, principalSompi: principalSompi.toString(), refundAtMs: refundAtMs.toString() },
        escrow,
      };
      writeState(name, state);
      console.log(
        JSON.stringify(
          { name, escrow: "stimuli", address: escrow.address, principalSompi: escrow.principalSompi, refundAt: escrow.refundAt },
          null,
          2,
        ),
      );
      return;
    }
    const rpc = await connect(sdk);
    try {
      const { virtualDaaScore } = await rpc.getBlockDagInfo();
      const refundLockTime = virtualDaaScore + lockIn * DAA_PER_SECOND;
      for (const w of checkRefundLockTime(refundLockTime, BigInt(Date.now()), virtualDaaScore)) console.error(`warning: ${w}`);
      const params: EscrowParams = {
        specSha256: specHash(spec),
        clientPubKey: priv.client.toKeypair().xOnlyPublicKey,
        contractorPubKey: priv.contractor.toKeypair().xOnlyPublicKey,
        verifierPubKey: priv.verifier.toKeypair().xOnlyPublicKey,
        refundLockTime,
        network: NETWORK,
      };
      const escrow = buildEscrow(params);
      writeState(name, { params: { ...params, refundLockTime: refundLockTime.toString() }, escrow });
      console.log(
        JSON.stringify(
          { name, address: escrow.address, refundLockTime: refundLockTime.toString(), currentDaa: virtualDaaScore.toString() },
          null,
          2,
        ),
      );
    } finally {
      await rpc.disconnect();
    }
    return;
  }

  const rpc = await connect(sdk);
  try {
    if (cmd === "status") {
      const { entries } = await rpc.getUtxosByAddresses([addr("client")]);
      const total = entries.reduce((a, e) => a + e.amount, 0n);
      console.log(JSON.stringify({ client: addr("client"), utxos: entries.length, balanceSompi: total.toString() }, null, 2));
      return;
    }

    const name = need("name", values.name);
    const loaded = readState(name);
    if (loaded.kind === "stimuli") return await stimuliCommand(cmd, rpc, sdk, priv, addr, name, loaded);
    const s = loaded;
    const params = paramsOf(s);

    if (cmd === "fund") {
      const amount = BigInt(Math.round(Number(need("amount", values.amount)) * 1e8));
      if (amount <= 0n || amount > 1000n * SOMPI_PER_KAS) throw new Error("--amount must be between 0 and 1000 TKAS");
      const { entries } = await rpc.getUtxosByAddresses([addr("client")]);
      const utxos: P2pkUtxo[] = entries
        .filter((e) => !e.isCoinbase)
        .map((e) => ({ ...escrowUtxo(e), address: addr("client") }))
        .sort((a, b) => (b.amountSompi > a.amountSompi ? 1 : -1));
      const picked: P2pkUtxo[] = [];
      for (const u of utxos) {
        picked.push(u);
        if (picked.reduce((a, x) => a + x.amountSompi, 0n) > amount + SOMPI_PER_KAS / 10n) break;
      }
      const { tx, feeSompi } = buildFundingTransaction(sdk, {
        escrow: s.escrow,
        params,
        amountSompi: amount,
        utxos: picked,
        changeAddress: addr("client"),
      });
      const signed = signFundingTransaction(sdk, tx, [priv.client]);
      const { transactionId } = await rpc.submitTransaction({ transaction: signed, allowOrphan: false });
      s.fundingTxId = transactionId;
      writeState(name, s);
      console.log(
        JSON.stringify(
          { step: "fund", txId: transactionId, escrow: s.escrow.address, amountSompi: amount.toString(), feeSompi: feeSompi.toString() },
          null,
          2,
        ),
      );
      await waitForUtxo(rpc, s.escrow.address, transactionId);
      console.error("escrow UTXO visible on the node");
      return;
    }

    if (cmd === "release") {
      const proof = JSON.parse(readFileSync(need("proof", values.proof), "utf8")) as MilestoneProof;
      const trusted = need("trusted-key", values["trusted-key"]);
      // The proof must name this escrow's verifier key and carry the proof key's
      // attestation of it (issue #30; `stimulian attest-escrow-key`, then `prove --escrow-attestation`).
      const check = verifyProof(proof, { trustedKeys: [trusted], escrowKey: params.verifierPubKey });
      if (!check.valid) throw new Error(`proof is not valid: ${check.reasons.join("; ")}`);
      const utxo = await findEscrowUtxo(rpc, s);
      const probe: SpendRequest = {
        escrow: s.escrow,
        params,
        utxo,
        outputs: [{ address: addr("contractor"), amountSompi: utxo.amountSompi - SOMPI_PER_KAS / 100n }],
      };
      const fee = estimateSpendFee(sdk, probe, "release");
      const { tx, feeSompi } = buildReleaseTransaction(sdk, {
        ...probe,
        outputs: [{ address: addr("contractor"), amountSompi: utxo.amountSompi - fee }],
      });
      const contractorSig = signEscrowInput(sdk, tx, params, "contractor", priv.contractor);
      const verifierSig = verifierCosign(
        sdk,
        tx,
        params,
        priv.verifier,
        {
          cosignWith: "contractor",
          contractorAddress: addr("contractor"),
          clientAddress: addr("client"),
          proof: { valid: true, specSha256: proof.payload.specSha256, verifierEscrowKey: proof.payload.verifierEscrowKey },
          escrowKeyAttestation: proof.escrowKeyAttestation,
        },
        { denylist: new Set(loadBundledSdnList().denylist), trustedProofKeys: [trusted] },
      );
      finalizeRelease(tx, s.escrow, { contractor: contractorSig, verifier: verifierSig });
      const { transactionId } = await rpc.submitTransaction({ transaction: tx, allowOrphan: false });
      s.releaseTxId = transactionId;
      writeState(name, s);
      console.log(JSON.stringify({ step: "release", txId: transactionId, to: addr("contractor"), feeSompi: feeSompi.toString() }, null, 2));
      await waitForUtxo(rpc, addr("contractor"), transactionId);
      console.error("contractor UTXO visible on the node");
      return;
    }

    if (cmd === "settle") {
      const share = need("to-contractor", values["to-contractor"]);
      if (!/^\d+(\.\d{1,8})?$/.test(share)) throw new Error("--to-contractor must be a TKAS amount, e.g. 2.5");
      const [whole, frac = ""] = share.split(".");
      const toContractorSompi = BigInt(whole) * SOMPI_PER_KAS + BigInt(frac.padEnd(8, "0"));
      const utxo = await findEscrowUtxo(rpc, s);
      const { tx, feeSompi } = buildDisputeSettlement(sdk, {
        escrow: s.escrow,
        params,
        utxo,
        contractorAddress: addr("contractor"),
        clientAddress: addr("client"),
        toContractorSompi,
      });
      // Both parties sign; the verifier is not involved (policy path 3 in src/kaspa/policy.ts).
      finalizeRelease(tx, s.escrow, {
        client: signEscrowInput(sdk, tx, params, "client", priv.client),
        contractor: signEscrowInput(sdk, tx, params, "contractor", priv.contractor),
      });
      const { transactionId } = await rpc.submitTransaction({ transaction: tx, allowOrphan: false });
      s.settleTxId = transactionId;
      writeState(name, s);
      const outputs = tx.outputs.map((o) => o.value.toString());
      console.log(JSON.stringify({ step: "settle", txId: transactionId, outputsSompi: outputs, feeSompi: feeSompi.toString() }, null, 2));
      await waitForUtxo(rpc, addr("contractor"), transactionId).catch(() => waitForUtxo(rpc, addr("client"), transactionId));
      console.error("settlement UTXO visible on the node");
      return;
    }

    if (cmd === "refund" && values["submit-early-for-negative-test"]) {
      // Negative check: the node must refuse a refund whose lock time has not
      // been reached. Testnet only, opt-in, and refused if the lock time has
      // already passed (that would be a real refund).
      const info = await rpc.getServerInfo();
      const { virtualDaaScore } = await rpc.getBlockDagInfo();
      assertEarlyRefundNegativeTest(info.networkId, params, virtualDaaScore);
      const utxo = await findEscrowUtxo(rpc, s);
      const probe: SpendRequest = {
        escrow: s.escrow,
        params,
        utxo,
        outputs: [{ address: addr("client"), amountSompi: utxo.amountSompi - SOMPI_PER_KAS / 100n }],
      };
      const fee = estimateSpendFee(sdk, probe, "refund");
      const { tx } = buildRefundTransaction(sdk, { ...probe, outputs: [{ address: addr("client"), amountSompi: utxo.amountSompi - fee }] });
      finalizeRefund(tx, s.escrow, signEscrowInput(sdk, tx, params, "client", priv.client));
      console.error(`submitting refund early: lock time ${params.refundLockTime}, DAA now ${virtualDaaScore}; expecting a rejection`);
      let accepted: string | undefined;
      try {
        accepted = (await rpc.submitTransaction({ transaction: tx, allowOrphan: false })).transactionId;
      } catch (e) {
        const error = e instanceof Error ? e.message : String(e);
        s.earlyRefundRejection = {
          at: new Date().toISOString(),
          virtualDaaScore: virtualDaaScore.toString(),
          lockTime: params.refundLockTime.toString(),
          txId: tx.id,
          node: rpc.url,
          error,
        };
        writeState(name, s);
        console.log(JSON.stringify({ step: "early-refund", rejected: true, ...s.earlyRefundRejection }, null, 2));
        return;
      }
      s.refundTxId = accepted;
      writeState(name, s);
      throw new Error(`node ACCEPTED a refund before its lock time (tx ${accepted}); this is a bug, report it`);
    }

    if (cmd === "refund") {
      const utxo = await findEscrowUtxo(rpc, s);
      // The node accepts a transaction only once its lock time is below the
      // virtual DAA score; wait with a small margin.
      for (;;) {
        const { virtualDaaScore } = await rpc.getBlockDagInfo();
        if (virtualDaaScore > params.refundLockTime + 20n) break;
        const left = (params.refundLockTime + 20n - virtualDaaScore) / DAA_PER_SECOND;
        console.error(`waiting for DAA ${params.refundLockTime} (now ${virtualDaaScore}, about ${left}s)`);
        await sleep(Math.min(Number(left) * 1000 + 1000, 15_000));
      }
      const probe: SpendRequest = {
        escrow: s.escrow,
        params,
        utxo,
        outputs: [{ address: addr("client"), amountSompi: utxo.amountSompi - SOMPI_PER_KAS / 100n }],
      };
      const fee = estimateSpendFee(sdk, probe, "refund");
      const { tx, feeSompi } = buildRefundTransaction(sdk, {
        ...probe,
        outputs: [{ address: addr("client"), amountSompi: utxo.amountSompi - fee }],
      });
      finalizeRefund(tx, s.escrow, signEscrowInput(sdk, tx, params, "client", priv.client));
      const { transactionId } = await rpc.submitTransaction({ transaction: tx, allowOrphan: false });
      s.refundTxId = transactionId;
      writeState(name, s);
      console.log(
        JSON.stringify(
          {
            step: "refund",
            txId: transactionId,
            to: addr("client"),
            lockTime: params.refundLockTime.toString(),
            feeSompi: feeSompi.toString(),
          },
          null,
          2,
        ),
      );
      return;
    }

    throw new Error(`unknown command ${cmd ?? "(none)"}; see the header of scripts/testnet-escrow.ts`);
  } finally {
    await rpc.disconnect();
  }
}

main().then(
  () => process.exit(0),
  (e: unknown) => {
    console.error(`testnet: ${(e as Error).message}`);
    process.exit(1);
  },
);
