// StimuliEscrow (contracts/stimuli-escrow.sil, ADR 0002): locking script,
// address and entry signature scripts, built from the committed silverc
// artifact. Testnet only. Behind `--escrow stimuli`; the P2SH escrow in
// ./escrow.ts stays the default.
//
// How the script is built without running a compiler:
//   contracts/stimuli-escrow.compiled.json is the pinned silverc v1.0.0's output
//   for one fixed set of constructor arguments (FIXTURE_TERMS below), made by
//   `npm run silverc:compile` and re-checked against silverc in CI
//   (test/stimuli-escrow.test.ts, SILVERC). silverc inlines each constructor
//   argument as a data push wherever the contract reads it, so the artifact is
//   a template: every push equal to a fixture argument is a slot, everything
//   else is fixed bytecode. A real escrow's script is the template with each
//   slot pushed (canonically) with that escrow's argument. The CI test compiles
//   random argument sets with silverc and requires byte equality, including the
//   cases that change push widths (small ints as OP_n, P2SH payout scripts).
//
// The lock is pay-to-script-hash of that script (as HardKAS's silverP2shLock):
// OP_BLAKE2B <blake2b-256(script)> OP_EQUAL. An entry is called with the
// signature script <args in parameter order> <dispatch tag> <script>
// (silverscript-abi encode_contract_entry_sig_script, HardKAS
// encodeSilverEntryArgs + payToScriptHashSignatureScript).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { blake2b } from "./blake2b.ts";
import { decodeAddress, encodeAddress, PREFIX, VERSION, type Network } from "./address.ts";
import {
  LOCK_TIME_THRESHOLD_MS,
  scriptPublicKeyForAddress,
  STIMULI_ESCROW_CONTRACT,
  stimuliEscrowConstructorArgs,
  type SilverArg,
} from "./hardkas-mapping.ts";
import { decodeScriptNum, hex, OP, ScriptBuilder, scriptNum, tokenize } from "./script.ts";
import { MAINNET_REFUSED } from "../compliance/gates.ts";

export const STIMULI_ESCROW_SOURCE = new URL("../../contracts/stimuli-escrow.sil", import.meta.url);
export const STIMULI_ESCROW_ARTIFACT = new URL("../../contracts/stimuli-escrow.compiled.json", import.meta.url);

/** The compiler the artifact comes from (HardKAS packages/core/src/toolchains.ts, SILVERC_REFERENCES). */
export const SILVERC_PIN = Object.freeze({
  repository: "kaspanet/silverscript",
  releaseTag: "v1.0.0",
  commit: "3ed973335b59269293564805cc2c58a14595ec03",
  languageVersion: "0.1.0",
  // `${process.platform}-${process.arch}`: release asset, its SHA-256, and the SHA-256 of the extracted silverc.
  assets: Object.freeze({
    "linux-x64": {
      asset: "silverc-linux-x86_64.tar.gz",
      assetSha256: "058ffa17a390526f27280752f864b1bd680217cded14dfc5b7fd168d7e943fb5",
      binarySha256: "4d205f9bb095ae6c9027cebdcf748f7ea472f8785b054e94d8124ee7bafb84cc",
    },
    "linux-arm64": {
      asset: "silverc-linux-arm64.tar.gz",
      assetSha256: "6f8cf9a1eaf2904fa75c1b1ff85a1803a4d4939325de00431b6b05e20854083f",
      binarySha256: "4924a6a5fdb6ee1d41048ed092b5d6a751213f64e8034bb431a333760179b867",
    },
    "darwin-arm64": {
      asset: "silverc-darwin-arm64.tar.gz",
      assetSha256: "49e699f7df23805b3948b487fb9688f3ab4022fdc467fbb12c80850359f7eaa8",
      binarySha256: "7c2de56032076a8ee9af883c9df12a7703bf1c3daf3e6904b6eb8e48071126a5",
    },
    "darwin-x64": {
      asset: "silverc-darwin-x86_64.tar.gz",
      assetSha256: "c6e19c016070f65aa9a028d516ec1784695e9e3794c0a40f7d3d10d691aa419b",
      binarySha256: "1aba34bf4fcc3c03817cf902582cd3e00856821a327f472cfaf2f9253d04a441",
    },
  } as Record<string, { asset: string; assetSha256: string; binarySha256: string }>),
});

export const STIMULI_ENTRIES = ["releaseToContractor", "refundClient", "mutualSettle", "refundAfterDeadline"] as const;
export type StimuliEntry = (typeof STIMULI_ENTRIES)[number];
export type StimuliSigner = "client" | "contractor" | "verifier";

const TESTNETS = new Set<Network>(["kaspa-testnet-10", "kaspa-testnet-11"]);

/** Everything the StimuliEscrow script binds. */
export interface StimuliEscrowParams {
  specSha256: string; // 64 lowercase hex
  clientPubKey: string; // 32-byte x-only Schnorr keys, hex
  contractorPubKey: string;
  verifierPubKey: string;
  clientPayoutAddress: string; // kaspatest: address refunds pay
  contractorPayoutAddress: string; // kaspatest: address the release pays
  principalSompi: bigint; // exactly what every entry pays out
  refundAtMs: bigint; // Unix ms; refundAfterDeadline needs tx.time >= refundAtMs
  network: Network;
}

export interface StimuliEscrow {
  kind: "stimuli";
  contract: typeof STIMULI_ESCROW_CONTRACT;
  network: Network;
  address: string;
  redeemScript: string; // hex, the contract bytecode
  scriptPublicKey: string; // hex, version 0
  principalSompi: string;
  refundAtMs: string;
  refundAt: string; // ISO
  clientPayoutAddress: string;
  contractorPayoutAddress: string;
  entries: Record<StimuliEntry, { dispatchTag: string; signers: StimuliSigner[] }>;
  artifact: { sha256: string; sourceSha256: string; compiler: string };
}

// ---------------------------------------------------------------- artifact

/** The committed artifact (a subset of silverc's JSON, plus how it was made). */
export interface CompiledArtifact {
  schema: "stimuli.silverc-artifact/v1";
  contract: string;
  source: string;
  sourceSha256: string;
  compiler: { repository: string; releaseTag: string; commit: string; languageVersion: string; schemaVersion: number };
  // The fixture arguments, as silverc was given them (bytes as hex).
  constructorArgs: ({ kind: "bytes"; hex: string } | { kind: "int"; value: string })[];
  entries: Record<string, { dispatchTag: string; params: { name: string; type: string }[] }>;
  bytecode: string;
  templateHash: string;
}

// Fixture arguments the artifact is compiled with. Each is distinct from every
// other push in the contract, so the template can find its slots. They are not
// keys anyone holds; the escrow they describe is never funded.
export const FIXTURE_TERMS = Object.freeze({
  specSha256: "5a".repeat(32),
  clientPubKey: "c1".repeat(32),
  contractorPubKey: "c2".repeat(32),
  verifierPubKey: "c3".repeat(32),
  clientPayoutAddress: encodeAddress("kaspatest", VERSION.PubKey, new Uint8Array(32).fill(0xd1)),
  contractorPayoutAddress: encodeAddress("kaspatest", VERSION.PubKey, new Uint8Array(32).fill(0xd2)),
  principalSompi: 123_456_789n,
  refundAtMs: 1_798_765_432_101n,
});

export function fixtureConstructorArgs(): SilverArg[] {
  const { refundAtMs, ...m } = FIXTURE_TERMS;
  return stimuliEscrowConstructorArgs(m, refundAtMs);
}

/** The artifact as silverc writes it, reduced to what we commit. */
export function artifactFromSilverc(silvercJson: string, source: string, constructorArgs: SilverArg[]): CompiledArtifact {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- silverc's JSON, checked field by field below
  const raw = JSON.parse(silvercJson) as any;
  const c = raw?.contracts?.[STIMULI_ESCROW_CONTRACT];
  if (!c?.compiled?.bytecode || !c.entries) throw new Error(`silverc output has no ${STIMULI_ESCROW_CONTRACT} contract`);
  const entries: CompiledArtifact["entries"] = {};
  for (const name of Object.keys(c.entries).sort()) {
    const e = c.entries[name];
    entries[name] = {
      dispatchTag: String(e.dispatch_tag),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any -- silverc's JSON
      params: e.params.map((p: any) => ({ name: String(p.name), type: String(p.type.kind) })),
    };
  }
  return {
    schema: "stimuli.silverc-artifact/v1",
    contract: STIMULI_ESCROW_CONTRACT,
    source: "contracts/stimuli-escrow.sil",
    sourceSha256: createHash("sha256").update(source).digest("hex"),
    compiler: {
      repository: SILVERC_PIN.repository,
      releaseTag: SILVERC_PIN.releaseTag,
      commit: SILVERC_PIN.commit,
      languageVersion: String(raw.compiler_version),
      schemaVersion: Number(raw.schema_version),
    },
    constructorArgs: constructorArgs.map((a) => (a.kind === "bytes" ? { kind: a.kind, hex: hex.to(Uint8Array.from(a.value)) } : a)),
    entries,
    bytecode: hex.to(Uint8Array.from(c.compiled.bytecode)),
    templateHash: hex.to(Uint8Array.from(c.compiled.template_hash)),
  };
}

/** The artifact file as committed (one line per field group; written by scripts/compile-stimuli-escrow.ts). */
export function serializeArtifact(a: CompiledArtifact): string {
  return JSON.stringify(a, null, 2) + "\n";
}

// ---------------------------------------------------------------- template

type Piece = { fixed: Uint8Array } | { slot: number };

interface Template {
  artifact: CompiledArtifact;
  artifactSha256: string;
  pieces: Piece[];
  slotKinds: ("bytes" | "int")[];
  entries: StimuliEscrow["entries"];
}

const SIGNER_OF_PARAM: Record<string, StimuliSigner> = { clientSig: "client", contractorSig: "contractor", verifierSig: "verifier" };

function slotBytes(a: SilverArg): Uint8Array {
  return a.kind === "bytes" ? Uint8Array.from(a.value) : scriptNum(BigInt(a.value));
}

/** Builds the template from an artifact; throws if the artifact is not the contract this module expects. */
export function templateFromArtifact(artifact: CompiledArtifact, artifactText: string, sourceText?: string): Template {
  if (artifact.schema !== "stimuli.silverc-artifact/v1" || artifact.contract !== STIMULI_ESCROW_CONTRACT) {
    throw new Error("not a StimuliEscrow artifact");
  }
  if (sourceText !== undefined && createHash("sha256").update(sourceText).digest("hex") !== artifact.sourceSha256) {
    throw new Error("contracts/stimuli-escrow.sil changed since the artifact was compiled; run `npm run silverc:compile`");
  }
  if (artifact.compiler.releaseTag !== SILVERC_PIN.releaseTag || artifact.compiler.commit !== SILVERC_PIN.commit) {
    throw new Error(`artifact was compiled with silverc ${artifact.compiler.releaseTag}, not the pinned ${SILVERC_PIN.releaseTag}`);
  }
  const fixture = fixtureConstructorArgs();
  const given = artifact.constructorArgs.map((a) => (a.kind === "bytes" ? `b:${a.hex}` : `i:${a.value}`));
  if (
    JSON.stringify(given) !==
    JSON.stringify(fixture.map((a) => (a.kind === "bytes" ? `b:${hex.to(Uint8Array.from(a.value))}` : `i:${a.value}`)))
  ) {
    throw new Error("artifact was compiled with other constructor arguments than FIXTURE_TERMS");
  }
  const needles = fixture.map((a) => hex.to(slotBytes(a)));
  if (new Set(needles).size !== needles.length) throw new Error("fixture constructor arguments must all differ");
  const pieces: Piece[] = [];
  const seen = new Set<number>();
  for (const t of tokenize(hex.from(artifact.bytecode))) {
    const slot = t.data === undefined ? -1 : needles.indexOf(hex.to(t.data));
    if (slot >= 0) {
      // A slot must have been pushed canonically, or rebuilding would change other bytes.
      if (hex.to(new ScriptBuilder().addData(t.data!).build()) !== hex.to(t.raw)) throw new Error("non-canonical push in artifact");
      pieces.push({ slot });
      seen.add(slot);
    } else pieces.push({ fixed: t.raw });
  }
  for (let i = 0; i < fixture.length; i++) if (!seen.has(i)) throw new Error(`constructor argument ${i} is not pushed in the bytecode`);

  const entries = {} as StimuliEscrow["entries"];
  const names = Object.keys(artifact.entries).sort();
  if (JSON.stringify(names) !== JSON.stringify([...STIMULI_ENTRIES].sort())) throw new Error(`unexpected entries ${names.join(", ")}`);
  for (const name of STIMULI_ENTRIES) {
    const e = artifact.entries[name];
    if (!/^[0-9a-f]+$/.test(e.dispatchTag)) throw new Error(`${name}: bad dispatch tag`);
    const signers = e.params.map((p) => {
      const who = SIGNER_OF_PARAM[p.name];
      if (p.type !== "sig" || !who) throw new Error(`${name}: unexpected parameter ${p.name}: ${p.type}`);
      return who;
    });
    entries[name] = { dispatchTag: e.dispatchTag, signers };
  }
  return {
    artifact,
    artifactSha256: createHash("sha256").update(artifactText).digest("hex"),
    pieces,
    slotKinds: fixture.map((a) => a.kind),
    entries,
  };
}

let cached: Template | undefined;

/** The committed artifact's template (checked against the contract source on first use). */
export function stimuliTemplate(): Template {
  if (!cached) {
    const text = readFileSync(STIMULI_ESCROW_ARTIFACT, "utf8");
    cached = templateFromArtifact(JSON.parse(text) as CompiledArtifact, text, readFileSync(STIMULI_ESCROW_SOURCE, "utf8"));
  }
  return cached;
}

/** The contract bytecode for these constructor arguments (silverc's output, without silverc). */
export function bytecodeForArgs(args: SilverArg[], template: Template = stimuliTemplate()): Uint8Array {
  if (args.length !== template.slotKinds.length) throw new Error(`StimuliEscrow takes ${template.slotKinds.length} constructor arguments`);
  args.forEach((a, i) => {
    if (a.kind !== template.slotKinds[i]) throw new Error(`constructor argument ${i} must be ${template.slotKinds[i]}`);
  });
  const pushes = args.map((a) => new ScriptBuilder().addData(slotBytes(a)).build());
  const parts = template.pieces.map((p) => ("fixed" in p ? p.fixed : pushes[p.slot]));
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** Reads the constructor arguments back out of a StimuliEscrow script; throws if it is not one. */
export function argsFromBytecode(script: Uint8Array, template: Template = stimuliTemplate()): SilverArg[] {
  const tokens = tokenize(script);
  if (tokens.length !== template.pieces.length) throw new Error("not a StimuliEscrow script (opcode count differs)");
  const found: (Uint8Array | undefined)[] = [];
  template.pieces.forEach((p, i) => {
    const t = tokens[i];
    if ("fixed" in p) {
      if (hex.to(t.raw) !== hex.to(p.fixed)) throw new Error(`not a StimuliEscrow script (opcode ${i} differs)`);
      return;
    }
    if (t.data === undefined || hex.to(new ScriptBuilder().addData(t.data).build()) !== hex.to(t.raw)) {
      throw new Error(`not a StimuliEscrow script (opcode ${i} is not a canonical push)`);
    }
    const prev = found[p.slot];
    if (prev && hex.to(prev) !== hex.to(t.data)) throw new Error(`constructor argument ${p.slot} differs between its uses`);
    found[p.slot] = t.data;
  });
  return template.slotKinds.map((kind, i) =>
    kind === "bytes" ? { kind, value: [...found[i]!] } : { kind, value: decodeScriptNum(found[i]!).toString() },
  );
}

// ---------------------------------------------------------------- escrow

function assertTestnet(network: Network): void {
  if (!TESTNETS.has(network)) throw new Error(`refusing ${network}: StimuliEscrow is testnet-only. ${MAINNET_REFUSED}`);
}

/** Script bytes the contract compares an output with: its 2-byte version (0), then the script. */
function destinationAddress(dest: number[], network: Network): string {
  if (dest[0] !== 0 || dest[1] !== 0) throw new Error("payout script version must be 0");
  const s = Uint8Array.from(dest.slice(2));
  if (s.length === 34 && s[0] === 0x20 && s[33] === OP.OP_CHECKSIG) return encodeAddress(PREFIX[network], VERSION.PubKey, s.slice(1, 33));
  if (s.length === 35 && s[0] === OP.OP_BLAKE2B && s[1] === 0x20 && s[34] === OP.OP_EQUAL) {
    return encodeAddress(PREFIX[network], VERSION.ScriptHash, s.slice(2, 34));
  }
  throw new Error("payout script is neither P2PK nor P2SH");
}

export function buildStimuliEscrow(p: StimuliEscrowParams): StimuliEscrow {
  assertTestnet(p.network);
  for (const [label, a] of [
    ["client payout address", p.clientPayoutAddress],
    ["contractor payout address", p.contractorPayoutAddress],
  ] as const) {
    if (decodeAddress(a).prefix !== PREFIX[p.network]) throw new Error(`${label} ${a} is not a ${p.network} address`);
  }
  if (p.refundAtMs < LOCK_TIME_THRESHOLD_MS) throw new Error("refundAtMs must be a Unix timestamp in milliseconds, not a DAA score");
  const t = stimuliTemplate();
  const script = bytecodeForArgs(stimuliEscrowConstructorArgs(p, p.refundAtMs), t);
  const hash = blake2b(script, 32);
  return {
    kind: "stimuli",
    contract: STIMULI_ESCROW_CONTRACT,
    network: p.network,
    address: encodeAddress(PREFIX[p.network], VERSION.ScriptHash, hash),
    redeemScript: hex.to(script),
    scriptPublicKey: hex.to(new ScriptBuilder().addOp(OP.OP_BLAKE2B).addData(hash).addOp(OP.OP_EQUAL).build()),
    principalSompi: p.principalSompi.toString(),
    refundAtMs: p.refundAtMs.toString(),
    refundAt: new Date(Number(p.refundAtMs)).toISOString(),
    clientPayoutAddress: p.clientPayoutAddress,
    contractorPayoutAddress: p.contractorPayoutAddress,
    entries: t.entries,
    artifact: {
      sha256: t.artifactSha256,
      sourceSha256: t.artifact.sourceSha256,
      compiler: `silverc ${t.artifact.compiler.releaseTag} (${t.artifact.compiler.repository}@${t.artifact.compiler.commit.slice(0, 12)})`,
    },
  };
}

/** The terms a StimuliEscrow script binds, read back from the script itself. */
export interface StimuliTerms {
  specSha256: string;
  clientPubKey: string;
  contractorPubKey: string;
  verifierPubKey: string;
  clientPayoutAddress: string;
  contractorPayoutAddress: string;
  principalSompi: bigint;
  refundAtMs: bigint;
}

export function stimuliTermsFromScript(redeemScriptHex: string, network: Network): StimuliTerms {
  assertTestnet(network);
  const a = argsFromBytecode(hex.from(redeemScriptHex));
  const b = (i: number) => hex.to(Uint8Array.from(a[i].value as number[]));
  return {
    clientPubKey: b(0),
    contractorPubKey: b(1),
    verifierPubKey: b(2),
    clientPayoutAddress: destinationAddress(a[3].value as number[], network),
    contractorPayoutAddress: destinationAddress(a[4].value as number[], network),
    principalSompi: BigInt(a[5].value as string),
    specSha256: b(6),
    refundAtMs: BigInt(a[7].value as string),
  };
}

/** Throws unless `escrow` is exactly what `params` build (script, address and the terms read back from the script). */
export function checkStimuliEscrow(escrow: StimuliEscrow, params: StimuliEscrowParams): void {
  if (escrow.kind !== "stimuli") throw new Error("not a StimuliEscrow");
  if (params.network !== escrow.network) throw new Error("escrow params and escrow are for different networks");
  const rebuilt = buildStimuliEscrow(params);
  if (rebuilt.redeemScript !== escrow.redeemScript) throw new Error("escrow params do not produce this escrow's script");
  if (rebuilt.address !== escrow.address || rebuilt.scriptPublicKey !== escrow.scriptPublicKey) {
    throw new Error("escrow address or script public key does not match its script");
  }
  const t = stimuliTermsFromScript(escrow.redeemScript, escrow.network);
  if (
    t.principalSompi !== params.principalSompi ||
    t.refundAtMs !== params.refundAtMs ||
    t.clientPayoutAddress !== params.clientPayoutAddress ||
    t.contractorPayoutAddress !== params.contractorPayoutAddress
  ) {
    throw new Error("terms read back from the script differ from the escrow params");
  }
}

// ---------------------------------------------------------------- signature scripts

function sig65(h: string | undefined, who: string): Uint8Array {
  if (h === undefined) throw new Error(`missing the ${who} signature`);
  const b = hex.from(h);
  if (b.length !== 65) throw new Error("signature must be 65 bytes (64-byte Schnorr + sighash type)");
  return b;
}

/**
 * Signature script calling `entry`: each signer's 65-byte signature in the
 * entry's parameter order, the entry's dispatch tag, then the script. Exactly
 * the entry's signers must be given.
 */
export function stimuliSignatureScript(escrow: StimuliEscrow, entry: StimuliEntry, sigs: Partial<Record<StimuliSigner, string>>): string {
  const e = escrow.entries[entry];
  if (!e) throw new Error(`unknown entry ${entry}`);
  for (const who of Object.keys(sigs) as StimuliSigner[]) {
    if (sigs[who] !== undefined && !e.signers.includes(who)) throw new Error(`${entry} is not signed by the ${who}`);
  }
  const b = new ScriptBuilder();
  for (const who of e.signers) b.addData(sig65(sigs[who], who));
  b.addData(hex.from(e.dispatchTag)).addData(hex.from(escrow.redeemScript));
  return hex.to(b.build());
}

// ---------------------------------------------------------------- terms comparison

export interface P2shTerms {
  network: Network;
  specSha256: string;
  clientPubKey: string;
  contractorPubKey: string;
  verifierPubKey: string;
  refundLockTime: bigint; // DAA score or Unix ms
  amountSompi: bigint; // what the milestone pays (the escrow's funded value)
}

/** The terms a P2SH escrow redeem script binds (./escrow.ts layout), read back from the script. */
export function p2shTermsFromRedeemScript(redeemScriptHex: string): Omit<P2shTerms, "network" | "amountSompi"> {
  const t = tokenize(hex.from(redeemScriptHex));
  const shape = [
    "d",
    OP.OP_DROP,
    OP.OP_IF,
    OP.OP_2,
    "d",
    "d",
    "d",
    OP.OP_3,
    OP.OP_CHECKMULTISIG,
    OP.OP_ELSE,
    "d",
    OP.OP_CHECKLOCKTIMEVERIFY,
    "d",
    OP.OP_CHECKSIG,
    OP.OP_ENDIF,
  ];
  if (t.length !== shape.length || shape.some((s, i) => (s === "d" ? t[i].data === undefined : t[i].op !== s))) {
    throw new Error("not a Stimuli P2SH escrow redeem script");
  }
  const d = (i: number) => hex.to(t[i].data!);
  if (d(4) !== d(12)) throw new Error("P2SH escrow refund key is not the client key");
  let lock = 0n;
  for (const [i, byte] of [...t[10].data!].entries()) lock |= BigInt(byte) << BigInt(8 * i);
  return { specSha256: d(0), clientPubKey: d(4), contractorPubKey: d(5), verifierPubKey: d(6), refundLockTime: lock };
}

export interface TermRow {
  term: string;
  p2sh: string;
  stimuli: string;
  same: boolean;
}

export interface TermsComparison {
  same: boolean;
  terms: TermRow[];
  // What StimuliEscrow binds that the P2SH escrow does not (by design, ADR 0002).
  stimuliOnly: { term: string; value: string }[];
  notes: string[];
}

/**
 * Compares the terms two escrows for one milestone bind: same parties, spec,
 * network, amount and refund deadline. The StimuliEscrow side is read back from
 * its script, so this also checks the template put each argument where silverc
 * would. A DAA-score P2SH deadline cannot equal a Unix-ms one and is reported as
 * a difference.
 */
export function compareEscrowTerms(p2sh: P2shTerms, stimuli: StimuliEscrow): TermsComparison {
  const s = stimuliTermsFromScript(stimuli.redeemScript, stimuli.network);
  const row = (term: string, a: string, b: string): TermRow => ({ term, p2sh: a, stimuli: b, same: a === b });
  const lockIsMs = p2sh.refundLockTime >= LOCK_TIME_THRESHOLD_MS;
  const terms = [
    row("network", p2sh.network, stimuli.network),
    row("specSha256", p2sh.specSha256, s.specSha256),
    row("clientPubKey", p2sh.clientPubKey.toLowerCase(), s.clientPubKey),
    row("contractorPubKey", p2sh.contractorPubKey.toLowerCase(), s.contractorPubKey),
    row("verifierPubKey", p2sh.verifierPubKey.toLowerCase(), s.verifierPubKey),
    row("amountSompi", p2sh.amountSompi.toString(), s.principalSompi.toString()),
    row(
      "refundDeadline",
      lockIsMs ? `${p2sh.refundLockTime} (${new Date(Number(p2sh.refundLockTime)).toISOString()})` : `DAA score ${p2sh.refundLockTime}`,
      `${s.refundAtMs} (${new Date(Number(s.refundAtMs)).toISOString()})`,
    ),
  ];
  const notes = [
    "StimuliEscrow pays exactly principalSompi per entry; the escrow UTXO must hold principal + the spend fee (fund principal + fee reserve). Anything above is paid to miners, and an escrow funded below principal + the fee floor cannot be spent by any entry.",
    "StimuliEscrow pins both payout scripts in the contract; the P2SH escrow lets any two parties pay any outputs (the verifier policy restricts its own co-signature).",
  ];
  if (!lockIsMs)
    notes.push("the P2SH deadline is a DAA score; StimuliEscrow's refundAt is Unix ms (tx.time), so they cannot match exactly");
  return {
    same: terms.every((t) => t.same),
    terms,
    stimuliOnly: [
      { term: "clientPayoutAddress", value: s.clientPayoutAddress },
      { term: "contractorPayoutAddress", value: s.contractorPayoutAddress },
    ],
    notes,
  };
}

/** The payout script public key (hex, no version) of a testnet address; re-exported for callers of this module. */
export { scriptPublicKeyForAddress };
