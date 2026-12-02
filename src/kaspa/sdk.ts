// Loader for the official Kaspa WASM SDK (ADR 0001).
//
// Transactions are built and Schnorr-signed with the SDK compiled from
// rusty-kaspa; this repository never computes a sighash or a signature itself.
// The SDK is pinned to one exact rusty-kaspa GitHub release. It is not committed
// (about 12 MB of WASM): `npm run sdk:fetch` downloads the release asset,
// checks the archive's SHA-256 against SDK_PIN, extracts the Node.js build into
// vendor/ (gitignored) and checks each extracted file. loadKaspaSdk() checks the
// two files that execute (kaspa.js, kaspa_bg.wasm) again before loading them, so
// a swapped or corrupted file is refused rather than run.
//
// Changing the pin is a reviewed PR: update every hash below from the release
// page and a local `sha256sum`, and keep the node version we test against in step.
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const SDK_PIN = Object.freeze({
  version: "2.1.0",
  release: "https://github.com/kaspanet/rusty-kaspa/releases/tag/v2.1.0",
  asset: "kaspa-wasm32-sdk-v2.1.0.zip",
  url: "https://github.com/kaspanet/rusty-kaspa/releases/download/v2.1.0/kaspa-wasm32-sdk-v2.1.0.zip",
  // SHA-256 of the release asset, as published by GitHub for the asset and
  // re-computed locally on download.
  zipSha256: "ba674e109ff5dd8bedc4dc2ee8a5ecdf4b600b1178a541d77888ec58310b6124",
  // Path of the Node.js build inside the archive, and the SHA-256 of each file
  // we extract from it.
  archiveDir: "kaspa-wasm32-sdk/nodejs/kaspa",
  files: Object.freeze({
    "kaspa.js": "6d92cb305d0cc2eb26de9e305b7f7a8c17daa130ad478f0b340b50490557dbcf",
    "kaspa_bg.wasm": "c9657568610ae1d305bc2e1cf85208ceba0d1a7893c4057b38caa8add2ffb0f5",
    "kaspa.d.ts": "0034215eb938b5649baddeda2670889ca461ab3644d01943331151bc4dc0d3dc",
    "package.json": "8b61fefaba842c41b805291d95b2f9e81778ec590813a6c34eddcd316659b8d0",
  } as Record<string, string>),
});

/** Files that execute when the SDK is loaded; re-hashed on every load. */
const EXECUTED_FILES = ["kaspa.js", "kaspa_bg.wasm"] as const;

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** Where `npm run sdk:fetch` puts the SDK. STIMULI_KASPA_SDK_DIR overrides it (e.g. a source build). */
export function sdkDir(): string {
  return process.env.STIMULI_KASPA_SDK_DIR ?? join(REPO_ROOT, "vendor", "kaspa-wasm-sdk", `v${SDK_PIN.version}`);
}

export function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/** Throws unless every pinned file in `dir` exists and matches its recorded SHA-256. */
export function verifySdkFiles(dir: string = sdkDir(), names: readonly string[] = Object.keys(SDK_PIN.files)): void {
  for (const name of names) {
    const path = join(dir, name);
    if (!existsSync(path)) throw new Error(`Kaspa SDK file missing: ${path}. Run \`npm run sdk:fetch\`.`);
    const got = sha256File(path);
    const want = SDK_PIN.files[name];
    if (got !== want)
      throw new Error(`Kaspa SDK file ${name} has SHA-256 ${got}, expected ${want} (SDK v${SDK_PIN.version}); refusing to load it`);
  }
}

export function sdkInstalled(dir: string = sdkDir()): boolean {
  try {
    verifySdkFiles(dir);
    return true;
  } catch {
    return false;
  }
}

// The subset of the SDK this repository uses, typed here so typechecking does
// not depend on the downloaded kaspa.d.ts. Names and shapes follow kaspa.d.ts
// of SDK v2.1.0.
export type Hex = string;

export interface SdkScriptPublicKey {
  version: number;
  readonly script: Hex;
}

export interface SdkAddress {
  readonly prefix: string;
  toString(): string;
}

export interface SdkKeypair {
  readonly xOnlyPublicKey: Hex;
  readonly publicKey: Hex;
  toAddress(network: string): SdkAddress;
}

export interface SdkPrivateKey {
  toKeypair(): SdkKeypair;
  toAddress(network: string): SdkAddress;
}

export interface SdkTransactionInput {
  sequence: bigint;
  sigOpCount: number;
  signatureScript: Hex | undefined;
  /** Version-1 transactions: the input's compute budget (u16) instead of a sig-op count. */
  computeBudget?: number;
}

export interface SdkTransactionOutput {
  value: bigint;
  readonly scriptPublicKey: SdkScriptPublicKey;
}

export interface SdkTransaction {
  readonly id: Hex;
  version: number;
  lockTime: bigint;
  storageMass: bigint;
  readonly inputs: SdkTransactionInput[];
  readonly outputs: SdkTransactionOutput[];
  finalize(): unknown;
  serializeToObject(): unknown;
  serializeToSafeJSON(): string;
}

export interface SdkUtxoEntry {
  address?: string;
  outpoint: { transactionId: Hex; index: number };
  amount: bigint;
  scriptPublicKey: SdkScriptPublicKey | { version: number; script: Hex };
  blockDaaScore: bigint;
  isCoinbase: boolean;
}

/** `new Transaction(...)` argument (kaspa.d.ts ITransaction), as this repository uses it. */
export interface SdkTransactionInit {
  version: number;
  inputs: {
    previousOutpoint: { transactionId: Hex; index: number };
    signatureScript: Hex;
    sequence: bigint;
    sigOpCount: number;
    computeBudget?: number;
    utxo: SdkUtxoEntry;
  }[];
  outputs: { value: bigint; scriptPublicKey: SdkScriptPublicKey }[];
  lockTime: bigint;
  subnetworkId: Hex;
  gas: bigint;
  payload: Hex;
}

export interface SdkPaymentOutput {
  address: string;
  amount: bigint;
}

export interface SdkScriptBuilder {
  addData(data: Hex | Uint8Array): SdkScriptBuilder;
  addOp(op: number): SdkScriptBuilder;
  addI64(value: bigint): SdkScriptBuilder;
  addLockTime(lockTime: bigint): SdkScriptBuilder;
  drain(): Hex;
}

export interface KaspaSdk {
  version(): string;
  PrivateKey: new (hex: Hex) => SdkPrivateKey;
  Address: new (address: string) => SdkAddress;
  ScriptBuilder: new () => SdkScriptBuilder;
  ScriptPublicKey: new (version: number, script: Hex) => SdkScriptPublicKey;
  Transaction: new (init: SdkTransactionInit) => SdkTransaction;
  Opcodes: Record<string, number>;
  SighashType: { All: number };
  payToScriptHashScript(redeemScript: Hex | Uint8Array): SdkScriptPublicKey;
  payToAddressScript(address: string | SdkAddress): SdkScriptPublicKey;
  payToScriptHashSignatureScript(redeemScript: Hex | Uint8Array, signature: Hex | Uint8Array): Hex;
  addressFromScriptPublicKey(spk: SdkScriptPublicKey | Hex, network: string): SdkAddress | undefined;
  createTransaction(
    utxos: SdkUtxoEntry[],
    outputs: SdkPaymentOutput[],
    priorityFee: bigint,
    payload?: Hex | null,
    sigOpCount?: number | null,
  ): SdkTransaction;
  createInputSignature(tx: SdkTransaction, inputIndex: number, key: SdkPrivateKey, sighashType?: number | null): Hex;
  signTransaction(tx: SdkTransaction, signers: SdkPrivateKey[], verifySig: boolean): SdkTransaction;
  calculateTransactionFee(network: string, tx: SdkTransaction, minimumSignatures?: number | null): bigint | undefined;
  calculateTransactionMass(network: string, tx: SdkTransaction, minimumSignatures?: number | null): bigint;
}

const cache = new Map<string, KaspaSdk>();

/**
 * Load the pinned SDK after checking the files that execute. Throws if the SDK
 * is missing, its hashes do not match SDK_PIN, or it reports another version.
 */
export function loadKaspaSdk(dir: string = sdkDir()): KaspaSdk {
  const key = resolve(dir);
  const hit = cache.get(key);
  if (hit) return hit;
  verifySdkFiles(dir, EXECUTED_FILES);
  const require = createRequire(join(key, "package.json"));
  const sdk = require(join(key, "kaspa.js")) as KaspaSdk;
  if (sdk.version() !== SDK_PIN.version) throw new Error(`Kaspa SDK reports version ${sdk.version()}, expected ${SDK_PIN.version}`);
  cache.set(key, sdk);
  return sdk;
}
