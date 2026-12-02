// The pinned silverc (SILVERC_PIN in ./stimuli-escrow.ts): where it is, and a
// check that the binary is the pinned one before it runs. Used only to compile
// or re-check contracts/stimuli-escrow.compiled.json (scripts and tests); building
// an escrow never runs a compiler.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { artifactFromSilverc, SILVERC_PIN, STIMULI_ESCROW_SOURCE, type CompiledArtifact } from "./stimuli-escrow.ts";
import { serializeSilverArgs, type SilverArg } from "./hardkas-mapping.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

export function platformKey(): string {
  return `${process.platform}-${process.arch}`;
}

/** Where `npm run silverc:fetch` installs silverc. */
export function vendoredSilverc(): string {
  return join(REPO_ROOT, "vendor", "silverc", SILVERC_PIN.releaseTag, "silverc");
}

/** SILVERC if set, else the vendored copy if present, else undefined. */
export function findSilverc(): string | undefined {
  if (process.env.SILVERC) return process.env.SILVERC;
  return existsSync(vendoredSilverc()) ? vendoredSilverc() : undefined;
}

/** Throws unless `path` is the pinned silverc for this platform. */
export function verifySilverc(path: string): void {
  const pin = SILVERC_PIN.assets[platformKey()];
  if (!pin) throw new Error(`no pinned silverc ${SILVERC_PIN.releaseTag} for ${platformKey()}`);
  const got = createHash("sha256").update(readFileSync(path)).digest("hex");
  if (got !== pin.binarySha256) {
    throw new Error(
      `${path} has SHA-256 ${got}, not the pinned silverc ${SILVERC_PIN.releaseTag} (${pin.binarySha256}); refusing to run it`,
    );
  }
}

/** Compiles contracts/stimuli-escrow.sil with these constructor arguments; returns silverc's JSON. */
export function runSilverc(silverc: string, args: SilverArg[], workDir: string): string {
  verifySilverc(silverc);
  const ctor = join(workDir, "ctor.json");
  const out = join(workDir, "out.json");
  // silverc reads the arguments file; ints are written as integer literals (serializeSilverArgs)
  writeFileSync(ctor, serializeSilverArgs(args));
  execFileSync(silverc, [fileURLToPath(STIMULI_ESCROW_SOURCE), "--constructor-args", ctor, "-o", out], { stdio: "pipe" });
  return readFileSync(out, "utf8");
}

export function compileArtifact(silverc: string, args: SilverArg[], workDir: string): CompiledArtifact {
  return artifactFromSilverc(runSilverc(silverc, args, workDir), readFileSync(STIMULI_ESCROW_SOURCE, "utf8"), args);
}
