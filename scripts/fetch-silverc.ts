// Fetch the pinned silverc (SilverScript compiler, kaspanet/silverscript v1.0.0,
// the release HardKAS pins) into vendor/ (gitignored). Only needed to compile
// or re-check contracts/stimuli-escrow.compiled.json; building an escrow never
// runs it.
//
//   npm run silverc:fetch
//
// Downloads the release asset for this platform, checks the archive's SHA-256,
// extracts it with `tar`, and checks the binary's SHA-256 (SILVERC_PIN in
// src/kaspa/stimuli-escrow.ts, from HardKAS packages/core/src/toolchains.ts).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { SILVERC_PIN } from "../src/kaspa/stimuli-escrow.ts";
import { platformKey, vendoredSilverc, verifySilverc } from "../src/kaspa/silverc.ts";

async function main(): Promise<void> {
  const dest = vendoredSilverc();
  if (existsSync(dest)) {
    verifySilverc(dest);
    console.log(`silverc ${SILVERC_PIN.releaseTag} already installed and verified at ${dest}`);
    return;
  }
  const pin = SILVERC_PIN.assets[platformKey()];
  if (!pin) throw new Error(`no pinned silverc ${SILVERC_PIN.releaseTag} asset for ${platformKey()}`);
  const url = `https://github.com/${SILVERC_PIN.repository}/releases/download/${SILVERC_PIN.releaseTag}/${pin.asset}`;
  const work = mkdtempSync(join(tmpdir(), "silverc-"));
  try {
    console.log(`Downloading ${url}`);
    const res = await fetch(url, { redirect: "follow" });
    if (!res.ok) throw new Error(`download failed: HTTP ${res.status}`);
    const archive = join(work, pin.asset);
    writeFileSync(archive, new Uint8Array(await res.arrayBuffer()));
    const got = createHash("sha256").update(readFileSync(archive)).digest("hex");
    if (got !== pin.assetSha256)
      throw new Error(`archive SHA-256 ${got} does not match the pinned ${pin.assetSha256}; refusing to install`);
    execFileSync("tar", ["-xzf", archive, "-C", work, "silverc"], { stdio: "inherit" });
    verifySilverc(join(work, "silverc"));
    mkdirSync(dirname(dest), { recursive: true });
    copyFileSync(join(work, "silverc"), dest);
    chmodSync(dest, 0o755);
    verifySilverc(dest);
    console.log(`Installed silverc ${SILVERC_PIN.releaseTag} at ${dest}; SHA-256 verified`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

main().catch((e: unknown) => {
  console.error(`silverc:fetch failed: ${(e as Error).message}`);
  process.exit(1);
});
