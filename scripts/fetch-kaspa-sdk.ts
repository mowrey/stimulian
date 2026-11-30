// Fetch the pinned Kaspa WASM SDK (ADR 0001) into vendor/ (gitignored).
//
//   npm run sdk:fetch                    download the release asset, verify, extract
//   npm run sdk:fetch -- --zip <file>    use an archive you already have (offline,
//                                        or a source build packed the same way)
//
// Steps: download SDK_PIN.url, check the archive's SHA-256 against
// SDK_PIN.zipSha256, extract only the Node.js build (SDK_PIN.archiveDir), then
// check every extracted file against SDK_PIN.files. Any mismatch aborts and
// leaves nothing installed. Needs the `unzip` command (present on GitHub's
// ubuntu runners and most Linux/macOS systems).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SDK_PIN, sdkDir, sdkInstalled, verifySdkFiles } from "../src/kaspa/sdk.ts";

function sha256(b: Uint8Array): string {
  return createHash("sha256").update(b).digest("hex");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const zipArg = args.indexOf("--zip") >= 0 ? args[args.indexOf("--zip") + 1] : undefined;
  const dest = sdkDir();

  if (sdkInstalled(dest)) {
    console.log(`Kaspa WASM SDK v${SDK_PIN.version} already installed and verified at ${dest}`);
    return;
  }

  const work = mkdtempSync(join(tmpdir(), "kaspa-sdk-"));
  try {
    const zipPath = join(work, SDK_PIN.asset);
    if (zipArg) {
      copyFileSync(zipArg, zipPath);
    } else {
      console.log(`Downloading ${SDK_PIN.url}`);
      const res = await fetch(SDK_PIN.url, { redirect: "follow" });
      if (!res.ok) throw new Error(`download failed: HTTP ${res.status}`);
      writeFileSync(zipPath, new Uint8Array(await res.arrayBuffer()));
    }

    const got = sha256(readFileSync(zipPath));
    if (got !== SDK_PIN.zipSha256) {
      throw new Error(`archive SHA-256 ${got} does not match the pinned ${SDK_PIN.zipSha256}; refusing to install`);
    }
    console.log(`Archive SHA-256 verified: ${got}`);

    const out = join(work, "x");
    const members = Object.keys(SDK_PIN.files).map((f) => `${SDK_PIN.archiveDir}/${f}`);
    execFileSync("unzip", ["-q", "-o", zipPath, ...members, "kaspa-wasm32-sdk/LICENSE", "-d", out], { stdio: "inherit" });
    const extracted = join(out, SDK_PIN.archiveDir);
    verifySdkFiles(extracted);

    mkdirSync(dest, { recursive: true });
    for (const f of Object.keys(SDK_PIN.files)) copyFileSync(join(extracted, f), join(dest, f));
    const license = join(out, "kaspa-wasm32-sdk", "LICENSE");
    if (existsSync(license)) copyFileSync(license, join(dest, "LICENSE"));
    verifySdkFiles(dest);
    console.log(`Installed Kaspa WASM SDK v${SDK_PIN.version} (Node.js build) at ${dest}; all file hashes verified`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

main().catch((e: unknown) => {
  console.error(`sdk:fetch failed: ${(e as Error).message}`);
  process.exit(1);
});
