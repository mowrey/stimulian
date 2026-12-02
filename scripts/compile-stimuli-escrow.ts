// Compile contracts/stimuli-escrow.sil with the pinned silverc and write
// contracts/stimuli-escrow.compiled.json, the artifact src/kaspa/stimuli-escrow.ts
// builds every StimuliEscrow script from. Run after any change to the contract:
//
//   npm run silverc:fetch && npm run silverc:compile        (or SILVERC=/path/to/silverc)
//
// CI re-runs this compilation and fails if the committed file differs.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { compileArtifact, findSilverc } from "../src/kaspa/silverc.ts";
import { fixtureConstructorArgs, serializeArtifact, STIMULI_ESCROW_ARTIFACT, templateFromArtifact } from "../src/kaspa/stimuli-escrow.ts";

const silverc = findSilverc();
if (!silverc) {
  console.error("silverc not found: run `npm run silverc:fetch` or set SILVERC");
  process.exit(1);
}
const work = mkdtempSync(join(tmpdir(), "stimuli-escrow-"));
try {
  const artifact = compileArtifact(silverc, fixtureConstructorArgs(), work);
  const text = serializeArtifact(artifact);
  templateFromArtifact(artifact, text); // refuses an artifact the template cannot use
  writeFileSync(STIMULI_ESCROW_ARTIFACT, text);
  console.log(`wrote ${fileURLToPath(STIMULI_ESCROW_ARTIFACT)} (${artifact.bytecode.length / 2}-byte script)`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
