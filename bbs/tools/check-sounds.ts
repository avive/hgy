// THE SOUND CLIPS' BUILD CHECK (design doc 22 §6.8, §13 test 44): the build
// fails when a clip `src/sound-assets.ts` names is missing from
// `public/sounds/`, or its bytes' SHA-256 differs from the one named, or the
// clips together pass their 300 KiB budget. With no clip named, as until the
// founder approves the Lyria 4 set, it passes.
//
//   node tools/check-sounds.ts          checks public/sounds/
//
// The clips are tracked in Git (the founder's exception for these small
// clips, design doc 22 §6.8), so a clone has them.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CLIP_FILE,
  CLIP_SHA256,
  SOUND_BUDGET_BYTES,
  SOUND_CLIPS,
  SOUND_EVENTS,
  type SoundManifest,
} from "../src/sound-assets.ts";

/** What is wrong with the clips in `dir` against `manifest`; empty when all
 *  is well. */
export function checkSounds(manifest: SoundManifest, dir: string): string[] {
  const problems: string[] = [];
  let total = 0;
  for (const event of SOUND_EVENTS) {
    const clip = manifest[event];
    if (!clip) continue;
    if (!CLIP_FILE.test(clip.file)) {
      problems.push(`${event}: "${clip.file}" is not a clip file name (lowercase words, .mp4)`);
      continue;
    }
    if (!CLIP_SHA256.test(clip.sha256)) {
      problems.push(`${event}: its sha256 is not 64 lowercase hex digits`);
      continue;
    }
    const path = join(dir, clip.file);
    if (!existsSync(path) || !statSync(path).isFile()) {
      problems.push(`${event}: public/sounds/${clip.file} is missing (the clips are tracked in Git: restore it from the repository)`);
      continue;
    }
    const bytes = readFileSync(path);
    total += bytes.length;
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    if (sha256 !== clip.sha256) problems.push(`${event}: public/sounds/${clip.file} has SHA-256 ${sha256}, not ${clip.sha256}`);
  }
  if (total > SOUND_BUDGET_BYTES) problems.push(`the clips come to ${total} bytes, over the ${SOUND_BUDGET_BYTES}-byte budget`);
  return problems;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = fileURLToPath(new URL("../public/sounds/", import.meta.url));
  const problems = checkSounds(SOUND_CLIPS, dir);
  if (problems.length > 0) {
    for (const problem of problems) console.error(`check-sounds: ${problem}`);
    process.exit(1);
  }
}
