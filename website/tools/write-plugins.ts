// GENERATES THE HYPERGROUND STORE PLUGIN PACKAGES in open/plugins/ from
// open/plugins/src/ and the agent-apps pages under open/docs-site/
// (docs/design/23-hg-plugin.md §3).
//
// Usage (from open/ or anywhere):
//   node open/website/tools/write-plugins.ts                  # regenerate committed packages + SHA256SUMS
//   node open/website/tools/write-plugins.ts --zip openai     # also write deterministic open/plugins/dist/openai.zip

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  buildPackageZipBytes,
  generateAllPlugins,
  PLUGINS_DIST_DIR,
  PLUGINS_ROOT,
} from "./plugins-lib.ts";
import { verifyStorePlugins } from "./plugins-verify.ts";

const args = process.argv.slice(2);
const zipTargets: string[] = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--zip") {
    const pkg = args[++i];
    if (!pkg) {
      console.error("write-plugins: --zip requires a package id (e.g. openai)");
      process.exit(2);
    }
    zipTargets.push(pkg);
  } else {
    console.error(`write-plugins: unknown argument "${args[i]}"`);
    process.exit(2);
  }
}

const bundle = generateAllPlugins();

// Remove stale generated subdirectories while preserving src/ and dist/.
const managedRoots = new Set<string>(bundle.files.map((f) => f.relPath.split("/")[0]!));
for (const root of managedRoots) {
  const full = join(PLUGINS_ROOT, root);
  if (existsSync(full)) rmSync(full, { recursive: true, force: true });
}

for (const file of bundle.files) {
  const target = join(PLUGINS_ROOT, file.relPath);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, file.content);
}
writeFileSync(join(PLUGINS_ROOT, "SHA256SUMS"), bundle.sha256sums);

for (const pkgId of zipTargets) {
  const zipBytes = buildPackageZipBytes(bundle, pkgId);
  mkdirSync(PLUGINS_DIST_DIR, { recursive: true });
  const zipPath = join(PLUGINS_DIST_DIR, `${pkgId}.zip`);
  writeFileSync(zipPath, zipBytes);
  const digest = createHash("sha256").update(zipBytes).digest("hex");
  console.log(`write-plugins: wrote ${zipPath} (${zipBytes.length} bytes, sha256=${digest})`);
}

const problems: string[] = [];
verifyStorePlugins((msg) => problems.push(msg));
if (problems.length > 0) {
  console.error(`write-plugins: verification failed (${problems.length} problem(s)):\n- ${problems.join("\n- ")}`);
  process.exit(1);
}

console.log(
  `write-plugins: generated ${bundle.files.length} files across ${bundle.config.packages.length} packages + SHA256SUMS (A1-A7 OK)`,
);
