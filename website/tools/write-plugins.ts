// GENERATES THE HYPERGROUND STORE PLUGIN PACKAGES in open/plugins/ from
// open/plugins/src/ and the agent-apps pages under open/docs-site/
// (docs/design/23-hg-plugin.md §3).
//
// Usage (from open/ or anywhere):
//   node open/website/tools/write-plugins.ts                  # regenerate committed packages + SHA256SUMS
//   node open/website/tools/write-plugins.ts --zip openai     # also write deterministic open/plugins/dist/openai.zip

import { createHash } from "node:crypto";
import { assertSafeIdentifier, writeBundleSafely } from "./plugins-fs.ts";
import { buildPackageZipBytes, generateAllPlugins, PLUGINS_ROOT } from "./plugins-lib.ts";
import { verifyBundleInMemory, verifyStorePlugins } from "./plugins-verify.ts";

const args = process.argv.slice(2);
const zipTargets: string[] = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--zip") {
    const pkg = args[++i];
    if (!pkg) {
      console.error("write-plugins: --zip requires a package id (e.g. openai)");
      process.exit(2);
    }
    assertSafeIdentifier(pkg, "--zip target");
    zipTargets.push(pkg);
  } else {
    console.error(`write-plugins: unknown argument "${args[i]}"`);
    process.exit(2);
  }
}

const bundle1 = generateAllPlugins();
const bundle2 = generateAllPlugins();
const zips = zipTargets.map((pkgId) => ({
  pkgId,
  bytes: buildPackageZipBytes(bundle1, pkgId),
}));

// Preflight all paths/symlinks/containment AND verify in-memory A1/A3/A4/A5/A6/A7
// BEFORE touching any file or removing any stale generated file on disk.
const writtenZips = writeBundleSafely(
  PLUGINS_ROOT,
  {
    packages: bundle1.config.packages,
    files: bundle1.files,
    sha256sums: bundle1.sha256sums,
  },
  {
    zips,
    preWriteVerify: () => {
      const preProblems: string[] = [];
      verifyBundleInMemory(bundle1, bundle2, (msg) => preProblems.push(msg));
      if (preProblems.length > 0) {
        throw new Error(
          `pre-write verification failed (${preProblems.length} problem(s)):\n- ${preProblems.join("\n- ")}`,
        );
      }
    },
  },
);

for (const wz of writtenZips) {
  const digest = createHash("sha256").update(zips.find((z) => z.pkgId === wz.pkgId)!.bytes).digest("hex");
  console.log(`write-plugins: wrote ${wz.zipPath} (${wz.size} bytes, sha256=${digest})`);
}

const problems: string[] = [];
verifyStorePlugins((msg) => problems.push(msg), { requireDistZips: zipTargets });
if (problems.length > 0) {
  console.error(`write-plugins: verification failed (${problems.length} problem(s)):\n- ${problems.join("\n- ")}`);
  process.exit(1);
}

console.log(
  `write-plugins: generated ${bundle1.files.length} files across ${bundle1.config.packages.length} packages + SHA256SUMS (A1-A7 OK)`,
);
