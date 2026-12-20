// WRITES THE REPO-ROOT open/plugin.json for production, from the same
// agentPluginManifest() the site serves at /plugin.json, so its `version`
// follows the newest release in docs-site/releases.json. The release cut
// (scripts/release.sh rc) runs this right after it adds the new release, so
// check-the-build.ts, which requires open/plugin.json to equal
// agentPluginManifest(production), never fails on a stale version.
//
//   node website/tools/write-plugin-manifest.ts      (from open/)

import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { agentPluginManifest } from "../src/agent-plugin.ts";

const PRODUCTION = { site: "https://hyperground.net", docs: "https://hyperground.net/docs" };
const target = fileURLToPath(new URL("../../plugin.json", import.meta.url));
writeFileSync(target, `${JSON.stringify(agentPluginManifest(PRODUCTION), null, 2)}\n`);
console.log(`write-plugin-manifest: ${target} (version ${String(agentPluginManifest(PRODUCTION).version)})`);
