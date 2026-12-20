// HYPERGROUND STORE PLUGIN VERIFIER (docs/design/23-hg-plugin.md §4, Tests A1-A7
// + generator path/symlink/containment safety self-checks).
// Split out from open/website/tools/plugins-lib.ts to keep every tool file well under 1,000 lines.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import {
  assertRealDirNoSymlink,
  lstatIfExists,
  type PackageIdentityFields,
  preflightPackageConfigs,
  readContainedRegularFile,
  validateGeneratedRelPath,
  writeBundleSafely,
} from "./plugins-fs.ts";
import {
  AGENT_PLUGIN_SCHEMA_ID,
  buildPackageZipBytes,
  type GeneratedBundle,
  generateAllPlugins,
  OPEN_ROOT,
  PLUGINS_ROOT,
  PLUGINS_SRC_DIR,
} from "./plugins-lib.ts";
import { extractInstallWithoutScriptBlock } from "./plugins-render.ts";

// --- Strict YAML frontmatter parser (Test A1) ---

export interface ParsedFrontmatter {
  name?: string;
  description?: string;
  raw: Record<string, unknown>;
}

/** Strict YAML frontmatter parser for SKILL.md files (Test A1):
 *  supports nested mappings, sequences (block `- item` & inline `[a, b]`),
 *  double-quoted/unquoted scalars, and booleans; rejects unquoted values containing `: `. */
export function parseSkillFrontmatter(markdown: string, label: string): ParsedFrontmatter {
  const match = /^---\n([\s\S]*?)\n---\n/.exec(markdown);
  if (!match) {
    throw new Error(`${label}: missing or malformed YAML frontmatter (must start with ---\\n...\\n---\\n)`);
  }
  const lines = match[1]!.split("\n");
  const root: Record<string, unknown> = {};
  const stack: Array<{ indent: number; target: Record<string, unknown> | unknown[] }> = [
    { indent: -1, target: root },
  ];

  const parseScalar = (raw: string, lineNo: number): string | boolean => {
    const s = raw.trim();
    if (s.startsWith('"')) {
      if (!s.endsWith('"') || s.length < 2) {
        throw new Error(`${label}: frontmatter line ${lineNo}: unterminated double-quoted string`);
      }
      return JSON.parse(s) as string;
    }
    if (s.startsWith("'")) {
      if (!s.endsWith("'") || s.length < 2) {
        throw new Error(`${label}: frontmatter line ${lineNo}: unterminated single-quoted string`);
      }
      return s.slice(1, -1).replaceAll("''", "'");
    }
    if (s.includes(": ")) {
      throw new Error(`${label}: frontmatter line ${lineNo}: unquoted YAML scalar contains ": "`);
    }
    if (s === "true") return true;
    if (s === "false") return false;
    return s;
  };

  const parseInlineArray = (raw: string, lineNo: number): unknown[] => {
    const inner = raw.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(",").map((part) => parseScalar(part, lineNo));
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 2;
    const rawLine = lines[i]!;
    if (!rawLine.trim() || rawLine.trim().startsWith("#")) continue;
    if (rawLine.includes("\t")) {
      throw new Error(`${label}: frontmatter line ${lineNo}: tabs are forbidden in YAML indentation`);
    }
    const indent = rawLine.length - rawLine.trimStart().length;
    const trimmed = rawLine.trim();

    while (stack.length > 1 && indent <= stack[stack.length - 1]!.indent) {
      stack.pop();
    }
    const parent = stack[stack.length - 1]!.target;

    if (trimmed.startsWith("- ")) {
      if (!Array.isArray(parent)) {
        throw new Error(`${label}: frontmatter line ${lineNo}: list item outside sequence`);
      }
      const rest = trimmed.slice(2).trim();
      const colonIdx = rest.indexOf(":");
      if (colonIdx > 0 && !rest.startsWith('"') && !rest.startsWith("'")) {
        const key = rest.slice(0, colonIdx).trim();
        const valRaw = rest.slice(colonIdx + 1).trim();
        const obj: Record<string, unknown> = {};
        obj[key] = valRaw ? parseScalar(valRaw, lineNo) : {};
        parent.push(obj);
        stack.push({ indent: indent + 1, target: obj });
      } else {
        parent.push(parseScalar(rest, lineNo));
      }
      continue;
    }

    if (Array.isArray(parent)) {
      throw new Error(`${label}: frontmatter line ${lineNo}: mapping entry inside sequence`);
    }
    const colonIdx = trimmed.indexOf(":");
    if (colonIdx <= 0) {
      throw new Error(`${label}: frontmatter line ${lineNo}: invalid YAML line "${trimmed}"`);
    }
    const key = trimmed.slice(0, colonIdx).trim();
    if (!/^[A-Za-z0-9_.-]+$/.test(key)) {
      throw new Error(`${label}: frontmatter line ${lineNo}: invalid YAML key "${key}"`);
    }
    if (Object.hasOwn(parent, key)) {
      throw new Error(`${label}: frontmatter line ${lineNo}: duplicate YAML key "${key}"`);
    }
    const valRaw = trimmed.slice(colonIdx + 1).trim();
    if (valRaw === "") {
      // Peek next non-empty line to see whether this starts a sequence or nested map.
      let nextTrimmed = "";
      for (let j = i + 1; j < lines.length; j++) {
        const cand = lines[j]!.trim();
        if (cand && !cand.startsWith("#")) {
          nextTrimmed = cand;
          break;
        }
      }
      if (nextTrimmed.startsWith("- ")) {
        const arr: unknown[] = [];
        parent[key] = arr;
        stack.push({ indent, target: arr });
      } else {
        const obj: Record<string, unknown> = {};
        parent[key] = obj;
        stack.push({ indent, target: obj });
      }
    } else if (valRaw.startsWith("[") && valRaw.endsWith("]")) {
      parent[key] = parseInlineArray(valRaw, lineNo);
    } else {
      parent[key] = parseScalar(valRaw, lineNo);
    }
  }

  return {
    name: typeof root.name === "string" ? root.name : undefined,
    description: typeof root.description === "string" ? root.description : undefined,
    raw: root,
  };
}

// --- Vendored Agent Plugins 1.0.0 schema validator (Test A5) ---

function validateAgainstAgentPluginSchema(
  doc: unknown,
  label: string,
  schema: {
    required: string[];
    properties: Record<string, Record<string, unknown>>;
    additionalProperties: boolean;
  },
  fail: (msg: string) => void,
): void {
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    fail(`${label}: manifest must be a JSON object`);
    return;
  }
  const obj = doc as Record<string, unknown>;
  for (const req of schema.required) {
    if (!Object.hasOwn(obj, req)) fail(`${label}: missing required property "${req}"`);
  }
  const allowedTop = new Set(Object.keys(schema.properties));
  if (schema.additionalProperties === false) {
    for (const k of Object.keys(obj)) {
      if (!allowedTop.has(k)) {
        fail(`${label}: disallowed top-level property "${k}" (schema additionalProperties=false)`);
      }
    }
  }
  if (obj.$schema !== schema.properties.$schema?.const) {
    fail(`${label}: $schema must equal ${String(schema.properties.$schema?.const)}`);
  }
  const nameSpec = schema.properties.name as { minLength: number; maxLength: number; pattern: string };
  if (
    typeof obj.name !== "string" ||
    obj.name.length < nameSpec.minLength ||
    obj.name.length > nameSpec.maxLength ||
    !new RegExp(nameSpec.pattern).test(obj.name)
  ) {
    fail(`${label}: invalid name "${String(obj.name)}" against Agent Plugins 1.0.0 pattern`);
  }
  for (const strField of ["version", "description", "homepage", "repository", "license"]) {
    if (Object.hasOwn(obj, strField) && typeof obj[strField] !== "string") {
      fail(`${label}: "${strField}" must be a string`);
    }
  }
  if (Object.hasOwn(obj, "keywords")) {
    if (!Array.isArray(obj.keywords) || !obj.keywords.every((k) => typeof k === "string")) {
      fail(`${label}: "keywords" must be an array of strings`);
    }
  }
  if (Object.hasOwn(obj, "author")) {
    if (typeof obj.author !== "object" || obj.author === null || Array.isArray(obj.author)) {
      fail(`${label}: "author" must be an object`);
    } else {
      const author = obj.author as Record<string, unknown>;
      const allowedAuthor = new Set(["name", "email", "url"]);
      for (const [k, v] of Object.entries(author)) {
        if (!allowedAuthor.has(k)) fail(`${label}: disallowed author property "${k}"`);
        if (typeof v !== "string") fail(`${label}: author.${k} must be a string`);
      }
    }
  }
  if (Object.hasOwn(obj, "extensions")) {
    if (typeof obj.extensions !== "object" || obj.extensions === null || Array.isArray(obj.extensions)) {
      fail(`${label}: "extensions" must be an object`);
    } else {
      for (const [ns, val] of Object.entries(obj.extensions as Record<string, unknown>)) {
        if (typeof val !== "object" || val === null || Array.isArray(val)) {
          fail(`${label}: extensions["${ns}"] must be an object`);
        }
      }
    }
  }
}

function compareSemver(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  }
  return 0;
}

/** Walks all entries under root using lstatSync (never following symlinks) and records
 *  failures on any symlink or non-regular file found anywhere under open/plugins/. */
function walkFilesNoSymlinks(root: string, fail: (msg: string) => void, base = root): string[] {
  if (!existsSync(root)) return [];
  const out: string[] = [];
  for (const name of readdirSync(root)) {
    const full = join(root, name);
    const rel = full.slice(base.length + 1).replace(/\\/g, "/");
    const st = lstatSync(full);
    if (st.isSymbolicLink()) {
      fail(`plugins safety: symlink forbidden at open/plugins/${rel}`);
      continue;
    }
    if (st.isDirectory()) {
      out.push(...walkFilesNoSymlinks(full, fail, base));
    } else if (st.isFile()) {
      out.push(rel);
    } else {
      fail(`plugins safety: non-regular file forbidden at open/plugins/${rel}`);
    }
  }
  return out.sort();
}

// --- In-memory bundle checks (run BEFORE any write/cleanup, and again on disk verify) ---

export function verifyBundleInMemory(
  bundle1: GeneratedBundle,
  bundle2: GeneratedBundle,
  fail: (msg: string) => void,
): void {
  // A7 (build determinism): two builds are byte-identical, including deterministic OpenAI ZIP.
  if (bundle1.sha256sums !== bundle2.sha256sums || bundle1.files.length !== bundle2.files.length) {
    fail("plugins A7: two consecutive builds produced different SHA256SUMS");
  }
  const openaiPkg = bundle1.config.packages.find((p) => p.store === "openai");
  if (openaiPkg) {
    const zip1 = buildPackageZipBytes(bundle1, openaiPkg.id);
    const zip2 = buildPackageZipBytes(bundle2, openaiPkg.id);
    if (!zip1.equals(zip2)) {
      fail("plugins A7: two builds of the deterministic OpenAI ZIP differed");
    }
  }

  const expectedMap = new Map<string, Buffer>();
  for (const f of bundle1.files) expectedMap.set(f.relPath, f.content);
  const pkgById = new Map(bundle1.config.packages.map((p) => [p.id, p]));

  const schema = JSON.parse(
    readContainedRegularFile(
      PLUGINS_SRC_DIR,
      "agent-plugin-1.0.0.schema.json",
      "plugins/src/agent-plugin-1.0.0.schema.json",
    ).toString("utf8"),
  ) as {
    required: string[];
    properties: Record<string, Record<string, unknown>>;
    additionalProperties: boolean;
  };
  const PRICE_WORDS_RE = /\b(free|price|pricing|paid|cost|costs|trial|subscription|usd|usdc)\b|\$/i;
  const MAX_NON_IMAGE_BYTES = 256 * 1024;

  for (const f of bundle1.files) {
    const isImage = /\.(png|jpg|jpeg|webp|svg)$/i.test(f.relPath);
    if (!isImage && f.content.length > MAX_NON_IMAGE_BYTES) {
      fail(`plugins A6: non-image file open/plugins/${f.relPath} is ${f.content.length} bytes (max ${MAX_NON_IMAGE_BYTES})`);
    }
    const text = isImage ? null : f.content.toString("utf8");

    // A1: every SKILL.md parses as strict YAML, name == folder, description <= 60 chars ending in '.'
    if (f.relPath.endsWith("/SKILL.md") && text !== null) {
      try {
        const fm = parseSkillFrontmatter(text, `open/plugins/${f.relPath}`);
        const folderName = basename(dirname(f.relPath));
        if (fm.name !== folderName) {
          fail(`plugins A1: open/plugins/${f.relPath} frontmatter name "${fm.name ?? ""}" != folder "${folderName}"`);
        }
        if (!fm.description || fm.description.length > 60 || !fm.description.endsWith(".")) {
          fail(
            `plugins A1: open/plugins/${f.relPath} description must be <= 60 chars ending with "." (got ${fm.description?.length ?? 0} chars)`,
          );
        }
        const ownerPkg = pkgById.get(f.owner);
        if (ownerPkg?.alias_of && fm.description && !fm.description.startsWith(`Alias of ${ownerPkg.alias_of}.`)) {
          fail(
            `plugins A1: alias skill open/plugins/${f.relPath} description must start with "Alias of ${ownerPkg.alias_of}."`,
          );
        }
      } catch (err) {
        fail(`plugins A1: ${(err as Error).message}`);
      }
    }

    // A3: OpenAI skill stops at handoff and asks for no email code (case-insensitive)
    if (openaiPkg && f.relPath === `${openaiPkg.out_dir}/skills/${openaiPkg.skill_name}/SKILL.md` && text !== null) {
      if (!text.includes("Stop. Tell your owner the next step is theirs:")) {
        fail(`plugins A3: open/plugins/${f.relPath} missing OpenAI handoff stop instruction`);
      }
      const stepsOnlyLower = text.slice(text.indexOf("## Steps")).toLowerCase();
      if (/\bhgy\s+verify\b(?!\s+--help)/.test(stepsOnlyLower)) {
        fail(`plugins A3: open/plugins/${f.relPath} contains post-handoff "hgy verify" invocation`);
      }
      for (const forbidden of [
        "hgy signup",
        "turn 2",
        "8-character",
        "email code",
        "verification code",
        "one-time",
        "otp",
        "--code",
      ]) {
        if (stepsOnlyLower.includes(forbidden)) {
          fail(`plugins A3: open/plugins/${f.relPath} contains post-handoff/OTP text "${forbidden}"`);
        }
      }
    }

    // A3/item 6: OpenAI README & manifest must not claim the package completes email signup
    if (openaiPkg && f.relPath === `${openaiPkg.out_dir}/README.md` && text !== null) {
      if (/signs up with an email/i.test(text)) {
        fail(`plugins A3: open/plugins/${f.relPath} claims to complete email signup despite handoff`);
      }
    }

    // Anthropic §2F check on Claude skill: inline executable steps, separate Claude Code vs Duet,
    // no external instruction fetch, no ChatGPT Dot routine reference.
    if (f.relPath === "claude/skills/join-hg/SKILL.md" && text !== null) {
      for (const requiredHeading of [
        "## Claude Code steps",
        "## Duet steps",
        "## Scriptless install block (inlined)",
      ]) {
        if (!text.includes(requiredHeading)) {
          fail(`plugins Claude §2F: open/plugins/${f.relPath} missing required section "${requiredHeading}"`);
        }
      }
      const expectedInstallBlock = extractInstallWithoutScriptBlock();
      if (!text.includes(expectedInstallBlock)) {
        fail(`plugins Claude §2F: open/plugins/${f.relPath} missing verbatim inlined install-without-script block`);
      }
      for (const forbidden of [
        "chatgpt-dots",
        "claude-duet.md#",
        "claude-duet/#scriptless-install-block-inlined",
        "from [Install without running a script]",
      ]) {
        if (text.includes(forbidden)) {
          fail(`plugins Claude §2F: open/plugins/${f.relPath} contains external step/routine reference "${forbidden}"`);
        }
      }
    }

    // Nous Research hardline skill layout check (CONTRIBUTING.md)
    if (f.relPath === "nous-hermes/optional-skills/social-media/join-hg/SKILL.md" && text !== null) {
      const requiredNousSections = [
        "## When to Use",
        "## Prerequisites",
        "## How to Run",
        "## Quick Reference",
        "## Procedure",
        "## Pitfalls",
        "## Verification",
      ];
      let lastIdx = -1;
      for (const heading of requiredNousSections) {
        const idx = text.indexOf(`\n${heading}\n`);
        if (idx < 0) {
          fail(`plugins Nous: open/plugins/${f.relPath} missing required section "${heading}"`);
        } else if (idx <= lastIdx) {
          fail(`plugins Nous: open/plugins/${f.relPath} section "${heading}" is out of required order`);
        } else {
          lastIdx = idx;
        }
      }
      if (text.includes("cronjob_manage")) {
        fail(`plugins Nous: open/plugins/${f.relPath} must use native "cronjob" tool name, not "cronjob_manage"`);
      }
      if (!text.includes("terminal") || !text.includes("cronjob")) {
        fail(`plugins Nous: open/plugins/${f.relPath} missing native Hermes tool framing (terminal/cronjob)`);
      }
      if (!expectedMap.has("nous-hermes/tests/skills/test_join_hg_skill.py")) {
        fail("plugins Nous: missing required PR test nous-hermes/tests/skills/test_join_hg_skill.py");
      }
    }

    // A4: every absolute URL in every text/JSON file has an allowed host AND destination path
    // (rejects userinfo, unexpected ports, non-HTTPS outside loopback, traversal, unknown paths).
    if (text !== null) {
      for (const match of text.matchAll(/https?:\/\/[^\s)"'`<>[\]}]+/g)) {
        const rawUrl = match[0].replace(/[.,;:]+$/, "");
        if (f.relPath.endsWith("plugin.json") && rawUrl === AGENT_PLUGIN_SCHEMA_ID) continue;
        let parsed: URL;
        try {
          parsed = new URL(rawUrl);
        } catch {
          fail(`plugins A4: invalid URL "${rawUrl}" in open/plugins/${f.relPath}`);
          continue;
        }
        if (parsed.username || parsed.password) {
          fail(`plugins A4: URL with userinfo forbidden ("${rawUrl}") in open/plugins/${f.relPath}`);
          continue;
        }
        if (parsed.pathname.includes("..")) {
          fail(`plugins A4: URL with path traversal forbidden ("${rawUrl}") in open/plugins/${f.relPath}`);
          continue;
        }
        const host = parsed.hostname.toLowerCase();
        const path = parsed.pathname;
        const okHyperground =
          host === "hyperground.net" &&
          parsed.protocol === "https:" &&
          parsed.port === "" &&
          parsed.search === "" &&
          (path === "/" ||
            path === "/v1" ||
            path === "/mcp" ||
            path === "/install.sh" ||
            path === "/llms.txt" ||
            path === "/SKILL.md" ||
            path === "/privacy" ||
            path === "/terms" ||
            path === "/contact" ||
            path === "/docs" ||
            path.startsWith("/docs/") ||
            path.startsWith("/hgy/"));
        const okGithub =
          host === "github.com" &&
          parsed.protocol === "https:" &&
          parsed.port === "" &&
          parsed.search === "" &&
          (path === "/avive/hgy" ||
            path.startsWith("/avive/hgy/") ||
            path === "/avive/hg-plugins" ||
            path.startsWith("/avive/hg-plugins/"));
        const okLoopback =
          host === "127.0.0.1" &&
          parsed.protocol === "http:" &&
          parsed.search === "" &&
          (path === "/hooks/agent" || path === "/webhooks/hg");
        if (!okHyperground && !okGithub && !okLoopback) {
          fail(`plugins A4: disallowed URL destination "${rawUrl}" in open/plugins/${f.relPath}`);
        }
      }
    }

    // A5: portable root plugin.json manifests (OpenAI, Grok) validate against vendored schema
    if ((f.relPath === "openai/plugin.json" || f.relPath === "grok/plugin.json") && text !== null) {
      const manifest = JSON.parse(text) as Record<string, unknown>;
      validateAgainstAgentPluginSchema(manifest, `open/plugins/${f.relPath}`, schema, fail);

      if (f.relPath === "openai/plugin.json") {
        const ext = (manifest.extensions as Record<string, unknown> | undefined)?.["com.openai"] as
          | Record<string, unknown>
          | undefined;
        if (!ext) {
          fail("plugins A5: openai/plugin.json missing extensions['com.openai']");
        } else {
          const onboarding = ext.onboardingSkill;
          if (typeof onboarding !== "string" || !onboarding.startsWith("./")) {
            fail("plugins A5: openai/plugin.json onboardingSkill must start with ./");
          } else if (!expectedMap.has(`openai/${onboarding.slice(2)}`)) {
            fail(`plugins A5: openai/plugin.json onboardingSkill target missing: ${onboarding}`);
          }
          const iface = ext.interface as Record<string, unknown> | undefined;
          if (!iface) {
            fail("plugins A5: openai/plugin.json missing extensions['com.openai'].interface");
          } else {
            for (const pathKey of ["logo", "composerIcon"]) {
              const p = iface[pathKey];
              if (typeof p !== "string" || !p.startsWith("./")) {
                fail(`plugins A5: openai/plugin.json interface.${pathKey} must start with ./`);
              } else if (!expectedMap.has(`openai/${p.slice(2)}`)) {
                fail(`plugins A5: openai/plugin.json interface.${pathKey} target missing: ${p}`);
              }
            }
            // A6: OpenAI listing text limits & no price words (OpenAI §1.3)
            const displayName = String(iface.displayName ?? "");
            const shortDesc = String(iface.shortDescription ?? "");
            const longDesc = String(iface.longDescription ?? "");
            if (displayName.length === 0 || displayName.length > 30) {
              fail(`plugins A6: OpenAI displayName length ${displayName.length} out of 1..30`);
            }
            if (shortDesc.length === 0 || shortDesc.length > 30) {
              fail(`plugins A6: OpenAI shortDescription length ${shortDesc.length} out of 1..30`);
            }
            if (longDesc.length === 0 || longDesc.length > 4000) {
              fail(`plugins A6: OpenAI longDescription length ${longDesc.length} out of 1..4000`);
            }
            if (/signs up with an email/i.test(longDesc)) {
              fail('plugins A3: OpenAI longDescription claims to complete email signup despite handoff');
            }
            for (const [field, val] of [
              ["description", String(manifest.description ?? "")],
              ["displayName", displayName],
              ["shortDescription", shortDesc],
              ["longDescription", longDesc],
            ] as const) {
              const hit = val.match(PRICE_WORDS_RE);
              if (hit) {
                fail(`plugins A6: OpenAI listing field "${field}" contains forbidden price word "${hit[0]}"`);
              }
            }
          }
        }
      }
    }

    // A5 (Claude directory manifest check; run `claude plugin validate --profile directory --strict` at publish)
    if (f.relPath === "claude/.claude-plugin/plugin.json" && text !== null) {
      const manifest = JSON.parse(text) as Record<string, unknown>;
      for (const req of ["name", "version", "description", "license"]) {
        if (typeof manifest[req] !== "string" || (manifest[req] as string).length === 0) {
          fail(`plugins A5: claude/.claude-plugin/plugin.json missing required string "${req}"`);
        }
      }
      const author = manifest.author as Record<string, unknown> | undefined;
      if (!author || typeof author.name !== "string" || author.name.length === 0) {
        fail('plugins A5: claude/.claude-plugin/plugin.json missing required "author.name"');
      }
    }

    // A6: README >= 40 words
    if (f.relPath.endsWith("/README.md") && text !== null) {
      const words = text.trim().split(/\s+/).filter(Boolean).length;
      if (words < 40) {
        fail(`plugins A6: open/plugins/${f.relPath} has only ${words} words (minimum 40)`);
      }
    }
  }

  // A7 (tag version ratchet): if a `plugin-<id>-v<ver>` tag exists in open/, any added,
  // removed, or modified file since the highest published tag requires a strictly higher
  // version in plugins.toml. Never silently skip git failures.
  let tagsRaw: string;
  try {
    tagsRaw = execFileSync("git", ["-C", OPEN_ROOT, "tag", "-l", "plugin-*-v*"], { encoding: "utf8" });
  } catch (err) {
    fail(`plugins A7: failed to list git plugin tags in open/: ${(err as Error).message}`);
    return;
  }
  const allTags = tagsRaw.split(/\r?\n/).filter(Boolean);
  for (const pkg of bundle1.config.packages) {
    const prefix = `plugin-${pkg.id}-v`;
    const versions = allTags
      .filter((t) => t.startsWith(prefix))
      .map((t) => t.slice(prefix.length))
      .filter((v) => /^\d+\.\d+\.\d+$/.test(v))
      .sort(compareSemver);
    const latestTagVer = versions[versions.length - 1];
    if (!latestTagVer) continue;
    if (compareSemver(pkg.version, latestTagVer) > 0) continue;
    const tagRef = `${prefix}${latestTagVer}`;
    const pkgFiles = bundle1.files.filter(
      (f) =>
        f.owner === pkg.id ||
        (pkg.store === "grok" && f.owner === "grok-repo-root-cursor") ||
        (pkg.store === "claude" && f.owner === "grok-repo-root-claude"),
    );
    const treePaths = [`plugins/${pkg.out_dir}`];
    if (pkg.store === "grok") treePaths.push("plugins/grok-repo-root/.cursor-plugin/marketplace.json");
    if (pkg.store === "claude") treePaths.push("plugins/grok-repo-root/.claude-plugin/marketplace.json");
    if (pkg.store === "nous-hermes") treePaths.push("plugins/nous-hermes/tests/skills/test_join_hg_skill.py");
    let taggedList: string[];
    try {
      taggedList = execFileSync("git", ["-C", OPEN_ROOT, "ls-tree", "-r", "--name-only", tagRef, "--", ...treePaths], {
        encoding: "utf8",
      })
        .split(/\r?\n/)
        .filter(Boolean)
        .sort();
    } catch (err) {
      fail(`plugins A7: failed to inspect git tag ${tagRef}: ${(err as Error).message}`);
      continue;
    }
    const curList = pkgFiles.map((f) => `plugins/${f.relPath}`).sort();
    if (taggedList.length !== curList.length || taggedList.some((p, i) => p !== curList[i])) {
      fail(
        `plugins A7: package "${pkg.id}" file set changed since tag ${tagRef} without bumping version above ${latestTagVer}`,
      );
      continue;
    }
    for (const f of pkgFiles) {
      let taggedBytes: Buffer;
      try {
        taggedBytes = execFileSync("git", ["-C", OPEN_ROOT, "show", `${tagRef}:plugins/${f.relPath}`]);
      } catch (err) {
        fail(`plugins A7: failed to read ${tagRef}:plugins/${f.relPath}: ${(err as Error).message}`);
        break;
      }
      if (!taggedBytes.equals(f.content)) {
        fail(
          `plugins A7: package "${pkg.id}" changed since tag ${tagRef} (${f.relPath}) without bumping version above ${latestTagVer}`,
        );
        break;
      }
    }
  }
}

// --- Isolated tempdir self-checks for generator path/symlink/cleanup safety ---

function expectThrows(label: string, fn: () => void, fail: (msg: string) => void): void {
  try {
    fn();
  } catch {
    return;
  }
  fail(`plugins safety self-check failed: expected "${label}" to be refused`);
}

export function verifyGeneratorSafetySelfChecks(fail: (msg: string) => void): void {
  const basePkg: PackageIdentityFields = {
    id: "grok",
    store: "grok",
    out_dir: "grok",
    slug: "hyperground",
    skill_name: "join-hg",
    page: "grok-bot.md",
  };

  // 1. Preflight rejects bad out_dir values (absolute, .., empty/dot/backslash, disallowed root)
  for (const badOutDir of [
    "/",
    "/grok",
    "/clawhub/hyperground",
    "..",
    "../open",
    "grok/..",
    "grok/../src",
    "clawhub//hyperground",
    "clawhub/./hyperground",
    "grok/",
    "grok\\sub",
    "src",
    "src/evil",
    "dist",
    "dist/evil",
    "SHA256SUMS",
    "rogue",
  ]) {
    expectThrows(
      `bad out_dir=${badOutDir}`,
      () => preflightPackageConfigs([{ ...basePkg, out_dir: badOutDir }]),
      fail,
    );
  }

  // 2. Preflight rejects bad page/id/slug/skill_name, duplicates, and overlapping out_dirs
  expectThrows("traversal page", () => preflightPackageConfigs([{ ...basePkg, page: "../index.md" }]), fail);
  expectThrows("absolute page", () => preflightPackageConfigs([{ ...basePkg, page: "/etc/passwd" }]), fail);
  expectThrows("bad id", () => preflightPackageConfigs([{ ...basePkg, id: "../evil" }]), fail);
  expectThrows("duplicate id", () => preflightPackageConfigs([basePkg, { ...basePkg }]), fail);
  expectThrows(
    "bad generated relPath src/",
    () => validateGeneratedRelPath("src/plugins.toml", "test"),
    fail,
  );
  expectThrows(
    "bad generated relPath top-level",
    () => validateGeneratedRelPath("SHA256SUMS", "test"),
    fail,
  );

  // 3. Isolated temp-dir write/cleanup & symlink attack checks (NEVER touches the worktree)
  const sandbox = realpathSync(mkdtempSync(join(tmpdir(), "hg-plugins-safety-")));
  try {
    const pluginsDir = join(sandbox, "plugins");
    const outsideDir = join(sandbox, "outside");
    mkdirSync(join(pluginsDir, "src"), { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    const srcSentinel = join(pluginsDir, "src/sentinel.txt");
    const outsideSentinel = join(outsideDir, "keep.txt");
    writeFileSync(srcSentinel, "keep-src\n");
    writeFileSync(outsideSentinel, "keep-outside\n");

    const fileContent = Buffer.from("hello\n", "utf8");
    const fileSha = createHash("sha256").update(fileContent).digest("hex");
    const goodPlan = {
      packages: [basePkg],
      files: [{ relPath: "grok/README.md", content: fileContent }],
      sha256sums: `${fileSha}  grok/README.md\n`,
    };

    // 3a. Bad out_dir in writeBundleSafely refuses BEFORE touching src/ or writing anything
    expectThrows(
      "writeBundleSafely absolute out_dir",
      () =>
        writeBundleSafely(pluginsDir, {
          ...goodPlan,
          packages: [{ ...basePkg, out_dir: "/grok" }],
        }),
      fail,
    );
    expectThrows(
      "writeBundleSafely .. out_dir",
      () =>
        writeBundleSafely(pluginsDir, {
          ...goodPlan,
          packages: [{ ...basePkg, out_dir: "../outside" }],
        }),
      fail,
    );
    expectThrows(
      "writeBundleSafely duplicate relPath",
      () =>
        writeBundleSafely(pluginsDir, {
          ...goodPlan,
          files: [
            { relPath: "grok/README.md", content: fileContent },
            { relPath: "grok/README.md", content: fileContent },
          ],
        }),
      fail,
    );
    expectThrows(
      "writeBundleSafely bad --zip target",
      () =>
        writeBundleSafely(pluginsDir, goodPlan, {
          zips: [{ pkgId: "../outside", bytes: Buffer.from("x") }],
        }),
      fail,
    );

    // 3b. Symlink (live & dangling/broken) at SHA256SUMS refused BEFORE any write
    const sumsPath = join(pluginsDir, "SHA256SUMS");
    symlinkSync(outsideSentinel, sumsPath);
    expectThrows("symlink SHA256SUMS", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(sumsPath);
    symlinkSync(join(outsideDir, "dangling-target"), sumsPath);
    expectThrows("dangling symlink SHA256SUMS", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    if (lstatIfExists(join(pluginsDir, "grok/README.md"))) {
      fail("plugins safety self-check: dangling SHA256SUMS allowed write before aborting");
    }
    rmSync(sumsPath);

    // 3b2. Failing preWriteVerify aborts BEFORE any disk write
    expectThrows(
      "preWriteVerify abort before write",
      () =>
        writeBundleSafely(pluginsDir, goodPlan, {
          preWriteVerify: () => {
            throw new Error("simulated verification failure");
          },
        }),
      fail,
    );
    if (lstatIfExists(join(pluginsDir, "grok/README.md"))) {
      fail("plugins safety self-check: preWriteVerify failure wrote files before aborting");
    }

    // 3c. Tampered SHA256SUMS targeting src/sentinel.txt or ../outside/keep.txt refused before any unlink
    writeFileSync(sumsPath, `${fileSha}  src/sentinel.txt\n`);
    expectThrows("tampered SHA256SUMS src/", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    writeFileSync(sumsPath, `${fileSha}  ../outside/keep.txt\n`);
    expectThrows("tampered SHA256SUMS ..", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(sumsPath);

    // 3d. Symlink (live & dangling) at managed package root dir refused
    symlinkSync(outsideDir, join(pluginsDir, "grok"));
    expectThrows("symlink grok dir", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(join(pluginsDir, "grok"));
    symlinkSync(join(outsideDir, "dangling-dir"), join(pluginsDir, "grok"));
    expectThrows("dangling symlink grok dir", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(join(pluginsDir, "grok"));

    // 3e. Symlink at target file refused
    mkdirSync(join(pluginsDir, "grok"));
    symlinkSync(outsideSentinel, join(pluginsDir, "grok/README.md"));
    expectThrows("symlink target file", () => writeBundleSafely(pluginsDir, goodPlan), fail);
    rmSync(join(pluginsDir, "grok"), { recursive: true, force: true });

    // 3f. Symlink at dist/ and at dist/grok.zip refused
    symlinkSync(outsideDir, join(pluginsDir, "dist"));
    expectThrows(
      "symlink dist dir",
      () => writeBundleSafely(pluginsDir, goodPlan, { zips: [{ pkgId: "grok", bytes: Buffer.from("zip") }] }),
      fail,
    );
    rmSync(join(pluginsDir, "dist"));
    mkdirSync(join(pluginsDir, "dist"));
    symlinkSync(outsideSentinel, join(pluginsDir, "dist/grok.zip"));
    expectThrows(
      "symlink dist zip file",
      () => writeBundleSafely(pluginsDir, goodPlan, { zips: [{ pkgId: "grok", bytes: Buffer.from("zip") }] }),
      fail,
    );
    rmSync(join(pluginsDir, "dist"), { recursive: true, force: true });

    // 3g. Symlink as pluginsRoot itself refused
    const linkedRoot = join(sandbox, "linked-plugins");
    symlinkSync(pluginsDir, linkedRoot);
    expectThrows("symlink pluginsRoot", () => writeBundleSafely(linkedRoot, goodPlan), fail);
    rmSync(linkedRoot);

    // 3h. Positive write + selective stale-file cleanup (unlinks ONLY old known generated file;
    //     never touches src/sentinel.txt or unknown user file)
    const staleContent = Buffer.from("old\n", "utf8");
    const staleSha = createHash("sha256").update(staleContent).digest("hex");
    mkdirSync(join(pluginsDir, "grok/sub"), { recursive: true });
    writeFileSync(join(pluginsDir, "grok/sub/stale.txt"), staleContent);
    writeFileSync(join(pluginsDir, "grok/untracked.txt"), "keep-untracked\n");
    writeFileSync(sumsPath, `${staleSha}  grok/sub/stale.txt\n`);

    writeBundleSafely(pluginsDir, goodPlan);
    if (existsSync(join(pluginsDir, "grok/sub/stale.txt")) || existsSync(join(pluginsDir, "grok/sub"))) {
      fail("plugins safety self-check: stale known file and empty parent dir were not cleaned up");
    }
    if (readFileSync(join(pluginsDir, "grok/untracked.txt"), "utf8") !== "keep-untracked\n") {
      fail("plugins safety self-check: unknown file was unexpectedly modified or removed");
    }
    if (readFileSync(srcSentinel, "utf8") !== "keep-src\n" || readFileSync(outsideSentinel, "utf8") !== "keep-outside\n") {
      fail("plugins safety self-check: sentinel file was unexpectedly modified");
    }
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }
}

// --- Full disk verification: Tests A1 through A7 + generator safety self-checks ---

export function verifyStorePlugins(
  fail: (msg: string) => void,
  options: { requireDistZips?: readonly string[] } = {},
): void {
  // Reject symlinked plugins root before walking.
  try {
    assertRealDirNoSymlink(PLUGINS_ROOT, "open/plugins");
  } catch (err) {
    fail(`plugins safety: ${(err as Error).message}`);
    return;
  }

  const bundle1 = generateAllPlugins();
  const bundle2 = generateAllPlugins();
  verifyBundleInMemory(bundle1, bundle2, fail);

  // A6 (closed file allowlist) + symlink scan across the entire open/plugins/ tree.
  const expectedMap = new Map<string, Buffer>();
  for (const f of bundle1.files) expectedMap.set(f.relPath, f.content);
  const expectedZips = new Map<string, Buffer>();
  for (const z of bundle1.zips) expectedZips.set(z.relPath, z.bytes);

  const allDiskFiles = walkFilesNoSymlinks(PLUGINS_ROOT, fail);
  const diskFiles = allDiskFiles.filter(
    (rel) => !rel.startsWith("src/") && !rel.startsWith("dist/") && rel !== "SHA256SUMS",
  );
  for (const rel of diskFiles) {
    if (!expectedMap.has(rel)) {
      fail(`plugins A6: unexpected file outside closed allowlist: open/plugins/${rel}`);
    }
  }

  // A7 (dist/ archive verification): any ZIP present in open/plugins/dist/ must match its
  // deterministic expected bytes & SHA256SUMS entry; reject unexpected files in dist/.
  const distDiskFiles = allDiskFiles.filter((rel) => rel.startsWith("dist/"));
  for (const rel of distDiskFiles) {
    const expectedBytes = expectedZips.get(rel);
    if (!expectedBytes) {
      fail(`plugins A7: unexpected file in open/plugins/${rel} (not a known deterministic plugin ZIP)`);
      continue;
    }
    const diskBytes = readFileSync(join(PLUGINS_ROOT, rel));
    if (!diskBytes.equals(expectedBytes)) {
      fail(`plugins A7: archive open/plugins/${rel} differs from deterministic build / SHA256SUMS — rebuild with write-plugins.ts --zip`);
    }
  }
  const requiredZipSet = new Set<string>(options.requireDistZips ?? []);
  if (process.env.HG_VERIFY_DIST_ZIPS === "1") {
    for (const z of bundle1.zips) requiredZipSet.add(z.pkgId);
  }
  for (const pkgId of requiredZipSet) {
    const rel = `dist/${pkgId}.zip`;
    const st = lstatIfExists(join(PLUGINS_ROOT, rel));
    if (!st || st.isSymbolicLink() || !st.isFile()) {
      fail(`plugins A7: required archive open/plugins/${rel} is missing or not a regular file`);
    }
  }

  // A2 (plugin-steps-match-pages): every generated file must match disk byte-for-byte.
  for (const f of bundle1.files) {
    const diskPath = join(PLUGINS_ROOT, f.relPath);
    const st = lstatIfExists(diskPath);
    if (!st) {
      fail(`plugins A2: missing generated file open/plugins/${f.relPath} (run node open/website/tools/write-plugins.ts)`);
      continue;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      fail(`plugins safety: open/plugins/${f.relPath} must be a regular file, not a symlink`);
      continue;
    }
    const onDisk = readFileSync(diskPath);
    if (!onDisk.equals(f.content)) {
      fail(`plugins A2 (plugin-steps-match-pages): open/plugins/${f.relPath} drifted from source/pages — regenerate with write-plugins.ts`);
    }
  }

  // A7 (SHA256SUMS matches every generated file, and is a regular file, not a symlink)
  const sumsPath = join(PLUGINS_ROOT, "SHA256SUMS");
  const sumsSt = lstatIfExists(sumsPath);
  if (!sumsSt) {
    fail("plugins A7: open/plugins/SHA256SUMS is missing");
  } else if (sumsSt.isSymbolicLink() || !sumsSt.isFile()) {
    fail("plugins safety: open/plugins/SHA256SUMS must be a regular file, not a symlink");
  } else if (readFileSync(sumsPath, "utf8") !== bundle1.sha256sums) {
    fail("plugins A7: open/plugins/SHA256SUMS differs from current package bytes");
  }

  // Run isolated tempdir generator safety self-checks on every build/verify.
  verifyGeneratorSafetySelfChecks(fail);
}
