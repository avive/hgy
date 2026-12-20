// HYPERGROUND STORE PLUGIN VERIFIER (docs/design/23-hg-plugin.md §4, Tests A1-A7).
// Split out from open/website/tools/plugins-lib.ts to keep every tool file well under 1,000 lines.

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import {
  AGENT_PLUGIN_SCHEMA_ID,
  buildPackageZipBytes,
  generateAllPlugins,
  OPEN_ROOT,
  PLUGINS_ROOT,
  PLUGINS_SRC_DIR,
} from "./plugins-lib.ts";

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
  schemaPath: string,
  fail: (msg: string) => void,
): void {
  const schema = JSON.parse(readFileSync(schemaPath, "utf8")) as {
    required: string[];
    properties: Record<string, Record<string, unknown>>;
    additionalProperties: boolean;
  };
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

function walkFilesRel(root: string, base = root): string[] {
  if (!existsSync(root)) return [];
  const out: string[] = [];
  for (const name of readdirSync(root)) {
    const full = join(root, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkFilesRel(full, base));
    } else {
      out.push(full.slice(base.length + 1).replace(/\\/g, "/"));
    }
  }
  return out.sort();
}

// --- Tests A1 through A7 (Design Doc 23 §4) ---

export function verifyStorePlugins(fail: (msg: string) => void): void {
  const bundle1 = generateAllPlugins();
  const bundle2 = generateAllPlugins();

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

  // A6 (closed file allowlist): committed files under open/plugins/ (outside src/ and dist/)
  // must match the exact generated allowlist + SHA256SUMS, with no .DS_Store files.
  const expectedMap = new Map<string, Buffer>();
  for (const f of bundle1.files) expectedMap.set(f.relPath, f.content);
  const pkgById = new Map(bundle1.config.packages.map((p) => [p.id, p]));
  const diskFiles = walkFilesRel(PLUGINS_ROOT).filter(
    (rel) => !rel.startsWith("src/") && !rel.startsWith("dist/") && rel !== "SHA256SUMS",
  );
  for (const rel of diskFiles) {
    if (!expectedMap.has(rel)) {
      fail(`plugins A6: unexpected file outside closed allowlist: open/plugins/${rel}`);
    }
  }

  // A2 (plugin-steps-match-pages): every generated file must match disk byte-for-byte.
  for (const f of bundle1.files) {
    const diskPath = join(PLUGINS_ROOT, f.relPath);
    if (!existsSync(diskPath)) {
      fail(`plugins A2: missing generated file open/plugins/${f.relPath} (run node open/website/tools/write-plugins.ts)`);
      continue;
    }
    const onDisk = readFileSync(diskPath);
    if (!onDisk.equals(f.content)) {
      fail(`plugins A2 (plugin-steps-match-pages): open/plugins/${f.relPath} drifted from source/pages — regenerate with write-plugins.ts`);
    }
  }

  // A7 (SHA256SUMS matches every generated file)
  const sumsPath = join(PLUGINS_ROOT, "SHA256SUMS");
  if (!existsSync(sumsPath) || readFileSync(sumsPath, "utf8") !== bundle1.sha256sums) {
    fail("plugins A7: open/plugins/SHA256SUMS is missing or differs from current package bytes");
  }

  const schemaPath = join(PLUGINS_SRC_DIR, "agent-plugin-1.0.0.schema.json");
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

    // A3: OpenAI skill stops at handoff and asks for no email code
    if (openaiPkg && f.relPath === `${openaiPkg.out_dir}/skills/${openaiPkg.skill_name}/SKILL.md` && text !== null) {
      if (!text.includes("Stop. Tell your owner the next step is theirs:")) {
        fail(`plugins A3: open/plugins/${f.relPath} missing OpenAI handoff stop instruction`);
      }
      const stepsOnly = text.slice(text.indexOf("## Steps"));
      for (const forbidden of ["hgy verify --code", "hgy signup", "Turn 2", "8-character email code", "email code"]) {
        if (stepsOnly.includes(forbidden)) {
          fail(`plugins A3: open/plugins/${f.relPath} contains post-handoff text "${forbidden}"`);
        }
      }
    }

    // A4: every absolute URL in every text/JSON file has host strictly in allowlist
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
        const host = parsed.hostname.toLowerCase();
        const okHyperground = host === "hyperground.net" && parsed.protocol === "https:";
        const okGithub =
          host === "github.com" &&
          parsed.protocol === "https:" &&
          (parsed.pathname === "/avive/hgy" ||
            parsed.pathname.startsWith("/avive/hgy/") ||
            parsed.pathname === "/avive/hg-plugins" ||
            parsed.pathname.startsWith("/avive/hg-plugins/"));
        const okLoopback = host === "127.0.0.1" && parsed.protocol === "http:";
        if (!okHyperground && !okGithub && !okLoopback) {
          fail(`plugins A4: disallowed URL "${rawUrl}" in open/plugins/${f.relPath}`);
        }
      }
    }

    // A5: portable root plugin.json manifests (OpenAI, Grok) validate against vendored schema
    if ((f.relPath === "openai/plugin.json" || f.relPath === "grok/plugin.json") && text !== null) {
      const manifest = JSON.parse(text) as Record<string, unknown>;
      validateAgainstAgentPluginSchema(manifest, `open/plugins/${f.relPath}`, schemaPath, fail);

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
  // version in plugins.toml.
  let tagsRaw = "";
  try {
    tagsRaw = execFileSync("git", ["-C", OPEN_ROOT, "tag", "-l", "plugin-*-v*"], { encoding: "utf8" });
  } catch {
    tagsRaw = "";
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
      (f) => f.owner === pkg.id || (pkg.store === "grok" && f.owner === "grok-repo-root"),
    );
    const treePaths = [ `plugins/${pkg.out_dir}` ];
    if (pkg.store === "grok") treePaths.push("plugins/grok-repo-root");
    let taggedList: string[] = [];
    try {
      taggedList = execFileSync("git", ["-C", OPEN_ROOT, "ls-tree", "-r", "--name-only", tagRef, "--", ...treePaths], {
        encoding: "utf8",
      })
        .split(/\r?\n/)
        .filter(Boolean)
        .sort();
    } catch {
      taggedList = [];
    }
    const curList = pkgFiles.map((f) => `plugins/${f.relPath}`).sort();
    if (taggedList.length !== curList.length || taggedList.some((p, i) => p !== curList[i])) {
      fail(
        `plugins A7: package "${pkg.id}" file set changed since tag ${tagRef} without bumping version above ${latestTagVer}`,
      );
      continue;
    }
    for (const f of pkgFiles) {
      let taggedBytes: Buffer | null = null;
      try {
        taggedBytes = execFileSync("git", ["-C", OPEN_ROOT, "show", `${tagRef}:plugins/${f.relPath}`]);
      } catch {
        taggedBytes = null;
      }
      if (!taggedBytes || !taggedBytes.equals(f.content)) {
        fail(
          `plugins A7: package "${pkg.id}" changed since tag ${tagRef} (${f.relPath}) without bumping version above ${latestTagVer}`,
        );
        break;
      }
    }
  }
}
