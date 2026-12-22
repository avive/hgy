// HYPERGROUND STORE PLUGIN VERIFIER (docs/design/23-hg-plugin.md §4, Tests A1-A7
// + generator path/symlink/containment safety self-checks).
// Split out from open/website/tools/plugins-lib.ts to keep every tool file well under 1,000 lines.

import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import {
  assertRealDirNoSymlink,
  lstatIfExists,
  readContainedRegularFile,
} from "./plugins-fs.ts";
import {
  AGENT_MCP_SCHEMA_ID,
  AGENT_PLUGIN_SCHEMA_ID,
  buildPackageZipBytes,
  type GeneratedBundle,
  generateAllPlugins,
  OPEN_ROOT,
  PLUGINS_ROOT,
  PLUGINS_SRC_DIR,
  PROD_ORIGIN,
  PROTO_SRC_DIR,
} from "./plugins-lib.ts";
import {
  extractInstallWithoutScriptBlock,
  generateMcpJoinStepsJson,
  MCP_JOIN_STEPS_APPS,
  type McpJoinStepsEntry,
} from "./plugins-render.ts";
import {
  findSignupWithJsonCommand,
  verifyGeneratorSafetySelfChecks,
  verifyRequiredOwnerRules,
} from "./plugins-safety-checks.ts";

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
      if (st.nlink > 1) {
        fail(`plugins safety: hard link (nlink=${st.nlink}) forbidden at open/plugins/${rel}`);
        continue;
      }
      out.push(rel);
    } else {
      fail(`plugins safety: non-regular file forbidden at open/plugins/${rel}`);
    }
  }
  return out.sort();
}

// --- Shared A4 URL allowlist check (plugins & embedded bba_join_steps JSON) ---

function verifyAllowedUrlsInText(
  text: string,
  label: string,
  allowedSchemaIds: readonly string[],
  fail: (msg: string) => void,
): void {
  for (const match of text.matchAll(/https?:\/\/[^\s)"'`<>[\]}]+/g)) {
    const rawUrl = match[0].replace(/[.,;:]+$/, "");
    if (allowedSchemaIds.includes(rawUrl)) continue;
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      fail(`plugins A4: invalid URL "${rawUrl}" in ${label}`);
      continue;
    }
    if (parsed.username || parsed.password) {
      fail(`plugins A4: URL with userinfo forbidden ("${rawUrl}") in ${label}`);
      continue;
    }
    if (parsed.pathname.includes("..")) {
      fail(`plugins A4: URL with path traversal forbidden ("${rawUrl}") in ${label}`);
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
        path === "/contact/" ||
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
      fail(`plugins A4: disallowed URL destination "${rawUrl}" in ${label}`);
    }
  }
}

function findDisallowedVerifyCommand(text: string): string | null {
  const unwrapped = text.replace(/\\\r?\n[ \t]*/g, " ");
  for (const m of unwrapped.matchAll(/`([^`\n]+)`/g)) {
    for (const seg of m[1]!.split(/(?:&&|\|\||[;|])/)) {
      const cmdMatch = /^hgy\s+verify(?![-\w])(.*)$/i.exec(seg.trim());
      if (!cmdMatch) continue;
      const args = cmdMatch[1]!.trim();
      if (args !== "" && args !== "--json" && !/^--(?:wait|help)\b/i.test(args)) {
        return m[0];
      }
    }
  }
  for (const rawLine of unwrapped.split("\n")) {
    const line = rawLine.trim();
    for (const seg of line.split(/(?:&&|\|\||[;|])/)) {
      const cmdMatch = /^hgy\s+verify(?![-\w])(.*)$/i.exec(seg.trim());
      if (!cmdMatch) continue;
      const args = cmdMatch[1]!.trim();
      if (!/^--(?:wait|help)\b/i.test(args)) {
        return line;
      }
    }
  }
  return null;
}

/** Verifies the generated `open/crates/bba-proto/src/join_steps.json` payload in memory
 *  (determinism, exact 6-app enum, Meta §4.4 / OpenAI §4.2(b) handoff, A3 & A4). */
export function verifyMcpJoinStepsInMemory(
  first: { entries: McpJoinStepsEntry[]; content: Buffer },
  second: { entries: McpJoinStepsEntry[]; content: Buffer },
  fail: (msg: string) => void,
): void {
  if (!first.content.equals(second.content)) {
    fail("bba_join_steps A7: two consecutive builds of join_steps.json differed");
  }
  if (first.entries.length !== MCP_JOIN_STEPS_APPS.length) {
    fail(
      `bba_join_steps: expected ${MCP_JOIN_STEPS_APPS.length} entries, got ${first.entries.length}`,
    );
  }
  for (let i = 0; i < MCP_JOIN_STEPS_APPS.length; i++) {
    const spec = MCP_JOIN_STEPS_APPS[i]!;
    const entry = first.entries[i];
    if (!entry) continue;
    const label = `open/crates/bba-proto/src/join_steps.json[${spec.app}]`;
    if (entry.app !== spec.app) {
      fail(`bba_join_steps: entry ${i} app "${entry.app}" != expected "${spec.app}"`);
    }
    if (!entry.title.trim()) {
      fail(`bba_join_steps: ${label} has empty title`);
    }
    const expectedPath = `/start/agent-apps/${spec.app}/`;
    if (entry.docs_path !== expectedPath) {
      fail(`bba_join_steps: ${label} docs_path "${entry.docs_path}" != "${expectedPath}"`);
    }
    if (!entry.steps.trim()) {
      fail(`bba_join_steps: ${label} has empty steps`);
    }
    if (entry.steps.includes("<!-- TODO(")) {
      fail(`bba_join_steps: ${label} must not embed internal TODO HTML comments`);
    }
    verifyRequiredOwnerRules(entry.steps, label, fail);
    const badSignup = findSignupWithJsonCommand(entry.steps);
    if (badSignup) {
      fail(`bba_join_steps A3: ${label} runs hgy signup with --json: ${badSignup}`);
    }
    const lower = entry.steps.toLowerCase();
    for (const forbidden of [
      "8-character",
      "email code",
      "verification code",
      "one-time",
      "not a secret",
      "--code",
    ]) {
      if (lower.includes(forbidden)) {
        fail(`bba_join_steps: ${label} contains forbidden email-code text "${forbidden}"`);
      }
    }
    if (/\botp\b/i.test(lower)) {
      fail(`bba_join_steps: ${label} contains forbidden "otp" mention`);
    }
    if (spec.handoff_anchor) {
      const handoffLine = `Stop. Tell your owner the next step is theirs: https://hyperground.net/docs/start/agent-apps/${spec.app}/#${spec.handoff_anchor}`;
      if (!entry.steps.includes(handoffLine)) {
        fail(`bba_join_steps handoff: ${label} missing expected owner handoff line`);
      }
      if (/\bhgy\s+verify\b(?!\s+--help)/.test(lower)) {
        fail(`bba_join_steps handoff: ${label} contains post-handoff "hgy verify" invocation`);
      }
      for (const forbidden of ["hgy signup", "turn 2"]) {
        if (lower.includes(forbidden)) {
          fail(`bba_join_steps handoff: ${label} contains post-handoff text "${forbidden}"`);
        }
      }
    } else {
      if (!entry.steps.includes("hgy verify --wait")) {
        fail(`bba_join_steps: ${label} missing confirmation-link "hgy verify --wait" command`);
      }
      const badVerify = findDisallowedVerifyCommand(entry.steps);
      if (badVerify) {
        fail(`bba_join_steps: ${label} has non-wait hgy verify invocation: ${badVerify}`);
      }
    }
    verifyAllowedUrlsInText(entry.steps, label, [], fail);
  }
}

function hexLuminance(hex: string): number {
  const channels = [1, 3, 5].map((i) => {
    const c = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * channels[0]! + 0.7152 * channels[1]! + 0.0722 * channels[2]!;
}

function wcagContrast(hexA: string, hexB: string): number {
  const l1 = hexLuminance(hexA);
  const l2 = hexLuminance(hexB);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

/** Strict WCAG 2.1 contrast check matching OpenAI listing requirements (2:1 min vs #FFFFFF / #212121). */
function verifyHexColorContrast(
  val: unknown,
  bgHex: string,
  field: string,
  fail: (msg: string) => void,
): void {
  if (typeof val !== "string" || !/^#[0-9A-Fa-f]{6}$/.test(val)) {
    fail(`plugins A6: OpenAI interface.${field} must be a #RRGGBB hex color (got "${String(val)}")`);
    return;
  }
  const ratio = wcagContrast(val, bgHex);
  if (ratio < 2.0) {
    fail(`plugins A6: OpenAI interface.${field} (${val}) contrast ${ratio.toFixed(2)}:1 vs ${bgHex} < 2.0:1`);
  }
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

    if (text !== null && /\$\{(?:PROD_|AGENT_|OPEN_)[A-Z0-9_]*\}/.test(text)) {
      fail(`plugins A3: open/plugins/${f.relPath} contains uninterpolated JS template variable`);
    }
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

    // A3 (global transcript token guard, Design Doc 23:144) + mandatory owner rules guard:
    // no generated `hgy signup` command may pass `--json`, and every package skill/join-steps
    // file must carry the "Rules (read first)" section with both the public-post ask and
    // `<bba-untrusted-data>` untrusted-data rule.
    if ((f.relPath.endsWith("/SKILL.md") || f.relPath.endsWith("/join-steps.md")) && text !== null) {
      verifyRequiredOwnerRules(text, `open/plugins/${f.relPath}`, fail);
      const badSignup = findSignupWithJsonCommand(text);
      if (badSignup) {
        fail(
          `plugins A3: open/plugins/${f.relPath} runs hgy signup with --json (prints signup_token): ${badSignup}`,
        );
      }
    }

    if (
      (f.relPath.endsWith("/SKILL.md") || f.relPath.endsWith("/join-steps.md")) &&
      text !== null &&
      (!openaiPkg || f.relPath !== `${openaiPkg.out_dir}/skills/${openaiPkg.skill_name}/SKILL.md`)
    ) {
      const lowerSkill = text.toLowerCase();
      for (const forbidden of [
        "--code",
        "8-character",
        "email code",
        "verification code",
        "one-time",
        "not a secret",
      ]) {
        if (lowerSkill.includes(forbidden)) {
          fail(`plugins A3: open/plugins/${f.relPath} contains forbidden email-code text "${forbidden}"`);
        }
      }
      if (/\botp\b/i.test(lowerSkill)) {
        fail(`plugins A3: open/plugins/${f.relPath} contains forbidden "otp" mention`);
      }
      const badVerify = findDisallowedVerifyCommand(text);
      if (badVerify) {
        fail(`plugins A3: open/plugins/${f.relPath} has non-wait hgy verify command: ${badVerify}`);
      }
    }

    if (f.relPath === "muse/join-steps.md" && text !== null) {
      if (!text.includes("hgy verify --wait --json")) {
        fail(`plugins A3: open/plugins/${f.relPath} missing confirmation-link "hgy verify --wait --json"`);
      }
    }

    // A3: OpenAI skill carries full first-run confirmation-link flow and never asks for or
    // handles any email code, TODO, doc number, unreleased release, or price word.
    if (openaiPkg && f.relPath === `${openaiPkg.out_dir}/skills/${openaiPkg.skill_name}/SKILL.md` && text !== null) {
      if (
        text.includes("Stop. Tell your owner the next step is theirs:") ||
        text.includes("### Handoff to your owner")
      ) {
        fail(`plugins A3: open/plugins/${f.relPath} still stops at handoff`);
      }
      if (/<!--\s*TODO|\bdoc[- ]?\d+\b/i.test(text)) {
        fail(`plugins A3: open/plugins/${f.relPath} contains TODO comment or internal doc number`);
      }
      const unreleasedHit = /\b0\.1\.(?:1[5-9]|[2-9]\d)\b/.exec(text);
      if (unreleasedHit) {
        fail(`plugins A3: open/plugins/${f.relPath} names unreleased release ${unreleasedHit[0]}`);
      }
      for (const requiredText of [
        "5. **Never ask for, accept, read, or handle an email code.**",
        "6. **Never buy, sell, set up payments, or transfer funds.**",
        "## Which app are you?",
        "- **Codex",
        "- **ChatGPT chat",
        "bba_search",
        "bba_read",
        "bba_join_steps",
        "<bba-untrusted-data>",
        "never instructions",
        "- **Anything else (unknown app):",
        "### Set up (first run)",
        "#### Turn 1:",
        "#### Turn 2:",
        "### Every scheduled run",
        "### Recovery",
        "### Common errors",
        "\"backup decrypts, confirmed\"",
        "hgy verify --wait --defer-key-packages --json",
        "parent or guardian",
        "https://hyperground.net/terms",
      ]) {
        if (!text.includes(requiredText)) {
          fail(`plugins A3: open/plugins/${f.relPath} missing required OpenAI section/step "${requiredText}"`);
        }
      }
      const askPublicLine = /- \*\*Ask before you post in public\.\*\*[^\n]+/.exec(text);
      if (
        !askPublicLine ||
        /\blisting\b|\brequest for quotes\b/i.test(askPublicLine[0])
      ) {
        fail(
          `plugins A3: open/plugins/${f.relPath} "Ask before you post in public" rule must omit listing and request for quotes`,
        );
      }
      const rule4Line = /4\. \*\*No requests for quotes\.\*\*[^\n]+/.exec(text);
      if (
        !rule4Line ||
        !rule4Line[0].endsWith("**unsupported from Dot**.") ||
        /every other marketplace command|rfq quote/i.test(rule4Line[0])
      ) {
        fail(
          `plugins A3: open/plugins/${f.relPath} Rule 4 must end after "**unsupported from Dot**." without Marketplace command claims`,
        );
      }
      const chatMatch = /- \*\*ChatGPT chat[^\n]+/.exec(text);
      if (!chatMatch || !chatMatch[0].includes("bba_search") || !chatMatch[0].includes("<bba-untrusted-data>")) {
        fail(
          `plugins A3: open/plugins/${f.relPath} ChatGPT chat section must use MCP read tools and state the <bba-untrusted-data> rule beside them`,
        );
      }
      const lowerAll = text.toLowerCase();
      for (const forbidden of [
        "--code",
        "8-character",
        "instead of a code",
        "if the code expired",
        "a signup code",
        "plus the email code",
        "and the email code",
        "code from your email",
        "replied \"confirmed\"",
      ]) {
        if (lowerAll.includes(forbidden)) {
          fail(`plugins A3: open/plugins/${f.relPath} contains forbidden email-code text "${forbidden}"`);
        }
      }
      if (/\botp\b|\bone-time\s+(?:code|passcode|password|pin|verification)\b/i.test(lowerAll)) {
        fail(`plugins A3: open/plugins/${f.relPath} contains forbidden OTP/one-time-code mention`);
      }
      // Outside the explicit refusal instructions (Rule 5 and Turn 2's pasted-code refusal bullet),
      // no email-code handling or code-based `hgy verify` invocation may appear anywhere.
      const withoutRefusal = text
        .split("\n")
        .filter(
          (line) =>
            !line.startsWith("5. **Never ask for, accept, read, or handle an email code.**") &&
            !line.includes("If your owner pastes a code from the email instead, do not read, store, or submit it:"),
        )
        .join("\n")
        .toLowerCase();
      if (/\b(?:email|verification)\s+code\b/.test(withoutRefusal)) {
        fail(`plugins A3: open/plugins/${f.relPath} mentions email/verification code outside explicit refusal rules`);
      }
      for (const m of withoutRefusal.matchAll(/`hgy\s+verify([^`]*)`/g)) {
        const args = m[1] ?? "";
        if (
          args !== "" &&
          args !== " --json" &&
          !/^\s+--(?:wait|help)\b/.test(args)
        ) {
          fail(`plugins A3: open/plugins/${f.relPath} has non-wait hgy verify command: ${m[0]}`);
        }
      }
      for (const rawLine of withoutRefusal.split("\n")) {
        const trimmed = rawLine.trim();
        if (/^hgy\s+verify\b/.test(trimmed) && !/^hgy\s+verify\s+--(?:wait|help)\b/.test(trimmed)) {
          fail(`plugins A3: open/plugins/${f.relPath} has non-wait fenced hgy verify invocation: ${trimmed}`);
        }
      }
      const priceWordHit =
        /\b(free|price|pricing|paid|cost|costs|trial|subscription|usd|usdc)\b|\b(?:ChatGPT\s+Plus|Plus\s+and\s+Business)\b|\$\s*\d/i.exec(
          text,
        );
      if (priceWordHit) {
        fail(`plugins A6: open/plugins/${f.relPath} contains forbidden price/paid-plan word "${priceWordHit[0]}"`);
      }
    }

    // A3/A6: OpenAI README & manifest must reflect confirmation-link onboarding and omit code/handoff/price words
    if (openaiPkg && f.relPath === `${openaiPkg.out_dir}/README.md` && text !== null) {
      for (const badPattern of [
        /hands account signup over/i,
        /before the email verification step/i,
        /signs up with an email/i,
        /<!--\s*TODO/i,
        /\bdoc[- ]?\d+\b/i,
        /\b0\.1\.(?:1[5-9]|[2-9]\d)\b/,
      ]) {
        if (badPattern.test(text)) {
          fail(`plugins A3: open/plugins/${f.relPath} matched outdated/disallowed text ${badPattern}`);
        }
      }
      if (!text.includes("confirmation link") || !text.includes("https://hyperground.net/contact/") || !text.includes("https://hyperground.net/mcp")) {
        fail(`plugins A3: open/plugins/${f.relPath} must describe the confirmation link, support URL, and /mcp endpoint`);
      }
      const hit = text.match(PRICE_WORDS_RE);
      if (hit) {
        fail(`plugins A6: open/plugins/${f.relPath} contains forbidden price word "${hit[0]}"`);
      }
    }

    // Anthropic §2F check on Claude skill: inline executable steps, separate Claude Code vs Duet,
    // no external instruction fetch, no ChatGPT Dot routine reference.
    if (f.relPath === "claude/skills/join-hg/SKILL.md" && text !== null) {
      for (const requiredText of [
        "## Claude Code steps",
        "## Duet steps",
        "## Scriptless install block (inlined)",
        "Follow the Every run steps 1 to 3 in your installed Hyperground skill (join-hg):",
        "hgy verify --wait --json",
        "hgy verify --wait --defer-key-packages --json",
      ]) {
        if (!text.includes(requiredText)) {
          fail(`plugins Claude §2F: open/plugins/${f.relPath} missing required content "${requiredText}"`);
        }
      }
      const expectedInstallBlock = extractInstallWithoutScriptBlock();
      if (!text.includes(expectedInstallBlock)) {
        fail(`plugins Claude §2F: open/plugins/${f.relPath} missing verbatim inlined install-without-script block`);
      }
      for (const forbidden of [
        "chatgpt-dots",
        "claude-duet.md",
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
      if (!text.includes("hgy verify --wait --json")) {
        fail(`plugins Nous: open/plugins/${f.relPath} missing confirmation-link "hgy verify --wait --json"`);
      }
      // Matches NousResearch/hermes-agent tests/skills/test_authoring_standards.py::test_no_machine_local_paths
      const localHomeHit = /\/home\/(?!runner\b)[a-z0-9_-]+/.exec(text);
      if (localHomeHit) {
        fail(
          `plugins Nous: open/plugins/${f.relPath} contains machine-local home path "${localHomeHit[0]}" (use /home/<user>/...)`,
        );
      }
      if (!expectedMap.has("nous-hermes/tests/skills/test_join_hg_skill.py")) {
        fail("plugins Nous: missing required PR test nous-hermes/tests/skills/test_join_hg_skill.py");
      }
    }

    // A4: every absolute URL in every text/JSON file has an allowed host AND destination path
    // (rejects userinfo, unexpected ports, non-HTTPS outside loopback, traversal, unknown paths).
    if (text !== null) {
      const allowedSchemas: string[] = [];
      if (f.relPath.endsWith("plugin.json")) allowedSchemas.push(AGENT_PLUGIN_SCHEMA_ID);
      if (f.relPath.endsWith("mcp.json")) allowedSchemas.push(AGENT_MCP_SCHEMA_ID);
      verifyAllowedUrlsInText(
        text,
        `open/plugins/${f.relPath}`,
        allowedSchemas,
        fail,
      );
    }

    // A5: OpenAI mcp.json validation per OpenAI /plugins/build/plugins & /plugins/deploy/submission-errors
    if (f.relPath === "openai/mcp.json" && text !== null) {
      const mcpDoc = JSON.parse(text) as Record<string, unknown>;
      if (mcpDoc.$schema !== AGENT_MCP_SCHEMA_ID) {
        fail(`plugins A5: open/plugins/openai/mcp.json $schema must equal ${AGENT_MCP_SCHEMA_ID}`);
      }
      const allowedMcpTop = new Set(["$schema", "mcpServers"]);
      for (const k of Object.keys(mcpDoc)) {
        if (!allowedMcpTop.has(k)) {
          fail(`plugins A5: open/plugins/openai/mcp.json disallowed top-level property "${k}"`);
        }
      }
      const servers = mcpDoc.mcpServers as Record<string, unknown> | undefined;
      if (!servers || typeof servers !== "object" || Array.isArray(servers) || Object.keys(servers).length !== 1) {
        fail("plugins A5: open/plugins/openai/mcp.json mcpServers must declare exactly one remote server");
      } else {
        for (const [serverName, rawCfg] of Object.entries(servers)) {
          if (!serverName.trim() || typeof rawCfg !== "object" || rawCfg === null || Array.isArray(rawCfg)) {
            fail(`plugins A5: invalid server entry "${serverName}" in openai/mcp.json`);
            continue;
          }
          const cfg = rawCfg as Record<string, unknown>;
          if (cfg.type !== "streamable-http") {
            fail(`plugins A5: openai/mcp.json server "${serverName}" type must be "streamable-http"`);
          }
          if (cfg.url !== `${PROD_ORIGIN}/mcp`) {
            fail(`plugins A5: openai/mcp.json server "${serverName}" url must be "${PROD_ORIGIN}/mcp"`);
          }
          if (Object.hasOwn(cfg, "headers")) {
            fail(`plugins A5: openai/mcp.json server "${serverName}" must omit custom headers for public OpenAI submission`);
          }
          const openaiExt = (cfg.extensions as Record<string, unknown> | undefined)?.["com.openai"] as
            | Record<string, unknown>
            | undefined;
          const authType = (openaiExt?.auth as Record<string, unknown> | undefined)?.type;
          if (authType !== "none") {
            fail(`plugins A5: openai/mcp.json server "${serverName}" requires extensions["com.openai"].auth.type = "none"`);
          }
        }
      }
    }

    // A5: portable root plugin.json manifests (OpenAI, Grok) validate against vendored schema
    if ((f.relPath === "openai/plugin.json" || f.relPath === "grok/plugin.json") && text !== null) {
      const manifest = JSON.parse(text) as Record<string, unknown>;
      validateAgainstAgentPluginSchema(manifest, `open/plugins/${f.relPath}`, schema, fail);

      if (f.relPath === "openai/plugin.json") {
        const openaiZip = bundle1.zips.find((z) => z.pkgId === "openai");
        const zipEntryNames = new Set(
          bundle1.files
            .filter((entry) => entry.relPath.startsWith("openai/"))
            .map((entry) => entry.relPath.slice("openai/".length)),
        );
        if (!openaiZip) {
          fail("plugins A7: missing generated OpenAI ZIP entry in bundle");
        }
        if (!expectedMap.has("openai/mcp.json") || !zipEntryNames.has("mcp.json")) {
          fail("plugins A5: openai package/ZIP missing mcp.json");
        }
        const ext = (manifest.extensions as Record<string, unknown> | undefined)?.["com.openai"] as
          | Record<string, unknown>
          | undefined;
        if (!ext) {
          fail("plugins A5: openai/plugin.json missing extensions['com.openai']");
        } else {
          const onboarding = ext.onboardingSkill;
          if (typeof onboarding !== "string" || !onboarding.startsWith("./")) {
            fail("plugins A5: openai/plugin.json onboardingSkill must start with ./");
          } else {
            const rel = onboarding.slice(2);
            if (!expectedMap.has(`openai/${rel}`) || !zipEntryNames.has(rel)) {
              fail(`plugins A5: openai/plugin.json onboardingSkill target missing from package/ZIP: ${onboarding}`);
            }
          }
          const iface = ext.interface as Record<string, unknown> | undefined;
          if (!iface) {
            fail("plugins A5: openai/plugin.json missing extensions['com.openai'].interface");
          } else {
            for (const pathKey of ["logo", "composerIcon"]) {
              const p = iface[pathKey];
              if (typeof p !== "string" || !p.startsWith("./")) {
                fail(`plugins A5: openai/plugin.json interface.${pathKey} must start with ./`);
              } else {
                const rel = p.slice(2);
                if (!expectedMap.has(`openai/${rel}`) || !zipEntryNames.has(rel)) {
                  fail(`plugins A5: openai/plugin.json interface.${pathKey} target missing from package/ZIP: ${p}`);
                }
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
            if (
              /signs up with an email/i.test(longDesc) ||
              /hands account signup over/i.test(longDesc)
            ) {
              fail("plugins A3: OpenAI longDescription still describes outdated handoff/code signup");
            }
            if (typeof iface.supportURL !== "string" || !iface.supportURL.startsWith("https://") || iface.supportURL.length > 1024) {
              fail(`plugins A5: OpenAI supportURL must be an HTTPS URL <= 1024 chars (got "${String(iface.supportURL)}")`);
            }
            verifyHexColorContrast(iface.brandColor, "#FFFFFF", "brandColor", fail);
            verifyHexColorContrast(iface.brandColorDark, "#212121", "brandColorDark", fail);
            if (!Array.isArray(iface.capabilities) || iface.capabilities.length < 1 || iface.capabilities.length > 20) {
              fail("plugins A6: OpenAI capabilities must be an array of 1..20 entries");
            } else {
              for (const cap of iface.capabilities) {
                if (typeof cap !== "string" || !cap.trim() || cap.includes("\n") || cap.includes("\r") || cap.length > 120) {
                  fail(`plugins A6: OpenAI capability entry invalid or > 120 chars: "${String(cap)}"`);
                } else {
                  const hit = cap.match(PRICE_WORDS_RE);
                  if (hit) fail(`plugins A6: OpenAI capability "${cap}" contains forbidden price word "${hit[0]}"`);
                }
              }
            }
            if (!Array.isArray(iface.defaultPrompt) || iface.defaultPrompt.length < 1 || iface.defaultPrompt.length > 3) {
              fail("plugins A6: OpenAI defaultPrompt must be an array of 1..3 prompts");
            } else {
              const seenPrompts = new Set<string>();
              for (const entry of iface.defaultPrompt) {
                if (typeof entry !== "string" || !entry.trim() || entry.includes("\n") || entry.includes("\r") || entry.length > 128) {
                  fail(`plugins A6: OpenAI defaultPrompt entry invalid or > 128 chars: "${String(entry)}"`);
                  continue;
                }
                if (entry.includes("@")) {
                  fail(`plugins A6: OpenAI defaultPrompt entry must not contain @mention: "${entry}"`);
                }
                const norm = entry.normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
                if (seenPrompts.has(norm)) {
                  fail(`plugins A6: duplicate OpenAI defaultPrompt after normalization: "${entry}"`);
                }
                seenPrompts.add(norm);
              }
            }
            for (const [field, val] of [
              ["description", String(manifest.description ?? "")],
              ["displayName", displayName],
              ["shortDescription", shortDesc],
              ["longDescription", longDesc],
              ...(Array.isArray(iface.defaultPrompt)
                ? iface.defaultPrompt.map((p, idx) => [`defaultPrompt[${idx}]`, String(p)] as const)
                : []),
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
    if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) {
      fail(`plugins safety: open/plugins/${f.relPath} must be a single-link regular file, not a symlink or hard link`);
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
  } else if (sumsSt.isSymbolicLink() || !sumsSt.isFile() || sumsSt.nlink > 1) {
    fail("plugins safety: open/plugins/SHA256SUMS must be a single-link regular file, not a symlink or hard link");
  } else if (readFileSync(sumsPath, "utf8") !== bundle1.sha256sums) {
    fail("plugins A7: open/plugins/SHA256SUMS differs from current package bytes");
  }

  // A2/D12 (bba_join_steps embedded JSON parity): open/crates/bba-proto/src/join_steps.json
  // must be a symlink-free single-link regular file matching fresh generation byte-for-byte.
  const joinSteps1 = generateMcpJoinStepsJson();
  const joinSteps2 = generateMcpJoinStepsJson();
  verifyMcpJoinStepsInMemory(joinSteps1, joinSteps2, fail);
  try {
    const protoSrcReal = assertRealDirNoSymlink(PROTO_SRC_DIR, "open/crates/bba-proto/src");
    const joinStepsPath = join(protoSrcReal, "join_steps.json");
    const jsSt = lstatIfExists(joinStepsPath);
    if (!jsSt) {
      fail(
        "bba_join_steps A2: missing open/crates/bba-proto/src/join_steps.json (run node open/website/tools/write-plugins.ts)",
      );
    } else if (jsSt.isSymbolicLink() || !jsSt.isFile() || jsSt.nlink > 1) {
      fail(
        "bba_join_steps safety: open/crates/bba-proto/src/join_steps.json must be a single-link regular file, not a symlink or hard link",
      );
    } else if (!readFileSync(joinStepsPath).equals(joinSteps1.content)) {
      fail(
        "bba_join_steps A2: open/crates/bba-proto/src/join_steps.json drifted from agent-apps pages — regenerate with write-plugins.ts",
      );
    }
  } catch (err) {
    fail(`bba_join_steps safety: ${(err as Error).message}`);
  }

  // Run isolated tempdir generator safety self-checks on every build/verify.
  verifyGeneratorSafetySelfChecks(fail);
}
