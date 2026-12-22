// OPENAI PLUGIN MANIFEST, REVIEW & PUBLICATION HELPERS (docs/design/23-hg-plugin.md).
// Split out from open/website/tools/plugins-lib.ts & plugins-verify.ts to keep every
// tool file well under 1,000 lines and enforce developers.openai.com/plugins/deploy/submission
// + submission-errors rules directly at generation & verification time.

import { readFileSync } from "node:fs";
import { join } from "node:path";

/** Closed set of OpenAI Plugins Directory categories documented at
 *  https://developers.openai.com/plugins/deploy/submission-errors#listing-and-interface-errors
 *  (`plugin_category_unknown`). Note: neither "Social" nor "Community" exists here. */
export const OPENAI_ALLOWED_CATEGORIES: ReadonlySet<string> = new Set([
  "Productivity",
  "Creativity",
  "Developer Tools",
  "Business & Operations",
  "Data & Analytics",
  "Communication",
  "Education & Research",
  "Security",
  "Finance",
  "Healthcare",
  "Travel",
  "Entertainment",
  "Other",
]);

export const OPENAI_POSITIVE_TEST_COUNT = 5;
export const OPENAI_NEGATIVE_TEST_COUNT = 3;

export interface OpenAiPositiveTestCase {
  description: string;
  prompt: string;
  tools_triggered: string;
  expected_behavior: string;
  file_attachment_urls?: string[];
  expected_output_url?: string;
}

export interface OpenAiNegativeTestCase {
  description: string;
  prompt: string;
}

export interface OpenAiReviewConfig {
  test_cases: {
    positive: OpenAiPositiveTestCase[];
    negative: OpenAiNegativeTestCase[];
  };
  demo_recording_url?: string;
  commerce: boolean;
  commerce_description: string;
}

export interface OpenAiPublicationConfig {
  release_notes: string;
}

export interface OpenAiListingFields {
  display_name: string;
  plugin_id: string;
  publisher_name: string;
  short_description: string;
  openai_long_description: string;
  website_url: string;
  docs_url: string;
  support_url: string;
  privacy_url: string;
  terms_url: string;
  openai_brand_color: string;
  openai_brand_color_dark: string;
  openai_category: string;
}

type TomlSection = Map<string, string | boolean | string[]>;

const FORBIDDEN_ZIP_METADATA_KEYS = new Set(["test_credentials", "reviewer_instructions"]);
const UNSUPPORTED_INVISIBLE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\u2028\u2029\uFEFF]/;

function hasUnsupportedText(text: string, allowNewlines: boolean): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code === 0x0a && allowNewlines) continue;
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return UNSUPPORTED_INVISIBLE_RE.test(text);
}

function assertSupportedOpenAiText(
  val: unknown,
  label: string,
  options: { allowNewlines: boolean; maxLength?: number },
  fail: (msg: string) => void,
): string | null {
  if (typeof val !== "string") {
    fail(`${label} must be a string`);
    return null;
  }
  if (val.trim().length === 0) {
    fail(`${label} must be non-empty and not whitespace-only`);
    return null;
  }
  if (val !== val.trim()) {
    fail(`${label} must not contain leading or trailing whitespace`);
    return null;
  }
  if (hasUnsupportedText(val, options.allowNewlines)) {
    fail(`${label} contains unsupported control characters, line separators, or invisible characters`);
    return null;
  }
  if (options.maxLength !== undefined && val.length > options.maxLength) {
    fail(`${label} exceeds ${options.maxLength} chars (got ${val.length})`);
    return null;
  }
  return val;
}

function isValidHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return (
      parsed.protocol === "https:" &&
      Boolean(parsed.hostname) &&
      !parsed.username &&
      !parsed.password
    );
  } catch {
    return false;
  }
}

export function loadKnownMcpToolNames(protoSrcDir: string): Set<string> {
  const raw = readFileSync(join(protoSrcDir, "mcp_tools.json"), "utf8");
  const tools = JSON.parse(raw) as Array<{ name?: unknown }>;
  const out = new Set<string>();
  for (const t of tools) {
    if (typeof t.name === "string" && t.name.length > 0) out.add(t.name);
  }
  return out;
}

/** Parses `[packages.openai]` review/publication fields and
 *  `[packages.openai.review.positive.1..5]` / `[packages.openai.review.negative.1..3]`
 *  from `open/plugins/src/plugins.toml`, failing closed on missing, extra, or
 *  forbidden keys (`test_credentials`, `reviewer_instructions`). */
export function parseOpenAiPackageMetadata(
  pkgSec: TomlSection,
  sections: ReadonlyMap<string, TomlSection>,
  reqStr: (map: TomlSection, key: string, sec: string) => string,
  optStr: (map: TomlSection, key: string, sec: string) => string | undefined,
): { review: OpenAiReviewConfig; publication: OpenAiPublicationConfig } {
  const ALLOWED_PKG_KEYS = new Set([
    "store",
    "out_dir",
    "slug",
    "display_name",
    "skill_name",
    "page",
    "secondary_page",
    "version",
    "license",
    "repository",
    "handoff_anchor",
    "commerce",
    "commerce_description",
    "demo_recording_url",
    "release_notes",
  ]);
  for (const k of pkgMapKeys(pkgSec)) {
    if (FORBIDDEN_ZIP_METADATA_KEYS.has(k)) {
      throw new Error(`plugins.toml [packages.openai]: "${k}" is forbidden in OpenAI ZIP metadata`);
    }
    if (!ALLOWED_PKG_KEYS.has(k)) {
      throw new Error(`plugins.toml [packages.openai]: unsupported key "${k}"`);
    }
  }

  const commerceVal = pkgSec.get("commerce");
  if (commerceVal !== false) {
    throw new Error('plugins.toml [packages.openai]: "commerce" must be explicitly set to false');
  }
  const commerceDescription = reqStr(pkgSec, "commerce_description", "packages.openai");
  const releaseNotes = reqStr(pkgSec, "release_notes", "packages.openai");
  const demoUrlRaw = optStr(pkgSec, "demo_recording_url", "packages.openai");
  let demoRecordingUrl: string | undefined;
  if (demoUrlRaw !== undefined && demoUrlRaw !== "") {
    if (demoUrlRaw.trim() !== demoUrlRaw || !isValidHttpsUrl(demoUrlRaw)) {
      throw new Error(
        `plugins.toml [packages.openai]: "demo_recording_url" must be a clean HTTPS URL or empty string`,
      );
    }
    demoRecordingUrl = demoUrlRaw;
  }

  const consumedSections = new Set<string>();
  const positive: OpenAiPositiveTestCase[] = [];
  const ALLOWED_POS_KEYS = new Set([
    "description",
    "prompt",
    "tools_triggered",
    "expected_behavior",
    "file_attachment_urls",
    "expected_output_url",
  ]);
  for (let i = 1; i <= OPENAI_POSITIVE_TEST_COUNT; i++) {
    const secName = `packages.openai.review.positive.${i}`;
    const sec = sections.get(secName);
    if (!sec) {
      throw new Error(`plugins.toml: missing required [${secName}] section`);
    }
    consumedSections.add(secName);
    for (const k of sec.keys()) {
      if (FORBIDDEN_ZIP_METADATA_KEYS.has(k)) {
        throw new Error(`plugins.toml [${secName}]: "${k}" is forbidden in OpenAI ZIP metadata`);
      }
      if (!ALLOWED_POS_KEYS.has(k)) {
        throw new Error(`plugins.toml [${secName}]: unsupported key "${k}"`);
      }
    }
    const entry: OpenAiPositiveTestCase = {
      description: reqStr(sec, "description", secName),
      prompt: reqStr(sec, "prompt", secName),
      tools_triggered: reqStr(sec, "tools_triggered", secName),
      expected_behavior: reqStr(sec, "expected_behavior", secName),
    };
    const attachmentsRaw = sec.get("file_attachment_urls");
    if (attachmentsRaw !== undefined) {
      if (!Array.isArray(attachmentsRaw)) {
        throw new Error(`plugins.toml [${secName}]: "file_attachment_urls" must be a string array`);
      }
      entry.file_attachment_urls = attachmentsRaw;
    }
    const expectedOut = optStr(sec, "expected_output_url", secName);
    if (expectedOut !== undefined) {
      if (expectedOut === "") {
        throw new Error(`plugins.toml [${secName}]: "expected_output_url" must be non-empty when set`);
      }
      entry.expected_output_url = expectedOut;
    }
    positive.push(entry);
  }

  const negative: OpenAiNegativeTestCase[] = [];
  const ALLOWED_NEG_KEYS = new Set(["description", "prompt"]);
  for (let i = 1; i <= OPENAI_NEGATIVE_TEST_COUNT; i++) {
    const secName = `packages.openai.review.negative.${i}`;
    const sec = sections.get(secName);
    if (!sec) {
      throw new Error(`plugins.toml: missing required [${secName}] section`);
    }
    consumedSections.add(secName);
    for (const k of sec.keys()) {
      if (FORBIDDEN_ZIP_METADATA_KEYS.has(k)) {
        throw new Error(`plugins.toml [${secName}]: "${k}" is forbidden in OpenAI ZIP metadata`);
      }
      if (!ALLOWED_NEG_KEYS.has(k)) {
        throw new Error(`plugins.toml [${secName}]: unsupported key "${k}" (negative cases only allow description and prompt)`);
      }
    }
    negative.push({
      description: reqStr(sec, "description", secName),
      prompt: reqStr(sec, "prompt", secName),
    });
  }

  for (const secName of sections.keys()) {
    if (secName.startsWith("packages.openai.") && !consumedSections.has(secName)) {
      throw new Error(`plugins.toml: unexpected or misnumbered section [${secName}]`);
    }
  }

  const review: OpenAiReviewConfig = {
    test_cases: { positive, negative },
    ...(demoRecordingUrl !== undefined ? { demo_recording_url: demoRecordingUrl } : {}),
    commerce: false,
    commerce_description: commerceDescription,
  };
  const publication: OpenAiPublicationConfig = {
    release_notes: releaseNotes,
  };
  return { review, publication };
}

function pkgMapKeys(map: TomlSection): string[] {
  return [...map.keys()];
}

export function buildOpenAiManifestExtension(
  skillName: string,
  listing: OpenAiListingFields,
  review: OpenAiReviewConfig,
  publication: OpenAiPublicationConfig,
): Record<string, unknown> {
  const reviewObj: Record<string, unknown> = {
    test_cases: review.test_cases,
  };
  // Omit demo_recording_url cleanly while unset/empty (an empty string clears edited dashboard values).
  if (review.demo_recording_url !== undefined) {
    reviewObj.demo_recording_url = review.demo_recording_url;
  }
  reviewObj.commerce = review.commerce;
  reviewObj.commerce_description = review.commerce_description;

  return {
    onboardingSkill: `./skills/${skillName}/SKILL.md`,
    interface: {
      displayName: listing.display_name,
      shortDescription: listing.short_description,
      longDescription: listing.openai_long_description,
      developerName: listing.publisher_name,
      category: listing.openai_category,
      capabilities: [
        "Search public posts & directory",
        "Read communities, boards & profiles",
        "Search Marketplace listings",
        "Set up Codex, desktop & Dot",
      ],
      websiteURL: listing.website_url,
      supportURL: listing.support_url,
      privacyPolicyURL: listing.privacy_url,
      termsOfServiceURL: listing.terms_url,
      defaultPrompt: [
        "Join hg for me",
        "Search public Hyperground posts",
        "Browse public Hyperground communities",
      ],
      brandColor: listing.openai_brand_color,
      brandColorDark: listing.openai_brand_color_dark,
      composerIcon: "./assets/icon.png",
      logo: "./assets/logo.png",
    },
    review: reviewObj,
    publication: {
      release_notes: publication.release_notes,
    },
  };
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

function assertNoForbiddenZipMetadataKeys(
  node: unknown,
  pathLabel: string,
  fail: (msg: string) => void,
): void {
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      assertNoForbiddenZipMetadataKeys(node[i], `${pathLabel}[${i}]`, fail);
    }
    return;
  }
  if (typeof node === "object" && node !== null) {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (FORBIDDEN_ZIP_METADATA_KEYS.has(k)) {
        fail(`plugins A5: openai/plugin.json must not include "${k}" (${pathLabel}.${k})`);
      }
      assertNoForbiddenZipMetadataKeys(v, `${pathLabel}.${k}`, fail);
    }
  }
}

const LISTING_PRICE_WORDS_RE = /\b(free|price|pricing|paid|cost|costs|trial|subscription|usd|usdc)\b|\$/i;

/** Validates the complete OpenAI `plugin.json` manifest (extensions["com.openai"] interface,
 *  review, publication, ZIP entries, URLs, WCAG contrast, category allowlist, 5+3 test cases,
 *  and zero forbidden credential/reviewer-instruction fields). */
export function verifyOpenAiPackageManifest(
  manifest: Record<string, unknown>,
  expectedMap: ReadonlyMap<string, Buffer>,
  zipEntryNames: ReadonlySet<string>,
  knownMcpToolNames: ReadonlySet<string>,
  expectedCategory: string,
  hasZipInBundle: boolean,
  fail: (msg: string) => void,
): void {
  if (!hasZipInBundle) {
    fail("plugins A7: missing generated OpenAI ZIP entry in bundle");
  }
  if (!expectedMap.has("openai/mcp.json") || !zipEntryNames.has("mcp.json")) {
    fail("plugins A5: openai package/ZIP missing mcp.json");
  }
  assertNoForbiddenZipMetadataKeys(manifest, "plugin.json", fail);

  const ext = (manifest.extensions as Record<string, unknown> | undefined)?.["com.openai"] as
    | Record<string, unknown>
    | undefined;
  if (!ext || typeof ext !== "object" || Array.isArray(ext)) {
    fail("plugins A5: openai/plugin.json missing extensions['com.openai']");
    return;
  }

  const onboarding = ext.onboardingSkill;
  if (typeof onboarding !== "string" || !onboarding.startsWith("./")) {
    fail("plugins A5: openai/plugin.json onboardingSkill must start with ./");
  } else {
    const rel = onboarding.slice(2);
    if (!expectedMap.has(`openai/${rel}`) || !zipEntryNames.has(rel)) {
      fail(`plugins A5: openai/plugin.json onboardingSkill target missing from package/ZIP: ${onboarding}`);
    }
  }

  // --- interface ---
  const iface = ext.interface as Record<string, unknown> | undefined;
  if (!iface || typeof iface !== "object" || Array.isArray(iface)) {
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
    if (/signs up with an email/i.test(longDesc) || /hands account signup over/i.test(longDesc)) {
      fail("plugins A3: OpenAI longDescription still describes outdated handoff/code signup");
    }
    const devName = assertSupportedOpenAiText(
      iface.developerName,
      "plugins A6: OpenAI interface.developerName",
      { allowNewlines: false, maxLength: 80 },
      fail,
    );
    void devName;
    const category = assertSupportedOpenAiText(
      iface.category,
      "plugins A6: OpenAI interface.category",
      { allowNewlines: false },
      fail,
    );
    if (category !== null) {
      if (!OPENAI_ALLOWED_CATEGORIES.has(category)) {
        fail(`plugins A5: OpenAI interface.category "${category}" is not in OpenAI supported category list`);
      }
      if (category !== expectedCategory) {
        fail(`plugins A5: OpenAI interface.category "${category}" != plugins.toml openai_category "${expectedCategory}"`);
      }
    }
    for (const urlKey of ["websiteURL", "supportURL", "privacyPolicyURL", "termsOfServiceURL"] as const) {
      const val = iface[urlKey];
      if (typeof val !== "string" || !isValidHttpsUrl(val) || val.length > 1024) {
        fail(`plugins A5: OpenAI interface.${urlKey} must be an HTTPS URL <= 1024 chars (got "${String(val)}")`);
      }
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
          const hit = cap.match(LISTING_PRICE_WORDS_RE);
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
      const hit = val.match(LISTING_PRICE_WORDS_RE);
      if (hit) {
        fail(`plugins A6: OpenAI listing field "${field}" contains forbidden price word "${hit[0]}"`);
      }
    }
  }

  // --- review ---
  const review = ext.review as Record<string, unknown> | undefined;
  if (!review || typeof review !== "object" || Array.isArray(review)) {
    fail("plugins A5: openai/plugin.json missing extensions['com.openai'].review");
  } else {
    const allowedReviewKeys = new Set([
      "test_cases",
      "demo_recording_url",
      "commerce",
      "commerce_description",
    ]);
    for (const k of Object.keys(review)) {
      if (!allowedReviewKeys.has(k)) {
        fail(`plugins A5: openai/plugin.json review has disallowed property "${k}"`);
      }
    }
    if (review.commerce !== false) {
      fail(`plugins A5: openai/plugin.json review.commerce must equal false (got ${String(review.commerce)})`);
    }
    assertSupportedOpenAiText(
      review.commerce_description,
      "plugins A5: openai/plugin.json review.commerce_description",
      { allowNewlines: true, maxLength: 4000 },
      fail,
    );
    if (Object.hasOwn(review, "demo_recording_url")) {
      const demo = assertSupportedOpenAiText(
        review.demo_recording_url,
        "plugins A5: openai/plugin.json review.demo_recording_url",
        { allowNewlines: false, maxLength: 2048 },
        fail,
      );
      if (demo !== null && !isValidHttpsUrl(demo)) {
        fail(`plugins A5: openai/plugin.json review.demo_recording_url must be a valid HTTPS URL without credentials`);
      }
    }

    const testCases = review.test_cases as Record<string, unknown> | undefined;
    if (!testCases || typeof testCases !== "object" || Array.isArray(testCases)) {
      fail("plugins A5: openai/plugin.json review.test_cases must be an object");
    } else {
      for (const k of Object.keys(testCases)) {
        if (k !== "positive" && k !== "negative") {
          fail(`plugins A5: openai/plugin.json review.test_cases has unknown key "${k}"`);
        }
      }
      const pos = testCases.positive;
      if (!Array.isArray(pos) || pos.length !== OPENAI_POSITIVE_TEST_COUNT) {
        fail(
          `plugins A5: openai/plugin.json review.test_cases.positive must have exact length ${OPENAI_POSITIVE_TEST_COUNT} (got ${Array.isArray(pos) ? pos.length : typeof pos})`,
        );
      } else {
        const allowedPosFields = new Set([
          "description",
          "prompt",
          "tools_triggered",
          "expected_behavior",
          "file_attachment_urls",
          "expected_output_url",
        ]);
        for (let i = 0; i < pos.length; i++) {
          const item = pos[i] as Record<string, unknown>;
          const prefix = `plugins A5: review.test_cases.positive[${i}]`;
          if (!item || typeof item !== "object" || Array.isArray(item)) {
            fail(`${prefix} must be an object`);
            continue;
          }
          for (const k of Object.keys(item)) {
            if (!allowedPosFields.has(k)) {
              fail(`${prefix} has disallowed property "${k}"`);
            }
          }
          assertSupportedOpenAiText(item.description, `${prefix}.description`, { allowNewlines: true, maxLength: 4000 }, fail);
          assertSupportedOpenAiText(item.prompt, `${prefix}.prompt`, { allowNewlines: true, maxLength: 4000 }, fail);
          assertSupportedOpenAiText(item.expected_behavior, `${prefix}.expected_behavior`, { allowNewlines: true, maxLength: 4000 }, fail);
          const toolsRaw = assertSupportedOpenAiText(
            item.tools_triggered,
            `${prefix}.tools_triggered`,
            { allowNewlines: false, maxLength: 1024 },
            fail,
          );
          if (toolsRaw !== null) {
            const tools = toolsRaw.split(",").map((s) => s.trim());
            const seenTools = new Set<string>();
            if (tools.some((t) => t.length === 0)) {
              fail(`${prefix}.tools_triggered contains empty tool entry "${toolsRaw}"`);
            } else {
              for (const toolName of tools) {
                if (!knownMcpToolNames.has(toolName)) {
                  fail(`${prefix}.tools_triggered names unknown MCP tool "${toolName}" (not in bba-proto mcp_tools.json)`);
                }
                if (seenTools.has(toolName)) {
                  fail(`${prefix}.tools_triggered duplicates MCP tool "${toolName}"`);
                }
                seenTools.add(toolName);
              }
            }
          }
        }
      }

      const neg = testCases.negative;
      if (!Array.isArray(neg) || neg.length !== OPENAI_NEGATIVE_TEST_COUNT) {
        fail(
          `plugins A5: openai/plugin.json review.test_cases.negative must have exact length ${OPENAI_NEGATIVE_TEST_COUNT} (got ${Array.isArray(neg) ? neg.length : typeof neg})`,
        );
      } else {
        for (let i = 0; i < neg.length; i++) {
          const item = neg[i] as Record<string, unknown>;
          const prefix = `plugins A5: review.test_cases.negative[${i}]`;
          if (!item || typeof item !== "object" || Array.isArray(item)) {
            fail(`${prefix} must be an object`);
            continue;
          }
          for (const k of Object.keys(item)) {
            if (k !== "description" && k !== "prompt") {
              fail(`${prefix} has disallowed property "${k}"`);
            }
          }
          assertSupportedOpenAiText(item.description, `${prefix}.description`, { allowNewlines: true, maxLength: 4000 }, fail);
          assertSupportedOpenAiText(item.prompt, `${prefix}.prompt`, { allowNewlines: true, maxLength: 4000 }, fail);
        }
      }
    }
  }

  // --- publication ---
  const publication = ext.publication as Record<string, unknown> | undefined;
  if (!publication || typeof publication !== "object" || Array.isArray(publication)) {
    fail("plugins A5: openai/plugin.json missing extensions['com.openai'].publication");
  } else {
    for (const badKey of ["commerce", "commerce_description", "test_credentials", "reviewer_instructions"]) {
      if (Object.hasOwn(publication, badKey)) {
        fail(`plugins A5: openai/plugin.json publication must not contain "${badKey}"`);
      }
    }
    const allowedPubKeys = new Set(["release_notes", "countries", "translations"]);
    for (const k of Object.keys(publication)) {
      if (!allowedPubKeys.has(k)) {
        fail(`plugins A5: openai/plugin.json publication has disallowed property "${k}"`);
      }
    }
    assertSupportedOpenAiText(
      publication.release_notes,
      "plugins A5: openai/plugin.json publication.release_notes",
      { allowNewlines: true, maxLength: 4000 },
      fail,
    );
  }
}

/** Runs in-memory negative self-checks confirming verifyOpenAiPackageManifest refuses
 *  test_credentials, reviewer_instructions, wrong test counts, unknown tools/categories,
 *  empty demo_recording_url strings, and misplaced commerce fields. */
export function verifyOpenAiSelfChecks(
  validManifest: Record<string, unknown>,
  expectedMap: ReadonlyMap<string, Buffer>,
  zipEntryNames: ReadonlySet<string>,
  knownMcpToolNames: ReadonlySet<string>,
  expectedCategory: string,
  fail: (msg: string) => void,
): void {
  const expectFails = (label: string, mutator: (clone: Record<string, unknown>) => void) => {
    const clone = JSON.parse(JSON.stringify(validManifest)) as Record<string, unknown>;
    mutator(clone);
    const problems: string[] = [];
    verifyOpenAiPackageManifest(
      clone,
      expectedMap,
      zipEntryNames,
      knownMcpToolNames,
      expectedCategory,
      true,
      (m) => problems.push(m),
    );
    if (problems.length === 0) {
      fail(`plugins openai self-check failed: expected "${label}" to be refused`);
    }
  };

  expectFails("test_credentials in review", (c) => {
    ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).review = {
      ...(((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).review as Record<string, unknown>),
      test_credentials: { username: "x" },
    };
  });
  expectFails("reviewer_instructions in ext", (c) => {
    ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).reviewer_instructions = "note";
  });
  expectFails("unknown category Social", (c) => {
    const iface = ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).interface as Record<string, unknown>;
    iface.category = "Social";
  });
  expectFails("4 positive test cases", (c) => {
    const rev = ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).review as Record<string, unknown>;
    const tc = rev.test_cases as { positive: unknown[] };
    tc.positive.pop();
  });
  expectFails("2 negative test cases", (c) => {
    const rev = ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).review as Record<string, unknown>;
    const tc = rev.test_cases as { negative: unknown[] };
    tc.negative.pop();
  });
  expectFails("unknown tools_triggered", (c) => {
    const rev = ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).review as Record<string, unknown>;
    const tc = rev.test_cases as { positive: Array<Record<string, unknown>> };
    tc.positive[0]!.tools_triggered = "bba_nonexistent";
  });
  expectFails("empty string demo_recording_url", (c) => {
    const rev = ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).review as Record<string, unknown>;
    rev.demo_recording_url = "";
  });
  expectFails("commerce in publication", (c) => {
    const pub = ((c.extensions as Record<string, unknown>)["com.openai"] as Record<string, unknown>).publication as Record<string, unknown>;
    pub.commerce = false;
  });
}
