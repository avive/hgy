// SAFE PATH PREFLIGHT, SYMLINK/CONTAINMENT CHECKS & FILE WRITER FOR STORE PLUGINS
// (docs/design/23-hg-plugin.md). Ensures plugins.toml, SHA256SUMS, and --zip targets
// can never escape open/plugins/<fixed root>, follow symlinks, or delete unknown files.

import {
  closeSync,
  constants,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmdirSync,
  type Stats,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join, sep } from "node:path";

/** Closed set of top-level directories under open/plugins/ that generated files may occupy.
 *  Never includes "src", "dist", or "SHA256SUMS". */
export const ALLOWED_PACKAGE_ROOTS: ReadonlySet<string> = new Set([
  "clawhub",
  "nous-hermes",
  "grok",
  "grok-repo-root",
  "claude",
  "muse",
  "openai",
]);

export type StoreKind = "clawhub" | "nous-hermes" | "grok" | "claude" | "muse" | "openai";

export interface PackageIdentityFields {
  id: string;
  store: StoreKind;
  out_dir: string;
  slug: string;
  skill_name: string;
  page: string;
  alias_of?: string;
  category?: string;
}

const SAFE_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const SAFE_PAGE_RE = /^[a-z0-9][a-z0-9-]{0,63}\.md$/;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]{1,128}$/;
const SHA256_LINE_RE = /^[0-9a-f]{64}  (.+)$/;

export function assertSafeIdentifier(value: string, label: string): void {
  if (typeof value !== "string" || !SAFE_ID_RE.test(value)) {
    throw new Error(`${label}: invalid identifier "${String(value)}" (must match ${SAFE_ID_RE.source})`);
  }
}

export function assertSafePageFilename(page: string, label: string): void {
  if (typeof page !== "string" || !SAFE_PAGE_RE.test(page)) {
    throw new Error(`${label}: invalid agent-apps page filename "${String(page)}"`);
  }
}

/** Splits and strictly validates a relative POSIX path with no leading/trailing slashes,
 *  no backslashes, no empty/dot/dot-dot components, and no NUL/drive-letter characters. */
export function splitSafeRelPath(relPath: string, label: string): string[] {
  if (typeof relPath !== "string" || relPath.length === 0) {
    throw new Error(`${label}: path must be a non-empty relative path`);
  }
  if (
    relPath.startsWith("/") ||
    relPath.endsWith("/") ||
    relPath.includes("\\") ||
    relPath.includes("\0") ||
    relPath.includes(":")
  ) {
    throw new Error(`${label}: forbidden absolute, backslash, NUL, or colon path "${relPath}"`);
  }
  const segs = relPath.split("/");
  for (const seg of segs) {
    if (seg === "" || seg === "." || seg === ".." || /^\.+$/.test(seg) || !SAFE_SEGMENT_RE.test(seg)) {
      throw new Error(`${label}: forbidden path segment "${seg}" in "${relPath}"`);
    }
  }
  return segs;
}

/** Validates a generated file relPath relative to open/plugins/: must live inside one of
 *  the fixed ALLOWED_PACKAGE_ROOTS (never src/, dist/, SHA256SUMS, or .DS_Store). */
export function validateGeneratedRelPath(relPath: string, label: string): string[] {
  const segs = splitSafeRelPath(relPath, label);
  if (segs.length < 2) {
    throw new Error(`${label}: generated path "${relPath}" must sit inside a fixed package root directory`);
  }
  const root = segs[0]!;
  if (!ALLOWED_PACKAGE_ROOTS.has(root)) {
    throw new Error(`${label}: generated path "${relPath}" targets disallowed root "${root}"`);
  }
  for (const seg of segs) {
    if (seg === ".DS_Store") {
      throw new Error(`${label}: .DS_Store is forbidden in "${relPath}"`);
    }
  }
  return segs;
}

/** Preflights every package's ID, store, slug, skill_name, category, page, and out_dir
 *  against fixed per-store roots, rejecting duplicates and overlapping out_dirs. */
export function preflightPackageConfigs(packages: readonly PackageIdentityFields[]): void {
  if (packages.length === 0) {
    throw new Error("plugins.toml: at least one [packages.<id>] is required");
  }
  const seenIds = new Set<string>();
  const seenOutDirs: string[] = [];

  for (const pkg of packages) {
    const sec = `plugins.toml [packages.${pkg.id}]`;
    assertSafeIdentifier(pkg.id, `${sec} id`);
    if (seenIds.has(pkg.id)) {
      throw new Error(`${sec}: duplicate package id "${pkg.id}"`);
    }
    seenIds.add(pkg.id);

    assertSafeIdentifier(pkg.slug, `${sec} slug`);
    assertSafeIdentifier(pkg.skill_name, `${sec} skill_name`);
    assertSafePageFilename(pkg.page, `${sec} page`);
    if (pkg.alias_of !== undefined) {
      assertSafeIdentifier(pkg.alias_of, `${sec} alias_of`);
    }
    if (pkg.category !== undefined) {
      assertSafeIdentifier(pkg.category, `${sec} category`);
    }

    const segs = splitSafeRelPath(pkg.out_dir, `${sec} out_dir`);
    const expected = expectedOutDirForPackage(pkg);
    if (pkg.out_dir !== expected || !ALLOWED_PACKAGE_ROOTS.has(segs[0]!)) {
      throw new Error(
        `${sec}: out_dir "${pkg.out_dir}" must match fixed store root "${expected}"`,
      );
    }

    for (const prev of seenOutDirs) {
      if (prev === pkg.out_dir || prev.startsWith(`${pkg.out_dir}/`) || pkg.out_dir.startsWith(`${prev}/`)) {
        throw new Error(`${sec}: out_dir "${pkg.out_dir}" collides or overlaps with "${prev}"`);
      }
    }
    seenOutDirs.push(pkg.out_dir);
  }
}

function expectedOutDirForPackage(pkg: PackageIdentityFields): string {
  switch (pkg.store) {
    case "clawhub":
      if (pkg.skill_name !== pkg.slug) {
        throw new Error(
          `plugins.toml [packages.${pkg.id}]: ClawHub skill_name "${pkg.skill_name}" must equal slug "${pkg.slug}"`,
        );
      }
      return `clawhub/${pkg.slug}`;
    case "nous-hermes":
      if (!pkg.category) {
        throw new Error(`plugins.toml [packages.${pkg.id}]: nous-hermes requires category`);
      }
      return `nous-hermes/optional-skills/${pkg.category}/${pkg.skill_name}`;
    case "grok":
      return "grok";
    case "claude":
      return "claude";
    case "muse":
      return "muse";
    case "openai":
      return "openai";
  }
}

// --- Realpath & symlink-free filesystem helpers ---

/** Calls lstatSync without following symlinks, returning null only on ENOENT.
 *  Unlike existsSync, this detects dangling/broken symlinks so preflight rejects them. */
export function lstatIfExists(p: string): Stats | null {
  try {
    return lstatSync(p);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
}

export function assertRealDirNoSymlink(dirPath: string, label: string): string {
  const st = lstatIfExists(dirPath);
  if (!st) {
    throw new Error(`${label}: directory missing at ${dirPath}`);
  }
  if (st.isSymbolicLink()) {
    throw new Error(`${label}: symlink forbidden at ${dirPath}`);
  }
  if (!st.isDirectory()) {
    throw new Error(`${label}: expected directory at ${dirPath}`);
  }
  return realpathSync(dirPath);
}

function isStrictSubPath(rootReal: string, candidateReal: string): boolean {
  return candidateReal.startsWith(`${rootReal}${sep}`);
}

function isContainedPath(rootReal: string, candidateReal: string): boolean {
  return candidateReal === rootReal || candidateReal.startsWith(`${rootReal}${sep}`);
}

/** Reads an existing regular file strictly contained inside baseDir with zero symlinks
 *  on baseDir, any intermediate segment, or the leaf file itself. */
export function readContainedRegularFile(baseDir: string, relPath: string, label: string): Buffer {
  const segs = splitSafeRelPath(relPath, label);
  const rootReal = assertRealDirNoSymlink(baseDir, label);
  let cur = rootReal;
  for (let i = 0; i < segs.length; i++) {
    cur = join(cur, segs[i]!);
    const st = lstatIfExists(cur);
    if (!st) {
      throw new Error(`${label}: missing path ${cur}`);
    }
    if (st.isSymbolicLink()) {
      throw new Error(`${label}: symlink forbidden at ${cur}`);
    }
    const isLeaf = i === segs.length - 1;
    if (isLeaf) {
      if (!st.isFile()) throw new Error(`${label}: expected regular file at ${cur}`);
      if (st.nlink > 1) throw new Error(`${label}: hard link (nlink=${st.nlink}) forbidden at ${cur}`);
    } else if (!st.isDirectory()) {
      throw new Error(`${label}: expected directory at ${cur}`);
    }
    const resolved = realpathSync(cur);
    if (!isStrictSubPath(rootReal, resolved)) {
      throw new Error(`${label}: path escapes containment root (${resolved} outside ${rootReal})`);
    }
  }
  return readFileSync(cur);
}

/** Recursively verifies that an existing subdirectory under rootReal contains no symlinks,
 *  no special files, and every directory resolves strictly inside rootReal. */
export function preflightExistingTreeNoSymlinks(rootReal: string, relDir: string, label: string): void {
  const segs = splitSafeRelPath(relDir, label);
  let cur = rootReal;
  for (const seg of segs) {
    cur = join(cur, seg);
    const st = lstatIfExists(cur);
    if (!st) return;
    if (st.isSymbolicLink()) {
      throw new Error(`${label}: symlink forbidden at ${cur}`);
    }
    if (!st.isDirectory()) {
      throw new Error(`${label}: expected directory at ${cur}`);
    }
    const resolved = realpathSync(cur);
    if (!isStrictSubPath(rootReal, resolved)) {
      throw new Error(`${label}: directory escapes containment root (${resolved} outside ${rootReal})`);
    }
  }

  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(`${label}: symlink forbidden at ${full}`);
      }
      if (st.isDirectory()) {
        const resolved = realpathSync(full);
        if (!isStrictSubPath(rootReal, resolved)) {
          throw new Error(`${label}: directory escapes containment root (${resolved} outside ${rootReal})`);
        }
        walk(full);
      } else if (!st.isFile()) {
        throw new Error(`${label}: non-regular file forbidden at ${full}`);
      } else if (st.nlink > 1) {
        throw new Error(`${label}: hard link (nlink=${st.nlink}) forbidden at ${full}`);
      }
    }
  };
  walk(cur);
}

/** Preflights an individual relative target path under rootReal before any write or unlink,
 *  rejecting symlinks and verifying realpath containment for every existing component. */
export function preflightTargetNoSymlinks(
  rootReal: string,
  segs: readonly string[],
  leafKind: "file" | "dir",
  label: string,
): void {
  let cur = rootReal;
  for (let i = 0; i < segs.length; i++) {
    cur = join(cur, segs[i]!);
    const st = lstatIfExists(cur);
    if (!st) return;
    if (st.isSymbolicLink()) {
      throw new Error(`${label}: symlink forbidden at ${cur}`);
    }
    const isLeaf = i === segs.length - 1;
    if (isLeaf) {
      if (leafKind === "file") {
        if (!st.isFile()) throw new Error(`${label}: expected regular file at ${cur}`);
        if (st.nlink > 1) throw new Error(`${label}: hard link (nlink=${st.nlink}) forbidden at ${cur}`);
      }
      if (leafKind === "dir" && !st.isDirectory()) {
        throw new Error(`${label}: expected directory at ${cur}`);
      }
    } else if (!st.isDirectory()) {
      throw new Error(`${label}: expected directory at ${cur}`);
    }
    const resolved = realpathSync(cur);
    if (!isStrictSubPath(rootReal, resolved)) {
      throw new Error(`${label}: path escapes containment root (${resolved} outside ${rootReal})`);
    }
  }
}

function ensureContainedDirsNoSymlinks(rootReal: string, dirSegs: readonly string[], label: string): string {
  let cur = rootReal;
  for (const seg of dirSegs) {
    cur = join(cur, seg);
    const existing = lstatIfExists(cur);
    if (!existing) {
      mkdirSync(cur, { mode: 0o755 });
    }
    const st = lstatSync(cur);
    if (st.isSymbolicLink()) {
      throw new Error(`${label}: symlink forbidden at ${cur}`);
    }
    if (!st.isDirectory()) {
      throw new Error(`${label}: expected directory at ${cur}`);
    }
    const resolved = realpathSync(cur);
    if (!isStrictSubPath(rootReal, resolved)) {
      throw new Error(`${label}: created/existing directory escapes root (${resolved} outside ${rootReal})`);
    }
  }
  return cur;
}

/** Writes bytes to a fresh sibling file under parentReal with O_CREAT|O_EXCL|O_NOFOLLOW
 *  and atomically renames it into place, rejecting existing symlinks, non-regular files,
 *  and hard links (nlink > 1) so no external hard-linked file can ever be truncated. */
export function writeContainedFileNoSymlinks(
  rootReal: string,
  segs: readonly string[],
  content: Buffer,
  label: string,
): string {
  if (segs.length === 0) throw new Error(`${label}: empty target path`);
  const parentDir = ensureContainedDirsNoSymlinks(rootReal, segs.slice(0, -1), label);
  const parentReal = realpathSync(parentDir);
  if (!isContainedPath(rootReal, parentReal)) {
    throw new Error(`${label}: parent escapes containment root (${parentReal} outside ${rootReal})`);
  }
  const leafName = segs[segs.length - 1]!;
  const target = join(parentReal, leafName);
  const existing = lstatIfExists(target);
  if (existing) {
    if (existing.isSymbolicLink()) {
      throw new Error(`${label}: refusing to overwrite symlink at ${target}`);
    }
    if (!existing.isFile()) {
      throw new Error(`${label}: refusing to overwrite non-regular file at ${target}`);
    }
    if (existing.nlink > 1) {
      throw new Error(`${label}: refusing to overwrite hard link (nlink=${existing.nlink}) at ${target}`);
    }
  }
  const tmpName = `.${leafName}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  const tmpPath = join(parentReal, tmpName);
  const flags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(tmpPath, flags, 0o644);
  let closed = false;
  try {
    writeFileSync(fd, content);
    closeSync(fd);
    closed = true;
    renameSync(tmpPath, target);
  } catch (err) {
    if (!closed) {
      try {
        closeSync(fd);
      } catch {
        // ignore secondary close error
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore if already renamed or absent
    }
    throw err;
  }
  return target;
}

/** Parses an existing SHA256SUMS file under rootReal (if present), rejecting symlinks,
 *  malformed lines, duplicates, or any entry outside ALLOWED_PACKAGE_ROOTS (except
 *  validated `dist/<pkgId>.zip` archive hash entries, which are never unlinked here). */
export function readAndValidateExistingSha256Sums(rootReal: string): string[] {
  const sumsPath = join(rootReal, "SHA256SUMS");
  if (!lstatIfExists(sumsPath)) return [];
  preflightTargetNoSymlinks(rootReal, ["SHA256SUMS"], "file", "existing SHA256SUMS");
  const raw = readFileSync(sumsPath, "utf8");
  const relPaths: string[] = [];
  const seen = new Set<string>();
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (!line) continue;
    const m = SHA256_LINE_RE.exec(line);
    if (!m) {
      throw new Error(`existing SHA256SUMS:${i + 1}: malformed entry`);
    }
    const relPath = m[1]!;
    if (seen.has(relPath)) {
      throw new Error(`existing SHA256SUMS:${i + 1}: duplicate entry "${relPath}"`);
    }
    seen.add(relPath);
    if (relPath.startsWith("dist/")) {
      const segs = splitSafeRelPath(relPath, `existing SHA256SUMS:${i + 1}`);
      if (segs.length !== 2 || !segs[1]!.endsWith(".zip")) {
        throw new Error(`existing SHA256SUMS:${i + 1}: invalid dist entry "${relPath}"`);
      }
      assertSafeIdentifier(segs[1]!.slice(0, -4), `existing SHA256SUMS:${i + 1} zip id`);
      preflightTargetNoSymlinks(rootReal, segs, "file", `existing SHA256SUMS entry ${relPath}`);
      continue;
    }
    const segs = validateGeneratedRelPath(relPath, `existing SHA256SUMS:${i + 1}`);
    preflightTargetNoSymlinks(rootReal, segs, "file", `existing SHA256SUMS entry ${relPath}`);
    relPaths.push(relPath);
  }
  return relPaths;
}

/** Removes ONE previously known generated file (never recursive) after verifying it is
 *  inside ALLOWED_PACKAGE_ROOTS, symlink-free, regular, and realpath-contained, then
 *  prunes empty ancestor directories strictly inside rootReal/<allowedRoot>. */
export function unlinkKnownGeneratedFile(rootReal: string, relPath: string): void {
  const segs = validateGeneratedRelPath(relPath, `stale generated file ${relPath}`);
  preflightTargetNoSymlinks(rootReal, segs, "file", `stale generated file ${relPath}`);
  const target = join(rootReal, ...segs);
  const st = lstatIfExists(target);
  if (!st) return;
  if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) {
    throw new Error(
      `stale generated file ${relPath}: refusing to unlink non-regular, symlink, or hard-linked path`,
    );
  }
  const parentReal = realpathSync(dirname(target));
  if (!isStrictSubPath(rootReal, parentReal)) {
    throw new Error(`stale generated file ${relPath}: parent escapes containment root`);
  }
  unlinkSync(target);

  // Prune empty parent directories up to (and including) rootReal/<allowedRoot>.
  let dir = parentReal;
  while (isStrictSubPath(rootReal, dir)) {
    const dst = lstatSync(dir);
    if (dst.isSymbolicLink() || !dst.isDirectory()) break;
    if (readdirSync(dir).length > 0) break;
    rmdirSync(dir);
    dir = dirname(dir);
  }
}

export interface BundleWritePlan {
  packages: readonly PackageIdentityFields[];
  files: ReadonlyArray<{ relPath: string; content: Buffer }>;
  sha256sums: string;
}

/** Preflights every config field, generated path, existing SHA256SUMS entry, managed root,
 *  and optional ZIP target, runs optional in-memory verification BEFORE any disk mutation,
 *  then writes generated files safely and unlinks only stale files from prior SHA256SUMS. */
export function writeBundleSafely(
  pluginsRoot: string,
  plan: BundleWritePlan,
  options: {
    zips?: ReadonlyArray<{ pkgId: string; bytes: Buffer }>;
    preWriteVerify?: () => void;
  } = {},
): Array<{ pkgId: string; zipPath: string; size: number }> {
  // 1. Pure in-memory preflight (zero filesystem mutations)
  preflightPackageConfigs(plan.packages);
  const seenFiles = new Set<string>();
  const fileSegs = new Map<string, string[]>();
  for (const f of plan.files) {
    const segs = validateGeneratedRelPath(f.relPath, `generated file ${f.relPath}`);
    if (seenFiles.has(f.relPath)) {
      throw new Error(`generated bundle: duplicate file path "${f.relPath}"`);
    }
    seenFiles.add(f.relPath);
    fileSegs.set(f.relPath, segs);
  }
  const knownPkgIds = new Set(plan.packages.map((p) => p.id));
  const seenZips = new Set<string>();
  for (const z of options.zips ?? []) {
    assertSafeIdentifier(z.pkgId, "--zip target");
    if (!knownPkgIds.has(z.pkgId)) {
      throw new Error(`--zip target "${z.pkgId}" does not match any package in plugins.toml`);
    }
    if (seenZips.has(z.pkgId)) {
      throw new Error(`duplicate --zip target "${z.pkgId}"`);
    }
    seenZips.add(z.pkgId);
  }

  // 2. Run in-memory verification BEFORE touching disk
  options.preWriteVerify?.();

  // 3. Filesystem containment & symlink preflight (still zero mutations)
  const rootReal = assertRealDirNoSymlink(pluginsRoot, "plugins root");
  preflightExistingTreeNoSymlinks(rootReal, "src", "plugins src directory");
  preflightExistingTreeNoSymlinks(rootReal, "dist", "plugins dist directory");
  const priorKnownFiles = readAndValidateExistingSha256Sums(rootReal);
  for (const allowedRoot of ALLOWED_PACKAGE_ROOTS) {
    preflightExistingTreeNoSymlinks(rootReal, allowedRoot, `managed root ${allowedRoot}`);
  }
  for (const [relPath, segs] of fileSegs.entries()) {
    preflightTargetNoSymlinks(rootReal, segs, "file", `target ${relPath}`);
  }
  for (const z of options.zips ?? []) {
    preflightTargetNoSymlinks(rootReal, ["dist", `${z.pkgId}.zip`], "file", `zip target ${z.pkgId}`);
  }

  // 4. Write all generated files safely (no recursive rm anywhere!)
  for (const f of plan.files) {
    writeContainedFileNoSymlinks(rootReal, fileSegs.get(f.relPath)!, f.content, `generated ${f.relPath}`);
  }

  // 5. Remove ONLY stale files previously listed in SHA256SUMS and no longer generated
  for (const oldRelPath of priorKnownFiles) {
    if (!seenFiles.has(oldRelPath)) {
      unlinkKnownGeneratedFile(rootReal, oldRelPath);
    }
  }

  // 6. Write SHA256SUMS
  writeContainedFileNoSymlinks(rootReal, ["SHA256SUMS"], Buffer.from(plan.sha256sums, "utf8"), "SHA256SUMS");

  // 7. Write optional on-demand deterministic ZIPs into dist/
  const writtenZips: Array<{ pkgId: string; zipPath: string; size: number }> = [];
  for (const z of options.zips ?? []) {
    const zipPath = writeContainedFileNoSymlinks(rootReal, ["dist", `${z.pkgId}.zip`], z.bytes, `zip ${z.pkgId}`);
    writtenZips.push({ pkgId: z.pkgId, zipPath, size: z.bytes.length });
  }
  return writtenZips;
}
