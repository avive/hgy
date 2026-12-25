// A `.br` (top quality) for every compressible text file in a build, so
// bba-server serves Brotli directly and decompresses/gzips on the fly for
// non-`br` clients (docs/website-spec.md §9, docs/agent-docs-site-spec.md §6).
//
//   node tools/compress-the-build.ts [dir] [--strip-raw] [--no-cache]
//
// The directory defaults to the website's `dist/`; `npm run build:site` runs
// it over the merged `site-dist/` with `--strip-raw` so the shipped bundle
// holds ONLY `.br` for every compressible text file (no raw copy and no `.gz`
// copy). `.well-known/` and `docs/_astro/` are included; `.vite/`, hidden
// OS dot-files, and the three root server manifests (`_pages.json`,
// `_csp.json`, `_redirects.json`, which are read and never served) stay raw.
// Any stale `.gz` file encountered is removed.
//
// Compression runs in parallel across `worker_threads` (capped by
// `HG_BROTLI_WORKERS`, default `min(availableParallelism, 8)`) and reuses a
// content-addressed `.br` cache (`HG_BROTLI_CACHE_DIR` or
// `${XDG_CACHE_HOME:-~/.cache}/hg-brotli-cache`, disabled with `--no-cache` or
// `HG_BROTLI_CACHE_DIR=""`). Every cache hit is round-trip verified before use.

import { createHash } from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { availableParallelism, homedir } from "node:os";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isMainThread, parentPort, threadId, Worker, workerData } from "node:worker_threads";
import { brotliCompressSync, brotliDecompressSync, constants } from "node:zlib";

const TEXT = new Set([".html", ".js", ".css", ".svg", ".json", ".xml", ".txt", ".md", ".webmanifest"]);
const MUSE_CHALLENGE_RE = /^\.well-known\/muse-challenge\/[0-9a-f]{64}$/;
function isExtensionlessChallenge(relPath: string): boolean {
  return relPath === ".well-known/openai-apps-challenge" || MUSE_CHALLENGE_RE.test(relPath);
}
const ROOT_MANIFESTS = new Set(["_pages.json", "_csp.json", "_redirects.json"]);
const CACHE_NAMESPACE = `v1-q${constants.BROTLI_MAX_QUALITY}-text`;
const MAX_DEFAULT_WORKERS = 8;
const MAX_WORKERS_CAP = 16;
const MIN_PARALLEL_FILES = 5;

interface WorkItem {
  path: string;
  size: number;
}

interface WorkerPayload {
  files: string[];
  stripRaw: boolean;
  cacheDir: string | null;
}

interface WorkerStats {
  threadId: number;
  files: number;
}

interface BatchResult {
  compressed: number;
  cacheHits: number;
  stripped: number;
  workers: WorkerStats[];
}

let tempSeq = 0;

function writeFileAtomically(targetPath: string, data: Buffer): void {
  const dir = dirname(targetPath);
  const tmpPath = join(dir, `.br-tmp-${process.pid}-${threadId}-${(tempSeq += 1)}`);
  try {
    writeFileSync(tmpPath, data);
    renameSync(tmpPath, targetPath);
  } catch (err) {
    rmSync(tmpPath, { force: true });
    throw err;
  }
}

function tryReadVerifiedBrotli(brPath: string, rawBytes: Buffer): Buffer | null {
  try {
    const st = lstatSync(brPath);
    if (st.isSymbolicLink() || !st.isFile() || st.size <= 0) return null;
    const cached = readFileSync(brPath);
    const roundTrip = brotliDecompressSync(cached);
    if (roundTrip.equals(rawBytes)) return cached;
  } catch {
    // Missing, unreadable, symlinked, or corrupted/mismatched `.br` — fall through to fresh compression.
  }
  return null;
}

function tryWriteCache(cachePath: string, compressed: Buffer): void {
  try {
    mkdirSync(dirname(cachePath), { recursive: true });
    writeFileAtomically(cachePath, compressed);
  } catch {
    // Cache persistence is best-effort; a read-only or unavailable cache dir never fails a build.
  }
}

function processFiles(files: string[], stripRaw: boolean, cacheDir: string | null): BatchResult {
  let compressed = 0;
  let cacheHits = 0;
  let stripped = 0;
  const cacheNamespaceDir = cacheDir ? join(cacheDir, CACHE_NAMESPACE) : null;

  for (const filePath of files) {
    const rawBytes = readFileSync(filePath);
    let brBytes: Buffer | null = null;
    let cachePath: string | null = null;

    if (cacheNamespaceDir !== null) {
      const digest = createHash("sha256").update(rawBytes).digest("hex");
      cachePath = join(cacheNamespaceDir, digest.slice(0, 2), `${digest}.br`);
      brBytes = tryReadVerifiedBrotli(cachePath, rawBytes);
      if (brBytes !== null) {
        cacheHits += 1;
      }
    }

    if (brBytes === null) {
      brBytes = brotliCompressSync(rawBytes, {
        params: {
          [constants.BROTLI_PARAM_QUALITY]: constants.BROTLI_MAX_QUALITY,
          [constants.BROTLI_PARAM_MODE]: constants.BROTLI_MODE_TEXT,
        },
      });
      if (cachePath !== null) {
        tryWriteCache(cachePath, brBytes);
      }
    }

    writeFileAtomically(`${filePath}.br`, brBytes);
    compressed += 1;

    if (stripRaw) {
      rmSync(filePath);
      stripped += 1;
    }
  }

  const workers = compressed > 0 ? [{ threadId, files: compressed }] : [];
  return { compressed, cacheHits, stripped, workers };
}

function resolveCacheDir(noCacheFlag: boolean): string | null {
  if (noCacheFlag) return null;
  if (process.env.HG_BROTLI_CACHE_DIR !== undefined) {
    const explicit = process.env.HG_BROTLI_CACHE_DIR.trim();
    return explicit ? resolve(explicit) : null;
  }
  const xdg = (process.env.XDG_CACHE_HOME ?? "").trim();
  if (xdg) return join(resolve(xdg), "hg-brotli-cache");
  const home = homedir().trim();
  if (!home) return null;
  return join(home, ".cache", "hg-brotli-cache");
}

function resolveWorkerCount(): number {
  const raw = (process.env.HG_BROTLI_WORKERS ?? "").trim();
  if (raw) {
    const parsed = Number(raw);
    if (Number.isInteger(parsed) && parsed >= 1) {
      return Math.min(parsed, MAX_WORKERS_CAP);
    }
    throw new Error(`compress-the-build: invalid HG_BROTLI_WORKERS='${raw}' (expected positive integer)`);
  }
  const cpus = typeof availableParallelism === "function" ? availableParallelism() : 4;
  return Math.max(1, Math.min(cpus, MAX_DEFAULT_WORKERS));
}

function fresh(copy: string, sourcePath: string, sourceTime: number): boolean {
  try {
    const st = lstatSync(copy);
    if (st.isSymbolicLink() || !st.isFile() || st.size <= 0 || st.mtimeMs < sourceTime) {
      return false;
    }
    const rawBytes = readFileSync(sourcePath);
    return tryReadVerifiedBrotli(copy, rawBytes) !== null;
  } catch {
    return false;
  }
}

async function runWorkers(
  items: WorkItem[],
  workerCount: number,
  stripRaw: boolean,
  cacheDir: string | null,
): Promise<BatchResult> {
  if (items.length === 0) {
    return { compressed: 0, cacheHits: 0, stripped: 0, workers: [] };
  }
  const actualWorkers = Math.min(workerCount, items.length);
  if (actualWorkers <= 1 || items.length < MIN_PARALLEL_FILES) {
    return processFiles(
      items.map((item) => item.path),
      stripRaw,
      cacheDir,
    );
  }

  // Sort largest files first and assign round-robin so no single worker gets stuck with every
  // large HTML/JS asset.
  const sorted = [...items].sort((a, b) => b.size - a.size || a.path.localeCompare(b.path));
  const buckets: string[][] = Array.from({ length: actualWorkers }, () => []);
  for (let i = 0; i < sorted.length; i += 1) {
    const item = sorted[i];
    const bucket = buckets[i % actualWorkers];
    if (item && bucket) bucket.push(item.path);
  }

  const scriptUrl = new URL(import.meta.url);
  const activeWorkers: Worker[] = [];
  let aborted = false;

  const terminateAll = (): void => {
    aborted = true;
    for (const w of activeWorkers) {
      void w.terminate();
    }
  };

  const promises = buckets
    .filter((files) => files.length > 0)
    .map(
      (files) =>
        new Promise<BatchResult>((resolvePromise, rejectPromise) => {
          const payload: WorkerPayload = { files, stripRaw, cacheDir };
          const worker = new Worker(scriptUrl, { workerData: payload });
          activeWorkers.push(worker);
          let settled = false;
          let result: BatchResult | null = null;

          const fail = (err: Error): void => {
            if (settled) return;
            settled = true;
            if (!aborted) terminateAll();
            rejectPromise(err);
          };

          worker.on("message", (msg: BatchResult) => {
            result = msg;
          });
          worker.on("error", (err) => {
            fail(err instanceof Error ? err : new Error(String(err)));
          });
          worker.on("exit", (code) => {
            if (settled) return;
            if (code !== 0) {
              fail(new Error(`compress-the-build worker exited with code ${code}`));
              return;
            }
            if (result === null) {
              fail(new Error("compress-the-build worker exited without returning a result"));
              return;
            }
            settled = true;
            resolvePromise(result);
          });
        }),
    );

  const results = await Promise.all(promises);
  return results.reduce(
    (acc, cur) => ({
      compressed: acc.compressed + cur.compressed,
      cacheHits: acc.cacheHits + cur.cacheHits,
      stripped: acc.stripped + cur.stripped,
      workers: [...acc.workers, ...cur.workers],
    }),
    { compressed: 0, cacheHits: 0, stripped: 0, workers: [] as WorkerStats[] },
  );
}

async function runMain(): Promise<void> {
  const args = process.argv.slice(2);
  let stripRaw = false;
  let noCache = false;
  let dirArg: string | undefined;

  for (const arg of args) {
    if (arg === "--strip-raw") {
      stripRaw = true;
    } else if (arg === "--no-cache") {
      noCache = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`compress-the-build: unknown flag '${arg}'`);
    } else if (dirArg === undefined) {
      dirArg = arg;
    } else {
      throw new Error(`compress-the-build: unexpected extra argument '${arg}'`);
    }
  }

  const DIST = dirArg ? resolve(dirArg) : fileURLToPath(new URL("../dist", import.meta.url));
  const cacheDir = resolveCacheDir(noCache);
  const workerCount = resolveWorkerCount();

  let kept = 0;
  let stripped = 0;
  let removedGz = 0;
  const todo: WorkItem[] = [];

  function walk(dir: string, relDir: string): void {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        // Skip build metadata / hidden dot-directories (e.g. `.vite`), but walk `.well-known`
        // and `docs/_astro` so their served text assets are brotli-compressed too.
        if (name.startsWith(".") && name !== ".well-known") continue;
        walk(path, relDir ? `${relDir}/${name}` : name);
        continue;
      }
      if (!stat.isFile()) continue;
      if (name.startsWith(".")) continue;
      if (name.endsWith(".gz")) {
        rmSync(path, { force: true });
        removedGz += 1;
        continue;
      }
      // Root server manifests stay uncompressed and never carry a `.br` sidecar.
      if (relDir === "" && (ROOT_MANIFESTS.has(name) || (name.endsWith(".br") && ROOT_MANIFESTS.has(name.slice(0, -3))))) {
        if (name.endsWith(".br")) rmSync(path, { force: true });
        continue;
      }
      const relPath = relDir ? `${relDir}/${name}` : name;
      if (!TEXT.has(extname(name)) && !isExtensionlessChallenge(relPath)) continue;
      if (fresh(`${path}.br`, path, stat.mtimeMs)) {
        kept += 1;
        if (stripRaw) {
          rmSync(path);
          stripped += 1;
        }
      } else {
        todo.push({ path, size: stat.size });
      }
    }
  }

  walk(DIST, "");
  const batch = await runWorkers(todo, workerCount, stripRaw, cacheDir);
  const totalStripped = stripped + batch.stripped;
  const statsFile = (process.env.HG_BROTLI_STATS_FILE ?? "").trim();
  if (statsFile) {
    writeFileAtomically(
      resolve(statsFile),
      Buffer.from(
        JSON.stringify({
          compressed: batch.compressed,
          cacheHits: batch.cacheHits,
          alreadyFresh: kept,
          stripped: totalStripped,
          removedGz,
          workers: batch.workers,
        }),
        "utf8",
      ),
    );
  }
  const cacheNote = batch.cacheHits > 0 ? ` (${batch.cacheHits} from cache)` : "";
  const modeNote = stripRaw ? `, ${totalStripped} raw copies stripped (.br-only)` : " (.br only, no .gz)";
  const gzNote = removedGz > 0 ? `, ${removedGz} stale .gz removed` : "";
  console.log(
    `compress-the-build: ${batch.compressed} files compressed${cacheNote}, ${kept} already fresh${modeNote}${gzNote}`,
  );
}

if (isMainThread) {
  runMain().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
} else {
  const payload = workerData as WorkerPayload;
  const result = processFiles(payload.files, payload.stripRaw, payload.cacheDir);
  parentPort?.postMessage(result);
}
