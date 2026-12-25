import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, brotliDecompressSync, constants } from "node:zlib";

const SCRIPT = fileURLToPath(new URL("./compress-the-build.ts", import.meta.url));

function runCompress(args, envExtra = {}) {
  return execFileSync(process.execPath, [SCRIPT, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...envExtra },
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function makeFixture(root) {
  const originals = new Map();
  const put = (rel, content) => {
    const full = join(root, rel);
    mkdirSync(join(full, ".."), { recursive: true });
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
    writeFileSync(full, buf);
    originals.set(rel, buf);
  };

  // 12 compressible text files across extensions & nested dirs (above MIN_PARALLEL_FILES).
  for (let i = 0; i < 6; i += 1) {
    put(
      `docs/page-${i}/index.html`,
      `<!doctype html><html><body><h1>Page ${i}</h1><p>${"Hyperground ".repeat(200 + i * 37)}</p></body></html>\n`,
    );
  }
  put("docs/_astro/app.js", `export const msg = ${JSON.stringify("hello ".repeat(300))};\n`);
  put("docs/_astro/styles.css", `body { margin: 0; color: #111; } /* ${"x".repeat(400)} */\n`);
  put("docs/llms.txt", `# Hyperground Docs\n${"- /docs/guides/\n".repeat(40)}`);
  put("docs/index.md", `# Index\n\nWelcome to Hyperground.\n`);
  put(".well-known/agent-skills/index.json", JSON.stringify({ skills: ["hgy"] }, null, 2));
  put("site.webmanifest", JSON.stringify({ name: "Hyperground" }));
  put("logo.svg", `<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>`);
  put("sitemap.xml", `<?xml version="1.0"?><urlset></urlset>`);
  put("empty.txt", "");

  // Root server manifests stay raw and lose any stray `.br` sidecar.
  put("_pages.json", JSON.stringify({ pages: { "/": {} } }));
  put("_csp.json", JSON.stringify({ "/": "default-src 'none'" }));
  put("_redirects.json", JSON.stringify({}));
  writeFileSync(join(root, "_pages.json.br"), Buffer.from("stale-manifest-br"));

  // Non-text binary assets, hidden files, `.vite/`, and stale `.gz` files.
  put("favicon.png", Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  writeFileSync(join(root, ".DS_Store"), "mac-junk");
  mkdirSync(join(root, ".vite"), { recursive: true });
  writeFileSync(join(root, ".vite", "manifest.json"), '{"ignored":true}');
  writeFileSync(join(root, "docs", "stale.html.gz"), Buffer.from([0x1f, 0x8b, 0x08]));

  return originals;
}

function listAllFiles(dir, prefix = "") {
  const out = [];
  for (const name of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${name.name}` : name.name;
    if (name.isDirectory()) out.push(...listAllFiles(join(dir, name.name), rel));
    else out.push(rel);
  }
  return out.sort();
}

describe("compress-the-build.ts (W5 parallel Brotli + cache)", () => {
  it("compresses in parallel across workers, enforces --strip-raw and packaging invariants", () => {
    const work = mkdtempSync(join(tmpdir(), "hg-br-test-"));
    try {
      const dist = join(work, "dist");
      const cache = join(work, "cache");
      const statsFile = join(work, "stats.json");
      const originals = makeFixture(dist);

      const out = runCompress([dist, "--strip-raw"], {
        HG_BROTLI_WORKERS: "4",
        HG_BROTLI_CACHE_DIR: cache,
        HG_BROTLI_STATS_FILE: statsFile,
      });
      assert.match(out, /15 files compressed, 0 already fresh, 15 raw copies stripped \(\.br-only\), 1 stale \.gz removed/);

      const stats = JSON.parse(readFileSync(statsFile, "utf8"));
      assert.equal(stats.workers.length, 4, `expected 4 worker threads, got: ${JSON.stringify(stats.workers)}`);
      const uniqueThreads = new Set(stats.workers.map((w) => w.threadId));
      assert.equal(uniqueThreads.size, 4, `expected 4 distinct worker threadIds: ${JSON.stringify(stats.workers)}`);
      for (const w of stats.workers) {
        assert.ok(w.threadId > 0, `expected non-main worker threadId > 0, got ${w.threadId}`);
        assert.ok(w.files > 0, `expected worker ${w.threadId} to process files`);
      }
      assert.equal(
        stats.workers.reduce((sum, w) => sum + w.files, 0),
        15,
      );

      const compressible = [
        "docs/page-0/index.html",
        "docs/page-1/index.html",
        "docs/page-2/index.html",
        "docs/page-3/index.html",
        "docs/page-4/index.html",
        "docs/page-5/index.html",
        "docs/_astro/app.js",
        "docs/_astro/styles.css",
        "docs/llms.txt",
        "docs/index.md",
        ".well-known/agent-skills/index.json",
        "site.webmanifest",
        "logo.svg",
        "sitemap.xml",
        "empty.txt",
      ];
      for (const rel of compressible) {
        assert.equal(existsSync(join(dist, rel)), false, `${rel} raw copy must be stripped`);
        const brPath = join(dist, `${rel}.br`);
        assert.equal(existsSync(brPath), true, `${rel}.br must exist`);
        const decoded = brotliDecompressSync(readFileSync(brPath));
        assert.deepEqual(decoded, originals.get(rel), `${rel}.br must round-trip byte-exact`);
      }

      // Root manifests stay raw, never `.br`.
      for (const m of ["_pages.json", "_csp.json", "_redirects.json"]) {
        assert.equal(existsSync(join(dist, m)), true, `${m} must remain raw`);
        assert.equal(existsSync(join(dist, `${m}.br`)), false, `${m}.br must not exist`);
      }
      // Binary, .vite, and .DS_Store untouched; .gz gone; zero leftover temp files.
      assert.equal(existsSync(join(dist, "favicon.png")), true);
      assert.equal(existsSync(join(dist, "favicon.png.br")), false);
      assert.equal(existsSync(join(dist, ".vite", "manifest.json")), true);
      assert.equal(existsSync(join(dist, ".vite", "manifest.json.br")), false);
      assert.equal(existsSync(join(dist, ".DS_Store")), true);
      assert.equal(existsSync(join(dist, "docs", "stale.html.gz")), false);
      const all = listAllFiles(dist);
      assert.equal(all.some((f) => f.includes(".br-tmp-")), false, `stray temp files: ${all}`);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("reuses content-addressed cache hits and recovers from corrupted or symlinked cache entries", () => {
    const work = mkdtempSync(join(tmpdir(), "hg-br-cache-"));
    try {
      const cache = join(work, "cache");
      const dist1 = join(work, "dist1");
      const dist2 = join(work, "dist2");
      const dist3 = join(work, "dist3");
      makeFixture(dist1);
      const originals2 = makeFixture(dist2);
      const originals3 = makeFixture(dist3);

      // Run 1: cold cache populates all 15 entries.
      const out1 = runCompress([dist1, "--strip-raw"], {
        HG_BROTLI_WORKERS: "4",
        HG_BROTLI_CACHE_DIR: cache,
      });
      assert.match(out1, /15 files compressed, 0 already fresh/);

      // Seed one cached entry with a distinct valid Brotli encoding (quality 1 instead of 11) of
      // the same source so Run 2 proves cached bytes are copied verbatim rather than recompressed.
      const page0Raw = originals2.get("docs/page-0/index.html");
      const page0Digest = createHash("sha256").update(page0Raw).digest("hex");
      const page0Cache = join(cache, "v1-q11-text", page0Digest.slice(0, 2), `${page0Digest}.br`);
      const q11Bytes = readFileSync(page0Cache);
      const q1Bytes = brotliCompressSync(page0Raw, {
        params: { [constants.BROTLI_PARAM_QUALITY]: 1 },
      });
      assert.equal(q1Bytes.equals(q11Bytes), false, "quality-1 encoding must differ from quality-11");
      writeFileSync(page0Cache, q1Bytes);

      // Run 2: warm cache hits all 15 entries on a brand new staging directory (single-worker path too).
      const out2 = runCompress([dist2, "--strip-raw"], {
        HG_BROTLI_WORKERS: "1",
        HG_BROTLI_CACHE_DIR: cache,
      });
      assert.match(out2, /15 files compressed \(15 from cache\), 0 already fresh/);
      assert.deepEqual(
        readFileSync(join(dist2, "docs/page-0/index.html.br")),
        q1Bytes,
        "warm cache hit must copy cached .br bytes unchanged",
      );
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist2, "docs/index.md.br"))),
        originals2.get("docs/index.md"),
      );
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist2, "empty.txt.br"))),
        Buffer.alloc(0),
      );

      // Corrupt one cache file with invalid Brotli, poison another with valid Brotli of DIFFERENT
      // source bytes under the expected digest, and replace a third with a symlink to valid
      // MATCHING Brotli bytes; all three must miss and be safely re-compressed.
      const mdDigest = createHash("sha256").update(originals3.get("docs/index.md")).digest("hex");
      const mdCache = join(cache, "v1-q11-text", mdDigest.slice(0, 2), `${mdDigest}.br`);
      writeFileSync(mdCache, Buffer.from("not-valid-brotli"));

      const llmsDigest = createHash("sha256").update(originals3.get("docs/llms.txt")).digest("hex");
      const llmsCache = join(cache, "v1-q11-text", llmsDigest.slice(0, 2), `${llmsDigest}.br`);
      const wrongValidBrotli = brotliCompressSync(Buffer.from("different source payload\n"));
      writeFileSync(llmsCache, wrongValidBrotli);

      const svgDigest = createHash("sha256").update(originals3.get("logo.svg")).digest("hex");
      const svgCache = join(cache, "v1-q11-text", svgDigest.slice(0, 2), `${svgDigest}.br`);
      const decoy = join(work, "decoy.br");
      const validMatchingSvgBrotli = brotliCompressSync(originals3.get("logo.svg"));
      writeFileSync(decoy, validMatchingSvgBrotli);
      rmSync(svgCache, { force: true });
      symlinkSync(decoy, svgCache);

      const out3 = runCompress([dist3, "--strip-raw"], {
        HG_BROTLI_WORKERS: "4",
        HG_BROTLI_CACHE_DIR: cache,
      });
      assert.match(out3, /15 files compressed \(12 from cache\), 0 already fresh/);
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist3, "docs/index.md.br"))),
        originals3.get("docs/index.md"),
      );
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist3, "docs/llms.txt.br"))),
        originals3.get("docs/llms.txt"),
      );
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist3, "logo.svg.br"))),
        originals3.get("logo.svg"),
      );
      // Both regular bad cache files (invalid Brotli and wrong-content valid Brotli) were repaired.
      assert.deepEqual(brotliDecompressSync(readFileSync(mdCache)), originals3.get("docs/index.md"));
      assert.deepEqual(brotliDecompressSync(readFileSync(llmsCache)), originals3.get("docs/llms.txt"));
      // Symlink target was never overwritten.
      assert.deepEqual(readFileSync(decoy), validMatchingSvgBrotli);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("honors --no-cache, freshness mtimes, and read-only cache dir graceful fallback", () => {
    const work = mkdtempSync(join(tmpdir(), "hg-br-opts-"));
    const roCache = join(work, "ro-cache");
    try {
      const dist = join(work, "dist");
      const originals = makeFixture(dist);

      // --no-cache skips creating cacheDir altogether; symlinks inside dist are ignored untouched.
      const outside = join(work, "outside.html");
      writeFileSync(outside, "<p>outside</p>");
      symlinkSync(outside, join(dist, "linked.html"));
      const unusedCache = join(work, "should-not-exist");
      const outNoCache = runCompress([dist, "--no-cache"], {
        HG_BROTLI_WORKERS: "2",
        HG_BROTLI_CACHE_DIR: unusedCache,
      });
      assert.match(outNoCache, /15 files compressed, 0 already fresh \(\.br only, no \.gz\)/);
      assert.equal(existsSync(unusedCache), false);
      assert.equal(existsSync(join(dist, "linked.html.br")), false);
      assert.equal(readFileSync(outside, "utf8"), "<p>outside</p>");

      // Re-run with fresh `.br` mtimes + --strip-raw keeps valid fresh sidecars, while rejecting
      // newer-mtime corrupted or wrong-content sidecars and re-compressing them before stripping.
      const future = new Date(Date.now() + 60_000);
      utimesSync(join(dist, "docs/index.md.br"), future, future);
      writeFileSync(
        join(dist, "docs/llms.txt.br"),
        brotliCompressSync(Buffer.from("wrong-sidecar-bytes")),
      );
      utimesSync(join(dist, "docs/llms.txt.br"), future, future);
      writeFileSync(join(dist, "logo.svg.br"), Buffer.from("corrupt-sidecar"));
      utimesSync(join(dist, "logo.svg.br"), future, future);
      const outFresh = runCompress([dist, "--strip-raw", "--no-cache"], {
        HG_BROTLI_WORKERS: "2",
      });
      assert.match(outFresh, /2 files compressed, 13 already fresh, 15 raw copies stripped/);
      assert.equal(existsSync(join(dist, "docs/index.md")), false);
      assert.equal(existsSync(join(dist, "docs/index.md.br")), true);
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist, "docs/llms.txt.br"))),
        originals.get("docs/llms.txt"),
      );
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist, "logo.svg.br"))),
        originals.get("logo.svg"),
      );
      assert.equal(readFileSync(outside, "utf8"), "<p>outside</p>");

      // Read-only cache dir never breaks compression.
      const distRo = join(work, "dist-ro");
      makeFixture(distRo);
      mkdirSync(roCache, { recursive: true });
      chmodSync(roCache, 0o555);
      const outRo = runCompress([distRo, "--strip-raw"], {
        HG_BROTLI_WORKERS: "2",
        HG_BROTLI_CACHE_DIR: roCache,
      });
      assert.match(outRo, /15 files compressed, 0 already fresh, 15 raw copies stripped/);
    } finally {
      if (existsSync(roCache)) chmodSync(roCache, 0o755);
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("compresses optional .well-known/openai-apps-challenge as .br-only without touching other extensionless files", () => {
    const work = mkdtempSync(join(tmpdir(), "hg-br-openai-"));
    try {
      const dist = join(work, "dist");
      mkdirSync(join(dist, ".well-known"), { recursive: true });
      const challenge = Buffer.from("openai-verification-token\n", "utf8");
      const other = Buffer.from("unrelated", "utf8");
      writeFileSync(join(dist, ".well-known", "openai-apps-challenge"), challenge);
      writeFileSync(join(dist, ".well-known", "unrelated"), other);

      const out = runCompress([dist, "--strip-raw", "--no-cache"], {
        HG_BROTLI_WORKERS: "1",
      });
      assert.match(out, /1 files compressed, 0 already fresh, 1 raw copies stripped \(\.br-only\)/);
      assert.equal(existsSync(join(dist, ".well-known", "openai-apps-challenge")), false);
      assert.equal(existsSync(join(dist, ".well-known", "openai-apps-challenge.br")), true);
      assert.deepEqual(
        brotliDecompressSync(readFileSync(join(dist, ".well-known", "openai-apps-challenge.br"))),
        challenge,
      );
      assert.equal(existsSync(join(dist, ".well-known", "unrelated")), true);
      assert.equal(existsSync(join(dist, ".well-known", "unrelated.br")), false);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("compresses optional .well-known/muse-challenge/<64 lowercase hex> as .br-only and skips invalid names", () => {
    const work = mkdtempSync(join(tmpdir(), "hg-br-muse-"));
    try {
      const dist = join(work, "dist");
      const museDir = join(dist, ".well-known", "muse-challenge");
      mkdirSync(museDir, { recursive: true });
      const good = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
      const tooShort = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde";
      const upper = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba987654321A";
      const body = Buffer.from(`muse-challenge=${good}`, "utf8");
      writeFileSync(join(museDir, good), body);
      writeFileSync(join(museDir, tooShort), Buffer.from("short", "utf8"));
      writeFileSync(join(museDir, upper), Buffer.from("upper", "utf8"));

      const out = runCompress([dist, "--strip-raw", "--no-cache"], {
        HG_BROTLI_WORKERS: "1",
      });
      assert.match(out, /1 files compressed, 0 already fresh, 1 raw copies stripped \(\.br-only\)/);
      assert.equal(existsSync(join(museDir, good)), false);
      assert.equal(existsSync(join(museDir, `${good}.br`)), true);
      assert.deepEqual(brotliDecompressSync(readFileSync(join(museDir, `${good}.br`))), body);
      assert.equal(existsSync(join(museDir, tooShort)), true);
      assert.equal(existsSync(join(museDir, `${tooShort}.br`)), false);
      assert.equal(existsSync(join(museDir, upper)), true);
      assert.equal(existsSync(join(museDir, `${upper}.br`)), false);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });

  it("refuses unknown flags and invalid HG_BROTLI_WORKERS fail-closed", () => {
    const work = mkdtempSync(join(tmpdir(), "hg-br-bad-"));
    try {
      assert.throws(() => runCompress([work, "--bogus-flag"]), /unknown flag/);
      assert.throws(
        () => runCompress([work], { HG_BROTLI_WORKERS: "0" }),
        /invalid HG_BROTLI_WORKERS/,
      );
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});
