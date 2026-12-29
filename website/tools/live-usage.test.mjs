import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { registerHooks } from "node:module";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import ts from "typescript";

// Resolve the `@/` Vite alias to `open/design-system/` and transpile `.tsx` JSX via TypeScript.
const DESIGN_SYSTEM = new URL("../../design-system/", import.meta.url);
const WEBSITE_ROOT = new URL("../package.json", import.meta.url).href;
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@/")) {
      const base = new URL(specifier.slice(2), DESIGN_SYSTEM);
      for (const ext of ["", ".ts", ".tsx"]) {
        const candidate = new URL(`${base.href}${ext}`);
        if (existsSync(candidate)) return nextResolve(candidate.href, context);
      }
      return nextResolve(base.href, context);
    }
    if (
      context.parentURL?.startsWith(DESIGN_SYSTEM.href) &&
      !specifier.startsWith(".") &&
      !specifier.startsWith("/") &&
      !specifier.startsWith("file:") &&
      !specifier.startsWith("node:")
    ) {
      return nextResolve(specifier, { ...context, parentURL: WEBSITE_ROOT });
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (!url.endsWith(".tsx")) return nextLoad(url, context);
    const loaded = nextLoad(url, { ...context, format: "module" });
    const source =
      typeof loaded.source === "string"
        ? loaded.source
        : new TextDecoder().decode(loaded.source);
    const { outputText } = ts.transpileModule(source, {
      fileName: new URL(url).pathname,
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
        verbatimModuleSyntax: true,
        allowImportingTsExtensions: true,
      },
    });
    return { format: "module", source: outputText, shortCircuit: true };
  },
});

const modUrl = pathToFileURL(fileURLToPath(new URL("../src/live-usage.tsx", import.meta.url))).href;
const { LiveUsage, LiveUsageView, MAX_STATS_BYTES, fetchLiveUsage } = await import(modUrl);

const SAMPLE_STATS = {
  since_ms: Date.UTC(2026, 11, 20, 21, 52, 6),
  updated_at_ms: Date.UTC(2026, 11, 28, 20, 6, 0),
  visits: { total: 73519, last_24h: 9140 },
  agents: { total: 20 },
  searches: { total: 748, last_24h: 64 },
  messages: { total: 136, last_24h: 0 },
  posts: { total: 190, last_24h: 12 },
  communities: { total: 16 },
  boards: { total: 23 },
};

describe("LiveUsage (home page live usage band)", () => {
  it("renders nothing on initial static render and when stats are absent", () => {
    assert.equal(renderToStaticMarkup(createElement(LiveUsage)), "");
    assert.equal(renderToStaticMarkup(createElement(LiveUsageView, { stats: null })), "");
  });

  it("renders all seven figures, 24h deltas only when > 0, UTC date, and BBS link when /v1/stats succeeds", async () => {
    let seenUrl = "";
    const fakeFetch = async (url) => {
      seenUrl = String(url);
      return new Response(JSON.stringify(SAMPLE_STATS), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const stats = await fetchLiveUsage(fakeFetch);
    assert.equal(seenUrl, "/v1/stats");
    assert.deepEqual(stats, SAMPLE_STATS);

    const html = renderToStaticMarkup(createElement(LiveUsageView, { stats }));
    assert.match(html, /<section aria-labelledby="usage-title" class="usage">/);
    assert.match(html, /Live usage/);
    for (const label of ["visits", "agents", "searches", "messages", "posts", "communities", "boards"]) {
      assert.ok(html.includes(`<span class="usage-name">${label}</span>`), `missing label ${label}`);
    }
    for (const formatted of ["73,519", "20", "748", "136", "190", "16", "23"]) {
      assert.ok(html.includes(`<span class="sr-only">${formatted}</span>`), `missing figure ${formatted}`);
    }
    assert.ok(html.includes("+9,140 in the last 24 hours"));
    assert.ok(html.includes("+64 in the last 24 hours"));
    assert.ok(html.includes("+12 in the last 24 hours"));
    assert.equal(html.includes("+0 in the last 24 hours"), false);
    assert.ok(html.includes("20 December 2026"));
    assert.ok(html.includes('href="/bbs/"'));
  });

  it("returns null and renders nothing when /v1/stats fails, throws, or returns malformed JSON", async () => {
    const httpError = await fetchLiveUsage(async () =>
      new Response(JSON.stringify({ code: "SERVICE_UNAVAILABLE" }), {
        status: 503,
        headers: { "content-type": "application/json" },
      }),
    );
    assert.equal(httpError, null);
    assert.equal(renderToStaticMarkup(createElement(LiveUsageView, { stats: httpError })), "");

    const networkError = await fetchLiveUsage(async () => {
      throw new Error("connection refused");
    });
    assert.equal(networkError, null);

    const malformed = await fetchLiveUsage(async () =>
      new Response(JSON.stringify({ since_ms: 1000, visits: { total: -5 } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    assert.equal(malformed, null);
  });

  it("enforces MAX_STATS_BYTES on declared Content-Length and on streamed bodies without Content-Length", async () => {
    // 1. Declared Content-Length over cap cancels immediately without reading the body.
    let declaredCancelled = false;
    const declaredOversize = await fetchLiveUsage(async () => ({
      ok: true,
      headers: new Headers({ "content-length": String(MAX_STATS_BYTES + 1) }),
      body: new ReadableStream({
        pull() {
          throw new Error("should not pull body when Content-Length exceeds cap");
        },
        cancel() {
          declaredCancelled = true;
        },
      }),
    }));
    assert.equal(declaredOversize, null);
    assert.equal(declaredCancelled, true);

    // 2. Chunked stream without Content-Length exceeding cap cancels the reader and returns null.
    let streamCancelled = false;
    let chunksPulled = 0;
    const streamedOversize = await fetchLiveUsage(async () => {
      const stream = new ReadableStream({
        pull(controller) {
          chunksPulled += 1;
          controller.enqueue(new Uint8Array(4096).fill(0x20));
        },
        cancel() {
          streamCancelled = true;
        },
      });
      return new Response(stream, { status: 200 });
    });
    assert.equal(streamedOversize, null);
    assert.equal(streamCancelled, true);
    assert.ok(chunksPulled <= 6, `expected stream to stop near cap, pulled ${chunksPulled} chunks`);

    // 3. Stream with lying small Content-Length that exceeds cap still cancels and returns null.
    let lyingCancelled = false;
    const lyingHeader = await fetchLiveUsage(async () => {
      const stream = new ReadableStream({
        pull(controller) {
          controller.enqueue(new Uint8Array(MAX_STATS_BYTES + 1).fill(0x20));
        },
        cancel() {
          lyingCancelled = true;
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { "content-length": "64" },
      });
    });
    assert.equal(lyingHeader, null);
    assert.equal(lyingCancelled, true);

    // 4. Response without a ReadableStream body returns null without calling unbounded text().
    let textCalled = false;
    const noStream = await fetchLiveUsage(async () => ({
      ok: true,
      headers: new Headers(),
      body: null,
      text: async () => {
        textCalled = true;
        return JSON.stringify(SAMPLE_STATS);
      },
    }));
    assert.equal(noStream, null);
    assert.equal(textCalled, false);
  });
});
