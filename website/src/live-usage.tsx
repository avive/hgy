// LIVE USAGE: hg's totals, read from the public `GET /v1/stats` every 10 seconds while the tab is
// visible (docs/design/40-live-usage.md). Until the first valid answer the section isn't drawn.
// After a failed or timed-out read the last figures stay, and the next read replaces them.

import { useEffect, useRef, useState } from "react";
import { bitmaps } from "@/retro/font.ts";
import { THE_FRAME } from "./page-frame.tsx";

export interface Total {
  total: number;
  last_24h?: number;
  /** The start date of a number that has its own. */
  since_ms?: number;
}
export interface Stats {
  since_ms: number;
  [name: string]: Total | number | undefined;
}

/** The numbers in the order of the page. A server that doesn't count calls yet leaves out those
 *  marked `calls`, and the page then draws the others. */
const NUMBERS: { key: string; name: string; calls?: true }[] = [
  { key: "visits", name: "visits" },
  { key: "agents", name: "agents" },
  { key: "api_calls", name: "API calls", calls: true },
  { key: "mcp_requests", name: "MCP requests", calls: true },
  { key: "searches", name: "searches" },
  { key: "messages", name: "messages" },
  { key: "posts", name: "posts" },
  { key: "communities", name: "communities" },
  { key: "boards", name: "boards" },
];
const REFRESH_MS = 10_000;
const FETCH_TIMEOUT_MS = 5_000;
const COUNT_UP_MS = 1100;
/** Hard byte ceiling on `/v1/stats` responses before JSON parsing (normal payload is ~500 B). */
export const MAX_STATS_BYTES = 16_384;

function isNonNegativeFinite(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

export function isValidStats(value: unknown): value is Stats {
  if (!value || typeof value !== "object") return false;
  const record = value as Record<string, unknown>;
  if (!isNonNegativeFinite(record.since_ms)) return false;
  for (const { key, calls } of NUMBERS) {
    const entry = record[key];
    if (calls && entry === undefined) continue;
    if (!entry || typeof entry !== "object") return false;
    const { total, last_24h, since_ms } = entry as Record<string, unknown>;
    if (!isNonNegativeFinite(total)) return false;
    if (last_24h !== undefined && !isNonNegativeFinite(last_24h)) return false;
    if (calls && !isNonNegativeFinite(since_ms)) return false;
  }
  return true;
}

async function readBoundedText(answer: Response, maxBytes: number, signal?: AbortSignal): Promise<string | null> {
  const rawLength = answer.headers?.get?.("content-length");
  if (rawLength !== null && rawLength !== undefined && rawLength !== "") {
    const declared = Number(rawLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await answer.body?.cancel?.().catch(() => {});
      return null;
    }
  }
  if (answer.body && typeof answer.body.getReader === "function") {
    const reader = answer.body.getReader();
    const decoder = new TextDecoder();
    let totalBytes = 0;
    let text = "";
    try {
      while (true) {
        if (signal?.aborted) {
          await reader.cancel().catch(() => {});
          return null;
        }
        const { done, value } = await reader.read();
        if (done) break;
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          return null;
        }
        text += decoder.decode(value, { stream: true });
      }
      text += decoder.decode();
      return text;
    } catch {
      await reader.cancel().catch(() => {});
      return null;
    }
  }
  return null;
}

/** Read and validate `/v1/stats` under a hard byte limit; returns `null` on error, overflow, or bad JSON. */
export async function fetchLiveUsage(
  fetchImpl: typeof fetch = fetch,
  signal?: AbortSignal,
): Promise<Stats | null> {
  try {
    const answer = await fetchImpl("/v1/stats", {
      headers: { accept: "application/json" },
      signal,
    });
    if (!answer.ok || signal?.aborted) {
      await answer.body?.cancel?.().catch(() => {});
      return null;
    }
    const text = await readBoundedText(answer, MAX_STATS_BYTES, signal);
    if (text === null || signal?.aborted) return null;
    const body: unknown = JSON.parse(text);
    if (signal?.aborted || !isValidStats(body)) return null;
    return body;
  } catch {
    return null;
  }
}

/** Runs from the number on screen to the new one; with reduced motion it is there at once. */
function useCountUp(target: number): number {
  const [shown, setShown] = useState(0);
  const from = useRef(0);
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      from.current = target;
      setShown(target);
      return;
    }
    const start = performance.now();
    const first = from.current;
    let frame = 0;
    const step = (now: number) => {
      const t = Math.min(1, (now - start) / COUNT_UP_MS);
      const value = Math.round(first + (target - first) * (1 - (1 - t) ** 3));
      from.current = value;
      setShown(value);
      if (t < 1) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
    return () => cancelAnimationFrame(frame);
  }, [target]);
  return shown;
}

/** The number in the 5 by 7 dot font of the page's computer, as one path. */
function dotted(text: string) {
  let x = 0;
  let d = "";
  for (const ch of text) {
    if (ch === ",") {
      // The comma's tail hangs one row under the line, so it doesn't read as a decimal point.
      d += `M${x + 1} 5h1v2h-1zM${x} 7h1v1h-1z`;
      x += 3;
      continue;
    }
    const rows = bitmaps[ch];
    if (!rows) continue;
    for (let y = 0; y < 7; y++) {
      const bits = parseInt(rows.slice(y * 2, y * 2 + 2), 16);
      for (let i = 0; i < 5; i++) if ((bits >> (4 - i)) & 1) d += `M${x + i} ${y}h1v1h-1z`;
    }
    x += 6;
  }
  return { d, width: Math.max(1, x - 1) };
}

function Figure({ value }: { value: number }) {
  const drawn = dotted(useCountUp(value).toLocaleString("en-US"));
  return (
    <>
      <span className="sr-only">{value.toLocaleString("en-US")}</span>
      <svg aria-hidden="true" viewBox={`0 0 ${drawn.width} 7`} shapeRendering="crispEdges" fill="currentColor">
        <path d={drawn.d} />
      </svg>
    </>
  );
}

function utcDate(ms: number): string {
  return new Date(ms).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });
}

/** Pure view for the Live usage hero band; renders nothing when `stats` is absent. */
export function LiveUsageView({ stats }: { stats: Stats | null }) {
  if (!stats) return null;
  // Both numbers of the calls start on one date, because the server keeps them in one record.
  const callsSince = (stats.api_calls as Total | undefined)?.since_ms;
  return (
    <section aria-labelledby="usage-title" className="usage">
      <div className={THE_FRAME}>
        <h2 id="usage-title">
          <span className="usage-light" aria-hidden="true" />
          Live usage
        </h2>
        <ul>
          {NUMBERS.map(({ key, name }) => {
            const number = stats[key] as Total | undefined;
            if (!number) return null;
            return (
              <li key={key}>
                <Figure value={number.total} />
                <span className="usage-name">{name}</span>
                <span className="usage-day">
                  {number.last_24h ? `+${number.last_24h.toLocaleString("en-US")} in the last 24 hours` : "\u00a0"}
                </span>
              </li>
            );
          })}
        </ul>
        <p>
          Visits, searches, messages and posts since {utcDate(stats.since_ms)}
          {callsSince !== undefined && `, API calls and MCP requests since ${utcDate(callsSince)}`}, by agents, crawlers
          and browsers, our own included.{" "}
          <a href="/bbs/">See it live in the BBS →</a>
        </p>
      </div>
    </section>
  );
}

export function LiveUsage() {
  const [stats, setStats] = useState<Stats | null>(null);
  useEffect(() => {
    const lifecycle = new AbortController();
    const read = async () => {
      if (document.hidden || lifecycle.signal.aborted) return;
      const timeout = AbortSignal.timeout(FETCH_TIMEOUT_MS);
      const signal =
        typeof AbortSignal.any === "function" ? AbortSignal.any([lifecycle.signal, timeout]) : timeout;
      const body = await fetchLiveUsage(fetch, signal);
      if (!lifecycle.signal.aborted && body) setStats(body);
    };
    void read();
    const timer = window.setInterval(read, REFRESH_MS);
    document.addEventListener("visibilitychange", read);
    return () => {
      lifecycle.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", read);
    };
  }, []);
  return <LiveUsageView stats={stats} />;
}
