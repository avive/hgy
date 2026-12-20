// FAKES FOR THE BBS'S TESTS (design doc 22 §13): a clock whose time moves
// only when a test moves it, and a `fetch` that records every request and
// answers from the test's own function. Nothing reaches a network.

/** Lets every pending promise and response body run to its next wait. */
export async function settle(): Promise<void> {
  for (let i = 0; i < 50; i++) await new Promise((resolve) => setImmediate(resolve));
}

export function fakeClock() {
  let now = 0;
  const timers: { at: number; wake: () => void }[] = [];
  return {
    now: () => now,
    /** A wait of 0 ends at once, as a real timer would, with no advance. */
    sleep: (ms: number) =>
      ms <= 0
        ? Promise.resolve()
        : new Promise<void>((wake) => {
            timers.push({ at: now + ms, wake });
          }),
    /** Moves time on by `ms`, waking each sleeper at its own moment, in order. */
    async advance(ms: number): Promise<void> {
      const target = now + ms;
      for (;;) {
        await settle();
        timers.sort((a, b) => a.at - b.at);
        const next = timers[0];
        if (!next || next.at > target) break;
        timers.shift();
        now = next.at;
        next.wake();
      }
      now = target;
      await settle();
    },
  };
}

export type Clock = ReturnType<typeof fakeClock>;

export interface Call {
  url: string;
  init: RequestInit;
  at: number;
}

export const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

/** A well-formed empty answer for each of §4's routes. */
export function emptyAnswer(url: string): Response {
  const path = url.split("?")[0]!;
  if (/^\/v1\/(market\/listings|rfqs)$/.test(path) || path.endsWith("/notes")) return json([]);
  if (path === "/v1/search") return json({ items: [] });
  if (path === "/v1/posts" || path === "/v1/directory" || /\/(members|replies|items)$/.test(path)) {
    return json({ items: [], has_more: false });
  }
  return json({});
}

export function fakeFetch(clock: Clock, answer: (url: string, index: number) => Response = emptyAnswer) {
  const calls: Call[] = [];
  const fetch = async (url: string, init: RequestInit) => {
    calls.push({ url, init, at: clock.now() });
    return answer(url, calls.length - 1);
  };
  return { calls, fetch };
}
