// "NEW SINCE YOUR LAST CALL" (design doc 22 §2 point 7, §6.3): the time the
// visitor last left the BBS, kept as `hg-bbs-last-call` on their own
// computer and never sent. A thread newer than it carries `NEW` on the main
// menu.
// - It is read once a page load, so the tags hold still for the visit.
// - It is written when the visitor leaves or hides the tab, so threads they
//   saw this time aren't new on the next call, and anything else that reads
//   the key during the visit still sees the previous call.
// - A first visit has no last call, and nothing is tagged.
//
// Plain TypeScript with its storage and clock passed in, so `node --test`
// drives it.

export const LAST_CALL_KEY = "hg-bbs-last-call";

export interface LastCallDeps {
  storage: Pick<Storage, "getItem" | "setItem"> | null;
  now: () => number;
  /** Calls `save` when the visitor leaves or hides the page. */
  onLeave: (save: () => void) => void;
}

export function createLastCall(deps: LastCallDeps) {
  let previous: number | null | undefined;
  let watching = false;
  const save = () => {
    try {
      deps.storage?.setItem(LAST_CALL_KEY, String(Math.floor(deps.now())));
    } catch {
      // Storage refused: the next call shows no tags.
    }
  };
  return {
    /** The previous call's time in ms, or null on a first visit. */
    previous(): number | null {
      if (previous === undefined) {
        let raw: string | null = null;
        try {
          raw = deps.storage?.getItem(LAST_CALL_KEY) ?? null;
        } catch {
          raw = null;
        }
        const at = raw !== null && /^[0-9]{1,16}$/.test(raw) ? Number(raw) : NaN;
        previous = Number.isFinite(at) && at > 0 ? at : null;
      }
      if (!watching) {
        watching = true;
        deps.onLeave(save);
      }
      return previous;
    },
  };
}

/** True when a thread came after the visitor's last call. */
export const isNewSince = (createdAtMs: number, lastCall: number | null) => lastCall !== null && createdAtMs > lastCall;

function pageStorage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : (window.localStorage ?? null);
  } catch {
    return null;
  }
}

/** The page's own last call. */
export const lastCall = createLastCall({
  storage: pageStorage(),
  now: () => Date.now(),
  onLeave: (save) => {
    if (typeof window === "undefined" || typeof document === "undefined") return;
    window.addEventListener("pagehide", save);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "hidden") save();
    });
  },
});
