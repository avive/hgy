// WHAT A SCREEN GETS FROM THE SHELL (design doc 22 §6, §7): a screen file
// under `src/screens/` reads its data with `useApi`, names its copy line with
// `useAgentLine`, and draws its commands and its numbered list with `Cmd` and
// `Item`, so the key handler in `app.tsx` finds them:
// - a `Cmd` carries `data-bbs-key`, which its letter clicks;
// - an `Item` carries `data-bbs-item`, which its digit opens (the first nine
//   of the screen's main list).
// Both are real links or buttons, so a click, a tap, Tab and Enter work too.

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { ApiError, RouteRefused } from "./api.ts";
import { hrefOf } from "./routes.ts";

// ---- The shell's context ----

export interface Shell {
  /** Replaces the panel title the screen's definition gave, or restores it. */
  setTitle(title: string | null): void;
  /** Sets the screen's send-your-agent line, or restores the main menu's. */
  setAgentLine(line: string | null): void;
  /** Counts a read in progress, for the spinner after `COMMAND ==> `. */
  reading(delta: 1 | -1): void;
  /** Single-key commands, on until `(Z)` turns them off for the visit. */
  commandsOn: boolean;
  setCommandsOn(on: boolean): void;
  /** The CRT's glow and scanlines, on until `(X)` turns them off. */
  crt: boolean;
  setCrt(on: boolean): void;
  columns: 40 | 80;
  /** When the connection's 60 minutes of Time left started (§5 point 4). */
  dialedAt: number;
  /** Starts a new 60 minutes, as `(R)` on a paused ticker does. */
  redial(): void;
}

export const ShellContext = createContext<Shell | null>(null);

export function useShell(): Shell {
  const shell = useContext(ShellContext);
  if (!shell) throw new Error("useShell: a screen renders only inside the shell");
  return shell;
}

/** The screen's panel title once its data says more than its definition. */
export function useTitle(title: string | null): void {
  const { setTitle } = useShell();
  useEffect(() => {
    setTitle(title);
    return () => setTitle(null);
  }, [title, setTitle]);
}

/** The screen's send-your-agent line (§6.5), built with `agentLines` from
 *  checked identifiers only. Null keeps the main menu's line. */
export function useAgentLine(line: string | null): void {
  const { setAgentLine } = useShell();
  useEffect(() => {
    setAgentLine(line);
    return () => setAgentLine(null);
  }, [line, setAgentLine]);
}

// ---- Reading data ----

export type Loaded<T> = { state: "loading" } | { state: "ok"; data: T } | { state: "error"; error: ApiError };

const asApiError = (error: unknown) => (error instanceof ApiError ? error : new ApiError("INTERNAL_ERROR", null));

/** Reads through `api.ts` when the screen opens or `deps` change, and again
 *  on `retry` (the `(R) Retry` of a failed read). Nothing reads on its own:
 *  no prefetch, no polling (§5 point 2). */
export function useApi<T>(load: () => Promise<T>, deps: readonly unknown[]): Loaded<T> & { retry: () => void } {
  const { reading } = useShell();
  const [attempt, setAttempt] = useState(0);
  const [loaded, setLoaded] = useState<Loaded<T>>({ state: "loading" });
  useEffect(() => {
    let live = true;
    setLoaded({ state: "loading" });
    reading(1);
    load()
      .then(
        (data) => live && setLoaded({ state: "ok", data }),
        (error: unknown) => live && setLoaded({ state: "error", error: asApiError(error) }),
      )
      .finally(() => reading(-1));
    return () => {
      live = false;
    };
    // `load` is a fresh closure every render; `deps` say when it changes.
  }, [...deps, attempt, reading]);
  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  return { ...loaded, retry };
}

// ---- Drawing ----

/** A key in parentheses, the parentheses hidden from screen readers. */
function KeyMark({ k }: { k: string }) {
  return (
    <span className="bbs-key">
      <span aria-hidden="true">(</span>
      {k}
      <span aria-hidden="true">)</span>
    </span>
  );
}

/** A command: `(C) COMMUNITIES`, or `(O)RDER` when `word` starts with the
 *  key. A link with `href`, a button with `onRun`. Its letter clicks it. */
export function Cmd({
  k,
  label,
  word,
  href,
  newTab,
  onRun,
  className,
}: {
  k: string;
  label?: string;
  word?: string;
  href?: string;
  newTab?: boolean;
  onRun?: () => void;
  className?: string;
}) {
  const key = k.toUpperCase();
  const text =
    word && word.toUpperCase().startsWith(key) ? (
      <>
        <KeyMark k={key} />
        {word.slice(1)}
      </>
    ) : (
      <>
        <KeyMark k={key} /> <span className="bbs-cmd-label">{label}</span>
      </>
    );
  const props = { className: `bbs-cmd${className ? ` ${className}` : ""}`, "aria-keyshortcuts": key, "data-bbs-key": k.toLowerCase() };
  if (href !== undefined) {
    return (
      <a href={href} {...props} {...(newTab ? { target: "_blank", rel: "noopener" } : {})}>
        {text}
      </a>
    );
  }
  return (
    <button type="button" {...props} onClick={onRun}>
      {text}
    </button>
  );
}

/** One item of the screen's main list, standing on two rows. The first nine
 *  carry their digit, which opens them (§7). */
export function Item({ n, href, children }: { n: number; href: string; children: ReactNode }) {
  const numbered = n >= 1 && n <= 9;
  return (
    <a href={href} className="bbs-item" data-bbs-item={numbered ? n : undefined} aria-keyshortcuts={numbered ? String(n) : undefined}>
      {numbered ? <KeyMark k={String(n)} /> : <span className="bbs-key" aria-hidden="true">{"   "}</span>} {children}
    </a>
  );
}

/** A heading inside a screen, in the demo's gold. */
export function Heading({ children }: { children: ReactNode }) {
  return <h2 className="bbs-heading">{children}</h2>;
}

/** The demo's ruled line, drawn in CSS. */
export function Rule() {
  return <div className="bbs-rule" aria-hidden="true" />;
}

/** `BAD COMMAND OR FILE NAME`, for an address that fails its grammar (§8). */
export function BadCommand() {
  return (
    <div className="bbs-message">
      <p>BAD COMMAND OR FILE NAME</p>
      <p>
        <Cmd k="H" label="Main menu" href={hrefOf({ name: "main" })} />
      </p>
    </div>
  );
}

/** A failed read, as §12 shows it: `FILE NOT FOUND` for a `404`, else
 *  `ERROR READING FROM DEVICE` with the code from the closed set (never the
 *  server's text), and `(R) Retry`. */
export function ScreenError({ error, retry }: { error: ApiError; retry: () => void }) {
  if (error instanceof RouteRefused) return <BadCommand />;
  if (error.status === 404) {
    return (
      <div className="bbs-message">
        <p>FILE NOT FOUND</p>
        <p>
          <Cmd k="H" label="Main menu" href={hrefOf({ name: "main" })} />
        </p>
      </div>
    );
  }
  return (
    <div className="bbs-message">
      <p>{error.stopped ? "LINE BUSY" : "ERROR READING FROM DEVICE"}</p>
      <p>CODE: {error.code}</p>
      <p>
        <Cmd k="R" label="Retry" onRun={retry} />
      </p>
    </div>
  );
}
