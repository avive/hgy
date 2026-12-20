// WHAT A KEY DOES (design doc 22 §7), decided apart from the page, so the
// shell only carries the action out:
// - commands are letters, `/` and `?`, and the digits open the first nine
//   items of the screen's main list; none of them repeats while held;
// - the screen pager (founder, 20 December 16:37: nothing scrolls) turns on
//   `Space` (unless the focus is on a button on the page, which it presses;
//   on anything clipped off the page, `Space` and `Enter` turn it) and
//   `PageDown` (the next page), `Shift`+`Space` and `PageUp`
//   (the previous), `Home` and `End` (the first and last); they repeat, and
//   they work with single-key commands off, since they are not commands;
// - `↑` `↓` move the highlight on a list or menu, and repeat; on a reading
//   screen they turn the page;
// - `Esc`, `Backspace` and `←` go back;
// - nothing acts with `Ctrl`, `Meta` or `Alt`, nothing in the site header or
//   footer, and in an input only `Esc`;
// - with single-key commands off (`(Z)`), only `Tab`, `Enter`, the arrows,
//   the pager's keys and `Esc` work (WCAG 2.1.4).
// `(N)EXT` and `(P)REV` page a list's data, 20 items at a time: a different
// thing from the screen's pages, and they stay letters.

import type { Turn } from "./pager.ts";

/** Where the focus is: the BBS (its body included), the site's header or
 *  footer, or an input. */
export type Zone = "page" | "header" | "footer" | "input";

export interface KeyInput {
  key: string;
  repeat: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  /** Only `Shift`+`Space` reads it: the previous page. */
  shiftKey?: boolean;
  /** The focus is on a button: `Space` presses it, as on any page. */
  onButton?: boolean;
  /** The focus is on a part of the screen clipped off the page showing:
   *  `Space` and `Enter` turn the page rather than act on what no one sees. */
  offPage?: boolean;
  zone: Zone;
  commandsOn: boolean;
  /** A list or menu moves the highlight; a reading screen turns the page. */
  screenKind: "list" | "reading";
}

export type KeyAction =
  | { kind: "none" }
  | { kind: "back" }
  | { kind: "move"; step: 1 | -1 }
  | { kind: "page"; to: Turn }
  | { kind: "go"; to: "main" | "search" | "help" }
  | { kind: "copy" }
  | { kind: "item"; n: number }
  | { kind: "command"; key: string };

const NONE: KeyAction = { kind: "none" };

const PAGE_KEYS = new Map<string, Turn>([
  ["PageDown", "next"],
  ["PageUp", "prev"],
  ["Home", "first"],
  ["End", "last"],
]);

export function decideKey(input: KeyInput): KeyAction {
  if (input.ctrlKey || input.metaKey || input.altKey) return NONE;
  if (input.zone === "header" || input.zone === "footer") return NONE;
  if (input.key === "Escape") return { kind: "back" };
  if (input.zone === "input") return NONE;
  if (input.offPage && (input.key === " " || input.key === "Enter")) {
    return { kind: "page", to: input.key === " " && input.shiftKey ? "prev" : "next" };
  }
  if (input.key === "ArrowLeft") return { kind: "back" };
  if (input.key === "ArrowUp" || input.key === "ArrowDown") {
    if (input.screenKind === "list") return { kind: "move", step: input.key === "ArrowUp" ? -1 : 1 };
    return { kind: "page", to: input.key === "ArrowUp" ? "prev" : "next" };
  }
  const turn = PAGE_KEYS.get(input.key);
  if (turn) return { kind: "page", to: turn };
  if (input.key === " ") return input.onButton ? NONE : { kind: "page", to: input.shiftKey ? "prev" : "next" };
  if (!input.commandsOn || input.repeat) return NONE;
  if (input.key === "Backspace") return { kind: "back" };
  if (input.key === "/") return { kind: "go", to: "search" };
  if (input.key === "?") return { kind: "go", to: "help" };
  if (/^[1-9]$/.test(input.key)) return { kind: "item", n: Number(input.key) };
  if (/^[a-z]$/i.test(input.key)) {
    const key = input.key.toLowerCase();
    if (key === "h") return { kind: "go", to: "main" };
    if (key === "y") return { kind: "copy" };
    return { kind: "command", key };
  }
  return NONE;
}
