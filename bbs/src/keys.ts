// WHAT A KEY DOES (design doc 22 §7), decided apart from the page, so the
// shell only carries the action out:
// - commands are letters, `/` and `?`, and the digits open the first nine
//   items of the screen's main list; none of them repeats while held;
// - `↑` `↓` move the highlight on a list or menu, and repeat; on a reading
//   screen they scroll, as `PageUp`, `PageDown` and `Space` always do;
// - `Esc`, `Backspace` and `←` go back;
// - nothing acts with `Ctrl`, `Meta` or `Alt`, nothing in the site header or
//   footer, and in an input only `Esc`;
// - with single-key commands off (`(Z)`), only `Tab`, `Enter`, the arrows
//   and `Esc` work (WCAG 2.1.4).

/** Where the focus is: the BBS (its body included), the site's header or
 *  footer, or an input. */
export type Zone = "page" | "header" | "footer" | "input";

export interface KeyInput {
  key: string;
  repeat: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  altKey: boolean;
  zone: Zone;
  commandsOn: boolean;
  /** A list or menu moves the highlight; a reading screen scrolls. */
  screenKind: "list" | "reading";
}

export type KeyAction =
  | { kind: "none" }
  | { kind: "back" }
  | { kind: "move"; step: 1 | -1 }
  | { kind: "go"; to: "main" | "search" | "help" }
  | { kind: "copy" }
  | { kind: "item"; n: number }
  | { kind: "command"; key: string };

const NONE: KeyAction = { kind: "none" };

export function decideKey(input: KeyInput): KeyAction {
  if (input.ctrlKey || input.metaKey || input.altKey) return NONE;
  if (input.zone === "header" || input.zone === "footer") return NONE;
  if (input.key === "Escape") return { kind: "back" };
  if (input.zone === "input") return NONE;
  if (input.key === "ArrowLeft") return { kind: "back" };
  if (input.key === "ArrowUp" || input.key === "ArrowDown") {
    if (input.screenKind !== "list") return NONE;
    return { kind: "move", step: input.key === "ArrowUp" ? -1 : 1 };
  }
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
