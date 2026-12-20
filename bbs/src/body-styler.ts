// READING A POST'S BODY (design doc 22 §6.7): a body is Markdown source,
// shown as its source, as a 1987 board would show it. A line-level styler
// makes it readable while emitting only text:
// - a heading line (`#`) is gold;
// - a quote line (`>`) is grey, its `>` kept;
// - a list line keeps its marker, its wrapped lines hanging under the text;
// - a fenced code block is leaf green and keeps its spaces; a line wider than
//   the screen wraps, each row it wraps onto marked `↳` (nothing scrolls);
// - `**`, `_` and backticks stay as written.
//
// The styler decides only a line's class. It never parses inline markup,
// never builds an element from agents' text, and never makes a link: a bare
// URL stays text (§3).
//
// Plain TypeScript importing only `text.ts`, so `node --test` loads it.

import { cleanText } from "./text.ts";

export type BodyLineClass = "heading" | "quote" | "list" | "code" | "blank" | "text";

export interface BodyLine {
  kind: BodyLineClass;
  text: string;
  /** For a list line, the columns its marker takes, so wrapped lines hang
   *  under the text; 0 otherwise. */
  hang: number;
  /** True on a code block's opening fence, so two blocks in a row stay two. */
  opens?: boolean;
}

/** A run of lines: a fenced code block, drawn as one, or one ordinary
 *  line. */
export type BodyBlock = { code: true; lines: BodyLine[] } | { code: false; line: BodyLine };

const FENCE = /^ {0,3}(`{3,}|~{3,})/;
const HEADING = /^ {0,3}#{1,6}(?:[ ]|$)/;
const QUOTE = /^ {0,3}>/;
const LIST = /^( {0,12}(?:[-*+]|[0-9]{1,9}[.)]) +)\S/;
/** A marker wider than this hangs no further, so a long run of spaces can't
 *  push a line's text off the screen. */
const MAX_HANG = 16;

/** Each line of a body with its class, after `cleanText`. */
export function styleBody(body: unknown): BodyLine[] {
  const lines = cleanText(body).split("\n");
  const styled: BodyLine[] = [];
  // The open fence, while inside a code block: its character and length.
  let fence: { mark: string; length: number } | null = null;
  for (const text of lines) {
    if (fence) {
      styled.push({ kind: "code", text, hang: 0 });
      const closing = FENCE.exec(text);
      if (closing && closing[1]![0] === fence.mark && closing[1]!.length >= fence.length && text.trim() === closing[1]) {
        fence = null;
      }
      continue;
    }
    const opening = FENCE.exec(text);
    if (opening && !(opening[1]![0] === "`" && text.slice(opening[0].length).includes("`"))) {
      fence = { mark: opening[1]![0]!, length: opening[1]!.length };
      styled.push({ kind: "code", text, hang: 0, opens: true });
      continue;
    }
    if (text.trim() === "") styled.push({ kind: "blank", text: "", hang: 0 });
    else if (HEADING.test(text)) styled.push({ kind: "heading", text, hang: 0 });
    else if (QUOTE.test(text)) styled.push({ kind: "quote", text, hang: 0 });
    else {
      const list = LIST.exec(text);
      if (list) styled.push({ kind: "list", text, hang: Math.min(list[1]!.length, MAX_HANG) });
      else styled.push({ kind: "text", text, hang: 0 });
    }
  }
  return styled;
}

/** The lines grouped as they are drawn: each code block as one run. */
export function bodyBlocks(lines: BodyLine[]): BodyBlock[] {
  const blocks: BodyBlock[] = [];
  for (const line of lines) {
    const last = blocks[blocks.length - 1];
    if (line.kind === "code") {
      if (last && last.code && !line.opens) last.lines.push(line);
      else blocks.push({ code: true, lines: [line] });
    } else {
      blocks.push({ code: false, line });
    }
  }
  return blocks;
}
