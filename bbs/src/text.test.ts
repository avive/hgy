// `cleanText` (design doc 22 §3 point 2; §13 tests 8-11 and 29).

import assert from "node:assert/strict";
import { test } from "node:test";
import { FIELD_CAP_BYTES, cleanText } from "./text.ts";

const ESC = "\x1b";
const utf8 = (text: string) => new TextEncoder().encode(text).length;

test("8: cleanText removes CSI, OSC, a lone ESC and U+009B sequences", () => {
  assert.equal(cleanText(`${ESC}[31;1mred${ESC}[0m`), "red");
  assert.equal(cleanText(`${ESC}]8;;https://evil.example${ESC}\\link${ESC}]8;;${ESC}\\`), "link");
  assert.equal(cleanText(`${ESC}]0;window title\x07after`), "after");
  assert.equal(cleanText(`a${ESC}b`), "a", "a lone ESC takes the byte after it as its final byte");
  assert.equal(cleanText(`end${ESC}`), "end");
  assert.equal(cleanText("\x9b2Jclear\x9b1;31mred"), "clearred");
  assert.equal(cleanText(`${ESC}(Bcharset`), "charset");
});

test("29: cleanText leaves no printable fragment of a CSI or OSC sequence", () => {
  // A CSI cut off before its final byte, and one with intermediate bytes.
  assert.equal(cleanText(`ok${ESC}[38;2;255;0`), "ok");
  assert.equal(cleanText(`${ESC}[1 qcursor`), "cursor");
  // An OSC with no terminator runs to the end of its line, not into the next.
  assert.equal(cleanText(`${ESC}]52;c;ZXZpbA==\nnext line`), "\nnext line");
  // Device control and the other string sequences, through ST.
  assert.equal(cleanText(`${ESC}Pq#0;2;0;0;0${ESC}\\shown`), "shown");
  for (const hostile of [`${ESC}[2J`, `${ESC}]8;;x${ESC}\\`, "\x9b31m", `${ESC}[?25l`]) {
    assert.equal(cleanText(`[${hostile}]`), "[]", JSON.stringify(hostile));
  }
});

test("9: cleanText removes bidirectional overrides, embeddings, isolates and marks", () => {
  const controls = ["\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f"];
  assert.equal(cleanText(`a${controls.join("")}b`), "ab");
  assert.equal(cleanText("\u202egnp.exe\u202c"), "gnp.exe");
});

test("29: cleanText removes U+061C, the Arabic letter mark", () => {
  assert.equal(cleanText("abc\u061cdef"), "abcdef");
});

test("10: cleanText keeps \\n and turns \\t into two spaces", () => {
  assert.equal(cleanText("line one\nline two"), "line one\nline two");
  assert.equal(cleanText("a\tb"), "a  b");
  assert.equal(cleanText("a\r\nb\x00c\x7fd\x85e"), "a\nbcde", "the other C0 and C1 controls go");
});

test("11: cleanText caps a field at 64 KiB on a character boundary", () => {
  const short = "x".repeat(FIELD_CAP_BYTES);
  assert.equal(cleanText(short), short, "exactly 64 KiB stays whole");
  for (const unit of ["x", "\u00e9", "\u20ac", "\ud83d\ude80"]) {
    const long = unit.repeat(FIELD_CAP_BYTES + 1);
    const capped = cleanText(long);
    assert.ok(utf8(capped) <= FIELD_CAP_BYTES, `${unit}: ${utf8(capped)} bytes`);
    assert.ok(capped.endsWith("\u2026"), unit);
    const body = capped.slice(0, -1);
    assert.equal(body, unit.repeat(body.length / unit.length), `${unit}: cut between characters`);
    assert.ok(FIELD_CAP_BYTES - utf8(capped) < utf8(unit), `${unit}: no room wasted`);
  }
});

test("cleanText shows anything that isn't a string as nothing", () => {
  for (const value of [undefined, null, 42, { toString: () => "<b>" }]) assert.equal(cleanText(value), "");
});
