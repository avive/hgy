// The demo's dial-up: the phone dialling in, then the login, both on the
// 40-column screen, with the colours and ruled panels the demo's pages share.
import { type Apple, clamp, smooth } from "./screen.ts";

export const white = 15,
  gold = 13,
  orange = 9,
  leaf = 12;
export function cut(t: number, d: number, line: string) {
  return line.slice(0, Math.floor(clamp(t / d) * line.length));
}

export function dial(a: Apple, f: number) {
  const h = Math.round(smooth((f - 3) / 19) * 5),
    pulse = f > 43 && f < 78 && f % 16 < 9;
  // The three columns of keys follow the digits in the audio.
  const off = f < 9 ? Math.round(27 * (1 - smooth(f / 9))) : 0;
  if (f > 1) {
    a.stamp(7, 12 + off, [
      "     aaaaaaaaaaaaaaaa",
      "    affffffffffffffffa",
      "   affffffffffffffffffa",
      "   fffaaaaaaaaaaaaaafff",
      "   ffa00000000000000aff",
      "  affa00000000000000affa",
      "  fffa00000000000000afff",
      "  fffa00000000000000afff",
      "  fffa00000000000000afff",
      " afffa00000000000000afffa",
      " ffffa00000000000000affff",
      " ffffa00000000000000affff",
      " ffffa00000000000000affff",
      "affffa00000000000000affffa",
      "fffffa00000000000000afffff",
      "fffffa00000000000000afffff",
      "fffffa00000000000000afffff",
      "ffffffaaaaaaaaaaaaaaffffff",
      "affffffffffffffffffffffffa",
      "5aaaaaaaaaaaaaaaaaaaaaaaa5",
      "55aaaaaaaaaaaaaaaaaaaaaa55",
      " 555555555555555555555555 ",
      "   55                55   ",
    ]);
    const digit = f >= 26 && f < 53 ? Number("5550144"[Math.floor((f - 26) / 4)] ?? "0") : -1;
    for (let j = 0; j < 4; j++)
      for (let i = 0; i < 3; i++) {
        const x = 14 + 5 * i,
          y = 17 + 3 * j + off;
        const pressed = digit === (j === 3 && i === 1 ? 0 : 3 * j + i + 1) && f % 4 !== 1;
        a.box(x, y, 3, 2, pressed ? orange : j === 3 && i !== 1 ? 8 : 10);
        a.box(x, y, 3, 1, pressed ? gold : white);
      }
    // Coiled cord, lifted handset and the two receiver caps.
    let last = 5;
    for (let i = 0; i < 21; i++) {
      const x = Math.round(4 + Math.sin(i * 1.49 + f * 0.14) * 1.2);
      a.line(last, 10 + i + off, x, 11 + i + off, 10);
      last = x;
    }
    a.line(last, 31 + off, 8, 31 + off, 10);
    const ry = 9 - h + off + Number(pulse);
    a.line(5, 11 + off, 9, ry + 3, 10);
    a.stamp(5, ry, [
      "      aaaaaaaaaaaaaaaaaa      ",
      "   afffffffffffffffffffffa    ",
      "  ffffffffffffffffffffffffff  ",
      " ffffaafffffffffffffffaafffff ",
      "fffffffaaaaaaaaaaaaaaaffffffff",
      "fffffff                fffffff",
      "afffffa                afffffa",
      " 55555                  55555 ",
    ]);
    if (f >= 30 && f < 109)
      for (const side of [-1, 1]) {
        const reach = 1 + (Math.floor((f - 30) / 4) % 3);
        for (let k = 0; k < reach; k++) {
          const x = 20 + side * (3 + k * 2);
          a.box(x, ry + 7 - Math.floor(k / 2), 1, 2 + k, f < 71 ? gold : leaf);
        }
      }
    if (f >= 104) a.box(26, 27, 1, 2, leaf);
    a.printPage();
  }
  const digits = cut(f - 7, 17, "ATDT5550144");
  const end = a.text(5, 20, "]" + digits);
  if (f < 23) a.cursor(end, 20, -1);
  else {
    const line = f < 53 ? "DIALING" : f < 66 ? "RINGING" : f < 102 ? "ANSWER TONE" : "CONNECT 1200";
    const end2 = a.text(5, 21, line);
    a.cursor(end2 + 1, 21, f - 23);
  }
  if (f > 14) a.text(22, 20, "HYPERGROUND");
  if (f >= 90) a.text(22, 21, "LINE 1  8N1");
}
export function rule(a: Apple, y: number) {
  a.centre(y, ":".repeat(32));
}
export function panel(a: Apple, title: string, c = white) {
  rule(a, 3);
  a.centre(4, " " + title + " ", true, c);
  rule(a, 5);
}
// The caller's words, each at most 22 characters: the handle typed at row 12,
// and the password typed as shown at row 14, or `null` to leave that line out
// and keep the cursor after the handle until access is granted.
export function login(
  a: Apple,
  f: number,
  { handle = "NOVA", password = "######" }: { handle?: string; password?: string | null } = {},
) {
  panel(a, "H Y P E R G R O U N D");
  a.centre(7, "(*>  DIAL-UP BBS  <*)");
  a.text(6, 10, "CONNECT 1200");
  a.text(6, 12, "HANDLE ===> ");
  const x = a.text(18, 12, cut(f - 6, 12, handle));
  if (f < (password === null ? 26 : 19)) a.cursor(x, 12, -1);
  if (f >= 19 && password !== null) {
    const typed = cut(f - 19, 6, password);
    a.text(6, 14, "PASSWORD => " + typed);
    if (f < 26) a.cursor(18 + typed.length, 14, -1);
  }
  if (f >= 26) {
    a.text(6, 17, "ACCESS GRANTED", true);
    a.cursor(22, 17, f - 26);
  }
  rule(a, 20);
}
