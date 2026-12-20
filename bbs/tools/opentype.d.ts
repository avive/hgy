// The few parts of opentype.js 2.0.2 that `apple-font.ts` uses. The package
// ships no types, so they are declared here for its ES module build.
declare module "opentype.js/dist/opentype.mjs" {
  export class Path {
    moveTo(x: number, y: number): void;
    lineTo(x: number, y: number): void;
    close(): void;
  }

  export class Glyph {
    constructor(options: { name: string; unicode?: number; unicodes?: number[]; advanceWidth: number; path: Path });
    name: string;
    unicode?: number;
    advanceWidth: number;
    path: Path & { commands: { type: string }[] };
  }

  export class Font {
    constructor(options: {
      familyName: string;
      styleName: string;
      unitsPerEm: number;
      ascender: number;
      descender: number;
      glyphs: Glyph[];
      createdTimestamp?: number;
      designer?: string;
      manufacturer?: string;
      license?: string;
      version?: string;
      tables?: { os2?: Record<string, number> };
    });
    unitsPerEm: number;
    ascender: number;
    descender: number;
    glyphs: { length: number; get(index: number): Glyph };
    charToGlyph(ch: string): Glyph;
    toArrayBuffer(): ArrayBuffer;
  }

  export function parse(buffer: ArrayBuffer): Font;
}
