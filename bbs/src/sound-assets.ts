// THE BBS'S SOUND CLIPS (design doc 22 §6.8): each event's clip in
// `public/sounds/`, by file name and SHA-256 of its bytes.
//
// The clips are kept in Git: they are small (about 96 KB for six), so the
// founder made them the exception to the no-media-in-Git rule. The build
// fails if a clip named here is missing or its hash differs
// (`tools/check-sounds.ts`, §13 test 44). How each is made is recorded in
// `open/bbs/sounds/README.md`.
//
// The founder approved this set by ear on 20 December 2026. Were this
// empty, the page would have no sound at all: `(V)` and the speaker toggle
// hidden, and nothing fetched.

/** The six moments that have a sound (§6.8's table). */
export const SOUND_EVENTS = ["dial", "connect", "key", "ticker", "busy", "goodbye"] as const;
export type SoundEvent = (typeof SOUND_EVENTS)[number];

export interface SoundClip {
  /** A file in `public/sounds/`: AAC in an audio-only `.mp4`. */
  readonly file: string;
  /** SHA-256 of the file's bytes, 64 lowercase hex digits. */
  readonly sha256: string;
}

export type SoundManifest = Readonly<Partial<Record<SoundEvent, SoundClip>>>;

export const SOUND_CLIPS: SoundManifest = Object.freeze({
  dial: { file: "dial.mp4", sha256: "6418cd8dbe3fe14765bd03d344884c261ddea50236104de3f139cc111e87c48f" },
  connect: { file: "connect.mp4", sha256: "97d619b16105acc22a084d35aab0d0ca89775113d44ab6f76224bf8ad43217aa" },
  key: { file: "key.mp4", sha256: "3a372aaa38022a1712c4b3b9ef32954766c142b619c935fa81446d460637c454" },
  ticker: { file: "ticker.mp4", sha256: "0244df8973f1a4b990bc95a97ca7e9c2590314809657b79758c87935d7841e31" },
  busy: { file: "busy.mp4", sha256: "e4fbd0bfcf6c7456d24e9f5b7d0729d29deba6f0b0e8963f7e554a4726570ab5" },
  goodbye: { file: "goodbye.mp4", sha256: "0b0e8e726e7623097585072e009d5f3908e2b946d91ed512275153acc7855dfa" },
});

/** All the clips together stay under this (§6.8). */
export const SOUND_BUDGET_BYTES = 300 * 1024;

/** A clip's file name: lowercase words, `.mp4`. */
export const CLIP_FILE = /^[a-z0-9][a-z0-9-]{0,40}\.mp4$/;
export const CLIP_SHA256 = /^[0-9a-f]{64}$/;
