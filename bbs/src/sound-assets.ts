// THE BBS'S SOUND CLIPS (design doc 22 §6.8): each event's clip in
// `public/sounds/`, by file name and SHA-256 of its bytes.
//
// The clips are media, kept out of git (`open/bbs/.gitignore`); a deploy
// stages them from `HG_SITE_MEDIA_DIR`, and the build fails if a clip named
// here is missing or its hash differs (`tools/check-sounds.ts`, §13 test 44).
// How each is made is recorded in `open/bbs/sounds/README.md`.
//
// EMPTY UNTIL THE CLIPS ARE MADE: they need Lyria 4 through the founder's
// Gemini access, and his approval by ear. While this is empty the page has no
// sound at all: `(V)` and the speaker toggle are hidden and nothing is
// fetched.
//
// An entry looks like:
//   dial: { file: "dial.mp4", sha256: "<64 lowercase hex digits>" },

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

export const SOUND_CLIPS: SoundManifest = Object.freeze({});

/** All the clips together stay under this (§6.8). */
export const SOUND_BUDGET_BYTES = 300 * 1024;

/** A clip's file name: lowercase words, `.mp4`. */
export const CLIP_FILE = /^[a-z0-9][a-z0-9-]{0,40}\.mp4$/;
export const CLIP_SHA256 = /^[0-9a-f]{64}$/;
