// THE SOUND PLAYER (design doc 22 §6.8): short, quiet clips for six moments,
// played through Web Audio: fetched, decoded with `decodeAudioData`, played
// from buffers. No `<audio>` element plays them, so the page needs no
// `media-src`, and the clips come from `connect-src 'self'`.
//
// - On by default (founder, 20 December 17:15: "we should have sound on by
//   default"). `(V) SOUND ON` in the monitor's footer turns it off, and the
//   choice is remembered in `localStorage` (`hg-bbs-sound`); a visitor who
//   turned it off stays silent and loads no audio.
// - The clips are fetched once, on the first load, but only after the first
//   screen's API calls have started (at their first answer), so the data is
//   never held back; or at the first key, click or tap if that comes first.
// - The screen never waits for sound. Browsers keep audio locked until a key,
//   click or tap, so with sound on, the first one only unlocks it: whatever
//   the key or click does, it does as with sound off. The dial's sound plays
//   if the dial is still running then, and on every `(R) REDIAL`; a later
//   visit's short `CONNECT 1200` line has none.
// - Nothing plays while the tab is hidden, and what was playing stops.
// - While `sound-assets.ts` names no clip, there is no sound at all: `(V)`
//   and the speaker toggle are hidden, and nothing is ever fetched.
//
// The clip URLs come only from the compiled-in manifest, never from an API
// answer, and they are fetched with no credentials.

import { api, type Client } from "./api.ts";
import { PAGE } from "./page.ts";
import { SOUND_CLIPS, SOUND_EVENTS, type SoundEvent, type SoundManifest } from "./sound-assets.ts";

export const SOUND_KEY = "hg-bbs-sound";
/** One level for every clip; the clips are mixed to the same loudness. */
const VOLUME = 0.5;

// ---- What the player needs from the browser, so tests can stand in ----

export interface AudioBufferLike {
  readonly duration: number;
}

export interface AudioNodeLike {
  connect(destination: unknown): unknown;
}

export interface SourceLike extends AudioNodeLike {
  buffer: AudioBufferLike | null;
  onended: (() => void) | null;
  start(when?: number, offset?: number): void;
  stop(): void;
}

export interface AudioContextLike {
  readonly destination: unknown;
  readonly state: string;
  resume(): Promise<void>;
  suspend(): Promise<void>;
  decodeAudioData(data: ArrayBuffer): Promise<AudioBufferLike>;
  createBufferSource(): SourceLike;
  createGain(): AudioNodeLike & { gain: { value: number } };
}

export interface SoundEnv {
  manifest: SoundManifest;
  /** Where the clips are served, ending in `/`. */
  base: string;
  fetch(url: string, init: RequestInit): Promise<{ ok: boolean; arrayBuffer(): Promise<ArrayBuffer> }>;
  /** A new audio context, or null where the browser has none. */
  createContext(): AudioContextLike | null;
  store: { getItem(key: string): string | null; setItem(key: string, value: string): void } | null;
  hidden(): boolean;
}

export function createSound(env: SoundEnv) {
  const events = SOUND_EVENTS.filter((event) => env.manifest[event] !== undefined);
  const available = events.length > 0;

  const stored = (() => {
    try {
      return env.store?.getItem(SOUND_KEY) ?? null;
    } catch {
      return null;
    }
  })();
  // On unless the visitor turned it off.
  let on = available && stored !== "off";
  let context: AudioContextLike | null = null;
  let output: AudioNodeLike | null = null;
  let fetched: Promise<Map<SoundEvent, ArrayBuffer>> | null = null;
  let decoding: Promise<void> | null = null;
  const buffers = new Map<SoundEvent, AudioBufferLike>();
  const playing = new Map<SoundEvent, SourceLike>();
  const changed = new Set<() => void>();
  const ready = new Set<() => void>();

  const tell = (listeners: Set<() => void>) => {
    for (const listener of [...listeners]) listener();
  };

  /** Fetches every clip, once for the page. */
  function fetchAll(): Promise<Map<SoundEvent, ArrayBuffer>> {
    if (!fetched) {
      fetched = Promise.all(
        events.map(async (event) => {
          const clip = env.manifest[event]!;
          const response = await env.fetch(`${env.base}${clip.file}`, { method: "GET", credentials: "omit", cache: "default" });
          if (!response.ok) throw new Error(`sound: ${clip.file} answered ${String(response.ok)}`);
          return [event, await response.arrayBuffer()] as const;
        }),
      ).then((pairs) => new Map(pairs));
      // A clip that can't be had leaves the page silent; nothing waits on it.
      fetched.catch(() => {});
    }
    return fetched;
  }

  /** Decodes the clips once the audio is unlocked, then says it's ready. */
  function decodeAll(): void {
    if (decoding || !context) return;
    const into = context;
    decoding = fetchAll()
      .then(async (clips) => {
        for (const [event, bytes] of clips) {
          if (!buffers.has(event)) buffers.set(event, await into.decodeAudioData(bytes.slice(0)));
        }
        if (on) tell(ready);
      })
      .catch(() => {});
  }

  /** The first key, click or tap with sound on: makes the audio context,
   *  which only a gesture may start, and nothing else. */
  function unlock(): void {
    if (!on || context) return;
    context = env.createContext();
    if (!context) return;
    const gain = context.createGain();
    gain.gain.value = VOLUME;
    gain.connect(context.destination);
    output = gain;
    void context.resume().catch(() => {});
    decodeAll();
  }

  function stop(event: SoundEvent): void {
    const source = playing.get(event);
    if (!source) return;
    playing.delete(event);
    try {
      source.stop();
    } catch {
      // It had already ended.
    }
  }

  function stopAll(): void {
    for (const event of [...playing.keys()]) stop(event);
  }

  return {
    /** True when the manifest names a clip; else the page has no sound. */
    available,
    isOn: () => on,
    /** True once a gesture unlocked the audio and the clips are decoded. */
    isReady: () => on && context !== null && buffers.size === events.length,
    /** Fetches the clips ahead of the first gesture, while sound is on, so
     *  they are in hand when it unlocks the audio. Nothing plays. */
    prefetch(): void {
      if (on) void fetchAll();
    },
    /** `(V)` in the footer. Itself a gesture, so it unlocks. */
    toggle(): void {
      if (!available) return;
      on = !on;
      try {
        env.store?.setItem(SOUND_KEY, on ? "on" : "off");
      } catch {
        // Storage refused: the choice holds for this visit only.
      }
      if (on) {
        void fetchAll();
        unlock();
        if (context) {
          void context.resume().catch(() => {});
          if (buffers.size === events.length) tell(ready);
        }
      } else {
        stopAll();
      }
      tell(changed);
    },
    unlock,
    /** Plays an event's clip from `offsetMs` into it. Silent while sound is
     *  off, locked, still loading, or the tab is hidden; never waits. */
    play(event: SoundEvent, offsetMs = 0): boolean {
      if (!on || !context || !output || env.hidden()) return false;
      const buffer = buffers.get(event);
      if (!buffer) return false;
      const offset = Math.max(0, offsetMs / 1000);
      if (offset >= buffer.duration) return false;
      stop(event);
      const source = context.createBufferSource();
      source.buffer = buffer;
      source.connect(output);
      source.onended = () => {
        if (playing.get(event) === source) playing.delete(event);
      };
      source.start(0, offset);
      playing.set(event, source);
      return true;
    },
    stop,
    /** The tab was hidden or shown: hidden stops everything. */
    visibility(): void {
      if (!context) return;
      if (env.hidden()) {
        stopAll();
        void context.suspend().catch(() => {});
      } else if (on) {
        void context.resume().catch(() => {});
      }
    },
    /** Hears sound turned on or off. */
    onChange(listener: () => void): () => void {
      changed.add(listener);
      return () => changed.delete(listener);
    },
    /** Hears the moment sound can play: unlocked and decoded. */
    onReady(listener: () => void): () => void {
      ready.add(listener);
      return () => ready.delete(listener);
    },
    playing: () => [...playing.keys()],
  };
}

export type Sound = ReturnType<typeof createSound>;

// ---- The page's player ----

function pageStore(): SoundEnv["store"] {
  try {
    return typeof localStorage === "undefined" ? null : localStorage;
  } catch {
    return null;
  }
}

export const sound: Sound = createSound({
  manifest: SOUND_CLIPS,
  // `public/sounds/` lands under the app's own path, `/bbs/sounds/`.
  base: `${PAGE.path}sounds/`,
  fetch: (url, init) => globalThis.fetch(url, init),
  createContext: () => {
    const Context = (globalThis as { AudioContext?: new () => AudioContextLike }).AudioContext;
    return Context ? new Context() : null;
  },
  store: pageStore(),
  hidden: () => typeof document !== "undefined" && document.visibilityState === "hidden",
});

export interface StartSoundOptions {
  player?: Sound;
  client?: Pick<Client, "onAnswer" | "onLine">;
  target?: Pick<EventTarget, "addEventListener"> | null;
  doc?: Pick<EventTarget, "addEventListener"> | null;
}

/** Wires a player: the clips are fetched once the first screen's calls have
 *  an answer, the first key, click or tap unlocks it (and is left to do what
 *  it does), a hidden tab silences it, and `LINE BUSY` plays its busy signal.
 *  Does nothing while there are no clips. */
export function startSound(
  targetOrOptions: Pick<EventTarget, "addEventListener"> | StartSoundOptions = typeof window === "undefined"
    ? {}
    : window,
): void {
  const opts: StartSoundOptions =
    "addEventListener" in targetOrOptions ? { target: targetOrOptions } : targetOrOptions;
  const player = opts.player ?? sound;
  const client = opts.client ?? api;
  const target = opts.target === undefined ? (typeof window === "undefined" ? null : window) : opts.target;
  const doc = opts.doc === undefined ? (typeof document === "undefined" ? null : document) : opts.doc;
  if (!player.available) return;
  const unlock = () => player.unlock();
  target?.addEventListener("keydown", unlock, { capture: true });
  target?.addEventListener("pointerdown", unlock, { capture: true });
  doc?.addEventListener("visibilitychange", () => player.visibility());
  // The clips come once the first screen's calls are under way: at their
  // first answer, so no clip ever goes ahead of the data.
  const stopWaiting = client.onAnswer(() => {
    stopWaiting();
    player.prefetch();
  });
  let busy = false;
  client.onLine((line) => {
    if (line.busy && !busy) player.play("busy");
    busy = line.busy;
  });
}
