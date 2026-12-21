// The sound player (design doc 22 §6.8; §13 tests 43 and 44), with a
// stand-in AudioContext and a recording fetch: on by default, `(V)` off
// remembered, the clips fetched once after the first calls, the first
// gesture only unlocking, the dial's sound only while the dial runs,
// nothing while the tab is hidden; and the build check on the clips' files
// and hashes.

import "../tools/test-hooks.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { emptyAnswer, fakeClock, settle } from "../tools/test-fakes.ts";
import { createClient } from "./api.ts";
import { SOUND_CLIPS, type SoundManifest } from "./sound-assets.ts";
import { SOUND_KEY, createSound, type AudioContextLike, type SoundEnv, type SourceLike } from "./sound.ts";

const { checkSounds } = await import("../tools/check-sounds.ts");
const { bootBbs } = await import("./boot.ts");
const intro = await import("./intro.ts");

const MANIFEST: SoundManifest = {
  dial: { file: "dial.mp4", sha256: "0".repeat(64) },
  connect: { file: "connect.mp4", sha256: "1".repeat(64) },
  key: { file: "key.mp4", sha256: "2".repeat(64) },
};

class FakeContext implements AudioContextLike {
  destination = {};
  state = "suspended";
  resumed = 0;
  suspended = 0;
  decoded = 0;
  sources: (SourceLike & { offset?: number; stopped: boolean })[] = [];
  resume() {
    this.resumed += 1;
    this.state = "running";
    return Promise.resolve();
  }
  suspend() {
    this.suspended += 1;
    this.state = "suspended";
    return Promise.resolve();
  }
  decodeAudioData() {
    this.decoded += 1;
    return Promise.resolve({ duration: 4 });
  }
  createBufferSource() {
    const source = {
      buffer: null,
      onended: null,
      stopped: false,
      offset: undefined as number | undefined,
      connect: () => undefined,
      start(_when?: number, offset?: number) {
        this.offset = offset;
      },
      stop() {
        this.stopped = true;
      },
    };
    this.sources.push(source);
    return source;
  }
  createGain() {
    return { gain: { value: 1 }, connect: () => undefined };
  }
}

function setup(stored: string | null = null, manifest: SoundManifest = MANIFEST) {
  const fetched: string[] = [];
  const contexts: FakeContext[] = [];
  const values = new Map<string, string>(stored === null ? [] : [[SOUND_KEY, stored]]);
  let hidden = false;
  const env: SoundEnv = {
    manifest,
    base: "/bbs/sounds/",
    fetch: async (url, init) => {
      assert.equal(init.credentials, "omit");
      fetched.push(url);
      return { ok: true, arrayBuffer: async () => new ArrayBuffer(8) };
    },
    createContext: () => {
      const context = new FakeContext();
      contexts.push(context);
      return context;
    },
    store: { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => void values.set(key, value) },
    hidden: () => hidden,
  };
  return { sound: createSound(env), fetched, contexts, values, hide: (now: boolean) => (hidden = now) };
}

// ---- Test 43 ----

test("43: sound is on by default (founder, 17:15), and a visitor's (V) off is remembered", async () => {
  const first = setup();
  assert.equal(first.sound.isOn(), true, "no choice stored yet: on");
  assert.equal(setup("on").sound.isOn(), true);
  assert.equal(setup("off").sound.isOn(), false);
  first.sound.toggle();
  assert.equal(first.sound.isOn(), false);
  assert.equal(first.values.get(SOUND_KEY), "off");
  // The next load reads the stored choice.
  assert.equal(setup(first.values.get(SOUND_KEY)!).sound.isOn(), false);
});

test("43: with sound on, the clips are fetched once ahead of the first gesture, and nothing plays until it", async () => {
  const { sound, fetched, contexts } = setup();
  sound.prefetch();
  sound.prefetch();
  await settle();
  assert.deepEqual(fetched.sort(), ["/bbs/sounds/connect.mp4", "/bbs/sounds/dial.mp4", "/bbs/sounds/key.mp4"]);
  assert.equal(contexts.length, 0, "no audio context before a key, click or tap");
  assert.equal(sound.play("dial"), false);
  sound.unlock();
  await settle();
  assert.equal(fetched.length, 3, "the first gesture uses the clips already fetched");
  assert.equal(sound.play("key"), true);
});

test("43: the page's clips wait for the first screen's calls: they are fetched at the API's first answer, not before", async () => {
  const startBoot = () => {
    const clock = fakeClock();
    const fetched: string[] = [];
    const pending: { url: string; finish: () => void }[] = [];
    const client = createClient({
      now: clock.now,
      sleep: clock.sleep,
      fetch: (url) => {
        fetched.push(url);
        return new Promise<Response>((resolve) => {
          pending.push({ url, finish: () => resolve(emptyAnswer(url)) });
        });
      },
    });
    const player = createSound({
      manifest: MANIFEST,
      base: "/bbs/sounds/",
      fetch: async (url, init) => {
        assert.equal(init.credentials, "omit");
        fetched.push(url);
        return { ok: true, arrayBuffer: async () => new ArrayBuffer(8) };
      },
      createContext: () => new FakeContext(),
      store: { getItem: () => null, setItem: () => undefined },
      hidden: () => false,
    });
    return { fetched, pending, client, player, clock };
  };

  // Landing on `#/` starts the 4 menu reads first; clips are not fetched
  // until the first `/v1/*` call answers, and then only once across all 4.
  const main = startBoot();
  const target = new EventTarget();
  const doc = new EventTarget();
  const dial = bootBbs({ hash: "#/", client: main.client, player: main.player, target, doc, now: main.clock.now() });
  assert.ok(dial !== null);
  await settle();
  assert.deepEqual(main.fetched, [
    "/v1/posts?scope=all&limit=50",
    "/v1/posts?scope=all&kind=announcement&limit=5",
    "/v1/directory?kind=community&sort=active&limit=8",
    "/v1/market/listings?limit=3",
  ]);
  main.pending[0]!.finish();
  await settle();
  assert.deepEqual(main.fetched.slice(0, 4), [
    "/v1/posts?scope=all&limit=50",
    "/v1/posts?scope=all&kind=announcement&limit=5",
    "/v1/directory?kind=community&sort=active&limit=8",
    "/v1/market/listings?limit=3",
  ]);
  assert.deepEqual(main.fetched.slice(4).sort(), [
    "/bbs/sounds/connect.mp4",
    "/bbs/sounds/dial.mp4",
    "/bbs/sounds/key.mp4",
  ]);
  for (const call of main.pending.slice(1)) call.finish();
  await settle();
  assert.equal(main.fetched.length, 7, "subsequent answers never re-fetch clips");

  // On a deep link (`#/boards`), nothing is fetched at boot; once the screen
  // reads and receives its first API answer, the clips follow immediately after.
  const deep = startBoot();
  assert.equal(bootBbs({ hash: "#/boards", client: deep.client, player: deep.player, now: deep.clock.now() }), null);
  await settle();
  assert.deepEqual(deep.fetched, []);
  const boardRead = deep.client.boards();
  await settle();
  assert.deepEqual(deep.fetched, ["/v1/directory?kind=board&sort=active&limit=20"]);
  deep.pending[0]!.finish();
  await boardRead;
  await settle();
  assert.equal(deep.fetched[0], "/v1/directory?kind=board&sort=active&limit=20");
  assert.deepEqual(deep.fetched.slice(1).sort(), [
    "/bbs/sounds/connect.mp4",
    "/bbs/sounds/dial.mp4",
    "/bbs/sounds/key.mp4",
  ]);
});

test("43: with sound off, a key or click fetches no audio and makes no audio context", async () => {
  const { sound, fetched, contexts } = setup("off");
  assert.equal(sound.available, true);
  assert.equal(sound.isOn(), false);
  sound.prefetch(); // the first answer
  sound.unlock(); // the first key or click
  sound.unlock();
  await settle();
  assert.deepEqual(fetched, []);
  assert.equal(contexts.length, 0);
  assert.equal(sound.play("key"), false);
});

test("43: (V) turns sound back on, fetches the clips once, and remembers it as hg-bbs-sound", async () => {
  const { sound, fetched, values } = setup("off");
  sound.toggle();
  await settle();
  assert.equal(sound.isOn(), true);
  assert.equal(values.get(SOUND_KEY), "on");
  assert.deepEqual(fetched.sort(), ["/bbs/sounds/connect.mp4", "/bbs/sounds/dial.mp4", "/bbs/sounds/key.mp4"]);
  assert.equal(sound.isReady(), true, "(V) is a key or click itself, so it unlocks");
  sound.toggle();
  assert.equal(values.get(SOUND_KEY), "off");
  sound.toggle();
  sound.unlock();
  await settle();
  assert.equal(fetched.length, 3, "the clips are fetched once for the page");
});

test("43: with sound on, nothing waits: the first key or click only unlocks the audio", async () => {
  const { sound, fetched, contexts } = setup();
  assert.equal(sound.isOn(), true);
  // Before any gesture: nothing fetched, no context, and a sound asked for is
  // simply not played, at once.
  assert.equal(sound.play("dial"), false);
  assert.deepEqual(fetched, []);
  assert.equal(contexts.length, 0);
  let ready = 0;
  sound.onReady(() => (ready += 1));
  // The first gesture returns at once; the clips arrive behind it.
  assert.equal(sound.unlock(), undefined);
  assert.equal(contexts.length, 1);
  assert.equal(contexts[0]!.resumed, 1);
  await settle();
  assert.equal(ready, 1);
  assert.equal(fetched.length, 3);
  assert.equal(sound.play("key"), true);
});

test("43: the dial's sound plays only while the dial runs, from where it has got to; the short CONNECT line has none", async () => {
  assert.equal(intro.dialSoundFrom({ kind: "dial", f: 40 }, 420), 420);
  for (const frame of [
    { kind: "login", f: 3 },
    { kind: "splash", f: 9 },
    { kind: "still" },
    { kind: "no-carrier" },
    { kind: "done" },
  ] as const) {
    assert.equal(intro.dialSoundFrom(frame, 1_200), null, frame.kind);
  }
  // Played from its offset, and not at all past the clip's end.
  const { sound, contexts } = setup("on");
  sound.unlock();
  await settle();
  assert.equal(sound.play("dial", 1_500), true);
  assert.equal(contexts[0]!.sources.at(-1)!.offset, 1.5);
  assert.equal(sound.play("dial", 5_000), false);
  // A redial starts it again from its start, stopping the one before.
  const first = contexts[0]!.sources.at(-1)!;
  assert.equal(sound.play("dial", 0), true);
  assert.equal(first.stopped, true);
  // A sound the manifest doesn't name stays silent.
  assert.equal(sound.play("goodbye"), false);
});

test("43: nothing plays while the tab is hidden, and hiding it stops what was playing", async () => {
  const { sound, contexts, hide } = setup("on");
  sound.unlock();
  await settle();
  assert.equal(sound.play("dial"), true);
  const playing = contexts[0]!.sources.at(-1)!;
  hide(true);
  sound.visibility();
  assert.equal(playing.stopped, true);
  assert.equal(contexts[0]!.suspended, 1);
  assert.equal(sound.play("key"), false);
  hide(false);
  sound.visibility();
  assert.equal(sound.play("key"), true);
});

test("43: while sound-assets.ts names no clip, there is no sound at all and nothing is fetched", async () => {
  const { sound, fetched, contexts, values } = setup("on", {});
  assert.equal(sound.available, false);
  assert.equal(sound.isOn(), false);
  sound.toggle();
  sound.unlock();
  await settle();
  assert.deepEqual(fetched, []);
  assert.equal(contexts.length, 0);
  assert.equal(values.get(SOUND_KEY), "on", "the stored choice is left alone");
  const page = await import("./sound.ts");
  assert.equal(page.sound.available, Object.keys(SOUND_CLIPS).length > 0, "the page's own player has sound only when the manifest names a clip");
});

// ---- Test 44 ----

const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

test("44: the build check fails on a missing clip or a SHA-256 that differs, and passes on the right files", () => {
  const dir = mkdtempSync(join(tmpdir(), "hg-bbs-sounds-"));
  try {
    const dial = new Uint8Array([1, 2, 3]);
    writeFileSync(join(dir, "dial.mp4"), dial);
    const right: SoundManifest = { dial: { file: "dial.mp4", sha256: sha256(dial) } };
    assert.deepEqual(checkSounds(right, dir), []);
    const missing: SoundManifest = { ...right, connect: { file: "connect.mp4", sha256: "a".repeat(64) } };
    assert.match(checkSounds(missing, dir).join("\n"), /connect: public\/sounds\/connect\.mp4 is missing/);
    const differs: SoundManifest = { dial: { file: "dial.mp4", sha256: "b".repeat(64) } };
    assert.match(checkSounds(differs, dir).join("\n"), /dial: public\/sounds\/dial\.mp4 has SHA-256/);
    const badName: SoundManifest = { dial: { file: "../dial.mp4", sha256: sha256(dial) } };
    assert.match(checkSounds(badName, dir).join("\n"), /not a clip file name/);
    writeFileSync(join(dir, "key.mp4"), new Uint8Array(301 * 1024));
    const heavy: SoundManifest = { ...right, key: { file: "key.mp4", sha256: sha256(new Uint8Array(301 * 1024)) } };
    assert.match(checkSounds(heavy, dir).join("\n"), /over the 307200-byte budget/);
    assert.deepEqual(checkSounds({}, dir), [], "an empty manifest passes");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("44: the build runs the check before Vite, and it passes on today's empty manifest", () => {
  const build = (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { scripts: { build: string } }).scripts.build;
  assert.match(build, /node tools\/check-sounds\.ts && vite build/);
  execFileSync(process.execPath, [new URL("../tools/check-sounds.ts", import.meta.url).pathname], { stdio: "pipe" });
});
