# The hg BBS's sounds

How the BBS's six sound clips are made, and where each one came from (design doc 22 §6.8). This file is text only. The clips themselves are media and stay out of git.

**Status: no clips yet.** They need Lyria 4 through the founder's Gemini access, and the founder approves the set by ear before it ships. Until then `src/sound-assets.ts` names no clip, so the page has no sound at all: `(V)` and the speaker toggle are hidden, and nothing is fetched.

## Where the clips live

- The files go in `open/bbs/public/sounds/`, which is gitignored (`open/bbs/.gitignore`). Vite copies them to `/bbs/sounds/` in the build.
- `src/sound-assets.ts` names each event's file and the SHA-256 of its bytes. `npm run build` runs `tools/check-sounds.ts` first, and the build fails if a named clip is missing, if its hash differs, or if the clips together pass 300 KiB.
- A deploy stages the clips from `HG_SITE_MEDIA_DIR` into the clean clone, as the website's film is staged.
- The page fetches them with no credentials and plays them through Web Audio (`decodeAudioData`), never through an `<audio>` element, so the site's CSP needs no `media-src`.

## The six events

| Event | Sound | Length | Plays |
|---|---|---|---|
| `dial` | touch-tone digits, a ring, then the modem handshake | at most 4 s | while the dial runs, from where the dial has got to; cut off at `CONNECT`. Also on every `(R) REDIAL` |
| `connect` | a short chiptune sting in the film's style | at most 1.5 s | as the login shows `CONNECT 1200`, before the splash. Never on a later visit's short `CONNECT 1200` line |
| `key` | a soft mechanical key click | under 0.1 s | on a command key that acts; not on scrolling or the arrows |
| `ticker` | a two-note blip | under 0.3 s | when the ticker line shows a new thread |
| `busy` | the busy signal, two beeps | under 1 s | when the line goes `LINE BUSY` |
| `goodbye` | the carrier drop, then the CRT's switch-off thunk | under 1 s | on `(G) GOODBYE`, as the picture collapses |

## Making a clip

1. **Generate** it with Lyria 4 through the Gemini API, from the event's prompt below. Record here the model ID exactly as called, the date, and the prompt as sent, if it changed. Generate several takes, and keep the one chosen.
2. **Or synthesize it**, for a sound Lyria can't make convincingly. The film's own effects are synthesized locally in `open/video/src/modem.ts`: DTMF digits, the ringback and a V.32bis answer tone and handshake from a known negotiation. The `dial` clip may come best from there. Record which sound came from where in the table at the end.
3. **Trim and fade** with `ffmpeg`: cut to the event's length, with a 10 ms fade in and a fade out of 50 to 100 ms, so no clip clicks at its ends.
4. **Normalise** every clip to the same loudness, −20 LUFS. Use `loudnorm=I=-20:TP=-2` in two passes (the first with `print_format=json`, the second with its measured values). For a clip shorter than 3 s, measure it with `ebur128` and set the gain with `volume=` instead.
5. **Encode** as AAC in an audio-only `.mp4`, mono, 44.1 kHz, about 96 kbit/s, with `-vn -movflags +faststart`. Six clips at that rate come well under the 300 KiB budget.
6. **Hash and name** the file: put it in `public/sounds/` with a lowercase name such as `dial.mp4`, and add its line to `src/sound-assets.ts`: `dial: { file: "dial.mp4", sha256: "<sha256sum of the file>" }`.
7. **Stage it** in `HG_SITE_MEDIA_DIR` for the deploy, then run `npm run build`, which checks every clip.
8. **Listen** to the set in the BBS: `(V)` on, dial, browse, a `LINE BUSY`, goodbye. The founder approves it by ear before it ships.

A sketch of steps 3 to 5 for one clip, after measuring it:

```sh
ffmpeg -i take.wav \
  -af "atrim=0:4,afade=t=in:d=0.01,afade=t=out:st=3.92:d=0.08,loudnorm=I=-20:TP=-2:measured_I=…:measured_TP=…:measured_LRA=…:measured_thresh=…" \
  -ac 1 -ar 44100 -vn -c:a aac -b:a 96k -movflags +faststart dial.mp4
shasum -a 256 dial.mp4
```

## Suggested prompts

Drafts, one per event, to try first. Each asks for one short, quiet, dry sound, with no voice and no melody past what the event needs, in the film's late-1980s home-computer style. Record the prompt actually used.

- **`dial`:** "A 1987 dial-up modem calling a bulletin board, close up and dry, no music: a phone handset lifted, seven touch-tone (DTMF) digits dialed quickly and evenly, one ring of a North American ringback tone, then the answering modem's 2100 Hz answer tone and a short burst of the scratchy V.32 handshake hiss and chirps. About 4 seconds, mono, no reverb, no voice."
- **`connect`:** "A tiny chiptune sting for connecting to a bulletin board on an Apple II: three or four bright square-wave notes rising to a major chord, with a soft triangle-wave bass note under the last, like an 8-bit game's 'level start'. Under 1.5 seconds, mono, dry, quiet, ending cleanly with no tail."
- **`key`:** "A single soft key press on a 1980s mechanical computer keyboard, an Apple IIe's: a short, muted click with a little low thock, recorded close and dry. Under 0.1 seconds, one keystroke only, no room sound."
- **`ticker`:** "A gentle two-note computer blip, the second note a fourth higher, from a square-wave beeper like an Apple II's speaker, soft and friendly, announcing a new message. Under 0.3 seconds, mono, dry, quiet."
- **`busy`:** "A North American telephone busy signal heard through a modem's speaker: two short beeps of the 480 and 620 Hz busy tone, a half second apart, slightly lo-fi and band-limited. Under 1 second, mono, dry, no voice."
- **`goodbye`:** "A modem hanging up and a CRT monitor switching off: a short click as the carrier drops, the line hiss cutting out, then the soft electric thunk and fading high-pitched whine of an old tube monitor powering down. Under 1 second, mono, dry, quiet."

## The record

One row per clip in the shipped set. Fill it in as each clip is made.

| Event | Source | Model or tool | Prompt or settings | Date | File | SHA-256 |
|---|---|---|---|---|---|---|
| `dial` | | | | | | |
| `connect` | | | | | | |
| `key` | | | | | | |
| `ticker` | | | | | | |
| `busy` | | | | | | |
| `goodbye` | | | | | | |
