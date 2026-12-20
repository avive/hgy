# The hg BBS's sounds

How the BBS's six sound clips are made, and where each one came from (design doc 22 §6.8). This file is text only. The clips themselves are media and stay out of git.

**Status: approved by the founder by ear on 20 December 2026 (16:42, "all sounds approved"), and kept in Git (16:43).** `src/sound-assets.ts` names all six clips, so `(V)` and the speaker toggle show. Four come from Lyria 4 (`connect`, `key`, `ticker`, and most of `goodbye`), two are synthesised (`dial`, `busy`); the record at the end says which and how. If `src/sound-assets.ts` named no clip, the page would have no sound at all: `(V)` and the speaker toggle hidden, and nothing fetched.

## Where the clips live

- The files are in `open/bbs/public/sounds/`, kept in Git: they are small (about 96 KB for six), so the founder made them the exception to the no-media-in-Git rule (20 December 2026). Vite copies them to `/bbs/sounds/` in the build.
- `src/sound-assets.ts` names each event's file and the SHA-256 of its bytes. `npm run build` runs `tools/check-sounds.ts` first, and the build fails if a named clip is missing, if its hash differs, or if the clips together pass 300 KiB.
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
4. **Normalise** every clip to the same loudness, −20 LUFS. Use `loudnorm=I=-20:TP=-2` in two passes (the first with `print_format=json`, the second with its measured values). For a clip shorter than 3 s, measure it with `ebur128` and set the gain with `volume=` instead. A clip shorter than one 400 ms gating block (`key`, `ticker`) is measured looped end to end to 3.2 s (`aloop`), so its loudness is its own over its length.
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

What Lyria 4 does with them: every call returns a track of 45 s or more, never one short sound, so each clip is a cut from a take, and the prompts as sent (in the record) ask for a 45-second sequence of the sound. A pitched sound (`connect`, `ticker`, even the busy tone) comes back as music, with bass and chords, even when the prompt says "no music". An unpitched effect framed as sound design (`key`, `goodbye`) comes back as the sound repeated, with real silences between.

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
| `dial` | synthesised | the film's modem, `open/video/src/modem.ts`, through the film's speaker chain (`open/video/scripts/sound.ts`) | timed to the BBS's dial, below | 2026-12-20 | `dial.mp4`, 3.96 s, 48,217 B | `6418cd8dbe3fe14765bd03d344884c261ddea50236104de3f139cc111e87c48f` |
| `connect` | Lyria 4, take `connect-1`, 35.948–37.418 s | `models/lyria-4` | prompt `connect-1`, below | 2026-12-20 | `connect.mp4`, 1.47 s, 19,078 B | `97d619b16105acc22a084d35aab0d0ca89775113d44ab6f76224bf8ad43217aa` |
| `key` | Lyria 4, take `key-1`, 11.197–11.292 s | `models/lyria-4` | prompt `key-1`, below | 2026-12-20 | `key.mp4`, 0.095 s, 2,309 B | `3a372aaa38022a1712c4b3b9ef32954766c142b619c935fa81446d460637c454` |
| `ticker` | Lyria 4, take `connect-1`, 34.570–34.815 s | `models/lyria-4` | prompt `connect-1`, below | 2026-12-20 | `ticker.mp4`, 0.245 s, 4,221 B | `0244df8973f1a4b990bc95a97ca7e9c2590314809657b79758c87935d7841e31` |
| `busy` | synthesised | the film's speaker chain (`open/video/scripts/sound.ts`) | 480 + 620 Hz, below | 2026-12-20 | `busy.mp4`, 0.85 s, 9,218 B | `e4fbd0bfcf6c7456d24e9f5b7d0729d29deba6f0b0e8963f7e554a4726570ab5` |
| `goodbye` | synthesised carrier, then Lyria 4, take `goodbye-1`, 36.955–37.755 s | `open/video/src/modem.ts`, then `models/lyria-4` | prompt `goodbye-1`, below | 2026-12-20 | `goodbye.mp4`, 0.96 s, 12,671 B | `0b0e8e726e7623097585072e009d5f3908e2b946d91ed512275153acc7855dfa` |

Every take was made on 2026-12-20 with `POST https://generativelanguage.googleapis.com/v1beta/models/lyria-4:generateContent`, one text part, and `generationConfig.responseFormat.audio.mimeType: "AUDIO_WAV"`. The answer's audio is the `inlineData` part, `audio/wav`, 48 kHz stereo 16-bit, 42 to 45 s long. Every cut is mono as (L+R)/2; each cut's side signal is at least 18 dB under its mid, so nothing cancels. Each clip then had a 10 ms fade in, its fade out, the gain to −20 LUFS and the AAC encode of step 5 (`-map_metadata -1` added). Decoded from the `.mp4`, every clip measures −20.0 LUFS (`dial` −20.1), with true peaks from −16.2 to −6.1 dBTP. The six come to 95,714 bytes (93.5 KiB) of the 300 KiB budget.

**How each clip was made:**

- **`dial`:** synthesised, because it must match the BBS's dial frame by frame (`design-system/retro/dial.ts`, which `src/intro.ts` plays at 100 frames a second), and the film's modem already sounds as the film does. The dial tone (350 + 440 Hz) runs at 0.04–0.235 s while the handset lifts and `ATDT` is typed. The seven digits `5550144` follow as DTMF, 30 ms each every 40 ms from 0.26 s, as the keys light. One ring (440 + 480 Hz) runs at 0.545–0.65 s (`RINGING`). From 0.67 s (`ANSWER TONE`) comes `modem()` itself at film time 2.38–5.67 s: the 2100 Hz answer tone with its phase reversals, the V.32bis answer sequence, then the training, which ends at 3.96 s where the film reaches `CONNECT`. All of it went through the film's speaker chain (one-pole low-pass, DC blocker, `tanh`). Fade out 80 ms; `loudnorm` in two passes, measured `I=-16.37 TP=-12.93 LRA=0.50 thresh=-26.37 offset=-0.30`, `linear=true`. Most visitors connect at about 1 s and hear the digits, the ring and the start of the answer tone; a slow connect hears the handshake.
- **`connect`:** Lyria 4. Take `connect-1` came back as 43 s of square-wave chiptune; after its silence at 34.44 s it plays a G major figure. The cut is its rising run E5, G5, A5, landing on G5, then the G major chord on a G3 bass under the last notes, and it ends before the next phrase starts at 37.45 s. Fade out 80 ms; `ebur128` I −14.5 LUFS, `volume=-5.50dB`. Take `connect-2` came back as two looping phrases; its endings fall (D#5 down to A#3) or hold one note, so it wasn't used.
- **`key`:** Lyria 4. Take `key-1` came back as separate clicks and pitched plinks with silence between. Five clicks start from silence and fall 30 dB within 65 to 75 ms. The one at 11.205 s has the quietest tail of those compared (−29.7 dBFS RMS at 45–70 ms, against −22.4 and −25.3), so it's the one used: a broadband transient with a body near 640 Hz. All five touch full scale for a few samples (this one 16, within 1.4 ms of the transient), as Lyria's output did. Cut 8 ms before the onset, fade out 50 ms; `ebur128` I −13.1 LUFS looped, `volume=-6.90dB`.
- **`ticker`:** Lyria 4, cut from take `connect-1`. The three `ticker` takes (`ticker-1` to `ticker-3`) came back as music, with bass and chords under the beeps and no two-note blip on its own. `connect-1`'s phrase after its silence opens with exactly the figure asked for: D4 for 120 ms, then G4, a fourth higher, in the same square-wave voice, with nothing under them. The cut runs from D4's start to just before the B4 that follows. Fade out 50 ms; `ebur128` I −19.5 LUFS looped, `volume=-0.50dB`.
- **`busy`:** synthesised, because the busy tone is two exact frequencies and take `busy-1` came back as music (bass, drums and a melody, no 480/620 Hz cadence). Two beeps of 480 + 620 Hz, 0.3 s each, starting half a second apart, with 4 ms ramps, through the film's speaker chain. Fade out 50 ms; `ebur128` I −19.6 LUFS, `volume=-0.40dB`.
- **`goodbye`:** the carrier drop, then the switch-off, timed to the 700 ms CRT collapse (`src/motion.ts`). First 0.14 s of the film's own carrier, the one the dial ends on (`modem()` at film time 4.55–4.69 s, the caller's training, through the speaker chain), set 12 dB under the thunk and cut off in 1 ms, so it drops with a click. Then, 20 ms later, Lyria take `goodbye-1` from 36.955 s: a low electric thunk with a click on its front, quiet by +0.35 s, then hiss above 5 kHz that rises at +0.45 s and fades out by +0.8 s. `goodbye-1` repeats one 13.7 s cycle three times; its own carrier sounds are 1 kHz pings, not a steady carrier, so the film's carrier stands in for them. Take `goodbye-2` came back as a carrier whistle with two clicks that keeps sounding after them, and no thunk, so it wasn't used. Fade out 80 ms; `ebur128` I −16.1 LUFS, `volume=-3.90dB`.

**The prompts as sent,** one per take, nine takes in all:

- `connect-1` (used for `connect` and `ticker`): "A sequence of separate, tiny chiptune stings for connecting to a bulletin board on an Apple II, each one alone with two seconds of complete silence after it: three or four bright square-wave notes rising to a major chord, with a soft triangle-wave bass note under the last, like an 8-bit game's 'level start'. Each sting under 1.5 seconds, mono, dry, quiet, ending cleanly with no tail. About 45 seconds in all, a dozen variations of the same sting. No drums, no backing track, no reverb. Instrumental only, no vocals."
- `connect-2`: "A 45-second sound-design piece made only of a tiny chiptune jingle played by a 1980s home computer when it connects to a bulletin board, repeated with variations: three or four bright square-wave notes rising quickly to a major chord, with a soft triangle-wave bass note under the last, under 1.5 seconds and ending cleanly with no tail, then about two seconds of complete silence before the next. No backing track, no drums, no room sound, no reverb, no voice. Mono, dry, quiet."
- `key-1` (used): "A 45-second sound-design piece made only of single soft key presses on a 1980s mechanical computer keyboard, an Apple IIe's: each a short, muted click with a little low thock, recorded close and dry, one keystroke at a time with about a second of silence between them, like slow, careful typing. No music, no melody, no drums, no room sound, no reverb, no voice."
- `ticker-1`: "A 45-second sequence of gentle two-note computer blips from a square-wave beeper like an Apple II's speaker, the second note a fourth higher than the first, soft and friendly, each blip announcing a new message and lasting under 0.3 seconds, with about two seconds of silence between blips. Mono, dry, quiet, no backing track, no drums, no reverb. Instrumental only, no vocals."
- `ticker-2`: "A 45-second sound-design piece, no music: one gentle two-note computer blip at a time from a single square-wave beeper, like an Apple II's speaker, the second note a fourth higher than the first, soft and friendly, announcing a new message. Each blip under 0.3 seconds, then about two seconds of complete silence before the next. Nothing else: no bass, no chords, no backing track, no drums, no reverb, no voice. Mono, dry, quiet."
- `ticker-3`: "A 45-second sound-design piece made only of a vintage computer's notification beep, repeated: each beep is two quick square-wave tones from a tiny Apple II speaker, the second a fourth higher, under 0.3 seconds in all, soft and friendly, then about two seconds of complete silence before the next. No music, no melody, no bass, no chords, no drums, no room sound, no reverb, no voice."
- `busy-1`: "A North American telephone busy signal heard through a 1980s modem's small speaker, repeating for 45 seconds: the 480 Hz and 620 Hz busy tone sounding together in short beeps, half a second on and half a second off, slightly lo-fi and band-limited. No music, no melody, no drums, no voice, no reverb."
- `goodbye-1` (used): "A 45-second sound-design sequence of a 1980s modem hanging up and a CRT monitor switching off, repeated several times with silence between: a short click as the carrier drops, the line hiss cutting out, then the soft electric thunk and fading high-pitched whine of an old tube monitor powering down, each under one second. Mono, dry, quiet. No music, no melody, no drums, no voice."
- `goodbye-2`: "A 45-second sound-design piece, no music: the same short event several times, each alone with two seconds of complete silence after it. Each event, under one second: a steady 1980s modem carrier tone with line hiss is cut off by a single sharp relay click, and at once a CRT monitor switches off with a soft, low electric thunk and a faint high-pitched whine that fades away. Mono, dry, quiet. No melody, no drums, no voice, no reverb."
