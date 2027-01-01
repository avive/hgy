// HOW IT WORKS, in four wide bands like the pillars of the home page: few
// words and one large picture each. The pictures are HTML and SVG, so their
// lines can be read, selected and enlarged.

import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { BandTitle } from "../page-frame.tsx";
import { PixelLine, RaePortrait, Sprite } from "./pixel-art.tsx";
import { Walkthrough } from "./walkthrough.tsx";
import { BANDS, HOW_LINE, HOW_TITLE, LIST, PROMISE, SIGNATURE, type Band } from "./words.ts";

/** The night behind every picture, the same in both themes. */
function Night({ caption, className, children }: { caption: string; className?: string; children: ReactNode }) {
  return (
    <figure className={cn("paid-night", className)}>
      {children}
      <figcaption className="sr-only">{caption}</figcaption>
    </figure>
  );
}

function PublicPage() {
  return (
    <Night caption={BANDS.price.caption}>
      <div className="paid-window">
        <div className="paid-window-bar">
          <span aria-hidden="true" className="paid-dots" />
          {SIGNATURE.address}
        </div>
        <div className="paid-profile">
          <RaePortrait className="paid-portrait" />
          <div className="flex min-w-0 flex-col gap-4">
            <PixelLine text="@rae" className="h-7 w-auto self-start text-[#fff9e5]" />
            <p className="paid-promise">{PROMISE[0]}</p>
            <p className="paid-record">{PROMISE[1]}</p>
          </div>
        </div>
      </div>
      <div className="paid-sign" aria-hidden="true">
        <PixelLine text="FROM $10" />
      </div>
    </Night>
  );
}

function EmailSignature() {
  return (
    <Night caption={BANDS.address.caption}>
      <div className="paid-letter">
        <div className="paid-letter-bar">
          <span>To: a stranger</span>
          <span>rae@example.com</span>
        </div>
        <div className="paid-lines" aria-hidden="true">
          <i />
          <i />
          <i />
        </div>
        <div className="paid-signature">
          <RaePortrait className="w-14 shrink-0" />
          <div className="min-w-0">
            <p className="font-bold">{SIGNATURE.name}</p>
            <p>
              {SIGNATURE.line} <strong>{SIGNATURE.address}</strong>
            </p>
            <p className="paid-condition">({SIGNATURE.condition})</p>
          </div>
        </div>
      </div>
    </Night>
  );
}

/** `$10.00 | @sam | locked | ...` with each part in its own colour. */
function InboxLine({ line }: { line: string }) {
  const [amount, who, state, until] = line.split(" | ");
  return (
    <li data-state={state}>
      <b>{amount}</b> | <span>{who}</span> | <em>{state}</em> | {until}
    </li>
  );
}

function PaidList() {
  return (
    <Night caption={BANDS.locked.caption}>
      <div className="paid-monitor">
        <RaePortrait className="paid-on-top" />
        <div className="paid-glass">
          <p className="paid-glass-title">{BANDS.locked.caption}</p>
          <ul>
            {LIST.map((line) => (
              <InboxLine key={line} line={line} />
            ))}
          </ul>
        </div>
        <div className="paid-chin" aria-hidden="true">
          <i />
          <i />
        </div>
      </div>
    </Night>
  );
}

const WALLET = [
  "...........ooooo............",
  ".........ooooooooo..........",
  "........oohhhggggoo.........",
  ".......oohhggwggggoo........",
  "......oohhggwwwwgggoo.......",
  ".llllloohggwgwgggggoollllll.",
  "lbbbbboohgggwwwggggoobbbbbbl",
  "lbkkkkoogggggwgwgggookkkkkbl",
  "lbkkkkoogggwwwwgggsookkkkkbl",
  "lbkkkkoogggggwggggsookkkkkbl",
  "lbkkkkoogggggggggssookkkkkbl",
  "lbkkkkkoogggggggssookkkkkkbl",
  "lbkkkkkkooggggsssookkkkkkkbl",
  "lbbbbbbbbbbbbbbbbbbbbbbbbbbl",
  "lbddddddddddddddddddddddddbl",
  "lbddddddddddddddddddddddddbl",
  "lbddddddddddddddddddllllllll",
  "lbddddddddddddddddddlbbbbbbb",
  "lbddddddddddddddddddlbbyybbb",
  "lbddddddddddddddddddlbbbbbbb",
  "lbddddddddddddddddddllllllll",
  "lbddddddddddddddddddddddddbl",
  "lbddddddddddddddddddddddddbl",
  "lbbbbbbbbbbbbbbbbbbbbbbbbbbl",
  ".llllllllllllllllllllllllll.",
];
const EMPTY = [
  "............................",
  "............................",
  "............................",
  "............................",
  "............................",
  ".llllllllllllllllllllllllll.",
  "lbbbbbbbbbbbbbbbbbbbbbbbbbbl",
  "lbkkkkkkkkkkkkkkkkkkkkkkkkbl",
  "lbkkkkkkkkkkkkkkkkkkkkkkkkbl",
  "lbkkkkkkkkkkkkkkkkkkkkkkkkbl",
  "lbkkkkkkkkkkkkkkkkkkkkkkkkbl",
  "lbkkkkkkkkkkkkkkkkkkkkkkkkbl",
  "lbkkkkkkkkkkkkkkkkkkkkkkkkbl",
  "lbbbbbbbbbbbbbbbbbbbbbbbbbbl",
  "lbddddddddddddddddddddddddbl",
  "lbddddddddddddddddddddddddbl",
  "lbddddddddddddddddddllllllll",
  "lbddddddddddddddddddlbbbbbbb",
  "lbddddddddddddddddddlbbyybbb",
  "lbddddddddddddddddddlbbbbbbb",
  "lbddddddddddddddddddllllllll",
  "lbddddddddddddddddddddddddbl",
  "lbddddddddddddddddddddddddbl",
  "lbbbbbbbbbbbbbbbbbbbbbbbbbbl",
  ".llllllllllllllllllllllllll.",
];
const LETTER = [
  "...................eee...................",
  ".................eefffee.................",
  "...............eefffffffee...............",
  ".......ppppppppppppppppppppppppppp.......",
  ".......ppppppppppppppppppppppppppp.......",
  ".......ppppppppppppppppppppppppppp.......",
  ".......ppppppppppppppppppppppppppp.......",
  ".....eeppppmmmmmmmmmmmmmmmmmmmppppee.....",
  "...eeffpppppppppppppppppppppppppppffee...",
  ".eeffffpppppppppppppppppppppppppppffffee.",
  "eefffffppppmmmmmmmmmmmmmmmmpppppppfffffee",
  "effffffpppppppppppppppppppppppppppffffffe",
  "eeeffffpppppppppppppppppppppppppppffffeee",
  "eeeeeffppppmmmmmmmmmmmmmmmmmmpppppffeeeee",
  "ecceeefpppppppppppppppppppppppppppfeeecce",
  "ecccceeepppppppppppppppppppppppppeeecccce",
  "eccccceeeepmmmmmmmmmmmmmpppppppeeeeccccce",
  "eccccccceeepppppppppppppppppppeeeccccccce",
  "eccccccccceeepppppppppppppppeeeccccccccce",
  "ecccccccccceeeepppppppppppeeeecccccccccce",
  "ecccccccccccceeepppppppppeeecccccccccccce",
  "ecccccccccccccceeepppppeeecccccccccccccce",
  "eccccccccccccccceeeepeeeeccccccccccccccce",
  "eccccccccccccccccceeeeeccccccccccccccccce",
  "ecccccccccccccccchhcechhcccccccccccccccce",
  "ecccccccccccccchhccccccchhcccccccccccccce",
  "ecccccccccccchhccccccccccchhcccccccccccce",
  "ecccccccccchhccccccccccccccchhcccccccccce",
  "eccccccchhhccccccccccccccccccchhhccccccce",
  "eccccchhccccccccccccccccccccccccchhccccce",
  "eccchhccccccccccccccccccccccccccccchhccce",
  "echhccccccccccccccccccccccccccccccccchhce",
  "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
];

/** A wallet under its owner's tag, in the leather it has in the scene. */
function Wallet({ whose, rows, leather, className }: { whose: string; rows: readonly string[]; leather: Record<string, string>; className: string }) {
  return (
    <div className={className}>
      <PixelLine text={whose} className="paid-tag" />
      <Sprite rows={rows} colours={{ ...COIN, ...leather }} />
    </div>
  );
}
const COIN = { o: "#d9782f", g: "#ffb556", h: "#fff2ca", s: "#e08a35", w: "#8a3a1c" };
const SAMS = { l: "#cf8656", b: "#9a5230", d: "#7c3f26", k: "#2a1410", y: "#ffce78" };
const RAES = { l: "#5fd2bd", b: "#1c8580", d: "#136069", k: "#06222b", y: "#ffce78" };

/** You stand on the left and the sender on the right, as in the scene. */
function MoneyIn() {
  return (
    <Night caption={BANDS.money.caption} className="paid-money">
      <Wallet whose="YOU" rows={WALLET} leather={RAES} className="paid-my-wallet" />
      <Sprite
        rows={LETTER}
        className="paid-open-letter"
        colours={{ e: "#c98a4a", f: "#8f5a33", p: "#fff9e5", c: "#ffe4ae", m: "#27a79a", h: "#e3b878" }}
      />
      <Wallet whose="@SAM" rows={EMPTY} leather={SAMS} className="paid-their-wallet" />
    </Night>
  );
}

const ORDER: Array<{ key: keyof typeof BANDS; picture: ReactNode }> = [
  { key: "price", picture: <PublicPage /> },
  { key: "address", picture: <EmailSignature /> },
  { key: "locked", picture: <PaidList /> },
  { key: "money", picture: <MoneyIn /> },
];

function Words({ band, number, right }: { band: Band; number: number; right: boolean }) {
  return (
    <div className={cn("flex flex-col gap-5", right && "lg:order-2")}>
      <PixelLine text={String(number)} className="h-12 w-auto self-start text-[var(--paid-number)]" />
      <h3 className="font-display text-hero-small font-extrabold tracking-[-0.02em] text-balance">{band.title}</h3>
      <p className="text-body text-pretty text-muted-foreground md:text-standfirst">{band.text}</p>
    </div>
  );
}

export function HowItWorks() {
  return (
    <section id="how" aria-labelledby="how-title" className="paid-bands flex scroll-mt-28 flex-col gap-16 md:gap-28">
      <div className="flex flex-col gap-8">
        <BandTitle id="how-title" line={HOW_LINE}>
          {HOW_TITLE}
        </BandTitle>
        <Walkthrough />
      </div>
      {ORDER.map(({ key, picture }, index) => {
        const right = index % 2 === 1;
        return (
          <article
            key={key}
            className={cn(
              // As wide as the pillars of the home page.
              "relative left-1/2 grid w-[min(calc(100vw-2rem),90rem)] -translate-x-1/2 items-center gap-8 lg:gap-14",
              right ? "lg:grid-cols-[minmax(0,1.9fr)_minmax(0,1fr)]" : "lg:grid-cols-[minmax(0,1fr)_minmax(0,1.9fr)]",
            )}
          >
            <Words band={BANDS[key]} number={index + 1} right={right} />
            {picture}
          </article>
        );
      })}
    </section>
  );
}
