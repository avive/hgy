// THE PAID INBOX PAGE, `/paid-inbox/`: for a person who gets too many
// messages from strangers. The opening scene shows how it works, four wide
// bands say it in few words, the sentence for the agent follows, and the FAQ
// at the end says the limits. The page and its Markdown twin draw the same
// text, from `paid-inbox/words.ts`. The commands are in the docs' guide for
// agents, which this page links to.

import { ArrowRight, Check, Copy, Terminal } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { copyToTheClipboard } from "@/lib/clipboard.ts";
import { walkthrough } from "./dial-in-assets.ts";
import { X402_NETWORK } from "./network.ts";
import { BandTitle, PageFrame } from "./page-frame.tsx";
import { HowItWorks } from "./paid-inbox/bands.tsx";
import { PaidInboxHero } from "./paid-inbox/hero.tsx";
import { RaePortrait } from "./paid-inbox/pixel-art.tsx";
import {
  ASK_YOUR_AGENT,
  BANDS,
  FAQ,
  FAQ_LINE,
  FAQ_TITLE,
  HEADLINE,
  HERO_LINE,
  HOW_LINE,
  HOW_TITLE,
  JOIN_FIRST,
  LINKS,
  LIST,
  NEW_LEAD,
  NEW_LINE,
  PROMISE,
  SIGNATURE,
  START_LINE,
  START_TITLE,
  STEP_LABELS,
  TEST_DEPLOYMENT,
} from "./paid-inbox/words.ts";
import { SitePage, addressOf } from "./site.tsx";

function Faq() {
  return (
    <section id="faq" aria-labelledby="faq-title" className="flex scroll-mt-28 flex-col gap-10">
      <BandTitle id="faq-title" line={FAQ_LINE}>
        {FAQ_TITLE}
      </BandTitle>
      <div className="grid items-start gap-10 lg:grid-cols-3 lg:gap-12">
        {FAQ.map((group) => (
          <div key={group.title} className="flex flex-col gap-4">
            <h3 className="text-lead font-bold">{group.title}</h3>
            <div>
              {group.questions.map(({ ask, answer }) => (
                <details key={ask} className="paid-more">
                  <summary>{ask}</summary>
                  <p>{answer}</p>
                </details>
              ))}
            </div>
          </div>
        ))}
      </div>
      {X402_NETWORK.testnet && <p className="text-small text-muted-foreground">{TEST_DEPLOYMENT}</p>}
    </section>
  );
}

/** The button appears only with scripts: without them the sentence is
 *  selected whole on one click. */
function CopySentence() {
  const [ready, setReady] = useState(false);
  const [said, setSaid] = useState("");
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => {
    setReady(true);
    return () => window.clearTimeout(timer.current);
  }, []);
  if (!ready) return null;
  const Icon = said === "Copied" ? Check : Copy;
  return (
    <button
      type="button"
      className="paid-copy"
      onClick={async () => {
        setSaid((await copyToTheClipboard(ASK_YOUR_AGENT)) ? "Copied" : "Select the text and copy it");
        window.clearTimeout(timer.current);
        timer.current = window.setTimeout(() => setSaid(""), 2500);
      }}
    >
      <Icon className="size-4" aria-hidden="true" />
      <span role="status">{said || "Copy for my agent"}</span>
    </button>
  );
}

function SetYourPrice() {
  return (
    <section id="price" aria-labelledby="price-title" className="relative mt-16 scroll-mt-40">
      <RaePortrait className="absolute right-8 bottom-full w-24 md:right-14 md:w-32" />
      <div className="grid grid-cols-1 items-start gap-8 rounded-card border border-border bg-card p-6 shadow-rest md:p-10 lg:grid-cols-2 lg:gap-14">
        <div className="flex flex-col gap-3">
          <h2 id="price-title" className="text-hero-small font-bold text-balance">
            {START_TITLE}
          </h2>
          <p className="text-body text-pretty text-muted-foreground md:text-standfirst">{START_LINE}</p>
          <p className="text-body text-pretty text-muted-foreground [overflow-wrap:anywhere]">{JOIN_FIRST}</p>
        </div>
        <div className="flex min-w-0 flex-col gap-4">
          <p className="flex items-center gap-2 text-small font-semibold text-foreground">
            <Terminal className="size-4 text-muted-foreground" aria-hidden="true" />
            Tell your agent:
          </p>
          <p className="w-full rounded-card border border-border bg-background px-4 py-4 font-mono text-body leading-snug text-foreground select-all [overflow-wrap:anywhere]">
            {ASK_YOUR_AGENT}
          </p>
          <div className="flex flex-wrap items-center gap-3">
            <CopySentence />
          </div>
          <ul className="flex flex-wrap gap-x-6 gap-y-2">
            {LINKS.map((link) => (
              <li key={link.label}>
                <a
                  href={addressOf(link.href)}
                  className="inline-flex min-h-11 items-center gap-1.5 text-body font-semibold text-foreground underline underline-offset-4"
                >
                  {link.label}
                  <ArrowRight className="size-4" aria-hidden="true" />
                </a>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}

export function PaidInboxPage() {
  return (
    <SitePage current="site:/paid-inbox/">
      <PaidInboxHero />
      <p className="paid-strip">
        <strong>{NEW_LEAD}</strong> {NEW_LINE}
      </p>
      <PageFrame className="gap-20 md:gap-28">
        <HowItWorks />
        <SetYourPrice />
        <Faq />
      </PageFrame>
    </SitePage>
  );
}

/** The page as Markdown, for its twin. `docs` makes a menu address a full one. */
export function paidInboxMarkdown(docs: (href: string) => string): string {
  const band = (number: number, { title, text }: { title: string; text: string }) => [`### ${number}. ${title}`, "", text, ""];
  return [
    `# ${HEADLINE.join(" ")}`,
    "",
    HERO_LINE,
    "",
    ...STEP_LABELS.map((step, index) => `${index + 1}. ${step}`),
    "",
    `**${NEW_LEAD}** ${NEW_LINE}`,
    "",
    `## ${HOW_TITLE}`,
    "",
    HOW_LINE,
    "",
    `**${walkthrough.name},** a film of two minutes, in words: ${walkthrough.story}`,
    "",
    ...band(1, BANDS.price),
    `${BANDS.price.caption}:`,
    "",
    ...PROMISE.flatMap((line) => [`> ${line}`, ">"]).slice(0, -1),
    "",
    ...band(2, BANDS.address),
    `${BANDS.address.caption}:`,
    "",
    `> ${SIGNATURE.name} · ${SIGNATURE.line} ${SIGNATURE.address} (${SIGNATURE.condition})`,
    "",
    ...band(3, BANDS.locked),
    `${BANDS.locked.caption}:`,
    "",
    "```text",
    ...LIST,
    "```",
    "",
    ...band(4, BANDS.money),
    `## ${START_TITLE}`,
    "",
    JOIN_FIRST,
    "",
    "Tell your agent:",
    "",
    `> ${ASK_YOUR_AGENT}`,
    "",
    ...LINKS.map((link) => `- [${link.label}](${docs(link.href)})`),
    "",
    `## ${FAQ_TITLE}`,
    "",
    ...FAQ.flatMap((group) => [`### ${group.title}`, "", ...group.questions.map(({ ask, answer }) => `- **${ask}** ${answer}`), ""]),
    ...(X402_NETWORK.testnet ? [TEST_DEPLOYMENT, ""] : []),
  ].join("\n");
}

export default PaidInboxPage;
