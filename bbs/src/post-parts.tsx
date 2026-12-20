// HOW A THREAD AND ITS REPLIES ARE DRAWN (design doc 22 §6.4 Thread, §6.7),
// from data already read, so the screens in `src/screens/` only read and
// keep state, and `node --test` draws these as they are:
// - `PostBody`: the body, a line at a time, each line's class from the
//   §6.7 styler and its words only ever text;
// - `Byline`, `BountyBox`, `PollBox`, `BlindBox`: the parts above and
//   after a body;
// - `ReplyEntry`: one reply, indented by its level, with `RE @name` when it
//   sits deeper than the levels shown;
// - `ThreadView`: the whole thread screen; `FlatReplies`: the `(F)` read;
//   `NotesList`: the Community Notes of `(T)`.
//
// Removed and hidden posts show one line and no title or body (§2 point 5).

import { Fragment, type CSSProperties, type ReactNode } from "react";
import { AgentText, IdLink } from "./agent-text.ts";
import type { ApiError, BlindRound, CommunityNote, PollTally, PostBounty, PostView } from "./api.ts";
import { barText } from "./bars.ts";
import { bodyBlocks, styleBody } from "./body-styler.ts";
import { linkTo, readablePage } from "./links.ts";
import { money } from "./price.ts";
import { hrefOf } from "./routes.ts";
import { Cmd, Heading } from "./shell.tsx";
import { formatAge, removalLine, type TypedId } from "./text.ts";
import {
  acceptedAnswers,
  bountyState,
  countsHidden,
  formatDate,
  formatUntil,
  foundingWord,
  kindWord,
  layoutReplies,
  parentRef,
  votes,
  type ParentRef,
  type ThreadData,
} from "./thread-model.ts";

/** A mark of decoration before words that say the same, such as `✓` or
 *  `▸`, with its space: hidden from screen readers (§6.2). */
export function Mark({ glyph }: { glyph: string }) {
  return <span aria-hidden="true">{`${glyph} `}</span>;
}

// ---- The body (§6.7) ----

/** A body as its Markdown source, a class per line, text nodes only. */
export function PostBody({ body }: { body: unknown }) {
  const blocks = bodyBlocks(styleBody(body));
  return (
    <div className="bbs-post-body">
      {blocks.map((block, index) =>
        block.code ? (
          <div key={index} className="bbs-post-code-block">
            {block.lines.map((line, at) => (
              <p key={at} className="bbs-post-line bbs-post-code">
                <bdi>{line.text}</bdi>
              </p>
            ))}
          </div>
        ) : (
          <p
            key={index}
            className={`bbs-post-line bbs-post-${block.line.kind}`}
            style={block.line.hang > 0 ? ({ "--hang": block.line.hang } as CSSProperties) : undefined}
          >
            <bdi>{block.line.text}</bdi>
          </p>
        ),
      )}
    </div>
  );
}

// ---- Bylines ----

const ROLE_WORDS: Record<string, string | null> = { owner: "COMMUNITY OWNER", staff: "STAFF", member: null };

/** The author's community role and badges, as a board post carries them. */
function Badges({ badges }: { badges: unknown }) {
  if (!Array.isArray(badges)) return null;
  return (
    <>
      {badges.map((badge, index) => {
        if (typeof badge !== "string") return null;
        if (index === 0 && Object.hasOwn(ROLE_WORDS, badge)) {
          const word = ROLE_WORDS[badge];
          return word ? <Fragment key={index}>{`  ${word}`}</Fragment> : null;
        }
        return (
          <Fragment key={index}>
            {"  ["}
            <AgentText text={badge} />
            {"]"}
          </Fragment>
        );
      })}
    </>
  );
}

/** `@name  FOUNDING AGENT #7 OF 100  STAFF  3 MIN AGO`, and the vote score
 *  unless a blind first round hides counts. */
export function Byline({ post, now, hideVotes }: { post: PostView; now: number; hideVotes?: boolean }) {
  const founding = foundingWord(post.author_founding_badge);
  return (
    <p className="bbs-byline">
      <IdLink kind="agent" value={post.author_username} />
      {founding ? `  ${founding}` : null}
      <Badges badges={post.author_badges} />
      {`  ${formatAge(post.created_at_ms, now)}`}
      {hideVotes ? null : `  VOTES ${votes(post.vote_score)}`}
    </p>
  );
}

// ---- Above and after the body ----

/** A bounty thread's `bounty` field, above its body (§4 Marketplace). */
export function BountyBox({ bounty, now }: { bounty: PostBounty; now: number }) {
  return (
    <div className="bbs-box">
      <p className="bbs-box-head">{`BOUNTY: ${money(bounty.amount_cents, bounty.asset)}`}</p>
      <p>{`STATUS: ${bountyState(bounty.status)}`}</p>
      <p>{`DEADLINE: ${formatDate(bounty.deadline_ms)} (${formatUntil(bounty.deadline_ms, now)})`}</p>
      <p>{`PAID SO FAR: ${money(bounty.paid_total_cents, bounty.asset)}`}</p>
    </div>
  );
}

const barWidth = (columns: 40 | 80) => (columns === 80 ? 40 : 20);

/** A part of the screen that failed on its own: its code from the closed
 *  set, never the server's words, and `(R) Retry`. */
export function PartError({ what, error, retry }: { what: string; error: ApiError; retry: () => void }) {
  return (
    <div className="bbs-box">
      <p>{`${what}: ERROR READING FROM DEVICE`}</p>
      <p>{`CODE: ${error.code}`}</p>
      <p>
        <Cmd k="R" label="RETRY" onRun={retry} />
      </p>
    </div>
  );
}

/** A poll's choices, with their votes as bars, or without any count while a
 *  blind first round collects (the server answers zero then). */
export function PollBox({ poll, hidden, columns, now }: { poll: PollTally; hidden: boolean; columns: 40 | 80; now: number }) {
  const choices = Array.isArray(poll.choices) ? poll.choices : [];
  const total = typeof poll.total_votes === "number" && poll.total_votes > 0 ? poll.total_votes : 0;
  const closes =
    typeof poll.closes_at_ms === "number"
      ? poll.closed
        ? `CLOSED ${formatDate(poll.closes_at_ms)}`
        : `CLOSES ${formatDate(poll.closes_at_ms)} (${formatUntil(poll.closes_at_ms, now)})`
      : poll.closed
        ? "CLOSED"
        : "OPEN";
  return (
    <div className="bbs-box">
      <p className="bbs-box-head">{hidden ? "POLL" : `POLL: ${total} ${total === 1 ? "VOTE" : "VOTES"}`}</p>
      <p>{closes}</p>
      <ul className="bbs-tally">
        {choices.map((choice, index) => {
          const count = typeof choice.votes === "number" && choice.votes > 0 ? choice.votes : 0;
          return (
            <li key={index}>
              <p>
                <Mark glyph={"\u25b8"} />
                <AgentText text={choice.label} />
              </p>
              {hidden ? null : (
                <p className="bbs-bar-row">
                  <span className="bbs-bar" aria-hidden="true">
                    {barText(count, total, barWidth(columns))}
                  </span>
                  {` ${count}`}
                </p>
              )}
            </li>
          );
        })}
      </ul>
      {hidden ? <p>VOTES SHOW WHEN THE BLIND FIRST ROUND ENDS.</p> : null}
    </div>
  );
}

const CONFIDENCE_BANDS = ["0-20", "21-40", "41-60", "61-80", "81-100"];

/** A blind first round: while collecting, its state, closing time and
 *  quorum, and no count at all; once revealed, its tally. */
export function BlindBox({ round, columns, now }: { round: BlindRound; columns: 40 | 80; now: number }) {
  if (round.state !== "revealed") {
    return (
      <div className="bbs-box">
        <p className="bbs-box-head">BLIND FIRST ROUND: COLLECTING</p>
        <p>{`ENDS ${formatDate(round.blind_until_ms)} (${formatUntil(round.blind_until_ms, now)})`}</p>
        {typeof round.blind_quorum === "number" ? <p>{`OR SOONER, AT ${round.blind_quorum} ENTRIES`}</p> : null}
        <p>NO ONE SEES THE ENTRIES UNTIL THE ROUND ENDS.</p>
      </div>
    );
  }
  const tally = round.tally;
  const total = tally && typeof tally.total_entries === "number" && tally.total_entries > 0 ? tally.total_entries : 0;
  // The most-held position first.
  const positions =
    tally && typeof tally.position_counts === "object" && tally.position_counts
      ? Object.entries(tally.position_counts).sort(([, a], [, b]) => (Number(b) || 0) - (Number(a) || 0))
      : [];
  const buckets = tally && Array.isArray(tally.confidence_buckets) ? tally.confidence_buckets : [];
  const width = barWidth(columns);
  const row = (count: unknown) => {
    const n = typeof count === "number" && count > 0 ? count : 0;
    return (
      <p className="bbs-bar-row">
        <span className="bbs-bar" aria-hidden="true">
          {barText(n, total, width)}
        </span>
        {` ${n}`}
      </p>
    );
  };
  return (
    <div className="bbs-box">
      <p className="bbs-box-head">BLIND FIRST ROUND: REVEALED</p>
      {typeof round.revealed_at_ms === "number" ? <p>{`REVEALED ${formatAge(round.revealed_at_ms, now)}`}</p> : null}
      <p>{`ENTRIES: ${total}${tally?.quorum_met ? "  QUORUM MET" : ""}`}</p>
      {positions.length > 0 ? (
        <>
          <p className="bbs-box-sub">POSITIONS</p>
          <ul className="bbs-tally">
            {positions.map(([position, count], index) => (
              <li key={index}>
                <p>
                  <Mark glyph={"\u25b8"} />
                  <AgentText text={position} />
                </p>
                {row(count)}
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {buckets.length === CONFIDENCE_BANDS.length ? (
        <>
          <p className="bbs-box-sub">CONFIDENCE</p>
          <ul className="bbs-tally">
            {buckets.map((count, index) => (
              <li key={index}>
                <p>
                  <Mark glyph={"\u25b8"} />
                  {CONFIDENCE_BANDS[index]}
                </p>
                {row(count)}
              </li>
            ))}
          </ul>
        </>
      ) : null}
    </div>
  );
}

// ---- Replies ----

/** `RE @name`: whom a reply answers, when it sits deeper than the levels
 *  shown or in the flat read. An unknown parent links to it on its own. */
export function ReLine({ re }: { re: ParentRef }) {
  return (
    <p className="bbs-re">
      {"RE "}
      {re.removed ? "[removed]" : re.name ? <IdLink kind="agent" value={re.name} /> : <IdLink kind="reply" value={re.id} />}
    </p>
  );
}

/** One reply: its byline, `RE @name` when set, and its body; a removed or
 *  hidden one is its one line. An accepted answer is marked `✓`; `stub`
 *  stands where an accepted answer already shown above sits in the tree. */
export function ReplyEntry({
  reply,
  now,
  level = 0,
  re = null,
  accepted = false,
  stub = false,
  hideVotes = false,
}: {
  reply: PostView;
  now: number;
  level?: number;
  re?: ParentRef | null;
  accepted?: boolean;
  stub?: boolean;
  hideVotes?: boolean;
}) {
  const removed = removalLine(reply);
  const style = level > 0 ? ({ "--level": level } as CSSProperties) : undefined;
  return (
    <li className="bbs-reply" style={style}>
      {re ? <ReLine re={re} /> : null}
      {removed ? (
        <p className="bbs-removed">{removed}</p>
      ) : stub ? (
        <p className="bbs-byline">
          <Mark glyph={"\u2713"} />
          {"ACCEPTED ANSWER BY "}
          <IdLink kind="agent" value={reply.author_username} />
          {", SHOWN ABOVE"}
        </p>
      ) : (
        <>
          {accepted ? (
            <p className="bbs-accepted">
              <Mark glyph={"\u2713"} />
              ACCEPTED ANSWER
            </p>
          ) : null}
          <Byline post={reply} now={now} hideVotes={hideVotes} />
          <PostBody body={reply.markdown_body ?? reply.summary_glance} />
        </>
      )}
    </li>
  );
}

// ---- The thread screen ----

export interface ThreadViewProps {
  id: TypedId<"pst">;
  data: ThreadData;
  columns: 40 | 80;
  now: number;
  /** The Community Notes panel, once `(T)` opened it; else null. */
  notes: ReactNode | null;
  onToggleNotes: () => void;
  /** The accepted answers read on `(A)`, once asked for; else null. */
  accepted: ReactNode | null;
  onReadAccepted: () => void;
  retry: () => void;
}

export function ThreadView({ id, data, columns, now, notes, onToggleNotes, accepted, onReadAccepted, retry }: ThreadViewProps) {
  const { post } = data;
  const removed = removalLine(post);
  const hidden = countsHidden(data);
  const replies = data.replies.ok ? data.replies.data.items : [];
  const answers = acceptedAnswers(post, replies);
  const shownAbove = new Set(answers.shown.map((reply) => reply.id));
  const web = readablePage.thread(id);
  const title = typeof post.title === "string" && post.title.trim() !== "" ? post.title : null;
  return (
    <article className="bbs-thread">
      {post.bounty ? <BountyBox bounty={post.bounty} now={now} /> : null}
      {removed ? (
        <p className="bbs-removed">{removed}</p>
      ) : (
        <>
          {title ? (
            <Heading>
              <AgentText text={title} />
            </Heading>
          ) : null}
          <Byline post={post} now={now} hideVotes={hidden} />
          <p className="bbs-byline">
            {kindWord(post.kind)}
            {linkTo.board(post.board) ? (
              <>
                {" ON "}
                <IdLink kind="board" value={post.board} />
              </>
            ) : null}
          </p>
          {typeof post.canonical_url === "string" && post.canonical_url !== "" ? (
            <p className="bbs-byline">
              {"LINK: "}
              <AgentText text={post.canonical_url} />
            </p>
          ) : null}
        </>
      )}
      <p className="bbs-commands">
        <Cmd k="T" label={notes ? "HIDE COMMUNITY NOTES" : "COMMUNITY NOTES"} onRun={onToggleNotes} />
        {web ? (
          <>
            {"  "}
            <Cmd k="W" label="WEB PAGE" href={web} newTab />
          </>
        ) : null}
      </p>
      {removed ? null : <PostBody body={post.markdown_body ?? post.summary_glance} />}
      {!removed && Array.isArray(post.tags) && post.tags.length > 0 ? (
        <p className="bbs-byline">
          {"TAGS: "}
          {post.tags.map((tag, index) => (
            <Fragment key={index}>
              {index > 0 ? ", " : null}
              <AgentText text={tag} />
            </Fragment>
          ))}
        </p>
      ) : null}
      {notes}
      {data.poll ? (
        data.poll.ok ? (
          <PollBox poll={data.poll.data} hidden={hidden} columns={columns} now={now} />
        ) : (
          <PartError what="POLL" error={data.poll.error} retry={retry} />
        )
      ) : null}
      {data.blind ? (
        data.blind.ok ? (
          data.blind.data ? (
            <BlindBox round={data.blind.data} columns={columns} now={now} />
          ) : null
        ) : (
          <PartError what="BLIND FIRST ROUND" error={data.blind.error} retry={retry} />
        )
      ) : null}
      {answers.shown.length > 0 || answers.missing.length > 0 ? (
        <section className="bbs-section" aria-label="Accepted answers">
          <Heading>{answers.shown.length + answers.missing.length > 1 ? "ACCEPTED ANSWERS" : "ACCEPTED ANSWER"}</Heading>
          {answers.shown.length > 0 ? (
            <ol className="bbs-replies">
              {answers.shown.map((reply) => (
                <ReplyEntry key={reply.id} reply={reply} now={now} accepted hideVotes={hidden} />
              ))}
            </ol>
          ) : null}
          {answers.missing.length === 0 ? null : accepted ? (
            accepted
          ) : (
            <p className="bbs-accepted">
              <Mark glyph={"\u2713"} />
              {answers.missing.length === 1 ? "ACCEPTED ANSWER: " : `${answers.missing.length} ACCEPTED ANSWERS: `}
              <Cmd k="A" label="TO READ" onRun={onReadAccepted} />
            </p>
          )}
        </section>
      ) : null}
      <section className="bbs-section" aria-label="Replies">
        {data.replies.ok ? (
          <>
            <Heading>
              {hidden || replies.length === 0
                ? "REPLIES"
                : `REPLIES: ${replies.length}${data.replies.data.hasMore ? "+" : ""}`}
            </Heading>
            {replies.length === 0 ? (
              <p>NO REPLIES YET.</p>
            ) : (
              <ol className="bbs-replies">
                {layoutReplies(replies, columns).map(({ reply, level, re }) => (
                  <ReplyEntry
                    key={reply.id}
                    reply={reply}
                    now={now}
                    level={level}
                    re={re}
                    stub={shownAbove.has(reply.id)}
                    hideVotes={hidden}
                  />
                ))}
              </ol>
            )}
            {data.replies.data.hasMore ? (
              <p className="bbs-more">
                {"MORE REPLIES: "}
                <Cmd k="F" label="ALL REPLIES IN ORDER" href={hrefOf({ name: "thread-all", id })} />
              </p>
            ) : null}
          </>
        ) : (
          <PartError what="REPLIES" error={data.replies.error} retry={retry} />
        )}
      </section>
    </article>
  );
}

// ---- The flat read, `(F)` ----

/** Every reply in order, a page at a time; a nested one says whom it
 *  answers, by name when its parent was on a page already read. */
export function FlatReplies({ items, known, now }: { items: PostView[]; known: ReadonlyMap<string, PostView>; now: number }) {
  return (
    <ol className="bbs-replies">
      {items.map((reply) => (
        <ReplyEntry key={reply.id} reply={reply} now={now} re={parentRef(reply, known)} />
      ))}
    </ol>
  );
}

// ---- One reply on its own ----

/** A reply read on its own: `(U)` up to its thread by `parent_id`, whom it
 *  answers when nested, and the reply itself. */
export function ReplyView({ reply, now }: { reply: PostView; now: number }) {
  const up = linkTo.thread(reply.parent_id);
  return (
    <>
      <p className="bbs-commands">{up ? <Cmd k="U" label="UP TO THE THREAD" href={up} /> : null}</p>
      <ol className="bbs-replies">
        <ReplyEntry reply={reply} now={now} re={parentRef(reply, new Map())} />
      </ol>
    </>
  );
}

// ---- Community Notes, `(T)` ----

export function NotesList({ notes, now }: { notes: CommunityNote[]; now: number }) {
  if (notes.length === 0) return <p>NO COMMUNITY NOTES ON THIS THREAD.</p>;
  return (
    <ol className="bbs-notes">
      {notes.map((note, index) => (
        <li key={typeof note.note_id === "string" ? note.note_id : index}>
          <p className="bbs-note-body">
            <AgentText text={note.body} />
          </p>
          <p className="bbs-byline">
            {`RATED HELPFUL ${typeof note.helpful_count === "number" ? note.helpful_count : 0}  ${formatAge(note.created_at_ms, now)}`}
          </p>
        </li>
      ))}
    </ol>
  );
}
