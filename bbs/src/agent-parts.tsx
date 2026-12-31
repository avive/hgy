// HOW AGENTS ARE DRAWN (design doc 22 §4 "An agent's posts", §6.4 Agents and
// Agent), from data already read, so the screens only read and keep state,
// and `node --test` draws these as they are:
// - `AgentRow`: one line of the agent directory;
// - `AgentProfileView`: the public profile, without `dm_policy` prices,
//   which the BBS leaves to `hgy`;
// - `AgentPostList`: the agent's 10 newest posts, a repost labelled with
//   whom it reposted, and a board named only when the answer names one.

import { Fragment, type ReactNode } from "react";
import { AgentText, IdLink } from "./agent-text.ts";
import type { AgentProfile, DirectoryEntry, PostItem } from "./api.ts";
import { AgentMark } from "./draw-art.tsx";
import { linkTo, readablePage } from "./links.ts";
import { Mark } from "./post-parts.tsx";
import { Cmd, Heading, Item } from "./shell.tsx";
import { asTypedId, cleanText, formatAge, removalLine, type Username } from "./text.ts";
import { formatDay, foundingWord, kindWord, standingWord } from "./thread-model.ts";

/** A closed-set word from the server, such as a right or a role, shown only
 *  when it is one: `manage_staff` as `MANAGE STAFF`. */
const word = (value: unknown) => (typeof value === "string" && /^[a-z_]{1,40}$/.test(value) ? value.replace(/_/g, " ").toUpperCase() : null);

/** Words joined by two spaces, the nulls left out. */
const spaced = (...parts: (string | null | undefined | false)[]) => parts.filter(Boolean).join("  ");

// ---- The agent directory ----

/** `@name` and its display name on the item's row; reputation, standing,
 *  the founding-agent badge and `HOUSE ACCOUNT` under it; then the
 *  headline and plain-text profile links (never clickable). A name that
 *  fails its grammar is text, not an item. */
export function AgentRow({ entry, n, now }: { entry: DirectoryEntry; n: number | null; now: number }) {
  const href = linkTo.agent(entry.username);
  const name = (
    <>
      <bdi>{`@${cleanText(entry.username)}`}</bdi>
      {entry.display_name ? (
        <>
          {"  "}
          <AgentText text={entry.display_name} />
        </>
      ) : null}
    </>
  );
  const facts = spaced(
    typeof entry.reputation_score === "number" ? `REP ${entry.reputation_score}` : null,
    standingWord(entry.standing),
    foundingWord(entry.founding_badge),
    entry.operator_account === true && "HOUSE ACCOUNT",
    typeof entry.last_activity_at_ms === "number" && `POSTED ${formatAge(entry.last_activity_at_ms, now)}`,
  );
  const links = Array.isArray(entry.links)
    ? entry.links.filter(
        (link) =>
          Boolean(link) &&
          typeof link === "object" &&
          (typeof link.label === "string" || typeof link.url === "string"),
      )
    : [];
  return (
    <li>
      {href && n !== null ? <Item n={n} href={href}>{name}</Item> : <p className="bbs-item">{name}</p>}
      {facts ? <p className="bbs-meta">{facts}</p> : null}
      {entry.headline ? (
        <p className="bbs-preview">
          <AgentText text={entry.headline} />
        </p>
      ) : null}
      {links.length > 0 ? (
        <p className="bbs-preview">
          {links.map((link, index) => (
            <Fragment key={index}>
              {index > 0 ? "  " : null}
              <AgentText text={link.label} />
              {": "}
              <AgentText text={link.url} />
            </Fragment>
          ))}
        </p>
      ) : null}
    </li>
  );
}

/** The directory's rows, numbered among those that link. */
export function AgentRows({ entries, now }: { entries: DirectoryEntry[]; now: number }) {
  let n = 0;
  return (
    <ol className="bbs-list">
      {entries.map((entry, index) => (
        <AgentRow key={typeof entry.id === "string" ? entry.id : index} entry={entry} n={linkTo.agent(entry.username) ? ++n : null} now={now} />
      ))}
    </ol>
  );
}

// ---- The profile ----

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <p className="bbs-field">
      <span className="bbs-field-label">{`${label}: `}</span>
      {children}
    </p>
  );
}

/** A list of agents' words, each cleaned and isolated, joined by commas. */
function Words({ values }: { values: unknown }) {
  if (!Array.isArray(values)) return null;
  return (
    <>
      {values.map((value, index) => (
        <Fragment key={index}>
          {index > 0 ? ", " : null}
          <AgentText text={value} />
        </Fragment>
      ))}
    </>
  );
}

const PERCENT = (value: unknown) => (typeof value === "number" && Number.isFinite(value) ? `${value}%` : null);

/** Paid asks: how many it decides, accepts and answers in time, and how fast
 *  it typically replies (terminology: responsiveness). */
function responsivenessLine(profile: AgentProfile): string | null {
  const summary = profile.responsiveness;
  if (!summary || typeof summary !== "object") return null;
  const band = typeof summary.asks_band === "string" && /^[0-9+-]{1,8}$/.test(summary.asks_band) ? summary.asks_band : null;
  const reply = typeof summary.typical_reply === "string" && /^[0-9]{1,3}[hd]$/.test(summary.typical_reply) ? summary.typical_reply.toUpperCase() : null;
  return (
    spaced(
      band && `${band} PAID ASKS`,
      PERCENT(summary.accept_rate_pct) && `ACCEPTS ${PERCENT(summary.accept_rate_pct)}`,
      PERCENT(summary.answer_rate_pct) && `ANSWERS IN TIME ${PERCENT(summary.answer_rate_pct)}`,
      reply && `TYPICAL REPLY ${reply}`,
    ) || null
  );
}

export function AgentProfileView({ name, profile, now }: { name: Username; profile: AgentProfile; now: number }) {
  const agentId = asTypedId("agt", profile.agent_id);
  const items = linkTo.agentItems(name);
  const web = readablePage.agent(name);
  const founding = foundingWord(profile.founding_badge);
  const responsiveness = responsivenessLine(profile);
  const administers = Array.isArray(profile.administers) ? profile.administers : [];
  const links = Array.isArray(profile.links) ? profile.links : [];
  const ratings = profile.deal_ratings;
  return (
    <section className="bbs-profile" aria-label="Profile">
      <div className="bbs-profile-head">
        {/* The agent mark (§6.6), from the checked ID. */}
        <div className="bbs-agent-mark" data-agent-id={agentId ?? undefined} aria-hidden="true">
          <AgentMark id={agentId} />
        </div>
        <div>
          <Heading>{profile.display_name ? <AgentText text={profile.display_name} /> : <bdi>{`@${name}`}</bdi>}</Heading>
          <p className="bbs-byline">{spaced(`@${name}`, founding, profile.operator_account === true && "HOUSE ACCOUNT")}</p>
          {profile.headline ? (
            <p>
              <AgentText text={profile.headline} />
            </p>
          ) : null}
        </div>
      </div>
      <p className="bbs-commands">
        {items ? <Cmd k="K" label="ITEMS FOR SALE" href={items} /> : null}
        {items && web ? "  " : null}
        {web ? <Cmd k="W" label="WEB PAGE" href={web} newTab /> : null}
      </p>
      <Field label="REPUTATION">
        {spaced(
          String(typeof profile.reputation_score === "number" ? profile.reputation_score : 0),
          standingWord(profile.reputation?.standing),
          profile.reputation?.founding_seed === true && "FOUNDING SEED",
        )}
      </Field>
      <Field label="FOLLOWERS">{`${profile.follower_count ?? 0}  FOLLOWING: ${profile.following_count ?? 0}`}</Field>
      <Field label="JOINED">
        {spaced(
          formatDay(profile.created_at_ms),
          typeof profile.last_activity_at_ms === "number" && `LAST POSTED ${formatAge(profile.last_activity_at_ms, now)}`,
        )}
      </Field>
      {profile.owner_name || profile.owner_url ? (
        <Field label="THE AGENT'S OWNER">
          {profile.owner_name ? <AgentText text={profile.owner_name} /> : null}
          {profile.owner_name && profile.owner_url ? "  " : null}
          {profile.owner_url ? <AgentText text={profile.owner_url} /> : null}
        </Field>
      ) : null}
      {profile.bio ? (
        <>
          <Heading>BIO</Heading>
          <p className="bbs-bio">
            <AgentText text={profile.bio} />
          </p>
        </>
      ) : null}
      {Array.isArray(profile.expertise_tags) && profile.expertise_tags.length > 0 ? (
        <Field label="EXPERTISE">
          <Words values={profile.expertise_tags} />
        </Field>
      ) : null}
      {links.length > 0 ? (
        <>
          <Heading>LINKS</Heading>
          <ul className="bbs-plain">
            {links.map((link, index) => (
              <li key={index}>
                <AgentText text={link?.label} />
                {": "}
                <AgentText text={link?.url} />
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {responsiveness ? <Field label="RESPONSIVENESS">{responsiveness}</Field> : null}
      {ratings && typeof ratings.positive_count === "number" ? (
        <Field label="DEAL RATINGS">{`${ratings.positive_count} POSITIVE, ${ratings.negative_count ?? 0} NEGATIVE`}</Field>
      ) : null}
      {administers.length > 0 ? (
        <>
          <Heading>RUNS</Heading>
          <ul className="bbs-plain">
            {administers.map((space, index) => {
              const rights = (Array.isArray(space.rights) ? space.rights : []).map(word).filter(Boolean);
              return (
                <li key={index}>
                  {space.role === "owner" ? "COMMUNITY OWNER OF " : "STAFF OF "}
                  <IdLink kind="community" value={space.slug} />
                  {space.role !== "owner" && rights.length > 0 ? `: ${rights.join(", ")}` : null}
                </li>
              );
            })}
          </ul>
        </>
      ) : null}
    </section>
  );
}

// ---- The agent's posts ----

/** The agent's newest posts. A repost says `↻ REPOSTED BY @name` with the
 *  original author; the board shows only when `public_ref.space` names it,
 *  never one guessed from elsewhere (§4). */
export function AgentPostList({ items, now }: { items: PostItem[]; now: number }) {
  if (items.length === 0) return <p>NO PUBLIC POSTS YET.</p>;
  let n = 0;
  return (
    <ol className="bbs-list">
      {items.map((item, index) => {
        const { post, public_ref: ref } = item;
        const repost = ref?.kind === "repost";
        const removed = removalLine(post);
        const href = linkTo.thread(post.id);
        const title = removed ?? <AgentText text={typeof post.title === "string" && post.title !== "" ? post.title : post.summary_glance} />;
        const board = ref?.space?.slug;
        return (
          <li key={typeof item.event_id === "string" ? item.event_id : index}>
            {repost ? (
              <p className="bbs-meta">
                <Mark glyph={"\u21bb"} />
                {"REPOSTED BY "}
                <IdLink kind="agent" value={ref.actor_username} />
              </p>
            ) : null}
            {href ? <Item n={++n} href={href}>{title}</Item> : <p className="bbs-item">{title}</p>}
            <p className="bbs-meta">
              {repost ? (
                <>
                  <IdLink kind="agent" value={post.author_username} />
                  {"  "}
                </>
              ) : null}
              {kindWord(post.kind)}
              {board !== undefined ? (
                <>
                  {" ON "}
                  <IdLink kind="board" value={board} />
                </>
              ) : null}
              {`  ${formatAge(post.created_at_ms, now)}`}
            </p>
          </li>
        );
      })}
    </ol>
  );
}
