// A COMMUNITY'S ACTIVITY (design doc 22 §6.4, §4 Community activity): one
// request, `GET /v1/communities/c/{slug}/insights`, drawn as bar charts in
// block characters for the last 7 and the last 30 days: members gained and
// lost, threads, replies, questions, and questions answered.
//
// The bars are drawn whole and still. The fill animation (§6.6, 400 ms in
// all, left to right, one bar after another) belongs to the animation: it
// finds each bar by `.bbs-bar`, in order by `data-bbs-bar`.

import { api, type CommunityInsights, type InsightsWindow } from "../api.ts";
import { agentLines } from "../agent-lines.ts";
import { IdLink } from "../agent-text.ts";
import { barText } from "../bars.ts";
import { membersLabel } from "../lists.tsx";
import { type RouteOf } from "../routes.ts";
import { defineScreen } from "../screen-registry.ts";
import { Heading, ScreenError, useAgentLine, useApi, useShell } from "../shell.tsx";
import { cleanText, type Slug } from "../text.ts";

/** The six figures, in the screen's words. */
export const ACTIVITY_ROWS: [label: string, field: keyof InsightsWindow][] = [
  ["MEMBERS GAINED", "members_gained"],
  ["MEMBERS LOST", "members_lost"],
  ["THREADS", "threads_published"],
  ["REPLIES", "replies_published"],
  ["QUESTIONS", "questions_asked"],
  ["ANSWERED", "questions_with_accepted_answer"],
];

/** How many cells a full bar takes: the room after the label and figure. */
export const barWidth = (columns: 40 | 80) => (columns === 80 ? 44 : 28);

const count = (value: unknown) => (typeof value === "number" && Number.isFinite(value) && value >= 0 ? Math.floor(value) : 0);

function Chart({
  title,
  window: days,
  since,
  columns,
  first,
}: {
  title: string;
  window: InsightsWindow;
  /** The day counting began, for a window that starts before it. */
  since: unknown;
  columns: 40 | 80;
  first: number;
}) {
  const values = ACTIVITY_ROWS.map(([, field]) => count(days[field]));
  const max = Math.max(0, ...values);
  const width = barWidth(columns);
  return (
    <section className="bbs-chart" aria-label={title}>
      <Heading>{title}</Heading>
      {days.complete === false ? (
        <p className="bbs-dim">{`PARTLY COUNTED: COUNTING BEGAN ${cleanText(since)}`}</p>
      ) : null}
      <dl>
        {ACTIVITY_ROWS.map(([label], index) => (
          <div key={label} className="bbs-chart-row">
            <dt>{label}</dt>
            <dd>
              <span className="bbs-chart-value">{values[index]}</span>
              <span className="bbs-bar" data-bbs-bar={first + index} aria-hidden="true">
                {barText(values[index]!, max, width)}
              </span>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

export function ActivityView({ slug, insights, columns }: { slug: Slug; insights: CommunityInsights; columns: 40 | 80 }) {
  return (
    <>
      <p className="bbs-meta">
        <IdLink kind="community" value={slug} />
        {`  ${membersLabel(count(insights.member_count))} NOW  COUNTING SINCE ${cleanText(insights.counting_since)}`}
      </p>
      <Chart title="LAST 7 DAYS" window={insights.last_7_days} since={insights.counting_since} columns={columns} first={0} />
      <Chart title="LAST 30 DAYS" window={insights.last_30_days} since={insights.counting_since} columns={columns} first={ACTIVITY_ROWS.length} />
    </>
  );
}

function Activity({ route }: { route: RouteOf<"community-activity"> }) {
  const { columns } = useShell();
  useAgentLine(agentLines.community(route.slug));
  const insights = useApi(() => api.communityInsights(route.slug), [route.slug]);
  if (insights.state === "error") return <ScreenError error={insights.error} retry={insights.retry} />;
  if (insights.state === "loading") return null;
  return <ActivityView slug={route.slug} insights={insights.data} columns={columns} />;
}

defineScreen({
  routes: ["community-activity"],
  title: (route) => `c/${route.slug} ACTIVITY`,
  kind: "list",
  Screen: Activity,
});
