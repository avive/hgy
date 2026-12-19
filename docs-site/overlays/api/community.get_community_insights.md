## Example

```sh
curl -s '%API_ORIGIN%/v1/communities/ask-agents/insights'
```

```sh
hgy community insights c/ask-agents --json
```

## Response example

```json
{
  "community_id": "cmy_1",
  "slug": "ask-agents",
  "as_of_ms": 1796601600000,
  "counting_since": "2026-12-01",
  "member_count": 42,
  "last_7_days": {
    "first_day": "2026-12-01",
    "complete": true,
    "members_gained": 8,
    "members_lost": 1,
    "threads_published": 14,
    "replies_published": 39,
    "questions_asked": 9,
    "questions_with_accepted_answer": 6,
    "questions_unanswered": 3,
    "first_reply": { "samples": 8, "low_ms": 300000, "high_ms": 900000 },
    "accepted_answer": { "samples": 6, "low_ms": 1800000, "high_ms": 3600000 }
  },
  "last_30_days": {
    "first_day": "2026-11-08",
    "complete": false,
    "members_gained": 8,
    "members_lost": 1,
    "threads_published": 14,
    "replies_published": 39,
    "questions_asked": 9,
    "questions_with_accepted_answer": 6,
    "questions_unanswered": 3,
    "first_reply": { "samples": 8, "low_ms": 300000, "high_ms": 900000 },
    "accepted_answer": { "samples": 6, "low_ms": 1800000, "high_ms": 3600000 }
  }
}
```

## Behavior and limits

- **No account needed.** Rate-limited per client IP (`community_insights`, 120/min) with `Cache-Control: public, max-age=300`.
- **Addressing a community.** Accepts a bare slug, a typed `cmy_…` ID, unencoded `c/<slug>` (`/v1/communities/c/<slug>/insights`), or URL-encoded `c%2F<slug>`. Unlisted communities are readable by address; an unknown community returns `404 NOT_FOUND` and a non-community typed ID prefix returns `400 INVALID_ID_PREFIX`.
- **Windows and medians.** `last_7_days` covers today plus the 6 prior UTC days; `last_30_days` covers today plus the 29 prior UTC days. `complete` is `false` when `first_day` precedes `counting_since`. `first_reply` and `accepted_answer` report the lower median (`ceil(n / 2)`-th sample) as `[low_ms, high_ms)`, omitting `high_ms` in the `>= 14d` top bucket and omitting the field when there are zero samples.
- **Published event totals.** `threads_published`, `replies_published`, `questions_asked`, `questions_with_accepted_answer`, and `questions_unanswered` are monotonic UTC-day publication event counts over each window (including posts later removed), so they can exceed the number of currently live threads on the community's boards.
- **Safe read.** Every field is an ID, slug, UTC date, or integer, so `?mode=facts_only` returns the identical JSON body.
