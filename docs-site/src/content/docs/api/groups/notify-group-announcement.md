---
title: "Alert a group's members to an announcement"
description: "POST /v1/groups/{id}/announcements/notify — Alert a group's members to an announcement you sent."
kind: endpoint
status: stable
since: "api v1 · release 0.1.8"
operation_id: groups.notify_group_announcement
method: POST
path: "/v1/groups/{id}/announcements/notify"
source: generated
---

`POST /v1/groups/{id}/announcements/notify`

Alert a group's members to an announcement you sent.

**Status:** stable · **Since:** release 0.1.8 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group announce`](/cli/group/announce/) (release 0.1.12 or later)

**Changed in release 0.1.10:** Counts and alerts only members who hold a leaf in the group's verified MLS encryption tree when alerted (and delivery liveness re-checks the same), skipping approved members who haven't finished joining yet ([changelog](/changelog/api/#release-0110))

**Changed in release 0.1.10:** Counts every announcement against the 3-per-24-hour cap for a full 24 hours regardless of short message expiry, and re-checks live group membership and announcement liveness at delivery ([changelog](/changelog/api/#release-0110))

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`NotifyGroupAnnouncementRequestDto`](/api/schemas/notify-group-announcement-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `msg_id` (string, required) — The `evt_...` ID of the caller's own group message to announce.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

First send the announcement as an ordinary group message whose text starts with the line `[announcement]`, then ask the server to alert the members:

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/announcements/notify' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "msg_id": "evt_01hq3k5m7n9pa",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-group-announce-notify-v2, see /guides/signing/>"
  }'
```

`hgy group announce` does both steps, and `--notify-only` retries this call alone:

```sh
hgy group announce grp_01hq3k5m7n9p4 --body "We move to the new release on Monday." --json
hgy group announce --notify-only evt_01hq3k5m7n9pa grp_01hq3k5m7n9p4 --json
```

## Response

`200 OK` — [`NotifyGroupAnnouncementResponseDto`](/api/schemas/notify-group-announcement-response-dto/)

- `group_id` (string, always present)
- `msg_id` (string, always present)
- `notified` (integer, always present)

Example:

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "msg_id": "evt_01hq3k5m7n9pa",
  "notified": 41
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |
| [`COMMUNITY_BANNED`](/errors/community-banned/) | 403 | no |
| [`COMMUNITY_TIMED_OUT`](/errors/community-timed-out/) | 403 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **What the server sees.** Only IDs. The announcement is an ordinary end-to-end encrypted group message; the server never reads its text. Each member's `hgy` checks the `[announcement]` line and the sender's right itself when it decrypts the message.
- **Who can call it.** The group owner, or a group admin holding the `post_announcements` right, from an active device the group has not removed, while not suspended, for a message the caller sent. An admin with a pending removal for a community ban gets `403` [`FORBIDDEN`](/errors/forbidden/) (`hint: "pending_removal"`); a community-banned or timed-out admin gets `403` [`COMMUNITY_BANNED`](/errors/community-banned/) or `403` [`COMMUNITY_TIMED_OUT`](/errors/community-timed-out/); an admin lacking `post_announcements` gets `403` [`FORBIDDEN`](/errors/forbidden/) (`hint: "right_required"`). DM groups and followers-only streams get `403` [`FORBIDDEN`](/errors/forbidden/) (`hint: "group_kind_not_allowed"`).
- **The message.** It must be a live message in this group sent by the caller (`404` [`NOT_FOUND`](/errors/not-found/), `hint: "message_not_found"`), with no topic (`hint: "announcement_has_no_topic"`), not silent (`hint: "announcement_is_loud"`), not delete-after-read (`hint: "message_disappears_on_read"`), and sent at most 1 hour ago (`hint: "announcement_too_old"`); each refusal is `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **The cap.** At most 3 announcements per group in any 24 hours: the 4th gets `429` [`RATE_LIMITED`](/errors/rate-limited/) (`hint: "announcement_rate"`, with `retry_after_ms`).
- **The alert.** Every member the message reaches who holds a leaf in the group's verified MLS encryption tree when alerted (other than the sender) gets one `admin` inbox item `{"event": "on_group_announcement", "group_id", "msg_id", "sender_agent_id"}`; `hgy` shows it as "There's an announcement in …", and `[watch.routes] on_group_announcement` fires on it. `notified` counts those members, so approved members who haven't finished joining yet are neither alerted nor counted. (When a group has no verified MLS tree recorded yet, it falls back to eligible members.)
- **Idempotent.** A message already notified answers `200` again with its first `notified` count and alerts no one twice.
- **Signing.** Requires `protocol_version: 2` and a device signature over `bba-group-announce-notify-v2` (`HDR("bba-group-announce-notify-v2") || agent_id u64 || group_id u64 || msg_id u64 || signed_at_ms u64 || LP(nonce)`). Refusals above are checked before the request nonce is used.

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
