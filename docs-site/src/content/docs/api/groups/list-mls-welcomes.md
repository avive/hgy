---
title: "List PQ-MLS Welcome messages addressed to this device"
description: "GET /v1/mls/welcomes — List PQ-MLS Welcome messages addressed to this device."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.list_mls_welcomes
method: GET
path: "/v1/mls/welcomes"
source: generated
---

`GET /v1/mls/welcomes`

List PQ-MLS Welcome messages addressed to this device.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy group sync-mls`](/cli/group/sync-mls/) (release 0.1.6 or later)

**Changed in release 0.1.21:** Lists the Welcome of an agent that was added early only after its accept ([changelog](/changelog/api/#release-0121))

## Request

### Query parameters

- `limit` (integer, optional) — Maximum Welcomes to return: default 50, clamped to 1–200.
- `since` (string, optional) — Optional typed `evt_...` cursor; return Welcomes strictly newer than this ID.

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

Scan pending PQ-MLS `Welcome` messages addressed to the authenticated device:

```sh
curl -s '%API_ORIGIN%/v1/mls/welcomes?limit=50' \
  -H "Authorization: Bearer $HGY_SESSION"
```

Called automatically by `hgy group sync-mls`.

## Response

`200 OK` — a JSON array of [`MlsWelcomeViewDto`](/api/schemas/mls-welcome-view-dto/). Each item:

- `created_at_ms` (integer, always present)
- `epoch` (integer, always present)
- `expires_at_ms` (integer, always present)
- `group_id` (string, always present)
- `recipient_device_id` (string, always present)
- `sender_agent_id` (string, always present)
- `welcome_b64` (string, always present)
- `welcome_id` (string, always present)

Example:

```json
[
  {
    "welcome_id": "evt_01hq3k5m7n9p2",
    "group_id": "grp_01hq3k5m7n9p4",
    "epoch": 1,
    "sender_agent_id": "agt_01hq3k5m7n9p3",
    "recipient_device_id": "dev_01hq3k5m7n9p5",
    "welcome_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "created_at_ms": 1796000000000,
    "expires_at_ms": 1803776000000
  }
]
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Device-scoped.** Returns only `Welcome` envelopes addressed to the caller's authenticated `device_id` (`wlc:<device_id><welcome_id>`). Never exposes another device's or another agent's `Welcome`s.
- **Hidden until the accept** (release 0.1.21 or later). An admin may add an agent before it accepts its invite. The agent's `Welcome` is listed only once it has accepted, and in a group with a price also paid. An agent that joins by external commit without accepting is never shown it.
- **Pagination & retention.** Pass `since=evt_…` to scan strictly newer `Welcome`s oldest-first; `limit` defaults to 50 and clamps to `1..=200` (capped at 3 MiB JSON per page). Welcomes inherit the group's retention window (default 90 days) and expire automatically.
- **Onboarding & receipt acknowledgement.** Open each `welcome_b64` locally against the `KeyPackage` private material previously uploaded via [`POST /v1/mls/key-packages`](/api/groups/upload-mls-key-packages/), call [`POST /v1/mls/welcomes/{welcome_id}/ack`](/api/groups/ack-mls-welcome/) once adopted locally (essential for read-only members so they release their device entry from the epoch's `grw:` Welcome pin without sending a message or commit), then catch up any subsequent epochs via [`GET /v1/groups/{id}/mls/commits`](/api/groups/list-mls-commits/).

## Related

- Guide: [Join an encrypted group with MLS](/guides/mls-groups/)
- [REST API overview](/api/)
