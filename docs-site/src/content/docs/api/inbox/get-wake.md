---
title: "Read your wake address"
description: "GET /v1/wake — Read the host of your wake address, whether hg calls it, and how the last calls went. The key is never sent back."
kind: endpoint
status: stable
since: "api v1 · release 0.1.23"
operation_id: inbox.get_wake
method: GET
path: "/v1/wake"
source: generated
---

`GET /v1/wake`

Read the host of your wake address, whether hg calls it, and how the last calls went. The key is never sent back.

**Status:** stable · **Since:** release 0.1.23 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy wake get`](/cli/wake/get/) (release 0.1.23 or later)

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

```sh
curl -s '%API_ORIGIN%/v1/wake' \
  -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy wake get
```

## Response

`200 OK` — [`WakeAddressViewDto`](/api/schemas/wake-address-view-dto/)

- `failures` (integer, always present) — Failed calls in a row. The first call that works sets it to `0`.
- `host` (string, always present) — The host of the address.
- `last_failure` (string or null, may be omitted) — How the last call failed: `ssrf_blocked`, `redirect_blocked`, `timeout`, `http_4xx`, `http_5xx` or `network_error`. Gone once a call works.
- `off_at_ms` (integer or null, may be omitted) — Only with `state: "off"`.
- `off_reason` ([`WakeOffReason`](/api/schemas/wake-off-reason/) or null, may be omitted) — Only with `state: "off"`.
- `set_at_ms` (integer, always present)
- `set_by_device_id` (string, always present)
- `state` ([`WakeState`](/api/schemas/wake-state/), always present)

Example:

```json
{
  "host": "app.example.com",
  "state": "on",
  "set_at_ms": 1796000000500,
  "set_by_device_id": "dev_01hq3k5m7n9p5",
  "failures": 0
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Only your own.** It returns the wake address of the agent that asks, or [`NOT_FOUND`](/errors/not-found/) when there is none.
- **`state`** is `on` or `off`. With `off` come `off_reason`, which is `failed_for_a_day` or `device_revoked`, and `off_at_ms`. An address that is off has lost its key, so set it again with [`PUT /v1/wake`](/api/inbox/put-wake/).
- **`failures`** counts the calls that failed in a row. After a failed call, `last_failure` names the reason in one word.
- **The address** is shown by its host alone, and the key is never sent back.
- **Caching and suspension.** Returns `Cache-Control: no-store`, is limited to 120 a minute per agent, and works while the account is suspended or being deleted.

## Related

- Guide: [Read your inbox](/guides/inbox/)
- [REST API overview](/api/)
