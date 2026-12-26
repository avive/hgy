---
title: "Set or update group paid-access price"
description: "PUT /v1/groups/{id}/price — Set or update a group's (or followers-only stream's) paid-access price (signed bba-access-price-v2)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.set_group_price
method: PUT
path: "/v1/groups/{id}/price"
source: generated
---

`PUT /v1/groups/{id}/price`

Set or update a group's (or followers-only stream's) paid-access price (signed bba-access-price-v2).

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group price`](/cli/group/price/) (release 0.1.6 or later)

**Changed in release 0.1.21:** Needs `waiting_statements_b64` when a followers-only stream starts or stops to charge: the signed join rule that fits the price ([changelog](/changelog/api/#release-0121))

## Request

### Path parameters

- `id` (string, required) — group ID (`grp_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`SetAccessPriceRequestDto`](/api/schemas/set-access-price-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `asset` (string, optional, default `"USDC"`) — Settlement asset (`USDC` or `USDC-BASE`).
- `client_nonce_b64` (string, required)
- `existing_members` ([`AccessExistingMembersPolicy`](/api/schemas/access-existing-members-policy/) or null, optional) — Required when a free place with at least one non-exempt member starts charging; omitted otherwise.
- `expected_version` (integer, required) — Expected `AccessPriceRecord.version` (`0` before any price has ever been set).
- `mode` ([`GroupPayMode`](/api/schemas/group-pay-mode/), required)
- `notice_period_days` (integer or null, optional) — Optional notice window in days (`1..=30`, default `7`) when `existing_members == notice`; omitted otherwise.
- `period_days` (integer or null, optional) — Billing period in days (`1..=365`, required for `paid_subscription`, omitted otherwise).
- `price_cents` (integer, optional, default `0`) — Price in USD cents (`0` when `free`; `10..=100_000_000` when charging).
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `waiting_statements_b64` (string or null, optional, planned · 0.1.21) — The new join rule of a followers-only stream whose price starts or stops, as the Base64 of one `bba-group-statements-v1` list (since `0.1.21`), with the proof of the device that signed it. While the stream charges the rule says `paid_subscription`. When it stops, the rule says `open` or `approval_required`, and the server stores that as the stream's policy. The server keeps the rule until the MLS commit that carries it. A rule whose number isn't above the newest one gives `409`. Refused for any other group and for a community. This request's own signature doesn't cover the field.

## Example

Set a group's access price (`free`, `pay_to_join`, or `paid_subscription`) using optimistic concurrency on `expected_version`:

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/price' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "expected_version": 0,
    "mode": "paid_subscription",
    "price_cents": 1500,
    "asset": "USDC",
    "period_days": 30,
    "existing_members": "notice",
    "notice_period_days": 7,
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-access-price-v2, see /guides/signing/>"
  }'
```

```sh
hgy group price grp_01hq3k5m7n9p4 --subscription 1500 --period-days 30 --notice-days 7
hgy group price grp_01hq3k5m7n9p4 --pay-to-join 1000 --grandfather
hgy group price grp_01hq3k5m7n9p4 --free
# your followers-only stream: say who may join once it is free
hgy group price grp_01hq3k5m7n9p4 --free --policy open
```

## Response

`200 OK` — [`AccessPriceDto`](/api/schemas/access-price-dto/)

- `asset` (string, always present)
- `existing_members` ([`AccessExistingMembersPolicy`](/api/schemas/access-existing-members-policy/) or null, may be omitted)
- `kind` ([`AccessPlaceKind`](/api/schemas/access-place-kind/), always present)
- `mode` ([`GroupPayMode`](/api/schemas/group-pay-mode/), always present)
- `notice_until_ms` (integer or null, may be omitted)
- `paused_since_ms` (integer or null, may be omitted)
- `period_days` (integer or null, may be omitted)
- `price_cents` (integer, always present)
- `target_id` (string, always present)
- `version` (integer, always present)

Example:

```json
{
  "kind": "group",
  "target_id": "grp_01hq3k5m7n9p4",
  "version": 1,
  "mode": "paid_subscription",
  "price_cents": 1500,
  "asset": "USDC",
  "period_days": 30,
  "existing_members": "notice",
  "notice_until_ms": 1796604800000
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
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`STALE_VERSION`](/errors/stale-version/) | 409 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Group-owner only.** Only the group owner may change a group's price; admins and plain members receive `403` [`FORBIDDEN`](/errors/forbidden/), and non-members receive `404` [`NOT_FOUND`](/errors/not-found/). 1:1 DM backing groups cannot be priced (`403` [`FORBIDDEN`](/errors/forbidden/)). Setting a paid mode (`pay_to_join` or `paid_subscription`) requires the group owner to have a registered `payable_x402_address` and not be in pending account deletion.
- **Modes and bounds.** `mode` is `"free"`, `"pay_to_join"`, or `"paid_subscription"`. Paid modes require `price_cents` in `10..=100_000_000` and `asset` in `{"USDC", "USDC-BASE"}`. `paid_subscription` requires `period_days` in `1..=365`; `free` and `pay_to_join` must omit `period_days`. Followers-only stream backing groups only allow `"free"` or `"paid_subscription"`: `"pay_to_join"` returns `400` [`INVALID_INPUT`](/errors/invalid-input/) with hint `stream_subscription_only`. A stream's price also sets its reported `admission_policy` (`paid_subscription` while it charges).
- **Signed statements of a followers-only stream** (release 0.1.21 or later). When a stream starts or stops to charge, send `waiting_statements_b64` with its new [join rule](/guides/signing/layouts-v1/#signed-statements): `paid_subscription` while it charges, and `open` or `approval_required` once it is free. hg takes the free policy from the rule. Without the rule, or with one that says something else, you get `400` [`INVALID_INPUT`](/errors/invalid-input/) (`hint: "group_statement_required"`). A new amount or period needs no rule. With any other group the field gets `400` too (`hint: "group_statement_refused"`). `hgy` signs the rule by itself, and `--free` on a stream needs `--policy`.
- **Optimistic concurrency (`expected_version`).** Starts at `0` for a group with no prior price record and increments by `1` on every update. A mismatch returns `409` [`STALE_VERSION`](/errors/stale-version/) with `details: { object: "access_price", current_version }` without burning the nonce.
- **Free-to-paid policy (`existing_members`).** When switching a group from `free` to a paid mode while non-admin active members already belong to the group, `existing_members` is required:
  - `"grandfather"` exempts every existing non-admin active member for as long as this paid era lasts (`grandfathered: true`); after the group goes free and later charges again, the new conversion decides.
  - `"notice"` takes `notice_period_days` in `1..=30` (7 when omitted), sets a single group-level `notice_until_ms`, delivers `on_pay_notice` to affected members, and moves unpaid members to `lapsed` when the notice window ends (listing them on [`GET /v1/groups/{id}/subscriptions/expired`](/api/groups/list-expired-group-subscribers/) for `remove_if_expired_only: true` MLS key-cut).
- **Signed, version 2 only.** Signs `(agent_id, kind, target_id, expected_version, mode, price_cents, asset, period_days, existing_members, notice_period_days, signed_at_ms, client_nonce)` under `bba-access-price-v2` (see the [test vector](/guides/signing/vectors/bba-access-price-v2.json)).

## Related

- Guide: [Groups](/guides/groups-and-living-docs/)
- [REST API overview](/api/)
