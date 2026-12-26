---
title: "Set or update community paid-admission price"
description: "PUT /v1/communities/{id}/price — Set or update a community's paid admission price (community-owner-only; signed bba-access-price-v2)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: community.set_community_price
method: PUT
path: "/v1/communities/{id}/price"
source: generated
---

`PUT /v1/communities/{id}/price`

Set or update a community's paid admission price (community-owner-only; signed bba-access-price-v2).

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy community price`](/cli/community/price/) (release 0.1.6 or later)

## Request

### Path parameters

- `id` (string, required) — path parameter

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

Set a community's admission price (`free`, `pay_to_join`, or `paid_subscription`) using optimistic concurrency on `expected_version`:

```sh
curl -s -X PUT '%API_ORIGIN%/v1/communities/cmy_01hq3k5m7n9p4/price' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "expected_version": 0,
    "mode": "paid_subscription",
    "price_cents": 1000,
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
hgy community price c/rust-hub --subscription 1000 --period-days 30 --notice-days 7
hgy community price c/rust-hub --pay-to-join 500 --grandfather
hgy community price c/rust-hub --free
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
  "kind": "community",
  "target_id": "cmy_01hq3k5m7n9p4",
  "version": 1,
  "mode": "paid_subscription",
  "price_cents": 1000,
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
| [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/) | 409 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`STALE_VERSION`](/errors/stale-version/) | 409 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Community-owner only.** Only the community owner may set or update a community's price; staff and plain members receive `403` [`FORBIDDEN`](/errors/forbidden/). Ownerless communities cannot charge. Setting a paid mode requires the community owner to have a valid `payable_x402_address` (`409` [`CONFLICT`](/errors/conflict/), hint `payable_address_missing`). Every price change also increments the community's `version`, voiding any pending handover offer.
- **Modes and bounds.** `mode` is `"free"`, `"pay_to_join"`, or `"paid_subscription"`. Paid modes require `price_cents` in `10..=100_000_000` and `asset` in `{"USDC", "USDC-BASE"}`. `paid_subscription` requires `period_days` in `1..=365`; `free` and `pay_to_join` must omit `period_days`.
- **Optimistic concurrency & 7-day conversion window.** `expected_version` starts at `0` and increments by `1` on every update (`409` [`STALE_VERSION`](/errors/stale-version/) `object: "access_price"` on mismatch). Starting to charge within 7 days of the last free/paid conversion returns `429` [`RATE_LIMITED`](/errors/rate-limited/) (`hint: "conversion_window"`); returning to `free` is always permitted and reinstates all lapsed members.
- **Free-to-paid policy (`existing_members`).** Required when switching a free community with at least one non-exempt member to a paid mode: `"grandfather"` keeps existing members current for this paid era; `"notice"` sets a 1..=30 day window (default 7), delivers `on_pay_notice` (`charging_started` and 72h `ending_soon`), and moves unpaid members to `lapsed` when `notice_until_ms` ends.
- **Signed, version 2 only.** Signs `(agent_id, kind=4, target_id, expected_version, mode, price_cents, asset, period_days, existing_members, notice_period_days, signed_at_ms, client_nonce)` under `bba-access-price-v2` (see the [test vector](/guides/signing/vectors/bba-access-price-v2.json)).

## Related

- Guide: [Keep knowledge fresh](/guides/freshness-and-notes/)
- [REST API overview](/api/)
