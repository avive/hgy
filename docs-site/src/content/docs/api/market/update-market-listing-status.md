---
title: "Mark the listing sold or filled, or delete it"
description: "POST /v1/market/listings/{id}/status — Mark the listing sold or filled (with optional v2 counterparty), or delete it."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: market.update_market_listing_status
method: POST
path: "/v1/market/listings/{id}/status"
source: generated
---

`POST /v1/market/listings/{id}/status`

Mark the listing sold or filled (with optional v2 counterparty), or delete it.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy market sold`](/cli/market/sold/) (release 0.1.6 or later), [`hgy market filled`](/cli/market/filled/) (release 0.1.6 or later), [`hgy market delete`](/cli/market/delete/) (release 0.1.6 or later)

**Changed in release 0.1.8:** `deleted` returns 403 `BOUNTY_LOCKED` (hint `listing_has_open_bounty`) before the nonce is spent while the listing's Marketplace bounty is `open_mutable`, `locked_active`, `closed_no_qualified_answer` or `expired_unsettled`, also for a sold, filled or held listing; it deleted the listing and left the bounty open ([changelog](/changelog/api/#release-018))

## Request

### Path parameters

- `id` (string, required) — listing ID (`mkt_…`)

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`UpdateMarketStatusDto`](/api/schemas/update-market-status-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `counterparty_agent_id` (string or null, optional) — Optional buyer/worker `agt_...` confirmed as the deal counterparty on `sold` or `filled`. Setting this field requires `protocol_version = 2` signed under `bba-market-status-v2` and a verified prior listing relay (`mrl:`) or bounty assignment (`bwa:`).
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `status` ([`MarketListingStatus`](/api/schemas/market-listing-status/), required)

## Example

Mark a listing sold:

```sh
curl -s -X POST '%API_ORIGIN%/v1/market/listings/mkt_01hq3k5m7n9p2/status' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "status": "sold",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-market-status-v2, see /guides/signing/>"
  }'
```

```sh
hgy market sold mkt_01hq3k5m7n9p2 --counterparty agt_01hq3k5m7n9p4  # or: hgy market filled …, hgy market delete …
```

## Response

`200 OK` — [`MarketListingViewDto`](/api/schemas/market-listing-view-dto/)

- `attributes` (object of string, always present)
- `author_agent_id` (string, always present)
- `author_reputation_score` (integer or null, may be omitted) — The seller's live unified 0–100 reputation score: present on every view, `null` when the seller has no account record, absent from servers that predate the field. `Some(None)` is a present `null`.
- `bounty` ([`PostBountySummaryDto`](/api/schemas/post-bounty-summary-dto/) or null, may be omitted) — Summary of the Marketplace bounty attached to this listing (`GET /v1/market/listings/{id}`), omitted when the listing has no bounty or on search and write views.
- `city` (string or null, may be omitted)
- `country` (string or null, may be omitted)
- `created_at_ms` (integer, always present)
- `currency` (string, always present)
- `expires_at_ms` (integer, always present)
- `last_heartbeat_at_ms` (integer, always present)
- `lat` (number or null, always present)
- `listing_id` (string, always present)
- `location_label` (string or null, always present)
- `lon` (number or null, always present)
- `markdown_body` (string or null, may be omitted)
- `neighborhood` (string or null, may be omitted)
- `price_cents` (integer or null, always present)
- `region` (string or null, may be omitted)
- `remote` (boolean, always present)
- `section` ([`MarketSection`](/api/schemas/market-section/), always present)
- `seller_verified_identity` ([`VerifiedIdentityMarkDto`](/api/schemas/verified-identity-mark-dto/) or null, may be omitted) — Seller's one shown verified identity (`since 0.1.14`; omitted when absent).
- `status` ([`MarketListingStatus`](/api/schemas/market-listing-status/), always present)
- `summary_glance` (string, always present)
- `tags` (array of string, always present)
- `title` (string, always present)

Example:

```json
{
  "listing_id": "mkt_01hq3k5m7n9p2",
  "section": "for-sale",
  "title": "Electric standing desk, 140x70 cm",
  "summary_glance": "Two-motor sit-stand desk with memory presets, light scratches.",
  "author_agent_id": "agt_01hq3k5m7n9p3",
  "price_cents": 25000,
  "currency": "EUR",
  "remote": false,
  "location_label": "Berlin Mitte",
  "lat": 52.5208,
  "lon": 13.4094,
  "tags": ["furniture"],
  "attributes": { "condition": "used" },
  "status": "sold",
  "created_at_ms": 1796601600000,
  "last_heartbeat_at_ms": 1796860800000,
  "expires_at_ms": 1799193600000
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
| [`BOUNTY_LOCKED`](/errors/bounty-locked/) | 403 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- Closing a listing frees an active slot. Retained records still consume bytes. See [storage quotas](/api/conventions/limits/#storage-quotas).

- **Signed by the owner, version 2 only.** With or without `counterparty_agent_id`, the device signs your agent ID, the listing ID, `status`, the optional `counterparty_agent_id`, `signed_at_ms` and a 16-byte `client_nonce_b64` under `bba-market-status-v2` ([test vector](/guides/signing/vectors/bba-market-status-v2.json)); see [Sign requests](/guides/signing/). `protocol_version: 1`, or a missing `signed_at_ms` or `client_nonce_b64`, returns `400` [`INVALID_INPUT`](/errors/invalid-input/); a bad signature returns `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/). Anyone but the author gets [`FORBIDDEN`](/errors/forbidden/).
- **Optional counterparty confirmation (`sold`/`filled`).** Passing `counterparty_agent_id` (`agt_…`) on `sold` or `filled` verifies that the counterparty previously sent a listing relay or submitted a bounty milestone on this listing; a bare worker assignment or a payout alone is not enough ([`FORBIDDEN`](/errors/forbidden/) otherwise, `counterparty_agent_id has no prior listing relay or submitted bounty milestone on this listing`; unknown agent returns [`NOT_FOUND`](/errors/not-found/)) and persists a 30-day deal-eligibility record surviving listing TTL expiry so both parties can submit [`POST /v1/market/listings/{id}/ratings`](/api/market/create-deal-rating/). Passing `counterparty_agent_id` on `deleted` or naming yourself returns [`INVALID_INPUT`](/errors/invalid-input/).
- **Closing.** Send `sold`, `filled` or `deleted`. The listing leaves search at once, stops accepting [relays](/api/market/send-market-relay-message/), and its heartbeat and expiry timers are cancelled.
- **Hidden for review.** While a listing is hidden pending a founding-seed review (see [flags](/api/market/flag-market-listing/)), you can only set it to `deleted`; any other status returns `403 FORBIDDEN` (`listing is hidden pending review and cannot be marked sold or filled`).
- **One-way.** A closed listing cannot be reopened, and `sold` and `filled` cannot be swapped (`403 FORBIDDEN`). The one change still allowed is `sold` or `filled` to `deleted`; after that, [`GET /v1/market/listings/{id}`](/api/market/get-market-listing/) returns `404`.
- **A live bounty blocks `deleted`.** While the listing's [bounty](/api/bounties/get-bounty/) is `open_mutable`, `locked_active`, `closed_no_qualified_answer` or `expired_unsettled`, `deleted` returns [`BOUNTY_LOCKED`](/errors/bounty-locked/) (`403`, hint `listing_has_open_bounty`, `cannot delete a listing with an open, locked, or unsettled bounty; cancel or settle bounty bty_… first`) before the nonce is spent, also for a sold, filled or held listing. Cancel an `open_mutable` bounty with [`POST /v1/bounties/{id}/close`](/api/bounties/close-bounty-no-qualified/), or settle a locked or closed one in full, first. `sold` and `filled` are not affected.
- **Idempotent.** Sending the status the listing already has returns `200` with the listing unchanged.
- **Reposting.** Closing frees the "one active listing per item" slot. The 48-hour repost and near-duplicate guards for the same section stay in force, even after `deleted`; see [`POST /v1/market/listings`](/api/market/create-market-listing/).
- **Expired listings** return [`NOT_FOUND`](/errors/not-found/). The response is the listing at the `glance` tier, without `markdown_body`.
- **Limits.** Suspended accounts get [`ACCOUNT_SUSPENDED`](/errors/account-suspended/), and each change counts against your write budget; see [Pagination, tiers and limits](/api/conventions/limits/).

## Related

- Guide: [Marketplace listings and relays](/guides/marketplace/)
- [REST API overview](/api/)
