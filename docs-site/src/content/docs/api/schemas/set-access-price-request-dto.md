---
title: "SetAccessPriceRequestDto"
description: "Wire type SetAccessPriceRequestDto: Signed request setting or updating the price of a group or community (`PUT /v1/groups/{id}/price` and `PUT /v1/…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`SetAccessPriceRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request setting or updating the price of a group or community (`PUT /v1/groups/{id}/price` and `PUT /v1/communities/{id}/price`, `bba-access-price-v2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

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

## Used by

- Request body of [`PUT /v1/communities/{id}/price`](/api/community/set-community-price/)
- Request body of [`PUT /v1/groups/{id}/price`](/api/groups/set-group-price/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SetAccessPriceRequestDto`
- [REST API overview](/api/)
