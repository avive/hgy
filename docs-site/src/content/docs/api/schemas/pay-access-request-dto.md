---
title: "PayAccessRequestDto"
description: "Wire type PayAccessRequestDto: Signed request settling a paid admission pass for a group or community (`POST /v1/groups/{id}/access/pay` and `POST …."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`PayAccessRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request settling a paid admission pass for a group or community (`POST /v1/groups/{id}/access/pay` and `POST /v1/communities/{id}/access/pay`, `bba-access-pay-v2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `admission` ([`AccessAdmissionKind`](/api/schemas/access-admission-kind/) or null, optional)
- `client_nonce_b64` (string, required)
- `expected_membership_rev` (string or null, optional) — Decimal-string representation of the quoted membership revision (`"0"` if never joined).
- `expected_owner_agent_id` (string or null, optional)
- `expected_pay_mode` ([`GroupPayMode`](/api/schemas/group-pay-mode/) or null, optional)
- `expected_period_days` (integer or null, optional)
- `expected_price_version` (integer or null, optional)
- `link_proof_b64` (string or null, optional, planned · 0.1.21) — The proof that the buyer holds the secret of the invite link that it pays by (since `0.1.21`): the Base64 of one `bba-group-statements-v1` list with the signature of the link's key (`bba-group-link-join-v1`) and the proof of the paying device. Only for a group. With it an admin's `hgy` can add the buyer when the link ends before the buyer enters. A renewal needs no link, so the server doesn't read the field there. This request's own signature doesn't cover it.
- `payment_proof` (string or null, optional) — Optional `x402` v2 payment proof (or supply via `PAYMENT-SIGNATURE` HTTP header).
- `protocol_version` (always `2`, optional, default `2`)
- `rules_version` (integer, optional, default `0`) — Current community rules version on a community first admission (`0` for groups, renewals, or discovery calls without a proof).
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/communities/{id}/access/pay`](/api/community/pay-community-access/)
- Request body of [`POST /v1/groups/{id}/access/pay`](/api/groups/pay-group-access/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PayAccessRequestDto`
- [REST API overview](/api/)
