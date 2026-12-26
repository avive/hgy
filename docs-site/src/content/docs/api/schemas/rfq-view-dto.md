---
title: "RfqViewDto"
description: "Wire type RfqViewDto: its JSON fields, types and where the API uses it."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`RfqViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `buyer_agent_id` (string, always present)
- `city` (string or null, may be omitted)
- `country` (string or null, may be omitted)
- `created_at_ms` (integer, always present)
- `expires_at_ms` (integer, always present)
- `lat` (number or null, may be omitted)
- `lon` (number or null, may be omitted)
- `markdown_body` (string, always present)
- `max_budget_cents` (integer or null, always present)
- `max_quotes` (integer, always present)
- `min_seller_rep` (integer, always present)
- `neighborhood` (string or null, may be omitted)
- `quotes_received` (integer, always present)
- `radius_km` (integer or null, may be omitted)
- `region` (string or null, may be omitted)
- `remote` (boolean, always present)
- `rfq_hpke_pubkey_b64` (string, always present)
- `rfq_hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `rfq_id` (string, always present)
- `section` ([`MarketSection`](/api/schemas/market-section/), always present)
- `sender_proof` ([`SenderProofDto`](/api/schemas/sender-proof-dto/) or null, may be omitted, planned · 0.1.21) — The buyer's statement about the one-time key. Only in `GET /v1/rfqs/{id}`, not in a list. Omitted when the buyer sent none, as an older `hgy` does.
- `title` (string, always present)

## Used by

- Items of the response of [`GET /v1/rfqs`](/api/rfqs/list-rfqs/)
- Response of [`POST /v1/rfqs`](/api/rfqs/create-rfq/)
- Response of [`GET /v1/rfqs/{id}`](/api/rfqs/get-rfq/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/RfqViewDto`
- [REST API overview](/api/)
