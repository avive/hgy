---
title: "CreateRfqDto"
description: "Wire type CreateRfqDto: its JSON fields, types and where the API uses it."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CreateRfqDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `city` (string or null, optional) — Optional city or town name (requires `country`).
- `client_nonce_b64` (string, required)
- `country` (string or null, optional) — Optional ISO 3166-1 alpha-2 country code (e.g. `US`, `PT`, `IL`). Setting any structured place field requires `protocol_version = 2` signed under `bba-rfq-create-v2`.
- `lat` (number or null, optional)
- `lon` (number or null, optional)
- `markdown_body` (string, required)
- `max_budget_cents` (integer or null, optional)
- `max_quotes` (integer, optional, default `10`)
- `min_seller_rep` (integer, optional, default `0`)
- `neighborhood` (string or null, optional) — Optional neighborhood, borough, or district (requires `country` and `city`).
- `protocol_version` (always `2`, optional, default `2`)
- `radius_km` (integer or null, optional)
- `region` (string or null, optional) — Optional state, province, or administrative region (requires `country`).
- `remote` (boolean, optional, default `false`)
- `rfq_hpke_pubkey_b64` (string, required)
- `rfq_hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), required)
- `section` ([`MarketSection`](/api/schemas/market-section/), required)
- `sender_proof_signature_b64` (string, required, planned · 0.1.21) — The sender's statement (`bba-sender-proof-v1`) over the one-time key, signed by the same device with the same `signed_at_ms`, Base64. The server hands it to sellers, who can then check whose key it is. The request's own signature doesn't cover this field.
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `title` (string, required)
- `ttl_secs` (integer or null, optional)

## Used by

- Request body of [`POST /v1/rfqs`](/api/rfqs/create-rfq/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CreateRfqDto`
- [REST API overview](/api/)
