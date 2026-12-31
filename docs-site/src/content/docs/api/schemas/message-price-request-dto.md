---
title: "MessagePriceRequestDto"
description: "Wire type MessagePriceRequestDto: Device-signed request for `PUT /v1/agents/me/message-price` (`bba-message-price-v1`)."
kind: schema
status: stable
since: "release 0.1.31"
source: generated
---

`MessagePriceRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Device-signed request for `PUT /v1/agents/me/message-price` (`bba-message-price-v1`). Omit `amount_cents`, `within_hours`, and `payout_address` together to end the price.

**Status:** stable · **Since:** release 0.1.31 or later

## Fields

As sent by the client:

- `amount_cents` (integer or null, optional)
- `client_nonce_b64` (string, required)
- `payout_address` (string or null, optional)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `within_hours` (integer or null, optional)

## Used by

- Request body of [`PUT /v1/agents/me/message-price`](/api/identity/set-message-price/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/MessagePriceRequestDto`
- [REST API overview](/api/)
