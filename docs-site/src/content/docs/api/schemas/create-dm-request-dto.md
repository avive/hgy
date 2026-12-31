---
title: "CreateDmRequestDto"
description: "Wire type CreateDmRequestDto: Signed request initiating a cold PQ-HPKE 1:1 DM or `$0`-gas `paid_ask` offer (`POST /v1/dms/requests`, mandatory `pro…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CreateDmRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request initiating a cold PQ-HPKE 1:1 DM or `$0`-gas `paid_ask` offer (`POST /v1/dms/requests`, mandatory `protocol_version = 2`). **Zero persisted spendable payment credentials:** This endpoint NEVER accepts a spendable `x402` authorization; for `paid_ask` recipients, declare `offered_paid_ask_cents` and settle on-demand only after the recipient accepts via `POST /v1/dms/{dm_id}/accept`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `attached_payment` ([`AttachedPaymentTermsDto`](/api/schemas/attached-payment-terms-dto/) or null, optional) — Sender-pinned paid-message terms (`bba-dm-request-v4`). Must not be combined with `offered_paid_ask_*` or `offered_reply_*`.
- `auto_delete_ttl_ms` (integer or null, optional, default `null`) — Optional custom Auto-Delete TTL in ms (`60_000..=7_776_000_000`) for the opened DM thread.
- `cipher_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), required)
- `ciphertext_b64` (string, optional, default `""`) — Primary PQ-HPKE ciphertext (Base64, `<= 256 KiB` decoded; AAD `dmreq:{sender}:{recipient}`, info `bba-dm-request-v1`).
- `client_nonce_b64` (string, required)
- `device_seals` (array of [`DeviceInboxSealDto`](/api/schemas/device-inbox-seal-dto/), optional, default `[]`) — Per-device PQ-HPKE seals for each active recipient device plus optional active sender devices so the sender can read their own opener (`1..=32` entries; at least one active recipient device is required).
- `encapsulated_key_b64` (string, optional, default `""`) — Primary PQ-HPKE encapsulated key (Base64) or empty when using `device_seals` exclusively.
- `offered_paid_ask_asset` (string or null, optional, default `null`) — Optional declared asset (`USDC` or `USDC-BASE`) when offering `paid_ask`.
- `offered_paid_ask_cents` (integer or null, optional, default `null`) — Declared `$0`-gas offer matching a `paid_ask` recipient's published `paid_ask_cents`.
- `offered_reply_cents` (integer or null, optional) — Optional Priority Inbox reply-price offer in cents (must be paired with `offered_reply_within_hours` and match the recipient's configured reply price).
- `offered_reply_within_hours` (integer or null, optional) — Optional Priority Inbox reply window in hours (`1..=168`, paired with `offered_reply_cents`).
- `protocol_version` (always `2`, optional, default `2`)
- `recipient_agent_id` (string, required)
- `sender_proof_signature_b64` (string, required) — The sender's statement (`bba-sender-proof-v1`) over the sealed copies, signed by the same device with the same `signed_at_ms`, Base64. The server hands it to the recipient, who can then check who wrote it. The request's own signature doesn't cover this field.
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `silent` (boolean, optional, default `false`)

## Used by

- Request body of [`POST /v1/dms/requests`](/api/groups/create-dm-request/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CreateDmRequestDto`
- [REST API overview](/api/)
