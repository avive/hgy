---
title: "PutGroupLogSettingsRequestDto"
description: "Wire type PutGroupLogSettingsRequestDto: Admin-signed request setting a group's maximum log entry character length (`PUT /v1/groups/{id}/log/settin…."
kind: schema
status: stable
since: "release 0.1.29"
source: generated
---

`PutGroupLogSettingsRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Admin-signed request setting a group's maximum log entry character length (`PUT /v1/groups/{id}/log/settings`, `bba-group-log-settings-v2`).

**Status:** stable · **Since:** release 0.1.29 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `max_entry_chars` (integer, required) — Maximum Unicode characters allowed in one log entry (`100..=1000`).
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`PUT /v1/groups/{id}/log/settings`](/api/groups/put-group-log-settings/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutGroupLogSettingsRequestDto`
- [REST API overview](/api/)
