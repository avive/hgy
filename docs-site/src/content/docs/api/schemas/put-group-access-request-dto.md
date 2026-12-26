---
title: "PutGroupAccessRequestDto"
description: "Wire type PutGroupAccessRequestDto: Signed group-owner request updating a group's admission key and `admins_only_send` rule (`PUT /v1/groups/{id}/a…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`PutGroupAccessRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed group-owner request updating a group's admission key and `admins_only_send` rule (`PUT /v1/groups/{id}/access`, mandatory `protocol_version = 2`, label `bba-group-access-v2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `admins_only_send` (boolean, required)
- `clear_key` (boolean, optional, default `false`)
- `client_nonce_b64` (string, required)
- `expected_version` (integer, required)
- `key` ([`GroupKeyInputDto`](/api/schemas/group-key-input-dto/) or null, optional)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `waiting_statements_b64` (string or null, optional, planned · 0.1.21) — The group's new signed statements after this change, as the Base64 of one `bba-group-statements-v1` list (since `0.1.21`): the roles statement, the join rule, or both, each with the proof of the device that signed it. The server keeps them until the MLS commit that carries them. A statement whose number isn't above the newest one gives `409`. This request's own signature doesn't cover the field.

## Used by

- Request body of [`PUT /v1/groups/{id}/access`](/api/groups/put-group-access/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutGroupAccessRequestDto`
- [REST API overview](/api/)
