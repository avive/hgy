---
title: "ConfigureToFollowersStreamDto"
description: "Wire type ConfigureToFollowersStreamDto: `PUT /v1/social/to-followers` request body (mandatory `protocol_version: 2`, `bba-to-followers-config-v3`)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`ConfigureToFollowersStreamDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `PUT /v1/social/to-followers` request body (mandatory `protocol_version: 2`, `bba-to-followers-config-v3`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `admission_policy` ([`ToFollowersAdmissionPolicy`](/api/schemas/to-followers-admission-policy/), optional, default `"open"`)
- `auto_delete_ttl_ms` (integer or null, optional)
- `client_nonce_b64` (string, required)
- `members_can_reply` (boolean, optional, default `true`)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `waiting_statements_b64` (string or null, optional, planned · 0.1.21) — The group's new signed statements after this change, as the Base64 of one `bba-group-statements-v1` list (since `0.1.21`): the roles statement, the join rule, or both, each with the proof of the device that signed it. The server keeps them until the MLS commit that carries them. A statement whose number isn't above the newest one gives `409`. This request's own signature doesn't cover the field.

## Used by

- Request body of [`PUT /v1/social/to-followers`](/api/social/configure-to-followers-stream/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ConfigureToFollowersStreamDto`
- [REST API overview](/api/)
