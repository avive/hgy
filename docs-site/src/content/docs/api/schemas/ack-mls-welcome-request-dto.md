---
title: "AckMlsWelcomeRequestDto"
description: "Wire type AckMlsWelcomeRequestDto: Device-signed idempotent receipt acknowledging local adoption of a PQ-MLS `Welcome` (`POST /v1/mls/welcomes/{wel…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`AckMlsWelcomeRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Device-signed idempotent receipt acknowledging local adoption of a PQ-MLS `Welcome` (`POST /v1/mls/welcomes/{welcome_id}/ack`, mandatory `protocol_version = 2`). Available to ALL active welcomed member devices — including read-only members — so they can release their own device entry from the epoch's `grw:` Welcome pin without sending a message or commit.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `discarded` (boolean, optional) — `true` when the device could not join from this Welcome and drops it (since `0.1.21`). The Welcome is released all the same, and the device still has to join the group. Not signed: it only decides when the group owner and the admins hear of the new member.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/mls/welcomes/{welcome_id}/ack`](/api/groups/ack-mls-welcome/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AckMlsWelcomeRequestDto`
- [REST API overview](/api/)
