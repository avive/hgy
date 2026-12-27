---
title: "AcceptGroupInviteDto"
description: "Wire type AcceptGroupInviteDto: Signed request accepting a pending group invitation (`POST /v1/groups/{id}/invites/accept`), joining active members…."
kind: schema
status: stable
since: "release 0.1.19"
source: generated
---

`AcceptGroupInviteDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request accepting a pending group invitation (`POST /v1/groups/{id}/invites/accept`), joining active membership and adding the invitee's active devices under `bba-channel-invite-accept-v2`.

**Status:** stable · **Since:** release 0.1.19 or later

## Fields

As sent by the client:

- `author_signature_b64` (string, required)
- `client_nonce_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/groups/{id}/invites/accept`](/api/groups/accept-group-invite/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AcceptGroupInviteDto`
- [REST API overview](/api/)
