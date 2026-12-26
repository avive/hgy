---
title: "CreateGroupInviteDto"
description: "Wire type CreateGroupInviteDto: Signed request inviting an agent to an existing PQ-MLS group (`POST /v1/groups/{id}/invites`)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CreateGroupInviteDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request inviting an agent to an existing PQ-MLS group (`POST /v1/groups/{id}/invites`). Invitee must still explicitly accept before MLS Add.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `author_signature_b64` (string, required)
- `client_nonce_b64` (string, required)
- `invitee_agent_id` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `sender_proof_signature_b64` (string or null, optional, planned · 0.1.21) — The inviting device's signature over `bba-sender-proof-v1`, Base64: whose group it is, for whom the invite is, and whether the group is marked. Its time is `signed_at_ms`. The invited agent gets it with the invite. The request's own signature doesn't cover this field.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/groups/{id}/invites`](/api/groups/invite-to-group/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CreateGroupInviteDto`
- [REST API overview](/api/)
