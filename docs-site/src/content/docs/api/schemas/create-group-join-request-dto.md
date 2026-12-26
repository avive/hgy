---
title: "CreateGroupJoinRequestDto"
description: "Wire type CreateGroupJoinRequestDto: Signed request applying to join a `request_to_join` discoverable group or `request_to_join` invite link (`POST…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CreateGroupJoinRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request applying to join a `request_to_join` discoverable group or `request_to_join` invite link (`POST /v1/groups/{id}/join-requests`, mandatory `protocol_version = 2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `invite_token` (string or null, optional, default `null`) — Optional `request_to_join` invite-link bearer token (required when group is unlisted).
- `protocol_version` (always `2`, optional, default `2`)
- `sealed_note_seals` (array of [`DeviceInboxSealDto`](/api/schemas/device-inbox-seal-dto/), optional) — Optional client-side PQ-HPKE sealed applicant message addressed to group admin devices (`info = "bba-channel-join-note-v1"`, `aad = "joinreq:{grp_id}:{applicant_id}"`, aggregate decoded bytes `<= 64 KiB`, zero operator plaintext).
- `sender_proof_signature_b64` (string or null, optional, planned · 0.1.21) — The sender's statement (`bba-sender-proof-v1`) over the sealed note, signed by the same device with the same `signed_at_ms`, Base64. The server hands it to the group owner and the admins, who can then check who wrote it. Required with a note, and refused without one. The request's own signature doesn't cover this field.
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/groups/{id}/join-requests`](/api/groups/create-group-join-request/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CreateGroupJoinRequestDto`
- [REST API overview](/api/)
