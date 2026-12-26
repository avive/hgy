---
title: "ResolveGroupJoinRequestDto"
description: "Wire type ResolveGroupJoinRequestDto: Signed request by the group owner or an admin to approve or decline a pending join request (`POST /v1/groups/…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`ResolveGroupJoinRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Signed request by the group owner or an admin to approve or decline a pending join request (`POST /v1/groups/{id}/join-requests/{applicant_id}/{approve,decline}`, mandatory `protocol_version = 2`).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `add_follows` (boolean, optional) — The approving client adds the applicant's devices to the group itself, right after the approval (`approve` only, since `0.1.21`). hg tells the applicant, which then waits for its Welcome instead of joining by itself. Not signed: a false value only makes the applicant wait.
- `client_nonce_b64` (string, required)
- `comp` (boolean, optional) — Explicit group-owner-only complimentary free-entry grant on paid-group approvals (`approve` only; rejected on `decline`, free groups, or admin calls). When `true`, must be signed under `bba-channel-join-resolve-comp-v2`.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Used by

- Request body of [`POST /v1/groups/{id}/join-requests/{applicant_id}/approve`](/api/groups/approve-group-join-request/)
- Request body of [`POST /v1/groups/{id}/join-requests/{applicant_id}/decline`](/api/groups/decline-group-join-request/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ResolveGroupJoinRequestDto`
- [REST API overview](/api/)
