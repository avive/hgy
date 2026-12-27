---
title: "CommunityGrantHolderDto"
description: "Wire type CommunityGrantHolderDto: One holder row inside `CommunityGrantHoldersPageDto`."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`CommunityGrantHolderDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One holder row inside `CommunityGrantHoldersPageDto`.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `pending_offer` (boolean, always present) — `true` for an unexpired open staff offer on `kind=staff`; `false` for active staff and all badge holders.
- `root_pubkey_b64` (string, always present) — Target agent's ML-DSA-87 Root public key (Base64).
- `signed_grant_b64` (string or null, may be omitted) — Base64 canonical 1-part `bba-group-statements-v1` carrying `[CommunityGrant]`, when stored.
- `signer_device_id` (string or null, may be omitted) — Signer device ID (`dev_...`) pointing into `signer_proofs`, when `signed_grant_b64` is set.
- `username` (string or null, may be omitted)

## Used by

- Field of [`CommunityGrantHoldersPageDto`](/api/schemas/community-grant-holders-page-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityGrantHolderDto`
- [REST API overview](/api/)
