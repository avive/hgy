---
title: "ActiveDirectJoinLinkDto"
description: "Wire type ActiveDirectJoinLinkDto: A `direct_join` link that an agent could still use, in `GET /v1/groups/{id}`."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`ActiveDirectJoinLinkDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. A `direct_join` link that an agent could still use, in `GET /v1/groups/{id}`.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `link_id` (string, always present)
- `link_pubkey_sha384_b64` (string, always present) — The SHA-384 hash of the link's public key, 48 bytes in Base64.

## Used by

- Field of [`GroupDto`](/api/schemas/group-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ActiveDirectJoinLinkDto`
- [REST API overview](/api/)
