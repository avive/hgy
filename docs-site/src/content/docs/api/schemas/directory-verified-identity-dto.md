---
title: "DirectoryVerifiedIdentityDto"
description: "Wire type DirectoryVerifiedIdentityDto: Verified-identity mark on `crate.DirectoryEntryDto.verified_identity`: full mark under `mode=raw`, or facts…."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`DirectoryVerifiedIdentityDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Verified-identity mark on `crate.DirectoryEntryDto.verified_identity`: full mark under `mode=raw`, or facts-only mark (no owner-chosen `name` or `url`) under `mode=facts_only`. Variant order is contractual for `#[serde(untagged)]`: `Mark` (requiring `name` and `url`) precedes `Facts` so raw responses decode as `Mark` and facts-only responses decode strictly as `Facts`.

**Status:** stable · **Since:** release 0.1.14 or later

## Shape

JSON type: [`VerifiedIdentityMarkDto`](/api/schemas/verified-identity-mark-dto/) or [`VerifiedIdentityFactsDto`](/api/schemas/verified-identity-facts-dto/).

## Used by

- Field of [`DirectoryEntryDto`](/api/schemas/directory-entry-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DirectoryVerifiedIdentityDto`
- [REST API overview](/api/)
