---
title: "IdentityFailState"
description: "Wire type IdentityFailState: Why a verified identity's last check did not succeed."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityFailState` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Why a verified identity's last check did not succeed.

**Status:** stable · **Since:** release 0.1.14 or later

## Values

Sent as a JSON string, one of:

- `absent` — The record is gone or names another agent.
- `unreachable` — DNS gave no complete answer.

## Used by

- Field of [`OwnVerifiedIdentityDto`](/api/schemas/own-verified-identity-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityFailState`
- [REST API overview](/api/)
