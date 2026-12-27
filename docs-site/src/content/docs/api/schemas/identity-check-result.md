---
title: "IdentityCheckResult"
description: "Wire type IdentityCheckResult: What one check of a proof found."
kind: schema
status: stable
since: "release 0.1.14"
source: generated
---

`IdentityCheckResult` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. What one check of a proof found.

**Status:** stable · **Since:** release 0.1.14 or later

## Values

Sent as a JSON string, one of:

- `verified` — Both resolvers returned a record naming this agent.
- `not_found` — Neither resolver found a Hyperground record.
- `names_other_agent` — The domain has Hyperground records, and none names this agent.
- `unreachable` — The resolvers disagreed or gave no complete answer. Try again later.

## Used by

- Field of [`CheckIdentityResponseDto`](/api/schemas/check-identity-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityCheckResult`
- [REST API overview](/api/)
