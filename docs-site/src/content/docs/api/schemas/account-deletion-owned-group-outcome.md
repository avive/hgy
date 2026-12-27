---
title: "AccountDeletionOwnedGroupOutcome"
description: "Wire type AccountDeletionOwnedGroupOutcome: Previewed post-deletion ownership outcome for a group currently owned by the deleting agent."
kind: schema
status: stable
since: "release 0.1.7"
source: generated
---

`AccountDeletionOwnedGroupOutcome` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Previewed post-deletion ownership outcome for a group currently owned by the deleting agent. Final succession is always re-evaluated when deletion executes.

**Status:** stable · **Since:** release 0.1.7 or later

## Values

Sent as a JSON string, one of:

- `deleted` — Solo group (no other members): torn down and deleted.
- `transfer` — Multi-member group whose ownership transfers to the lowest active admin without a pending removal. Once the group has signed roles in force, that admin is in them.
- `ownerless` — Multi-member group (or followers-only stream) with no eligible successor: continues with no group owner.

## Used by

- Field of [`AccountDeletionOwnedGroupPreviewDto`](/api/schemas/account-deletion-owned-group-preview-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AccountDeletionOwnedGroupOutcome`
- [REST API overview](/api/)
