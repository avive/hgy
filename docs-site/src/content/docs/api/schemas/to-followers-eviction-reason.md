---
title: "ToFollowersEvictionReason"
description: "Wire type ToFollowersEvictionReason: Closed reason tag explaining why a former `to_followers` stream member is awaiting owner MLS `Remove` eviction…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`ToFollowersEvictionReason` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Closed reason tag explaining why a former `to_followers` stream member is awaiting owner MLS `Remove` eviction (`living_docs/tfp:`).

**Status:** stable · **Since:** release 0.1.6 or later

## Values

Sent as a JSON string, one of:

- `full_block`
- `remove_follower`
- `unfollow`

## Used by

- Field of [`PendingStreamEvictionDto`](/api/schemas/pending-stream-eviction-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ToFollowersEvictionReason`
- [REST API overview](/api/)
