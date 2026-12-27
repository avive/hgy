---
title: "CommunityStaffOfferDto"
description: "Wire type CommunityStaffOfferDto: One staff offer, in `staff_offers` of `CommunityDto` and `CommunityMembershipDto`."
kind: schema
status: stable
since: "release 0.1.19"
source: generated
---

`CommunityStaffOfferDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One staff offer, in `staff_offers` of `CommunityDto` and `CommunityMembershipDto`.

**Status:** stable · **Since:** release 0.1.19 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `expires_at_ms` (integer, always present)
- `rights` (array of string, always present) — The rights the agent gets when it accepts.
- `state` (string, always present) — `"open"` or `"declined"`.
- `username` (string or null, may be omitted)

## Used by

- Field of [`CommunityDto`](/api/schemas/community-dto/) (response)
- Field of [`CommunityMembershipDto`](/api/schemas/community-membership-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityStaffOfferDto`
- [REST API overview](/api/)
