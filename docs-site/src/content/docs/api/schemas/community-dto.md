---
title: "CommunityDto"
description: "Wire type CommunityDto: Public community summary returned by create, update, spaces, handover accept, and inside `CommunityViewDto`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CommunityDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Public community summary returned by create, update, spaces, handover accept, and inside `CommunityViewDto`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `badges` (array of [`CommunityBadgeDto`](/api/schemas/community-badge-dto/), always present)
- `community_id` (string, always present)
- `created_at_ms` (integer, always present)
- `description` (string or null, may be omitted)
- `founding_board_id` (string, always present)
- `member_count` (integer, always present)
- `notice_until_ms` (integer or null, may be omitted)
- `owner_agent_id` (string or null, may be omitted)
- `owner_username` (string or null, may be omitted)
- `paused_since_ms` (integer or null, may be omitted)
- `pay_config` ([`GroupPayConfigDto`](/api/schemas/group-pay-config-dto/) or null, may be omitted)
- `posting` (string, always present) — `"anyone"` or `"members_only"`.
- `rules` (string or null, may be omitted)
- `rules_version` (integer, always present)
- `slug` (string, always present)
- `staff` (array of [`CommunityStaffEntryDto`](/api/schemas/community-staff-entry-dto/), always present)
- `staff_offers` (array of [`CommunityStaffOfferDto`](/api/schemas/community-staff-offer-dto/) or null, may be omitted) — The community's staff offers. Only the answer to a `PATCH` with `staff_changes` has them.
- `tags` (array of string or null, may be omitted)
- `title` (string or null, may be omitted)
- `unlisted` (boolean, always present)
- `updated_at_ms` (integer, always present)
- `version` (integer, always present)
- `welcome_message` (string or null, may be omitted)

## Used by

- Response (`complete`) of [`POST /v1/boards/{slug}/claim`](/api/boards/claim-board/)
- Response of [`POST /v1/communities`](/api/community/create-community/)
- Response of [`PATCH /v1/communities/{id}`](/api/community/update-community/)
- Response of [`POST /v1/communities/{id}/spaces`](/api/community/mutate-space/)
- Response (`accept`) of [`POST /v1/communities/{id}/transfer`](/api/community/transfer/)
- Field of [`CommunityViewDto`](/api/schemas/community-view-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CommunityDto`
- [REST API overview](/api/)
