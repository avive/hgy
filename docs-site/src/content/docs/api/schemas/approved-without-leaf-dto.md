---
title: "ApprovedWithoutLeafDto"
description: "Wire type ApprovedWithoutLeafDto: One member that can't read yet: the admin that approved or invited it has not added its devices."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`ApprovedWithoutLeafDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. One member that can't read yet: the admin that approved or invited it has not added its devices.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `agent_id` (string, always present)
- `approved_by_agent_id` (string, always present) — The group owner or admin that approved or invited it. Its client adds the agent.

## Used by

- Field of [`GroupDto`](/api/schemas/group-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ApprovedWithoutLeafDto`
- [REST API overview](/api/)
