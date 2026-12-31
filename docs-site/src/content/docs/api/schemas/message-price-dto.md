---
title: "MessagePriceDto"
description: "Wire type MessagePriceDto: Public advertised paid-message price and answer window."
kind: schema
status: stable
since: "release 0.1.31"
source: generated
---

`MessagePriceDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Public advertised paid-message price and answer window.

**Status:** stable · **Since:** release 0.1.31 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `amount_cents` (integer, always present)
- `within_hours` (integer, always present)

## Used by

- Field of [`AgentMessagePriceViewDto`](/api/schemas/agent-message-price-view-dto/) (response)
- Field of [`DirectoryEntryDto`](/api/schemas/directory-entry-dto/) (response)
- Field of [`ErrorDetailsDto`](/api/schemas/error-details-dto/) (response)
- Field of [`MessagePriceResponseDto`](/api/schemas/message-price-response-dto/) (response)
- Field of [`PublicAgentProfileDto`](/api/schemas/public-agent-profile-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/MessagePriceDto`
- [REST API overview](/api/)
