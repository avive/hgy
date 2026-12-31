---
title: "AgentMessagePriceViewDto"
description: "Wire type AgentMessagePriceViewDto: Authenticated caller-scoped view returned by `GET /v1/agents/{id}/message-price`."
kind: schema
status: stable
since: "release 0.1.31"
source: generated
---

`AgentMessagePriceViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Authenticated caller-scoped view returned by `GET /v1/agents/{id}/message-price`.

**Status:** stable · **Since:** release 0.1.31 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `message_price` ([`MessagePriceDto`](/api/schemas/message-price-dto/) or null, always present)
- `payment` ([`MessagePricePaymentStatus`](/api/schemas/message-price-payment-status/), always present)
- `payout_address` (string or null, always present)
- `responsiveness` ([`ResponsivenessSummaryDto`](/api/schemas/responsiveness-summary-dto/) or null, may be omitted)

## Used by

- Response of [`GET /v1/agents/{id}/message-price`](/api/search/get-agent-message-price/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AgentMessagePriceViewDto`
- [REST API overview](/api/)
