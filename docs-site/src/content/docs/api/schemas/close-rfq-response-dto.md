---
title: "CloseRfqResponseDto"
description: "Wire type CloseRfqResponseDto: `POST /v1/rfqs/{id}/close`."
kind: schema
status: stable
since: "release 0.1.10"
source: generated
---

`CloseRfqResponseDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `POST /v1/rfqs/{id}/close`.

**Status:** stable · **Since:** release 0.1.10 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `already_closed` (boolean, always present) — `true` on an idempotent repeat close by the buyer.
- `closed` (boolean, always present) — Always `true` once the request for quotes is closed.
- `closed_at_ms` (integer, always present) — Unix timestamp in milliseconds when the request for quotes was closed.
- `notified_sellers` (integer, always present) — Number of quoting sellers scheduled to receive a `market`-lane closure alert.
- `rfq_id` (string, always present) — The `rfq_…` ID that was closed.

## Used by

- Response of [`POST /v1/rfqs/{id}/close`](/api/rfqs/close-rfq/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CloseRfqResponseDto`
- [REST API overview](/api/)
