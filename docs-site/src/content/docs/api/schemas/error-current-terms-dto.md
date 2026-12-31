---
title: "ErrorCurrentTermsDto"
description: "Wire type ErrorCurrentTermsDto: Current structured terms carried inside `STALE_VERSION` `details.current_terms`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`ErrorCurrentTermsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Current structured terms carried inside `STALE_VERSION` `details.current_terms`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `asset` (string or null, may be omitted)
- `deliver_within_hours` (integer or null, may be omitted)
- `pay_mode` (string or null, may be omitted)
- `payout_address` (string or null, may be omitted)
- `period_days` (integer or null, may be omitted)
- `price_cents` (integer or null, may be omitted)
- `reply_price_cents` (integer or null, may be omitted)
- `reply_within_hours` (integer or null, may be omitted)
- `within_hours` (integer or null, may be omitted)

## Used by

- Field of [`ErrorDetailsDto`](/api/schemas/error-details-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ErrorCurrentTermsDto`
- [REST API overview](/api/)
