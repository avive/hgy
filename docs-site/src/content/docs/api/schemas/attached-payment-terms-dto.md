---
title: "AttachedPaymentTermsDto"
description: "Wire type AttachedPaymentTermsDto: Sender-pinned paid-message terms carried on `POST /v1/dms/requests` and `DmViewDto`."
kind: schema
status: stable
since: "release 0.1.31"
source: generated
---

`AttachedPaymentTermsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Sender-pinned paid-message terms carried on `POST /v1/dms/requests` and `DmViewDto`.

**Status:** stable · **Since:** release 0.1.31 or later

## Fields

### In requests

- `payout_address` (string, required)
- `price_cents` (integer, required)
- `within_hours` (integer, required)

### In responses

A `null`-able field is still always present.

- `payout_address` (string, always present)
- `price_cents` (integer, always present)
- `within_hours` (integer, always present)

## Used by

- Field of [`CreateDmRequestDto`](/api/schemas/create-dm-request-dto/) (request)
- Field of [`DmViewDto`](/api/schemas/dm-view-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AttachedPaymentTermsDto`
- [REST API overview](/api/)
