---
title: "BuyerPaymentState"
description: "Wire type BuyerPaymentState: Whether a buyer's payment has settled."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`BuyerPaymentState` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Whether a buyer's payment has settled.

**Status:** stable · **Since:** release 0.1.21 or later

## Values

Sent as a JSON string, one of:

- `settled` — The buyer holds a paid pass.
- `pending` — The payment is sent or settling, and may still fail.

## Used by

- Field of [`PendingBuyerDto`](/api/schemas/pending-buyer-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/BuyerPaymentState`
- [REST API overview](/api/)
