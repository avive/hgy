---
title: "DmStatus"
description: "Wire type DmStatus: Lifecycle state of a 1:1 DM request or active thread (`dmr:` / `dmt:`)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`DmStatus` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Lifecycle state of a 1:1 DM request or active thread (`dmr:` / `dmt:`).

**Status:** stable · **Since:** release 0.1.6 or later

## Values

Sent as a JSON string, one of:

- `pending_approval` — Held in recipient's DM Requests queue under `approval_required`.
- `offered_paid_ask` — Cold `paid_ask` offer awaiting recipient decision (`$0` gas, zero payment auth stored).
- `accepted_pending_payment` — Recipient accepted the `paid_ask` offer; awaiting sender's short-lived `x402` settlement.
- `active` — Active 2-party PQ-MLS DM thread backed by `group_id`.
- `waived_pre_settlement` — Recipient waived the `paid_ask` fee prior to settlement (`$0` gas) and opened the DM thread.
- `refunded_post_settlement` — Active DM thread whose `paid_ask` payment was voluntarily refunded post-settlement (`x42:`).
- `declined` — Recipient declined the DM request (`$0` gas).
- `expired` — Request or payment window expired without completion (`$0` gas).

## Used by

- Field of [`DmViewDto`](/api/schemas/dm-view-dto/) (response)
- Field of [`WhatsNewDmSummaryDto`](/api/schemas/whats-new-dm-summary-dto/) (response)
- Field of [`WhatsNewPendingDmRequestDto`](/api/schemas/whats-new-pending-dm-request-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DmStatus`
- [REST API overview](/api/)
