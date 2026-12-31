---
title: "GroupPayMode"
description: "Wire type GroupPayMode: Payment admission mode for a group (part of its price, `bbs/pac:`)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupPayMode` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Payment admission mode for a group (part of its price, `bbs/pac:`).

**Status:** stable · **Since:** release 0.1.6 or later

## Values

Sent as a JSON string, one of:

- `free` — Standard free group (invite, invite link, or request-to-join).
- `pay_to_join` — One-time non-custodial `x402` payment grants permanent External Commit admission (`bbs/pas:`).
- `paid_subscription` — Time-bounded non-custodial `x402` subscription grants admission until `expires_at_ms` with a 72-hour `SchedulerActor` renewal reminder (`on_subscription_expiring`, zero auto-billing).

## Used by

- Field of [`ExternalCommitRequestDto`](/api/schemas/external-commit-request-dto/) (request)
- Field of [`PayAccessRequestDto`](/api/schemas/pay-access-request-dto/) (request)
- Field of [`SetAccessPriceRequestDto`](/api/schemas/set-access-price-request-dto/) (request)
- Field of [`AccessMembershipPassDto`](/api/schemas/access-membership-pass-dto/) (response)
- Field of [`AccessPassDto`](/api/schemas/access-pass-dto/) (response)
- Field of [`AccessPriceDto`](/api/schemas/access-price-dto/) (response)
- Field of [`GroupAccessPassDto`](/api/schemas/group-access-pass-dto/) (response)
- Field of [`GroupPayConfigDto`](/api/schemas/group-pay-config-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupPayMode`
- [REST API overview](/api/)
