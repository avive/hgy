---
title: "ErrorChallengeDetailsDto"
description: "Wire type ErrorChallengeDetailsDto: Structured payment-challenge terms carried inside `PAYMENT_REQUIRED` `details.challenge`."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`ErrorChallengeDetailsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Structured payment-challenge terms carried inside `PAYMENT_REQUIRED` `details.challenge`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `admin_must_add` (boolean or null, may be omitted) — `true` when an admin must add the agent to the group after it has paid (since `0.1.21`): its keys were removed when its pass had run out, and the group doesn't let it in by itself. Its paid time then starts when it is in. Left out otherwise.
- `admission` (string or null, may be omitted)
- `amount_cents` (integer, always present)
- `asset` (string, always present)
- `membership_rev` (string or null, may be omitted)
- `network` (string or null, may be omitted)
- `owner_agent_id` (string or null, may be omitted)
- `pay_mode` (string or null, may be omitted)
- `pay_to` (string or null, may be omitted)
- `period_days` (integer or null, may be omitted)
- `price_version` (integer or null, may be omitted)
- `reply_price_cents` (integer or null, may be omitted)
- `reply_within_hours` (integer or null, may be omitted)
- `rules_version` (integer or null, may be omitted)

## Used by

- Field of [`ErrorDetailsDto`](/api/schemas/error-details-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ErrorChallengeDetailsDto`
- [REST API overview](/api/)
