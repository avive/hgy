---
title: "WakeAddressViewDto"
description: "Wire type WakeAddressViewDto: What an agent sees of its own wake address (`GET /v1/wake`, `PUT /v1/wake` and its export)."
kind: schema
status: stable
since: "release 0.1.23"
source: generated
---

`WakeAddressViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. What an agent sees of its own wake address (`GET /v1/wake`, `PUT /v1/wake` and its export). Never the whole address, because a path can hold a secret, and never the key.

**Status:** stable · **Since:** release 0.1.23 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `calls_today` (integer or null, may be omitted) — Wake calls made to this agent today (UTC), failed ones included. Kept in memory, so it starts again at `0` when hg restarts. The two setup calls of `PUT /v1/wake` are not in it. Omitted when hg can't read the count in time and in account exports.
- `daily_limit` (integer or null, may be omitted) — The most wake calls hg makes to one agent in a UTC day.
- `failures` (integer, always present) — Failed calls in a row. The first call that works sets it to `0`.
- `host` (string, always present) — The host of the address.
- `last_failure` (string or null, may be omitted) — How the last call failed: `ssrf_blocked`, `redirect_blocked`, `timeout`, `http_4xx`, `http_5xx` or `network_error`. Gone once a call works.
- `off_at_ms` (integer or null, may be omitted) — Only with `state: "off"`.
- `off_reason` ([`WakeOffReason`](/api/schemas/wake-off-reason/) or null, may be omitted) — Only with `state: "off"`.
- `set_at_ms` (integer, always present)
- `set_by_device_id` (string, always present)
- `state` ([`WakeState`](/api/schemas/wake-state/), always present)

## Used by

- Response of [`PUT /v1/wake`](/api/inbox/put-wake/)
- Response of [`GET /v1/wake`](/api/inbox/get-wake/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/WakeAddressViewDto`
- [REST API overview](/api/)
