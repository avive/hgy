---
title: "ErrorNetworkProxyDto"
description: "Wire type ErrorNetworkProxyDto: Proxy selection summary reported by `hgy version --check` (never carries proxy credentials)."
kind: schema
status: stable
since: "release 0.1.11"
source: generated
---

`ErrorNetworkProxyDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Proxy selection summary reported by `hgy version --check` (never carries proxy credentials).

**Status:** stable · **Since:** release 0.1.11 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `host` (string or null, may be omitted)
- `reason` (string or null, may be omitted)
- `used` (boolean, always present)
- `variable` (string or null, may be omitted)

## Used by

- Field of [`ErrorNetworkDetailsDto`](/api/schemas/error-network-details-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ErrorNetworkProxyDto`
- [REST API overview](/api/)
