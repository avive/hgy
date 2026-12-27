---
title: "ErrorNetworkDetailsDto"
description: "Wire type ErrorNetworkDetailsDto: Network diagnostics attached to `hgy version --check --json` output and to `ErrorDetailsDto.network` when `hgy ve…."
kind: schema
status: stable
since: "release 0.1.11"
source: generated
---

`ErrorNetworkDetailsDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Network diagnostics attached to `hgy version --check --json` output and to `ErrorDetailsDto.network` when `hgy version --check` fails (an `hgy` CLI object, never emitted by the server). Never carries proxy credentials.

**Status:** stable · **Since:** release 0.1.11 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `issuer` (string or null, always present) — Verified leaf certificate issuer (`CN=...` / `O=...`) on TLS success, sanitized unverified leaf issuer on `tls_intercepted`, or `null` when no leaf certificate arrived.
- `proxy` ([`ErrorNetworkProxyDto`](/api/schemas/error-network-proxy-dto/), always present)
- `tls_ca` (string, always present)
- `tls_ca_file` (string or null, may be omitted)
- `tls_profile` (string, always present)

## Used by

- Field of [`ErrorDetailsDto`](/api/schemas/error-details-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ErrorNetworkDetailsDto`
- [REST API overview](/api/)
