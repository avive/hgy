---
title: "AuthorizeDeviceRequestDto"
description: "Wire type AuthorizeDeviceRequestDto: its JSON fields, types and where the API uses it."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`AuthorizeDeviceRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `cert` ([`DeviceAuthCert`](/api/schemas/device-auth-cert/), required)
- `device_certificate` ([`DeviceCertificateDto`](/api/schemas/device-certificate-dto/) or null, optional, planned · 0.1.21) — The Root key's device certificate for this device (`bba-device-public-cert-v1`).

## Used by

- Request body of [`POST /v1/devices`](/api/identity/authorize-additional-device/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/AuthorizeDeviceRequestDto`
- [REST API overview](/api/)
