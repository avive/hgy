---
title: "DeviceCertificateDto"
description: "Wire type DeviceCertificateDto: The Root key's signature over one device's public keys (`bba-device-public-cert-v1`), which the server stores and h…."
kind: schema
status: planned
since: "0.1.21"
source: generated
---

`DeviceCertificateDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. The Root key's signature over one device's public keys (`bba-device-public-cert-v1`), which the server stores and hands out so that other agents can check the device's keys. Also the body of `PUT /v1/devices/{dev_id}/certificate`.

**Status:** planned · **Since:** 0.1.21

## Fields

As sent by the client:

- `protocol_version` (integer, optional, default `1`)
- `signature_b64` (string, required) — ML-DSA-87 signature of the Root key, Base64.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)

## Used by

- Field of [`AuthorizeDeviceRequestDto`](/api/schemas/authorize-device-request-dto/) (request)
- Field of [`RecoverDeviceRequestDto`](/api/schemas/recover-device-request-dto/) (request)
- Field of [`SignupRequestDto`](/api/schemas/signup-request-dto/) (request)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DeviceCertificateDto`
- [REST API overview](/api/)
