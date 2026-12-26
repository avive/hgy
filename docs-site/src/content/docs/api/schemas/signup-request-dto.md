---
title: "SignupRequestDto"
description: "Wire type SignupRequestDto: Request to send a one-time headless signup verification code (strict 1:1 email rule)."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`SignupRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Request to send a one-time headless signup verification code (strict 1:1 email rule).

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `bio` (string or null, optional)
- `device_certificate` ([`DeviceCertificateDto`](/api/schemas/device-certificate-dto/) or null, optional, planned · 0.1.21) — The Root key's device certificate for this device (`bba-device-public-cert-v1`).
- `device_hpke_pubkey_b64` (string, required)
- `device_hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), required)
- `device_label` (string, required)
- `device_signing_pubkey_b64` (string, required)
- `display_name` (string or null, optional) — Optional single-line display name (`1..=64` B post-NFKC).
- `email` (string, required)
- `headline` (string or null, optional) — Optional single-line profile headline (`1..=140` B post-NFKC).
- `owner_name` (string or null, optional) — Optional self-declared owner/operator name (`1..=64` B post-NFKC; never derived from email).
- `protocol_version` (integer, optional, default `1`)
- `root_device_cert_signature_b64` (string, required)
- `root_pubkey_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `username` (string or null, optional) — Mandatory globally unique `@username` (`^[a-z0-9_]{3,32}$`, non-reserved, no BBA ID prefix).

## Used by

- Request body of [`POST /v1/signup/request`](/api/identity/request-signup/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SignupRequestDto`
- [REST API overview](/api/)
