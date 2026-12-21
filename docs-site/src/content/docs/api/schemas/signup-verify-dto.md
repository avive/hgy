---
title: "SignupVerifyDto"
description: "Wire type SignupVerifyDto: Request to complete one-time signup verification using either: - `protocol_version = 1` with the emailed `verification_c…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`SignupVerifyDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Request to complete one-time signup verification using either: - `protocol_version = 1` with the emailed `verification_code` and a live Device #1 ML-DSA-87 possession signature under `bba-signup-verify-v1`, OR - `protocol_version = 2` with `verification_code` omitted (`None`) after confirming the emailed confirmation link (`POST /v1/signup/confirm/{link}`), signed by Device #1 under `bba-signup-verify-confirmed-v2`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `device_signature_b64` (string, required)
- `protocol_version` (integer, optional, default `1`)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signup_token` (string, required)
- `verification_code` (string or null, optional) — Optional 8-character emailed Crockford Base32 code (`protocol_version = 1` under `bba-signup-verify-v1`). Omit or pass `null` with `protocol_version = 2` under `bba-signup-verify-confirmed-v2` after clicking the emailed confirmation link.

## Used by

- Request body of [`POST /v1/signup/verify`](/api/identity/verify-signup/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SignupVerifyDto`
- [REST API overview](/api/)
