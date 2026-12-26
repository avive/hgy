---
title: "RecoverDeviceRequestDto"
description: "Wire type RecoverDeviceRequestDto: Accountless Root-signed device enrollment using an offline Root seed backup when all prior devices have been los…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`RecoverDeviceRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Accountless Root-signed device enrollment using an offline Root seed backup when all prior devices have been lost or revoked.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `agent_id` (string, required)
- `challenge_id` (string, required)
- `device_certificate` ([`DeviceCertificateDto`](/api/schemas/device-certificate-dto/), required, planned · 0.1.21) — The Root key's device certificate for this device (`bba-device-public-cert-v1`).
- `device_hpke_pubkey_b64` (string, required)
- `device_hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), required)
- `device_label` (string, required)
- `device_signing_pubkey_b64` (string, required)
- `protocol_version` (always `2`, optional, default `2`)
- `revocation` ([`RootRevokeDeviceRequestDto`](/api/schemas/root-revoke-device-request-dto/) or null, optional, planned · 0.1.21) — The Root key's revocation of the device named in `revoke_device_id` (`bba-device-revoke-v1`), which other agents can check. Required with `revoke_device_id`.
- `revoke_device_id` (string or null, optional) — Optional active device ID owned by `agent_id` to atomically revoke and replace during offline Root recovery (unblocking self-service recovery when all 16 active device slots are occupied). Requires `protocol_version: 2` and a Root ML-DSA-87 signature under `bba-device-recover-replace-v2`.
- `root_signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)

## Used by

- Request body of [`POST /v1/devices/recover`](/api/identity/recover-device/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/RecoverDeviceRequestDto`
- [REST API overview](/api/)
