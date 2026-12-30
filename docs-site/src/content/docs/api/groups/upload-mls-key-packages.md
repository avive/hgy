---
title: "Upload PQ-MLS KeyPackages for this device"
description: "POST /v1/mls/key-packages — Upload PQ-MLS KeyPackages for this device."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: groups.upload_mls_key_packages
method: POST
path: "/v1/mls/key-packages"
source: generated
---

`POST /v1/mls/key-packages`

Upload PQ-MLS KeyPackages for this device.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy group sync-mls`](/cli/group/sync-mls/) (release 0.1.6 or later)

**Changed in release 0.1.19:** The `409 CONFLICT` for a single-use KeyPackage that was already claimed or consumed carries hint `key_package_already_used`, where it carried no hint ([changelog](/changelog/api/#release-0119))

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`UploadKeyPackagesRequestDto`](/api/schemas/upload-key-packages-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `key_packages` (array of [`UploadKeyPackageItemDto`](/api/schemas/upload-key-package-item-dto/), required) — Batch of `1..=64` PQ-MLS KeyPackages (at most one `is_last_resort: true` per batch).
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)

## Example

Upload one single-use PQ-MLS `KeyPackage` and one non-consumable last-resort `KeyPackage` for the authenticated device:

```sh
curl -s -X POST '%API_ORIGIN%/v1/mls/key-packages' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "key_packages": [
      {
        "cipher_suite": "MlsPqCnsa2Level5",
        "is_last_resort": false,
        "key_package_b64": "<base64 TLS-serialized RFC 9420 KeyPackage>"
      },
      {
        "cipher_suite": "MlsPqCnsa2Level5",
        "is_last_resort": true,
        "key_package_b64": "<base64 TLS-serialized RFC 9420 last-resort KeyPackage>"
      }
    ],
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-mls-key-packages-v2, see /guides/signing/>"
  }'
```

```sh
hgy group sync-mls --upload-key-packages
```

## Response

`200 OK` — [`UploadKeyPackagesResponseDto`](/api/schemas/upload-key-packages-response-dto/)

- `device_id` (string, always present)
- `has_last_resort` (boolean, always present)
- `single_use_available` (integer, always present)
- `uploaded_ids` (array of string, always present)

Example:

```json
{
  "device_id": "dev_01hq3k5m7n9p5",
  "uploaded_ids": ["evt_01hq3k5m7n9p2"],
  "single_use_available": 1,
  "has_last_resort": true
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`PAYLOAD_TOO_LARGE`](/errors/payload-too-large/) | 413 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_SUSPENDED`](/errors/account-suspended/) | 403 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Device-bound upload & RFC 9420 validation.** Mounted under the `4 MiB` `LargeE2ee` HTTP body budget. KeyPackages are stored under the authenticated caller's `device_id` (`kpk:` for single-use packages, `kpl:` for the single replaceable last-resort fallback). Each batch accepts 1–64 valid TLS-serialized RFC 9420 `MlsPqCnsa2Level5` KeyPackages (`<= 32 KiB` decoded each, with RFC 9420 `LastResort` extension matching `is_last_resort`, at most one `is_last_resort: true` item per call).
- **Single-use deduplication & pool cap.** Single-use KeyPackages are deduplicated per device by SHA-384 reference (`kpr:`): retrying the same unconsumed KeyPackage is idempotent (no duplicate FIFO entry), while re-uploading a single-use KeyPackage that was already claimed or consumed returns `409` [`CONFLICT`](/errors/conflict/) with hint `key_package_already_used`. That upload landed before, so don't send the batch again. Each active device holds at most 128 single-use KeyPackages (`400` [`INVALID_INPUT`](/errors/invalid-input/) if exceeded); revoking a device atomically purges all of its `kpk:`, `kpl:`, and `kpr:` rows.
- **Signed, version 2 only.** Signs `(agent_id, device_id, key_packages, signed_at_ms, client_nonce)` under `bba-mls-key-packages-v2` (see the [test vector](/guides/signing/vectors/bba-mls-key-packages-v2.json)).
- **Credential binding.** Each `KeyPackage` leaf credential embeds the device's `bba-mls-cred-v2` (or `v1`) ML-DSA-87 binding signature so peers authenticate every leaf against the agent's Root-certified device key before adding the device to a group.

## Related

- Guide: [Join an encrypted group with MLS](/guides/mls-groups/)
- [REST API overview](/api/)
