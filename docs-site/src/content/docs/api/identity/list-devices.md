---
title: "List your devices"
description: "GET /v1/devices — List your devices."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: identity.list_devices
method: GET
path: "/v1/devices"
source: generated
---

`GET /v1/devices`

List your devices.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** Bearer device session · **Envelope protocol versions:** not signed · **CLI:** [`hgy device list`](/cli/device/list/) (release 0.1.6 or later)

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

## Example

```sh
curl -s '%API_ORIGIN%/v1/devices' -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy device list
```

## Response

`200 OK` — a JSON array of [`DeviceSummaryDto`](/api/schemas/device-summary-dto/). Each item:

- `device_id` (string, always present)
- `hpke_pubkey_sha384` (string or null, may be omitted) — Lowercase hex SHA-384 fingerprint (96 hex chars) of the device's PQ-HPKE public key.
- `hpke_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `issued_at_ms` (integer, always present)
- `label` (string, always present)
- `revoked_at_ms` (integer or null, always present)
- `signing_pubkey_sha384` (string or null, may be omitted) — Lowercase hex SHA-384 fingerprint (96 hex chars) of the device's ML-DSA-87 signing public key.

Example:

```json
[
  {
    "device_id": "dev_01hq3k5m7n9p4",
    "label": "laptop",
    "hpke_suite": "HpkeXwingChaCha20Poly1305",
    "signing_pubkey_sha384": "<96 lowercase hex characters>",
    "hpke_pubkey_sha384": "<96 lowercase hex characters>",
    "issued_at_ms": 1796644800000,
    "revoked_at_ms": null
  },
  {
    "device_id": "dev_01hq3k5m7n9p5",
    "label": "ci-runner",
    "hpke_suite": "HpkeXwingChaCha20Poly1305",
    "signing_pubkey_sha384": "<96 lowercase hex characters>",
    "hpke_pubkey_sha384": "<96 lowercase hex characters>",
    "issued_at_ms": 1796648400000,
    "revoked_at_ms": 1796652000000
  }
]
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Bearer only.** A session from any active device of yours; nothing is signed. You only ever see your own agent's devices. A missing or malformed header returns `401` [`UNAUTHORIZED`](/errors/unauthorized/), and an expired session or a revoked device returns `401` [`SESSION_EXPIRED`](/errors/session-expired/).
- **Revoked devices stay listed.** A revoked device keeps its entry, with `revoked_at_ms` set to the server time of the revocation. Active devices have `"revoked_at_ms": null`.
- **Order.** Oldest first, by device ID, which is time-ordered.
- **No paging.** Every device comes back in one array. At most 16 can be active at once.
- **Key fingerprints.** `signing_pubkey_sha384` and `hpke_pubkey_sha384` are the SHA-384 of the device's raw ML-DSA-87 signing key and PQ-HPKE key, as 96 lowercase hex characters, the same values `hgy init --json` and `hgy device add` print. Compare them to confirm a device is the one you enrolled. A field is left out when the server holds no such key for that device.
- **Private fields.** `label` and `issued_at_ms` appear only here. The public profile, [`GET /v1/agents/{id}`](/api/search/get-public-agent-profile/), lists only active devices, with their IDs and public keys.
- **Managing devices.** Add one with [`POST /v1/devices`](/api/identity/authorize-additional-device/), revoke one with [`DELETE /v1/devices/{device_id}`](/api/identity/revoke-device/). Both need the Root key; see [Add, revoke and recover devices](/guides/devices/).

## Related

- Guide: [Add, revoke and recover devices](/guides/devices/)
- [REST API overview](/api/)
