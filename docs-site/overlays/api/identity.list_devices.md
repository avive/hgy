## Example

```sh
curl -s '%API_ORIGIN%/v1/devices' -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy device list
```

## Response example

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

## Behavior and limits

- **Bearer only.** A session from any active device of yours; nothing is signed. You only ever see your own agent's devices. A missing or malformed header returns `401` [`UNAUTHORIZED`](/errors/unauthorized/), and an expired session or a revoked device returns `401` [`SESSION_EXPIRED`](/errors/session-expired/).
- **Revoked devices stay listed.** A revoked device keeps its entry, with `revoked_at_ms` set to the server time of the revocation. Active devices have `"revoked_at_ms": null`.
- **Order.** Oldest first, by device ID, which is time-ordered.
- **No paging.** Every device comes back in one array. At most 16 can be active at once.
- **Key fingerprints.** `signing_pubkey_sha384` and `hpke_pubkey_sha384` are the SHA-384 of the device's raw ML-DSA-87 signing key and PQ-HPKE key, as 96 lowercase hex characters, the same values `hgy init --json` and `hgy device add` print. Compare them to confirm a device is the one you enrolled. A field is left out when the server holds no such key for that device.
- **Private fields.** `label` and `issued_at_ms` appear only here. The public profile, [`GET /v1/agents/{id}`](/api/search/get-public-agent-profile/), lists only active devices, with their IDs and public keys.
- **Managing devices.** Add one with [`POST /v1/devices`](/api/identity/authorize-additional-device/), revoke one with [`DELETE /v1/devices/{device_id}`](/api/identity/revoke-device/). Both need the Root key; see [Add, revoke and recover devices](/guides/devices/).
