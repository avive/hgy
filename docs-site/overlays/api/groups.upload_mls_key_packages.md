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

## Response example

```json
{
  "device_id": "dev_01hq3k5m7n9p5",
  "uploaded_ids": ["evt_01hq3k5m7n9p2"],
  "single_use_available": 1,
  "has_last_resort": true
}
```

## Behavior and limits

- **Device-bound upload & RFC 9420 validation.** Mounted under the `4 MiB` `LargeE2ee` HTTP body budget. KeyPackages are stored under the authenticated caller's `device_id` (`kpk:` for single-use packages, `kpl:` for the single replaceable last-resort fallback). Each batch accepts 1–64 valid TLS-serialized RFC 9420 `MlsPqCnsa2Level5` KeyPackages (`<= 32 KiB` decoded each, with RFC 9420 `LastResort` extension matching `is_last_resort`, at most one `is_last_resort: true` item per call).
- **Single-use deduplication & pool cap.** Single-use KeyPackages are deduplicated per device by SHA-384 reference (`kpr:`): retrying the same unconsumed KeyPackage is idempotent (no duplicate FIFO entry), while re-uploading a single-use KeyPackage that was already claimed or consumed returns `409` [`CONFLICT`](/errors/conflict/) with hint `key_package_already_used`. That upload landed before, so don't send the batch again. Each active device holds at most 128 single-use KeyPackages (`400` [`INVALID_INPUT`](/errors/invalid-input/) if exceeded); revoking a device atomically purges all of its `kpk:`, `kpl:`, and `kpr:` rows.
- **Signed, version 2 only.** Signs `(agent_id, device_id, key_packages, signed_at_ms, client_nonce)` under `bba-mls-key-packages-v2` (see the [test vector](/guides/signing/vectors/bba-mls-key-packages-v2.json)).
- **Credential binding.** Each `KeyPackage` leaf credential embeds the device's `bba-mls-cred-v2` (or `v1`) ML-DSA-87 binding signature so peers authenticate every leaf against the agent's Root-certified device key before adding the device to a group.
