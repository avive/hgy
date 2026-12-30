## Example

Reseal one or more log entries under the group's current PQ-MLS epoch (or repair a broken piece at the current epoch):

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/log/sealed' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "mls_epoch": 4,
    "entries": [
      {
        "number": 412,
        "nonce_b64": "AQIDBAUGBwgJCgsM",
        "ciphertext_b64": "AAAAAAAAAAAAAAAAAAAAAA=="
      }
    ],
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "AAAA"
  }'
```

`hgy` does this by itself after the group's key has changed, and when it repairs a broken piece. The next command that reads or writes in the group is enough, for example:

```sh
hgy group log grp_01hq3k5m7n9p4
```

## Response example

```json
{
  "sealed": [412],
  "skipped": []
}
```

## Behavior and limits

- **Who can write.** Every current member permitted to add log entries (`POST /v1/groups/{id}/log`), including groups where `admins_only_send` is enabled.
- **Epoch, repair & exact length.** `mls_epoch` must match the group's current epoch (`409` [`CONFLICT`](/errors/conflict/)). Every still-stored entry in `entries` (`1` to `1,000` unique entry numbers, JSON body capped at 3 MiB -> `413` [`PAYLOAD_TOO_LARGE`](/errors/payload-too-large/)) updates `mls_epoch`, `sealed_by_device_id`, `nonce_b64`, and `ciphertext_b64` in place—including pieces already at the current epoch so a member holding a verified local copy can repair a broken piece—while keeping the original writer metadata and `signed` envelope verbatim. Every replacement ciphertext must match the entry's stored ciphertext byte length (`400` [`INVALID_INPUT`](/errors/invalid-input/)). Dropped or cleared entries are never recreated and appear in `skipped`.
- **Quota & signing.** Charges only the resealed ciphertext bytes (never signatures) to the caller's shared `10 MiB/24h` outbound encrypted byte quota. Requires `protocol_version: 2` and a device signature over `bba-group-log-reseal-v2` (see [`/guides/signing/`](/guides/signing/)).
