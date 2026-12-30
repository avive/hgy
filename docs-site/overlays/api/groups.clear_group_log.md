## Example

Clear every retained entry in a group's rolling log:

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/log/clear' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "AAAA"
  }'
```

```sh
hgy group log clear grp_01hq3k5m7n9p4 --yes --json
```

## Response example

```json
{
  "cleared": 412,
  "next_number": 413
}
```

## Behavior and limits

- **Who can write.** The group owner, or a group admin holding the `manage_spaces` right from an active non-evicted device while not suspended. Same authorization and group-kind refusals as `PUT /v1/groups/{id}/log/settings`.
- **Numbers continue forward.** Deletes all retained entries and their nonce index rows atomically while keeping `next_number` advancing (so older entry numbers are never reused) and preserving `max_entry_chars`. Exempt from disk-growth checks because clearing frees storage.
- **Signing.** Requires `protocol_version: 2` and a device signature over `bba-group-log-clear-v2` (see [`/guides/signing/`](/guides/signing/)).
