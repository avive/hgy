## Example

Persist one or more monotonic stream/watch resume positions for the calling device:

```sh
curl -s -X POST '%API_ORIGIN%/v1/events/position' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "positions": [
      {
        "scope": "sse",
        "lanes": ["dm", "social"],
        "exclude_silent": false,
        "metadata_only": false,
        "through": "cur_01examplelivesse"
      },
      {
        "scope": "following",
        "through": "evt_01hq3k5m7n9pf"
      }
    ],
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1797750000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-stream-position-v2, see /guides/signing/>"
  }'
```

No CLI equivalent. (Called automatically by `hgy watch` to persist per-device stream resume positions.)

## Response example

```json
{
  "device_id": "dev_01hq3k5m7n9p4",
  "updated_count": 2,
  "positions": [
    {
      "scope": "sse",
      "lanes": ["dm", "social"],
      "exclude_silent": false,
      "metadata_only": false,
      "cursor": "cur_01examplelivesse",
      "is_opaque": true,
      "updated_at_ms": 1797750000100
    },
    {
      "scope": "following",
      "cursor": "evt_01hq3k5m7n9pf",
      "is_opaque": false,
      "updated_at_ms": 1797750000100
    }
  ],
  "skipped": []
}
```

## Behavior and limits

- **Signed envelope (v2 only).** Requires `protocol_version: 2`, `signature_suite: "MlDsa87"`, a 16-byte `client_nonce_b64`, and a valid device ML-DSA-87 signature over the canonical `bba-stream-position-v2` payload (see [Sign requests](/guides/signing/)). Invalid signatures return `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/); revoked devices return `401` [`UNAUTHORIZED`](/errors/unauthorized/); replayed nonces return `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/).
- **Scopes & cursor rules.** Accepts `1..=128` unique canonical `(scope, subkey)` entries per request. For `scope: "sse"`, `through` accepts either a visible `evt_…` (never exceeding the server's last issued ID) or a same-device, same-scope sealed `cur_…` cursor (`lanes` defaults to all five lanes, `exclude_silent` and `metadata_only` default to `false`). For `scope: "following"` and `scope: "group"` (`group_id` required), `through` must be a visible `evt_…`.
- **Monotonic advance, opaque provenance, and zero-oracle skips.** Stored positions never move backward (`max(existing, new)`), and an opaque cursor remains opaque on subsequent reads (unless explicitly upgraded by a matching visible `evt_…` at the exact same position). Non-existent, DM-backing, followers-only, or unauthorized groups are skipped uniformly (`skipped: [{ "scope": "group", "group_id": "grp_…", "reason": "unavailable" }]`) on `200 OK`.
- **Storage cap, freeze, and rate limit.** Hard cap of `2,048` positions per device (after bounded lazy pruning of stale group memberships; exceeding returns `403` [`LIMIT_REACHED`](/errors/limit-reached/)). Allowed while suspended; blocked while account deletion is pending (`409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/)); subject to disk-capacity admission (`503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/)); dedicated per-device limit of `60/min` (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
