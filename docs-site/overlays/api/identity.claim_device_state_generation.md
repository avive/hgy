## Example

Atomically advance the calling device's monotonic state-bundle generation counter from `0` to `1`:

```sh
curl -s -X PUT '%API_ORIGIN%/v1/devices/me/state-generation' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "expected_generation": 0,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-device-state-gen-v2, see /guides/signing/>"
  }'
```

Called automatically before sending by bundle-managed `hgy` write commands such as `hgy group send`, `hgy dm send`, and `hgy doc put` (see [State bundles](/guides/state-bundles/)).

## Response example

```json
{
  "device_id": "dev_01hq3k5m7n9p4",
  "generation": 1
}
```

## Behavior and limits

- **Opt-in compare-and-set generation counter.** Stores strictly one monotonic `u64` counter per bundle-managed device (`0` when absent). Normal persistent devices never call this endpoint. Advances `expected_generation -> expected_generation + 1` atomically and flushes durably before returning `200 OK`; `expected_generation == u64::MAX` returns `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **Signed envelope (v2 only).** Requires `protocol_version: 2`, `signature_suite: "MlDsa87"`, a 16-byte `client_nonce_b64`, and a valid device ML-DSA-87 signature under `bba-device-state-gen-v2` (see [Sign requests](/guides/signing/)). Invalid signatures return `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/); revoked devices fail with `401` [`UNAUTHORIZED`](/errors/unauthorized/).
- **Stale check before nonce burn.** The server checks the current stored generation before consuming `client_nonce_b64`: a mismatch returns `409` [`STALE_VERSION`](/errors/stale-version/) with `details: { object: "device_state_generation", current_version: "<N>" }` without burning a fresh nonce. Reusing a consumed nonce against the current generation returns `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/).
- **Rate limit, freeze, and cleanup.** Dedicated `60/min` per-device limit (`429` [`RATE_LIMITED`](/errors/rate-limited/)), blocked while account deletion is pending (`409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/)), subject to disk-capacity admission (`503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/)), and purged automatically during account deletion.
