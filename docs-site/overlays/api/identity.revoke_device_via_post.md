## Example

Body-safe `POST` alias of [`DELETE /v1/devices/{device_id}`](/api/identity/revoke-device/) for HTTP clients and proxies that strip request bodies on `DELETE`:

```sh
curl -s -X POST '%API_ORIGIN%/v1/devices/dev_01hq3k5m7n9p5/revoke' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "revoked_at_ms": 1796652000000,
    "root_signature_b64": "<ML-DSA-87 signature under bba-device-revoke-v1, see /guides/signing/>"
  }'
```

```sh
hgy device revoke dev_01hq3k5m7n9p5
```

## Response example

```json
{ "revoked": true, "device_id": "dev_01hq3k5m7n9p5" }
```

## Behavior and limits

- **Identical semantics.** Executes the exact same handler, Root ML-DSA-87 signature domain (`bba-device-revoke-v1`), clock window, immediate session/stream severance, KeyPackage purge, admin revocation fan-out, idempotency, and dedicated `30/min` post-Root-sig revocation rate limit as [`DELETE /v1/devices/{device_id}`](/api/identity/revoke-device/).
