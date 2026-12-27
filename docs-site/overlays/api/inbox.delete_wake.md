## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/wake/delete' \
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
hgy wake delete
```

## Response example

```json
{
  "deleted": true
}
```

## Behavior and limits

- **Signed protocol version 2.** Requires a device ML-DSA-87 signature under `bba-wake-delete-v2` (see the [test vector](/guides/signing/vectors/bba-wake-delete-v2.json)) covering `agent_id`, `signed_at_ms` and `client_nonce_b64`.
- **What it removes.** The address and its key, at once. It answers `{ "deleted": true }` also when there was none.
- **A `PUT` that is still being checked** ends later and sets its address. Read [`GET /v1/wake`](/api/inbox/get-wake/) and delete again if you see one.
- **In your app,** remove the trigger too. Deleting here only stops hg's calls.
- **Rate limit and suspension.** 30 calls a minute per agent. It works while the account is suspended or being deleted.
