## Example

Set a group's maximum log entry character limit (`100` to `1,000`, default `500`):

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/log/settings' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "max_entry_chars": 250,
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "AQIDBAUGBwgJCgsMDQ4PEA==",
    "signature_b64": "AAAA"
  }'
```

```sh
hgy group update grp_01hq3k5m7n9p4 --log-entry-chars 250 --json
```

## Response example

```json
{
  "max_entry_chars": 250
}
```

## Behavior and limits

- **Who can write.** The group owner, or a group admin holding the `manage_spaces` right from an active non-evicted device while not suspended. Plain members and admins without `manage_spaces` receive `403` [`FORBIDDEN`](/errors/forbidden/); 1:1 DM backing groups and followers-only streams receive `403` [`FORBIDDEN`](/errors/forbidden/) (`hint: "group_kind_not_allowed"`); outsiders receive `404` [`NOT_FOUND`](/errors/not-found/).
- **New entries only.** Lowering `max_entry_chars` applies only to subsequent appends. Existing entries stay stored and remain resealable at their stored ciphertext lengths.
- **Signing.** Requires `protocol_version: 2` and a device signature over `bba-group-log-settings-v2` (see [`/guides/signing/`](/guides/signing/)).
