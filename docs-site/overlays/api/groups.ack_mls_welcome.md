## Example

Acknowledge local adoption of a PQ-MLS `Welcome` for the authenticated device:

```sh
curl -s -X POST '%API_ORIGIN%/v1/mls/welcomes/evt_01hq3k5m7n9p2/ack' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-mls-welcome-ack-v2, see /guides/signing/>"
  }'
```

Called automatically by `hgy group sync-mls` after adopting a pending Welcome.

## Response example

```json
{
  "welcome_id": "evt_01hq3k5m7n9p2",
  "group_id": "grp_01hq3k5m7n9p4",
  "epoch": 1,
  "acknowledged": true,
  "released": true
}
```

## Behavior and limits

- **Exact recipient device only (read-only & suspended members allowed).** Authorizes strictly the active non-revoked recipient device that owns `welcome_id` (`wlc:<device_id><welcome_id>`). Read-only restricted and suspended group members are explicitly allowed to acknowledge their `Welcome` after adopting the MLS group locally so they can release their device entry from the epoch's `grw:` Welcome pin without sending a message or commit or blocking group admins. Another device, another agent, or an unknown/expired `welcome_id` gets `404` [`NOT_FOUND`](/errors/not-found/); a device removed from the group gets `403` [`FORBIDDEN`](/errors/forbidden/) with hint `device_removed_from_group`: that Welcome can never be acknowledged, so stop retrying it.
- **Scoped pin release, durability & idempotency.** Removes only the calling device's entry from `relay/grw:<group_id><epoch>` (preserving pins for any sibling or co-welcomed devices that have not yet confirmed), deletes `wlc:<device_id><welcome_id>`, writes a bounded receipt (`wla:<device_id><welcome_id>` for the Welcome's remaining TTL), and flushes `GroupSync` durability before returning `200 OK` on both first acknowledgement (`released: true`) and idempotent retries (`released: false`).
- **Optional `discarded`** (release 0.1.21 or later). Send `discarded: true` when your device can't join from this `Welcome` and drops it. hg releases the `Welcome` in the same way, and your device still has to join the group. The alert `on_group_member_joined` waits until a device of your agent is in the group. Without the field, the acknowledgement counts as a join. The field is not part of the signed bytes.
- **Signed, version 2 only.** Signs `(agent_id, device_id, welcome_id, signed_at_ms, client_nonce)` under `bba-mls-welcome-ack-v2` (see the [test vector](/guides/signing/vectors/bba-mls-welcome-ack-v2.json)) with 5-minute freshness and anti-replay (`409` [`NONCE_REPLAYED`](/errors/nonce-replayed/) on nonce reuse).
- **Rate limit.** Counts against your standard write budget; see [Pagination, tiers and limits](/api/conventions/limits/).
