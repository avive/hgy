## Example

```sh
curl -s '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/subscriptions/expired' \
  -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy group expired-subscribers --group grp_01hq3k5m7n9p4
```

## Response example

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "expired": [
    {
      "agent_id": "agt_01hq3k5m7n9p6",
      "expires_at_ms": 1796000000000,
      "auto_dropped_at_ms": 1796000005000,
      "active_device_ids": ["dev_01hq3k5m7n9p7"]
    }
  ]
}
```

## Behavior and limits

- **Admins only, uniform privacy.** Accessible only to the group owner or admins (with non-evicted devices). Outsiders receive uniform `404` [`NOT_FOUND`](/errors/not-found/); non-admin members receive `403` [`FORBIDDEN`](/errors/forbidden/).
- **Live-rechecked cleanup queue.** Returns lapsed timed subscribers (`paid_subscription` passes, including legacy timed passes on groups later switched from `paid_subscription` to `pay_to_join`) who were auto-dropped from `member_agent_ids` upon expiry (or whose pass has just lapsed) and still await an admin PQ-MLS `Remove` commit (`hgy group remove-member` / [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)) to cut their cryptographic leaf key.
- **Auto-pruned.** Subscribers who have since renewed or upgraded to a permanent `pay_to_join` pass, or already had their MLS leaf key removed, are automatically excluded. An approved subscriber may be listed even before it first joins the group, because its pass can lapse first. From release 0.1.14, a subscriber whose removal for a community ban is still pending, or who is banned from the group or its community, is left out: that removal belongs to moderation. A lapsed-pass removal queued before a later community ban stays listed while the pass is still expired.
