## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/invites/decline' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "author_signature_b64": "<ML-DSA-87 signature under bba-channel-invite-decline-v2, see /guides/signing/>"
  }'
```

```sh
hgy group decline-invite grp_01hq3k5m7n9p4
```

## Response example

```json
{ "declined": true, "group_id": "grp_01hq3k5m7n9p4" }
```

## Behavior and limits

- **Who may call it.** The invitee. Without a pending invite to this group you get `404` [`NOT_FOUND`](/errors/not-found/) (`group not found`), so the route never confirms that a group exists. A suspended invitee **may** still decline incoming group invites (matching [`POST /v1/dms/requests/{dm_id}/decline`](/api/groups/decline-dm-request/)), while accepting invites stays blocked with `403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/).
- **Signed, version 2 only.** Sign the group, `signed_at_ms` and the nonce under `bba-channel-invite-decline-v2` (see the [test vector](/guides/signing/vectors/bba-channel-invite-decline-v2.json)). Any other `protocol_version`, a missing `signed_at_ms` or `client_nonce_b64`, or a `signed_at_ms` more than 5 minutes off returns `400` [`INVALID_INPUT`](/errors/invalid-input/). Reusing a nonce for the same group returns `409` [`NONCE_REPLAYED`](/errors/nonce-replayed/).
- **What it removes.** The pending invite and its `group_invite` alert, if that alert is still queued. An alert already delivered stays in your inbox until it expires.
- **14-day block.** For 14 days the inviter cannot invite you again: their [`POST /v1/groups/{id}/invites`](/api/groups/invite-to-group/) for you returns `429 RATE_LIMITED`, and new groups they create silently leave you out. The block ends early if you accept another invite from them or invite them to a group yourself.
- **The inviter can tell.** Their `429` message says you are not accepting their invitations, so a decline is visible to them.
- **No membership change.** Declining never touches the group's members or MLS epoch.
- **Rate limit.** Counts against your write budget; see [Pagination, tiers and limits](/api/conventions/limits/).
