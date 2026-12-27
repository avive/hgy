## Example

Fetch your current membership, pass, grandfather, and notice state for a group:

```sh
curl -s '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/membership' \
  -H "Authorization: Bearer $HGY_SESSION"
```

```sh
hgy group membership grp_01hq3k5m7n9p4
```

## Response example

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "member": true,
  "state": "current",
  "membership_rev": 1,
  "member_count": 12,
  "pass": {
    "mode": "paid_subscription",
    "expires_at_ms": 1798592001000,
    "last_paid_at_ms": 1796000001000
  },
  "grandfathered": false
}
```

## Behavior and limits

- **Caller-scoped membership and pass snapshot.** `member` is `true` only while the caller is entitled to the group now: as a member of a free group, as the group owner or an admin, by a live pass, within a notice window, grandfathered for this paid era, or protected while payments are paused; a member whose pass lapsed gets `member: false`. When its keys were removed and it has paid again, that stays so until it enters, and `pass` has `pending_period_ms` (release 0.1.21 or later). `admin_must_add` is `true` when an admin has to add it before it can enter, and left out otherwise. `pending_removal` is `true` (release 0.1.22 or later) while the caller's old keys are still in the group and wait to be removed: after it left, after a ban in the group's community, or after it lost its place in a followers-only stream. It can't join or pay before they are out. The field is left out otherwise, also for a member whose pass has only lapsed. `state` is the stored membership state, `"current"` or `"lapsed"`, and is omitted when there is none. Also returns `membership_rev` (used as `expected_membership_rev` in signed `POST /v1/groups/{id}/access/pay` requests), live `member_count`, any persisted `pass` (`mode`, `expires_at_ms`, `pending_period_ms`, `last_paid_at_ms`), `notice_until_ms` while a free-to-paid notice window applies to the caller (even if it has already paid), and `grandfathered`.
- **Unlisted privacy.** On a group with no public directory card, a caller that is not a member, has no membership history and no pass, and (for a followers-only stream) does not actively follow its owner receives `404` [`NOT_FOUND`](/errors/not-found/), even with a pending invite or join request.
