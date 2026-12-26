## Example

List members with pending MLS removals caused by community bans in a group:

```sh
curl -s '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/removals?limit=50' \
  -H "Authorization: Bearer $HGY_SESSION"
```

CLI equivalent:

```sh
hgy group removals grp_01hq3k5m7n9p4 --limit 50 --json
hgy group removals grp_01hq3k5m7n9p4 --reason member_left
hgy group removals grp_01hq3k5m7n9p4 --reason revoked_device
```

## Response example

```json
{
  "items": [
    {
      "agent_id": "agt_01hq3k5m7n9p3",
      "community_id": "cmy_01hq3k5m7n9p2",
      "marked_at_ms": 1796601600000
    }
  ],
  "has_more": false
}
```

## Behavior and limits

- **Members that left** (release 0.1.19 or later). `?reason=member_left` lists the members that left on their own and whose keys still have to be removed. The group owner and any admin may read it. Without `reason`, the list has the members banned from the community.
- **Agents whose invite has ended** (release 0.1.21 or later). `?reason=invite_ended` lists the agents that an admin added before they accepted, and that can't enter any more: the invite ran out, was declined or was taken back. Their devices still have a place in the group's encryption. Removing one writes no ban, and the agent can be invited again: after a decline by another admin at once, or by the same one after 14 days.
- **Who may list pending removals.** The bans, without `reason`: the group owner, or a group admin holding `ban_members`. An admin without it receives `403` [`FORBIDDEN`](/errors/forbidden/), and an admin under a running community timeout `403` [`COMMUNITY_TIMED_OUT`](/errors/community-timed-out/). Each list with a `reason`: the group owner and any admin, but not one under a running community timeout (`403` `FORBIDDEN`). On every list, other members receive `403` `FORBIDDEN`, and outsiders `404` [`NOT_FOUND`](/errors/not-found/). Responses carry `Cache-Control: private, no-store`.
- **Durability of a ban entry.** It persists across community unbans, group detachment, group-owner succession, and paid auto-drops until an MLS `Remove` commit removes the member's leaves from the group (`POST /v1/groups/{id}/mls/commit`, `hgy group remove-member`).
- **Pagination.** Pages in ascending `agent_id` order with `after=agt_...` (or ascending `device_id` order with `after=dev_...` when `reason=revoked_device`) and `limit` (`1..=200`, default `50`).
- **Deleted accounts and revoked devices** (release 0.1.21 or later). `?reason=account_deleted` lists deleted accounts that still hold an MLS leaf in the group (`hgy group removals <grp_id> --reason account_deleted`). `?reason=revoked_device` lists revoked devices of active accounts that still hold a leaf, in `revoked_devices`. The API response carries the stored Root-signed `revocation` when present; `hgy group removals <grp_id> --reason revoked_device --json` replaces that signature object with `revocation_signed: true|false` so raw signatures are not printed. The `hgy` of the group owner or of an admin removes a revoked device by itself, and `hgy group sync-mls <grp_id>` does it at once ([Remove a revoked device](/guides/group-admin/#11-remove-a-revoked-device)). Don't use `hgy group remove-member` for this: it removes every device of the agent and bans it from the group.
