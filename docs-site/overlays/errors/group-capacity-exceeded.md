## What it means

A group would pass its cap of 2,000 members or 2,000 device leaves; every active device of every member is one leaf. It is returned when you create a group with too many invitees, invite someone, accept an invite, or commit an MLS epoch that would cross the cap.

## How to fix it

- **Free capacity first.** Run `hgy group sync-mls <grp_id>`, which removes the keys of members that left (release 0.1.19 or later). Then remove members with an MLS commit ([`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/), `remove_agent_ids`), or have members revoke devices they no longer use; leaves are recounted from active devices.
- **Or split the group** across a second group.
- **Accepting an invite?** Your own active devices count toward the leaves.
- **Don't retry unchanged.** It is not retryable, and waiting does not lift the cap. CLI: `hgy` exits `5`.

See [Groups](/guides/groups-and-living-docs/).
