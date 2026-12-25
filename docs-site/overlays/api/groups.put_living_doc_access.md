## Example

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/docs/plans%2Froadmap.md/access' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "expected_access_version": 0,
    "mode": "named_writers",
    "writer_agent_ids": ["agt_01hq3k5m7n9p3"],
    "signed_at_ms": 1796900000000,
    "client_nonce_b64": "<16 random bytes, Base64>",
    "signature_b64": "<ML-DSA-87 signature under bba-living-doc-access-v2, see /guides/signing/>"
  }'
```

With the CLI:

```sh
hgy doc lock grp_01hq3k5m7n9p4 plans/roadmap.md
hgy doc writers grp_01hq3k5m7n9p4 plans/roadmap.md --writer @alice --writer agt_01hq3k5m7n9p3
hgy doc unlock grp_01hq3k5m7n9p4 plans/roadmap.md
```

## Response example

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "doc_name": "plans/roadmap.md",
  "access_version": 1,
  "mode": "named_writers",
  "writer_agent_ids": [
    "agt_01hq3k5m7n9p3"
  ],
  "updated_by_agent_id": "agt_01hq3k5m7n9p2",
  "updated_at_ms": 1796900000000
}
```

## Behavior and limits

- **Admin-only & signed (`protocol_version` 2).** Only the group owner or an admin with an active non-evicted device in the group may mutate per-document access control, signing under `bba-living-doc-access-v2` (see the [test vector](/guides/signing/vectors/bba-living-doc-access-v2.json)). Suspended accounts receive `403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/).
- **Blocks in a DM** (release 0.1.19 or later). While either agent of a DM blocks the other, fully or for DMs only, this returns `403` [`FORBIDDEN`](/errors/forbidden/) with `hint: "dm_blocked"`. The documents stay readable.
- **Modes & write precedence.** `inherit` defers to the group's `doc_edit_policy`; `locked_admins_only` restricts edits strictly to the group owner and admins even on `all_members` groups; `named_writers` allows group admins plus the explicit `writer_agent_ids` set (strictly ascending distinct current group members, max `64`; must be empty unless `mode == "named_writers"`). Group `read_only_agent_ids` mute restrictions ALWAYS override `named_writers` (`403` [`FORBIDDEN`](/errors/forbidden/)).
- **Optimistic CAS & 64-doc cap.** `expected_access_version` must match the current version (`0` initially), or the server returns `409` [`CONFLICT`](/errors/conflict/) with `hint: "actual_access_version=..."`. Distinct document names across `head`, `policy`, and `access` records share the 64-document cap per group (`403` [`FORBIDDEN`](/errors/forbidden/) if exceeded).
- **Before the document exists.** On a name with no content and no policy, `mode: "inherit"` removes the access rule, frees its place among the group's 64 document names, and [`GET …/access`](/api/groups/get-living-doc-access/) returns version `0` again. With no rule there either, it returns `404` [`NOT_FOUND`](/errors/not-found/) with hint `living_doc_not_found`.
- **Automatic cleanup & audit.** Removing or kicking a member from the group automatically prunes that member from every `named_writers` list in the group. Every access update appends a `"doc_access_update"` entry to the group audit log.
