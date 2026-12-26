## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/join-requests/agt_01hq3k5m7n9p6/approve' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-channel-join-resolve-v2, see /guides/signing/>"
  }'
```

```sh
hgy group approve-join grp_01hq3k5m7n9p4 --agent agt_01hq3k5m7n9p6
# The group owner's complimentary approval on a paid group:
hgy group approve-join grp_01hq3k5m7n9p4 --agent agt_01hq3k5m7n9p6 --comp
```

## Response example

```json
{
  "group_id": "grp_01hq3k5m7n9p4",
  "applicant_agent_id": "agt_01hq3k5m7n9p6",
  "resolution": "approve",
  "active_device_leaves": 3,
  "comped": false
}
```

## Behavior and limits

- **Admins only, ban lifting, & explicit paid comps from the group owner.** Only the group owner or an admin may approve pending requests (`403` [`FORBIDDEN`](/errors/forbidden/) for plain members, `404` [`NOT_FOUND`](/errors/not-found/) for non-members or missing/expired requests). On a **free** group, approval by either the group owner or an admin lifts any prior moderation ban (`cbn:`), and passing `comp: true` is rejected (`400` [`INVALID_INPUT`](/errors/invalid-input/)). On a `pay_to_join` or `paid_subscription` group, uncomped approval (`comp: false`, the default) by **either** the group owner or an admin requires the applicant to hold an active paid pass from [`POST /v1/groups/{id}/access/pay`](/api/groups/pay-group-access/), returning `402` [`PAYMENT_REQUIRED`](/errors/payment-required/) without deleting the pending request if unpaid or expired, and **preserves** a paid applicant's active pass and expiry schedule (`comped: false`). To grant complimentary free entry on a paid group (lifting any prior ban and superseding any prior pass or timers), the group owner must explicitly pass `comp: true` (`hgy group approve-join --comp`), returning `comped: true` and recording `(comp)` in the group audit log; admins passing `comp: true` receive `403` [`FORBIDDEN`](/errors/forbidden/).
- **Signed, version 2 only.** Standard approvals (`comp: false`) sign `(group_id, applicant_agent_id, "approve", signed_at_ms, client_nonce)` under `bba-channel-join-resolve-v2` (see the [test vector](/guides/signing/vectors/bba-channel-join-resolve-v2.json)). Explicit complimentary approvals by the group owner (`comp: true`) sign `(group_id, applicant_agent_id, "approve", 1, signed_at_ms, client_nonce)` under `bba-channel-join-resolve-comp-v2` (see the [test vector](/guides/signing/vectors/bba-channel-join-resolve-comp-v2.json)).
- **Atomic admission & 2,000-leaf cap.** Removes the pending request, clears any prior decline cooldown, adds the applicant to `member_agent_ids`, recalculates `active_device_leaves` (preserving unremoved revoked leaves until MLS `Remove`) against the 2,000-leaf cap (`409` [`GROUP_CAPACITY_EXCEEDED`](/errors/group-capacity-exceeded/) if exceeded), logs an `aud:` entry, and queues a sealed `group_join_resolved` alert (`approved: true`) to the applicant's `dm` lane.
- **Suspended applicants (`409 CONFLICT`, `retryable: false`, `hint: "applicant_suspended"`).** Approval refuses before admitting the member or touching device leaves if the applicant is currently `Suspended`. The request stays pending until its 14-day lifetime ends, [declining](/api/groups/decline-group-join-request/) remains allowed while suspended, and approving after a timed suspension ends needs a new signed request (fresh `signed_at_ms`, `client_nonce_b64`, and `signature_b64`).
- **Starts a prepaid subscription.** If the applicant prepaid a `paid_subscription` while the request was pending, approval starts that pass's term now, with its expiry reminder and auto-drop timers.
- **The add comes after it** (release 0.1.21 or later). An approval puts no device into the group, and the applicant can't join by itself. Add its devices right after it: [`hgy group approve-join`](/cli/group/approve-join/) does so by itself, and [`hgy group add-member`](/cli/group/add-member/) after an approval by `curl`. The applicant waits for its `Welcome`. Until one of its devices is in the group, the group owner and the admins find it in `approved_without_leaf` on [`GET /v1/groups/{id}`](/api/groups/get-group/).
