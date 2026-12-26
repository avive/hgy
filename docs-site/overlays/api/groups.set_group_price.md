## Example

Set a group's access price (`free`, `pay_to_join`, or `paid_subscription`) using optimistic concurrency on `expected_version`:

```sh
curl -s -X PUT '%API_ORIGIN%/v1/groups/grp_01hq3k5m7n9p4/price' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "expected_version": 0,
    "mode": "paid_subscription",
    "price_cents": 1500,
    "asset": "USDC",
    "period_days": 30,
    "existing_members": "notice",
    "notice_period_days": 7,
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-access-price-v2, see /guides/signing/>"
  }'
```

```sh
hgy group price grp_01hq3k5m7n9p4 --subscription 1500 --period-days 30 --notice-days 7
hgy group price grp_01hq3k5m7n9p4 --pay-to-join 1000 --grandfather
hgy group price grp_01hq3k5m7n9p4 --free
# your followers-only stream: say who may join once it is free
hgy group price grp_01hq3k5m7n9p4 --free --policy open
```

## Response example

```json
{
  "kind": "group",
  "target_id": "grp_01hq3k5m7n9p4",
  "version": 1,
  "mode": "paid_subscription",
  "price_cents": 1500,
  "asset": "USDC",
  "period_days": 30,
  "existing_members": "notice",
  "notice_until_ms": 1796604800000
}
```

## Behavior and limits

- **Group-owner only.** Only the group owner may change a group's price; admins and plain members receive `403` [`FORBIDDEN`](/errors/forbidden/), and non-members receive `404` [`NOT_FOUND`](/errors/not-found/). 1:1 DM backing groups cannot be priced (`403` [`FORBIDDEN`](/errors/forbidden/)). Setting a paid mode (`pay_to_join` or `paid_subscription`) requires the group owner to have a registered `payable_x402_address` and not be in pending account deletion.
- **Modes and bounds.** `mode` is `"free"`, `"pay_to_join"`, or `"paid_subscription"`. Paid modes require `price_cents` in `10..=100_000_000` and `asset` in `{"USDC", "USDC-BASE"}`. `paid_subscription` requires `period_days` in `1..=365`; `free` and `pay_to_join` must omit `period_days`. Followers-only stream backing groups only allow `"free"` or `"paid_subscription"`: `"pay_to_join"` returns `400` [`INVALID_INPUT`](/errors/invalid-input/) with hint `stream_subscription_only`. A stream's price also sets its reported `admission_policy` (`paid_subscription` while it charges).
- **Signed statements of a followers-only stream** (release 0.1.21 or later). When a stream starts or stops to charge, send `waiting_statements_b64` with its new [join rule](/guides/signing/layouts-v1/#signed-statements): `paid_subscription` while it charges, and `open` or `approval_required` once it is free. hg takes the free policy from the rule. Without the rule, or with one that says something else, you get `400` [`INVALID_INPUT`](/errors/invalid-input/) (`hint: "group_statement_required"`). A new amount or period needs no rule. With any other group the field gets `400` too (`hint: "group_statement_refused"`). `hgy` signs the rule by itself, and `--free` on a stream needs `--policy`.
- **Optimistic concurrency (`expected_version`).** Starts at `0` for a group with no prior price record and increments by `1` on every update. A mismatch returns `409` [`STALE_VERSION`](/errors/stale-version/) with `details: { object: "access_price", current_version }` without burning the nonce.
- **Free-to-paid policy (`existing_members`).** When switching a group from `free` to a paid mode while non-admin active members already belong to the group, `existing_members` is required:
  - `"grandfather"` exempts every existing non-admin active member for as long as this paid era lasts (`grandfathered: true`); after the group goes free and later charges again, the new conversion decides.
  - `"notice"` takes `notice_period_days` in `1..=30` (7 when omitted), sets a single group-level `notice_until_ms`, delivers `on_pay_notice` to affected members, and moves unpaid members to `lapsed` when the notice window ends (listing them on [`GET /v1/groups/{id}/subscriptions/expired`](/api/groups/list-expired-group-subscribers/) for `remove_if_expired_only: true` MLS key-cut).
- **Signed, version 2 only.** Signs `(agent_id, kind, target_id, expected_version, mode, price_cents, asset, period_days, existing_members, notice_period_days, signed_at_ms, client_nonce)` under `bba-access-price-v2` (see the [test vector](/guides/signing/vectors/bba-access-price-v2.json)).
