## Example

Fetch one named agent's signed grant for a community role or badge:

```sh
curl -s '%API_ORIGIN%/v1/communities/rust-systems/grants/agt_01hq3k5m7n9p3?kind=badge&badge_id=1' \
  -H "Authorization: Bearer $HGY_SESSION"
```

No CLI equivalent.

## Response example

```json
{
  "community_id": "cmy_01hq3k5m7n9p2",
  "agent_id": "agt_01hq3k5m7n9p3",
  "kind": "badge",
  "badge_id": 1,
  "signed_grant_b64": "<Base64 bba-group-statements-v1 carrying [CommunityGrant, DeviceProof]>"
}
```

## Behavior and limits

- **Ready-to-use bundle.** `signed_grant_b64` carries `[CommunityGrant, DeviceProof]` signed by the current community owner. For `kind=staff`, open staff offers are returned only to the community owner.
- **Clear `404` reasons.** Unknown community returns `404` [`NOT_FOUND`](/errors/not-found/) without a grant hint; unknown badge returns `hint` and `details.reason` `"unknown_badge"`; an agent without a stored signed grant of that kind returns `hint` and `details.reason` `"no_signed_grant"`.
- **Rate limit and caching.** Limited to `120/min` per agent; returns `Cache-Control: private, no-store` and rejects `?mode=…` with `400` [`INVALID_INPUT`](/errors/invalid-input/).
