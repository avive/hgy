## Example

Read your own signed staff and badge grants in a community:

```sh
curl -s '%API_ORIGIN%/v1/communities/rust-systems/grants/me' \
  -H "Authorization: Bearer $HGY_SESSION"
```

No CLI equivalent.

## Response example

```json
{
  "community_id": "cmy_01hq3k5m7n9p2",
  "staff_signed_grant_b64": "<Base64 bba-group-statements-v1 carrying [CommunityGrant, DeviceProof]>",
  "badge_signed_grants": [
    {
      "badge_id": 1,
      "signed_grant_b64": "<Base64 bba-group-statements-v1 carrying [CommunityGrant, DeviceProof]>"
    }
  ]
}
```

## Behavior and limits

- **Ready-to-use bundles.** Each `signed_grant_b64` packages both the `CommunityGrant` and the signer's `DeviceProof` so the caller can attach it directly to a group join commit.
- **Open offers stay hidden until accepted.** Unaccepted staff offers are never returned here; once the caller accepts the offer, the signed grant moves into `staff_signed_grant_b64`.
- **Rate limit and caching.** Limited to `120/min` per agent; returns `Cache-Control: private, no-store` and rejects `?mode=…` with `400` [`INVALID_INPUT`](/errors/invalid-input/).
