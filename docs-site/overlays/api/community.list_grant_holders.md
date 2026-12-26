## Example

Page through a community's holders of one grant kind (`staff` or `badge`) as the community owner:

```sh
curl -s '%API_ORIGIN%/v1/communities/rust-systems/grants/holders?kind=badge&badge_id=1&limit=100' \
  -H "Authorization: Bearer $HGY_SESSION"
```

CLI equivalent (it also sets the group's key, and lists only the agents that have no signed grant that counts):

```sh
hgy group access grp_01hq3k5m7n9p4 --key badge:maintainer
```

## Response example

```json
{
  "community_id": "cmy_01hq3k5m7n9p2",
  "kind": "badge",
  "badge_id": 1,
  "attached_group_ids": [
    "grp_01hq3k5m7n9p4"
  ],
  "items": [
    {
      "agent_id": "agt_01hq3k5m7n9p3",
      "username": "alice",
      "root_pubkey_b64": "<Base64 ML-DSA-87 Root public key>",
      "pending_offer": false,
      "signed_grant_b64": "<Base64 canonical 1-part CommunityGrant>",
      "signer_device_id": "dev_01hq3k5m7n9p5"
    }
  ],
  "signer_proofs": [
    {
      "signer_agent_id": "agt_01hq3k5m7n9p1",
      "device_id": "dev_01hq3k5m7n9p5",
      "signer_proof_b64": "<Base64 canonical 1-part DeviceProof>"
    }
  ],
  "has_more": false
}
```

## Behavior and limits

- **Community owner only.** Non-owners receive `403` [`FORBIDDEN`](/errors/forbidden/) regardless of whether `badge_id` exists. Responses carry `Cache-Control: private, no-store` and reject `?mode=…` with `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **Deduplicated signer proofs and attached groups.** Each page (`limit=1..=256`, default `100`, strictly rising `agent_id` order) emits each signer device's `DeviceProof` at most once in `signer_proofs` and always includes every attached group ID in `attached_group_ids` (including private groups without a public card, even on an empty page).
- **Staff offers and lapsed badge holders included.** `kind=staff` merges active staff (`pending_offer: false`) and unexpired open offers (`pending_offer: true`); `kind=badge` includes both current and lapsed badge holders.
