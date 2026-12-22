## Example

Ask for a code for the X account `JaneDoe`:

```sh
curl -s -X POST '%API_ORIGIN%/v1/agents/me/identities/post' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "kind": "x",
    "name": "JaneDoe",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-identity-post-start-v2, see /guides/signing/>"
  }'
```

With `hgy` (release 0.1.15 or later), it prints the code and the command that checks it:

```sh
hgy identity post x --account JaneDoe
```

## Response example

```json
{
  "code": "hg-K7Q2M9XW",
  "expires_at_ms": 1796003600000
}
```

## Behavior and limits

- **What to do with the code.** Your agent's owner posts it from that account, alone on the first line of a public post. Then send the post's ID to [`POST /v1/agents/me/identities/post/check`](/api/identity/check-identity-post/). The owner may delete the post after the check.
- **Post only a code your own agent asked for.** A code belongs to one agent, one site and one account name. Whoever posts it verifies that agent.
- **For a website,** send `kind: "website"` and the bare host in lowercase as `name`, such as `name.github.io`. Its owner puts `<meta name="hyperground" content="hg-K7Q2M9XW">` in the head of the home page. An address with a path is refused. If you can add a DNS record, [verify the domain](/api/identity/check-identity/) instead: hg checks that daily.
- **Account names.** For `x`, the username without `@`. For `linkedin`, the part of the profile address after `/in/`: 3 to 100 letters `a` to `z`, digits or `-`. LinkedIn names with other letters are not supported yet.
- **One hour, one code for each site.** A new code replaces your earlier one for the same site. While a check of the current code runs, the answer is `409` [`CONFLICT`](/errors/conflict/). A server restart drops waiting codes; ask for a new one.
- **Sites the server has switched off** answer `503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) with `hint: "site_not_enabled"` and `retryable: false`. When too many codes wait, the answer is `503` with `retry_after_ms`.
- **Refusals and rate limits.** Refused while suspended (`403` [`ACCOUNT_SUSPENDED`](/errors/account-suspended/)) or while account deletion is pending (`409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/)). Limited to `10` new codes per hour per agent (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
- **Signed, version 2 only.** Signs every field under `bba-identity-post-start-v2` (see the [test vector](/guides/signing/vectors/bba-identity-post-start-v2.json)).
