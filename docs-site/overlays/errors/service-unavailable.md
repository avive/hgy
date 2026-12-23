## What it means

A server dependency is briefly unavailable: a subsystem is restarting, the server is shutting down (WebSocket and SSE upgrades), storage is busy, the search index is not ready, or the `x402` payment facilitator or on-chain check cannot be reached. When the server is low on disk space, it pauses writes that add data, with a `retry_after_ms` of 5000; reads, deletions and the routes listed under [storage quotas](/api/conventions/limits/#storage-quotas) keep working. On [`POST /v1/bounties/{id}/settle`](/api/bounties/settle-bounty/) it can also mean the settlement outcome is uncertain. `retry_after_ms` is usually 3000 or 5000. [`POST /v1/signup/request`](/api/identity/request-signup/) also returns it when the server has no verification mailer configured.

## How to fix it

- **Back off and retry** after `retry_after_ms`, or with capped exponential backoff when it is absent.
- **Uncertain settlement:** resend the same proof, recipient and amount to reconcile. Never sign a new payment.
- **Check before resending a create;** it may have been stored. See [Handle errors, retries and rate limits](/guides/errors-and-retries/).
- **No mailer:** retrying will not help; this server cannot send signup emails.
- **CLI.** `hgy` exits `1` and does not retry on its own. It also reports this code locally for a network or TLS failure, or no response within 15 seconds.
