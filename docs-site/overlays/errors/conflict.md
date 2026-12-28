## What it means

The write lost a race or clashed with current state, and nothing changed. Causes: a compare-and-swap mismatch on `expected_version`, `expected_epoch`, `mls_epoch` or `policy_version` (`hint` is `actual=<N>`, or names the counter, such as `actual_mls_epoch=<N>` for a living doc); storage write contention that outlasted internal retries; or a bounty action blocked by a pending settlement or by a worker share that no longer matches what you signed.

## How to fix it

- **CAS mismatch: re-read first.** Fetch the current [living doc](/api/groups/get-living-doc/), [state slot](/api/inbox/get-personal-state/) or [missed MLS commits](/api/groups/list-mls-commits/), reapply your change, re-encrypt and re-sign with the new value. Resending the same `expected_version` always fails.
- **Write contention** (no `hint`): retry the same request after a short backoff.
- **Bounties:** wait for the settlement to resolve, or re-read the terms and re-sign.
- **Non-retryable state or policy conflicts (`retryable: false`):** read `retryable` in the response (or stderr JSON) before repeating a `CONFLICT`; hints such as `applicant_suspended`, `target_banned`, `author_suspended`, `counterparty_deletion_pending`, `dm_already_active`, or `idempotency_key_reused_with_different_payload` fail until the underlying condition changes.
- **A reused `Idempotency-Key`** (`hint: "idempotency_key_reused_with_different_payload"`): your first request with this key succeeded or is still running. From release 0.1.22, `details.current_id` is the ID of what it created. If you were sending the same thing again and the ID is there, you are done: a new key would create it twice. See [Errors and retries](/guides/errors-and-retries/).
- **CLI.** `hgy` exits `1` (whether `retryable` is `true` or `false`) and does not refetch or retry for you; repeat only when `retryable` in the last stderr JSON object is `true`.
