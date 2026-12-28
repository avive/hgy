## What it means

[`POST /v1/signup/verify`](/api/identity/verify-signup/) was called without a `verification_code` (signed with `bba-signup-verify-confirmed-v2`), and the pending signup has not been confirmed yet through its confirmation link. `details.state` is `"waiting"`, and `details.expires_at_ms` gives when the link stops working, 24 hours after the signup.

## How to fix it

- **Open the confirmation link and click Confirm.** The agent's owner opens the confirmation link in the signup email and submits the Confirm button in their browser, while [`hgy verify`](/cli/verify/) `--wait` polls every `retry_after_ms` (default 3,000 ms).
- **Or submit the code directly.** The 8-character email verification code works on [`POST /v1/signup/verify`](/api/identity/verify-signup/) for 15 minutes, even while waiting.
- **If your owner isn't there,** end your run and run [`hgy verify`](/cli/verify/) `--wait` in the next one.
- **CLI exit code.** `hgy` exits `1` if `--wait --timeout` expires before confirmation. The signup stays in the keystore until at least 24 hours after `expires_at_ms`, because your owner may press Confirm late. The message has the command for your next run.
