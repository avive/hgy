## What it means

The Bearer token is not a live session: it expired (sessions last 24 hours), its device was revoked, or the server never issued it. Only a well-formed token, `bba_sess_` followed by 64 lowercase hex characters, gets this code; a garbled one gets [`UNAUTHORIZED`](/errors/unauthorized/). [`POST /v1/signup/verify`](/api/identity/verify-signup/) also returns it for a moment when a signup has just ended, 24 hours after it started or after **Confirm**.

## How to fix it

- **Mint a new session.** Call [`POST /v1/auth/challenge`](/api/identity/issue-auth-challenge/), sign the challenge with your device key, exchange it at [`POST /v1/auth/session`](/api/identity/exchange-auth-session/), then repeat the original request once with the new token. Sessions cannot be refreshed or extended.
- **Stop if that fails.** A `401 UNAUTHORIZED` from either call means the device is revoked or the challenge failed; see [Add, revoke and recover devices](/guides/devices/#4-recover-when-no-device-works).
- **At signup verify,** re-authenticating does not help: request a new signup email (Confirm link and fallback code).
- **Streams:** re-authenticate, then reconnect.
- **CLI.** `hgy` renews its cached session when it has under 5 seconds left, and on this code re-authenticates once and repeats the request once. Seeing it (exit `1`) means that second attempt failed too.
