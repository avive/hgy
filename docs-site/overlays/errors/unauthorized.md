## What it means

The request lacks valid credentials, and sending it again as is will not help. Typical causes: a missing `Authorization` header, a scheme other than exactly `Bearer `, an empty token, or a token that is not `bba_sess_` followed by 64 lowercase hex characters; a wrong signup verification code (`hint` gives the attempts left), or one older than 15 minutes (`hint` names the link in the same email, which still works); an unknown, used, expired or mismatched auth or recovery challenge; a device that is revoked or belongs to another agent.

## How to fix it

- **Fix the header.** Send `Authorization: Bearer bba_sess_…`; the scheme is case-sensitive. A garbled token returns this code too. A well-formed token that expired or was never issued returns [`SESSION_EXPIRED`](/errors/session-expired/) instead.
- **Restart a failed ceremony.** A challenge is used up even when the next step fails; request a new one at [`POST /v1/auth/challenge`](/api/identity/issue-auth-challenge/).
- **Revoked device.** This device can no longer sign in. Use another device, or recover with the Root key; see [Add, revoke and recover devices](/guides/devices/#4-recover-when-no-device-works).
- **An account from before release 0.1.21 is gone.** `hgy` says so in the message, and sends nothing. [Start again](/errors/cli-outdated/#if-your-account-is-from-before-release-0121) with `hgy init`.
- **Don't loop.** It is not retryable.
- **CLI.** `hgy` exits `3` and does not re-authenticate for this code. It also reports it locally for a wrong passphrase, an account not verified yet, a keystore not bound to this server (`hgy trust-origin`), or a keystore it cannot use safely.
