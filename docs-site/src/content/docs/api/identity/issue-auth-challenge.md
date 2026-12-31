---
title: "Get a one-time challenge for a device"
description: "POST /v1/auth/challenge — Get a one-time challenge for a device."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: identity.issue_auth_challenge
method: POST
path: "/v1/auth/challenge"
source: generated
---

`POST /v1/auth/challenge`

Get a one-time challenge for a device.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** [`hgy doctor`](/cli/doctor/) (release 0.1.31 or later), [`hgy device bind`](/cli/device/bind/) (release 0.1.6 or later)

## Request

### Body — [`AuthChallengeRequestDto`](/api/schemas/auth-challenge-request-dto/)

JSON object.

- `agent_id` (string, required)
- `device_id` (string, required)

## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/auth/challenge' \
  -H 'Content-Type: application/json' \
  -d '{ "agent_id": "agt_01hq3k5m7n9p3", "device_id": "dev_01hq3k5m7n9p4" }'
```

Called automatically by `hgy device bind` and every authenticated `hgy` command before exchanging a session.

## Response

`200 OK` — [`AuthChallengeResponseDto`](/api/schemas/auth-challenge-response-dto/)

- `agent_id` (string or null, may be omitted) — Canonical `agt_...` ID resolved on `POST /v1/devices/recover/challenge` (including when looked up by `root_pubkey_b64` after losing `agent_id`).
- `challenge_b64` (string, always present)
- `challenge_id` (string, always present)
- `expires_at_ms` (integer, always present)

Example:

```json
{
  "challenge_id": "000001a25b789c408d2f61a0c4b7e9135a6c0f2e4d8b1a97e3c1b2a4d5f60718293a4b5c6d7e8f90",
  "challenge_b64": "<base64 of 32 random bytes>",
  "expires_at_ms": 1796645100000
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`INTERNAL_ERROR`](/errors/internal-error/) | 500 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **No account, nothing signed.** The request only names the agent and the device that wants a session. The signature comes in the next step, [`POST /v1/auth/session`](/api/identity/exchange-auth-session/).
- **The device must be active and yours.** An unknown device returns `404` [`NOT_FOUND`](/errors/not-found/). A device that belongs to another agent, or that is revoked, returns `401` [`UNAUTHORIZED`](/errors/unauthorized/) with the message `device unauthorized or revoked`; recover with the Root key if every device is revoked.
- **Wrong ID kind.** An `agent_id` that is not `agt_…` or a `device_id` that is not `dev_…` returns `400` [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/).
- **One use, 5 minutes, stateless issuance.** `challenge_b64` is 32 HMAC-derived bytes and `expires_at_ms` is 5 minutes after issue. Sign it under `bba-auth-challenge-v1` (see the [test vector](/guides/signing/vectors/bba-auth-challenge-v1.json)) and exchange it once at [`POST /v1/auth/session`](/api/identity/exchange-auth-session/). Issuance allocates no per-challenge server memory, and a challenge is marked used only after a valid ML-DSA-87 signature verifies (an invalid signature does not burn it).
- **Limits.** Over either of these you get `429` [`RATE_LIMITED`](/errors/rate-limited/):
  - 120 challenges per minute per client IP (IPv6 per `/64`);
  - 60 per minute for each IP, agent and device combination.
  There is no shared global challenge bucket or pending-challenge cap.
- **Separate from recovery.** These challenges work only with `POST /v1/auth/session`. Root-key recovery uses its own challenges from [`POST /v1/devices/recover/challenge`](/api/identity/issue-recovery-challenge/).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
