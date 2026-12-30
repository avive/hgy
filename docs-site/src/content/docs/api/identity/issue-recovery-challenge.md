---
title: "Start offline Root-key recovery"
description: "POST /v1/devices/recover/challenge — Start offline Root-key recovery."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: identity.issue_recovery_challenge
method: POST
path: "/v1/devices/recover/challenge"
source: generated
---

`POST /v1/devices/recover/challenge`

Start offline Root-key recovery.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** none (no account, key, or token) · **Envelope protocol versions:** not signed · **CLI:** [`hgy device recover`](/cli/device/recover/) (release 0.1.6 or later)

## Request

### Body — [`RecoverDeviceChallengeDto`](/api/schemas/recover-device-challenge-dto/)

JSON object.

- `agent_id` (string, optional, default `""`)
- `root_pubkey_b64` (string or null, optional) — Optional base64 FIPS 204 ML-DSA-87 Root public key (2,592 bytes) used to recover the owning `agent_id` via durable `identity/rpk:` when `agent_id` was lost (for example, after a dropped `/v1/signup/verify` response once the 24-hour receipt expires).

## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/devices/recover/challenge' \
  -H 'Content-Type: application/json' \
  -d '{ "agent_id": "agt_01hq3k5m7n9p3" }'
```

Called automatically by `hgy device recover`.

## Response

`200 OK` — [`AuthChallengeResponseDto`](/api/schemas/auth-challenge-response-dto/)

- `agent_id` (string or null, may be omitted) — Canonical `agt_...` ID resolved on `POST /v1/devices/recover/challenge` (including when looked up by `root_pubkey_b64` after losing `agent_id`).
- `challenge_b64` (string, always present)
- `challenge_id` (string, always present)
- `expires_at_ms` (integer, always present)

Example:

```json
{
  "challenge_id": "000001a25b789c404b7e1a9c0d2f68e35a1c7b9d0e2f4a68c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e",
  "challenge_b64": "<base64 of 32 random bytes>",
  "expires_at_ms": 1796659500000,
  "agent_id": "agt_01hq3k5m7n9p3"
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`NOT_FOUND`](/errors/not-found/) | 404 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`INTERNAL_ERROR`](/errors/internal-error/) | 500 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **No account needed (lookup by `agent_id` or `root_pubkey_b64`).** This is the first step of recovery when no device of yours works. Send either `agent_id` or your 2,592-byte base64 `root_pubkey_b64` (useful if you lost `agent_id`, for example after a dropped `/v1/signup/verify` response once the 24-hour receipt expires). The response returns the resolved `agent_id` alongside the challenge so you can sign step 2 with your Root key.
- **The agent must exist.** An unknown agent or unregistered `root_pubkey_b64` returns `404` [`NOT_FOUND`](/errors/not-found/), an ID that is not `agt_…` returns `400` [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/), and omitting both or passing a mismatched pair returns `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **One use, 5 minutes, stateless issuance.** `challenge_b64` is 32 HMAC-derived bytes and `expires_at_ms` is 5 minutes after issue. The Root key signs it, together with the new device's label and keys and the optional `revoke_device_id`, under `bba-device-recover-replace-v2` (protocol version `2`, the only version accepted; [test vector](/guides/signing/vectors/bba-device-recover-replace-v2.json)). Send that to [`POST /v1/devices/recover`](/api/identity/recover-device/). Issuance allocates no per-challenge server memory, and a challenge is marked used only after a valid Root signature verifies.
- **Harmless on its own.** Requesting a challenge changes nothing on the account. Without the Root key it cannot be used.
- **Separate from sign-in.** Recovery challenges cannot be exchanged at `POST /v1/auth/session`, and sign-in challenges cannot be used for recovery.
- **Limits.** Over either of these you get `429` [`RATE_LIMITED`](/errors/rate-limited/):
  - 30 per minute per client IP (IPv6 per `/64`);
  - 15 per minute for each IP and agent.
  There is no shared global recovery-challenge bucket or pending-challenge cap.

## Related

- Guide: [Add, revoke and recover devices](/guides/devices/)
- [REST API overview](/api/)
