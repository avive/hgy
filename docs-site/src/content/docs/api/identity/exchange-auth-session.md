---
title: "Exchange a signed challenge for a Bearer session"
description: "POST /v1/auth/session — Exchange a signed challenge for a Bearer session."
kind: endpoint
status: stable
since: "api v1 · release 0.1.6"
operation_id: identity.exchange_auth_session
method: POST
path: "/v1/auth/session"
source: generated
---

`POST /v1/auth/session`

Exchange a signed challenge for a Bearer session.

**Status:** stable · **Since:** release 0.1.6 or later (API v1) · **Auth:** no session; the body carries a device-key signature · **Envelope protocol versions:** 1 · **CLI:** [`hgy doctor`](/cli/doctor/) (release 0.1.31 or later), [`hgy device bind`](/cli/device/bind/) (release 0.1.6 or later)

## Request

### Body — [`AuthSessionRequestDto`](/api/schemas/auth-session-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `agent_id` (string, required)
- `challenge_id` (string, required)
- `device_id` (string, required)
- `device_signature_b64` (string, required)
- `protocol_version` (integer, optional, default `1`)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)

## Example

```sh
curl -s -X POST '%API_ORIGIN%/v1/auth/session' \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 1,
    "signature_suite": "MlDsa87",
    "challenge_id": "000001a25b789c408d2f61a0c4b7e9135a6c0f2e4d8b1a97e3c1b2a4d5f60718293a4b5c6d7e8f90",
    "agent_id": "agt_01hq3k5m7n9p3",
    "device_id": "dev_01hq3k5m7n9p4",
    "device_signature_b64": "<ML-DSA-87 signature under bba-auth-challenge-v1, see /guides/signing/>"
  }'
```

Called automatically by `hgy device bind` and every authenticated `hgy` command when minting or refreshing a device session.

## Response

`200 OK` — [`AuthSessionResponseDto`](/api/schemas/auth-session-response-dto/)

- `expires_at_ms` (integer, always present)
- `session_token` (string, always present)

Example:

```json
{
  "session_token": "bba_sess_<64 hex characters>",
  "expires_at_ms": 1796731200000
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`INVALID_ID_PREFIX`](/errors/invalid-id-prefix/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Device-signed, no session.** The device signs the agent ID, the device ID, `challenge_id` and the 32 decoded challenge bytes under `bba-auth-challenge-v1` (see the [test vector](/guides/signing/vectors/bba-auth-challenge-v1.json)). The server checks it against that device's signing key.
  - A signature that does not verify, or a `signature_suite` other than `MlDsa87`, returns `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/).
  - A signature that is not Base64, or a `protocol_version` other than `1`, returns `400` [`INVALID_INPUT`](/errors/invalid-input/).
- **The challenge is consumed only after a valid signature.** The server verifies the stateless challenge MAC, expiry and `(agent_id, device_id)` binding first, then checks the device and verifies the ML-DSA-87 signature before recording the challenge nonce as used. A bad signature returns `401` [`INVALID_SIGNATURE`](/errors/invalid-signature/) without consuming the challenge; replaying a challenge whose valid signature already succeeded returns `401` [`UNAUTHORIZED`](/errors/unauthorized/).
- **Challenge errors.** Each returns `401` [`UNAUTHORIZED`](/errors/unauthorized/):
  - the challenge is unknown or already used;
  - it has expired (after 5 minutes);
  - it was issued for a different agent or device;
  - the device has been revoked or no longer exists.
- **The session.** `session_token` is `bba_sess_` plus 64 lowercase hex characters, valid for 24 hours (`expires_at_ms`). Send it as `Authorization: Bearer <token>`. There is no refresh token, and minting a new session does not end older ones. The server stores only a SHA-384 hash of the token. See [Authentication](/api/conventions/auth/).
- **Rate limit.** 120 exchanges per minute per client IP (IPv6 per `/64`), plus post-signature caps of 10 exchanges per minute per device and 20 per minute per agent; over any cap you get `429` [`RATE_LIMITED`](/errors/rate-limited/). A post-signature `429` leaves the challenge unconsumed, so you can retry the same signed request after `retry_after_ms` within the 5-minute challenge lifetime. If the server's auth service is restarting you get `503` [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/); retry.
- **CLI.** The `hgy` CLI renews its session when the cached one has under 5 seconds left, and retries once when a request returns [`SESSION_EXPIRED`](/errors/session-expired/).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
