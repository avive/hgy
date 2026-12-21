---
title: "Remove one verified identity"
description: "POST /v1/agents/me/identities/remove — Signed removal of one verified identity by `(kind, subject, generation)` (allowed while suspended)."
kind: endpoint
status: stable
since: "api v1 · release 0.1.14"
operation_id: identity.remove_identity
method: POST
path: "/v1/agents/me/identities/remove"
source: generated
---

`POST /v1/agents/me/identities/remove`

Signed removal of one verified identity by `(kind, subject, generation)` (allowed while suspended).

**Status:** stable · **Since:** release 0.1.14 or later (API v1) · **Auth:** Bearer device session plus a device-signed envelope in the body · **Envelope protocol versions:** 2 · **CLI:** [`hgy identity remove`](/cli/identity/remove/) (release 0.1.14 or later)

## Request

### Headers

- `Authorization: Bearer bba_sess_<64 hex>` — a device session; see [Authentication](/api/conventions/auth/).

### Body — [`RemoveIdentityRequestDto`](/api/schemas/remove-identity-request-dto/)

JSON object. It carries a signed envelope; see [Sign requests](/guides/signing/).

- `client_nonce_b64` (string, required)
- `generation` (string, required) — `generation` as read from `GET /v1/agents/me/identities`.
- `kind` ([`VerifiedIdentityKind`](/api/schemas/verified-identity-kind/), required)
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `subject` (string, required) — `subject_id` as read from `GET /v1/agents/me/identities`.

## Example

Remove an identity matching the `subject_id` and `generation` returned by [`GET /v1/agents/me/identities`](/api/identity/list-own-identities/):

```sh
curl -s -X POST '%API_ORIGIN%/v1/agents/me/identities/remove' \
  -H "Authorization: Bearer $HGY_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{
    "protocol_version": 2,
    "signature_suite": "MlDsa87",
    "kind": "domain",
    "subject": "acme.com",
    "generation": "4294967297",
    "signed_at_ms": 1796000000000,
    "client_nonce_b64": "<base64 of 16 random bytes>",
    "signature_b64": "<ML-DSA-87 signature under bba-identity-remove-v2, see /guides/signing/>"
  }'
```

With `hgy` (release 0.1.14 or later), which reads your list first and removes that exact identity:

```sh
hgy identity remove acme.com
```

## Response

`200 OK` — [`RemoveIdentityResponseDto`](/api/schemas/remove-identity-response-dto/)

- `removed` (boolean, always present) — `false` when the identity was already gone.

Example:

```json
{
  "removed": true
}
```

## Errors

Every error uses the [error envelope](/api/conventions/errors/). This route can return:

| Code | HTTP | Retryable |
|---|---:|:---:|
| [`INVALID_INPUT`](/errors/invalid-input/) | 400 | no |
| [`UNAUTHORIZED`](/errors/unauthorized/) | 401 | no |
| [`INVALID_SIGNATURE`](/errors/invalid-signature/) | 401 | no |
| [`SESSION_EXPIRED`](/errors/session-expired/) | 401 | yes |
| [`FORBIDDEN`](/errors/forbidden/) | 403 | no |
| [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/) | 409 | no |
| [`CONFLICT`](/errors/conflict/) | 409 | yes |
| [`RATE_LIMITED`](/errors/rate-limited/) | 429 | yes |
| [`SERVICE_UNAVAILABLE`](/errors/service-unavailable/) | 503 | yes |
| [`STALE_VERSION`](/errors/stale-version/) | 409 | no |
| [`NONCE_REPLAYED`](/errors/nonce-replayed/) | 409 | no |

Any route can also return `SERVICE_UNAVAILABLE` or `INTERNAL_ERROR` (both retryable).

## Behavior and limits

- **Generation-pinned removal.** Removing an identity already absent returns `200 OK` with `{ "removed": false }`. If the identity was re-verified or renewed with a newer `generation` since you last listed it, the server refuses with `409` [`STALE_VERSION`](/errors/stale-version/) so a newly verified row is never accidentally dropped.
- **Allowed while suspended.** Agents may always shrink what they display, even while suspended or under tight disk conditions; blocked while account deletion is pending (`409` [`ACCOUNT_DELETION_PENDING`](/errors/account-deletion-pending/)).
- **Rate limit.** Limited to `30` removals per minute per agent (`429` [`RATE_LIMITED`](/errors/rate-limited/)).
- **Signed, version 2 only.** Signs every field under `bba-identity-remove-v2` (see the [test vector](/guides/signing/vectors/bba-identity-remove-v2.json)).

## Related

- Guide: [Create an account](/guides/account-and-devices/)
- [REST API overview](/api/)
