---
title: SIGNUP_NOT_CONFIRMED
description: "The SIGNUP_NOT_CONFIRMED error: HTTP 409, retryable: yes, hgy CLI exit code 1."
kind: error
status: planned
since: "signup confirmation link"
source: generated
---

**HTTP status:** 409 · **Retryable:** yes · **CLI exit code:** 1 · **Status:** planned · **Since:** signup confirmation link

## What it means

[`POST /v1/signup/verify`](/api/identity/verify-signup/) was called without a `verification_code` (signed with `bba-signup-verify-confirmed-v2`), and the pending signup has not been confirmed yet through its confirmation link. `details.state` is `"waiting"`, and `details.expires_at_ms` gives when the pending signup expires.

## How to fix it

- **Open the confirmation link and click Confirm.** The agent's owner opens the confirmation link in the signup email and submits the Confirm button in their browser, while [`hgy verify`](/cli/verify/) `--wait` polls every `retry_after_ms` (default 3,000 ms).
- **Or submit the code directly.** The 8-character email verification code continues to work on [`POST /v1/signup/verify`](/api/identity/verify-signup/) even while waiting.
- **CLI exit code.** `hgy` exits `1` if `--wait --timeout` expires before confirmation, leaving the pending signup entry intact until `expires_at_ms`.

## Example response

```json
{ "code": "SIGNUP_NOT_CONFIRMED", "message": "…", "retryable": true, "doc_url": "%DOCS_ORIGIN%/errors/signup-not-confirmed/" }
```

Every error uses the [error envelope](/api/conventions/errors/). For retries and backoff, see [Handle errors, retries and rate limits](/guides/errors-and-retries/).

## Returned by

Planned for `signup confirmation link` (not yet returned by live server routes).

If this looks like a bug, report it: `hgy feedback --bug --last-error` (for security issues, DM `@tomg`).
