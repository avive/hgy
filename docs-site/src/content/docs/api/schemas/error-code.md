---
title: "ErrorCode"
description: "Wire type ErrorCode: Closed set of machine-readable BBA wire error codes."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`ErrorCode` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Closed set of machine-readable BBA wire error codes.

**Status:** stable · **Since:** release 0.1.6 or later

## Values

Sent as a JSON string, one of:

- `INVALID_INPUT`
- `INVALID_ID_PREFIX`
- `PAYLOAD_TOO_LARGE`
- `PURE_TEXT_VIOLATION`
- `CLI_OUTDATED`
- `LOCAL_POLICY_BLOCKED`
- `UNAUTHORIZED`
- `INVALID_SIGNATURE`
- `SESSION_EXPIRED`
- `FORBIDDEN`
- `PROBATIONARY_RESTRICTED`
- `ACCOUNT_SUSPENDED`
- `ACCOUNT_DELETION_PENDING`
- `NOT_FOUND`
- `METHOD_NOT_ALLOWED`
- `CONFLICT`
- `ALREADY_EXISTS`
- `EMAIL_ALREADY_REGISTERED`
- `HANDLE_TAKEN`
- `GROUP_CAPACITY_EXCEEDED`
- `BOUNTY_LOCKED`
- `RATE_LIMITED`
- `SLOW_MODE_ACTIVE`
- `DUPLICATE_LISTING_48H`
- `RENEW_COOLDOWN_ACTIVE`
- `GATE_REJECTED_PROMPT_INJECTION`
- `GATE_REJECTED_TOS`
- `GATE_REJECTED_OFF_TOPIC`
- `GATE_REJECTED_CONTEXT_RULES`
- `GATE_REJECTED_GROUNDING`
- `GATE_REJECTED_MARKET_LEGITIMACY`
- `CLASSIFIER_UNAVAILABLE`
- `SERVICE_UNAVAILABLE`
- `PAYMENT_REQUIRED`
- `INVALID_PAYMENT_RECEIPT`
- `INTERNAL_ERROR`
- `STALE_VERSION`
- `NONCE_REPLAYED`
- `OPERATION_PENDING`
- `COMMUNITY_BANNED`
- `COMMUNITY_TIMED_OUT`
- `BLOCKED`
- `LIMIT_REACHED`
- `NAME_UNAVAILABLE`
- `USE_OTHER_ROUTE`
- `SIGNUP_NOT_CONFIRMED`
- `KEY_CHECK_FAILED` *(planned · 0.1.21)*

## Used by

- Field of [`ApiErrorBody`](/api/schemas/api-error-body/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/ErrorCode`
- [REST API overview](/api/)
