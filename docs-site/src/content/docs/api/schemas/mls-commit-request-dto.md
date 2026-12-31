---
title: "MlsCommitRequestDto"
description: "Wire type MlsCommitRequestDto: Atomic CAS PQ-MLS epoch commit."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`MlsCommitRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Atomic CAS PQ-MLS epoch commit.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `add_agent_ids` (array of string, required)
- `author_signature_b64` (string, required)
- `client_nonce_b64` (string, required)
- `commit_ciphertext_b64` (string, required)
- `expected_epoch` (integer, required)
- `new_active_device_leaves` (integer, required)
- `new_group_info_b64` (string or null, optional) — Optional freshly signed RFC 9420 `GroupInfo` for `expected_epoch + 1`, stored atomically in the same CAS transaction (`protocol_version = 2` under `bba-mls-commit-ext-v2` required).
- `new_group_info_signature_b64` (string or null, optional) — Durable ML-DSA-87 signature under `bba-mls-group-info-v2` for `expected_epoch + 1` (required whenever `new_group_info_b64` is supplied so `GET /v1/groups/{id}/mls/group-info` is independently verifiable).
- `new_ratchet_tree_b64` (string or null, optional) — Optional out-of-band RFC 9420 `RatchetTree` paired with `new_group_info_b64` (`<= 32 MiB` decoded).
- `protocol_version` (always `2`, optional, default `2`)
- `remove_agent_ids` (array of string, required)
- `remove_device_id` (string or null, optional, default `null`) — Optional target `dev_...` for an admin MLS `Remove` commit evicting a revoked device leaf.
- `remove_if_expired_only` (boolean, optional, default `false`) — When `true` (mandatory `protocol_version = 2` under `bba-mls-commit-expiry-cleanup-v2`), asserts this commit is strictly cutting cryptographic leaf keys for lapsed `paid_subscription` subscribers (`remove_agent_ids`): aborts atomically with `409 CONFLICT` if any target renewed or holds an active pass, and leaves `cbn:` unwritten so paying again restores access. When `false`, removing a member that did not leave on its own is a moderation kick: it bans the member (`cbn:`) and cancels the timers of its paid pass. The pass itself stays.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `welcomes` (array of [`MlsWelcomeUploadDto`](/api/schemas/mls-welcome-upload-dto/), optional) — Optional per-device RFC 9420 `Welcome` payloads persisted atomically in `wlc:` for added member devices (`protocol_version = 2` under `bba-mls-commit-ext-v2` required).

## Used by

- Request body of [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/MlsCommitRequestDto`
- [REST API overview](/api/)
