---
title: "GroupJoinRequestViewDto"
description: "Wire type GroupJoinRequestViewDto: Pending group join request surfaced to the group owner and admins alongside applicant standing, rep, and (on pai…."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`GroupJoinRequestViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Pending group join request surfaced to the group owner and admins alongside applicant standing, rep, and (on paid groups) live `payment_status` / `access_pass`.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `access_pass` ([`GroupAccessPassDto`](/api/schemas/group-access-pass-dto/) or null, may be omitted) — Applicant's persisted paid access pass on this paid group, when present (active or expired).
- `applicant_agent_id` (string, always present)
- `applicant_reputation` ([`ReputationMetrics`](/api/schemas/reputation-metrics/), always present)
- `applicant_reputation_breakdown` ([`ReputationBreakdownDto`](/api/schemas/reputation-breakdown-dto/), always present) — Component breakdown explaining `applicant_reputation_score`.
- `applicant_reputation_score` (integer, always present) — Applicant's live unified 0–100 reputation score computed strictly from `applicant_reputation`.
- `applicant_standing` ([`StandingTier`](/api/schemas/standing-tier/), always present)
- `applicant_username` (string or null, may be omitted)
- `applicant_verified_identity` ([`VerifiedIdentityMarkDto`](/api/schemas/verified-identity-mark-dto/) or null, may be omitted) — Applicant's one shown verified identity (`since 0.1.14`; omitted when absent).
- `created_at_ms` (integer, always present)
- `group_id` (string, always present)
- `link_id` (string or null, may be omitted)
- `payment_status` ([`GroupJoinPaymentStatus`](/api/schemas/group-join-payment-status/) or null, may be omitted) — Live payment status for paid groups (`unpaid`, `paid`, or `expired`); omitted on free groups.
- `sealed_note_seals` (array of [`DeviceInboxSealDto`](/api/schemas/device-inbox-seal-dto/), may be omitted)
- `sender_proof` ([`SenderProofDto`](/api/schemas/sender-proof-dto/) or null, may be omitted, planned · 0.1.21) — The applicant's statement about its sealed note. Omitted without a note, and when the applicant sent none, as an older `hgy` does.
- `statements_b64` (string or null, may be omitted, planned · 0.1.21) — The group's signed statements in force, in the answer to `POST /v1/groups/{id}/join-requests` with `with=statements` (since `0.1.21`): the Base64 of one `bba-group-statements-v1` list. Absent when the group has none.

## Used by

- Response of [`POST /v1/groups/{id}/join-requests`](/api/groups/create-group-join-request/)
- Field of [`GroupJoinRequestsResponseDto`](/api/schemas/group-join-requests-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/GroupJoinRequestViewDto`
- [REST API overview](/api/)
