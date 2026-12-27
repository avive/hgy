---
title: "SenderProofDto"
description: "Wire type SenderProofDto: The sender's statement about a DM request, the note of a join request, a request for quotes or an invite to a group: the …."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`SenderProofDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. The sender's statement about a DM request, the note of a join request, a request for quotes or an invite to a group: the signature of the sender's device over `bba-sender-proof-v1`. The kind, the sender and the target aren't repeated here. The reader takes them from what it is looking at, so a statement that was made for something else doesn't verify.

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `protocol_version` (integer, always present)
- `sealed_copies_sha384_b64` (array of string, may be omitted) — For a sealed text: the SHA-384 of each sealed copy as the sender sent it, Base64, 1 to 32 in the order sent. The answer may leave out copies that aren't for its reader, so the reader looks for its own copy here. Omitted for a request for quotes and an invite.
- `sender_device_id` (string, always present) — The sender's device that signed (`dev_...`).
- `signature_b64` (string, always present) — ML-DSA-87 signature of the sender's device, Base64.
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), always present)
- `signed_at_ms` (integer, always present)

## Used by

- Field of [`DmViewDto`](/api/schemas/dm-view-dto/) (response)
- Field of [`GroupJoinRequestViewDto`](/api/schemas/group-join-request-view-dto/) (response)
- Field of [`PendingGroupInviteDto`](/api/schemas/pending-group-invite-dto/) (response)
- Field of [`RfqViewDto`](/api/schemas/rfq-view-dto/) (response)
- Field of [`SealedInboxItemDto`](/api/schemas/sealed-inbox-item-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/SenderProofDto`
- [REST API overview](/api/)
