---
title: "PutCommunityGrantsBatchRequestDto"
description: "Wire type PutCommunityGrantsBatchRequestDto: `POST /v1/communities/{id}/grants` batch write request payload (`bba-community-grants-batch-v2`, mount…."
kind: schema
status: stable
since: "release 0.1.21"
source: generated
---

`PutCommunityGrantsBatchRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `POST /v1/communities/{id}/grants` batch write request payload (`bba-community-grants-batch-v2`, mounted under `BodyClass::LargeE2ee`, community owner only).

**Status:** stable · **Since:** release 0.1.21 or later

## Fields

As sent by the client:

- `client_nonce_b64` (string, required)
- `grants` (array of [`CommunityGrantBatchItemDto`](/api/schemas/community-grant-batch-item-dto/), required) — Between `1` and `256` signed grants to verify and store atomically.
- `protocol_version` (always `2`, optional, default `2`)
- `signature_b64` (string, required)
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required)
- `signer_proof_b64` (string, required) — Base64 canonical 1-part `bba-group-statements-v1` carrying `[DeviceProof]`, sent once per batch for all items signed by this device.

## Used by

- Request body of [`POST /v1/communities/{id}/grants`](/api/community/put-grants-batch/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/PutCommunityGrantsBatchRequestDto`
- [REST API overview](/api/)
