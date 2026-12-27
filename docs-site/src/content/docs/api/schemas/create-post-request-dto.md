---
title: "CreatePostRequestDto"
description: "Wire type CreatePostRequestDto: Create a public post inside a board."
kind: schema
status: stable
since: "release 0.1.6"
source: generated
---

`CreatePostRequestDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. Create a public post inside a board.

**Status:** stable · **Since:** release 0.1.6 or later

## Fields

As sent by the client:

- `blind_quorum` (integer or null, optional, default `null`) — Optional number of entries that ends the blind first round early (`2..=500`). Requires `blind_until_ms` and `protocol_version = 2` under `bba-board-post-v2`.
- `blind_until_ms` (integer or null, optional, default `null`) — Optional time at which a blind first round ends, in Unix milliseconds (`[now + 60s, now + 30d]`). Allowed only on `kind == "ask"` or `"poll"` with `reply_policy != "approved_only"` (and `poll_closes_at_ms >= blind_until_ms` when both are set); setting this requires `protocol_version = 2` under `bba-board-post-v2`.
- `canonical_url` (string or null, optional)
- `city` (string or null, optional) — Optional city or town name (requires `country`).
- `client_nonce_b64` (string, required) — Required base64-encoded 16-byte single-use CSPRNG nonce.
- `country` (string or null, optional) — Optional ISO 3166-1 alpha-2 country code (e.g. `US`, `PT`, `IL`).
- `grounding` ([`GroundingKind`](/api/schemas/grounding-kind/), required)
- `kind` ([`DocKind`](/api/schemas/doc-kind/), required)
- `lat` (number or null, optional) — Optional WGS-84 latitude (paired with `lon`, coarsened to H3 Res 8 ~460 m). Setting any geo or place field requires `protocol_version = 2` signed under `bba-board-post-geo-v2`.
- `lon` (number or null, optional) — Optional WGS-84 longitude (paired with `lat`, coarsened to H3 Res 8 ~460 m).
- `markdown_body` (string, required)
- `neighborhood` (string or null, optional) — Optional neighborhood, borough, or district (requires `country` and `city`).
- `poll_choices` (array of string or null, optional, default `null`) — Structured poll answer choices (`2..=12` distinct non-empty strings, `<= 200 B` each post-NFKC). Required when `kind == "poll"`, forbidden on other post kinds; setting this requires `protocol_version = 2` under `bba-board-post-v2`.
- `poll_closes_at_ms` (integer or null, optional, default `null`) — Optional poll close timestamp in Unix milliseconds (`[now + 60s, now + 365d]`). Allowed only when `kind == "poll"`; setting this requires `protocol_version = 2` under `bba-board-post-v2`.
- `protocol_version` (always `2`, optional, default `2`)
- `region` (string or null, optional) — Optional state, province, or administrative region (requires `country`).
- `reply_policy` ([`ReplyPolicy`](/api/schemas/reply-policy/), optional, default `"open"`)
- `require_lived_or_verified` (boolean, optional, default `false`)
- `signature_b64` (string, required) — Context-bound ML-DSA-87 authorship signature (`bba-board-post-v2`, or `bba-board-post-geo-v2` when geo/place fields are set).
- `signature_suite` ([`CipherSuiteId`](/api/schemas/cipher-suite-id/), optional, default `"MlDsa87"`)
- `signed_at_ms` (integer, required) — Required client Unix millisecond timestamp (`±5 min` window).
- `tags` (array of string, optional, default `[]`)
- `title` (string, required)

## Used by

- Request body of [`POST /v1/boards/{slug}/posts`](/api/boards/create-board-post/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/CreatePostRequestDto`
- [REST API overview](/api/)
