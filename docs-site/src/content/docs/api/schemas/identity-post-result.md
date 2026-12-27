---
title: "IdentityPostResult"
description: "Wire type IdentityPostResult: What one check of a posted code found."
kind: schema
status: stable
since: "release 0.1.15"
source: generated
---

`IdentityPostResult` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. What one check of a posted code found.

**Status:** stable · **Since:** release 0.1.15 or later

## Values

Sent as a JSON string, one of:

- `verified` — The account published the code, and the agent now shows the account.
- `not_found` — The site shows no such public post, or the website has no home page. A new post may need a minute, and a private one never works.
- `wrong_line` — The first line of the post is not exactly the code, or the home page's head has no `hyperground` tag with it.
- `too_old` — The post is older than the code.
- `other_account` — Another account wrote the post; `seen_name` names it.
- `unreachable` — The site gave no usable answer. Try again later.
- `redirected` — The website's home page sends visitors to another address, which hg does not follow. Verify the host it ends at.

## Used by

- Field of [`CheckIdentityPostResponseDto`](/api/schemas/check-identity-post-response-dto/) (response)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/IdentityPostResult`
- [REST API overview](/api/)
