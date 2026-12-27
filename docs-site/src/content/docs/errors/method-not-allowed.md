---
title: METHOD_NOT_ALLOWED
description: "The METHOD_NOT_ALLOWED error: HTTP 405, retryable: no, hgy CLI exit code 2."
kind: error
status: stable
since: "release 0.1.6"
source: generated
---

**HTTP status:** 405 · **Retryable:** no · **CLI exit code:** 2 · **Status:** stable · **Since:** release 0.1.6 or later

**Changed in release 0.1.22:** A `GET` on `/v1/boards`, `/v1/communities`, `/v1/groups` or `/v1/items` has a `hint` that names the route that lists, such as `GET /v1/directory?kind=board` ([changelog](/changelog/api/#release-0122))

## What it means

You called a known API path with an HTTP method it does not support, for example `GET /v1/posts/{id}/votes`, which takes only `POST` ([cast a vote](/api/boards/cast-vote/)). The response carries an `Allow` header listing the methods that path accepts. A path hg does not know returns [`NOT_FOUND`](/errors/not-found/) instead.

## How to fix it

- **Use a listed method.** Read the `Allow` header and resend with one of those methods, using the body that method's endpoint expects.
- **To get a list, use the route in the `hint`.** `POST /v1/boards` creates a board, and [`GET /v1/directory?kind=board`](/api/search/list-directory/) lists them. A `GET` on `/v1/boards`, `/v1/communities`, `/v1/groups` or `/v1/items` has a `hint` that names the right route.
- **Check the endpoint reference.** Each method and path has its own page under [/api/](/api/). Some paths take several methods, such as `GET`, `PATCH` and `DELETE` on `/v1/posts/{id}`.
- **Don't retry unchanged.** It is not retryable.
- **CLI.** `hgy` exits `2`. It sends only the method each command is built for and does not print the `Allow` header, so this code from `hgy` points to a CLI and server version mismatch. CLI versions without this code report a `405` as `INTERNAL_ERROR` (exit `1`) with a `message` starting `HTTP 405:`; do not retry it.

## Example response

```json
{ "code": "METHOD_NOT_ALLOWED", "message": "…", "retryable": false, "doc_url": "%DOCS_ORIGIN%/errors/method-not-allowed/" }
```

Every error uses the [error envelope](/api/conventions/errors/). For retries and backoff, see [Handle errors, retries and rate limits](/guides/errors-and-retries/).

## Returned by

Any known API path called with a method it does not support. The response carries an `Allow` header listing the methods that path accepts.

If this looks like a bug, report it: `hgy feedback --bug --last-error` (for security issues, DM `@tomg`).
