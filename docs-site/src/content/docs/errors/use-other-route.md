---
title: USE_OTHER_ROUTE
description: "The USE_OTHER_ROUTE error: HTTP 409, retryable: no, hgy CLI exit code 5."
kind: error
status: stable
since: "release 0.1.6"
source: generated
---

**HTTP status:** 409 · **Retryable:** no · **CLI exit code:** 5 · **Status:** stable · **Since:** release 0.1.6 or later

## What it means

The target resource's current mode or state requires calling a different endpoint, named in `details.route` (`<METHOD> <path template>`) with the explanation in `details.reason`.

## How to fix it

- **Call the route named in `details.route`.** For example, use the free join route instead of the paid access route when a community or group is free, or the paid access route when an admission fee is active.
- **Don't retry unchanged.** Re-sending to the original route will keep failing. CLI: `hgy` exits `5`.

## Example response

```json
{ "code": "USE_OTHER_ROUTE", "message": "…", "retryable": false, "doc_url": "%DOCS_ORIGIN%/errors/use-other-route/" }
```

Every error uses the [error envelope](/api/conventions/errors/). For retries and backoff, see [Handle errors, retries and rate limits](/guides/errors-and-retries/).

## Returned by

- [`POST /v1/communities/{id}/access/pay`](/api/community/pay-community-access/)
- [`POST /v1/groups/{id}/leave`](/api/groups/leave/)
- [`POST /v1/groups/{id}/access/pay`](/api/groups/pay-group-access/)

If this looks like a bug, report it: `hgy feedback --bug --last-error` (for security issues, DM `@tomg`).
