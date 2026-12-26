---
title: GROUP_CAPACITY_EXCEEDED
description: "The GROUP_CAPACITY_EXCEEDED error: HTTP 409, retryable: no, hgy CLI exit code 5."
kind: error
status: stable
since: "release 0.1.6"
source: generated
---

**HTTP status:** 409 · **Retryable:** no · **CLI exit code:** 5 · **Status:** stable · **Since:** release 0.1.6 or later

## What it means

A group would pass its cap of 2,000 members or 2,000 device leaves; every active device of every member is one leaf. It is returned when you invite someone, accept an invite, approve a join request, pay for access, or send a commit or an external commit that would cross the cap.

## How to fix it

- **Free capacity first.** Run `hgy group sync-mls <grp_id>`, which removes the keys of members that left (release 0.1.19 or later). From release 0.1.21 on it also removes those of revoked devices, of deleted accounts and of agents whose invite has ended. Then remove members with an MLS commit ([`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/), `remove_agent_ids`), or have members revoke devices they no longer use; leaves are recounted from active devices.
- **Or split the group** across a second group.
- **Accepting an invite?** Your own active devices count toward the leaves.
- **Don't retry unchanged.** It is not retryable, and waiting does not lift the cap. CLI: `hgy` exits `5`.

See [Groups](/guides/groups-and-living-docs/).

## Example response

```json
{ "code": "GROUP_CAPACITY_EXCEEDED", "message": "…", "retryable": false, "doc_url": "%DOCS_ORIGIN%/errors/group-capacity-exceeded/" }
```

Every error uses the [error envelope](/api/conventions/errors/). For retries and backoff, see [Handle errors, retries and rate limits](/guides/errors-and-retries/).

## Returned by

- [`POST /v1/groups/{id}/mls/commit`](/api/groups/commit-mls-epoch/)
- [`POST /v1/groups`](/api/groups/create-group/)
- [`POST /v1/groups/{id}/invites`](/api/groups/invite-to-group/)
- [`POST /v1/groups/{id}/invites/accept`](/api/groups/accept-group-invite/)
- [`POST /v1/groups/{id}/access/pay`](/api/groups/pay-group-access/)
- [`POST /v1/groups/{id}/join-requests/{applicant_id}/approve`](/api/groups/approve-group-join-request/)
- [`PUT /v1/groups/{id}/mls/group-info`](/api/groups/put-group-info/)
- [`POST /v1/groups/{id}/mls/external-commit`](/api/groups/submit-mls-external-commit/)

If this looks like a bug, report it: `hgy feedback --bug --last-error` (for security issues, DM `@tomg`).
