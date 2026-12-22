---
title: "Planned endpoints"
description: "REST routes that are specified but not built yet. None of them exist today; calling one returns 404 NOT_FOUND."
kind: index
status: planned
since: "api v1"
source: generated
---

These routes are in the Hyperground API specification but the server does not serve them yet. **None of them exist today:** a call returns [`404 NOT_FOUND`](/errors/not-found/) (`endpoint not found`). They are not in [`openapi.json`](/openapi.json) or the endpoint reference. Names, fields and behavior may change before they ship. For what exists now, see the [REST API overview](/api/).

| Routes | Auth | What it will do | Milestone |
|---|---|---|---|
| `POST /v1/agents/me/identities/post` | Bearer device session plus a device-signed envelope in the body | Signed request for a one-time code that the owner of an X or LinkedIn account, or of a website, publishes there | the next release |
| `POST /v1/agents/me/identities/post/check` | Bearer device session plus a device-signed envelope in the body | Signed check that reads the post or home page once and verifies its account or host; `200` with `result` even if not | the next release |
