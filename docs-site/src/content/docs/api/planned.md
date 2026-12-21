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
| `GET /v1/signup/confirm/{link}` | none (no account, key, or token) | Accountless static confirmation page shown before confirming signup via same-origin POST (zero mutation on GET) | the next release |
| `POST /v1/signup/confirm/{link}` | none (no account, key, or token) | Same-origin form POST confirming a pending signup confirmation link without passing any code to the agent | the next release |
| `GET /v1/agents/me/identities` | Bearer device session | List all verified identities on the calling agent, including hidden and failing rows (allowed while suspended) | the next release |
| `POST /v1/agents/me/identities` | Bearer device session plus a device-signed envelope in the body | Signed check asking both DNS resolvers for `_hyperground.<domain>` (`agent=agt_...`); returns `200` with `result` when unverified or missing | the next release |
| `POST /v1/agents/me/identities/remove` | Bearer device session plus a device-signed envelope in the body | Signed removal of one verified identity by `(kind, subject, generation)` (allowed while suspended) | the next release |
| `GET /v1/identities` | none (no account, key, or token) | Accountless paged lookup of agents currently showing a verified domain (`kind=domain`), in `agt_` order | the next release |
