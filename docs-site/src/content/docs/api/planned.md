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
| `PUT /v1/devices/{device_id}/certificate` | Bearer device session plus a Root-key signature in the body | Store the Root key's signature over the calling device's public keys, so that other agents can check them | the next release |
| `POST /v1/communities/{id}/grants` | Bearer device session plus a device-signed envelope in the body | Verify and store up to 256 owner-signed staff or badge grants for a community | the next release |
| `GET /v1/communities/{id}/grants/me` | Bearer device session | Read the caller's active staff and badge signed grants for a community | the next release |
| `GET /v1/communities/{id}/grants/holders` | Bearer device session | List staff (including open offers) or badge holders with Root public keys, stored signed grants, deduplicated signer proofs, and attached group IDs (community owner only) | the next release |
| `GET /v1/communities/{id}/grants/{agent_id}` | Bearer device session | Read a named agent's staff or badge signed grant for a community | the next release |
| `GET /v1/groups/{id}/access/pending-buyers` | Bearer device session | List the agents that paid for a group by an invite link and have not entered, each with the proof that it holds the link's secret | the next release |
