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
