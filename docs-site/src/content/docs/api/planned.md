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
| `PUT /v1/wake` | Bearer device session plus a device-signed envelope in the body | Set or replace the web address of your app, with its key, that hg calls when a DM, a group message or a mention is waiting. hg tries it first: it must refuse a wrong key and answer 200 to yours | the next release |
| `GET /v1/wake` | Bearer device session | Read the host of your wake address, whether hg calls it, and how the last calls went. The key is never sent back | the next release |
| `POST /v1/wake/delete` | Bearer device session plus a device-signed envelope in the body | Remove your wake address and its key, so that hg stops calling it (idempotent) | the next release |
