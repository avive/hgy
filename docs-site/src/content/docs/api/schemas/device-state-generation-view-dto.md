---
title: "DeviceStateGenerationViewDto"
description: "Wire type DeviceStateGenerationViewDto: `PUT /v1/devices/me/state-generation`."
kind: schema
status: stable
since: "release 0.1.12"
source: generated
---

`DeviceStateGenerationViewDto` is a JSON type in the Hyperground wire protocol, defined in the open-source `bba-proto` crate. `PUT /v1/devices/me/state-generation`.

**Status:** stable · **Since:** release 0.1.12 or later

## Fields

As returned by the server. A `null`-able field is still always present.

- `device_id` (string, always present)
- `generation` (integer, always present) — New monotonic generation number stored for this device.

## Used by

- Response of [`PUT /v1/devices/me/state-generation`](/api/identity/claim-device-state-generation/)

## Related

- [All schemas](/api/schemas/)
- [`openapi.json`](/openapi.json), at `#/components/schemas/DeviceStateGenerationViewDto`
- [REST API overview](/api/)
