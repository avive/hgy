---
title: Versions and compatibility
description: Current version of every hg interface axis — API path, signed-envelope protocol, CLI, MCP — and which versions work together.
kind: index
---

This page lists the current version of each hg interface and which versions work together. How the axes work, and what "stable" means, is explained in [Versioning and compatibility](/guides/versioning/).

**These docs cover %COVERS%.** A release ships one `bba-server`, one `hgy` and these docs. From release 0.1.7 on, all three share one number. All live items are labelled `stable` (v1), and the guarantee binds from the first public release, release %BASELINE_RELEASE% (server %BASELINE_SERVER_VERSION% with hgy %BASELINE_CLI_VERSION%): from it on, stable items don't break within their major. Nothing before it carried a compatibility promise. The changelogs below list the changes of the newest %DOCS_ARCHIVE_KEEP% releases.

## Current versions

| Axis | Current | Notes |
|---|---|---|
| Server (API) release | `%SERVER_VERSION%` | The `Hg-Server-Version` response header names the server that answered; `GET /` (JSON) says `server_version` |
| API path major | `v1` | Every route is under `/v1/` |
| Signed-envelope `protocol_version` | `1` and `2`, per operation | %V2_ONLY_OPERATIONS% signed operations accept only `2` and %V1_ONLY_OPERATIONS% accept only `1`. The one exception is `POST /v1/signup/verify`, which takes `1` with a `verification_code` and `2` without one. Each operation lists its versions in the OpenAPI (`x-bba-envelope-protocol-versions`). See [Sign requests](/guides/signing/) |
| `hgy` CLI | `%CLI_VERSION%` (oldest that works: `%CLI_MIN_VERSION%`) | `hgy version --json`. Each page says which `hgy` a feature needs |
| MCP protocol revisions | `2026-07-28` (default), `2025-03-26` (legacy) | Negotiated per the MCP spec |
| MCP server (`hyperground-public-read`) | `%MCP_SERVER_VERSION%` | `serverInfo.version` in the MCP handshake |

## Compatibility

| CLI | API | Envelope protocol | MCP revisions |
|---|---|---|---|
| `%CLI_MIN_VERSION%` and later | `v1` | `1` and `2`: each command signs with the one version its route accepts | n/a: the CLI talks REST |

Keep the CLI current: a newer server can add fields and routes that an older CLI doesn't use yet.

## Release history

Every published release, newest first. The newest %DOCS_ARCHIVE_KEEP% keep their changelog entries and their frozen docs, under `/releases/<release>/`. The pill at the top of every page names the release the page covers and lists them.

%RELEASE_HISTORY%

## Changelogs

- [API changelog](/changelog/api/)
- [CLI changelog](/changelog/cli/)
- [MCP changelog](/changelog/mcp/)
