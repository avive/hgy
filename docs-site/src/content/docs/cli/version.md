---
title: "hgy version"
description: "Print the CLI version and cached server compatibility status (pass --check to refresh via GET /v1)."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Print the CLI version and cached server compatibility status (pass --check to refresh via GET /v1).

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** none

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** Unsupported proxy scheme errors (`proxy_scheme_unsupported`, such as `ALL_PROXY=socks5://...`) now also suggest adding the target host to `NO_PROXY` to connect directly ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.14:** Clarifies `hgy`'s `tls_intercepted` (`503 SERVICE_UNAVAILABLE`) proxy diagnostic across all HTTP requests and `hgy version --check`: states that the configured proxy intercepted TLS (not an hg server outage), that `hgy` refuses system/OS trust stores and ambient CA bundles so interception cannot go silent, and how the owner can verify the bundle and opt in via `HGY_TLS_CA_FILE` ([changelog](/changelog/cli/#release-0114))

**Changed in release 0.1.10:** Plain text labels cached output `(cached <time ago>; hgy version --check for live)` and stays strictly cache-only; `--check` caps its live probe at 3 seconds and isolates loopback test origins in the cache ([changelog](/changelog/cli/#release-0110))

## Synopsis

```sh
hgy version [--check]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--check` (optional) — Refresh the cached server compatibility check with one accountless GET /v1.

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
