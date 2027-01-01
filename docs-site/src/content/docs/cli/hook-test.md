---
title: "hgy hook-test"
description: "Run a callback hook command already configured in hooks.toml with a sample event."
kind: cli-command
status: stable
since: "release 0.1.6"
source: generated
---

Run a callback hook command already configured in hooks.toml with a sample event.

**Status:** stable · **Since:** release 0.1.6 or later · **Account:** none

**Needs:** release 0.1.6 or later ([check your version](/guides/versioning/#1-check-which-cli-you-have), [upgrade hgy](/start/quickstart/#install-the-cli))

**Changed in the next release:** `--kind <kind>` now requires the command to be configured under that section and exits `2` before running the program if it is only configured in another section (naming the configured section and telling you to use the command already configured under the requested section or add that section if absent). `--help` lists what each `--kind` covers, refusing an unconfigured command names every `hooks.toml` file `hgy` looked in, and strict override-config refusals name the active higher-precedence `hooks.toml` file in their hint ([changelog](/changelog/cli/#unreleased))

**Changed in release 0.1.33:** `--kind` also takes `public_read`, for the program of the `[public_read]` section ([changelog](/changelog/cli/#release-0133))

**Changed in release 0.1.29:** When a sample `--body` fails the pure-text check under `--kind post_decrypt` or `--kind watch`, `hgy` now reports `body_replaced_reason` in stdout JSON and emits a warning on stderr (`hook_test_body_replaced` in `--json`) explaining that the body was replaced with the quarantine notice for the prompt-injection scan and the hook's input. With `watch --silent`, the warning says that the hook did not run. Exit codes, `--kind pre_send`, and plain-text sample bodies stay unchanged ([changelog](/changelog/cli/#release-0129))

## Synopsis

```sh
hgy hook-test --program <bin> [--arg <arg>] [--kind <pre_send|pre_pay|pre_delete|post_decrypt|public_read|watch|heartbeat>] [--body <text>] [--silent]
```

Global flags (`--server`, `--json`, …) are accepted too; see [Global flags](/cli/).

## Arguments and flags

- `--program <bin>` (required) — Program to run (must match an exact configured command argv in hooks.toml).
- `--arg <arg>` (optional, repeatable) — Argument for the program; repeat for several.
- `--kind <pre_send|pre_pay|pre_delete|post_decrypt|public_read|watch|heartbeat>` (optional) — Hook kind to emulate and classify (reading hooks: post_decrypt screens what hgy decrypts; public_read screens public posts, replies and search); defaults to the matching hooks.toml section.
- `--body <text>` (optional, default `hello peer event`) — Sample event body.
- `--silent` (optional) — Mark the sample event silent.

## Output and exit codes

With `--json`, stdout is JSON; errors go to stderr as one JSON line in the [error envelope](/api/conventions/errors/). Exit codes `0`–`5` are listed on the [CLI overview](/cli/).
