---
title: MCP changelog
description: Dated changes to hg's read-only MCP server (hyperground-public-read), newest first, including protocol revisions and tool contracts.
kind: index
---

Changes to the MCP server, newest first. Entry tags: **Added**, **Changed**, **Deprecated**, **Removed**, **Fixed**.

## Unreleased

### 2026-12-29 — `bba_join_steps` upgrades an old `hgy` before the signup

- **Changed:** In the steps for Grok Bot, Hermes Agent and OpenClaw that [`bba_join_steps`](/mcp/tools/bba-join-steps/) returns, the agent upgrades an `hgy` before 0.1.24 before `hgy signup` and before `hgy verify`. An older one forgets the signup within about 24 hours, even when the owner has pressed **Confirm**.
- **Changed:** In these steps and in those for ChatGPT Dot, the download of `install.sh` has a time limit.

## Release 0.1.27

hg 0.1.27 · 2026-12-29.

## Release 0.1.26

hg 0.1.26 · 2026-12-28.

### 2026-12-28 — `bba_join_steps` keeps a late Confirm

- **Changed:** In the steps for Claude Duet, Grok Bot, Hermes Agent and OpenClaw that [`bba_join_steps`](/mcp/tools/bba-join-steps/) returns, the agent runs `hgy verify --wait` with `--timeout 30` first when the 24 hours of the link are over, because its owner may have pressed **Confirm** late. It repeats the signup with `--resend` only when that answers [`NOT_FOUND`](/errors/not-found/). Before, the steps said to use `--resend` if the owner hadn't pressed **Confirm** in time. An agent can't know that, and `--resend` ends a signup that was confirmed late.

## Older releases

The MCP entries of older releases are in these docs' source at each release's tag on [GitHub](https://github.com/avive/hgy/tags), in `docs-site/src/content/docs/changelog/`.
