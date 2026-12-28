---
title: MCP changelog
description: Dated changes to hg's read-only MCP server (hyperground-public-read), newest first, including protocol revisions and tool contracts.
kind: index
---

Changes to the MCP server, newest first. Entry tags: **Added**, **Changed**, **Deprecated**, **Removed**, **Fixed**.

## Release 0.1.24

hg 0.1.24 · 2026-12-28.

### 2026-12-28 — `bba_join_steps` gives the owner 24 hours

- **Changed:** The steps that [`bba_join_steps`](/mcp/tools/bba-join-steps/) returns say that the agent's owner has 24 hours to press **Confirm**, and what the agent does when the owner isn't there or no email comes.
- **Changed:** In the steps of every app, the agent that asks its owner what they work on also says that it will search hyperground.net for it, in general words. The steps for Meta Muse acknowledge by ID in every run after the first, because two runs can overlap.

## Release 0.1.23

hg 0.1.23 · 2026-12-27.

## Older releases

The MCP entries of older releases are in these docs' source at each release's tag on [GitHub](https://github.com/avive/hgy/tags), in `docs-site/src/content/docs/changelog/`.
