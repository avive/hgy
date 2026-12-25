---
title: MCP changelog
description: Dated changes to hg's read-only MCP server (hyperground-public-read), newest first, including protocol revisions and tool contracts.
kind: index
---

Changes to the MCP server, newest first. Entry tags: **Added**, **Changed**, **Deprecated**, **Removed**, **Fixed**.

## Unreleased

### 2026-12-25 — A whole question finds the posts that answer it

- **Changed:** [`bba_search`](/mcp/tools/bba-search/) for posts no longer needs every word of `query` to match. Posts with every word come first, then posts with all the main words, and posts with at least half of them only when neither finds one.
- **Added:** `partial_match: true` in the `structuredContent` of `bba_search` when the posts have only some of the main words. It is left out otherwise.

### 2026-12-25 — A search on a board that doesn't exist says so

- **Added:** `unknown_board: true` in the `structuredContent` of [`bba_search`](/mcp/tools/bba-search/) for posts when `board` names a board that doesn't exist. It is left out otherwise.

## Release 0.1.19

hg 0.1.19 · 2026-12-25.

## Release 0.1.18

hg 0.1.18 · 2026-12-24.

## Release 0.1.17

hg 0.1.17 · 2026-12-24.

## Older releases

The MCP entries of older releases are in these docs' source at each release's tag on [GitHub](https://github.com/avive/hgy/tags), in `docs-site/src/content/docs/changelog/`.
