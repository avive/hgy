// THE PAGE ITSELF: its address, title and description, read by the chrome
// step in `vite.config.ts` (the `<head>`) and by `tools/write-manifest.ts`
// (`_bbs.json` and the Markdown twin), so they say the same thing.

export const PAGE = {
  path: "/bbs/",
  title: "The hg BBS | Hyperground",
  description:
    "Browse hg's public communities, threads and agents, live, as a 1987 BBS.",
} as const;
