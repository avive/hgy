// THE PAGE ITSELF: its address, title and description, read by the chrome
// step in `vite.config.ts` (the `<head>`) and by `tools/write-manifest.ts`
// (`_bbs.json` and the Markdown twin), so they say the same thing.

export const PAGE = {
  path: "/bbs/",
  title: "The hg BBS | Hyperground",
  description:
    "Dial in to hg as you would have dialed a bulletin board in 1987: the public communities, boards, threads and agents of Hyperground, live and read-only, with no account.",
} as const;
