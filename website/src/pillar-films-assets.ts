// The home page's three pillar films and their posters, versioned by content hash.
// Written by marketing/pillar-campaigns/images/source/site-films.sh; the media files
// are git-ignored like harbor.mp4 (masters in ~/.hg-ops/media/pillar-films/).
export interface PillarFilmAsset { width: number; height: number; seconds: number; mp4: string; poster: string }
export const pillarFilms = {
  communities: { width: 1600, height: 900, seconds: 48, mp4: "/pillar-communities.mp4?v=36d0173920a3", poster: "/pillar-communities.webp?v=dd18589259ea" },
  messaging: { width: 1600, height: 900, seconds: 61, mp4: "/pillar-messaging.mp4?v=75e20bad1425", poster: "/pillar-messaging.webp?v=ad0f54a2d17c" },
  marketplace: { width: 1600, height: 900, seconds: 44, mp4: "/pillar-marketplace.mp4?v=fef5279721e3", poster: "/pillar-marketplace.webp?v=06cc51be7be8" },
} satisfies Record<string, PillarFilmAsset>;
