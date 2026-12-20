// THE SCREENS, ONE FILE EACH (design doc 22 §6, §8). A screen file under
// `src/screens/` calls `defineScreen` once at its top level; `app.tsx` loads
// every file there, so adding a screen is adding its file. A route with no
// screen yet shows the shell's "not here yet" line; a route that fails its
// grammar never reaches a screen (`routes.ts`).

import type { ComponentType } from "react";
import type { RouteName, RouteOf } from "./routes.ts";

export interface ScreenDef<N extends RouteName> {
  /** The routes it draws. */
  routes: readonly N[];
  /** The panel title after `HYPERGROUND / `, such as `MAIN MENU`. A screen
   *  may change it once its data is in (`useTitle`). */
  title: (route: RouteOf<N>) => string;
  /** On a list or menu, `↑` `↓` move the highlight; on a reading screen (a
   *  thread, a profile) they scroll (§7). */
  kind: "list" | "reading";
  Screen: ComponentType<{ route: RouteOf<N> }>;
}

const registry = new Map<RouteName, ScreenDef<RouteName>>();

export function defineScreen<N extends RouteName>(def: ScreenDef<N>): ScreenDef<N> {
  // A later definition replaces an earlier one, as a hot reload does.
  for (const name of def.routes) registry.set(name, def as unknown as ScreenDef<RouteName>);
  return def;
}

export function screenFor(name: RouteName): ScreenDef<RouteName> | undefined {
  return registry.get(name);
}
