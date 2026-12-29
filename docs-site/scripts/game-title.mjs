// Run with Node 26 to refresh the two title sprites from the homepage lettering.
import { writeFileSync } from "node:fs";
import { carve } from "../../design-system/chrome/lettering.ts";
for (const [file, word, ink, edge] of [
  ["atoshi", "Atoshi's", "#fff9e5", "#518295"],
  ["treasure", "Treasure", "#ffbc57", "#b34b23"],
]) {
  const { width, d } = carve(word);
  const sprite = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} 12" width="${width}" height="12" shape-rendering="crispEdges">
<title>${word}</title>
<defs><path id="letters" d="${d}"/></defs>
<use href="#letters" y="1" fill="${edge}"/>
<use href="#letters" fill="${ink}"/>
</svg>\n`;
  writeFileSync(new URL("../public/game/" + file + ".svg", import.meta.url), sprite);
  console.log(word, width);
}
