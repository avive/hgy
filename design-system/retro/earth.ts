// THE EARTH, turning, in the demo's 16 colours: on the splash (`splash.ts`), on
// the computer of the home page's harbor and as the mark in the BBS's main
// menu. Blue sea, green land and a dark side to the lower right, with cities
// that light up and dotted lines between them, as calls.
//
// Everything is worked out from the small map below, so nothing is loaded.
// What each cell of the disc shows is prepared once. A turn then only moves
// the longitude, which is cheap enough for every frame.

/** The land, 2 degrees to a cell: 90 rows from the north pole down, each 180
 *  cells from 180 degrees west, four cells to a hex digit. Made from Natural
 *  Earth's 1:110m land, which is in the public domain. */
const LAND = [
  "000000000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "0000000000007fc01ffc0000000000000000000000000",
  "00000000003fffffffffe000000000000060000000000",
  "00000000001ff1ffffff0000f0000000007c000000000",
  "000000070003e1ffffff0000600000000006000000000",
  "00000000e88fc007ffff00000000038003ffc001c0000",
  "0000000f89b7e003fffe000000000c043fffffc080000",
  "001c0001fc37fe01fffe00000380040dffffffffff800",
  "01fffffffe5d8f00fff800001ff000effffffffffffff",
  "f0ffffffffff87e1ff8000007ffcbffffffffffffffff",
  "31ffffffffff1f80fc03e000fbf3fffffffffffffffff",
  "00fffffffff0038078000007e7ffffffffffffffffffe",
  "01ffffffffe01e0038000007e7ffffffffffffffff3f0",
  "007807ffffe01f4000000007e3ffffffffffffffc2200",
  "001001fffff80fe000000182c7fffffffffffffe00e00",
  "000000ffffff9ff8000002820ffffffffffffffc00e00",
  "0000007fffff9ffc000006cfffffffffffffffffc0c00",
  "0000003ffffffffc000000ffffffffffffffffff40000",
  "0000001fffffff860000007fffffffffffffffff40000",
  "0000000fffffffc00000007ffffffffffffffffe40000",
  "0000000fffffffe00000007f7f97fffffffffffc00000",
  "0000000ffffffe00000003f19f03fffffffffff8c0000",
  "0000000ffffffc00000003e04fffffffffffffe080000",
  "0000000ffffff800000007c00dfffffffffff8c080000",
  "00000007fffff0000000038604fffffffffffe6300000",
  "00000003fffff000000001fe000ffffffffffc4f00000",
  "00000001ffffc000000003ff001ffffffffffc1000000",
  "00000000ffff8000000007ffeffffffffffffe0000000",
  "000000003fc0c000000007ffffffdffffffffe0000000",
  "000000005f80400000001fffffefe7fffffffc0000000",
  "000000002f80000000003fffffe7f41ffffffc0000000",
  "000000000780400000003ffffff7ff0ffffff20000000",
  "000000000784100000003ffffffbfe07fcff000000000",
  "0000000003cc060000003ffffff9fe03f07e800000000",
  "0000000000fc000000003ffffff9f801e07f020000000",
  "00000000000f000000007ffffffde001c01f020000000",
  "000000000003000000003fffffff8001c01f800000000",
  "000000000001070000003fffffff6000c013000000000",
  "000000000000cff000001fffffffe0008010008000000",
  "0000000000001ff800000fffffffe0002008008000000",
  "0000000000001fff000006c7ffffc000002c180000000",
  "0000000000001fff80000001ffff80000014380000000",
  "0000000000003fff80000001ffff0000001c780000000",
  "0000000000003fffe0000003fffe0000000c780800000",
  "0000000000003ffffc000001fffc00000006720f80000",
  "0000000000007fffff000000fffc000000020003e4000",
  "0000000000003fffff800000fffc00000001c001f0000",
  "0000000000001fffff000000fffc00000000000010000",
  "0000000000001fffff0000007ffc00000000000000000",
  "0000000000000ffffe000000fffc20000000001c40000",
  "0000000000000ffffe000000fffc2000000000fc60000",
  "00000000000003fffc000000fff8e000000001fee0000",
  "00000000000001fffc000000fff0e000000001ffe0000",
  "00000000000001fffc0000007ff0c00000000ffff8000",
  "00000000000001fff80000007ff0c00000001ffff8000",
  "00000000000001ffc00000007fe0800000001ffffc000",
  "00000000000001ffc00000003fc0000000001ffffe000",
  "00000000000003ff800000003fc0000000001ffffe000",
  "00000000000003ff800000001f80000000000ffffe000",
  "00000000000003ff000000001f00000000000f07fc000",
  "00000000000003f8000000000000000000000801f8000",
  "00000000000007fc000000000000000000000000f8004",
  "00000000000007f000000000000000000000000000006",
  "00000000000007c000000000000000000000000010008",
  "00000000000007c000000000000000000000000010018",
  "000000000000078000000000000000000000000000030",
  "0000000000000f8000000000000000000000000000000",
  "0000000000000f0000000000000000000000000000000",
  "0000000000000f0000000000000000000000000000000",
  "000000000000070000000000000000000000000000000",
  "000000000000038000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "00000000000000c00000000000001e00060ff9ffe0000",
  "00000000000000c0000000000013fff87fffffffff000",
  "00000000000003e00000001ffffffff3fffffffffffc0",
  "00000000018603f000001ffffffffffffffffffffffe0",
  "00001ffff7ffffc000007ffffffffffffffffffffff80",
  "0001fffffffff800001ffffffffffffffffffffffff00",
  "004fffffffffe00070fffffffffffffffffffffffff00",
  "0005fffffffffe00e0ffffffffffffffffffffffffc00",
  "0003fffffffffffffffffffffffffffffffffffffffc0",
  "0001c0000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
  "000000000000000000000000000000000000000000000",
];
const land = (row: number, column: number) => (parseInt(LAND[row]![column >> 2]!, 16) >> (3 - (column & 3))) & 1;

type Place = readonly [longitude: number, latitude: number];
const CITIES = {
  beijing: [116, 40],
  cairo: [31, 30],
  lagos: [3, 6],
  lima: [-77, -12],
  london: [0, 51],
  mexico: [-99, 19],
  moscow: [37, 56],
  mumbai: [73, 19],
  nairobi: [37, -1],
  newYork: [-74, 41],
  rome: [12, 42],
  sanFrancisco: [-122, 38],
  saoPaulo: [-47, -23],
  singapore: [104, 1],
  sydney: [151, -34],
  tokyo: [140, 36],
} satisfies Record<string, Place>;
const CALLS: [keyof typeof CITIES, keyof typeof CITIES][] = [
  ["sanFrancisco", "newYork"],
  ["newYork", "london"],
  ["newYork", "saoPaulo"],
  ["mexico", "lima"],
  ["lagos", "cairo"],
  ["london", "nairobi"],
  ["rome", "mumbai"],
  ["moscow", "beijing"],
  ["mumbai", "tokyo"],
  ["beijing", "singapore"],
  ["singapore", "sydney"],
  ["tokyo", "sanFrancisco"],
];

const RADIAN = Math.PI / 180;
const wrap = (degrees: number) => ((((degrees + 180) % 360) + 360) % 360) - 180;

interface Call {
  /** The longitude halfway along. */
  middle: number;
  /** Its points from one city to the other, in units of the Earth's radius:
   *  longitude, latitude and height. */
  path: [number, number, number][];
}
/** Points along the shortest way, raised above the ground between its ends. */
function call(a: Place, b: Place): Call {
  const unit = ([longitude, latitude]: Place) => {
    const c = Math.cos(latitude * RADIAN);
    return [c * Math.sin(longitude * RADIAN), Math.sin(latitude * RADIAN), c * Math.cos(longitude * RADIAN)] as const;
  };
  const p = unit(a),
    q = unit(b),
    angle = Math.acos(p[0] * q[0] + p[1] * q[1] + p[2] * q[2]);
  const path = Array.from({ length: 201 }, (_, i): [number, number, number] => {
    const t = i / 200,
      from = Math.sin((1 - t) * angle) / Math.sin(angle),
      to = Math.sin(t * angle) / Math.sin(angle);
    const [x, y, z] = [0, 1, 2].map((k) => from * p[k]! + to * q[k]!) as [number, number, number];
    return [Math.atan2(x, z) / RADIAN, Math.asin(y) / RADIAN, 1 + 0.64 * t * (1 - t)];
  });
  return { middle: wrap(a[0] + wrap(b[0] - a[0]) / 2), path };
}
const calls = CALLS.map(([a, b]) => call(CITIES[a], CITIES[b]));

export interface EarthSize {
  /** The centre and the two radii, in cells. A cell of the demo's screen is
   *  wider than it is high, so there the two radii differ. */
  x: number;
  y: number;
  rx: number;
  ry: number;
  /** The latitude that faces the viewer, in degrees. */
  tilt: number;
  /** Draws the calls: a line leaves out every `gap`th cell, and a city's
   *  light is `lamp` cells wide and high. Without it, no calls. */
  calls?: { gap: number; lamp: number };
}
/** Paints one cell in one of the 16 colours. */
export type Put = (x: number, y: number, colour: number) => void;

// Colours: 2 and 6 the sea by night and day, 4 and 12 the land, a and f the
// ice, 7 the rim that the light meets, d the calls, f a city's light.
const SAMPLES = 5;
export function earth({ x: cx, y: cy, rx, ry, tilt, calls: lines }: EarthSize) {
  const sin = Math.sin(tilt * RADIAN),
    cos = Math.cos(tilt * RADIAN);
  interface Cell {
    x: number;
    y: number;
    day: boolean;
    rim: boolean;
    polar: boolean;
    /** Row of the map and longitude from the middle, one pair per sample. */
    samples: [row: number, longitude: number][];
  }
  /** What of the ground lies at a point of the disc, u to the right, v up. */
  const ground = (u: number, v: number) => {
    const away = 1 - u * u - v * v;
    if (away < 0) return null;
    const z = Math.sqrt(away);
    return { longitude: Math.atan2(u, z * cos - v * sin) / RADIAN, latitude: Math.asin(Math.max(-1, Math.min(1, v * cos + z * sin))) / RADIAN };
  };
  const cells: Cell[] = [];
  for (let y = Math.floor(cy - ry); y < cy + ry; y++)
    for (let x = Math.floor(cx - rx); x < cx + rx; x++) {
      const samples: Cell["samples"] = [];
      for (let i = 0; i < SAMPLES; i++)
        for (let j = 0; j < SAMPLES; j++) {
          const at = ground((x + (i + 0.5) / SAMPLES - cx) / rx, (cy - y - (j + 0.5) / SAMPLES) / ry);
          if (at) samples.push([Math.min(89, Math.floor((90 - at.latitude) / 2)), at.longitude]);
        }
      if (samples.length < (SAMPLES * SAMPLES) / 2) continue;
      const u = (x + 0.5 - cx) / rx,
        v = (cy - y - 0.5) / ry,
        out = u * u + v * v;
      const light = -0.62 * u + 0.38 * v + 0.68 * Math.sqrt(Math.max(0, 1 - out));
      const latitude = ground(u, v)?.latitude ?? 0;
      cells.push({ x, y, day: light > 0.12, rim: out > 0.88 && light > 0.6, polar: latitude > 74 || latitude < -66, samples });
    }

  /** Draws the Earth with `longitude`, in degrees, facing the viewer. */
  return (longitude: number, put: Put): void => {
    for (const { x, y, day, rim, polar, samples } of cells) {
      let dry = 0;
      for (const [row, from] of samples) dry += land(row, Math.floor((wrap(longitude + from) + 180) / 2) % 180);
      if (dry * 2 < samples.length) put(x, y, day ? (rim ? 7 : 6) : 2);
      else if (polar) put(x, y, day ? 15 : 10);
      else put(x, y, day ? 12 : 4);
    }
    if (!lines) return;
    const lamps: [number, number][] = [];
    for (const { middle, path } of calls) {
      // A call starts when its middle comes near, and is over when it leaves.
      const from = wrap(middle - longitude);
      if (from < -48 || from > 52) continue;
      const head = Math.min(1, (from + 48) / 34),
        tail = Math.max(0, (from - 26) / 26);
      const way: [number, number][] = [];
      path.forEach(([east, north, height], i) => {
        const c = Math.cos(north * RADIAN),
          turned = (east - longitude) * RADIAN;
        const right = height * c * Math.sin(turned),
          up = height * (Math.sin(north * RADIAN) * cos - c * Math.cos(turned) * sin),
          near = Math.sin(north * RADIAN) * sin + c * Math.cos(turned) * cos;
        if (near <= 0 && right * right + up * up <= 1) return;
        const spot: [number, number] = [Math.floor(cx + right * rx), Math.floor(cy - up * ry)];
        const last = way.at(-1);
        if (!last || last[0] !== spot[0] || last[1] !== spot[1]) way.push(spot);
        if (near > 0 && (i === 0 || (i === path.length - 1 && head > 0.95))) lamps.push(spot);
      });
      way.forEach(([x, y], i) => {
        const t = i / Math.max(1, way.length - 1);
        if (i % lines.gap < lines.gap - 1 && t <= head && t >= tail) put(x, y, 13);
      });
    }
    for (const [x, y] of lamps)
      for (let i = 0; i < lines.lamp; i++) for (let j = 0; j < lines.lamp; j++) put(x + i, y + j, 15);
  };
}
