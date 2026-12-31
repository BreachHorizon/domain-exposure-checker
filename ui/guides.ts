import type { Reference, Report, Status } from "../src/engine/types.ts";

/** The ID of a check or blind spot, to a page that explains it. scripts/build.ts fills this in from the file named in GUIDES. */
type Guides = Record<string, Reference>;
declare const SITE_GUIDES: Guides | undefined;
const SITE: Guides = typeof SITE_GUIDES === "undefined" ? {} : SITE_GUIDES;

/** Puts the site's own page first under "Read more", on the page and in the copied text. A healthy result doesn't need one. */
export function withGuide<T extends { id: string; status?: Status; references?: Reference[] }>(item: T, guides: Guides = SITE): T {
  const guide = guides[item.id.split(":")[0] ?? ""];
  return guide && item.status !== "healthy" ? { ...item, references: [guide, ...(item.references ?? [])] } : item;
}

export function withGuides(report: Report, guides: Guides = SITE): Report {
  const add = <T extends { id: string; references?: Reference[] }>(items: T[]): T[] => items.map((item) => withGuide(item, guides));
  return { ...report, findings: add(report.findings), optional: add(report.optional), blindSpots: { ...report.blindSpots, items: add(report.blindSpots.items) } };
}
