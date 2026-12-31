import type { Reference, Report } from "../src/engine/types.ts";

/** Check ID to a page that explains it. scripts/build.ts fills this in from the file named in GUIDES. */
declare const SITE_GUIDES: Record<string, Reference> | undefined;
const SITE = typeof SITE_GUIDES === "undefined" ? {} : SITE_GUIDES;

/** Puts the site's own page first under "Read more", on the page and in the copied text. A healthy result doesn't need one. */
export function withGuides(report: Report, guides: Record<string, Reference> = SITE): Report {
  const add = <T extends { id: string; references?: Reference[] }>(item: T): T => {
    const guide = guides[item.id];
    return guide ? { ...item, references: [guide, ...(item.references ?? [])] } : item;
  };
  return { ...report, findings: report.findings.map((item) => (item.status === "healthy" ? item : add(item))), optional: report.optional.map(add) };
}
