import { asCode, plural, type Finding, type Report, type Status } from "../src/engine/types.ts";

/** Wording shared by the page and the copied text. No page code in here, so tests can use it directly. */

export const LABELS: Record<Status, string> = {
  action: "Action recommended",
  review: "Review",
  unknown: "Insufficient evidence",
  healthy: "Healthy",
};
export const STATUSES = Object.keys(LABELS) as Status[];

export function headline({ counts }: Pick<Report, "counts">): string {
  const { action, review, unknown } = counts;
  if (action > 0) return `Start with the ${action === 1 ? "item" : `${action} items`} marked "${LABELS.action}".${review > 0 ? ` Then look at the ${review === 1 ? "one" : review} to review.` : ""}`;
  if (review > 0) return `Nothing urgent. ${plural(review, "item")} ${review === 1 ? "is" : "are"} worth a look.`;
  if (unknown > 0) return `We found no problems, but ${plural(unknown, "check")} couldn't be completed.`;
  return "We found no problems in what's publicly visible.";
}

export function coverage({ coverage: { completed, applicable } }: Pick<Report, "coverage">): string {
  return completed === applicable
    ? `All ${applicable} checks that apply to this domain were completed.`
    : `${completed} of the ${applicable} checks that apply to this domain were completed.`;
}

/** Optional extras have no label. Without this, the numbers next to the labels don't add up to the number of checks. */
export function uncounted({ findings, optional }: Pick<Report, "findings" | "optional">): string {
  if (optional.length === 0) return "";
  const others = optional.length === 1 ? "The other one is an optional extra" : `The other ${optional.length} are optional extras`;
  return `The labels above cover ${plural(findings.length, "check")}. ${others}, listed further down.`;
}

export const nameCount = ({ footprint: { names } }: Pick<Report, "footprint">): string =>
  names === null ? "not counted" : names === 0 ? "none found" : `at least ${names}`;

/** Evidence comes from the checked domain, so it's kept on one line inside code marks when pasted elsewhere. */
const quoted = (value: string) => asCode(value.replace(/\s+/g, " "));

export function findingText(item: Finding, domain: string): string {
  const { title, status, observed, why, fix, record, caution, verify, owner, limits, evidence, references } = item;
  return [
    `${title} (${domain})`,
    `Status: ${LABELS[status]}`,
    "",
    `What we saw: ${observed}`,
    why && `Why it matters: ${why}`,
    ...(fix ? ["", "How to fix it:", ...fix.map((step, index) => `${index + 1}. ${step}`)] : []),
    ...(record ? ["", "Record to publish:", `- Name: ${quoted(record.name)}`, `- Type: ${record.type}`, `- Value: ${quoted(record.value)}`] : []),
    caution && `\nWatch out: ${caution}`,
    ...(evidence.length > 0 ? ["", "Evidence:", ...evidence.map(({ label, value }) => `- ${label}: ${quoted(value)}`)] : []),
    "",
    verify && `How to check it afterwards: ${verify}`,
    owner && `Who usually does this: ${owner}`,
    `What this doesn't show: ${limits}`,
    ...(references ?? []).map(({ label, url }) => `Read more: ${label}, ${url}`),
  ].filter((line) => typeof line === "string").join("\n");
}

/** Everything that needs someone's attention, ready to paste into an email or a ticket. */
export function reportText(report: Report): string {
  const open = report.findings.filter(({ status }) => status === "action" || status === "review");
  const unknown = report.findings.filter(({ status }) => status === "unknown");
  return [
    `Breach Horizon report for ${report.domain}`,
    `Checked ${report.checkedAt.slice(0, 16).replace("T", " ")} UTC with rules ${report.rules}`,
    "",
    headline(report),
    coverage(report),
    ...open.flatMap((item) => ["", "---", "", findingText(item, report.domain)]),
    ...(unknown.length > 0 ? ["", "---", "", "Not enough evidence:", ...unknown.map(({ title, observed }) => `- ${title}. ${observed}`)] : []),
    "", "---", "",
    `Names in public certificates: ${nameCount(report)}. ${report.footprint.detail}`,
    "",
    "What this can't see:", report.blindSpots.intro,
    ...report.blindSpots.items.map(({ title, detail }) => `- ${title}. ${detail}`),
    "",
    "This is an automated reading of public signals at one moment. It isn't a security audit.",
  ].join("\n");
}
