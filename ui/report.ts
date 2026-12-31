import type { Finding, Report, RequestLog, Status } from "../src/engine/types.ts";
import { copyButton, el, icon, link, prose, recordBlock } from "./dom.ts";
import { coverage, findingText, headline, LABELS, nameCount, reportText, STATUSES, uncounted } from "./text.ts";

const part = (title: string, ...body: (Node | string | null | false)[]) => el("div", { class: "part" }, el("h4", {}, title), ...body);

export function findingTicket(item: Finding, domain: string, open: boolean): HTMLElement {
  const { status, title, observed, why, fix, record, caution, evidence, owner, verify, limits, references } = item;
  const copied = findingText(item, domain);
  return el("details", { class: "ticket", open },
    el("summary", {}, icon(status), el("h3", { class: "title" }, el("span", { class: "hidden" }, `${LABELS[status]}: `), title), el("span", { class: "observed" }, ...prose(observed))),
    el("div", { class: "body" },
      el("div", { class: "work" },
        why && part("Why it matters", el("p", {}, why)),
        fix && part("How to fix it", fix.length === 1 ? el("p", {}, ...prose(fix[0] ?? "")) : el("ol", {}, ...fix.map((step) => el("li", {}, ...prose(step))))),
        record && part("Record to publish", recordBlock(record)),
        caution && part("Watch out", el("p", {}, caution)),
        verify && (fix || status === "unknown") ? part("How to check it afterwards", el("p", {}, verify)) : null,
      ),
      el("div", { class: "facts" },
        evidence.length > 0 && part("Evidence", el("dl", {}, ...evidence.map(({ label, value }) => el("div", {}, el("dt", {}, label), el("dd", {}, el("code", {}, value)))))),
        part("What this doesn't show", el("p", {}, limits)),
        fix && owner ? part("Who usually does this", el("p", {}, owner)) : null,
        references?.length ? part("Read more", ...references.map(({ label, url }) => el("p", {}, link(label, url)))) : null,
        fix && copyButton("Copy as a ticket", () => copied),
      ),
    ),
  );
}

function group(report: Report, status: Status): HTMLElement | null {
  const items = report.findings.filter((item) => item.status === status);
  if (items.length === 0) return null;
  return el("section", { class: "group", "data-status": status, id: `group-${status}` },
    el("h2", {}, LABELS[status], el("span", { class: "count" }, String(items.length))),
    ...items.map((item) => findingTicket(item, report.domain, status === "action")),
  );
}

/** In the report, this is a section of its own. In an owner check, it belongs to that check. */
export function requestList(requests: RequestLog, inCheck = false): HTMLElement {
  const table = (headings: string[], rows: string[][]) =>
    el("div", { class: "table" }, el("table", {},
      el("thead", {}, el("tr", {}, ...headings.map((heading) => el("th", { scope: "col" }, heading)))),
      el("tbody", {}, ...rows.map((row) => el("tr", {}, ...row.map((cell) => el("td", {}, cell))))),
    ));
  const total = requests.dns.length + requests.direct.length + requests.services.filter(({ service }) => !service.startsWith("Cloudflare DNS")).length;
  const label = `${inCheck ? "Requests for this check" : "Every request we made"} (${total})`, heading = inCheck ? "h4" : "h3";
  return el("details", { class: "requests" },
    el("summary", {}, inCheck ? label : el("h2", {}, label)),
    el(heading, {}, "To the website itself"),
    requests.direct.length === 0 ? el("p", {}, "None.") : table(["Request", "Result"], requests.direct.map(({ request, outcome }) => [request, outcome])),
    el(heading, {}, "To other services"),
    table(["Service", "What for", "Result"], requests.services.map(({ service, purpose, outcome }) => [service, purpose, outcome])),
    el(heading, {}, "DNS lookups"),
    table(["Name", "Type", "Result"], requests.dns.map(({ name, type, outcome }) => [name, type, outcome])),
  );
}

export interface ReportOptions {
  sample: boolean;
  again: () => void;
  /** Sits under the blind spots. */
  owner: HTMLElement | null;
}

/** What we saw goes above the horizon. What nobody can see from outside goes below it. */
export function renderReport(report: Report, { sample, again, owner }: ReportOptions): HTMLElement[] {
  const heading = el("h1", { tabindex: "-1" }, report.domain);
  const checked = new Date(report.checkedAt).toLocaleString(undefined, { dateStyle: "long", timeStyle: "short" });
  const above = el("div", { class: "sky findings" },
    sample && el("p", { class: "notice" }, "This is a sample. The company and its records are made up, but the report comes from the same checks yours would."),
    heading,
    el("p", { class: "lede" }, headline(report)),
    el("ul", { class: "tally" }, ...STATUSES.filter((status) => report.counts[status] > 0).map((status) =>
      el("li", {}, el("a", { href: `#group-${status}` }, icon(status), el("strong", {}, String(report.counts[status])), LABELS[status])))),
    el("p", { class: "coverage" }, [coverage(report), uncounted(report), `Checked ${checked}.`].filter(Boolean).join(" ")),
    el("div", { class: "tools" },
      copyButton("Copy for your IT provider", () => reportText(report)),
      el("button", { type: "button", click: () => window.print() }, "Print or save as PDF"),
      el("button", { type: "button", click: again }, sample ? "Check your own domain" : "Check another domain"),
    ),
    !sample && el("p", { class: "fine" }, "We don't keep this report. Copy or print it before you leave the page."),
    ...STATUSES.map((status) => group(report, status)),
    el("section", { class: "group" },
      el("h2", {}, "Names in public certificates", el("span", { class: "count" }, nameCount(report))),
      el("p", {}, report.footprint.detail)),
    report.optional.length > 0 && el("section", { class: "group" },
      el("h2", {}, "Optional extras", el("span", { class: "count" }, String(report.optional.length))),
      el("p", {}, "Worth having if someone can look after them. Not having them isn't a problem."),
      el("dl", { class: "extras" }, ...report.optional.map(({ title, summary, references }) =>
        el("div", {}, el("dt", {}, title), el("dd", {}, summary, " ", ...(references ?? []).map(({ label, url }) => link(label, url)))))),
    ),
    report.skipped.length > 0 && el("section", { class: "group" },
      el("h2", {}, "Doesn't apply"),
      el("dl", { class: "extras" }, ...report.skipped.map(({ title, reason }) => el("div", {}, el("dt", {}, title), el("dd", {}, reason)))),
    ),
    requestList(report.requests),
  );
  const below = el("div", { class: "sea" },
    el("section", { "aria-labelledby": "blind" },
      el("h2", { id: "blind" }, "What this can't see"),
      el("p", {}, report.blindSpots.intro),
      el("ol", { class: "blind" }, ...report.blindSpots.items.map(({ title, detail, references }) =>
        el("li", {}, el("h3", {}, title), el("p", {}, detail), ...(references ?? []).map(({ label, url }) => el("p", {}, link(label, url)))))),
    ),
    owner,
  );
  return [above, el("div", { class: "horizon" }), below];
}
