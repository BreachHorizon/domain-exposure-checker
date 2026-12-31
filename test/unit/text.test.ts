import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sampleReport } from "../../scripts/sample.ts";
import type { Finding, Report } from "../../src/engine/types.ts";
import { blindSpots } from "../../src/engine/blindspots.ts";
import { withGuide, withGuides } from "../../ui/guides.ts";
import { coverage, findingText, headline, nameCount, reportText, uncounted } from "../../ui/text.ts";

const counts = (action: number, review: number, unknown: number): Pick<Report, "counts"> => ({ counts: { action, review, unknown, healthy: 5 } });

describe("the words around a report", () => {
  it("leads with what matters most, and never says a domain is safe", () => {
    assert.match(headline(counts(1, 0, 0)), /^Start with the item marked "Action recommended"\.$/);
    assert.match(headline(counts(3, 1, 2)), /^Start with the 3 items marked .* Then look at the one to review\.$/);
    assert.match(headline(counts(0, 1, 0)), /1 item is worth a look/);
    assert.match(headline(counts(0, 0, 2)), /no problems, but 2 checks couldn't be completed/);
    assert.doesNotMatch(headline(counts(0, 0, 0)), /safe|secure/);
  });

  it("is open about checks that weren't completed", () => {
    assert.match(coverage({ coverage: { completed: 14, applicable: 14 } }), /^All 14 checks/);
    assert.match(coverage({ coverage: { completed: 9, applicable: 14 } }), /^9 of the 14 checks/);
  });

  it("accounts for every check in the count", async () => {
    const { findings, optional, coverage: { applicable } } = await sampleReport();
    assert.equal(findings.length + optional.length, applicable);
    assert.equal(uncounted({ findings, optional }), `The labels above cover ${findings.length} checks. The other ${optional.length} are optional extras, listed further down.`);
    assert.match(uncounted({ findings, optional: optional.slice(0, 1) }), /The other one is an optional extra, listed/);
    assert.equal(uncounted({ findings, optional: [] }), "");
  });

  it("only ever calls the number of names a minimum", () => {
    const say = (names: number | null) => nameCount({ footprint: { names, detail: "" } });
    assert.deepEqual([say(12), say(0), say(null)], ["at least 12", "none found", "not counted"]);
  });
});

describe("copied text", () => {
  it("holds everything a ticket needs", async () => {
    const report = await sampleReport();
    const text = reportText(report);
    for (const { status, title } of report.findings) assert.equal(text.includes(title), status !== "healthy", title);
    for (const { title } of report.blindSpots.items) assert.ok(text.includes(title), title);
    assert.match(text, /How to fix it:\n1\. /);
    assert.match(text, /Names in public certificates: at least 8\./);
    assert.match(text, /isn't a security audit/);
  });

  it("keeps text from the checked domain on one line, inside code marks", () => {
    const item: Finding = {
      id: "x", area: "dns", status: "review", title: "Title", observed: "Seen.", limits: "Limits.",
      evidence: [{ label: "TXT", value: "a`b\n# Heading\n[link](https://evil.test)" }],
    };
    assert.ok(findingText(item, "example.com").includes("- TXT: `a<U+0060>b # Heading [link](https://evil.test)`"));
  });

});

describe("pages that explain a finding", () => {
  it("come first under Read more, and only where something is left to do", async () => {
    const report = await sampleReport();
    const guide = { label: "Our guide", url: "https://site.example/guide" };
    const guided = withGuides(report, Object.fromEntries([...report.findings, ...report.optional, ...report.blindSpots.items].map(({ id }) => [id, guide])));
    for (const item of guided.findings) {
      assert.equal(item.references?.[0] === guide, item.status !== "healthy", item.id);
      assert.equal(findingText(item, report.domain).includes("Read more: Our guide, https://site.example/guide"), item.status !== "healthy", item.id);
    }
    for (const [index, item] of guided.optional.entries()) assert.deepEqual(item.references, [guide, ...(report.optional[index]?.references ?? [])]);
    for (const [index, item] of guided.blindSpots.items.entries()) assert.deepEqual(item.references, [guide, ...(report.blindSpots.items[index]?.references ?? [])]);
    assert.deepEqual(withGuides(report), report, "there are none unless the build adds them");
  });

  it("work for findings that carry the name they're about", () => {
    const guide = { label: "Our guide", url: "https://site.example/guide" };
    const item: Pick<Finding, "id" | "status" | "references"> = { id: "dangling:old.example.com", status: "action" };
    assert.deepEqual(withGuide(item, { dangling: guide }).references, [guide]);
  });

  it("have an ID of their own for each blind spot", async () => {
    const { findings, optional, skipped } = await sampleReport();
    for (const mail of ["microsoft365", "google"] as const) {
      const ids = blindSpots(mail).items.map(({ id }) => id);
      assert.equal(new Set([...ids, ...[...findings, ...optional, ...skipped].map(({ id }) => id)]).size, ids.length + findings.length + optional.length + skipped.length);
    }
  });
});

describe("the sample report", () => {
  it("shows every label, and only uses made-up names and reserved addresses", async () => {
    const report = await sampleReport();
    for (const status of ["action", "review", "unknown", "healthy"] as const) assert.ok(report.counts[status] > 0, status);
    const text = JSON.stringify(report.requests) + JSON.stringify(report.findings.map(({ evidence }) => evidence));
    const addresses = text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [];
    assert.ok(addresses.every((address) => address === "203.0.113.10" || address === "1.1.1.1"), addresses.join());
    for (const { name } of report.requests.dns) assert.match(name, /(?:^|\.)example$|\.outlook\.com$/);
  });
});
