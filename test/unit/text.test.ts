import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sampleReport } from "../../scripts/sample.ts";
import type { Finding, Report } from "../../src/engine/types.ts";
import { coverage, findingText, headline, nameCount, reportText } from "../../ui/text.ts";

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
    assert.ok(findingText(item, "example.com").includes("- TXT: `a'b # Heading [link](https://evil.test)`"));
  });

  it("keeps record text in a sentence from becoming a link, an image or markup", () => {
    const item: Finding = {
      id: "x", area: "dns", status: "unknown", title: "Title", evidence: [], limits: "Limits.",
      observed: 'It says "![x](https://evil.test/a.png) [y][z] <img src=x> <U+000A>".', fix: ["Tell whoever runs [x](https://evil.test)."],
    };
    const text = findingText(item, "example.com");
    assert.ok(text.includes('It says "![x] (https://evil.test/a.png) [y] [z] < img src=x> <U+000A>".'), text);
    assert.ok(text.includes("1. Tell whoever runs [x] (https://evil.test)."), text);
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
