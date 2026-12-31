import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CtClient } from "../../src/engine/ct.ts";
import { DnsClient } from "../../src/engine/dns/client.ts";
import { CT_LIMIT, DNS_LIMIT, runReport, SITE_LIMIT } from "../../src/engine/run.ts";
import { SiteClient } from "../../src/engine/site.ts";
import type { Report } from "../../src/engine/types.ts";
import { fakeDns, readQuestion, type FakeDns, type ZoneData } from "../support/dns.ts";
import { CT, goodRoutes, goodZone } from "../support/sites.ts";
import { DAY, fakeFetch, issuance, NOW, onePage, PUBLIC, redirect, type Route } from "../support/world.ts";

async function report(data: FakeDns, routes: Record<string, Route>, options: { domain?: string; direct?: boolean } = {}) {
  const { domain = "example.com", direct = true } = options;
  const asked: string[] = [];
  const transport = fakeDns(data);
  const dns = new DnsClient(async (message, signal) => {
    const { name, type } = readQuestion(message);
    asked.push(`${name} ${type}`);
    return transport(message, signal);
  }, { limit: DNS_LIMIT });
  const fetcher = fakeFetch(routes);
  let opened = 0;
  const openSite = async () => {
    opened += 1;
    return direct ? new SiteClient({ fetcher, dns, optedOut: async () => "no", zone: "example.com", userAgent: "BreachHorizon/test", limit: SITE_LIMIT }) : "Paused.";
  };
  const result = await runReport({ domain, zone: "example.com" }, { dns, openSite, ct: new CtClient({ fetcher, apiKey: undefined, limit: CT_LIMIT }), now: NOW });
  return { result, asked, opened, sent: fetcher.sent.map(({ url }) => url) };
}
const statuses = (result: Report) => Object.fromEntries([
  ...result.findings.map(({ id, status }) => [id, status]), ...result.optional.map(({ id }) => [id, "optional"]), ...result.skipped.map(({ id }) => [id, "skipped"]),
]) as Record<string, string>;

describe("a whole report", () => {
  it("recognizes a well-kept domain", async () => {
    const { result } = await report({ zone: goodZone(), signed: ["example.com"] }, goodRoutes());
    assert.deepEqual(result.counts, { action: 0, review: 0, unknown: 0, healthy: 13 });
    assert.deepEqual(result.coverage, { completed: 14, applicable: 14 });
    assert.deepEqual(result.optional.map(({ id }) => id), ["bimi"]);
    assert.equal(result.mail, "microsoft365");
    assert.match(result.blindSpots.intro, /Microsoft 365/);
  });

  it("lists every request it made, and made no others", async () => {
    const { result, asked, sent } = await report({ zone: goodZone() }, goodRoutes());
    assert.deepEqual(result.requests.dns.map(({ name, type }) => `${name} ${type}`).sort(), asked.sort());
    const direct = sent.filter((url) => !url.startsWith(CT));
    assert.deepEqual(result.requests.direct.map(({ request }) => request).sort(), direct.map((url) => `GET ${url}`).sort());
    assert.equal(direct.length, 4);
    assert.equal(sent.length - direct.length, result.requests.services.length - 1); // the other one is the DNS resolver
    assert.ok(direct.length <= SITE_LIMIT && asked.length <= DNS_LIMIT);
  });

  it("counts certificate names without ever showing them", async () => {
    const { result } = await report({ zone: goodZone() }, goodRoutes());
    assert.equal(result.footprint.names, 3);
    assert.ok(!/hidden-project|someone-else/.test(JSON.stringify(result)));
  });

  it("only says there are no names when the logs say so", async () => {
    const footprint = async (route: Route) => (await report({ zone: goodZone() }, { ...goodRoutes(), [CT]: route })).result.footprint;
    const entry = issuance(1, ["example.com"], NOW - DAY, NOW + 80 * DAY);
    assert.equal((await footprint(Response.json([]))).names, 0);
    assert.equal((await footprint(onePage([{ ...entry, dns_names: [null] }]))).names, null);
    assert.equal((await footprint(onePage([{ ...entry, dns_names: ["someone-else.net"] }]))).names, null);
  });

  it("never turns an outage into a problem", async () => {
    const failures = Object.fromEntries(["_dmarc.example.com *", "example.com TXT", "example.com MX", "example.com A", "example.com AAAA", "example.com CAA", "example.com DS", "_mta-sts.example.com *", "default._bimi.example.com *"].map((key) => [key, "timeout" as const]));
    const { result } = await report({ zone: goodZone(), failures }, { [CT]: new Response("", { status: 503 }) });
    assert.equal(result.counts.action + result.counts.review, 0, JSON.stringify(statuses(result)));
    assert.ok(result.coverage.completed < result.coverage.applicable);
    assert.equal(result.footprint.names, null);
  });

  it("carries doubt over to everything that depends on it", async () => {
    const zone: ZoneData = { ...goodZone(), "default._bimi.example.com": { TXT: ["v=BIMI1; l=https://example.com/logo.svg"] } };
    const doubt = async (...keys: string[]) => {
      const { result, sent } = await report({ zone, failures: Object.fromEntries(keys.map((key) => [key, "servfail" as const])) }, goodRoutes());
      assert.equal(result.counts.action + result.counts.review, 0, keys.join());
      return { found: statuses(result), direct: sent.filter((url) => !url.startsWith(CT)) };
    };
    const dmarc = await doubt("_dmarc.example.com TXT");
    assert.deepEqual([dmarc.found.dmarc, dmarc.found.bimi], ["unknown", "unknown"]);
    const address = await doubt("example.com AAAA");
    assert.deepEqual([address.found.address, address.found.https], ["unknown", "unknown"]);
    assert.deepEqual(address.direct, ["https://mta-sts.example.com/.well-known/mta-sts.txt"]); // half an answer isn't enough to connect
    assert.equal((await doubt("mta-sts.example.com A")).found["mta-sts"], "unknown");
    const mail = await doubt("example.com MX");
    assert.deepEqual([mail.found["mail-servers"], mail.found["mta-sts"]], ["unknown", "unknown"]); // not "doesn't apply"
  });

  it("tells a policy file nobody can fetch from one we couldn't fetch", async () => {
    const policy = "https://mta-sts.example.com/.well-known/mta-sts.txt";
    const label = async (zone: ZoneData, route: Route) => statuses((await report({ zone }, { ...goodRoutes(), [policy]: route })).result)["mta-sts"];
    const missing = goodZone();
    delete missing["mta-sts.example.com"];
    assert.equal(await label(missing, new Response("")), "review");
    assert.equal(await label(goodZone(), new Response("", { status: 526 })), "review");
    assert.equal(await label(goodZone(), new Response("", { status: 522 })), "unknown");
    assert.equal(await label(goodZone(), redirect("https://www.example.com/")), "review"); // the standard forbids redirects
    assert.equal(await label(goodZone(), new Response("", { status: 404 })), "review");
    for (const status of [403, 429, 503]) assert.equal(await label(goodZone(), new Response("", { status })), "unknown", String(status)); // that may only be us
  });

  it("follows one redirect to security.txt within the domain", async () => {
    const file = "https://www.example.com/.well-known/security.txt";
    const moved = await report({ zone: goodZone() }, { ...goodRoutes(), [file]: redirect("/security.txt"), "https://www.example.com/security.txt": goodRoutes()[file] as Response });
    assert.equal(statuses(moved.result)["security-txt"], "healthy");
    const outside = await report({ zone: goodZone() }, { ...goodRoutes(), [file]: redirect("https://other.com/security.txt") });
    assert.equal(statuses(outside.result)["security-txt"], "unknown");
    assert.ok(!outside.sent.some((url) => url.includes("other.com")));
  });

  it("looks a mail server up under its exact name, however unusual", async () => {
    const { result } = await report({ zone: { "example.com": { NS: ["ns1.dns-host.net"], A: [PUBLIC], MX: ["10 mx+one.example.com"] }, "mx+one.example.com": { A: [PUBLIC] } } }, goodRoutes());
    assert.ok(result.findings.some(({ status, title }) => status === "healthy" && title === "Mail servers are listed and resolve"));
  });

  it("doesn't suggest p=reject to a domain that only stopped listing mail servers", async () => {
    const record = async (zone: ZoneData) => (await report({ zone }, { [CT]: Response.json([]) })).result.findings.find(({ id }) => id === "dmarc")?.record?.value ?? "";
    const base = { NS: ["ns1.dns-host.net", "ns2.dns-host.net"] };
    assert.match(await record({ "example.com": { ...base, TXT: ["v=spf1 -all"] } }), /p=none/); // no MX, but no null MX either
    assert.match(await record({ "example.com": { ...base, MX: ["0 ."], TXT: ["v=spf1 ip4:93.184.215.1 -all"] } }), /p=none/); // it still sends
    assert.match(await record({ "example.com": { ...base, MX: ["0 ."], TXT: ["v=spf1 -all"] } }), /p=reject/);
  });

  it("reads CAA the way certificate authorities do", async () => {
    const label = async (records: string[]) => {
      const zone = goodZone();
      zone["example.com"] = { ...zone["example.com"], CAA: records };
      return statuses((await report({ zone }, goodRoutes())).result).caa;
    };
    assert.equal(await label(["issue ;"]), "healthy");
    assert.equal(await label(["issuewild letsencrypt.org"]), "review");
    assert.equal(await label(["iodef mailto:a@example.com"]), "review");
    assert.equal(await label([]), "optional");
    const inherited = await report({ zone: { ...goodZone(), "example.com": { ...goodZone()["example.com"], CAA: [] }, com: { CAA: ["issue letsencrypt.org"] } } }, goodRoutes());
    assert.equal(statuses(inherited.result).caa, "healthy"); // the climb includes the top-level domain
  });

  it("tells broken DNSSEC from a resolver problem, and still runs the other checks", async () => {
    const zone = goodZone();
    const broken = Object.fromEntries(Object.keys(zone).filter((name) => name.endsWith("example.com")).map((name) => [`${name} *`, "bogus" as const]));
    const { result } = await report({ zone, failures: broken }, goodRoutes());
    assert.equal(statuses(result).dnssec, "action");
    assert.equal(statuses(result).dmarc, "healthy");
    await assert.rejects(report({ zone, failures: { "example.com *": "servfail" } }, {}), { name: "ResolverUnavailable" });
  });

  it("says when a domain doesn't exist", async () => {
    await assert.rejects(report({ zone: {} }, {}), { name: "DomainNotFound" });
    await assert.rejects(report({ zone: goodZone() }, {}, { domain: "typo.example.com" }), { name: "DomainNotFound" });
  });

  it("reads a subdomain on its own terms", async () => {
    const zone: ZoneData = { ...goodZone(), "shop.example.com": { A: [PUBLIC] }, "old.example.com": { CNAME: ["gone.dns-host.net"] } };
    const shop = statuses((await report({ zone }, { [CT]: Response.json([]) }, { domain: "shop.example.com", direct: false })).result);
    assert.deepEqual([shop.spf, shop.dmarc], ["review", "healthy"]); // DMARC is inherited, SPF isn't
    const old = await report({ zone }, { [CT]: Response.json([]) }, { domain: "old.example.com" });
    assert.equal(statuses(old.result).https, "skipped"); // its alias is broken, but the name exists
  });

  it("only asks for permission to contact a site when there's something to request", async () => {
    const quiet = await report({ zone: { "example.com": { NS: ["ns1.dns-host.net", "ns2.dns-host.net"] } } }, { [CT]: Response.json([]) });
    assert.equal(quiet.opened, 0);
    assert.equal((await report({ zone: goodZone() }, goodRoutes())).opened, 1);
  });

  it("handles a domain with no mail and no website", async () => {
    const zone: ZoneData = { "example.com": { NS: ["ns1.dns-host.net", "ns2.dns-host.net"], TXT: ["v=spf1 -all"], MX: ["0 ."] } };
    const { result, sent } = await report({ zone }, { [CT]: Response.json([]) });
    const found = statuses(result);
    assert.deepEqual([found.spf, found.dmarc, found["mail-servers"], found["mta-sts"], found.bimi, found.https, found.hsts], ["healthy", "action", "healthy", "skipped", "skipped", "skipped", "skipped"]);
    assert.equal(result.findings.find(({ id }) => id === "dmarc")?.record?.value, "v=DMARC1; p=reject;");
    assert.ok(sent.every((url) => url.startsWith(CT)));
  });

  it("uses www when the bare domain has no address", async () => {
    const zone = goodZone();
    delete zone["example.com"]?.A;
    zone["www.example.com"] = { A: [PUBLIC] };
    const { result, sent } = await report({ zone }, goodRoutes());
    assert.equal(statuses(result).https, "healthy");
    assert.ok(!sent.includes("https://example.com/"));
  });

  it("sends nothing to a site whose DNS points inside a private network", async () => {
    const zone = goodZone();
    zone["example.com"] = { ...zone["example.com"], A: ["10.0.0.5"] };
    zone["mta-sts.example.com"] = { A: ["127.0.0.1"] };
    const { result, sent } = await report({ zone }, goodRoutes());
    assert.equal(statuses(result).address, "review");
    assert.equal(statuses(result).https, "unknown");
    assert.ok(sent.every((url) => url.startsWith(CT)));
    assert.equal(result.requests.direct.length, 0);
  });

  it("refuses a redirect into a private network", async () => {
    const zone = { ...goodZone(), "intranet.example.com": { A: ["192.168.1.10"] } };
    const { sent } = await report({ zone }, { ...goodRoutes(), "https://example.com/": redirect("https://intranet.example.com/admin") });
    assert.ok(!sent.some((url) => url.includes("intranet")));
  });

  it("judges a redirect that leads nowhere by the response that sent it", async () => {
    const answer = redirect("https://gone.example.com/");
    answer.headers.set("strict-transport-security", "max-age=31536000");
    const { result, sent } = await report({ zone: goodZone() }, { ...goodRoutes(), "https://example.com/": answer, "https://example.com/.well-known/security.txt": new Response("", { status: 404 }) });
    const found = statuses(result);
    assert.deepEqual([found.https, found.hsts, found["browser-protections"], found["security-txt"]], ["action", "healthy", "unknown", "optional"]);
    assert.ok(!sent.some((url) => url.includes("gone.example.com")));
  });

  it("shows a manageable amount of evidence, however many records there are", async () => {
    const zone = goodZone();
    zone["example.com"] = { ...zone["example.com"], MX: Array.from({ length: 300 }, (_, i) => `${i} mx${i}.example.com`) };
    const { result } = await report({ zone }, goodRoutes());
    const evidence = result.findings.find(({ id }) => id === "mail-servers")?.evidence ?? [];
    assert.deepEqual([evidence.length, evidence.at(-1)], [21, { label: "Not listed", value: "280 more" }]);
  });

  it("sends no direct requests when they're switched off", async () => {
    const { result, sent } = await report({ zone: goodZone() }, goodRoutes(), { direct: false });
    assert.ok(sent.every((url) => url.startsWith(CT)));
    for (const id of ["https", "hsts", "browser-protections", "security-txt", "mta-sts"]) assert.equal(statuses(result)[id], "unknown", id);
    assert.equal(statuses(result).dmarc, "healthy");
  });

  it("stays within its limits on a domain built to use them up", async () => {
    const zone: ZoneData = {
      "example.com": {
        NS: ["ns1.dns-host.net"], A: [PUBLIC], MX: Array.from({ length: 12 }, (_, i) => `${i} mx${i}.example.com`),
        TXT: [`v=spf1 ${Array.from({ length: 30 }, (_, i) => `include:s${i}.example.com`).join(" ")} -all`],
      },
      "_mta-sts.example.com": { TXT: ["v=STSv1; id=1"] },
      ...Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`s${i}.example.com`, { TXT: ["v=spf1 -all"] }])),
    };
    const loop = redirect("https://example.com/");
    const routes = { "https://example.com/": loop, "https://example.com/.well-known/security.txt": loop, "https://mta-sts.example.com/.well-known/mta-sts.txt": loop, [CT]: new Response("", { status: 503 }) };
    const { asked, sent } = await report({ zone, failures: { "example.com DS": "timeout", "_dmarc.example.com TXT": "timeout" } }, routes);
    assert.ok(asked.length <= DNS_LIMIT, `${asked.length} lookups`);
    assert.ok(sent.filter((url) => !url.startsWith(CT)).length <= SITE_LIMIT, `${sent.length} requests`);
    assert.ok(DNS_LIMIT + CT_LIMIT + SITE_LIMIT + 1 <= 48, "a free Worker gets 50, and the bot check needs one");
  });

  it("gives every finding what a ticket needs", async () => {
    const { result } = await report({ zone: { "example.com": { NS: ["ns1.dns-host.net"], A: [PUBLIC], MX: ["10 mail.example.com"] }, "mail.example.com": { A: [PUBLIC] } } }, { "https://example.com/": new Response("<p>", { headers: { "content-type": "text/html" } }), "https://example.com/.well-known/security.txt": new Response("", { status: 404 }), [CT]: Response.json([]) });
    assert.ok(result.counts.action + result.counts.review >= 4);
    for (const finding of result.findings) {
      assert.ok(finding.title && finding.observed && finding.limits, finding.id);
      if (finding.status === "action" || finding.status === "review") assert.ok(finding.fix?.length && finding.why && finding.owner && finding.verify, finding.id);
    }
    const order = ["action", "review", "unknown", "healthy"];
    const ranks = result.findings.map(({ status }) => order.indexOf(status));
    assert.deepEqual(ranks, [...ranks].sort());
  });
});
