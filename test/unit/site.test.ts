import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { checkCertificate, checkHeaders, checkHsts, checkHttps, checkSecurityTxt, hstsAge, includesFresh, longestLasting, renewalWindow, type FileFetch, type WebState } from "../../src/engine/checks/web.ts";
import { covers, CtClient } from "../../src/engine/ct.ts";
import { fetchHomepage, SiteClient } from "../../src/engine/site.ts";
import type { ZoneData } from "../support/dns.ts";
import { client, DAY, fakeFetch, found, html, issuance, NOW, PUBLIC, redirect, statusOf, type Route } from "../support/world.ts";

const ZONE: ZoneData = {
  "example.com": { A: [PUBLIC] }, "www.example.com": { A: [PUBLIC] }, "a.example.com": { A: [PUBLIC] },
  "internal.example.com": { A: ["10.0.0.5"] }, "mixed.example.com": { A: [PUBLIC, "169.254.169.254"] }, "local6.example.com": { AAAA: ["fc00::1"] },
};
function visit(routes: Record<string, Route>, limit = 5, optOuts: string[] = []) {
  const fetcher = fakeFetch(routes);
  const optedOut = async (host: string) => (optOuts.includes(host) ? "yes" : "no");
  const site = new SiteClient({ fetcher, dns: client(ZONE), optedOut, userAgent: "BreachHorizon/test", zone: "example.com", limit });
  return { fetcher, site };
}

describe("requests to the site being checked", () => {
  it("sends one plain GET that says who it is and carries nothing else", async () => {
    const { fetcher, site } = visit({ "https://example.com/": html() });
    await site.get(new URL("https://user:secret@example.com/#part"), "text/html");
    assert.equal(fetcher.sent.length, 1);
    const [{ url, init }] = fetcher.sent as [{ url: string; init: RequestInit }];
    assert.equal(url, "https://example.com/");
    assert.equal(init.method, "GET");
    assert.equal(init.redirect, "manual");
    assert.deepEqual(init.headers, { "user-agent": "BreachHorizon/test", accept: "text/html" });
    assert.equal(init.body, undefined);
  });

  it("refuses anything outside the rules without sending it", async () => {
    const { fetcher, site } = visit({});
    const refused = [
      "http://example.com/", "https://example.com:8443/", "https://other.com/", "https://notexample.com/", "https://example.com.evil.test/",
      "https://internal.example.com/", "https://mixed.example.com/", "https://local6.example.com/", "https://missing.example.com/",
      "https://127.0.0.1/", "https://[::1]/", "https://2130706433/", "ftp://example.com/",
    ];
    for (const url of refused) assert.equal((await site.get(new URL(url), "*/*")).kind, "refused", url);
    assert.equal(fetcher.sent.length, 0);
    assert.equal(site.log.length, 0);
  });

  it("stops at the request limit", async () => {
    const { fetcher, site } = visit({ "https://example.com/": () => html() }, 2);
    for (let i = 0; i < 2; i += 1) assert.equal((await site.get(new URL("https://example.com/"), "*/*")).kind, "response");
    assert.equal((await site.get(new URL("https://example.com/"), "*/*")).kind, "refused");
    assert.equal(fetcher.sent.length, 2);
  });

  it("stops at the limit even when several requests are waiting for DNS", async () => {
    const { fetcher, site } = visit({ "https://example.com/": html(), "https://www.example.com/": html(), "https://a.example.com/": html() }, 2);
    const results = await Promise.all(["example.com", "www.example.com", "a.example.com"].map((host) => site.get(new URL(`https://${host}/`), "*/*")));
    assert.deepEqual(results.map(({ kind }) => kind).sort(), ["refused", "response", "response"]);
    assert.equal(fetcher.sent.length, 2);
  });

  it("leaves a name alone when it has opted out, even when a redirect leads there", async () => {
    const { fetcher, site } = visit({ "https://example.com/": redirect("https://www.example.com/") }, 5, ["www.example.com"]);
    const homepage = await fetchHomepage(site, "example.com", "example.com");
    assert.equal(homepage.kind, "not-followed");
    assert.match(found(checkHttps({ kind: "requested", homepage })).observed, /example\.com redirects to www\.example\.com\. We didn't follow because www\.example\.com has opted out/);
    assert.deepEqual(fetcher.sent.map(({ url }) => url), ["https://example.com/"]);
  });

  it("follows two redirects at most, and only within the domain", async () => {
    const { fetcher, site } = visit({
      "https://example.com/": redirect("https://www.example.com/"), "https://www.example.com/": redirect("/en"), "https://www.example.com/en": redirect("/en/home"),
    });
    const page = await fetchHomepage(site, "example.com", "example.com");
    assert.deepEqual([page.kind, fetcher.sent.length], ["not-followed", 3]);
    assert.match(found(checkHttps({ kind: "requested", homepage: page })).observed, /we stop after 2 redirects/);
    const loop = visit({ "https://example.com/": redirect("/") });
    assert.equal((await fetchHomepage(loop.site, "example.com", "example.com")).kind, "not-followed"); // it may only loop without cookies
    assert.equal(loop.fetcher.sent.length, 3);
  });

  it("lists the full address it requested, and shortens very long ones", async () => {
    const long = `https://example.com/?q=${"x".repeat(400)}`;
    const { site } = visit({ "https://example.com/": redirect("/?lang=en"), "https://example.com/?lang=en": html(), [long]: html() });
    await fetchHomepage(site, "example.com", "example.com");
    await site.get(new URL(long), "*/*");
    assert.deepEqual(site.log.slice(0, 2).map(({ request }) => request), ["GET https://example.com/", "GET https://example.com/?lang=en"]);
    assert.ok((site.log[2]?.request.length ?? 0) < 220);
  });

  it("refuses when only half of the address lookup worked", async () => {
    const fetcher = fakeFetch({ "https://example.com/": html() });
    const dns = client({ zone: { "example.com": { A: [PUBLIC] } }, failures: { "example.com AAAA": "servfail" } });
    const site = new SiteClient({ fetcher, dns, optedOut: async () => "no", userAgent: "BreachHorizon/test", zone: "example.com", limit: 5 });
    assert.deepEqual(await site.get(new URL("https://example.com/"), "*/*"), { kind: "refused", reason: "its address couldn't be looked up", certain: false });
    assert.equal(fetcher.sent.length, 0);
  });

  it("only calls a redirect broken when nobody can follow it", async () => {
    const kind = async (zone: ZoneData, failures: Record<string, "timeout"> = {}) => {
      const fetcher = fakeFetch({ "https://example.com/": redirect("https://x.example.com/") });
      const dns = client({ zone: { "example.com": { A: [PUBLIC] }, ...zone }, failures });
      return (await fetchHomepage(new SiteClient({ fetcher, dns, optedOut: async () => "no", userAgent: "test", zone: "example.com", limit: 5 }), "example.com", "example.com")).kind;
    };
    assert.equal(await kind({ "x.example.com": { A: ["10.0.0.1"] } }), "dead-end");
    assert.equal(await kind({}), "dead-end");
    assert.equal(await kind({ "x.example.com": { A: ["10.0.0.1"] } }, { "x.example.com AAAA": "timeout" }), "not-followed");
    assert.equal(await kind({ "x.example.com": { A: ["10.0.0.1", PUBLIC] } }), "not-followed");
  });

  it("reports redirects to other sites, plain HTTP and private hosts without following them", async () => {
    const outcomes: [string, string][] = [["https://other.com/", "elsewhere"], ["http://www.example.com/", "insecure"], ["http://other.com/", "insecure"], ["https://internal.example.com/", "dead-end"], ["https://missing.example.com/", "dead-end"], ["https://169.254.169.254/", "elsewhere"], ["https://example.com:8443/", "not-followed"], ["javascript:alert(1)", "not-followed"], ["https://[", "not-followed"], ["https://mixed.example.com/", "not-followed"]];
    for (const [location, kind] of outcomes) {
      const { fetcher, site } = visit({ "https://example.com/": redirect(location) });
      assert.equal((await fetchHomepage(site, "example.com", "example.com")).kind, kind, location);
      assert.equal(fetcher.sent.length, 1, location);
    }
  });

  it("names the redirect's target exactly, and only follows normal host names", async () => {
    const say = async (location: string) => {
      const { fetcher, site } = visit({ "https://example.com/": redirect(location) });
      const { status, observed } = found(checkHttps({ kind: "requested", homepage: await fetchHomepage(site, "example.com", "example.com") }));
      assert.equal(fetcher.sent.length, 1, location);
      return `${status}: ${observed}`;
    };
    assert.match(await say("https://other.test:8443/"), /^healthy: .* It redirects to other\.test:8443, which we didn't follow\.$/);
    assert.match(await say("https://[2606:4700::1111]/"), /redirects to \[2606:4700::1111\], which/);
    assert.match(await say("https://www.example.com./"), /^unknown: example\.com redirects to www\.example\.com\. We didn't follow because that isn't a normal host name\.$/);
    assert.match(await say("https://example.com:8443/"), /^unknown: example\.com redirects to example\.com:8443\. We didn't follow because we only request HTTPS on its normal port\.$/);
    assert.match(await say("https://**a`b**.example.com/"), /^unknown: example\.com redirects to \\042\\042a\\096b\\042\\042\.example\.com\. We didn't follow because that isn't a normal host name\.$/);
  });

  it("turns Cloudflare's edge errors into certificate and connection results", async () => {
    const kinds: [number, string | null][] = [[526, "certificate"], [525, "handshake"], [522, null], [530, null]];
    for (const [status, tls] of kinds) {
      const { site } = visit({ "https://example.com/": new Response("error", { status }) });
      const result = await site.get(new URL("https://example.com/"), "*/*");
      assert.equal(result.kind === "failed" ? result.tls : "answered", tls, String(status));
    }
  });
});

const page = (headers: Record<string, string>, status = 200): WebState => ({ kind: "requested", homepage: { kind: "page", host: "example.com", status, headers: html(headers, status).headers } });

describe("website checks", () => {
  it("labels what the homepage request showed", () => {
    const headers = new Headers();
    const homepages: [WebState, string][] = [
      [page({}), "healthy"], [page({}, 503), "healthy"],
      [{ kind: "requested", homepage: { kind: "elsewhere", host: "example.com", to: "other.com", headers } }, "healthy"],
      [{ kind: "requested", homepage: { kind: "insecure", host: "example.com", to: "example.com", headers } }, "action"],
      [{ kind: "requested", homepage: { kind: "failed", host: "example.com", reason: "the certificate couldn't be verified", tls: "certificate" } }, "action"],
      [{ kind: "requested", homepage: { kind: "failed", host: "example.com", reason: "the connection timed out", tls: null } }, "unknown"],
      [{ kind: "requested", homepage: { kind: "not-sent", reason: "it points to a private address" } }, "unknown"],
      [{ kind: "requested", homepage: { kind: "dead-end", host: "example.com", to: "gone.example.com", reason: "it has no address", headers } }, "action"],
      [{ kind: "requested", homepage: { kind: "not-followed", host: "example.com", to: "www.example.com", reason: "its address couldn't be looked up", headers } }, "unknown"],
      [{ kind: "withheld", reason: "paused" }, "unknown"], [{ kind: "none" }, "skipped"],
    ];
    for (const [web, expected] of homepages) assert.equal(statusOf(checkHttps(web)), expected, JSON.stringify(web));
  });

  it("reads HSTS", () => {
    assert.equal(statusOf(checkHsts(page({ "strict-transport-security": "max-age=31536000; includeSubDomains" }))), "healthy");
    assert.equal(statusOf(checkHsts(page({ "strict-transport-security": "max-age=300" }))), "review");
    assert.equal(statusOf(checkHsts(page({ "strict-transport-security": "max-age=0" }))), "review");
    assert.equal(statusOf(checkHsts(page({}))), "review");
    assert.match(found(checkHsts(page({ "strict-transport-security": "max-age=300" }))).observed, /less than a day/);
  });

  it("ignores an HSTS header that browsers would ignore", () => {
    const cases: [string, number | null][] = [
      ["max-age=31536000", 31_536_000], [`max-age="86400" ; includeSubDomains`, 86_400], ["includeSubDomains; MAX-AGE = 10;", 10], ["max-age=60, max-age=31536000", 60],
      ["max-age", null], ["max-age=abc", null], ["max-age=-1", null], ["max-age=1; max-age=2", null], ["includeSubDomains", null], ["x-max-age=5", null], ["", null],
    ];
    for (const [header, age] of cases) assert.equal(hstsAge(header), age, header);
    assert.match(found(checkHsts(page({ "strict-transport-security": "max-age=x" }))).title, /isn't valid/);
  });

  it("doesn't blame the site for a bot-protection page", () => {
    const blocked = page({ "cf-mitigated": "challenge" }, 403);
    assert.equal(statusOf(checkHsts(blocked)), "unknown");
    assert.deepEqual(checkHeaders(blocked).map(statusOf), ["unknown"]);
  });

  it("asks for frame protection and nosniff, and treats a script policy as optional", () => {
    const results = (headers: Record<string, string>) => checkHeaders(page(headers)).map(statusOf);
    const sniff = { "x-content-type-options": "nosniff" };
    assert.deepEqual(results({ ...sniff, "content-security-policy": "default-src 'self'; frame-ancestors 'none'" }), ["healthy"]);
    assert.deepEqual(results({ ...sniff, "x-frame-options": "SAMEORIGIN" }), ["healthy", "optional"]);
    assert.deepEqual(results({ ...sniff, "x-frame-options": "DENY", "referrer-policy": "unsafe-url" }), ["review", "optional"]);
    assert.deepEqual(results({ ...sniff }), ["review", "optional"]);
    const [bare] = checkHeaders(page({}));
    assert.equal(bare && found(bare).fix?.length, 2);
  });

  it("isn't fooled by frame rules that allow everyone", () => {
    const framing = (policy: string, frame?: string) => statusOf(checkHeaders(page({ "x-content-type-options": "nosniff", "content-security-policy": policy, ...(frame ? { "x-frame-options": frame } : {}) }))[0]!);
    for (const policy of ["frame-ancestors *", "frame-ancestors https:", "frame-ancestors 'self' https://*"]) assert.equal(framing(policy, "DENY"), "review", policy); // it replaces X-Frame-Options
    for (const policy of ["frame-ancestors 'self'", "frame-ancestors https://partner.net", "frame-ancestors"]) assert.equal(framing(policy), "healthy", policy);
    assert.equal(framing("img-src *", "ALLOW-FROM https://a.net"), "review");
  });

  it("checks security.txt", () => {
    const file = (body: string, status = 200, contentType = "text/plain"): FileFetch => ({ kind: "read", host: "example.com", status, contentType, body });
    const check = (value: FileFetch | null) => statusOf(checkSecurityTxt(page({}), value, NOW));
    assert.equal(check(file("Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n")), "healthy");
    assert.equal(check(file("Contact: mailto:security@example.com\nExpires: 2026-06-01T00:00:00Z\n")), "review");
    assert.equal(check(file("Contact: mailto:security@example.com\n")), "review");
    assert.equal(check(file("Expires: 2027-06-01T00:00:00Z\n")), "review");
    assert.equal(check(file("Contact: security@example.com\nExpires: 2027-06-01T00:00:00Z\n")), "review"); // not a URI
    assert.equal(check(file("Contact: mailto:security@example.com\nExpires: 1 June 2027\n")), "review"); // not a timestamp
    assert.equal(check(file("Contact: mailto:security@example.com\nExpires: 2027-02-30T00:00:00Z\n")), "review"); // not a date
    assert.equal(check(file("Contact: mailto:security@example.com\nExpires: 2027-02-28T24:00:00Z\n")), "review"); // not an hour
    for (const [contact, expected] of [
      ["https://example.com/report", "healthy"], ["tel:+1-201-555-0123", "healthy"], ["mailto:security@example.com?subject=For%20a@b.c", "healthy"],
      ["https://?", "review"], ["https://", "review"], ["mailto:security", "review"], ["tel:call-us", "review"], ["http://example.com/report", "review"],
    ]) assert.equal(check(file(`Contact: ${contact}\nExpires: 2027-06-01T00:00:00Z\n`)), expected, contact);
    assert.equal(check(file("Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\nExpires: 2028-06-01T00:00:00Z\n")), "review");
    assert.equal(check(file("", 404)), "optional");
    assert.equal(check(file("<html>Our home page</html>", 200, "text/html")), "optional");
    assert.equal(check(file("", 403)), "unknown");
    assert.equal(check({ kind: "failed", reason: "the connection timed out", certain: false }), "unknown");
  });
});

describe("certificate logs", () => {
  const API = "https://api.certspotter.com/v1/issuances";
  const ct = (...pages: unknown[]) => {
    let index = 0;
    const fetcher = fakeFetch({ [API]: () => {
      const next = pages[index++];
      return next instanceof Response ? next : Response.json(next ?? []);
    } });
    return { fetcher, ct: new CtClient({ fetcher, apiKey: "test-key", limit: 6 }) };
  };
  const never = () => false;
  const year = (from: number, to: number) => issuance(1, ["example.com"], NOW + from * DAY, NOW + to * DAY);

  it("sends the key in a header, never in the address", async () => {
    const { fetcher, ct: search } = ct([]);
    await search.forHost("example.com", never);
    assert.ok(!fetcher.sent[0]?.url.includes("test-key"));
    assert.equal((fetcher.sent[0]?.init.headers as Record<string, string>).authorization, "Bearer test-key");
  });

  it("reads page after page until an empty one", async () => {
    const { fetcher, ct: search } = ct([issuance(7, ["a.example.com"], NOW, NOW + DAY)], [issuance(9, ["b.example.com"], NOW, NOW + DAY)], []);
    const result = await search.forTree("example.com", 5);
    assert.ok(result.ok && result.complete && result.issuances.length === 2);
    assert.deepEqual(fetcher.sent.map(({ url }) => new URL(url).searchParams.get("after")), [null, "7", "9"]);
  });

  it("says when the list is incomplete", async () => {
    const { ct: search } = ct([issuance(7, ["a.example.com"], NOW, NOW + DAY)], new Response("", { status: 429 }));
    const result = await search.forTree("example.com", 5);
    assert.ok(result.ok && !result.complete);
  });

  it("reports outages and nonsense as failures", async () => {
    for (const broken of [() => new Response("", { status: 429 }), () => new Response("", { status: 500 }), () => new Response("not json"), () => Response.json({ code: "x" }), () => new Response("x".repeat(1_100_000))]) {
      const { ct: search } = ct(broken(), broken());
      assert.equal((await search.forHost("example.com", never)).ok, false);
    }
  });

  it("tries once more after an outage, but not when the allowance is spent", async () => {
    const recovered = ct(new Response("", { status: 503 }), [issuance(1, ["example.com"], NOW, NOW + DAY)]);
    assert.equal((await recovered.ct.forHost("example.com", () => true)).ok, true);
    assert.deepEqual(recovered.ct.log.map(({ outcome }) => outcome), ["the service is too busy right now", "answered"]);
    const spent = ct(new Response("", { status: 429 }), []);
    assert.equal((await spent.ct.forHost("example.com", never)).ok, false);
    assert.equal(spent.fetcher.sent.length, 1);
  });

  it("drops malformed entries instead of turning them into findings", async () => {
    const { ct: search } = ct([{ id: "1" }, null, "x", { ...issuance(2, ["ok.example.com", "<script>", "bad name", 5 as unknown as string], NOW, NOW + DAY) }], []);
    const result = await search.forTree("example.com", 2);
    assert.deepEqual(result.ok && result.issuances.map(({ names }) => names), [["ok.example.com"]]);
    assert.equal(result.ok && result.complete, false); // something was dropped, so the list isn't complete
    const { ct: strange } = ct([{ id: "1", dns_names: ["example.com"], not_before: 5, not_after: null }]);
    assert.equal((await strange.forTree("example.com", 2)).ok, false);
    const { ct: nameless } = ct([{ ...year(-10, 80), dns_names: [null] }]);
    assert.equal((await nameless.forTree("example.com", 2)).ok, false); // not "no certificates"
  });

  it("reads on past old certificates, and stops once one is fresh", async () => {
    const old = { ...year(-80, 5), id: "1" };
    const fresh = { ...year(-1, 89), id: "2" };
    const search = async (...pages: unknown[]) => {
      const { fetcher, ct: client } = ct(...pages);
      const result = await client.forHost("example.com", includesFresh("example.com", NOW));
      return { sent: fetcher.sent.length, status: statusOf(checkCertificate("example.com", result, NOW)) };
    };
    assert.deepEqual(await search([old], [fresh], []), { sent: 2, status: "healthy" });
    assert.deepEqual(await search([old], []), { sent: 2, status: "review" });
    const more = (id: number) => [{ ...year(-80, 5), id: String(id) }];
    assert.deepEqual(await search(more(1), more(2), more(3), more(4)), { sent: 3, status: "unknown" }); // there may be a newer one further on
    assert.deepEqual(await search([old], new Response("", { status: 429 })), { sent: 2, status: "unknown" });
  });

  it("doesn't start over after a long wait, and stops reading when time is up", async (test) => {
    test.mock.timers.enable({ apis: ["Date"], now: NOW });
    const slow = async (seconds: number, answer: (page: number) => Response) => {
      let sent = 0;
      const fetcher = async () => {
        test.mock.timers.tick(seconds * 1000);
        return answer(sent += 1);
      };
      const result = await new CtClient({ fetcher, apiKey: undefined, limit: 6 }).forTree("example.com", 5);
      return [sent, result.ok, result.ok && result.complete];
    };
    const page = (id: number) => Response.json([{ ...year(-80, 5), id: String(id) }]);
    assert.deepEqual(await slow(10, () => new Response("", { status: 503 })), [1, false, false]);
    assert.deepEqual(await slow(1, () => new Response("", { status: 503 })), [2, false, false]);
    assert.deepEqual(await slow(5.5, page), [2, true, false]);
  });

  it("never waits longer than agreed for an answer that doesn't come", async () => {
    const fetcher = (_: string, { signal }: RequestInit) => new Promise<Response>((_, reject) => signal?.addEventListener("abort", () => reject(signal.reason)));
    const search = new CtClient({ fetcher, apiKey: undefined, limit: 6, patienceMs: 60 });
    assert.deepEqual(await search.forHost("example.com", never), { ok: false, reason: "the service timed out" });
    assert.equal(search.log.length, 1);
  });

  it("never sends more requests than it may", async () => {
    const fetcher = fakeFetch({ [API]: () => new Response("", { status: 503 }) });
    const search = new CtClient({ fetcher, apiKey: undefined, limit: 3 });
    for (let i = 0; i < 4; i += 1) assert.equal((await search.forTree("example.com", 2)).ok, false);
    assert.equal(fetcher.sent.length, 3);
  });

  it("matches wildcards one label deep", () => {
    assert.equal(covers("*.example.com", "www.example.com"), true);
    assert.equal(covers("*.example.com", "a.www.example.com"), false);
    assert.equal(covers("*.example.com", "example.com"), false);
  });

  it("scales the renewal warning with the certificate's lifetime", async () => {
    const label = async (from: number, to: number) => statusOf(checkCertificate("example.com", await ct([year(from, to)], []).ct.forHost("example.com", never), NOW));
    assert.equal(await label(-60, 30), "healthy");
    assert.equal(await label(-80, 10), "review");
    assert.equal(await label(-88, 2), "action");
    assert.equal(await label(-3, 3), "healthy"); // a six-day certificate, half used
    assert.equal(await label(-5.8, 0.4), "action");
    assert.equal(await label(-90, -1), "unknown");
  });

  it("uses the newest certificate and skips revoked or future ones", () => {
    const item = (from: number, to: number, revoked = false) => ({ names: ["example.com"], issuer: "CA", notBefore: NOW + from * DAY, notAfter: NOW + to * DAY, revoked });
    assert.equal(longestLasting([item(-10, 5), item(-1, 80), item(-1, 90, true), item(5, 95)], "example.com", NOW)?.notAfter, NOW + 80 * DAY);
    assert.deepEqual(renewalWindow(0, 200 * DAY), { review: 14 * DAY, action: 3 * DAY });
  });
});
