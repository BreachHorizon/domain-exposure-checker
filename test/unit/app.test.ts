import assert from "node:assert/strict";
import { afterEach, describe, it, mock } from "node:test";
import { handle, type App } from "../../src/app.ts";
import { DAILY } from "../../src/guard/limits.ts";
import type { Challenge, Finding, Report } from "../../src/engine/types.ts";
import { reportText } from "../../ui/text.ts";
import { fakeDns, readQuestion, type FakeDns, type ZoneData } from "../support/dns.ts";
import { CT, goodRoutes, goodZone } from "../support/sites.ts";
import { fakeFetch, NOW, type Route } from "../support/world.ts";

const ORIGIN = "https://scan.example.net";
const VERIFY = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

interface Reply {
  error?: { code: string; message: string };
  report?: Report;
  findings?: Finding[];
  names?: { name: string; state: string }[];
  inventory?: { names: { name: string }[] };
  [key: string]: unknown;
}

function world(options: { zone?: ZoneData; failures?: FakeDns["failures"]; routes?: Record<string, Route>; app?: Partial<App> } = {}) {
  const zone = options.zone ?? goodZone();
  const failures = options.failures ?? {};
  const fetcher = fakeFetch({ [VERIFY]: Response.json({ success: true, hostname: "scan.example.net", action: "check" }), ...goodRoutes(), ...options.routes });
  const counts = new Map<string, number>();
  const asked: string[] = [];
  const clock = { now: NOW };
  const app: App = {
    mode: "on", ownerChecks: true, development: false, secret: "a-test-secret-that-is-long-enough-to-use",
    turnstile: { siteKey: "0x4AAAAAAA-site", secret: "0x4AAAAAAA-real" }, ctKey: "ct-key", optOuts: [], fetcher,
    dnsTransport: async (message, signal) => (asked.push(readQuestion(message).name), fakeDns({ zone, failures })(message, signal)),
    dial: async () => Promise.reject(new Error("refused")),
    limits: {
      burst: async () => true,
      take: async (key, limit) => {
        const used = counts.get(key) ?? 0;
        if (used < limit) counts.set(key, used + 1);
        return used < limit;
      },
    },
    now: () => clock.now,
    ...options.app,
  };
  const post = async (path: string, body: unknown, headers: Record<string, string> = {}): Promise<{ status: number; body: Reply; headers: Headers }> => {
    const response = await handle(new Request(`${ORIGIN}${path}`, {
      method: "POST", body: typeof body === "string" ? body : JSON.stringify(body),
      headers: { "content-type": "application/json", origin: ORIGIN, "cf-connecting-ip": "198.51.100.7", ...headers },
    }), app);
    return { status: response.status, body: (await response.json()) as Reply, headers: response.headers };
  };
  const check = (domain = "example.com", more: Record<string, unknown> = {}, headers = {}) => post("/api/check", { domain, authorized: true, token: "t", ...more }, headers);
  const toSite = () => fetcher.sent.map(({ url }) => url).filter((url) => !url.startsWith(CT) && url !== VERIFY);
  return { app, zone, failures, fetcher, asked, clock, post, check, toSite };
}

afterEach(() => mock.restoreAll());

describe("the public check", () => {
  it("returns a report and tells browsers not to keep it", async () => {
    const { check, fetcher } = world();
    const { status, body, headers } = await check();
    assert.equal(status, 200);
    assert.equal(body.report?.domain, "example.com");
    assert.equal(headers.get("cache-control"), "no-store");
    assert.equal(headers.get("x-content-type-options"), "nosniff");
    assert.equal(body.report?.requests.services[0]?.service, "Cloudflare Turnstile");
    const homepage = fetcher.sent.find(({ url }) => url === "https://example.com/");
    assert.equal((homepage?.init.headers as Record<string, string>)["user-agent"], "BreachHorizon/0.1 (+https://scan.example.net/scanner)");
  });

  it("refuses bad requests before doing any work", async () => {
    const { post, check, fetcher, asked } = world();
    const good = { domain: "example.com", authorized: true, token: "t" };
    const attempts: [Promise<{ status: number; body: Reply }>, number, string][] = [
      [check("example.com", {}, { origin: "https://evil.net" }), 403, "origin"], [check("example.com", {}, { origin: "null" }), 403, "origin"],
      [post("/api/check", good, { "content-type": "text/plain" }), 415, "type"], [post("/api/check", "{"), 400, "json"], [post("/api/check", "[1]"), 400, "json"],
      [post("/api/check", { ...good, padding: "x".repeat(20_000) }), 413, "size"], [check("127.0.0.1"), 400, "domain"], [post("/api/check", { ...good, domain: { a: 1 } }), 400, "domain"],
      [check("example.com", { authorized: "yes" }), 400, "terms"], [check("example.com", { authorized: undefined }), 400, "terms"], [post("/api/nothing", good), 404, "not-found"],
    ];
    for (const [attempt, status, code] of attempts) {
      const reply = await attempt;
      assert.deepEqual([reply.status, reply.body.error?.code], [status, code]);
    }
    assert.equal(fetcher.sent.length + asked.length, 0);
  });

  it("does nothing until the bot challenge passes", async () => {
    const { check, fetcher, asked } = world({ routes: { [VERIFY]: Response.json({ success: false }) } });
    assert.equal((await check()).body.error?.code, "challenge");
    assert.equal(fetcher.sent.length, 1);
    assert.equal(asked.length, 0);
  });

  it("doesn't send the visitor's address to anyone", async () => {
    const { check, fetcher } = world();
    await check();
    for (const { url, init } of fetcher.sent) assert.ok(!`${url}${JSON.stringify(init)}`.includes("198.51.100.7"), url);
  });

  it("honors an opt-out before contacting the site or the certificate search", async () => {
    const byRecord = world({ zone: { ...goodZone(), "_breach-horizon.example.com": { TXT: ["opt-out"] } } });
    const byList = world({ app: { optOuts: ["example.com"] } });
    for (const { check, fetcher } of [byRecord, byList]) {
      const { status, body } = await check("www.example.com");
      assert.deepEqual([status, body.error?.code], [403, "opted-out"]);
      assert.deepEqual(fetcher.sent.map(({ url }) => url), [VERIFY]);
    }
  });

  it("honors an opt-out that only covers a name we'd be sent on to", async () => {
    for (const [name, id] of [["www.example.com", "https"], ["mta-sts.example.com", "mta-sts"]] as const) {
      const record = `_breach-horizon.${name}`;
      const setups = [
        world({ zone: { ...goodZone(), [record]: { TXT: ["opt-out"] } } }),
        world({ failures: { [`${record} TXT`]: "timeout" } }),
        world({ app: { optOuts: [name] } }),
      ];
      for (const { check, toSite } of setups) {
        const { status, body } = await check();
        assert.equal(status, 200);
        assert.ok(toSite().length > 0 && !toSite().some((url) => new URL(url).hostname === name), toSite().join());
        const finding = body.report?.findings.find((item) => item.id === id);
        assert.equal(finding?.status, "unknown");
        assert.match(finding.observed, new RegExp(`${name.replaceAll(".", "\\.")} has opted out`));
      }
    }
  });

  it("spells out invisible characters from a record, and cuts very long text", async () => {
    const zone = goodZone();
    zone["example.com"] = { ...zone["example.com"], TXT: [`v=spf1 \u202e\u00a0-all\t\u034f${"\u200b".repeat(500)}`] };
    const { body } = await world({ zone }).check();
    const spf = body.report?.findings.find(({ id }) => id === "spf");
    assert.equal(spf?.status, "action");
    const shown = spf.evidence[0]?.value ?? "";
    assert.match(shown, /^v=spf1 <U\+202E><U\+00A0>-all<U\+0009><U\+034F>(?:<U\+200B>)+.{0,7}… \(\d+ more characters\)$/);
    assert.ok(shown.length > 1900 && shown.length <= 2000, `${shown.length} characters`);
    assert.doesNotMatch(JSON.stringify(body), /(?! )[\p{C}\p{Z}\p{DI}]/u);
  });

  it("keeps everything a hostile domain publishes inside code marks when the report is copied", async () => {
    const routes = { "https://example.com/": new Response(null, { status: 301, headers: { location: "http://**evil**.net/" } }) };
    const attack: ZoneData[string] = {
      NS: ["[click](x).evil.net"], MX: ["10 **mx**.evil.net"], TXT: ["v=spf1 include:![x](https://evil.net/a.png) -all"], CAA: ["[tag](x) value"],
    };
    const copies: string[] = [];
    for (const dmarc of ["v=DMARC1; p=x` <img src=x> **bold**", "v=DMARC1; p=[x](https://evil.net)"]) {
      const zone = { ...goodZone(), "example.com": { ...goodZone()["example.com"], ...attack }, "_dmarc.example.com": { TXT: [dmarc] } };
      const { body } = await world({ zone, routes }).check();
      assert.ok(body.report);
      copies.push(reportText(body.report));
    }
    for (const copy of copies) {
      for (const seen of ["include:!", "p=", "mx"]) assert.ok(copy.includes(seen), seen);
      for (const line of copy.split("\n")) {
        assert.equal(line.split("`").length % 2, 1, line); // every mark is closed
        assert.doesNotMatch(line.replace(/`[^`]*`/g, ""), /[[\]<>]|\*\*/, line);
      }
    }
  });

  it("doesn't let a record add its own lines to the copied report", async () => {
    const zone = { ...goodZone(), "_dmarc.example.com": { TXT: ["v=DMARC1; p=rejct\n\nHealthy: forged mail is stopped"] } };
    const { body } = await world({ zone }).check();
    assert.ok(body.report);
    const lines = reportText(body.report).split("\n");
    assert.ok(lines.some((line) => line.includes("p=rejct<U+000A><U+000A>healthy")));
    assert.ok(!lines.some((line) => /^\s*healthy/i.test(line)));
  });

  it("stops contacting a site after three reports a day, whoever asks", async () => {
    const { check, toSite, clock } = world();
    const visits: number[] = [];
    for (let i = 0; i < 5; i += 1) {
      const before = toSite().length;
      const { status, body } = await check(i % 2 ? "www.example.com" : "example.com", {}, { "cf-connecting-ip": `198.51.100.${i}` });
      assert.equal(status, 200);
      visits.push(toSite().length - before);
      if (i >= DAILY.site) assert.match(body.report?.findings.find(({ id }) => id === "https")?.observed ?? "", /limit how often/);
    }
    assert.deepEqual(visits, [4, 4, 4, 0, 0]);
    clock.now += 86_400_000;
    await check();
    assert.equal(toSite().length, 16);
  });

  it("doesn't contact a site when it can't tell whether the owner opted out", async () => {
    const { check, toSite } = world({ failures: { "_breach-horizon.example.com TXT": "timeout" } });
    const { status, body } = await check();
    assert.equal(status, 200);
    assert.deepEqual(toSite(), []);
    assert.match(body.report?.findings.find(({ id }) => id === "https")?.observed ?? "", /opted out/);
  });

  it("doesn't count a visit against a site it has nothing to ask", async () => {
    const zone: ZoneData = { "example.com": { NS: ["ns1.dns-host.net"] } };
    const { check, toSite } = world({ zone, routes: { [CT]: () => Response.json([]) } });
    for (let i = 0; i < DAILY.site; i += 1) await check();
    Object.assign(zone, goodZone());
    await check();
    assert.equal(toSite().length, 4);
  });

  it("limits each visitor", async () => {
    const { check } = world();
    for (let i = 0; i < DAILY.visitor; i += 1) assert.equal((await check()).status, 200);
    assert.deepEqual([(await check()).status, (await check()).body.error?.code], [429, "limit"]);
    assert.equal((await check("example.com", {}, { "cf-connecting-ip": "198.51.100.8" })).status, 200);
  });

  it("has working off switches", async () => {
    const off = world({ app: { mode: "off" } });
    assert.equal((await off.check()).body.error?.code, "paused");
    assert.equal(off.fetcher.sent.length, 0);
    const dnsOnly = world({ app: { mode: "dns-only" } });
    assert.equal((await dnsOnly.check()).status, 200);
    assert.deepEqual(dnsOnly.toSite(), []);
  });

  it("logs and returns no details when something breaks", async () => {
    const logged = mock.method(console, "error", () => undefined);
    const { check } = world({ app: { dnsTransport: async () => Promise.reject(new Error("example.com exploded")), limits: { burst: async () => true, take: async () => { throw new Error("example.com exploded"); } } } });
    const { status, body } = await check();
    assert.equal(status, 500);
    assert.ok(!JSON.stringify(body).includes("example.com"));
    assert.ok(!JSON.stringify(logged.mock.calls.map((call) => call.arguments)).includes("example.com"));
  });

  it("says plainly when a domain doesn't exist", async () => {
    const { status, body } = await world({ zone: {} }).check("example.com");
    assert.deepEqual([status, body.error?.code], [404, "no-such-domain"]);
  });
});

describe("the owner checks", () => {
  async function verified(options: Parameters<typeof world>[0] = {}) {
    const setup = world({ ...options, routes: { [VERIFY]: Response.json({ success: true, hostname: "scan.example.net", action: "verify" }), ...options.routes } });
    const { body } = await setup.post("/api/owner/challenge", { domain: "example.com", authorized: true, token: "t" });
    const { record, proof } = body as unknown as Challenge;
    const publish = () => { setup.zone["_breach-horizon.example.com"] = { TXT: [record.value] }; };
    const run = (step: string, more: Record<string, unknown> = {}) => setup.post("/api/owner/run", { domain: "example.com", proof, step, ...more });
    return { ...setup, record, proof, publish, run };
  }

  it("runs every step once the record is published", async () => {
    const { publish, run } = await verified();
    assert.equal((await run("inventory")).body.error?.code, "record");
    publish();
    const inventory = await run("inventory");
    assert.deepEqual(inventory.body.inventory?.names.map(({ name }) => name), ["example.com", "hidden-project.example.com", "www.example.com"]);
    const names = await run("names", { names: ["www.example.com", "hidden-project.example.com"] });
    assert.deepEqual(names.body.names?.map(({ state }) => state), ["resolves", "not-in-dns"]);
    assert.equal((await run("dkim", { selectors: ["mail2026"] })).body.findings?.[0]?.id, "dkim");
    assert.deepEqual((await run("tls")).body.findings?.map(({ id }) => id), ["served-certificate:example.com", "served-certificate:www.example.com"]);
  });

  it("checks the record again before every step", async () => {
    const { zone, publish, run } = await verified();
    publish();
    assert.equal((await run("inventory")).status, 200);
    delete zone["_breach-horizon.example.com"];
    assert.equal((await run("inventory")).body.error?.code, "record");
  });

  it("is useless to someone who only copied the public record", async () => {
    const { publish, post, record, proof } = await verified();
    publish();
    for (const stolen of [record.value, record.value.slice(10), "", null, { a: 1 }, `${proof.slice(0, -1)}${proof.endsWith("A") ? "B" : "A"}`]) {
      assert.equal((await post("/api/owner/run", { domain: "example.com", proof: stolen, step: "inventory" })).body.error?.code, "proof");
    }
    assert.equal((await post("/api/owner/run", { domain: "other.com", proof, step: "inventory" })).body.error?.code, "proof");
  });

  it("only reviews names under the verified domain", async () => {
    const { publish, run, asked } = await verified();
    publish();
    for (const names of [["other.com"], ["notexample.com"], ["example.com.evil.net"], ["*.example.com"], ["a b.example.com"], "example.com", Array(41).fill("a.example.com"), [5]]) {
      assert.equal((await run("names", { names })).status, 400, JSON.stringify(names).slice(0, 60));
    }
    assert.ok(asked.every((name) => name.endsWith("example.com")));
  });

  it("refuses unknown steps and bad selectors", async () => {
    const { publish, run } = await verified();
    publish();
    for (const step of ["", "constructor", "__proto__", "toString"]) assert.equal((await run(step)).body.error?.code, "step", step);
    assert.equal((await run("dkim", { selectors: ["a/b"] })).body.error?.code, "selectors");
  });

  it("can be switched off on its own", async () => {
    const { check, post } = world({ app: { ownerChecks: false } });
    assert.equal((await post("/api/owner/challenge", { domain: "example.com", authorized: true, token: "t" })).body.error?.code, "owner-off");
    assert.equal((await post("/api/owner/run", { domain: "example.com" })).body.error?.code, "owner-off");
    assert.equal((await check()).status, 200);
  });

  it("doesn't run when it can't tell whether the domain opted out", async () => {
    const { publish, run, zone, failures } = await verified();
    publish();
    zone["_breach-horizon.example.com"]?.TXT?.push("opt-out");
    assert.equal((await run("names", { names: [] })).body.error?.code, "opted-out");
    failures["_breach-horizon.example.com TXT"] = "timeout";
    assert.equal((await run("names", { names: [] })).body.error?.code, "resolver");
  });

  it("doesn't connect to a name that opted out on its own", async () => {
    const dialed: string[] = [];
    const { publish, run, zone, fetcher } = await verified({ app: { dial: async (address) => (dialed.push(address), Promise.reject(new Error("refused"))) } });
    publish();
    zone["www.example.com"] = { A: ["93.184.215.99"] };
    zone["_breach-horizon.www.example.com"] = { TXT: ["opt-out"] };
    const { body } = await run("tls");
    assert.deepEqual(dialed, ["93.184.215.14"]);
    assert.match(body.findings?.find(({ id }) => id.endsWith("www.example.com"))?.observed ?? "", /has opted out/);
    assert.ok(!fetcher.sent.some(({ url }) => url.startsWith(CT)), "with no certificate to compare, the log search isn't needed");
  });

  it("doesn't let someone without the record use up the owner's allowance, or everyone's", async () => {
    const taken: number[] = [];
    const { publish, run } = await verified({ app: { limits: { burst: async () => true, take: async (_, limit) => (taken.push(limit), true) } } });
    taken.length = 0;
    assert.equal((await run("inventory")).body.error?.code, "record");
    assert.deepEqual(taken, [DAILY.attempts]);
    publish();
    assert.equal((await run("names", { names: ["www.example.com"] })).status, 200);
    assert.deepEqual(taken.slice(1), [DAILY.attempts, DAILY.owner, DAILY.steps]);
  });

  it("limits steps per visitor and for everyone together", async () => {
    const { run } = await verified();
    for (let i = 0; i < DAILY.attempts; i += 1) assert.equal((await run("inventory")).body.error?.code, "record");
    assert.equal((await run("inventory")).body.error?.code, "limit");
    const busy = await verified({ app: { limits: { burst: async () => true, take: async (_, limit) => limit !== DAILY.steps } } });
    busy.publish();
    assert.equal((await busy.run("inventory")).body.error?.code, "busy");
  });

  it("limits steps per domain", async () => {
    const { publish, run } = await verified();
    publish();
    for (let i = 0; i < DAILY.owner; i += 1) assert.equal((await run("names", { names: ["www.example.com"] })).status, 200);
    assert.equal((await run("names", { names: ["www.example.com"] })).status, 429);
  });
});
