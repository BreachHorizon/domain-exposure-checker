import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";
import { checkDkim } from "../../src/engine/checks/dkim.ts";
import { checkDmarc, discoverDmarc, fullyEnforced, interpret, parseDmarc } from "../../src/engine/checks/dmarc.ts";
import { checkSpf, evaluateSpf } from "../../src/engine/checks/spf.ts";
import { checkBimi, checkMtaSts, coveredBy, parseStsPolicy, readAnnouncement, type PolicyFetch } from "../../src/engine/checks/transport.ts";
import type { Finding } from "../../src/engine/types.ts";
import type { FakeDns, ZoneData } from "../support/dns.ts";
import { client, found, statusOf } from "../support/world.ts";

const spf = async (record: string | string[], more: ZoneData = {}, failures: FakeDns["failures"] = {}): Promise<Finding> => {
  const dns = client({ zone: { "example.com": { TXT: [record].flat() }, ...more }, failures });
  return found(checkSpf("example.com", await evaluateSpf("example.com", dns), "other", false));
};

describe("SPF", () => {
  it("accepts a normal record and counts every nested lookup", async () => {
    const result = await spf("v=spf1 include:_spf.mail.test a mx ip4:93.184.215.0/24 -all", {
      "_spf.mail.test": { TXT: ["v=spf1 include:_a.mail.test ip4:93.184.216.0/24 ~all"] },
      "_a.mail.test": { TXT: ["v=spf1 ip6:2606::/32 -all"] },
    });
    assert.equal(result.status, "healthy");
    assert.match(result.observed, /needs 4 of the 10/);
    assert.match(result.observed, /marked as failing/); // an included record's "all" must not leak out
  });

  it("warns from nine lookups, and rejects eleven", async () => {
    const includes = (count: number) => Object.fromEntries(Array.from({ length: count }, (_, i) => [`s${i}.mail.test`, { TXT: ["v=spf1 ip4:93.184.215.1 -all"] }]));
    const record = (count: number) => `v=spf1 ${Array.from({ length: count }, (_, i) => `include:s${i}.mail.test`).join(" ")} -all`;
    assert.equal((await spf(record(8), includes(8))).status, "healthy");
    for (const count of [9, 10]) assert.match((await spf(record(count), includes(count))).title, /close to its lookup limit/);
    const over = await spf(record(11), includes(11));
    assert.equal(over.status, "action");
    assert.match(over.title, /too many lookups/);
  });

  it("stops on records that include each other", async () => {
    const result = await spf("v=spf1 include:loop.mail.test -all", { "loop.mail.test": { TXT: ["v=spf1 include:loop.mail.test -all"] } });
    assert.match(result.title, /too many lookups/);
  });

  it("follows redirect only when there's no all", async () => {
    const more = { "other.test": { TXT: ["v=spf1 ip4:93.184.215.1 ~all"] } };
    assert.match((await spf("v=spf1 redirect=other.test", more)).observed, /as suspicious/);
    assert.match((await spf("v=spf1 redirect=other.test -all", more)).observed, /needs 0/);
  });

  it("labels each problem", async () => {
    const cases: [string | string[], Finding["status"], RegExp][] = [
      ["google-site-verification=abc", "action", /No SPF record/],
      [["v=spf1 -all", "v=spf1 ~all"], "action", /More than one/],
      ["v=spf1 include: mail.test -all", "action", /mistake/],
      ["v=spf1 +all", "action", /anyone/],
      ["v=spf1 all", "action", /anyone/], // a bare "all" means "+all"
      ["v=spf1 ?all", "review", /takes no position/],
      ["v=spf1 ip4:93.184.215.1", "review", /takes no position/],
      ["v=spf1 ptr -all", "review", /discouraged/],
      ["v=spf1 ip4:0.0.0.0/0 -all", "action", /anyone/],
      ["v=spf1 ip6:::/0 -all", "action", /anyone/],
      ["v=spf1 include:gone.test -all", "action", /no SPF record/], ["v=spf1 include:<yourdomain> -all", "action", /no SPF record/],
    ];
    for (const [record, status, title] of cases) {
      const result = await spf(record);
      assert.equal(result.status, status, String(record));
      assert.match(result.title, title, String(record));
    }
  });

  it("finds a mistake anywhere, because one makes receivers drop the whole record", async () => {
    const mistakes = [
      "-all ip4:300.1.1.1", "ip4:93.184.215.0/33 -all", "ip4:93.184.215 -all", "ip6:zz::1 -all", "ip6:2606::/129 -all", "a/33 -all", "mx//129 -all",
      "include:caf\u00e9.test -all", "include:a.test\u200b -all", "include -all", "unknown:x -all", "-all:x", "redirect=a.test redirect=b.test", "redirect=", "-all exp=a.test exp=b.test", "exp= -all",
    ];
    for (const terms of mistakes) assert.match((await spf(`v=spf1 ${terms}`)).title, /contains a mistake/, terms);
    for (const terms of ["a/24//64 -all", "mx:mail.test/24 -all", "exp=why.test -all", "custom=1 -all", "A MX IP4:93.184.215.1 -ALL"]) {
      assert.equal((await spf(`v=spf1 ${terms}`)).status, "healthy", terms);
    }
    const inside = await spf("v=spf1 include:mail.test -all", { "mail.test": { TXT: ["v=spf1 ip4:nope -all"] } });
    assert.match(inside.observed, /`ip4:nope` in the record at `mail\.test`/);
  });

  it("shows an unusual name the way the record writes it", async () => {
    assert.match((await spf("v=spf1 include:<yourdomain> -all")).observed, /refers to `<yourdomain>`/);
    assert.match((await spf("v=spf1 include:a`b.test -all")).observed, /refers to `a<U\+0060>b\.test`/);
    assert.equal((await spf("v=spf1 include:a+b.test -all", { "a+b.test": { TXT: ["v=spf1 -all"] } })).status, "healthy");
  });

  it("treats a name that can't exist as a mistake, not as the name it resembles", async () => {
    const zone = { "mail.test": { TXT: ["v=spf1 ip4:93.184.215.1 -all"] } };
    for (const target of ["mail.test..", ".mail.test", "mail..test", ".", `${"a".repeat(64)}.mail.test`]) {
      for (const record of [`v=spf1 include:${target} -all`, `v=spf1 redirect=${target}`]) {
        const result = await spf(record, zone);
        assert.deepEqual([result.status, /no SPF record/.test(result.title)], ["action", true], record);
      }
    }
  });

  it("follows a name that's written with its final dot", async () => {
    const dns = client({ "example.com": { TXT: ["v=spf1 include:_SPF.mail.test. -all"] }, "_spf.mail.test": { TXT: ["v=spf1 ip4:93.184.215.1 -all"] } });
    const result = await evaluateSpf("example.com", dns);
    assert.deepEqual([result.problem, result.complete, result.includes], [null, true, ["_spf.mail.test"]]);
  });

  it("notices an include that lets everyone in, and names it", async () => {
    const result = await spf("v=spf1 include:outer.test -all", { "outer.test": { TXT: ["v=spf1 include:inner.test -all"] }, "inner.test": { TXT: ["v=spf1 +all"] } });
    assert.equal(result.status, "action");
    assert.match(result.observed, /`include:outer\.test`/);
  });

  it("never calls a failed lookup a missing or broken record", async () => {
    assert.equal((await spf([], {}, { "example.com TXT": "timeout" })).status, "unknown");
    assert.equal((await spf("v=spf1 include:slow.test -all", {}, { "slow.test TXT": "servfail" })).status, "unknown");
    assert.equal((await spf("v=spf1 exists:%{i}.spf.test -all")).status, "healthy"); // "exists" is counted, not followed
    assert.equal((await spf("v=spf1 include:%{d}.spf.test -all")).status, "unknown");
  });
});

const dmarc = async (domain: string, zone: ZoneData, failures: FakeDns["failures"] = {}, sendsNoMail = false): Promise<Finding> =>
  found(checkDmarc(domain, await discoverDmarc(domain, client({ zone: { [domain]: {}, ...zone }, failures })), "other", sendsNoMail));
const policy = (text: string, inherited = false) => {
  const record = parseDmarc(text);
  assert.ok(record, text);
  return interpret(record, inherited);
};

describe("DMARC", () => {
  it("only accepts records that start with v=DMARC1", () => {
    assert.ok(parseDmarc("v=DMARC1; p=none"));
    assert.ok(parseDmarc("v = DMARC1 ;p=reject"));
    assert.equal(parseDmarc("v=dmarc1; p=none"), null);
    assert.equal(parseDmarc("p=none; v=DMARC1"), null);
    assert.equal(parseDmarc("v=DMARC12; p=none"), null);
  });

  it("applies test mode, subdomain rules and the fallback for bad policies", () => {
    assert.equal(policy("v=DMARC1; p=reject").effective, "reject");
    assert.equal(policy("v=DMARC1; p=reject; t=y").effective, "quarantine");
    assert.equal(policy("v=DMARC1; p=quarantine; t=y").effective, "none");
    assert.equal(policy("v=DMARC1; p=reject; sp=none", true).effective, "none"); // inherited: sp applies
    assert.equal(policy("v=DMARC1; p=quarantine", true).effective, "quarantine");
    assert.equal(policy("v=DMARC1; p=rejct; rua=mailto:a@example.com").effective, "none");
    assert.equal(policy("v=DMARC1; p=rejct").effective, null);
    assert.equal(policy("v=DMARC1; rua=mailto:a@example.com").effective, "none");
    assert.equal(policy("v=DMARC1; p=none; p=reject").effective, "none"); // the first tag counts
    assert.equal(policy("v=DMARC1; p=reject; pct=20").percent, 20);
    assert.equal(policy("v=DMARC1; p=reject; pct=100").percent, null);
  });

  it("labels each situation", async () => {
    const own = (...records: string[]) => ({ "_dmarc.example.com": { TXT: records } });
    const cases: [ZoneData, Finding["status"], RegExp][] = [
      [{}, "action", /No DMARC policy/],
      [own("v=DMARC1; p=none; rua=mailto:a@example.com"), "review", /only monitors/],
      [own("v=DMARC1; p=quarantine; rua=mailto:a@example.com"), "healthy", /enforced/],
      [own("v=DMARC1; p=reject"), "healthy", /enforced/],
      [own("v=DMARC1; p=quarantine; t=y"), "review", /test mode/],
      [own("v=DMARC1; p=reject; t=y"), "review", /test mode/],
      [own("v=DMARC1; p=reject; sp=none"), "review", /not its subdomains/],
      [own("v=DMARC1; p=reject; np=none"), "review", /not its subdomains/],
      [own("v=DMARC1; p=reject; pct=50"), "review", /retired setting/],
      [own("v=DMARC1; p=nope"), "action", /misspelled/],
      [own("v=DMARC1; p=reject; sp=rejcet; rua=mailto:a@example.com"), "action", /misspelled/],
      [own("v=DMARC1; rua=mailto:a@example.com"), "action", /sets no policy/],
      [own("v=DMARC1; p=reject", "v=DMARC1; p=none"), "action", /More than one/],
    ];
    for (const [zone, status, title] of cases) {
      const result = await dmarc("example.com", zone);
      assert.equal(result.status, status, JSON.stringify(zone));
      assert.match(result.title, title, JSON.stringify(zone));
    }
  });

  it("walks up to the parent, and a closer psd=n stops it", async () => {
    const inherited = await dmarc("shop.example.com", { "_dmarc.example.com": { TXT: ["v=DMARC1; p=reject; sp=quarantine"] } });
    assert.equal(inherited.status, "healthy");
    assert.match(inherited.observed, /quarantine mail that fails.*comes from example\.com/);
    const boundary = await discoverDmarc("a.b.example.com", client({
      "a.b.example.com": {}, "_dmarc.b.example.com": { TXT: ["v=DMARC1; p=none; psd=n"] }, "_dmarc.example.com": { TXT: ["v=DMARC1; p=reject"] },
    }));
    assert.equal(boundary.found?.at, "b.example.com");
  });

  it("limits the walk for very long names", async () => {
    const dns = client({ "a.b.c.d.e.f.g.h.i.example.com": {} });
    await discoverDmarc("a.b.c.d.e.f.g.h.i.example.com", dns);
    assert.ok(dns.log.length <= 8, `${dns.log.length} lookups`);
  });

  it("never calls a failed lookup a missing policy, except at the top-level domain", async () => {
    assert.equal((await dmarc("example.com", {}, { "_dmarc.example.com TXT": "timeout" })).status, "unknown");
    assert.equal((await dmarc("example.com", {}, { "_dmarc.com TXT": "servfail" })).status, "action");
  });

  it("names the tag that's wrong", async () => {
    const result = await dmarc("example.com", { "_dmarc.example.com": { TXT: ["v=DMARC1; p=reject; np=rejct"] } });
    assert.match(result.observed, /`np=rejct`/);
  });

  it("only counts as fully enforced without exceptions", () => {
    for (const tags of ["p=reject", "p=quarantine; sp=reject"]) assert.equal(fullyEnforced(policy(`v=DMARC1; ${tags}`)), true, tags);
    for (const tags of ["p=none", "p=reject; sp=none", "p=reject; t=y", "p=reject; pct=50", "p=rejct"]) assert.equal(fullyEnforced(policy(`v=DMARC1; ${tags}`)), false, tags);
  });

  it("only offers a locked-down record when the domain sends no mail", async () => {
    assert.equal((await dmarc("example.com", {}, {}, true)).record?.value, "v=DMARC1; p=reject;");
    assert.match((await dmarc("example.com", {})).record?.value ?? "", /p=none; rua=mailto:/);
  });
});

describe("MTA-STS and BIMI", () => {
  const sts = async (fetched: PolicyFetch | null, mailHosts = ["mx1.example.com"], txt = "v=STSv1; id=1") => {
    const lookup = await client({ "_mta-sts.example.com": { TXT: txt === "" ? [] : [txt] } }).lookup("_mta-sts.example.com", "TXT");
    return checkMtaSts("example.com", lookup, { state: mailHosts.length > 0 ? "hosts" : "none", hosts: mailHosts }, fetched);
  };
  const file = (mode: string, ...mx: string[]): PolicyFetch => ({
    kind: "read", status: 200, contentType: "text/plain", body: ["version: STSv1", `mode: ${mode}`, ...mx.map((host) => `mx: ${host}`), "max_age: 604800"].join("\r\n"),
  });

  it("parses policies strictly", () => {
    assert.deepEqual(parseStsPolicy("version: STSv1\nmode: enforce\nmx: MX.example.com.\nmax_age: 86400\n"), { mode: "enforce", mx: ["mx.example.com"] });
    assert.equal(parseStsPolicy("version: STSv1\nmode: enforce\nmax_age: 86400"), null);
    for (const age of ["1e5", "-1", "99999999", ""]) assert.equal(parseStsPolicy(`version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: ${age}`), null, age);
    assert.equal(parseStsPolicy("version: STSv1\nmode: testing\nmode: enforce\nmx: a.example.com\nmax_age: 86400")?.mode, "testing"); // the first one counts
    assert.equal(parseStsPolicy("<html>not found</html>"), null);
  });

  it("lets a wildcard cover exactly one label", () => {
    assert.equal(coveredBy("a.mail.example.com", ["*.mail.example.com"]), true);
    assert.equal(coveredBy("a.b.mail.example.com", ["*.mail.example.com"]), false);
    assert.equal(coveredBy("mail.example.com", ["*.mail.example.com"]), false);
  });

  it("labels each situation", async () => {
    assert.equal(statusOf(await sts(file("enforce", "mx1.example.com"))), "healthy");
    assert.equal(statusOf(await sts(file("enforce", "other.example.com"))), "action");
    assert.equal(statusOf(await sts(file("testing", "other.example.com"))), "review");
    assert.equal(statusOf(await sts(file("testing", "*.example.com"))), "review");
    assert.equal(statusOf(await sts(file("none"))), "optional");
    assert.equal(statusOf(await sts({ kind: "read", status: 404, contentType: "text/html", body: "" })), "review");
    assert.equal(statusOf(await sts({ ...(file("enforce", "mx1.example.com") as { kind: "read"; status: number; body: string }), contentType: "text/html" })), "review");
    assert.equal(statusOf(await sts({ kind: "broken", reason: "it has no address" })), "review");
    assert.equal(statusOf(await sts({ kind: "unknown", reason: "paused" })), "unknown");
    assert.equal(statusOf(await sts(null, ["mx1.example.com"], "")), "optional");
    assert.equal(statusOf(await sts(null, [])), "skipped");
  });

  it("reports an announcement that senders ignore", async () => {
    const read = async (...records: string[]) => client({ "_mta-sts.example.com": { TXT: records } }).lookup("_mta-sts.example.com", "TXT");
    const cases: [string[], string][] = [
      [["v=STSv1; id=20260101"], "valid"], [["v=STSv1; id=1", "v=STSv1; id=2"], "invalid"], [["v=STSv1"], "invalid"], [["v=STSv1; id="], "invalid"],
      [["v=STSv1; id=2026-01-01"], "invalid"], [[`v=STSv1; id=${"1".repeat(33)}`], "invalid"], [["something else"], "none"],
    ];
    for (const [records, expected] of cases) assert.equal(readAnnouncement(await read(...records)), expected, records.join(" | "));
    assert.equal(statusOf(checkMtaSts("example.com", await read("v=STSv1"), { state: "hosts", hosts: ["mx1.example.com"] }, null)), "review");
  });

  it("only calls BIMI healthy when DMARC is enforced", async () => {
    const read = async (...records: string[]) => client({ "default._bimi.example.com": { TXT: records } }).lookup("default._bimi.example.com", "TXT");
    // The last one is Google's own example: the logo sits inside the certificate file.
    for (const record of ["v=BIMI1; l=https://example.com/logo.svg", "v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/logo.pem", "v=BIMI1;l=;a=https://example.com/logo.pem"]) {
      const lookup = await read(record);
      assert.equal(statusOf(checkBimi("example.com", lookup, true)), "healthy", record);
      assert.equal(statusOf(checkBimi("example.com", lookup, false)), "review", record);
      assert.equal(statusOf(checkBimi("example.com", lookup, null)), "unknown", record); // DMARC itself couldn't be read
    }
    for (const declined of ["v=BIMI1; l=; a=;", "v=BIMI1; l=;", "v=BIMI1; l= ; a= ", "v=BIMI1"]) assert.equal(statusOf(checkBimi("example.com", await read(declined), false)), "optional", declined);
    assert.equal(statusOf(checkBimi("example.com", await read(), true)), "optional");
  });
});

describe("DKIM", () => {
  const key = (bits: number) => generateKeyPairSync("rsa", { modulusLength: bits }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const dkim = async (keys: Record<string, string>, supplied: string[] = [], failures: FakeDns["failures"] = {}) => {
    const zone = { "example.com": {}, ...Object.fromEntries(Object.entries(keys).map(([selector, record]) => [`${selector}._domainkey.example.com`, { TXT: [record] }])) };
    return found(await checkDkim("example.com", supplied, "microsoft365", client({ zone, failures })));
  };

  it("measures real keys", async () => {
    assert.equal((await dkim({ selector1: `v=DKIM1; k=rsa; p=${key(2048)}` })).status, "healthy");
    assert.equal((await dkim({ selector1: `v=DKIM1; p=${key(1024)}` })).status, "review");
    assert.equal((await dkim({ selector1: `v=DKIM1; p=${key(512)}` })).status, "action");
    assert.equal((await dkim({ selector1: "v=DKIM1; k=rsa; p=notakey" })).status, "action");
    assert.equal((await dkim({ mine: `v=DKIM1; k=ed25519; p=${"A".repeat(43)}=` }, ["mine"])).status, "healthy");
    assert.equal((await dkim({ mine: "v=DKIM1; k=ed25519; p=AAAA" }, ["mine"])).status, "action"); // too short to be a key
  });

  it("doesn't claim DKIM is missing when it only guessed", async () => {
    const result = await dkim({});
    assert.equal(result.status, "unknown");
    assert.match(result.observed, /selector1, selector2/);
  });

  it("does say so for a selector the owner named", async () => {
    assert.equal((await dkim({}, ["mail2026"])).status, "review");
    assert.match((await dkim({ mail2026: "v=DKIM1; p=" }, ["mail2026"])).title, /has been withdrawn/);
    assert.equal((await dkim({ s1: "v=DKIM1; p=" })).status, "unknown"); // a retired key we only guessed at
    assert.equal((await dkim({}, ["mail2026"], { "mail2026._domainkey.example.com TXT": "timeout" })).status, "unknown");
  });
});
