import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isDnsName, parseDomain } from "../../src/guard/domain.ts";
import { DAILY, Limits, visitorOf, type LimitStore } from "../../src/guard/limits.ts";
import { createChallenge, optedOut, readProof, recordPublished } from "../../src/guard/ownership.ts";
import { passesTurnstile } from "../../src/guard/turnstile.ts";
import type { ZoneData } from "../support/dns.ts";
import { client, DAY, fakeFetch, NOW } from "../support/world.ts";

const SECRET = "a-test-secret-that-is-long-enough-to-use";
const target = (input: string) => {
  const result = parseDomain(input);
  return result.ok ? [result.target.domain, result.target.zone] : result.reason;
};

describe("domain input", () => {
  it("accepts what people really type", () => {
    const cases: [string, string, string][] = [
      ["example.com", "example.com", "example.com"], ["  EXAMPLE.com. ", "example.com", "example.com"],
      ["https://www.example.com/contact?x=1#top", "example.com", "example.com"], ["www.example.co.uk", "example.co.uk", "example.co.uk"],
      ["shop.example.co.uk", "shop.example.co.uk", "example.co.uk"], ["bücher.example.com", "xn--bcher-kva.example.com", "example.com"],
      ["münchen.de", "xn--mnchen-3ya.de", "xn--mnchen-3ya.de"], ["www.com", "www.com", "www.com"], ["my-shop.myshopify.com", "my-shop.myshopify.com", "my-shop.myshopify.com"],
      ["ｅｘａｍｐｌｅ．ｃｏｍ", "example.com", "example.com"],
    ];
    for (const [input, domain, zone] of cases) assert.deepEqual(target(input), [domain, zone], input);
  });

  it("refuses everything that isn't one public domain", () => {
    const refused = [
      "", "   ", "example", "localhost", "co.uk", "com", "github.io", "someone@example.com", "https://user:pw@example.com",
      "127.0.0.1", "0x7f.1", "2130706433", "017700000001", "[::1]", "::1", "10.0.0.1:80", "169.254.169.254", "①②⑦.0.0.1",
      "example.com:8443", "http://example.com:80800", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.com",
      "printer.local", "server.internal", "test.example", "router.home.arpa", "1.0.0.127.in-addr.arpa", "abc.onion", "example.notarealtld",
      "a..com", "-bad.com", "bad-.com", "exa mple.com", "example.com, other.com", "exam_ple.com", "example.com%00.evil.com", "<script>.com",
      `${"a".repeat(64)}.com`, `${"a.".repeat(120)}com`, "x".repeat(5000), "a.b.c.d.e.f.g.example.com",
    ];
    for (const input of refused) assert.equal(typeof target(input), "string", JSON.stringify(input.slice(0, 40)));
  });

  it("allows underscores only in DNS names", () => {
    assert.equal(isDnsName("_dmarc.example.com"), true);
    assert.equal(isDnsName("*.example.com"), false);
    assert.equal(isDnsName("a b.example.com"), false);
    assert.equal(isDnsName(""), false);
  });
});

describe("proof of ownership", () => {
  const publish = (value: string): ZoneData => ({ "example.com": {}, "_breach-horizon.example.com": { TXT: ["unrelated", value] } });

  it("needs both the published record and the private proof", async () => {
    const { record, proof } = await createChallenge("example.com", SECRET, NOW);
    assert.equal(record.name, "_breach-horizon.example.com");
    assert.match(record.value, /^bh-verify=[\w-]{43}$/);
    assert.ok(!proof.includes(record.value.slice(10)), "the proof must not contain the record, or the other way round");
    const expected = await readProof(proof, "example.com", SECRET, NOW + DAY);
    assert.equal(expected, record.value);
    assert.equal(await recordPublished("example.com", record.value, client(publish(record.value))), "yes");
    assert.equal(await recordPublished("example.com", record.value, client({ "example.com": {} })), "no");
  });

  it("gives every visitor a different record, so someone else's is useless", async () => {
    const [owner, attacker] = await Promise.all([createChallenge("example.com", SECRET, NOW), createChallenge("example.com", SECRET, NOW)]);
    const expected = await readProof(attacker.proof, "example.com", SECRET, NOW);
    assert.equal(await recordPublished("example.com", expected ?? "", client(publish(owner.record.value))), "no");
  });

  it("rejects proofs that are forged, changed, expired or for another domain", async () => {
    const { proof, record } = await createChallenge("example.com", SECRET, NOW);
    const [nonce = "", expires = "", signature = ""] = proof.split(".");
    const attempts: [string, string, number, string][] = [
      [proof, "other.com", NOW, SECRET], [proof, "www.example.com", NOW, SECRET], [proof, "example.com", NOW + 3 * DAY, SECRET],
      [`${nonce}.${Number(expires) + DAY}.${signature}`, "example.com", NOW, SECRET], [`${"A".repeat(22)}.${expires}.${signature}`, "example.com", NOW, SECRET],
      [`${nonce}.${expires}.${record.value.slice(10)}`, "example.com", NOW, SECRET], // the public record isn't a signature
      [proof, "example.com", NOW, "another-secret-that-is-long-enough-to-use"], ["", "example.com", NOW, SECRET], ["a.b.c", "example.com", NOW, SECRET],
    ];
    for (const [value, domain, now, secret] of attempts) assert.equal(await readProof(value, domain, secret, now), null, value);
  });

  it("doesn't trust a record that comes through an alias", async () => {
    const { record } = await createChallenge("example.com", SECRET, NOW);
    const zones: ZoneData[] = [
      { "_breach-horizon.example.com": { CNAME: ["attacker.net"] }, "attacker.net": { TXT: [record.value] } },
      { "example.com": {}, "*.example.com": { CNAME: ["attacker.net"] }, "attacker.net": { TXT: [record.value] } },
    ];
    for (const zone of zones) assert.equal(await recordPublished("example.com", record.value, client(zone)), "no");
  });

  it("accepts the owner's own wildcard, but never a record for another level", async () => {
    const { record } = await createChallenge("example.com", SECRET, NOW);
    assert.equal(await recordPublished("example.com", record.value, client({ "example.com": {}, "*.example.com": { TXT: [record.value] } })), "yes");
    const shop = await createChallenge("shop.example.com", SECRET, NOW);
    const delegated = client({ "example.com": {}, "_breach-horizon.shop.example.com": { TXT: [shop.record.value] } });
    assert.equal(await recordPublished("shop.example.com", shop.record.value, delegated), "yes");
    assert.equal(await recordPublished("example.com", shop.record.value, delegated), "no");
    assert.equal(await readProof(shop.proof, "example.com", SECRET, NOW), null); // whoever runs the shop doesn't run the company
  });

  it("doesn't treat a failed lookup as an answer", async () => {
    assert.equal(await recordPublished("example.com", "x", client({ zone: {}, failures: { "_breach-horizon.example.com TXT": "timeout" } })), "unknown");
  });
});

describe("opting out", () => {
  const shop = { domain: "shop.example.com", zone: "example.com" };
  it("works by DNS record, for the domain and everything under it", async () => {
    assert.equal(await optedOut(shop, [], client({ "example.com": {}, "_breach-horizon.example.com": { TXT: ["Opt-Out"] } })), "yes");
    assert.equal(await optedOut(shop, [], client({ "example.com": {}, "_breach-horizon.shop.example.com": { TXT: ["opt-out"] } })), "yes");
    assert.equal(await optedOut(shop, [], client({ "example.com": {} })), "no");
    const deep = { domain: "a.shop.example.com", zone: "example.com" };
    assert.equal(await optedOut(deep, [], client({ "example.com": {}, "_breach-horizon.shop.example.com": { TXT: ["opt-out"] } })), "yes"); // a level in between
    assert.equal(await optedOut(deep, ["shop.example.com"], client({})), "yes");
    assert.equal(await optedOut({ domain: "example.com", zone: "example.com" }, ["shop.example.com"], client({ "example.com": {} })), "no");
  });
  it("works by list, and stays unsure when DNS fails", async () => {
    assert.equal(await optedOut(shop, ["example.com"], client({})), "yes");
    assert.equal(await optedOut(shop, [], client({ zone: {}, failures: { "_breach-horizon.example.com TXT": "servfail" } })), "unknown");
  });
});

describe("bot challenge", () => {
  const VERIFY = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
  const pass = (reply: unknown, options: { secret?: string; development?: boolean; token?: unknown } = {}) =>
    passesTurnstile("token" in options ? options.token : "a-token", {
      secret: options.secret ?? "0x4AAAAAAA-real", hostname: "scan.example.net", action: "check", development: options.development ?? false,
      fetcher: fakeFetch({ [VERIFY]: reply instanceof Response || reply instanceof Error ? reply : Response.json(reply) }),
    });
  const good = { success: true, hostname: "scan.example.net", action: "check" };

  it("passes only a matching success", async () => {
    assert.equal(await pass(good), true);
    assert.equal(await pass({ ...good, success: false }), false);
    assert.equal(await pass({ ...good, hostname: "evil.net" }), false);
    assert.equal(await pass({ ...good, action: "verify" }), false);
    assert.equal(await pass({ ...good, success: "true" }), false);
  });

  it("fails closed", async () => {
    assert.equal(await pass(new Error("network")), false);
    assert.equal(await pass(new Response("<html>", { status: 502 })), false);
    assert.equal(await pass(Response.json(good, { status: 500 })), false);
    for (const token of [undefined, "", 5, {}, "x".repeat(3000)]) assert.equal(await pass(good, { token }), false);
  });

  it("accepts Cloudflare's test keys in development only", async () => {
    const secret = "1x0000000000000000000000000000000AA";
    assert.equal(await pass({ success: true, hostname: "example.com" }, { secret }), false);
    assert.equal(await pass({ success: true, hostname: "example.com" }, { secret, development: true }), true);
  });
});

describe("limits", () => {
  it("treats an IPv6 /64 as one visitor", () => {
    assert.equal(visitorOf("2001:DB8:0:1::5"), "2001:db8:0:1::/64");
    assert.equal(visitorOf("2001:db8::1:ffff:ffff:ffff:ffff"), "2001:db8:0:1::/64");
    assert.equal(visitorOf("2001:0db8:0000:0001:a:b:c:d"), "2001:db8:0:1::/64");
    assert.notEqual(visitorOf("2001:db8:0:2::5"), visitorOf("2001:db8:0:1::5"));
    assert.equal(visitorOf("198.51.100.7"), "198.51.100.7");
    assert.equal(visitorOf(null), "unknown");
  });

  it("names counters so nobody can tell whose they are, and changes the names daily", async () => {
    const keys: string[] = [];
    const store: LimitStore = { burst: async (key) => (keys.push(key), true), take: async (key, limit) => (keys.push(key), limit === DAILY.site) };
    await new Limits(store, SECRET, NOW).burst("198.51.100.7");
    assert.equal(await new Limits(store, SECRET, NOW).take("site", "example.com"), true);
    await new Limits(store, SECRET, NOW + DAY).take("site", "example.com");
    await new Limits(store, SECRET, NOW).take("owner", "example.com");
    assert.equal(new Set(keys).size, 4);
    for (const key of keys) assert.match(key, /^[\w-]{43}$/);
  });
});
