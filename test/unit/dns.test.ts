import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { addressesOf, isPublicAddress, onCloudflare } from "../../src/engine/address.ts";
import { dataOf, DnsClient, dohTransport, texts } from "../../src/engine/dns/client.ts";
import { canExist, decodeMessage, encodeName, encodeQuery, normalName, plainName } from "../../src/engine/dns/wire.ts";
import { answer, fakeDns, readQuestion } from "../support/dns.ts";
import { client, PUBLIC } from "../support/world.ts";

const v4 = (text: string) => Uint8Array.from(text.split(".").map(Number));
const v6 = (...groups: number[]) => Uint8Array.from(groups.flatMap((group) => [group >> 8, group & 0xff]));

describe("DNS messages", () => {
  it("round-trips every record type the checks use", async () => {
    const dns = client({
      "example.com": {
        A: ["93.184.215.14"], AAAA: ["2606:2800:21f:cb07::1"], NS: ["ns1.example.com"], MX: ["10 mail.example.com", "0 ."],
        TXT: ["v=spf1 -all", "x".repeat(600)], DS: ["12345 13"], CAA: ["issue letsencrypt.org"],
      },
      "www.example.com": { CNAME: ["example.com"] },
    });
    assert.equal(dataOf(await dns.lookup("example.com", "A"), "A")[0]?.address, "93.184.215.14");
    assert.equal(dataOf(await dns.lookup("example.com", "AAAA"), "AAAA")[0]?.address, "2606:2800:21f:cb07::1");
    assert.deepEqual(dataOf(await dns.lookup("example.com", "MX"), "MX").map(({ exchange }) => exchange), ["mail.example.com", "."]);
    assert.deepEqual(texts(await dns.lookup("example.com", "TXT")), ["v=spf1 -all", "x".repeat(600)]);
    assert.deepEqual(dataOf(await dns.lookup("example.com", "DS"), "DS"), [{ type: "DS", keyTag: 12345, algorithm: 13 }]);
    assert.deepEqual(dataOf(await dns.lookup("example.com", "CAA"), "CAA"), [{ type: "CAA", tag: "issue", value: "letsencrypt.org" }]);
    const www = await dns.lookup("www.example.com", "A");
    assert.deepEqual(www.aliases, ["example.com"]);
    assert.equal(www.outcome, "ok");
  });

  it("asks for validation, and switches it off only when told to", () => {
    assert.equal(readQuestion(encodeQuery("example.com", "NS")).checkingDisabled, false);
    assert.equal(readQuestion(encodeQuery("example.com", "NS", true)).checkingDisabled, true);
  });

  it("rejects names that can't exist", () => {
    assert.throws(() => encodeName("a..b"), RangeError);
    assert.throws(() => encodeName(`${"a".repeat(64)}.com`), RangeError);
    assert.throws(() => encodeName(Array(60).fill("abcd").join(".")), RangeError);
  });

  it("rejects compression loops, forward pointers and every truncation", () => {
    const head = [0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
    assert.throws(() => decodeMessage(Uint8Array.from([...head, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0])), RangeError); // points at itself
    assert.throws(() => decodeMessage(Uint8Array.from([...head, 0xc0, 40, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0])), RangeError);
    const whole = answer(encodeQuery("example.com", "TXT"), { zone: { "example.com": { TXT: ["v=spf1 -all"] } } });
    for (let size = 0; size < whole.length; size += 1) assert.throws(() => decodeMessage(whole.slice(0, size)), RangeError, `cut at ${size}`);
  });

  it("rejects a reply that says it was cut short, and ignores records outside the internet class", () => {
    const whole = answer(encodeQuery("example.com", "A"), { zone: { "example.com": { A: ["93.184.215.14"] } } });
    const cut = whole.slice();
    cut[2] = (cut[2] ?? 0) | 0x02;
    assert.throws(() => decodeMessage(cut), RangeError);
    const chaos = whole.slice();
    const classAt = 12 + 13 + 4 + 2 + 2 + 1; // header, name, type and class, pointer, type, then the low byte of the class
    assert.equal(chaos[classAt], 1);
    chaos[classAt] = 3;
    assert.deepEqual(decodeMessage(chaos).answers, []);
  });

  it("never crashes in an unexpected way on random damage", () => {
    const whole = answer(encodeQuery("example.com", "MX"), { zone: { "example.com": { MX: ["10 mail.example.com", "20 b.example.com"] } } });
    let seed = 7;
    const random = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
    for (let round = 0; round < 5000; round += 1) {
      const damaged = whole.slice();
      for (let i = 0; i < 3; i += 1) damaged[Math.floor(random() * damaged.length)] = Math.floor(random() * 256);
      try {
        decodeMessage(damaged);
      } catch (error) {
        assert.ok(error instanceof RangeError, String(error));
      }
    }
  });

  it("keeps hostile labels inert", () => {
    const label = [...new TextEncoder().encode("<img src=x>.\n")];
    const target = [label.length, ...label, 0];
    const message = Uint8Array.from([
      0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 0, 1, 0, 0, 0, 0, 0, target.length, ...target,
    ]);
    const record = decodeMessage(message).answers[0];
    assert.equal(record?.data.type === "CNAME" && record.data.target, "\\060img\\032src\\061x\\062\\046\\010");
  });

  it("asks for exactly the name it read, whatever bytes are in it", () => {
    for (let byte = 0; byte < 256; byte += 1) {
      const question = Uint8Array.from([0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 3, 0x78, byte, 0x79, 1, byte, 0, 0, 1, 0, 1]);
      const name = decodeMessage(question).question?.name ?? "";
      assert.match(name, /^(?:x(?:[a-z0-9_-]|\\\d{3})y)\.(?:[a-z0-9_*-]|\\\d{3})$/);
      assert.equal(normalName(name), name);
      const lower = byte >= 0x41 && byte <= 0x5a ? byte + 32 : byte;
      assert.deepEqual([...encodeQuery(name, "A").subarray(12, 19)], [3, 0x78, lower, 0x79, 1, lower, 0], name);
    }
  });

  it("doesn't confuse a backslash in someone's text with an escaped character", () => {
    assert.equal(plainName("A\\043b.Test."), "a\\092043b.test");
    assert.deepEqual(encodeName(plainName("a\\043b")), encodeName("a\\092043b"));
    assert.deepEqual([...encodeName("a\\043b")], [3, 0x61, 0x2b, 0x62, 0]);
    assert.equal(normalName("."), ".");
  });

  it("never repairs a name that can't exist", () => {
    for (const name of [".", "a.test..", "a..test", ".a.test", "..", `${"a".repeat(64)}.test`, Array.from({ length: 50 }, () => "abcde").join(".")]) {
      assert.equal(canExist(normalName(name)), false, name);
      assert.equal(normalName(normalName(name)), normalName(name), name);
    }
    for (const name of ["a.test", "a.test.", "_x.a.test", `${"a".repeat(63)}.test`]) assert.equal(canExist(normalName(name)), true, name);
  });
});

describe("DNS client", () => {
  it("asks once per question and records it once", async () => {
    const dns = client({ "example.com": { A: ["93.184.215.14"] } });
    await Promise.all([dns.lookup("example.com", "A"), dns.lookup("EXAMPLE.com", "A"), dns.lookup("example.com", "A")]);
    assert.deepEqual(dns.log, [{ name: "example.com", type: "A", outcome: "answered" }]);
  });

  it("finds names with unusual characters, and the root", async () => {
    const dns = client({ "mx+one.example.com": { A: ["93.184.215.14"] }, "a\\043b.test": { TXT: ["yes"] }, "": { NS: ["a.root-servers.net"] } });
    assert.equal((await dns.lookup("mx\\043one.example.com", "A")).outcome, "ok"); // as it comes out of a record
    assert.equal((await dns.lookup("mx+one.example.com", "A")).outcome, "ok");
    assert.equal((await dns.lookup(plainName("a\\043b.test"), "TXT")).outcome, "ok");
    assert.equal((await dns.lookup(".", "NS")).outcome, "ok");
    assert.equal(dns.log.length, 3); // both ways of writing the first name are one question
  });

  it("tells missing records, missing names and failures apart", async () => {
    const dns = client({
      zone: { "example.com": { A: ["93.184.215.14"] }, "deep.empty.example.com": { A: ["93.184.215.14"] } },
      failures: { "broken.example.com A": "servfail", "slow.example.com A": "timeout", "odd.example.com A": "garbage" },
    });
    const outcome = async (name: string, type: "A" | "MX" = "A") => (await dns.lookup(name, type)).outcome;
    assert.equal(await outcome("example.com", "MX"), "nodata");
    assert.equal(await outcome("empty.example.com"), "nodata"); // exists only because something is below it
    assert.equal(await outcome("missing.example.com"), "nxdomain");
    assert.equal(await outcome("broken.example.com"), "servfail");
    assert.equal(await outcome("slow.example.com"), "timeout");
    assert.equal(await outcome("odd.example.com"), "error");
  });

  it("retries a timeout once, but not a real answer", async () => {
    let calls = 0;
    const zone = { "example.com": { A: ["93.184.215.14"] } };
    const flaky = new DnsClient(async (message, signal) => {
      calls += 1;
      if (calls === 1) throw new DOMException("slow", "TimeoutError");
      return fakeDns({ zone })(message, signal);
    }, { limit: 5 });
    assert.equal((await flaky.lookup("example.com", "A")).outcome, "ok");
    assert.equal((await flaky.lookup("nothing.example.com", "A")).outcome, "nxdomain");
    assert.equal(calls, 3);
  });

  it("stops at the limit and says so", async () => {
    const dns = client({ "example.com": { A: ["93.184.215.14"] } }, 1);
    await dns.lookup("example.com", "A");
    assert.equal((await dns.lookup("example.com", "MX")).outcome, "limit");
    assert.equal(dns.log.at(-1)?.outcome, "not sent: request limit reached");
  });

  it("ignores an answer to a different question", async () => {
    const dns = new DnsClient(async () => answer(encodeQuery("other.com", "A"), { zone: { "other.com": { A: ["93.184.215.14"] } } }), { limit: 5 });
    assert.equal((await dns.lookup("example.com", "A")).outcome, "error");
    const silent = new DnsClient(async () => Uint8Array.from([0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]), { limit: 5 });
    assert.equal((await silent.lookup("example.com", "A")).outcome, "error"); // no question to match
  });

  it("refuses resolver replies that are too big or that redirect", async () => {
    const ask = (reply: () => Response) => {
      const sent: RequestInit[] = [];
      const fetcher = (async (_: unknown, init: RequestInit) => (sent.push(init), reply())) as typeof fetch;
      return { sent, outcome: async () => (await new DnsClient(dohTransport("https://dns.test/", fetcher), { limit: 1 }).lookup("example.com", "A")).outcome };
    };
    assert.equal(await ask(() => new Response(new Uint8Array(70_000))).outcome(), "error");
    const redirected = ask(() => new Response(null, { status: 302, headers: { location: "https://elsewhere.test/" } }));
    assert.equal(await redirected.outcome(), "error");
    assert.equal(redirected.sent[0]?.redirect, "manual");
  });

  it("never runs more than five lookups at once", async () => {
    let active = 0;
    let most = 0;
    const slow = new DnsClient(async (message, signal) => {
      most = Math.max(most, ++active);
      await new Promise((resolve) => setTimeout(resolve, 2));
      active -= 1;
      return fakeDns({ zone: { "example.com": {} } })(message, signal);
    }, { limit: 40 });
    await Promise.all(Array.from({ length: 30 }, (_, i) => slow.lookup(`n${i}.example.com`, "A")));
    assert.equal(most, 5);
  });
});

describe("public addresses", () => {
  it("refuses private, local, shared, documentation and reserved ranges", () => {
    for (const address of ["0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "255.255.255.255"]) {
      assert.equal(isPublicAddress(v4(address)), false, address);
    }
    for (const address of ["1.1.1.1", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "223.255.255.255"]) {
      assert.equal(isPublicAddress(v4(address)), true, address);
    }
  });

  it("only accepts ordinary public IPv6", () => {
    const refused = [
      v6(0, 0, 0, 0, 0, 0, 0, 1), v6(0, 0, 0, 0, 0, 0xffff, 0x7f00, 1), v6(0xfc00, 0, 0, 0, 0, 0, 0, 1), v6(0xfe80, 0, 0, 0, 0, 0, 0, 1),
      v6(0xff02, 0, 0, 0, 0, 0, 0, 1), v6(0x64, 0xff9b, 0, 0, 0, 0, 0x0a00, 1), v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), v6(0x2001, 0, 0, 0, 0, 0, 0, 1), v6(0x2002, 0x7f00, 1, 0, 0, 0, 0, 1),
    ];
    for (const address of refused) assert.equal(isPublicAddress(address), false, address.join("."));
    assert.equal(isPublicAddress(v6(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)), true);
    assert.equal(isPublicAddress(new Uint8Array(5)), false);
  });

  it("keeps a failed lookup separate from having no address", async () => {
    const dns = client({ zone: { "example.com": { TXT: ["x"] } }, failures: { "down.example.com *": "servfail" } });
    assert.deepEqual(await addressesOf(dns, "example.com"), { addresses: [], complete: true });
    assert.deepEqual(await addressesOf(dns, "down.example.com"), { addresses: [], complete: false });
  });

  it("knows Cloudflare's own addresses", () => {
    for (const address of ["104.16.0.1", "104.27.255.255", "172.64.0.1", "188.114.96.3"]) assert.equal(onCloudflare(v4(address)), true, address);
    for (const address of ["104.15.255.255", "104.28.0.0", PUBLIC]) assert.equal(onCloudflare(v4(address)), false, address);
  });
});
