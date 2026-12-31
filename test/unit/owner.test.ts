import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import { after, describe, it } from "node:test";
import tls from "node:tls";
import { CtClient, type CtResult } from "../../src/engine/ct.ts";
import { checkServed, MAX_NAMES, reviewNames, takeInventory } from "../../src/engine/owner.ts";
import type { Dial } from "../../src/engine/tls.ts";
import type { DirectRequest } from "../../src/engine/types.ts";
import { createCertificate, type TestCertificate } from "../support/certificate.ts";
import { client, DAY, fakeFetch, issuance, NOW, PUBLIC } from "../support/world.ts";

describe("certificate inventory", () => {
  const inventory = async (...pages: unknown[][]) => {
    let index = 0;
    const fetcher = fakeFetch({ "https://api.certspotter.com/v1/issuances": () => Response.json(pages[index++] ?? []) });
    const result = await takeInventory("example.com", new CtClient({ fetcher, apiKey: undefined, limit: 12 }), NOW);
    assert.ok(result.ok);
    return result.inventory;
  };

  it("keeps names under the verified domain and drops everyone else's", async () => {
    const { names, issuers, complete } = await inventory([
      issuance(1, ["example.com", "www.example.com", "customer-of-the-same-host.net", "notexample.com"], NOW - DAY, NOW + 30 * DAY),
      issuance(2, ["*.example.com", "www.example.com"], NOW - DAY, NOW + 60 * DAY, "Other CA"),
    ]);
    assert.deepEqual(names.map(({ name }) => name), ["example.com", "*.example.com", "www.example.com"]);
    assert.deepEqual(names.find(({ name }) => name === "www.example.com"), { name: "www.example.com", issuers: ["Example CA", "Other CA"], expires: "2027-03-01" });
    assert.equal(issuers.length, 2);
    assert.equal(complete, true);
  });

  it("leaves out expired certificates", async () => {
    assert.deepEqual((await inventory([issuance(1, ["old.example.com"], NOW - 90 * DAY, NOW - DAY)])).names, []);
  });

  it("stops at a sensible number of names, and says so", async () => {
    const many = Array.from({ length: MAX_NAMES + 5 }, (_, i) => `n${i}.example.com`);
    const { names, complete } = await inventory([issuance(1, many, NOW - DAY, NOW + 30 * DAY)]);
    assert.deepEqual([names.length, complete], [MAX_NAMES, false]);
  });
});

describe("dangling names", () => {
  it("sorts every name into the right state, using DNS alone", async () => {
    const dns = client({
      zone: {
        "example.com": { A: [PUBLIC] }, "www.example.com": { CNAME: ["example.com"] },
        "old.example.com": { CNAME: ["old-app.azurewebsites.net"] }, "azurewebsites.net": {},
        "alias.example.com": { CNAME: ["gone.example.com"] },
        "docs.example.com": { CNAME: ["example.github.io"] }, "example.github.io": { A: [PUBLIC] },
        "slow.example.com": { A: [PUBLIC] }, "six.example.com": { AAAA: ["2606:2800::1"] },
      },
      failures: { "slow.example.com A": "timeout" },
    });
    const { names, findings } = await reviewNames("example.com", ["www", "old", "alias", "docs", "slow", "retired", "six"].map((label) => `${label}.example.com`), dns);
    assert.deepEqual(names.map(({ state }) => state), ["resolves", "possibly-dangling", "broken-alias", "needs-review", "unknown", "not-in-dns", "no-ipv4"]);
    assert.deepEqual(findings.map(({ id, status }) => [id, status]), [["dangling:old.example.com", "action"], ["dangling:alias.example.com", "review"]]);
    assert.match(findings[0]?.observed ?? "", /old-app\.azurewebsites\.net \(Azure App Service\)/);
  });
});

describe("the certificate a server presents", () => {
  const open: { close(): unknown }[] = [];
  after(() => open.forEach((item) => item.close()));

  const intermediate = createCertificate({ names: ["ca.test"], issuer: "Root CA", notBefore: NOW - DAY, notAfter: NOW + DAY });

  async function check(certificate: TestCertificate | null, options: { logged?: CtResult; address?: string; alone?: boolean } = {}) {
    let dialed: string[] = [];
    let dial: Dial = async (address) => {
      dialed.push(address);
      throw new Error("refused");
    };
    if (certificate) {
      const server = tls.createServer({ key: certificate.key, cert: options.alone ? certificate.pem : certificate.pem + intermediate.pem });
      server.on("connection", (socket: net.Socket) => open.push({ close: () => socket.destroy() }));
      server.on("tlsClientError", () => undefined);
      open.push(server);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      dial = async (address) => {
        dialed.push(address);
        const socket = net.connect((server.address() as net.AddressInfo).port, "127.0.0.1");
        await once(socket, "connect");
        const chunks = socket[Symbol.asyncIterator]();
        return {
          write: async (bytes) => void socket.write(bytes),
          read: async () => (await chunks.next()).value as Uint8Array,
          close: async () => void socket.destroy(),
        };
      };
    }
    const log: DirectRequest[] = [];
    const dns = client({ "example.com": { A: [options.address ?? PUBLIC] } });
    const finding = await checkServed("example.com", { dns, optedOut: async () => "no", dial, logged: async () => options.logged ?? { ok: false, reason: "off" }, now: NOW, log });
    return { finding, log, dialed };
  }
  const certificate = (from: number, to: number, more: { names?: string[]; issuer?: string } = {}) =>
    createCertificate({ names: ["example.com"], notBefore: NOW + from * DAY, notAfter: NOW + to * DAY, ...more });

  it("labels each situation", async () => {
    const cases: [TestCertificate, string, RegExp][] = [
      [certificate(-10, 80), "healthy", /current certificate/], [certificate(-100, -1), "action", /expired/], [certificate(2, 90), "action", /isn't valid yet/],
      [certificate(-10, 80, { names: ["other.com"] }), "action", /different name/], [certificate(-10, 80, { issuer: "example.com" }), "action", /self-signed/],
      [certificate(-80, 10), "review", /expires in 10 days/], [certificate(-88, 2), "action", /expires in 2 days/],
    ];
    for (const [served, status, title] of cases) {
      const { finding } = await check(served);
      assert.equal(finding?.status, status, String(title));
      assert.match(finding?.title ?? "", title);
    }
  });

  it("notices a renewed certificate that was never installed", async () => {
    const logged: CtResult = { ok: true, complete: true, issuances: [{ names: ["example.com"], issuer: "Example CA", notBefore: NOW - DAY, notAfter: NOW + 89 * DAY, revoked: false }] };
    const { finding } = await check(certificate(-80, 10), { logged });
    assert.equal(finding?.title, "The renewed certificate isn't installed at example.com");
    assert.equal(finding?.status, "action");
  });

  it("connects to the address it checked, and lists the connection", async () => {
    const { dialed, log } = await check(certificate(-10, 80));
    assert.deepEqual(dialed, [PUBLIC]);
    assert.deepEqual(log, [{ request: `TLS example.com:443 (${PUBLIC})`, outcome: "certificate read, then closed" }]);
  });

  it("never connects to a private address, or to Cloudflare, which refuses these connections", async () => {
    for (const [address, reason] of [["10.0.0.5", /private address/], ["104.16.1.1", /behind Cloudflare/]] as const) {
      const { finding, dialed } = await check(null, { address });
      assert.equal(finding?.status, "unknown");
      assert.match(finding?.observed ?? "", reason);
      assert.deepEqual(dialed, []);
    }
  });

  it("notices when the server leaves out its intermediate certificate", async () => {
    const { finding } = await check(certificate(-10, 80), { alone: true });
    assert.deepEqual([finding?.status, /intermediate/.test(finding?.title ?? "")], ["review", true]);
    assert.match((await check(certificate(-10, 80, { issuer: "example.com" }), { alone: true })).finding?.title ?? "", /self-signed/);
  });

  it("doesn't call a refused connection a problem", async () => {
    const { finding } = await check(null);
    assert.equal(finding?.status, "unknown");
    assert.doesNotMatch(finding?.observed ?? "", /Cloudflare/);
  });
});
