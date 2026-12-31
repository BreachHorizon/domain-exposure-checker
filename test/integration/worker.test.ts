import assert from "node:assert/strict";
import { after, describe, it } from "node:test";
import { convertV4MiniflareOptions, Miniflare, Response as WorkerResponse, type Request as WorkerRequest } from "miniflare";
import type { Finding, Report } from "../../src/engine/types.ts";
import { answer, type ZoneData } from "../support/dns.ts";
import { CT, goodRoutes, goodZone } from "../support/sites.ts";
import type { Route } from "../support/world.ts";

/** The bundled Worker in Cloudflare's own runtime. Nothing leaves this machine: every request it sends is answered here. */

const ORIGIN = "https://scan.example.net";
const running: Miniflare[] = [];
after(() => Promise.all(running.map((worker) => worker.dispose())));

interface Outgoing {
  url: string;
  headers: Record<string, string>;
}

function start(options: { zone?: ZoneData; vars?: Record<string, string>; burst?: number } = {}) {
  const zone = options.zone ?? goodZone();
  const routes: Record<string, Route> = goodRoutes();
  const sent: Outgoing[] = [];
  const outside = async (request: WorkerRequest): Promise<WorkerResponse> => {
    sent.push({ url: request.url, headers: Object.fromEntries(request.headers) });
    if (request.url === "https://cloudflare-dns.com/dns-query") {
      return new WorkerResponse(answer(new Uint8Array(await request.arrayBuffer()), { zone, signed: ["example.com"] }));
    }
    if (request.url === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      const { response } = (await request.json()) as { response: string };
      return WorkerResponse.json({ success: response !== "bad", hostname: "scan.example.net", action: response });
    }
    const route = routes[request.url] ?? (request.url.startsWith(CT) ? routes[CT] : undefined);
    if (!route || route instanceof Error) throw new Error(`unexpected request to ${request.url}`);
    const reply = typeof route === "function" ? await route(request.url) : route.clone();
    const body = await reply.text();
    return new WorkerResponse(body === "" ? null : body, { status: reply.status, headers: Object.fromEntries(reply.headers) });
  };
  const worker = new Miniflare(convertV4MiniflareOptions({
    modules: true, scriptPath: "dist/worker/worker.js", compatibilityDate: "2026-12-01", compatibilityFlags: ["nodejs_compat", "global_fetch_strictly_public"],
    durableObjects: { COUNTER: { className: "Counter", useSQLite: true } },
    ratelimits: { BURST: { namespace_id: "1", simple: { limit: options.burst ?? 100, period: 60 } } },
    bindings: {
      ENVIRONMENT: "preview", SERVICE_MODE: "on", OWNER_CHECKS: "on", TURNSTILE_SITE_KEY: "0x4AAAAAAA-site",
      APP_SECRET: "a-test-secret-that-is-long-enough-to-use", TURNSTILE_SECRET: "0x4AAAAAAA-real", ...options.vars,
    },
    assets: { directory: "dist/site", binding: "ASSETS", run_worker_first: ["/api/*"], routerConfig: { has_user_worker: true }, assetConfig: { not_found_handling: "404-page" } },
    outboundService: outside,
  }));
  running.push(worker);
  const post = async (path: string, body: unknown) => {
    const response = await worker.dispatchFetch(`${ORIGIN}${path}`, {
      method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json", origin: ORIGIN, "cf-connecting-ip": "198.51.100.7" },
    });
    return { status: response.status, body: (await response.json()) as Record<string, unknown> & { error?: { code: string }; report?: Report; findings?: Finding[] } };
  };
  const check = (domain = "example.com") => post("/api/check", { domain, authorized: true, token: "check" });
  const toSite = () => sent.filter(({ url }) => new URL(url).hostname.endsWith("example.com"));
  return { worker, zone, sent, post, check, toSite };
}

describe("the deployed Worker", () => {
  it("produces the same report as the engine does on its own", async () => {
    const { check, toSite, sent } = start();
    const { status, body } = await check();
    assert.equal(status, 200, JSON.stringify(body));
    assert.deepEqual(body.report?.counts, { action: 0, review: 0, unknown: 0, healthy: 13 });
    assert.deepEqual(toSite().map(({ url }) => url).sort(), [
      "https://example.com/", "https://mta-sts.example.com/.well-known/mta-sts.txt", "https://www.example.com/", "https://www.example.com/.well-known/security.txt",
    ]);
    for (const { headers } of toSite()) assert.equal(headers["user-agent"], `BreachHorizon/0.1 (+${ORIGIN}/scanner)`);
    assert.ok(sent.length <= 50, `${sent.length} outgoing requests, and the free plan allows 50`);
    assert.ok(!JSON.stringify(sent).includes("198.51.100.7"), "the visitor's address must not leave the Worker");
  });

  it("remembers its limits between requests", async () => {
    const { check, toSite } = start();
    for (let i = 0; i < 4; i += 1) assert.equal((await check()).status, 200);
    assert.equal(toSite().length, 12); // three reports of four requests, then none
  });

  it("slows down bursts", async () => {
    const { check } = start({ burst: 2 });
    const codes = [];
    for (let i = 0; i < 3; i += 1) codes.push((await check()).status);
    assert.deepEqual(codes, [200, 200, 429]);
  });

  it("runs the owner checks end to end", async () => {
    const { post, zone } = start();
    const challenge = (await post("/api/owner/challenge", { domain: "example.com", authorized: true, token: "verify" })).body as unknown as { proof: string; record: { name: string; value: string } };
    const run = (step: string, more = {}) => post("/api/owner/run", { domain: "example.com", proof: challenge.proof, step, ...more });
    assert.equal((await run("inventory")).body.error?.code, "record");
    zone[challenge.record.name] = { TXT: [challenge.record.value] };
    assert.equal((await run("inventory")).status, 200);
    assert.equal((await run("names", { names: ["www.example.com"] })).status, 200);
    assert.equal((await run("dkim", { selectors: ["mail2026"] })).body.findings?.[0]?.status, "review");
    // A private address, so the socket is never opened and the test stays on this machine.
    zone["example.com"] = { ...zone["example.com"], A: ["10.0.0.5"] };
    const tls = await run("tls");
    assert.deepEqual(tls.body.findings?.map(({ status }) => status), ["unknown", "unknown"]);
  });

  it("stays closed until its secrets are set, and when a switch is misspelled", async () => {
    assert.equal((await start({ vars: { APP_SECRET: "short" } }).check()).body.error?.code, "setup");
    assert.equal((await start({ vars: { TURNSTILE_SECRET: "" } }).check()).body.error?.code, "setup");
    assert.equal((await start({ vars: { TURNSTILE_SITE_KEY: "" } }).check()).body.error?.code, "setup");
    assert.equal((await start({ vars: { SERVICE_MODE: "On" } }).check()).body.error?.code, "paused");
    assert.equal((await start({ vars: { TURNSTILE_SECRET: "1x0000000000000000000000000000000AA" } }).check()).body.error?.code, "challenge");
  });
});
