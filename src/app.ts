import { mailRouting, providerOf } from "./engine/checks/dns.ts";
import { checkDkim } from "./engine/checks/dkim.ts";
import { evaluateSpf } from "./engine/checks/spf.ts";
import { CtClient } from "./engine/ct.ts";
import { DnsClient, type DnsTransport } from "./engine/dns/client.ts";
import { includesFresh } from "./engine/checks/web.ts";
import { checkServed, NAMES_PER_REVIEW, reviewNames, takeInventory } from "./engine/owner.ts";
import { CT_LIMIT, DNS_LIMIT, DomainNotFound, requestLog, ResolverUnavailable, RULES_VERSION, runReport, SITE_LIMIT, type Target } from "./engine/run.ts";
import { SiteClient, withinZone, type Fetcher, type OptOutCheck } from "./engine/site.ts";
import type { Dial } from "./engine/tls.ts";
import type { DirectRequest, Finding } from "./engine/types.ts";
import { readText } from "./engine/body.ts";
import { isDnsName, parseDomain } from "./guard/domain.ts";
import { Limits, visitorOf, type LimitStore } from "./guard/limits.ts";
import { createChallenge, optedOut, readProof, recordPublished } from "./guard/ownership.ts";
import { passesTurnstile } from "./guard/turnstile.ts";

/** The API. Everything it touches is passed in, so tests can run it without a network. */
export interface App {
  /** on: full reports. dns-only: no direct requests to any site. off: no checks at all. */
  mode: "on" | "dns-only" | "off";
  ownerChecks: boolean;
  development: boolean;
  secret: string;
  turnstile: { siteKey: string; secret: string };
  ctKey: string | undefined;
  optOuts: string[];
  fetcher: Fetcher;
  dnsTransport: DnsTransport;
  dial: Dial;
  limits: LimitStore;
  now: () => number;
}

class Refusal extends Error {
  override name = "Refusal";
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const MAX_BODY = 16 * 1024;
/** An owner step may search and wait longer than a report, because a full inventory reads several pages. */
const OWNER_CT_LIMIT = 12;
const OWNER_CT_PATIENCE = 30_000;

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "strict-transport-security": "max-age=31536000",
  "x-content-type-options": "nosniff",
  "x-robots-tag": "noindex",
};
const json = (status: number, body: unknown): Response => new Response(JSON.stringify(body, readable), { status, headers: HEADERS });

const LONGEST_TEXT = 2000;
const ROOM_FOR_NOTE = 30;

/**
 * Some of the text in a report comes from the checked domain. Invisible characters are spelled out,
 * because they can reverse or disguise what's shown. They're also a common mistake in DNS records.
 */
function readable(_key: string, value: unknown): unknown {
  if (typeof value !== "string") return value;
  const text = value.replace(/(?! )[\p{C}\p{Z}\p{DI}]/gu, (character) => `<U+${character.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")}>`);
  if (text.length <= LONGEST_TEXT) return text;
  const kept = LONGEST_TEXT - ROOM_FOR_NOTE;
  return `${text.slice(0, kept)}… (${text.length - kept} more characters)`;
}

export async function handle(request: Request, app: App): Promise<Response> {
  try {
    const { pathname } = new URL(request.url);
    if (pathname === "/api/config") {
      if (request.method !== "GET") throw new Refusal(405, "method", "Use GET.");
      return json(200, { siteKey: app.turnstile.siteKey, mode: app.mode, ownerChecks: app.ownerChecks && app.mode !== "off", rules: RULES_VERSION });
    }
    const route = own(ROUTES, pathname);
    if (!route) throw new Refusal(404, "not-found", "There's nothing here.");
    if (request.method !== "POST") throw new Refusal(405, "method", "Use POST.");
    return json(200, await route(request, app));
  } catch (error) {
    if (error instanceof Refusal) return json(error.status, { error: { code: error.code, message: error.message } });
    // Only the kind of error is logged. A message could contain the domain.
    console.error("request failed:", error instanceof Error ? error.name : "unknown");
    return json(500, { error: { code: "failed", message: "Something went wrong on our side. Try again in a minute." } });
  }
}

/** A plain lookup would also find built-in properties, such as "constructor". */
const own = <T>(table: Record<string, T>, key: unknown): T | undefined =>
  typeof key === "string" && Object.hasOwn(table, key) ? table[key] : undefined;

const ROUTES: Record<string, (request: Request, app: App) => Promise<unknown>> = {
  "/api/check": check,
  "/api/owner/challenge": challenge,
  "/api/owner/run": ownerStep,
};

async function check(request: Request, app: App): Promise<unknown> {
  const { body, target, limits, visitor } = await admit(request, app);
  await prove(request, app, body, "check");
  await spend(limits, visitor);

  const now = app.now();
  const dns = new DnsClient(app.dnsTransport, { limit: DNS_LIMIT });
  const optOut = optOutCheck(app, target, dns);
  const permission = await optOut(target.domain);
  if (permission === "yes") throw new Refusal(403, "opted-out", "The owner of this domain has asked us not to check it.");
  const openSite = async (): Promise<SiteClient | string> => {
    if (app.mode !== "on") return "Direct requests are paused right now, so we didn't contact the site.";
    if (permission !== "no") return "We couldn't look up whether the owner has opted out, so we didn't contact the site. Try again in a few minutes.";
    if (!(await limits.take("site", target.zone))) return "We limit how often we contact each site, so this report only uses public records. Try again tomorrow.";
    return new SiteClient({ fetcher: app.fetcher, dns, optedOut: optOut, zone: target.zone, limit: SITE_LIMIT, userAgent: userAgent(request, app) });
  };
  try {
    const report = await runReport(target, { dns, openSite, ct: certificates(app, CT_LIMIT), now });
    report.requests.services.unshift({ service: "Cloudflare Turnstile", purpose: "Bot check for your visit. We don't tell it which domain you entered.", outcome: "passed" });
    return { report };
  } catch (error) {
    if (error instanceof DomainNotFound) throw new Refusal(404, "no-such-domain", `${target.domain} isn't registered or has no DNS. Check the spelling.`);
    if (error instanceof ResolverUnavailable) throw new Refusal(503, "resolver", "The DNS service we rely on isn't answering for this domain. Try again in a few minutes.");
    throw error;
  }
}

async function challenge(request: Request, app: App): Promise<unknown> {
  if (!app.ownerChecks) throw new Refusal(503, "owner-off", "Owner checks are switched off right now.");
  const { body, target, limits, visitor } = await admit(request, app);
  await prove(request, app, body, "verify");
  await spend(limits, visitor);
  return { domain: target.domain, ...(await createChallenge(target.domain, app.secret, app.now())) };
}

async function ownerStep(request: Request, app: App): Promise<unknown> {
  if (!app.ownerChecks) throw new Refusal(503, "owner-off", "Owner checks are switched off right now.");
  const { body, target, limits, visitor } = await admit(request, app);
  const { domain } = target;
  const now = app.now();

  const expected = typeof body.proof === "string" ? await readProof(body.proof, domain, app.secret, now) : null;
  if (expected === null) throw new Refusal(403, "proof", "This verification has expired or belongs to another domain. Start again to get a new record.");
  const run = own(STEPS, body.step);
  if (!run) throw new Refusal(400, "step", "That isn't one of the owner checks.");
  if (!(await limits.take("attempts", visitor))) throw new Refusal(429, "limit", "You've reached today's limit. Come back tomorrow.");

  const dns = new DnsClient(app.dnsTransport, { limit: NAMES_PER_REVIEW + 8 });
  const published = await recordPublished(domain, expected, dns);
  if (published === "unknown") throw new Refusal(503, "resolver", "The DNS lookup for your record didn't get an answer. Try again in a minute.");
  if (published === "no") throw new Refusal(403, "record", "We can't see the TXT record yet. New records usually appear within minutes, but some take an hour.");
  const optOut = optOutCheck(app, target, dns);
  const permission = await optOut(domain);
  if (permission === "yes") throw new Refusal(403, "opted-out", "This domain has opted out of checks. Remove the opt-out record first.");
  if (permission === "unknown") throw new Refusal(503, "resolver", "We couldn't look up whether this domain has opted out. Try again in a minute.");
  // Counted only now, so someone without the record can't use up the owner's allowance, or everyone's.
  if (!(await limits.take("owner", target.zone))) throw new Refusal(429, "limit", "You've reached today's limit for owner checks on this domain. Come back tomorrow.");
  if (!(await limits.take("steps", "all"))) throw new Refusal(429, "busy", "We've reached today's limit for all visitors. Come back tomorrow.");

  const ct = certificates(app, OWNER_CT_LIMIT, OWNER_CT_PATIENCE);
  const direct: DirectRequest[] = [];
  const result = await run({ app, body, target, dns, optedOut: optOut, ct, now, direct });
  return { step: body.step, ...result, requests: requestLog(dns, ct, direct) };
}

interface Step {
  app: App;
  body: Record<string, unknown>;
  target: Target;
  dns: DnsClient;
  optedOut: OptOutCheck;
  ct: CtClient;
  now: number;
  direct: DirectRequest[];
}

const STEPS: Record<string, (step: Step) => Promise<Record<string, unknown>>> = {
  async inventory({ target, ct, now }) {
    const result = await takeInventory(target.domain, ct, now);
    if (!result.ok) throw new Refusal(503, "certificates", `We asked the certificate log search, but ${result.reason}. Try again later.`);
    return { inventory: result.inventory };
  },

  async names({ body, target, dns }) {
    const names = strings(body.names, NAMES_PER_REVIEW).map((name) => name.toLowerCase());
    if (names.some((name) => !isDnsName(name) || !withinZone(name, target.domain))) {
      throw new Refusal(400, "names", "Only names under the verified domain can be reviewed.");
    }
    return reviewNames(target.domain, names, dns);
  },

  async dkim({ body, target, dns }) {
    const selectors = strings(body.selectors ?? [], 5).map((selector) => selector.trim().toLowerCase()).filter(Boolean);
    if (selectors.some((selector) => selector.length > 100 || !isDnsName(selector))) {
      throw new Refusal(400, "selectors", "A selector contains only letters, digits, dots, hyphens and underscores.");
    }
    const [mx, spf] = await Promise.all([dns.lookup(target.domain, "MX"), evaluateSpf(target.domain, dns)]);
    const result = await checkDkim(target.domain, selectors, providerOf(mailRouting(mx), spf.includes), dns);
    return { findings: result.kind === "finding" ? [result.finding] : [] };
  },

  async tls({ app, target, dns, optedOut, ct, now, direct }) {
    if (app.mode !== "on") throw new Refusal(503, "site-off", "Direct requests are paused right now, so the live certificate check is off.");
    const results = await Promise.all([target.domain, `www.${target.domain}`].map((host) =>
      checkServed(host, { dns, optedOut, dial: app.dial, logged: () => ct.forHost(host, includesFresh(host, now)), now, log: direct })));
    return { findings: results.filter((result): result is Finding => result !== null) };
  },
};

interface Admitted {
  body: Record<string, unknown>;
  target: Target;
  limits: Limits;
  visitor: string;
}

/** Cheap checks that every request must pass before it can cost anything. */
async function admit(request: Request, app: App): Promise<Admitted> {
  if (app.mode === "off") throw new Refusal(503, "paused", "Checks are paused right now. Please come back later.");
  if (request.headers.get("origin") !== new URL(request.url).origin) throw new Refusal(403, "origin", "Use the form on the website.");
  if (!/^application\/json\s*(?:;|$)/i.test(request.headers.get("content-type") ?? "")) throw new Refusal(415, "type", "Send JSON.");

  const limits = new Limits(app.limits, app.secret, app.now());
  const visitor = visitorOf(request.headers.get("cf-connecting-ip"));
  if (!(await limits.burst(visitor))) throw new Refusal(429, "slow-down", "That's a lot of requests. Wait a minute, then try again.");

  const text = await readText(new Response(request.body), MAX_BODY);
  if (text === null) throw new Refusal(413, "size", "That request is too large.");
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = null;
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw new Refusal(400, "json", "That request isn't valid JSON.");
  const fields = body as Record<string, unknown>;
  const parsed = parseDomain(typeof fields.domain === "string" ? fields.domain : "");
  if (!parsed.ok) throw new Refusal(400, "domain", parsed.reason);
  return { body: fields, target: parsed.target, limits, visitor };
}

/** The visitor has to accept the terms and pass the bot challenge. */
async function prove(request: Request, app: App, body: Record<string, unknown>, action: string): Promise<void> {
  if (body.authorized !== true) throw new Refusal(400, "terms", "Confirm that you own this domain or have permission to check it.");
  const passed = await passesTurnstile(body.token, {
    secret: app.turnstile.secret, hostname: new URL(request.url).hostname, action, development: app.development, fetcher: app.fetcher,
  });
  if (!passed) throw new Refusal(403, "challenge", "The bot check didn't pass. Reload the page and try again.");
}

async function spend(limits: Limits, visitor: string): Promise<void> {
  if (!(await limits.take("visitor", visitor))) throw new Refusal(429, "limit", "You've reached today's limit. Come back tomorrow.");
  if (!(await limits.take("service", "all"))) throw new Refusal(429, "busy", "We've reached today's limit for all visitors. Come back tomorrow.");
}

/** Deployed, it names the page that explains these requests. A local copy has no public page to name. */
const userAgent = (request: Request, app: App): string =>
  app.development ? "BreachHorizon/0.1 (local development)" : `BreachHorizon/0.1 (+${new URL(request.url).origin}/scanner)`;

/** Asked again for every name we're about to contact, because a single name can opt out on its own. */
const optOutCheck = (app: App, { zone }: Target, dns: DnsClient): OptOutCheck => (host) => optedOut({ domain: host, zone }, app.optOuts, dns);

const certificates = (app: App, limit: number, patienceMs?: number): CtClient => new CtClient({ fetcher: app.fetcher, apiKey: app.ctKey, limit, patienceMs });

function strings(value: unknown, most: number): string[] {
  if (!Array.isArray(value) || value.length > most || !value.every((item) => typeof item === "string")) {
    throw new Refusal(400, "list", `Send a list of at most ${most} names.`);
  }
  return value;
}
