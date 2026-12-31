import { readText } from "./body.ts";
import type { Fetcher } from "./site.ts";
import type { ServiceRequest } from "./types.ts";

/** Certificate Transparency lookups through SSLMate's Certificate Search API. */

const ENDPOINT = "https://api.certspotter.com/v1/issuances";
const MAX_BYTES = 1_000_000;
const PAGES_PER_HOST = 3;
const STRANGE = "the answer wasn't in the expected format";
/** Shared by the count and the inventory: without a complete list, seeing no names proves nothing. */
export const NO_NAMES = "the answer held no names we could use";

export interface Issuance {
  names: string[];
  issuer: string;
  notBefore: number;
  notAfter: number;
  revoked: boolean;
}

export type CtResult =
  /** complete: the search ran out of certificates, and we could read every one. */
  | { ok: true; issuances: Issuance[]; complete: boolean }
  | { ok: false; reason: string };

type Batch = { ok: true; items: unknown[] } | { ok: false; reason: string; passing: boolean };

export interface CtOptions {
  fetcher: Fetcher;
  apiKey: string | undefined;
  /** Most requests to send, retries included. */
  limit: number;
  /** Longest wait for one search, all its pages together. On a bad day the service needs ten seconds for one answer. */
  patienceMs?: number;
}

export class CtClient {
  readonly log: ServiceRequest[] = [];
  private readonly options: CtOptions;
  private readonly patienceMs: number;
  private remaining: number;

  constructor(options: CtOptions) {
    this.options = options;
    this.patienceMs = options.patienceMs ?? 12_000;
    this.remaining = options.limit;
  }

  /**
   * Unexpired certificates that cover exactly this name, wildcards included. The oldest come first,
   * so this reads on until it has seen enough.
   */
  forHost(host: string, enough: (found: Issuance[]) => boolean): Promise<CtResult> {
    return this.collect({ domain: host, match_wildcards: "true" }, PAGES_PER_HOST, "Certificates logged for this name", enough);
  }

  /** Unexpired certificates for the domain and everything under it. */
  forTree(domain: string, pages: number): Promise<CtResult> {
    return this.collect({ domain, include_subdomains: "true" }, pages, "Certificates logged under this domain", () => false);
  }

  private async collect(
    query: Record<string, string>, pages: number, purpose: string, enough: (found: Issuance[]) => boolean,
  ): Promise<CtResult> {
    const until = Date.now() + this.patienceMs;
    const issuances: Issuance[] = [];
    const partial = (reason: string): CtResult => (issuances.length > 0 ? { ok: true, issuances, complete: false } : { ok: false, reason });
    let unread = false;
    let after: string | null = null;
    for (let page = 0; page < pages; page += 1) {
      const url = new URL(ENDPOINT);
      for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
      url.searchParams.append("expand", "dns_names");
      url.searchParams.append("expand", "issuer");
      if (after !== null) url.searchParams.set("after", after);
      const batch = await this.request(url, purpose, until);
      if (!batch.ok) return partial(batch.reason);
      // The API documents no page size, so only an empty page proves the end.
      if (batch.items.length === 0) return { ok: true, issuances, complete: !unread };
      const parsed = batch.items.flatMap((item) => parseIssuance(item) ?? []);
      if (parsed.length === 0) return partial(STRANGE);
      unread ||= parsed.length < batch.items.length || parsed.some(({ whole }) => !whole);
      issuances.push(...parsed.map(({ issuance }) => issuance));
      const next = lastId(batch.items);
      if (enough(issuances) || next === null || next === after) break;
      after = next;
    }
    return { ok: true, issuances, complete: false };
  }

  /** One retry, only for passing trouble that shows up early. After a long wait, another one isn't worth it. */
  private async request(url: URL, purpose: string, until: number): Promise<Batch> {
    const started = Date.now();
    const first = await this.attempt(url, purpose, until);
    const early = Date.now() - started < this.patienceMs / 6;
    return first.ok || !first.passing || !early ? first : this.attempt(url, purpose, until);
  }

  private async attempt(url: URL, purpose: string, until: number): Promise<Batch> {
    const { fetcher, apiKey } = this.options;
    if (this.remaining <= 0) return { ok: false, reason: "the request limit was reached", passing: false };
    const left = until - Date.now();
    if (left < this.patienceMs / 10) return { ok: false, reason: "the service was too slow", passing: false };
    this.remaining -= 1;
    const fail = (reason: string, passing = false): Batch => {
      this.log.push({ service: "SSLMate certificate search", purpose, outcome: reason });
      return { ok: false, reason, passing };
    };
    try {
      const response = await fetcher(url.href, {
        headers: { accept: "application/json", ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}) },
        redirect: "manual",
        signal: AbortSignal.timeout(left),
      });
      if (response.status === 429) return fail("the hourly allowance is used up");
      if (response.status === 503) return fail("the service is too busy right now", true);
      if (!response.ok) return fail(`the service returned ${response.status}`, response.status >= 500);
      const body = await readText(response, MAX_BYTES);
      if (body === null) return fail("the answer was too large to read");
      const items: unknown = JSON.parse(body);
      if (!Array.isArray(items)) return fail(STRANGE);
      this.log.push({ service: "SSLMate certificate search", purpose, outcome: "answered" });
      return { ok: true, items };
    } catch (error) {
      if (error instanceof SyntaxError) return fail(STRANGE);
      const timedOut = error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
      return fail(timedOut ? "the service timed out" : "the service couldn't be reached", true);
    }
  }
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null;

function lastId(items: unknown[]): string | null {
  const last = items.at(-1);
  return isObject(last) && typeof last.id === "string" ? last.id : null;
}

/** Returns null for anything unusable, so a malformed entry can't become a finding. whole: we could read every name. */
function parseIssuance(item: unknown): { issuance: Issuance; whole: boolean } | null {
  if (!isObject(item) || !Array.isArray(item.dns_names)) return null;
  if (typeof item.not_before !== "string" || typeof item.not_after !== "string") return null;
  const notBefore = Date.parse(item.not_before);
  const notAfter = Date.parse(item.not_after);
  if (Number.isNaN(notBefore) || Number.isNaN(notAfter)) return null;
  const names = item.dns_names
    .filter((name): name is string => typeof name === "string")
    .map((name) => name.toLowerCase())
    .filter((name) => /^(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)+$/.test(name));
  if (names.length === 0) return null;
  const issuer = isObject(item.issuer) ? (item.issuer.friendly_name ?? item.issuer.name) : undefined;
  return {
    whole: names.length === item.dns_names.length,
    issuance: { names, issuer: typeof issuer === "string" ? issuer.slice(0, 100) : "Unknown issuer", notBefore, notAfter, revoked: item.revoked === true },
  };
}

/** Does a certificate name (possibly a wildcard) cover this host? */
export const covers = (name: string, host: string): boolean =>
  name === host || (name.startsWith("*.") && host.slice(host.indexOf(".") + 1) === name.slice(2));
