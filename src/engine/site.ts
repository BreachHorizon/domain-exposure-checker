import { addressesOf } from "./address.ts";
import type { DnsClient } from "./dns/client.ts";
import { plainName } from "./dns/wire.ts";
import type { DirectRequest } from "./types.ts";

export type Fetcher = (url: string, init: RequestInit) => Promise<Response>;

export type SiteResult =
  | { kind: "response"; response: Response }
  /** A safety rule stopped the request before it was sent. certain: nobody else could complete it either. */
  | { kind: "refused"; reason: string; certain: boolean }
  | { kind: "failed"; reason: string; tls: "certificate" | "handshake" | null };

/** Has the owner of this name asked us to stay away? "unknown" means the lookup failed. */
export type OptOutCheck = (host: string) => Promise<"yes" | "no" | "unknown">;

/** Why we have to leave a name alone, or null when we may contact it. */
export async function reasonToStayAway(host: string, optedOut: OptOutCheck): Promise<string | null> {
  const answer = await optedOut(host);
  if (answer === "no") return null;
  return answer === "yes" ? `${host} has opted out of our checks` : `we couldn't look up whether ${host} has opted out`;
}

export interface SiteOptions {
  fetcher: Fetcher;
  dns: DnsClient;
  optedOut: OptOutCheck;
  userAgent: string;
  /** Requests never leave this registrable domain. */
  zone: string;
  limit: number;
  timeoutMs?: number;
}

export const withinZone = (host: string, zone: string): boolean => host === zone || host.endsWith(`.${zone}`);

/** Letters, digits, hyphens and underscores. Every host we contact is one of these, so its name is safe to show. */
const ORDINARY_HOST = /^[\w-]+(?:\.[\w-]+)*$/;

/** A redirect can lead to any name. The URL parser only lets an address through between brackets. */
const shown = ({ hostname, port }: URL): string => `${hostname.startsWith("[") ? hostname : plainName(hostname)}${port && `:${port}`}`;

/**
 * Statuses Cloudflare's network returns when it can't complete a Worker's request.
 * Hosts it doesn't proxy are always contacted in strict mode, so 526 means the certificate failed.
 */
const EDGE_FAILURE: Record<number, { reason: string; tls: "certificate" | "handshake" | null }> = {
  520: { reason: "the server sent an invalid reply", tls: null },
  521: { reason: "the server refused the connection", tls: null },
  522: { reason: "the connection timed out", tls: null },
  523: { reason: "the server is unreachable", tls: null },
  524: { reason: "the server took too long to answer", tls: null },
  525: { reason: "the secure handshake failed", tls: "handshake" },
  526: { reason: "the certificate couldn't be verified", tls: "certificate" },
  530: { reason: "the address didn't resolve", tls: null },
};

/** The only code that sends HTTP requests to the domain being checked. */
export class SiteClient {
  readonly log: DirectRequest[] = [];
  private readonly options: SiteOptions;
  private remaining: number;

  constructor(options: SiteOptions) {
    this.options = options;
    this.remaining = options.limit;
  }

  async get(url: URL, accept: string): Promise<SiteResult> {
    const { fetcher, dns, optedOut, zone, userAgent, timeoutMs = 7000 } = this.options;
    const refuse = (reason: string, certain = false): SiteResult => ({ kind: "refused", reason, certain });
    if (url.protocol !== "https:" || url.port !== "") return refuse("we only request HTTPS on its normal port");
    if (!ORDINARY_HOST.test(url.hostname)) return refuse("that isn't a normal host name");
    if (!withinZone(url.hostname, zone)) return refuse("it's on another domain");

    // Every hop is looked up and checked first. Cloudflare's network also refuses private addresses
    // when it connects, which covers a name that changes its answer in between.
    const [away, { addresses, complete }] = await Promise.all([reasonToStayAway(url.hostname, optedOut), addressesOf(dns, url.hostname)]);
    if (away !== null) return refuse(away);
    const hidden = addresses.filter((address) => !address.public).length;
    // With one public address, or half an answer, visitors may still get through.
    if (hidden > 0) return refuse(hidden === addresses.length ? "it points to a private address" : "one of its addresses is private", complete && hidden === addresses.length);
    if (!complete) return refuse("its address couldn't be looked up");
    if (addresses.length === 0) return refuse("it has no address", true);
    // Checked last, because another request may have gone out during the lookups.
    if (this.remaining <= 0) return refuse("the request limit was reached");
    this.remaining -= 1;
    const target = new URL(url);
    target.username = "";
    target.password = "";
    target.hash = "";
    const request = `GET ${target.href.length > 200 ? `${target.href.slice(0, 200)}…` : target.href}`;
    try {
      const response = await fetcher(target.href, {
        method: "GET",
        redirect: "manual",
        cache: "no-store",
        headers: { "user-agent": userAgent, accept },
        signal: AbortSignal.timeout(timeoutMs),
      });
      const failure = EDGE_FAILURE[response.status];
      if (failure) {
        discard(response);
        this.log.push({ request, outcome: failure.reason });
        return { kind: "failed", ...failure };
      }
      this.log.push({ request, outcome: `${response.status}` });
      return { kind: "response", response };
    } catch (error) {
      const timedOut = error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
      const certificate = !timedOut && error instanceof Error && /certificate/i.test(`${error.message} ${String(error.cause ?? "")}`);
      const reason = timedOut ? "the connection timed out" : certificate ? "the certificate couldn't be verified" : "the connection failed";
      this.log.push({ request, outcome: reason });
      return { kind: "failed", reason, tls: certificate ? "certificate" : null };
    }
  }
}

/** Not awaited: a slow server must not be able to hold up the report. */
export function discard(response: Response): void {
  response.body?.cancel().catch(() => undefined);
}

export type Homepage =
  | { kind: "page"; host: string; status: number; headers: Headers }
  | { kind: "elsewhere"; host: string; to: string; headers: Headers }
  | { kind: "insecure"; host: string; to: string; headers: Headers }
  /** It redirects within the domain, to a name nobody can reach (dead-end) or one we left alone (not-followed). */
  | { kind: "dead-end" | "not-followed"; host: string; to: string; reason: string; headers: Headers }
  | { kind: "failed"; host: string; reason: string; tls: "certificate" | "handshake" | null }
  | { kind: "not-sent"; reason: string };

const REDIRECTS_FOLLOWED = 2;

/** Requests the homepage the way a browser would, following at most two redirects within the domain. */
export async function fetchHomepage(site: SiteClient, host: string, zone: string): Promise<Homepage> {
  let url = new URL(`https://${host}/`);
  let previous: { host: string; headers: Headers } | null = null;
  for (let hop = 0; ; hop += 1) {
    const result = await site.get(url, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5");
    if (result.kind === "refused") {
      const { reason, certain } = result;
      return previous === null ? { kind: "not-sent", reason } : { kind: certain ? "dead-end" : "not-followed", ...previous, to: shown(url), reason };
    }
    if (result.kind === "failed") return { kind: "failed", host: url.hostname, reason: result.reason, tls: result.tls };
    const { response } = result;
    discard(response); // only the headers matter
    const location = response.headers.get("location");
    if (response.status < 300 || response.status > 399 || location === null) {
      return { kind: "page", host: url.hostname, status: response.status, headers: response.headers };
    }
    previous = { host: url.hostname, headers: response.headers };
    if (!URL.canParse(location, url)) return { kind: "not-followed", ...previous, to: "an address we can't read", reason: "it isn't valid" };
    const next: URL = new URL(location, url);
    const to = shown(next);
    if (next.protocol === "http:") return { kind: "insecure", ...previous, to };
    if (next.protocol !== "https:") return { kind: "not-followed", ...previous, to: `a ${next.protocol} link`, reason: "it isn't a web address" };
    if (!withinZone(next.hostname.replace(/\.$/, ""), zone)) return { kind: "elsewhere", ...previous, to };
    if (hop === REDIRECTS_FOLLOWED) return { kind: "not-followed", ...previous, to, reason: `we stop after ${REDIRECTS_FOLLOWED} redirects` };
    url = next;
  }
}
