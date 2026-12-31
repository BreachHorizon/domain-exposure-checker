import { DnsClient } from "../../src/engine/dns/client.ts";
import type { Fetcher } from "../../src/engine/site.ts";
import type { CheckResult, Finding, Status } from "../../src/engine/types.ts";
import { fakeDns, type FakeDns, type ZoneData } from "./dns.ts";

/** An ordinary public address. Nothing in the tests connects to it. */
export const PUBLIC = "93.184.215.14";
export const NOW = Date.parse("2026-12-31T12:00:00Z");
export const DAY = 86_400_000;

export const client = (data: FakeDns | ZoneData, limit = 60): DnsClient =>
  new DnsClient(fakeDns("zone" in data ? (data as FakeDns) : { zone: data as ZoneData }), { limit });

/** The finding inside a result, failing the test when it's something else. */
export function found(result: CheckResult): Finding {
  if (result.kind !== "finding") throw new Error(`expected a finding, got ${JSON.stringify(result)}`);
  return result.finding;
}
export const statusOf = (result: CheckResult): Status | "optional" | "skipped" => (result.kind === "finding" ? result.finding.status : result.kind);

export interface Sent {
  url: string;
  init: RequestInit;
}

export type Route = Response | ((url: string) => Response | Promise<Response>) | Error;

/** Answers from a list of URLs, and records everything it's asked for. An unlisted URL is an error. */
export function fakeFetch(routes: Record<string, Route>): Fetcher & { sent: Sent[] } {
  const sent: Sent[] = [];
  const fetcher = async (url: string, init: RequestInit = {}): Promise<Response> => {
    sent.push({ url, init });
    const route = routes[url] ?? routes[url.split("?")[0] ?? ""];
    if (route === undefined) throw new Error(`unexpected request to ${url}`);
    if (route instanceof Error) throw route;
    return typeof route === "function" ? route(url) : route.clone();
  };
  return Object.assign(fetcher, { sent });
}

export const html = (headers: Record<string, string> = {}, status = 200): Response =>
  new Response("<!doctype html><title>Hello</title>", { status, headers: { "content-type": "text/html; charset=utf-8", ...headers } });
export const redirect = (location: string, status = 301): Response => new Response(null, { status, headers: { location } });

/** A certificate search with one page of results. */
export const onePage = (entries: unknown[]) => (url: string): Response => Response.json(new URL(url).searchParams.has("after") ? [] : entries);

/** One entry in the format the certificate search returns. */
export const issuance = (id: number, names: string[], from: number, to: number, issuer = "Example CA") => ({
  id: String(id), dns_names: names, issuer: { friendly_name: issuer }, revoked: false,
  not_before: new Date(from).toISOString(), not_after: new Date(to).toISOString(),
});
