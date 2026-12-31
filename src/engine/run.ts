import { addressesOf, hasNoAddress } from "./address.ts";
import { blindSpots } from "./blindspots.ts";
import { readText } from "./body.ts";
import { checkAddress, checkCaa, checkDnssec, checkMail, checkNameServers, mailRouting, providerOf, type Validation } from "./checks/dns.ts";
import { checkDmarc, discoverDmarc, fullyEnforced, interpret } from "./checks/dmarc.ts";
import { checkSpf, evaluateSpf } from "./checks/spf.ts";
import { checkBimi, checkMtaSts, readAnnouncement, type PolicyFetch } from "./checks/transport.ts";
import { checkCertificate, checkHeaders, checkHsts, checkHttps, checkSecurityTxt, includesFresh, type FileFetch, type WebState } from "./checks/web.ts";
import { NO_NAMES, type CtClient, type CtResult } from "./ct.ts";
import type { DnsClient } from "./dns/client.ts";
import { discard, fetchHomepage, withinZone, type SiteClient } from "./site.ts";
import { plural, skipped, type CheckResult, type DirectRequest, type Finding, type Footprint, type Report, type RequestLog, type Status } from "./types.ts";

/** Change this whenever a rule changes, so two reports can be compared fairly. */
export const RULES_VERSION = "2026-12-31";

/**
 * Most requests one public report may send. With the bot check they add up to 48, and a free
 * Worker gets 50 for each visitor request.
 */
export const DNS_LIMIT = 36;
export const CT_LIMIT = 6;
/** Sent to the domain itself: the homepage, two redirects, security.txt and the MTA-STS policy. */
export const SITE_LIMIT = 5;

const FILE_BYTES = 64 * 1024;

export interface Target {
  /** The name being checked, in ASCII. */
  domain: string;
  /** The registrable domain it belongs to. */
  zone: string;
}

export interface ReportInputs {
  dns: DnsClient;
  ct: CtClient | null;
  /** Called only when there's something to request. A sentence means "don't", and says why. */
  openSite: () => Promise<SiteClient | string>;
  now: number;
}

export class DomainNotFound extends Error {
  override name = "DomainNotFound";
}
export class ResolverUnavailable extends Error {
  override name = "ResolverUnavailable";
}

/**
 * Confirms that the domain exists. If the resolver only answers with validation off, the rest of
 * the report runs that way. "broken" also needs the resolver's own word that validation failed.
 */
export async function openZone(target: Target, dns: DnsClient): Promise<{ validation: Validation }> {
  let validation: Validation = "normal";
  let lookup = await dns.lookup(target.zone, "NS");
  if (lookup.outcome === "servfail") {
    const { bogus } = lookup;
    dns.checkingDisabled = true;
    lookup = await dns.lookup(target.zone, "NS");
    if (lookup.outcome === "ok" || lookup.outcome === "nodata") validation = bogus ? "broken" : "unclear";
    else dns.checkingDisabled = false;
  }
  if (lookup.outcome === "nxdomain") throw new DomainNotFound();
  if (lookup.outcome !== "ok" && lookup.outcome !== "nodata") throw new ResolverUnavailable();
  if (target.domain !== target.zone) {
    const { outcome, aliases } = await dns.lookup(target.domain, "A");
    // An alias to a name that's gone gets the same answer, but then this name does exist.
    if (outcome === "nxdomain" && aliases.length === 0) throw new DomainNotFound();
  }
  return { validation };
}

export async function runReport(target: Target, inputs: ReportInputs): Promise<Report> {
  const { dns, ct, now } = inputs;
  const { domain, zone } = target;
  const { validation } = await openZone(target, dns);

  const [apex, mx, spf, nameServers, ds, sts, bimi, dmarc] = await Promise.all([
    addressesOf(dns, domain),
    dns.lookup(domain, "MX"),
    evaluateSpf(domain, dns),
    dns.lookup(zone, "NS"),
    dns.lookup(zone, "DS"),
    dns.lookup(`_mta-sts.${domain}`, "TXT"),
    dns.lookup(`default._bimi.${domain}`, "TXT"),
    discoverDmarc(domain, dns),
  ]);

  let host = domain;
  let addresses = apex;
  if (hasNoAddress(apex)) {
    const www = await addressesOf(dns, `www.${domain}`);
    if (!hasNoAddress(www)) {
      host = `www.${domain}`;
      addresses = www;
    }
  }
  const siteHost = hasNoAddress(addresses) ? null : host;

  const routing = mailRouting(mx);
  const provider = providerOf(routing, spf.includes);
  // Only the domain's own words count. Suggesting p=reject to a domain that does send would lose real mail.
  const sendsNoMail = routing.state === "refused" && spf.nobody;
  const wantsPolicy = routing.state === "hosts" && readAnnouncement(sts) === "valid";

  const [direct, hostCertificates, treeCertificates] = await Promise.all([
    contactSite(inputs.openSite, target, siteHost, wantsPolicy),
    siteHost === null || ct === null ? null : ct.forHost(siteHost, includesFresh(siteHost, now)),
    ct === null ? null : ct.forTree(domain, 1),
  ]);

  const governing = dmarc.found === null ? null : interpret(dmarc.found.record, dmarc.found.at !== domain);
  const dmarcUnsure = dmarc.uncertain && dmarc.found?.at !== domain;

  const results: CheckResult[] = [
    checkDmarc(domain, dmarc, provider, sendsNoMail),
    checkSpf(domain, spf, provider, domain !== zone),
    checkMtaSts(domain, sts, routing, direct.policy),
    sendsNoMail
      ? skipped({ id: "bimi", title: "BIMI", reason: "It only applies to domains that send email." })
      : checkBimi(domain, bimi, dmarcUnsure ? null : governing !== null && fullyEnforced(governing)),
    checkHttps(direct.web),
    checkCertificate(siteHost, hostCertificates, now),
    checkDnssec(zone, nameServers, ds, validation),
    await checkMail(domain, routing, dns),
    checkNameServers(zone, nameServers),
    checkAddress(host, addresses),
    await checkCaa(domain, dns),
    checkHsts(direct.web),
    ...checkHeaders(direct.web),
    checkSecurityTxt(direct.web, direct.securityTxt, now),
  ];

  return {
    schema: 1,
    rules: RULES_VERSION,
    domain,
    checkedAt: new Date(now).toISOString(),
    ...summarise(results),
    mail: provider,
    footprint: countNames(domain, treeCertificates),
    blindSpots: blindSpots(provider),
    requests: requestLog(dns, ct, direct.log),
  };
}

export function requestLog(dns: DnsClient, ct: CtClient | null, direct: DirectRequest[]): RequestLog {
  return {
    dns: [...dns.log],
    services: [
      { service: "Cloudflare DNS (1.1.1.1)", purpose: "Every DNS lookup listed here", outcome: plural(dns.log.length, "lookup") },
      ...(ct?.log ?? []),
    ],
    direct: [...direct],
  };
}

const ORDER: Status[] = ["action", "review", "unknown", "healthy"];

/** Checks are listed in order of importance, so a stable sort by status keeps the priorities. */
export function summarise(results: CheckResult[]): Pick<Report, "counts" | "coverage" | "findings" | "optional" | "skipped"> {
  const findings: Finding[] = results.flatMap((result) => (result.kind === "finding" ? [result.finding] : []));
  const optional = results.flatMap((result) => (result.kind === "optional" ? [result.item] : []));
  const count = (status: Status) => findings.filter((item) => item.status === status).length;
  const counts = { action: count("action"), review: count("review"), unknown: count("unknown"), healthy: count("healthy") };
  const applicable = findings.length + optional.length;
  return {
    counts,
    coverage: { completed: applicable - counts.unknown, applicable },
    findings: findings.sort((a, b) => ORDER.indexOf(a.status) - ORDER.indexOf(b.status)),
    optional,
    skipped: results.flatMap((result) => (result.kind === "skipped" ? [result.check] : [])),
  };
}

function countNames(domain: string, ct: CtResult | null): Footprint {
  if (ct === null) return { names: null, detail: "The certificate log search is switched off." };
  if (!ct.ok) return { names: null, detail: `We asked the certificate log search, but ${ct.reason}.` };
  const names = new Set(ct.issuances.flatMap((item) => item.names).filter((name) => withinZone(name.replace(/^\*\./, ""), domain)));
  if (names.size === 0 && !ct.complete) return { names: null, detail: `We asked the certificate log search, but ${NO_NAMES}.` };
  return {
    names: names.size,
    detail: names.size === 0
      ? `The public logs show no current certificate for ${domain} or anything under it.`
      : "Anyone can look these names up, so treat every one as visible. We only show them to a verified owner. Some may no longer be in use.",
  };
}

interface DirectResults {
  web: WebState;
  securityTxt: FileFetch | null;
  policy: PolicyFetch | null;
  log: DirectRequest[];
}

async function contactSite(
  openSite: ReportInputs["openSite"], target: Target, siteHost: string | null, wantsPolicy: boolean,
): Promise<DirectResults> {
  const nothing: DirectResults = { web: { kind: "none" }, securityTxt: null, policy: null, log: [] };
  if (siteHost === null && !wantsPolicy) return nothing;
  const site = await openSite();
  if (typeof site === "string") {
    return {
      ...nothing,
      ...(siteHost === null ? {} : { web: { kind: "withheld", reason: site } }),
      ...(wantsPolicy ? { policy: { kind: "unknown", reason: site } } : {}),
    };
  }

  const readPolicy = async (): Promise<PolicyFetch | null> => {
    if (!wantsPolicy) return null;
    // A redirect isn't followed here: the standard forbids it.
    const file = await readFile(site, new URL(`https://mta-sts.${target.domain}/.well-known/mta-sts.txt`), 0);
    if (file.kind === "read") return file;
    if (file.certain) return { kind: "broken", reason: file.reason };
    return { kind: "unknown", reason: file.kind === "failed" ? `We asked for the policy file, but ${file.reason}.` : `We didn't ask for the policy file because ${file.reason}.` };
  };
  const readWeb = async (): Promise<Pick<DirectResults, "web" | "securityTxt">> => {
    if (siteHost === null) return nothing;
    const homepage = await fetchHomepage(site, siteHost, target.zone);
    const web: WebState = { kind: "requested", homepage };
    if (homepage.kind === "not-sent" || homepage.kind === "failed" || homepage.kind === "dead-end") {
      return { web, securityTxt: { kind: "not-sent", reason: "the homepage didn't answer", certain: false } };
    }
    return { web, securityTxt: await readFile(site, new URL(`https://${homepage.host}/.well-known/security.txt`), 1) };
  };
  const [web, policy] = await Promise.all([readWeb(), readPolicy()]);
  return { web: web.web, securityTxt: web.securityTxt, policy, log: site.log };
}

async function readFile(site: SiteClient, url: URL, redirects: number): Promise<FileFetch> {
  const result = await site.get(url, "text/plain,*/*;q=0.1");
  if (result.kind === "refused") return { kind: "not-sent", reason: result.reason, certain: result.certain };
  if (result.kind === "failed") return { kind: "failed", reason: result.reason, certain: result.tls === "certificate" };
  const { response } = result;
  const location = response.headers.get("location");
  if (redirects > 0 && response.status >= 300 && response.status < 400 && location !== null && URL.canParse(location, url)) {
    discard(response);
    return readFile(site, new URL(location, url), redirects - 1);
  }
  const body = await readText(response, FILE_BYTES).catch(() => null);
  if (body === null) return { kind: "failed", reason: "the file was too large or cut short", certain: false };
  return { kind: "read", host: url.hostname, status: response.status, contentType: response.headers.get("content-type") ?? "", body };
}
