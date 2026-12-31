import { X509Certificate } from "node:crypto";
import { addressesOf, hasNoAddress, onCloudflare } from "./address.ts";
import { day, daysLeft, longestLasting, renewalWindow } from "./checks/web.ts";
import { covers, NO_NAMES, type CtClient, type CtResult } from "./ct.ts";
import type { DnsClient } from "./dns/client.ts";
import { plainName } from "./dns/wire.ts";
import { reasonToStayAway, withinZone, type OptOutCheck } from "./site.ts";
import { readPresented, TlsError, type Dial, type Presented } from "./tls.ts";
import { list, plural, type DirectRequest, type Finding, type Inventory, type NameReview } from "./types.ts";

/** Checks that only run for someone who has proved control of the domain with a TXT record. */

export const MAX_NAMES = 2000;

export async function takeInventory(domain: string, ct: CtClient, now: number): Promise<{ ok: true; inventory: Inventory } | { ok: false; reason: string }> {
  const result = await ct.forTree(domain, 8);
  if (!result.ok) return result;
  const names = new Map<string, { issuers: Set<string>; expires: number }>();
  const issuers = new Map<string, number>();
  let full = false;
  for (const item of result.issuances) {
    if (item.notAfter <= now) continue;
    issuers.set(item.issuer, (issuers.get(item.issuer) ?? 0) + 1);
    for (const name of item.names) {
      // A shared certificate can list other people's domains. Those are none of our business.
      if (!withinZone(name.replace(/^\*\./, ""), domain)) continue;
      let entry = names.get(name);
      if (!entry) {
        if (names.size === MAX_NAMES) {
          full = true;
          continue;
        }
        entry = { issuers: new Set(), expires: 0 };
        names.set(name, entry);
      }
      entry.issuers.add(item.issuer);
      entry.expires = Math.max(entry.expires, item.notAfter);
    }
  }
  if (names.size === 0 && !result.complete) return { ok: false, reason: NO_NAMES };
  // Compared from the right, so each name sits next to its neighbors.
  const sorted = [...names].map(([name, entry]) => ({ name, entry, key: name.split(".").reverse().join(".") })).sort((a, b) => (a.key < b.key ? -1 : 1));
  return {
    ok: true,
    inventory: {
      complete: result.complete && !full,
      names: sorted.map(({ name, entry }) => ({ name, issuers: [...entry.issuers].sort(), expires: new Date(entry.expires).toISOString().slice(0, 10) })),
      issuers: [...issuers].map(([issuer, certificates]) => ({ issuer, certificates })).sort((a, b) => b.certificates - a.certificates),
    },
  };
}

/**
 * Services where an abandoned name could be claimed by someone else.
 * "gone": the name stops resolving when the resource is deleted, so DNS shows the problem.
 * "always": the name resolves whether or not the resource exists, so only the owner can tell.
 */
const SERVICES: { suffix: string; name: string; resolves: "gone" | "always" }[] = [
  { suffix: ".azurewebsites.net", name: "Azure App Service", resolves: "gone" },
  { suffix: ".cloudapp.net", name: "Azure Cloud Services", resolves: "gone" },
  { suffix: ".cloudapp.azure.com", name: "Azure virtual machines", resolves: "gone" },
  { suffix: ".trafficmanager.net", name: "Azure Traffic Manager", resolves: "gone" },
  { suffix: ".azureedge.net", name: "Azure CDN", resolves: "gone" },
  { suffix: ".azurefd.net", name: "Azure Front Door", resolves: "gone" },
  { suffix: ".blob.core.windows.net", name: "Azure Storage", resolves: "gone" },
  { suffix: ".web.core.windows.net", name: "Azure Storage", resolves: "gone" },
  { suffix: ".azure-api.net", name: "Azure API Management", resolves: "gone" },
  { suffix: ".azurecontainer.io", name: "Azure Container Instances", resolves: "gone" },
  { suffix: ".azurestaticapps.net", name: "Azure Static Web Apps", resolves: "gone" },
  { suffix: ".elasticbeanstalk.com", name: "AWS Elastic Beanstalk", resolves: "gone" },
  { suffix: ".amazonaws.com", name: "AWS", resolves: "always" },
  { suffix: ".cloudfront.net", name: "AWS CloudFront", resolves: "always" },
  { suffix: ".github.io", name: "GitHub Pages", resolves: "always" },
  { suffix: ".herokudns.com", name: "Heroku", resolves: "always" },
  { suffix: ".herokuapp.com", name: "Heroku", resolves: "always" },
  { suffix: ".myshopify.com", name: "Shopify", resolves: "always" },
  { suffix: ".netlify.app", name: "Netlify", resolves: "always" },
  { suffix: ".zendesk.com", name: "Zendesk", resolves: "always" },
];

export const NAMES_PER_REVIEW = 40;

/** Looks at DNS only. The services themselves are never contacted, and nothing is ever claimed. */
export async function reviewNames(domain: string, names: string[], dns: DnsClient): Promise<{ names: NameReview[]; findings: Finding[] }> {
  const reviewed = await Promise.all(
    names.map(async (name): Promise<NameReview> => {
      const lookup = await dns.lookup(name, "A");
      const target = lookup.aliases.at(-1) ?? null;
      const service = target === null ? undefined : SERVICES.find(({ suffix }) => target.endsWith(suffix));
      const base = { name, target, service: service?.name ?? null };
      if (lookup.outcome === "nxdomain") {
        if (target === null) return { ...base, state: "not-in-dns" };
        return { ...base, state: withinZone(target, domain) ? "broken-alias" : "possibly-dangling" };
      }
      if (lookup.outcome !== "ok" && lookup.outcome !== "nodata") return { ...base, state: "unknown" };
      if (service?.resolves === "always") return { ...base, state: "needs-review" };
      return { ...base, state: lookup.outcome === "ok" ? "resolves" : "no-ipv4" };
    }),
  );
  const findings = reviewed.filter(({ state }) => state === "possibly-dangling" || state === "broken-alias").map((item): Finding => {
    const outside = item.state === "possibly-dangling";
    return {
      id: `dangling:${item.name}`,
      area: "dns",
      status: outside ? "action" : "review",
      title: outside ? `${item.name} may be a dangling record` : `${item.name} points to a name that doesn't exist`,
      observed: `It's an alias for ${item.target}${item.service ? ` (${item.service})` : ""}, which no longer exists in DNS.`,
      evidence: [{ label: "CNAME", value: `${item.name} → ${item.target}` }],
      limits: "DNS shows the target is gone. It doesn't show whether someone else could claim it, and we don't test that.",
      ...(outside ? { why: "If someone else claims the old target, they control what appears under your name." } : {}),
      fix: ["Find out whether the service is still in use.", "If it isn't, delete the DNS record. If it is, restore the target."],
      caution: "Delete the DNS record before you delete the service it points to, so there's never a gap.",
      owner: "DNS host and whoever set up the service",
      verify: `Look up ${item.name} and confirm it's gone or resolves again.`,
      references: item.service?.startsWith("Azure")
        ? [{ label: "Prevent subdomain takeover in Azure", url: "https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover" }]
        : [],
    };
  });
  return { names: reviewed, findings };
}

interface CertificateFacts {
  names: string[];
  issuer: string;
  selfSigned: boolean;
  notBefore: number;
  notAfter: number;
}

export function certificateFacts(der: Uint8Array): CertificateFacts | null {
  try {
    const certificate = new X509Certificate(der);
    const field = (key: string) => new RegExp(`^${key}=(.+)$`, "m").exec(certificate.issuer)?.[1];
    const notBefore = Date.parse(certificate.validFrom);
    const notAfter = Date.parse(certificate.validTo);
    if (Number.isNaN(notBefore) || Number.isNaN(notAfter)) return null;
    return {
      names: [...(certificate.subjectAltName ?? "").matchAll(/DNS:([^,\s"]+)/g)].map((match) => plainName((match[1] ?? "").toLowerCase())),
      issuer: field("O") ?? field("CN") ?? "Unknown issuer",
      selfSigned: certificate.issuer === certificate.subject,
      notBefore,
      notAfter,
    };
  } catch {
    return null;
  }
}

export interface ServedInputs {
  dns: DnsClient;
  optedOut: OptOutCheck;
  dial: Dial;
  /** The log search has a small allowance, so it's only called once there's a certificate to compare with. */
  logged: () => Promise<CtResult>;
  now: number;
  log: DirectRequest[];
}

/** Reads the certificate a host serves right now, and compares it with what the public logs hold. */
export async function checkServed(host: string, { dns, optedOut, dial, logged, now, log }: ServedInputs): Promise<Finding | null> {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: `served-certificate:${host}`,
    area: "https",
    evidence: [],
    limits: "This reads what one server at one address presents. It doesn't check whether browsers trust the issuer, and other servers for the same name may differ.",
    owner: "Web host or website administrator",
    verify: `Open https://${host} and look at the certificate's expiry date in your browser.`,
  };
  const unknown = (observed: string): Finding => ({ ...base, status: "unknown", title: `We couldn't read the certificate at ${host}`, observed });

  const [away, found] = await Promise.all([reasonToStayAway(host, optedOut), addressesOf(dns, host)]);
  if (hasNoAddress(found)) return null;
  if (away !== null) return unknown(`We didn't connect because ${away}.`);
  const { addresses, complete } = found;
  if (addresses.some((address) => !address.public)) return unknown("It points to a private address, so we didn't connect.");
  if (!complete) return unknown("Its address couldn't be looked up.");
  const target = addresses.find((address) => address.bytes.length === 4);
  if (!target) return unknown("It only has an IPv6 address, which this check doesn't support yet.");
  if (onCloudflare(target.bytes)) return unknown("It's behind Cloudflare, whose network doesn't accept raw connections from this tool. Look at the certificate in your browser instead.");

  let presented: Presented;
  try {
    presented = await readPresented(dial, target.text, host);
    log.push({ request: `TLS ${host}:443 (${target.text})`, outcome: "certificate read, then closed" });
  } catch (error) {
    if (!(error instanceof TlsError)) throw error;
    const reason = error.message;
    log.push({ request: `TLS ${host}:443 (${target.text})`, outcome: reason });
    return unknown(`We tried ${target.text}, but ${reason}.`);
  }
  const { protocol, chain } = presented;
  const facts = certificateFacts(chain[0] ?? new Uint8Array());
  if (facts === null) return unknown("The server sent a certificate that couldn't be read.");

  const days = Math.floor((facts.notAfter - now) / 86_400_000);
  const known = await logged();
  const newer = known.ok ? longestLasting(known.issuances, host, now) : null;
  const renewed = newer !== null && newer.notAfter > facts.notAfter + 86_400_000;
  const evidence = [
    { label: "Issued by", value: facts.issuer },
    { label: "Valid", value: `${day(facts.notBefore)} to ${day(facts.notAfter)}` },
    { label: "Names", value: facts.names.slice(0, 8).join(", ") + (facts.names.length > 8 ? ` and ${facts.names.length - 8} more` : "") },
    { label: "Connection", value: protocol },
    ...(renewed && newer ? [{ label: "Newest on record", value: `${newer.issuer}, valid until ${day(newer.notAfter)}` }] : []),
  ];
  const why = "Visitors get a full-page warning, and apps and integrations stop connecting.";
  const install = renewed ? ["A newer certificate has already been issued. Install it and restart or reload the web server."] : ["Renew the certificate and install it.", "Set up automatic renewal."];

  if (facts.notAfter <= now) {
    return { ...base, evidence, why, fix: install, status: "action", title: `${host} serves an expired certificate`, observed: `It ran out on ${day(facts.notAfter)}.${renewed ? " A newer one exists but isn't installed here." : ""}` };
  }
  if (facts.notBefore > now) {
    return { ...base, evidence, why, status: "action", title: `${host} serves a certificate that isn't valid yet`, observed: `It starts on ${day(facts.notBefore)}.`, fix: ["Install a certificate that's valid now.", "Check the clock on the machine that issued it."] };
  }
  if (!facts.names.some((name) => covers(name, host))) {
    return { ...base, evidence, why, status: "action", title: `The certificate at ${host} is for a different name`, observed: `It covers ${list(facts.names.slice(0, 3)) || "no names at all"}, not ${host}.`, fix: [`Install a certificate that includes ${host}.`] };
  }
  if (facts.selfSigned) {
    return { ...base, evidence, why, status: "action", title: `${host} serves a self-signed certificate`, observed: "No certificate authority vouches for it, so browsers reject it.", fix: ["Install a certificate from a public authority. Free ones are fine."] };
  }
  const window = renewalWindow(facts.notBefore, facts.notAfter);
  const left = facts.notAfter - now;
  if (left <= window.review) {
    return {
      ...base, evidence, why, fix: install, status: left <= window.action || renewed ? "action" : "review",
      title: renewed ? `The renewed certificate isn't installed at ${host}` : `The certificate at ${host} expires ${daysLeft(days)}`,
      observed: `The server still presents one that runs out on ${day(facts.notAfter)}.${renewed && newer ? ` A newer one, valid until ${day(newer.notAfter)}, has been issued.` : ""}`,
    };
  }
  if (chain.length === 1) {
    return {
      ...base, evidence, status: "review", title: `${host} doesn't send its intermediate certificate`,
      observed: "The server presents only its own certificate, not the one that links it to a trusted authority.",
      why: "Browsers often fill the gap themselves. Mail servers, apps and older devices may refuse to connect.",
      fix: ["Install the full chain. Certificate authorities often call that file fullchain or a CA bundle."],
    };
  }
  return { ...base, evidence, status: "healthy", title: `${host} serves a current certificate`, observed: `It's valid for another ${plural(days, "day")}.` };
}
