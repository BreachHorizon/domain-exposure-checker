import { CtClient } from "../src/engine/ct.ts";
import { DnsClient } from "../src/engine/dns/client.ts";
import { CT_LIMIT, DNS_LIMIT, runReport, SITE_LIMIT } from "../src/engine/run.ts";
import { SiteClient } from "../src/engine/site.ts";
import type { Report } from "../src/engine/types.ts";
import { optedOut } from "../src/guard/ownership.ts";
import { fakeDns } from "../test/support/dns.ts";
import { CT } from "../test/support/sites.ts";
import { DAY, fakeFetch, html, issuance, NOW, onePage, PUBLIC, redirect } from "../test/support/world.ts";

/** The sample on the website: a made-up company, checked by the real engine. */
export async function sampleReport(): Promise<Report> {
  const domain = "harborlight.example";
  const dns = new DnsClient(fakeDns({
    zone: {
      [domain]: {
        A: [PUBLIC], NS: ["ns1.dns-host.example", "ns2.dns-host.example"], MX: ["0 harborlight-example.mail.protection.outlook.com"],
        TXT: ["v=spf1 include:spf.protection.outlook.com include:old-newsletter.example -all"],
      },
      [`www.${domain}`]: { CNAME: [domain] },
      [`_dmarc.${domain}`]: { TXT: [`v=DMARC1; p=none; rua=mailto:dmarc@${domain}`] },
      "spf.protection.outlook.com": { TXT: ["v=spf1 ip4:40.92.0.0/15 -all"] },
      "harborlight-example.mail.protection.outlook.com": { A: ["52.101.8.32"] },
      "old-newsletter.example": { A: [PUBLIC] },
    },
    failures: { [`default._bimi.${domain} TXT`]: "timeout" },
  }), { limit: DNS_LIMIT });
  const names = ["shop", "vpn", "mail", "staging", "files", "booking"].map((label) => `${label}.${domain}`);
  const fetcher = fakeFetch({
    [`https://${domain}/`]: redirect(`https://www.${domain}/`),
    [`https://www.${domain}/`]: html({ "x-content-type-options": "nosniff", "x-frame-options": "SAMEORIGIN" }),
    [`https://www.${domain}/.well-known/security.txt`]: new Response("Not found", { status: 404 }),
    [CT]: onePage([issuance(1, [domain, `www.${domain}`], NOW - 81 * DAY, NOW + 9 * DAY), ...names.map((name, i) => issuance(i + 2, [name], NOW - 30 * DAY, NOW + 60 * DAY))]),
  });
  const openSite = async () => new SiteClient({ fetcher, dns, optedOut: (host) => optedOut({ domain: host, zone: domain }, [], dns), zone: domain, userAgent: "sample", limit: SITE_LIMIT });
  const report = await runReport({ domain, zone: domain }, { dns, openSite, ct: new CtClient({ fetcher, apiKey: undefined, limit: CT_LIMIT }), now: NOW });
  // The engine only accepts public addresses. The page shows one that's reserved for examples.
  return JSON.parse(JSON.stringify(report).replaceAll(PUBLIC, "203.0.113.10")) as Report;
}
