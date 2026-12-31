import { DAY, html, issuance, NOW, onePage, PUBLIC, redirect, type Route } from "./world.ts";
import type { ZoneData } from "./dns.ts";

/** A small company that has done most things right. */
export const CT = "https://api.certspotter.com/v1/issuances";

export const goodZone = (): ZoneData => ({
  "example.com": {
    NS: ["ns1.dns-host.net", "ns2.dns-host.net"], A: [PUBLIC], MX: ["0 example-com.mail.protection.outlook.com"], DS: ["2371 13"],
    TXT: ["v=spf1 include:spf.protection.outlook.com -all"], CAA: ["issue letsencrypt.org"],
  },
  "www.example.com": { CNAME: ["example.com"] },
  "_dmarc.example.com": { TXT: ["v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"] },
  "_mta-sts.example.com": { TXT: ["v=STSv1; id=20261201"] },
  "mta-sts.example.com": { A: [PUBLIC] },
  "spf.protection.outlook.com": { TXT: ["v=spf1 ip4:40.92.0.0/15 -all"] },
  "example-com.mail.protection.outlook.com": { A: ["52.101.8.32"] },
});

export const certificatesFor = (domain: string) => [
  issuance(1, [domain, `www.${domain}`], NOW - 20 * DAY, NOW + 70 * DAY),
  issuance(2, [`hidden-project.${domain}`, "someone-else.net"], NOW - 10 * DAY, NOW + 80 * DAY, "Other CA"),
];

export const goodRoutes = (): Record<string, Route> => ({
  "https://example.com/": redirect("https://www.example.com/"),
  "https://www.example.com/": html({
    "strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin",
  }),
  "https://www.example.com/.well-known/security.txt": new Response("Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n", { headers: { "content-type": "text/plain" } }),
  "https://mta-sts.example.com/.well-known/mta-sts.txt": new Response("version: STSv1\nmode: enforce\nmx: *.mail.protection.outlook.com\nmax_age: 604800\n", { headers: { "content-type": "text/plain" } }),
  [CT]: onePage(certificatesFor("example.com")),
});
