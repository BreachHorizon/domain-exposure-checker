import { covers, type CtResult, type Issuance } from "../ct.ts";
import type { Homepage } from "../site.ts";
import { finding, list, optional, plural, skipped, type CheckResult, type Finding } from "../types.ts";

const DAY = 86_400_000;
const DATE = new Intl.DateTimeFormat("en-US", { dateStyle: "long", timeZone: "UTC" });
export const day = (time: number): string => DATE.format(time);

export type WebState =
  | { kind: "none" }
  | { kind: "withheld"; reason: string }
  | { kind: "requested"; homepage: Homepage };

const NO_SITE = "This domain has no website address.";

export function checkHttps(web: WebState): CheckResult {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "https",
    area: "https",
    evidence: [],
    limits: "This covers one page request from Cloudflare's network. It doesn't test old TLS versions or every server you run.",
    owner: "Web host or website administrator",
    verify: "Open the site in a private browser window and check that there's no warning.",
  };
  if (web.kind === "none") return skipped({ id: "https", title: "HTTPS", reason: NO_SITE });
  if (web.kind === "withheld") return finding({ ...base, status: "unknown", title: "HTTPS wasn't checked", observed: web.reason });
  const { homepage } = web;
  switch (homepage.kind) {
    case "not-sent":
      return finding({ ...base, status: "unknown", title: "HTTPS wasn't checked", observed: `We didn't send the request because ${homepage.reason}.` });
    case "not-followed":
      return finding({ ...base, status: "unknown", title: "HTTPS was only partly checked", observed: `${homepage.host} redirects to ${homepage.to}. We didn't follow because ${homepage.reason}.` });
    case "dead-end":
      return finding({
        ...base, status: "action", title: "The website redirects to an address that doesn't work",
        observed: `${homepage.host} sends visitors to ${homepage.to}, but ${homepage.reason}.`,
        why: "Visitors who type your address can't reach your site.",
        fix: [`Give ${homepage.to} a public address, or point the redirect somewhere else.`],
      });
    case "failed":
      if (homepage.tls === "certificate") {
        return finding({
          ...base, status: "action", title: "The website's certificate can't be verified",
          observed: `${homepage.host} answered, but its certificate was rejected.`,
          why: "Visitors may see a full-page security warning, and some apps will refuse to connect.",
          fix: ["Check whether the certificate has expired or was issued for another name.", "Make sure the server also sends its intermediate certificates."],
        });
      }
      if (homepage.tls === "handshake") {
        return finding({
          ...base, status: "review", title: "The secure connection couldn't be set up",
          observed: `${homepage.host} answered, but ${homepage.reason}.`,
          why: "Some visitors may not be able to open the site.",
          fix: ["Check the server's TLS settings. It should support TLS 1.2 and 1.3."],
        });
      }
      return finding({ ...base, status: "unknown", title: "The website couldn't be reached over HTTPS", observed: `We tried ${homepage.host}, but ${homepage.reason}. It may be blocking automated requests.` });
    case "insecure":
      return finding({
        ...base, status: "action", title: "HTTPS visitors are sent back to plain HTTP",
        observed: `https://${homepage.host} redirects to an unencrypted address at ${homepage.to}.`,
        why: "Anyone on the same network can read or change what your visitors see.",
        fix: ["Change the redirect so it points to an https:// address.", "Redirect plain HTTP to HTTPS, not the other way round."],
      });
    case "elsewhere":
      return finding({
        ...base, status: "healthy", title: "HTTPS works, then redirects to another domain",
        observed: `The connection to ${homepage.host} was verified. It redirects to ${homepage.to}, which we didn't follow.`,
      });
    case "page":
      return finding({ ...base, status: "healthy", title: "HTTPS works and the certificate checks out", observed: `A normal request to https://${homepage.host}/ completed over a verified connection.` });
  }
}

/**
 * Renewal is due when a certificate enters the last part of its life. The window shrinks with the
 * lifetime, so six-day certificates aren't reported as always about to expire.
 */
export function renewalWindow(notBefore: number, notAfter: number): { review: number; action: number } {
  const life = notAfter - notBefore;
  return { review: Math.min(14 * DAY, life / 4), action: Math.min(3 * DAY, life / 10) };
}

export function longestLasting(issuances: Issuance[], host: string, now: number): Issuance | null {
  return issuances
    .filter((item) => !item.revoked && item.notBefore <= now && item.notAfter > now && item.names.some((name) => covers(name, host)))
    .reduce<Issuance | null>((best, item) => (best === null || item.notAfter > best.notAfter ? item : best), null);
}

/** Tells the log search when to stop: once there's a certificate that isn't due for renewal. */
export const includesFresh = (host: string, now: number) => (found: Issuance[]): boolean => {
  const best = longestLasting(found, host, now);
  return best !== null && best.notAfter - now > renewalWindow(best.notBefore, best.notAfter).review;
};

export const daysLeft = (days: number): string => (days < 1 ? "within a day" : `in ${plural(days, "day")}`);

export function checkCertificate(host: string | null, ct: CtResult | null, now: number): CheckResult {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "certificate",
    area: "https",
    evidence: [],
    limits: "Public logs show that a certificate was issued, not that your server uses it. The owner checks read the one your server presents.",
    owner: "Web host or website administrator",
    verify: "Open the site and look at the certificate's expiry date in your browser.",
    references: [{ label: "Certificate lifetimes are getting shorter", url: "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/" }],
  };
  if (host === null) return skipped({ id: "certificate", title: "Certificate expiry", reason: NO_SITE });
  if (ct === null || !ct.ok) {
    return finding({ ...base, status: "unknown", title: "Certificate expiry couldn't be checked", observed: ct === null ? "The certificate log search is switched off." : `We asked the certificate log search, but ${ct.reason}.` });
  }
  const best = longestLasting(ct.issuances, host, now);
  const fresh = includesFresh(host, now)(ct.issuances);
  if (!fresh && !ct.complete) {
    return finding({
      ...base, status: "unknown", title: "Certificate expiry couldn't be confirmed",
      observed: `The public logs hold more certificates for ${host} than we could read. ${best === null ? "None of the ones we saw is valid today." : `None of the ones we saw lasts beyond ${day(best.notAfter)}.`}`,
    });
  }
  if (best === null) {
    return finding({ ...base, status: "unknown", title: "No current certificate found in public logs", observed: `The logs show no valid certificate for ${host}. New ones can take a while to appear.` });
  }
  const left = best.notAfter - now;
  const days = Math.floor(left / DAY);
  const evidence = [
    { label: "Issued by", value: best.issuer },
    { label: "Valid", value: `${day(best.notBefore)} to ${day(best.notAfter)}` },
  ];
  if (!fresh) {
    return finding({
      ...base, evidence, status: left <= renewalWindow(best.notBefore, best.notAfter).action ? "action" : "review",
      title: `The certificate expires ${daysLeft(days)}`,
      observed: `The public logs show no certificate for ${host} that lasts beyond ${day(best.notAfter)}.`,
      why: "When it expires, visitors get a full-page warning and apps stop connecting.",
      fix: ["Renew it now.", "Set up automatic renewal. The longest allowed lifetime drops to 100 days on March 15, 2027."],
    });
  }
  return finding({ ...base, evidence, status: "healthy", title: "A current certificate is on record", observed: `It's valid for another ${plural(days, "day")}.` });
}

function pageHeaders(web: WebState): { headers: Headers; host: string; page: boolean } | null {
  if (web.kind !== "requested") return null;
  const { homepage } = web;
  if (!("headers" in homepage)) return null;
  const html = /html/i.test(homepage.headers.get("content-type") ?? "");
  const page = homepage.kind === "page" && homepage.status >= 200 && homepage.status < 300 && html && homepage.headers.get("cf-mitigated") === null;
  return { headers: homepage.headers, host: homepage.host, page };
}

const HALF_YEAR = 15_768_000;

/** Seconds, or null when browsers would ignore the header (RFC 6797 section 6.1). Only the first header counts. */
export function hstsAge(header: string): number | null {
  const directives = new Map<string, string>();
  for (const part of (header.split(",")[0] ?? "").split(";").map((text) => text.trim()).filter(Boolean)) {
    const equals = part.indexOf("=");
    const name = (equals < 0 ? part : part.slice(0, equals)).trim().toLowerCase();
    if (directives.has(name)) return null;
    directives.set(name, equals < 0 ? "" : part.slice(equals + 1).trim());
  }
  const age = /^(?:"(\d{1,12})"|(\d{1,12}))$/.exec(directives.get("max-age") ?? "");
  return age ? Number(age[1] ?? age[2]) : null;
}

export function checkHsts(web: WebState): CheckResult {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "hsts",
    area: "web",
    evidence: [],
    limits: "We saw one response. Other pages may answer differently.",
    owner: "Web host or website administrator",
    verify: "Load the site and look for the Strict-Transport-Security response header.",
    references: [{ label: "RFC 6797, the HSTS standard", url: "https://www.rfc-editor.org/rfc/rfc6797.html" }],
  };
  if (web.kind === "none") return skipped({ id: "hsts", title: "HSTS", reason: NO_SITE });
  const seen = pageHeaders(web);
  if (seen === null) return finding({ ...base, status: "unknown", title: "HSTS couldn't be checked", observed: "We have no HTTPS response to look at." });
  const header = seen.headers.get("strict-transport-security");
  const advice = {
    why: "HSTS tells browsers to use HTTPS every time, so nobody on a shared network can downgrade the connection.",
    fix: [
      "Send the header Strict-Transport-Security: max-age=300 on every HTTPS response. That lasts five minutes, so a mistake passes quickly.",
      "If nothing breaks, raise it in steps: a week, a month, then max-age=31536000, which is one year.",
    ],
    caution: "Leave out includeSubDomains and preload until every subdomain works over HTTPS. They're hard to undo.",
  };
  if (header === null) {
    if (!seen.page) return finding({ ...base, status: "unknown", title: "HSTS couldn't be judged", observed: "The response wasn't a normal page, so a missing header doesn't tell us much." });
    return finding({ ...base, ...advice, status: "review", title: "HSTS isn't set", observed: `${seen.host} doesn't send the header.` });
  }
  const evidence = [{ label: "Strict-Transport-Security", value: header }];
  const age = hstsAge(header);
  if (age === null || age === 0) {
    return finding({
      ...base, ...advice, evidence, status: "review", title: age === 0 ? "HSTS is switched off" : "The HSTS header isn't valid",
      observed: age === 0 ? "The header sets max-age to zero, which tells browsers to forget it." : "Browsers ignore it, because it has no valid max-age or repeats a setting.",
    });
  }
  if (age < HALF_YEAR) {
    return finding({
      ...base, ...advice, evidence, status: "review", title: "HSTS lasts too short a time",
      observed: `Browsers remember it for ${age < 86_400 ? "less than a day" : plural(Math.floor(age / 86_400), "day")}. At least six months is usual.`,
      fix: ["If the site has worked over HTTPS without trouble, raise max-age to 31536000, which is one year."],
    });
  }
  return finding({ ...base, evidence, status: "healthy", title: "HSTS is set", observed: "Browsers are told to use HTTPS every time." });
}

const directives = (policy: string | null): string[][] =>
  (policy ?? "").split(/[;,]/).map((directive) => directive.trim().toLowerCase().split(/\s+/));

/** frame-ancestors replaces X-Frame-Options when both are there. */
function limitsFraming(headers: Headers): boolean {
  const ancestors = directives(headers.get("content-security-policy")).filter(([name]) => name === "frame-ancestors");
  if (ancestors.length > 0) return ancestors.some((sources) => !sources.some((source) => /^(?:\*|https?:|https?:\/\/\*)$/.test(source)));
  return (headers.get("x-frame-options") ?? "").split(",").every((value) => /^\s*(?:deny|sameorigin)\s*$/i.test(value));
}

/** The second result is the optional Content Security Policy, when there's a page to judge and none is set. */
export function checkHeaders(web: WebState): CheckResult[] {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "browser-protections",
    area: "web",
    evidence: [],
    limits: "We saw one page. We don't judge how strict a Content Security Policy is.",
    owner: "Website developer or web host",
    verify: "Load the homepage and look at its response headers in the browser's network tab.",
    references: [{ label: "OWASP on HTTP headers", url: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html" }],
  };
  if (web.kind === "none") return [skipped({ id: "browser-protections", title: "Browser protections", reason: NO_SITE })];
  const seen = pageHeaders(web);
  if (seen === null || !seen.page) {
    const status = web.kind === "requested" && web.homepage.kind === "page" ? web.homepage.status : null;
    return [finding({
      ...base, status: "unknown", title: "Browser protections couldn't be judged",
      observed: seen === null ? "We have no HTTPS response to look at."
        : status !== null && status >= 400 ? `The site answered with ${status}. That's often a bot-protection page, whose headers aren't the site's own.`
        : "The response wasn't a normal page, so its headers don't tell us much.",
    })];
  }
  const { headers } = seen;
  const framing = limitsFraming(headers);
  const sniffing = /^\s*nosniff\s*(?:,|$)/i.test(headers.get("x-content-type-options") ?? "");
  const leaking = /unsafe-url\s*$/i.test(headers.get("referrer-policy") ?? "");
  const scripts = directives(headers.get("content-security-policy")).some(([name]) => name === "script-src" || name === "default-src");
  const evidence = [
    { label: "Frame protection", value: framing ? "set" : "not set" },
    { label: "X-Content-Type-Options", value: sniffing ? "nosniff" : "not set" },
    { label: "Referrer-Policy", value: headers.get("referrer-policy") ?? "not set, so browsers use a safe default" },
    { label: "Content-Security-Policy", value: scripts ? "limits scripts" : "doesn't limit scripts (optional)" },
  ];
  const problems = [
    ...(framing ? [] : [{ seen: "any site can show yours in a frame", fix: `Add "X-Frame-Options: SAMEORIGIN". It stops other sites from framing yours to steal clicks.` }]),
    ...(sniffing ? [] : [{ seen: "browsers may guess file types", fix: `Add "X-Content-Type-Options: nosniff".` }]),
    ...(leaking ? [{ seen: "links send your full page addresses to other sites", fix: `Change Referrer-Policy from unsafe-url to strict-origin-when-cross-origin.` }] : []),
  ];
  const policy: CheckResult[] = scripts ? [] : [optional({
    id: "csp", title: "Content Security Policy",
    summary: `${headers.get("content-security-policy-report-only") === null ? "Not set up" : "In report-only mode"}. It limits which scripts can run on your pages. It can also break scripts you need, so test it in report-only mode.`,
    references: [{ label: "OWASP on Content Security Policy", url: "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html" }],
  })];
  if (problems.length === 0) return [finding({ ...base, evidence, status: "healthy", title: "The basic browser protections are set", observed: "Other sites can't frame yours, and browsers don't guess file types." }), ...policy];
  const observed = list(problems.map(({ seen }) => seen));
  return [finding({
    ...base, evidence, status: "review", title: problems.length === 1 ? "A browser protection is missing" : `${problems.length} browser protections are missing`,
    observed: `${observed.charAt(0).toUpperCase()}${observed.slice(1)}.`,
    why: "These headers limit the damage when something else goes wrong on the site.",
    fix: problems.map(({ fix }) => fix),
    ...(framing ? {} : { caution: "If other sites embed yours on purpose, name them in a Content-Security-Policy with frame-ancestors instead." }),
  }), ...policy];
}

export type FileFetch =
  | { kind: "read"; host: string; status: number; contentType: string; body: string }
  /** certain: nobody else could fetch it either. */
  | { kind: "failed" | "not-sent"; reason: string; certain: boolean };

/** NaN for anything but a real date and time. JavaScript would quietly move February 30 to March, and 24:00 to the next day. */
function timestamp(text: string): number {
  const [, date = "", dayOfMonth = ""] = /^(\d{4}-\d{2}-(\d{2}))T(?:[01]\d|2[0-3]):\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.exec(text) ?? [];
  return new Date(`${date}T00:00:00Z`).getUTCDate() === Number(dayOfMonth) ? Date.parse(text) : Number.NaN;
}

const isContact = (value: string): boolean =>
  /^mailto:[^\s@?]+@[^\s@?.]+(?:\.[^\s@?.]+)+(?:\?\S*)?$/i.test(value) || /^tel:\+?\d[\d().-]*(?:;\S*)?$/i.test(value)
  || (/^https:\/\/\S+$/i.test(value) && URL.canParse(value) && new URL(value).hostname.includes("."));

export function checkSecurityTxt(web: WebState, file: FileFetch | null, now: number): CheckResult {
  const references = [{ label: "RFC 9116, the security.txt standard", url: "https://www.rfc-editor.org/rfc/rfc9116.html" }];
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "security-txt",
    area: "web",
    evidence: [],
    limits: "We don't test whether anyone reads the contact address.",
    owner: "Website administrator",
    verify: "Open /.well-known/security.txt on your site.",
    references,
  };
  if (web.kind === "none") return skipped({ id: "security-txt", title: "security.txt", reason: NO_SITE });
  if (file === null || file.kind !== "read") {
    return finding({ ...base, status: "unknown", title: "security.txt wasn't checked", observed: file === null ? "The file wasn't requested." : `The file wasn't read: ${file.reason}.` });
  }
  const fields = file.body.split(/\r?\n/).flatMap((line) => {
    const match = /^([A-Za-z-]+):\s*(\S.*)$/.exec(line);
    return match ? [{ name: (match[1] ?? "").toLowerCase(), value: (match[2] ?? "").trim() }] : [];
  });
  if (file.status !== 200 || !/^text\/plain/i.test(file.contentType) || fields.length === 0) {
    if (file.status === 200 || file.status === 404 || file.status === 410) {
      return optional({ id: "security-txt", title: "security.txt", references, summary: "Not set up. It tells people where to report a security problem with your site." });
    }
    return finding({ ...base, status: "unknown", title: "security.txt couldn't be checked", observed: `The request returned ${file.status}.` });
  }
  const contacts = fields.filter(({ name }) => name === "contact");
  const expiry = fields.filter(({ name }) => name === "expires");
  const expires = expiry.length === 1 ? timestamp(expiry[0]?.value ?? "") : Number.NaN;
  const evidence = [...contacts.slice(0, 3).map(({ value }) => ({ label: "Contact", value })), ...expiry.slice(0, 1).map(({ value }) => ({ label: "Expires", value }))];
  const problem = !contacts.some(({ value }) => isContact(value)) ? "It has no valid Contact line. The standard wants an address that starts with mailto:, https:// or tel:."
    : Number.isNaN(expires) ? "It has no valid Expires line. The standard requires exactly one, such as 2027-06-30T00:00:00Z."
    : expires <= now ? `It expired on ${day(expires)}, so people may assume it's abandoned.`
    : null;
  if (problem !== null) {
    return finding({
      ...base, evidence, status: "review", title: "security.txt needs an update", observed: problem,
      why: "People who find a problem on your site look here for someone to tell.",
      fix: ["Update the file with a Contact line and an Expires date less than a year away.", "Set a reminder to renew it."],
    });
  }
  return finding({ ...base, evidence, status: "healthy", title: "security.txt is published and current", observed: `People know where to report a problem. It's valid until ${day(expires)}.` });
}
