import { hasNoAddress, type HostAddresses } from "../address.ts";
import { answered, dataOf, type DnsClient, type Lookup } from "../dns/client.ts";
import { finding, list, optional, plural, skipped, type CheckResult, type Finding, type MailProvider } from "../types.ts";

export function checkNameServers(zone: string, lookup: Lookup): CheckResult {
  const servers = [...new Set(dataOf(lookup, "NS").map((data) => data.target))].sort();
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "name-servers",
    area: "dns",
    evidence: servers.map((value) => ({ label: "NS", value })),
    limits: "We asked a public resolver. We didn't contact each name server, so one of them could still be down.",
    owner: "DNS host or domain registrar",
    verify: "Look up the NS records again and confirm there are at least two.",
  };
  if (!answered(lookup) || servers.length === 0) {
    return finding({ ...base, status: "unknown", title: "Name servers couldn't be checked", observed: `We got no list of name servers for ${zone}.` });
  }
  if (servers.length === 1) {
    return finding({
      ...base, status: "review", title: "Only one name server is listed",
      observed: `${zone} depends on ${servers[0]} alone.`,
      why: "If it goes down, your website and email go down with it.",
      fix: ["Add a second name server, ideally on a different network. Most DNS hosts give you at least two."],
    });
  }
  return finding({ ...base, status: "healthy", title: "More than one name server is listed", observed: `${zone} lists ${servers.length} name servers.` });
}

export interface MailRouting {
  /** hosts: receives mail. refused: a null MX says it doesn't. none: no MX records. */
  state: "hosts" | "refused" | "none" | "unknown";
  hosts: string[];
}

export function mailRouting(lookup: Lookup): MailRouting {
  if (!answered(lookup)) return { state: "unknown", hosts: [] };
  const records = dataOf(lookup, "MX").sort((a, b) => a.preference - b.preference);
  if (records.length === 0) return { state: "none", hosts: [] };
  const hosts = [...new Set(records.map((record) => record.exchange).filter((host) => host !== "."))];
  return hosts.length === 0 ? { state: "refused", hosts } : { state: "hosts", hosts };
}

export function providerOf(routing: MailRouting, spfIncludes: string[]): MailProvider {
  const mx = (suffixes: string[]) => routing.hosts.some((host) => suffixes.some((suffix) => host.endsWith(suffix)));
  if (mx([".mail.protection.outlook.com", ".mx.microsoft"])) return "microsoft365";
  if (mx([".google.com", ".googlemail.com"])) return "google";
  // Behind a filtering gateway the MX names the gateway, but SPF still names the mailbox provider.
  if (spfIncludes.includes("spf.protection.outlook.com")) return "microsoft365";
  if (spfIncludes.includes("_spf.google.com")) return "google";
  return routing.state === "hosts" ? "other" : "none";
}

const MX_HOSTS_CHECKED = 3;

export async function checkMail(domain: string, routing: MailRouting, dns: DnsClient): Promise<CheckResult> {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "mail-servers",
    area: "dns",
    evidence: routing.hosts.map((value) => ({ label: "MX", value })),
    limits: "This only checks that the names resolve. We never connect to mail servers.",
    owner: "Email administrator or DNS host",
    verify: "Send a test message from an outside account.",
  };
  if (routing.state === "unknown") {
    return finding({ ...base, status: "unknown", title: "Mail servers couldn't be checked", observed: "The DNS lookup didn't return an answer." });
  }
  if (routing.state === "none") {
    return optional({
      id: "mail-servers", title: "Null MX record",
      summary: `${domain} lists no mail servers. If it shouldn't receive email, a null MX record ("0 .") says so, and senders stop at once.`,
      references: [{ label: "RFC 7505, the null MX standard", url: "https://www.rfc-editor.org/rfc/rfc7505.html" }],
    });
  }
  if (routing.state === "refused") {
    return finding({
      ...base, status: "healthy", title: "This domain says it doesn't receive email",
      observed: `${domain} publishes a null MX record, the standard way to refuse email.`,
    });
  }
  const checked = routing.hosts.slice(0, MX_HOSTS_CHECKED);
  const results = await Promise.all(
    checked.map(async (host) => {
      const v4 = await dns.lookup(host, "A");
      const lookup = v4.outcome === "nodata" ? await dns.lookup(host, "AAAA") : v4;
      return { host, outcome: lookup.outcome };
    }),
  );
  const dead = results.filter(({ outcome }) => outcome === "nodata" || outcome === "nxdomain").map(({ host }) => host);
  if (dead.length > 0) {
    const all = dead.length === results.length;
    return finding({
      ...base, status: all ? "action" : "review",
      title: all ? "None of the mail servers we checked resolve" : "A listed mail server doesn't resolve",
      observed: `${list(dead)} ${dead.length === 1 ? "has" : "have"} no address in DNS.`,
      why: all ? "Mail to you is probably bouncing." : "Senders waste time on it, and you have less backup than you think.",
      fix: ["Check the MX records with your email provider.", "Correct or remove the entries that don't resolve."],
    });
  }
  if (results.some(({ outcome }) => outcome !== "ok")) {
    return finding({ ...base, status: "unknown", title: "Mail servers were only partly checked", observed: "Some lookups didn't return an answer." });
  }
  return finding({
    ...base, status: "healthy", title: "Mail servers are listed and resolve",
    observed: routing.hosts.length > checked.length ? `We checked the first ${checked.length} of ${routing.hosts.length}.` : `${plural(routing.hosts.length, "mail server")} found.`,
  });
}

export function checkAddress(host: string, addresses: HostAddresses): CheckResult {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "address",
    area: "dns",
    evidence: addresses.addresses.map(({ text }) => ({ label: host, value: text })),
    limits: "This shows where the name points, not who runs the server.",
    owner: "DNS host",
    verify: "Look the name up from outside your network.",
  };
  if (hasNoAddress(addresses)) {
    return skipped({ id: "address", title: "Website address", reason: "This domain and its www name have no address, so there's no website to check." });
  }
  const internal = addresses.addresses.filter((address) => !address.public);
  if (internal.length > 0) {
    return finding({
      ...base, status: "review", title: "Public DNS points to a private address",
      observed: `${host} resolves to ${list(internal.map(({ text }) => text))}, which can't be reached from the internet.`,
      why: "Outside visitors get an error, and the record reveals part of your internal network.",
      fix: ["Point the name at its public address.", "Move internal names to internal DNS."],
    });
  }
  if (!addresses.complete) {
    return finding({
      ...base, status: "unknown", title: `The website address ${addresses.addresses.length === 0 ? "couldn't be checked" : "was only partly checked"}`,
      observed: "A DNS lookup didn't return an answer.",
    });
  }
  return finding({ ...base, status: "healthy", title: "The website address is public", observed: `${host} resolves to a public address.` });
}

export async function checkCaa(domain: string, dns: DnsClient): Promise<CheckResult> {
  const references = [{ label: "RFC 8659, the CAA standard", url: "https://www.rfc-editor.org/rfc/rfc8659.html" }];
  // The standard climbs from the name to the top-level domain and uses the first records it finds.
  for (let labels = domain.split("."); labels.length > 0; labels = labels.slice(1)) {
    const name = labels.join(".");
    const lookup = await dns.lookup(name, "CAA");
    if (!answered(lookup)) {
      return finding({
        id: "caa", area: "dns", status: "unknown", title: "CAA couldn't be checked", evidence: [],
        observed: "The DNS lookup didn't return an answer.", limits: "CAA is optional. It limits who may issue certificates for you.",
      });
    }
    const records = dataOf(lookup, "CAA");
    if (records.length === 0) continue;
    const base = {
      id: "caa", area: "dns" as const, references,
      evidence: records.map(({ tag, value }) => ({ label: /^[a-z\d]+$/.test(tag) ? `CAA ${tag}` : "CAA, invalid tag", value: value || "(empty)" })),
      limits: "It binds certificate authorities when they issue. It doesn't affect certificates that already exist.",
    };
    if (records.some(({ tag }) => tag === "issue")) {
      return finding({ ...base, status: "healthy", title: "CAA limits who can issue certificates", observed: `The rules at ${name} apply.` });
    }
    return finding({
      ...base, status: "review", title: "CAA is set up but doesn't limit regular certificates",
      observed: `The records at ${name} have no "issue" rule, so any certificate authority may still issue for you.`,
      why: "The records look like protection, but they don't restrict ordinary certificates.",
      fix: ["Find out which certificate authorities you use, including your web host's.", "Add an issue record for each one."],
      caution: "Leaving out an authority you use blocks its next renewal.",
      owner: "DNS host",
      verify: "Look up the CAA records again.",
    });
  }
  return optional({
    id: "caa", title: "CAA", references,
    summary: "Not set up. It names the certificate authorities allowed to issue for your domain.",
  });
}

/** unclear: the resolver only answered with validation off, and didn't say why. */
export type Validation = "normal" | "broken" | "unclear";

export function checkDnssec(zone: string, nameServers: Lookup, ds: Lookup, validation: Validation): CheckResult {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "dnssec",
    area: "dns",
    evidence: dataOf(ds, "DS").map(({ keyTag, algorithm }) => ({ label: "DS", value: `key ${keyTag}, algorithm ${algorithm}` })),
    limits: "This is one public resolver's result at one moment.",
    owner: "DNS host and domain registrar",
    verify: `Look ${zone} up through a validating resolver such as 1.1.1.1.`,
  };
  if (validation === "unclear") {
    return finding({
      ...base, status: "unknown", title: "DNSSEC couldn't be confirmed",
      observed: `The resolver only answered for ${zone} with validation switched off, and didn't say why. It may be a passing problem. We read the rest of this report that way.`,
    });
  }
  if (validation === "broken") {
    return finding({
      ...base, status: "action", title: "DNSSEC is broken for this domain",
      observed: `A validating resolver refuses to answer for ${zone} and says the signatures don't check out. The same lookup works with validation switched off, which is how we read the rest of this report.`,
      why: "Anyone whose resolver validates DNSSEC can't reach your website or send you email.",
      fix: [
        "Compare the DS record at your registrar with the key at your DNS host.",
        "Correct the DS record. If you've just moved DNS hosts, remove the old one.",
      ],
      caution: "To stop using DNSSEC, remove the DS record at the registrar first. Wait a day or two for caches to clear, then turn signing off at the DNS host.",
    });
  }
  if (nameServers.authenticated) {
    return finding({ ...base, status: "healthy", title: "DNSSEC is on and validates", observed: `The resolver confirmed the signatures for ${zone}.` });
  }
  if (!answered(ds) || !answered(nameServers)) {
    return finding({ ...base, status: "unknown", title: "DNSSEC couldn't be checked", observed: "The DNS lookup didn't return an answer." });
  }
  if (ds.records.length > 0) {
    return finding({ ...base, status: "unknown", title: "DNSSEC looks set up, but wasn't confirmed", observed: "There's a DS record, but the resolver didn't confirm the signatures." });
  }
  return optional({
    id: "dnssec", title: "DNSSEC",
    summary: "Not set up. It lets resolvers detect forged DNS answers. Turn it on only if your DNS host manages the keys for you.",
    references: [{ label: "ICANN on DNSSEC", url: "https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en" }],
  });
}
