import { answered, texts, type DnsClient } from "../dns/client.ts";
import { finding, quote, type CheckResult, type Finding, type MailProvider } from "../types.ts";

/** DMARC as defined by RFC 9989 (May 2026), which replaced RFC 7489. */

export type Policy = "none" | "quarantine" | "reject";
const isPolicy = (value: string | undefined): value is Policy =>
  value === "none" || value === "quarantine" || value === "reject";

export interface DmarcRecord {
  text: string;
  tags: Map<string, string>;
}

/** Returns null unless the first tag is exactly v=DMARC1 (section 4.7). */
export function parseDmarc(text: string): DmarcRecord | null {
  if (!/^\s*[vV]\s*=\s*DMARC1\s*(?:;|$)/.test(text)) return null;
  const tags = new Map<string, string>();
  for (const part of text.split(";").slice(1)) {
    const equals = part.indexOf("=");
    if (equals < 1) continue;
    const name = part.slice(0, equals).trim().toLowerCase();
    if (!tags.has(name)) tags.set(name, part.slice(equals + 1).trim());
  }
  return { text, tags };
}

export interface DmarcDiscovery {
  /** The record that governs the domain, and where it was found. */
  found: { at: string; record: DmarcRecord } | null;
  /** More than one record at the domain itself: the standard discards them all. */
  duplicates: number;
  /** A lookup failed, so "not found" is not a safe conclusion. */
  uncertain: boolean;
}

/** Policy discovery and the DNS Tree Walk (sections 4.10, 4.10.1 and 4.10.2). */
export async function discoverDmarc(domain: string, dns: DnsClient): Promise<DmarcDiscovery> {
  let uncertain = false;
  const read = async (name: string): Promise<DmarcRecord[]> => {
    const lookup = await dns.lookup(`_dmarc.${name}`, "TXT");
    // A failed lookup at a top-level domain can't hide a record of the owner's.
    if (!answered(lookup) && name.includes(".")) uncertain = true;
    return texts(lookup).flatMap((text) => parseDmarc(text) ?? []);
  };

  const own = await read(domain);
  if (own.length === 1 && own[0]) return { found: { at: domain, record: own[0] }, duplicates: 0, uncertain };

  const all = domain.split(".");
  let labels = all.length > 8 ? all.slice(-7) : all.slice(1);
  const walked: { at: string; record: DmarcRecord }[] = [];
  let publicSuffix: string | null = null;
  while (labels.length > 0) {
    const at = labels.join(".");
    const records = await read(at);
    if (records.length === 1 && records[0]) {
      walked.push({ at, record: records[0] });
      const psd = records[0].tags.get("psd")?.toLowerCase();
      if (psd === "y") publicSuffix = at;
      if (psd === "y" || psd === "n") break;
    }
    labels = labels.slice(1);
  }

  let found = walked.at(-1) ?? null; // psd=n, or otherwise the record with the fewest labels
  if (publicSuffix !== null) {
    // The organizational domain sits one label below the public suffix. Its own record wins.
    const organizational = all.slice(-(publicSuffix.split(".").length + 1)).join(".");
    found = walked.find((entry) => entry.at === organizational) ?? found;
  }
  return { found, duplicates: own.length, uncertain };
}

export interface DmarcPolicy {
  /** What receivers are asked to do for this domain. null: the record is unusable. */
  declared: Policy | null;
  /** The declared policy after test mode, which lowers it one step. */
  effective: Policy | null;
  subdomains: Policy | null;
  missingSubdomains: Policy | null;
  testing: boolean;
  /** The retired pct tag, when it's present and below 100. */
  percent: number | null;
  /** A policy nobody can read, such as "p=rejct". Empty when p is missing altogether. */
  fault: string | null;
  reports: string[];
}

const softened: Record<Policy, Policy> = { none: "none", quarantine: "none", reject: "quarantine" };

export function interpret(record: DmarcRecord, inherited: boolean): DmarcPolicy {
  const tag = (name: string) => record.tags.get(name)?.toLowerCase();
  const reports = (record.tags.get("rua") ?? "")
    .split(",")
    .map((uri) => uri.trim())
    .filter((uri) => /^(?:mailto:[^\s@]+@[^\s@]+|https?:\/\/\S+)$/i.test(uri));
  const testing = tag("t") === "y";
  const pct = tag("pct");
  const percent = pct !== undefined && /^\d{1,3}$/.test(pct) && Number(pct) < 100 ? Number(pct) : null;

  const p = tag("p");
  const sp = tag("sp");
  const np = tag("np");
  const misspelled = Object.entries({ p, sp, np }).find(([, value]) => value !== undefined && !isPolicy(value));
  const fault = misspelled ? `${misspelled[0]}=${misspelled[1]}` : p === undefined ? "" : null;
  const invalid = fault !== null;
  // Section 4.10.1: an invalid policy counts as p=none if there is somewhere to report to, else as no record.
  const main: Policy | null = invalid ? (reports.length > 0 ? "none" : null) : (p as Policy);
  const below: Policy | null = invalid ? main : ((sp as Policy | undefined) ?? main);
  const absent: Policy | null = invalid ? main : ((np as Policy | undefined) ?? below);
  const lower = (policy: Policy | null) => (policy !== null && testing ? softened[policy] : policy);
  const declared = inherited ? below : main;
  return {
    declared, effective: lower(declared), subdomains: lower(below), missingSubdomains: lower(absent), testing, percent, fault, reports,
  };
}

/** Enforced for all mail, with no exceptions. This is what BIMI asks for. */
export const fullyEnforced = ({ declared, subdomains, testing, percent, fault }: DmarcPolicy): boolean =>
  (declared === "quarantine" || declared === "reject") && subdomains !== "none" && !testing && percent === null && fault === null;

export function checkDmarc(
  domain: string, discovery: DmarcDiscovery, mail: MailProvider, sendsNoMail: boolean,
): CheckResult {
  const { found, duplicates, uncertain } = discovery;
  const inherited = found !== null && found.at !== domain;
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "dmarc",
    area: "email",
    evidence: found === null ? [] : [
      { label: "DMARC record", value: found.record.text },
      { label: "Found at", value: `_dmarc.${found.at}` },
    ],
    limits: "This shows what you ask receivers to do. It doesn't show whether your real senders pass, or what each receiver decides.",
    owner: mail === "microsoft365" ? "Microsoft 365 administrator" : "Email administrator or DNS host",
    verify: "Look the record up again. Then use the reports to see whether your real senders pass.",
    references: [
      ...(mail === "microsoft365"
        ? [{ label: "Set up DMARC in Microsoft 365", url: "https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dmarc-configure" }]
        : []),
      { label: "RFC 9989, the DMARC standard", url: "https://www.rfc-editor.org/rfc/rfc9989.html" },
    ],
  };
  const why = "DMARC tells receivers what to do when someone forges your address in the From line. It's the main public defense against fake invoices sent in your name.";
  const caution = "Enforcing too early can send real mail to spam. Move one step at a time and read the reports first.";

  if (duplicates > 1) {
    return finding({
      ...base, status: "action", title: "More than one DMARC record is published", why, caution,
      observed: `_dmarc.${domain} has ${duplicates} DMARC records. The standard tells receivers to ignore them all.`,
      evidence: [], fix: ["Decide which policy you want.", "Keep one record and delete the rest."],
    });
  }
  if (uncertain && !(found && !inherited)) {
    return finding({
      ...base, status: "unknown", title: "DMARC couldn't be checked",
      observed: "A DNS lookup didn't return an answer, so we can't say whether a policy exists.",
      verify: "Run the check again in a few minutes.",
    });
  }
  if (found === null) {
    return finding(sendsNoMail
      ? {
          ...base, status: "action", title: "No DMARC policy is published", why,
          observed: `${domain} has no DMARC record. Its other records say that it neither sends nor receives email.`,
          fix: ["Confirm that nothing sends as this domain, then publish the record below."],
          record: { name: `_dmarc.${domain}`, type: "TXT", value: "v=DMARC1; p=reject;" },
          caution: "If something does send as this domain, such as a printer, website form or billing tool, its mail will be rejected.",
        }
      : {
          ...base, status: "action", title: "No DMARC policy is published", why, caution,
          observed: `${domain} has no DMARC record.`,
          fix: [
            "Create a mailbox for reports, or use a DMARC reporting service.",
            "Publish the record below. It only monitors, so mail flow doesn't change.",
            "Read the reports for at least a month and fix the real senders that fail.",
            "Then move to p=quarantine.",
          ],
          record: { name: `_dmarc.${domain}`, type: "TXT", value: `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}` },
        });
  }

  const policy = interpret(found.record, inherited);
  const source = inherited ? ` It comes from ${found.at}.` : "";

  const silent = policy.reports.length === 0;
  if (policy.fault !== null) {
    return finding({
      ...base, status: "action", title: policy.fault === "" ? "The DMARC record sets no policy" : "The DMARC policy is misspelled", why, caution,
      observed: `${policy.fault === "" ? "It has no p tag" : `It says ${quote(policy.fault)}, which isn't a policy`}, so receivers ${silent ? "ignore the whole record" : "only monitor and don't stop forged mail"}.${source}`,
      fix: ["Use none, quarantine or reject. If you aren't sure that all your real senders pass, start with none.", ...(silent ? ["Add a rua address so you receive reports."] : [])],
    });
  }
  if (policy.testing && policy.declared !== "none") {
    return finding({
      ...base, status: "review", title: "DMARC is in test mode", why, caution,
      observed: `The record asks for ${policy.declared} but also sets t=y, which tells receivers to go easier on mail that fails. Older receivers don't know t=y and apply the full policy.${silent ? " It names no report address, so nobody sees the results." : ""}${source}`,
      fix: [
        ...(silent ? ["Add a rua address so you receive reports."] : []),
        "Read at least a month of reports and fix the real senders that fail.",
        "Remove t=y once the reports look right.",
      ],
    });
  }
  if (policy.effective === null || policy.effective === "none") {
    return finding({
      ...base, status: "review", title: "DMARC only monitors",
      observed: `The policy is none, so forged mail is reported at most, not stopped.${silent ? " It also names no report address, so nobody sees the results." : ""}${source}`,
      why, caution,
      fix: [...(silent ? ["Add a rua address so you receive reports."] : []), "Read at least a month of reports and fix the real senders that fail.", "Move to p=quarantine."],
    });
  }
  if (!inherited && (policy.subdomains === "none" || policy.missingSubdomains === "none")) {
    return finding({
      ...base, status: "review", title: "DMARC protects this domain but not its subdomains", why, caution,
      observed: `The main policy is ${policy.effective}, but ${policy.subdomains === "none" ? "subdomains are" : "made-up subdomains are"} set to none. Someone could still forge an address such as billing@accounts.${domain}.`,
      fix: ["Check which subdomains send email.", "Change the subdomain settings (sp and np) to match your main policy, or remove them so they follow it."],
    });
  }
  if (policy.percent !== null) {
    return finding({
      ...base, status: "review", title: "The DMARC record relies on a retired setting", why, caution,
      observed: `It sets pct=${policy.percent}. The May 2026 standard dropped pct, so newer receivers apply your policy to all failing mail while older ones may still sample.${source}`,
      fix: [
        "Remove pct if you're ready to apply the policy to all mail.",
        "If you aren't, step p down to quarantine or none first. Don't swap pct for the new t=y setting, because older receivers ignore it.",
      ],
    });
  }
  const reject = policy.effective === "reject";
  return finding({
    ...base, status: "healthy", title: "DMARC is enforced",
    observed: `Receivers are asked to ${reject ? "reject" : "quarantine"} mail that fails.${silent ? " No report address is set, so you won't hear about failures." : ""}${source}`,
    ...(reject && !sendsNoMail
      ? { caution: "The standard advises against p=reject for domains whose people post to mailing lists, because their messages can bounce. p=quarantine also counts as enforced." }
      : {}),
  });
}
