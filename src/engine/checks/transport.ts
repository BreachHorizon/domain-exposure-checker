import { answered, texts, type Lookup } from "../dns/client.ts";
import { finding, list, optional, skipped, type CheckResult, type Finding } from "../types.ts";
import type { MailRouting } from "./dns.ts";

/** MTA-STS (RFC 8461) and BIMI. */

export type PolicyFetch =
  | { kind: "read"; status: number; contentType: string; body: string }
  /** Nobody can fetch it: the name has no address, for example, or its certificate is invalid. */
  | { kind: "broken"; reason: string }
  /** We couldn't fetch it, which may say more about us than about the site. */
  | { kind: "unknown"; reason: string };

export interface StsPolicy {
  mode: "enforce" | "testing" | "none";
  mx: string[];
}

const LONGEST_AGE = 31_557_600;
const stsRecords = (lookup: Lookup): string[] => texts(lookup).filter((text) => /^v=STSv1\s*(?:;|$)/.test(text));

/** Senders ignore the record unless there is exactly one, with a valid id (section 3.1). */
export function readAnnouncement(lookup: Lookup): "none" | "valid" | "invalid" {
  const records = stsRecords(lookup);
  if (records.length === 0) return "none";
  const id = records[0]?.split(";").map((field) => field.trim()).find((field) => field.startsWith("id="));
  return records.length === 1 && id !== undefined && /^id=[a-z0-9]{1,32}$/i.test(id) ? "valid" : "invalid";
}

/** When a field is repeated, the first one counts (section 3.2). Only mx may repeat. */
export function parseStsPolicy(body: string): StsPolicy | null {
  const values = new Map<string, string[]>();
  for (const line of body.split(/\r?\n/)) {
    const colon = line.indexOf(":");
    if (colon < 1) continue;
    const key = line.slice(0, colon).trim();
    const known = values.get(key);
    const value = line.slice(colon + 1).trim();
    if (known) known.push(value);
    else values.set(key, [value]);
  }
  const mode = values.get("mode")?.[0];
  const age = values.get("max_age")?.[0] ?? "";
  const mx = (values.get("mx") ?? []).map((pattern) => pattern.toLowerCase().replace(/\.$/, ""));
  if (values.get("version")?.[0] !== "STSv1" || !/^\d{1,10}$/.test(age) || Number(age) > LONGEST_AGE) return null;
  if (mode !== "enforce" && mode !== "testing" && mode !== "none") return null;
  if (mode !== "none" && (mx.length === 0 || !mx.every((pattern) => /^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(pattern)))) return null;
  return { mode, mx };
}

/** "*.example.com" covers exactly one extra label (section 4.1). */
export function coveredBy(host: string, patterns: string[]): boolean {
  return patterns.some((pattern) =>
    pattern.startsWith("*.") ? host.slice(host.indexOf(".") + 1) === pattern.slice(2) && host.includes(".") : host === pattern,
  );
}

export function checkMtaSts(domain: string, txt: Lookup, { state, hosts }: MailRouting, policyFetch: PolicyFetch | null): CheckResult {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "mta-sts",
    area: "email",
    evidence: stsRecords(txt).map((value) => ({ label: `_mta-sts.${domain}`, value })),
    limits: "This shows the policy you publish. It doesn't test an actual mail delivery.",
    owner: "Email administrator",
    verify: `Open https://mta-sts.${domain}/.well-known/mta-sts.txt and compare its mx lines with your MX records.`,
    references: [{ label: "RFC 8461, the MTA-STS standard", url: "https://www.rfc-editor.org/rfc/rfc8461.html" }],
  };
  const why = "MTA-STS makes other mail servers insist on an encrypted, verified connection when they deliver to you.";
  if (state === "none" || state === "refused") {
    return skipped({ id: "mta-sts", title: "MTA-STS", reason: "It only applies to domains that receive email." });
  }
  if (state === "unknown" || !answered(txt)) {
    return finding({ ...base, status: "unknown", title: "MTA-STS couldn't be checked", observed: "The DNS lookup didn't return an answer." });
  }
  const announced = readAnnouncement(txt);
  if (announced === "none") {
    return optional({
      id: "mta-sts", title: "MTA-STS", references: base.references ?? [],
      summary: "Not set up. It makes other mail servers insist on encryption when they deliver to you.",
    });
  }
  if (announced === "invalid") {
    const count = stsRecords(txt).length;
    return finding({
      ...base, status: "review", title: "The MTA-STS record isn't valid", why,
      observed: count > 1 ? `There are ${count} records. The standard allows one, so senders ignore them all.` : "It has no valid id, so senders ignore it.",
      fix: [`Publish exactly one TXT record at _mta-sts.${domain}, such as "v=STSv1; id=20260101". The id may only contain letters and digits.`],
    });
  }
  if (policyFetch === null || policyFetch.kind === "unknown") {
    return finding({
      ...base, status: "unknown", title: "MTA-STS is announced, but the policy wasn't read",
      observed: policyFetch?.reason ?? "The policy file wasn't requested.",
    });
  }
  // Apart from "not found", an error can be about us, such as a limit on automated requests.
  if (policyFetch.kind === "read" && policyFetch.status >= 400 && policyFetch.status !== 404 && policyFetch.status !== 410) {
    return finding({
      ...base, status: "unknown", title: "MTA-STS is announced, but the policy wasn't read",
      observed: `The policy file request returned ${policyFetch.status}. Mail servers may get a different answer than we did.`,
    });
  }
  const readable = policyFetch.kind === "read" && policyFetch.status === 200;
  const plain = readable && /^text\/plain\s*(?:;|$)/i.test(policyFetch.contentType);
  const policy = readable ? parseStsPolicy(policyFetch.body) : null;
  if (policy === null || !plain) {
    return finding({
      ...base, status: "review", title: "MTA-STS is announced, but its policy file doesn't work", why,
      observed: policyFetch.kind === "broken" ? `The policy file can't be fetched: ${policyFetch.reason}.`
        : policyFetch.status !== 200 ? `The policy file request returned ${policyFetch.status}.`
        : policy === null ? "The policy file is there, but it isn't a valid policy."
        : "The policy file isn't served as plain text, so senders may ignore it.",
      fix: [
        `Publish a valid policy at https://mta-sts.${domain}/.well-known/mta-sts.txt, as text/plain and without a redirect.`,
        "Or remove the _mta-sts record if you don't use MTA-STS.",
      ],
    });
  }
  const evidence = [...base.evidence, { label: "Policy", value: `mode: ${policy.mode}; mx: ${policy.mx.join(", ") || "none"}` }];
  const uncovered = hosts.filter((host) => !coveredBy(host, policy.mx));
  if (policy.mode === "none") {
    return optional({
      id: "mta-sts", title: "MTA-STS", references: base.references ?? [],
      summary: "Published but switched off (mode: none). It makes other mail servers insist on encryption when they deliver to you.",
    });
  }
  if (uncovered.length > 0) {
    const enforcing = policy.mode === "enforce";
    return finding({
      ...base, evidence, why, status: enforcing ? "action" : "review",
      title: "The MTA-STS policy leaves out a mail server",
      observed: `${list(uncovered)} ${uncovered.length === 1 ? "receives" : "receive"} mail for you but ${uncovered.length === 1 ? "isn't" : "aren't"} in the policy.${enforcing ? " In enforce mode, senders that honor the policy will refuse to deliver there." : ""}`,
      fix: ["Add the missing server names to the policy file.", "Then change the id in the _mta-sts record so senders fetch the new version."],
    });
  }
  if (policy.mode === "testing") {
    return finding({
      ...base, evidence, why, status: "review", title: "MTA-STS is in testing mode",
      observed: "Other servers still try to encrypt, but they deliver even when the check fails.",
      fix: [
        `Publish a TLS-RPT record at _smtp._tls.${domain} if you don't have one. Without it, nobody sends you reports.`,
        "Read the reports for a few weeks.",
        "Switch the policy to mode: enforce, then change the id in the _mta-sts record.",
      ],
      caution: "In enforce mode, a wrong mx line stops mail from senders that honor the policy.",
    });
  }
  return finding({
    ...base, evidence, status: "healthy", title: "MTA-STS is enforced and covers your mail servers",
    observed: hosts.length === 1 ? "The policy covers your mail server." : `The policy covers all ${hosts.length} mail servers.`,
  });
}

/** dmarcEnforced is null when DMARC itself couldn't be read. */
export function checkBimi(domain: string, txt: Lookup, dmarcEnforced: boolean | null): CheckResult {
  const references = [{ label: "BIMI Group", url: "https://bimigroup.org/" }];
  const limits = "Each inbox provider decides whether to show a logo. Most also want a paid certificate.";
  if (!answered(txt)) {
    return finding({
      id: "bimi", area: "email", status: "unknown", title: "BIMI couldn't be checked", evidence: [],
      observed: "The DNS lookup didn't return an answer.", limits: "BIMI is optional. It controls whether some inboxes show your logo.",
    });
  }
  const record = texts(txt).find((text) => /^v=BIMI1\s*(?:;|$)/i.test(text));
  if (record === undefined) {
    return optional({ id: "bimi", title: "BIMI", references, summary: "Not set up. It lets some inboxes show your logo next to your email." });
  }
  // The certificate in a= holds the logo too, so a record that leaves l= empty is complete. Google asks for exactly that.
  const names = (tag: "l" | "a") => record.split(";").some((field) => new RegExp(`^\\s*${tag}\\s*=\\s*\\S`, "i").test(field));
  if (!names("l") && !names("a")) {
    return optional({ id: "bimi", title: "BIMI", references, summary: "Declined. The record names no logo, which tells inboxes not to show one." });
  }
  const evidence = [{ label: `default._bimi.${domain}`, value: record }];
  if (dmarcEnforced === null) {
    return finding({
      id: "bimi", area: "email", status: "unknown", title: "BIMI is published, but we can't tell whether it works", evidence, limits, references,
      observed: "Inboxes only use the logo when DMARC is enforced, and the DMARC lookup didn't return an answer.",
    });
  }
  if (!dmarcEnforced) {
    return finding({
      id: "bimi", area: "email", status: "review", title: "BIMI is published but won't take effect", evidence, limits, references,
      observed: "A logo record exists, but inboxes only use it when DMARC fully enforces quarantine or reject.",
      why: "Your logo won't show until DMARC is enforced for all your mail.",
      fix: ["Move DMARC to quarantine or reject first, subdomains included."], owner: "Email administrator", verify: "Check again once DMARC is enforced.",
    });
  }
  return finding({
    id: "bimi", area: "email", status: "healthy", title: "BIMI is published", evidence, limits, references,
    observed: "A logo record exists and DMARC is enforced, which inboxes require.",
  });
}
