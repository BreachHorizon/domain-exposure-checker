import { answered, texts, type DnsClient } from "../dns/client.ts";
import { canExist, plainName } from "../dns/wire.ts";
import { finding, quote, type CheckResult, type Finding, type MailProvider } from "../types.ts";

/** RFC 7208 section 4.6.4: evaluation may cause at most 10 DNS lookups. */
const LOOKUP_LIMIT = 10;
/** From here on, one change at a provider can break the record. */
const NEARLY_FULL = 9;

type Qualifier = "-" | "~" | "?" | "+";

interface Term {
  text: string;
  qualifier: Qualifier;
  name: string;
  target: string;
  /** An address range that covers everything, such as ip4:0.0.0.0/0. */
  everyone: boolean;
}

/** What may follow each mechanism's name: an optional target, then optional prefix lengths. */
const SHAPES: Record<string, RegExp> = {
  all: /^$/,
  include: /^:(\S+)$/,
  exists: /^:(\S+)$/,
  ptr: /^(?::([^\s/]+))?$/,
  a: /^(?::([^\s/]+))?(?:\/(\d{1,2}))?(?:\/\/(\d{1,3}))?$/,
  mx: /^(?::([^\s/]+))?(?:\/(\d{1,2}))?(?:\/\/(\d{1,3}))?$/,
  ip4: /^:(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/,
  ip6: /^:([\da-f:.]+)(?:\/(\d{1,3}))?$/i,
};

function parseTerm(text: string): Term | null {
  const [, qualifier = "", name = "", rest = ""] = /^([+\-~?]?)([a-z0-9]+)(.*)$/i.exec(text) ?? [];
  const kind = name.toLowerCase();
  const shape = Object.hasOwn(SHAPES, kind) ? SHAPES[kind]?.exec(rest) : null;
  if (!shape) return null;
  const [, target = "", first, second] = shape;
  const prefix = first === undefined ? null : Number(first);
  if (kind === "ip4" && (target.split(".").some((octet) => Number(octet) > 255) || (prefix ?? 0) > 32)) return null;
  if (kind === "ip6" && (!URL.canParse(`http://[${target}]/`) || (prefix ?? 0) > 128)) return null;
  if ((kind === "a" || kind === "mx") && ((prefix ?? 0) > 32 || Number(second ?? 0) > 128)) return null;
  return { text, qualifier: (qualifier || "+") as Qualifier, name: kind, target, everyone: (kind === "ip4" || kind === "ip6") && prefix === 0 };
}

/** The whole record is validated first, because one mistake anywhere makes all of it an error (section 4.6). */
function parseSpf(record: string): { terms: Term[]; redirect: string | null } | { invalid: string } {
  const terms: Term[] = [];
  const modifiers = new Map<string, string>();
  for (const text of record.split(/ +/).slice(1).filter(Boolean)) {
    if (/[^\x21-\x7e]/.test(text)) return { invalid: text }; // only visible ASCII is allowed (section 12)
    const [, modifier = "", value = ""] = /^([a-z][\w.-]*)=(\S*)$/i.exec(text) ?? [];
    if (modifier !== "") {
      const name = modifier.toLowerCase();
      if (name !== "redirect" && name !== "exp") continue; // unknown ones are ignored
      if (value === "" || modifiers.has(name)) return { invalid: text }; // each may appear once (section 6)
      modifiers.set(name, value);
      continue;
    }
    const term = parseTerm(text);
    if (!term) return { invalid: text };
    terms.push(term);
  }
  return { terms, redirect: modifiers.get("redirect") ?? null };
}

export type SpfProblem =
  | { kind: "missing" }
  | { kind: "multiple"; count: number }
  | { kind: "syntax"; term: string; at: string }
  | { kind: "too-many-lookups" }
  | { kind: "broken-include"; target: string }
  | { kind: "unreadable" };

export interface SpfResult {
  record: string | null;
  problem: SpfProblem | null;
  /** What happens to senders that aren't listed: "-" fail, "~" softfail, "?" neutral, "+" pass. */
  all: Qualifier | null;
  /** The part that lets everyone in, when that isn't a plain "+all". */
  through: string | null;
  /** The record says, in so many words, that nobody sends as this domain. */
  nobody: boolean;
  lookups: number;
  usesPtr: boolean;
  includes: string[];
  /** False when part of the record couldn't be followed (a timeout or a macro). */
  complete: boolean;
}

const isSpf = (text: string): boolean => /^v=spf1(?: |$)/i.test(text);

export async function evaluateSpf(domain: string, dns: DnsClient): Promise<SpfResult> {
  const result: SpfResult = {
    record: null, problem: null, all: null, through: null, nobody: false, lookups: 0, usesPtr: false, includes: [], complete: true,
  };
  const top = await dns.lookup(domain, "TXT");
  if (!answered(top)) return { ...result, problem: { kind: "unreadable" }, complete: false };
  const records = texts(top).filter(isSpf);
  if (records.length === 0) return { ...result, problem: { kind: "missing" } };
  if (records.length > 1) return { ...result, record: records[0] ?? null, problem: { kind: "multiple", count: records.length } };
  result.record = records[0] ?? "";
  result.nobody = /^v=spf1 +-all *$/i.test(result.record);
  result.all = await walk(result.record, domain, dns, result, true);
  return result;
}

/** Follows the whole tree and counts lookups. Returns what happens to a sender nobody listed. */
async function walk(record: string, at: string, dns: DnsClient, result: SpfResult, top: boolean): Promise<Qualifier | null> {
  const parsed = parseSpf(record);
  if ("invalid" in parsed) return stop(result, { kind: "syntax", term: parsed.invalid, at });
  for (const { text, name, qualifier, target, everyone } of parsed.terms) {
    if (name === "all") return qualifier;
    if (everyone && qualifier === "+") {
      result.through = text;
      return "+";
    }
    if (name === "ip4" || name === "ip6") continue;
    if (name === "ptr") result.usesPtr = true;
    if (!spend(result)) return null;
    if (name !== "include") continue;
    if (top) result.includes.push(plainName(target));
    const inner = await follow(target, dns, result);
    if (result.problem) return null;
    // An include matches when the other record says "pass". One that passes everyone matches everyone.
    if (inner === "+") {
      result.through = text;
      return qualifier;
    }
  }
  if (parsed.redirect === null) return null;
  if (!spend(result)) return null;
  return follow(parsed.redirect, dns, result);
}

async function follow(target: string, dns: DnsClient, result: SpfResult): Promise<Qualifier | null> {
  if (target.includes("%")) {
    result.complete = false; // a macro depends on the message, so it can't be followed here
    return null;
  }
  const name = plainName(target);
  if (!canExist(name)) return stop(result, { kind: "broken-include", target }); // no name, so no record (sections 4.3 and 5.2)
  const lookup = await dns.lookup(name, "TXT");
  if (!answered(lookup)) {
    result.complete = false;
    return null;
  }
  const records = texts(lookup).filter(isSpf);
  if (records.length !== 1) return stop(result, { kind: "broken-include", target });
  return walk(records[0] ?? "", target, dns, result, false);
}

function spend(result: SpfResult): boolean {
  result.lookups += 1;
  if (result.lookups <= LOOKUP_LIMIT) return true;
  stop(result, { kind: "too-many-lookups" });
  return false;
}

function stop(result: SpfResult, problem: SpfProblem): null {
  result.problem = problem;
  return null;
}

export function checkSpf(domain: string, spf: SpfResult, mail: MailProvider, subdomain: boolean): CheckResult {
  const base: Omit<Finding, "title" | "status" | "observed"> = {
    id: "spf",
    area: "email",
    evidence: spf.record === null ? [] : [{ label: "SPF record", value: spf.record }],
    limits: "We can't tell whether every service you send from is on the list, and we don't test every limit in the standard.",
    owner: mail === "microsoft365" ? "Microsoft 365 administrator" : "Email provider or DNS host",
    verify: "Send a message to an outside mailbox and check that its headers say spf=pass.",
    references: [
      mail === "microsoft365"
        ? { label: "Set up SPF for Microsoft 365", url: "https://learn.microsoft.com/en-us/defender-office-365/email-authentication-spf-configure" }
        : { label: "RFC 7208, the SPF standard", url: "https://www.rfc-editor.org/rfc/rfc7208.html" },
    ],
  };
  const caution = "A sender you leave out may land in spam. List every service first: invoicing, newsletters, ticketing, website forms.";
  const why = "SPF lists the services allowed to send email as you. When it's missing or broken, receivers have less to go on if someone forges your address.";
  const slim = [
    "Remove services you no longer use.",
    "Move bulk senders to their own subdomain, with its own SPF record.",
    "Don't copy a provider's address ranges into the record to save lookups. They change without notice.",
  ];

  switch (spf.problem?.kind) {
    case "unreadable":
      return finding({
        ...base, status: "unknown", title: "SPF couldn't be checked",
        observed: "The DNS lookup didn't return an answer.", verify: "Run the check again in a few minutes.",
      });
    case "missing":
      return finding({
        // Plenty of subdomains never send mail. Only the owner knows about this one.
        ...base, status: subdomain ? "review" : "action", title: "No SPF record is published", why, caution,
        observed: `${domain} has no SPF record.${subdomain ? " It doesn't inherit one from the main domain." : ""}`,
        fix: [
          "List every service that sends email as this domain.",
          mail === "microsoft365"
            ? `If Microsoft 365 is the only one, publish the TXT record "v=spf1 include:spf.protection.outlook.com -all".`
            : "Publish one TXT record that names them all. Each provider documents the include value to use.",
          `If this domain never sends email, publish "v=spf1 -all" instead.`,
        ],
      });
    case "multiple":
      return finding({
        ...base, status: "action", title: "More than one SPF record is published", why, caution,
        observed: `${domain} has ${spf.problem.count} SPF records. The standard allows one, so receivers treat this as an error.`,
        fix: ["Merge them into a single record.", "Delete the others."],
      });
    case "syntax": {
      const { term, at } = spf.problem;
      return finding({
        ...base, status: "action", title: "The SPF record contains a mistake", why, caution,
        observed: `Receivers can't read the term ${quote(term)}${at === domain ? "" : ` in the record at ${quote(at)}`}, so the whole record counts as an error.`,
        fix: at === domain ? ["Correct or remove that term. Look for a stray space after a colon."] : [`Tell whoever runs ${quote(at)}, or remove it from your record if you no longer use it.`],
      });
    }
    case "too-many-lookups":
      return finding({
        ...base, status: "action", title: "The SPF record needs too many lookups", why, caution,
        observed: `It needs more than ${LOOKUP_LIMIT} DNS lookups. Past that limit, receivers stop and report an error.`, fix: slim,
      });
    case "broken-include":
      return finding({
        ...base, status: "action", title: "The SPF record points to a name with no SPF record", why, caution,
        observed: `It refers to ${quote(spf.problem.target)}, which doesn't publish exactly one SPF record. Receivers treat that as an error.`,
        fix: ["Check the value with that provider.", "Remove it if you no longer use the service."],
      });
    case undefined:
      break;
  }

  if (spf.all === "+") {
    return finding({
      ...base, status: "action", title: "The SPF record lets anyone send as you", why, caution,
      observed: spf.through === null ? `It ends in "+all", which approves every server on the internet.` : `The part ${quote(spf.through)} approves every server on the internet.`,
      fix: spf.through === null ? [`Change the ending to "~all" or "-all" once your real senders are listed.`] : ["Remove that part, or replace it with the correct value from your provider."],
    });
  }
  if (!spf.complete) {
    return finding({
      ...base, status: "unknown", title: "SPF was only partly checked",
      observed: "The record exists, but we couldn't follow everything it refers to.",
      verify: "Run the check again in a few minutes.",
    });
  }
  if (spf.all === "?" || spf.all === null) {
    return finding({
      ...base, status: "review", title: "The SPF record takes no position on other senders", why, caution,
      observed: spf.all === "?" ? `It ends in "?all", which tells receivers nothing about senders you didn't list.` : `It has no "all" at the end, so receivers learn nothing about senders you didn't list.`,
      fix: [`End the record with "~all" or "-all" once your real senders are listed.`],
    });
  }
  if (spf.usesPtr) {
    return finding({
      ...base, status: "review", title: "The SPF record uses a discouraged method", why, caution,
      observed: `It relies on "ptr", which the standard says not to use because it's slow and unreliable. It may still be what lets some of your mail through.`,
      fix: ["Find out which sender depends on it.", `Add that sender's include value or address range, then remove "ptr".`],
    });
  }
  if (spf.lookups >= NEARLY_FULL) {
    return finding({
      ...base, status: "review", title: "SPF is close to its lookup limit", why, caution, fix: slim,
      observed: `It needs ${spf.lookups} of the ${LOOKUP_LIMIT} lookups allowed. If a provider adds one more, the whole record can become an error.`,
    });
  }
  return finding({
    ...base, status: "healthy", title: "SPF is published and readable",
    observed: `Senders you didn't list are marked ${spf.all === "-" ? "as failing" : "as suspicious"}, and the record needs ${spf.lookups} of the ${LOOKUP_LIMIT} lookups allowed.`,
  });
}
