import { parse } from "tldts";
import type { Target } from "../engine/run.ts";

export type DomainResult = { ok: true; target: Target } | { ok: false; reason: string };

/** Listed as suffixes, but never ordinary public websites. */
const NOT_PUBLIC = new Set(["arpa", "onion"]);
/** Leaves room for the longest prefix we look up, within the 253 characters DNS allows. */
const MAX_LENGTH = 230;
/** Every level can cost a lookup in several checks. */
const MAX_LABELS = 8;

const isLabel = (label: string): boolean => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label);

/** Letters, digits and hyphens, plus underscore, which DNS names use but websites can't. */
export const isDnsName = (name: string): boolean =>
  name.length <= 253 && name.split(".").every((label) => /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/.test(label));

/**
 * Turns what someone typed into one public domain name. The URL parser does the hard part: it
 * converts international names to ASCII and exposes IP addresses written in unusual ways.
 */
export function parseDomain(input: string): DomainResult {
  const no = (reason: string): DomainResult => ({ ok: false, reason });
  const text = input.trim();
  if (text === "") return no("Enter a domain, such as example.com.");
  if (text.length > 2000) return no("That's too long to be a domain.");
  if (text.includes("@")) return no("Enter only the part after the @ sign.");

  let url: URL;
  try {
    url = new URL(/^https?:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    return no("That doesn't look like a domain. Try something like example.com.");
  }
  if (url.port !== "") return no("Leave out the port number.");
  const host = url.hostname.replace(/\.$/, "");
  if (host.startsWith("[") || /^[\d.]+$/.test(host)) return no("Enter a domain name, not an IP address.");
  if (host.length > MAX_LENGTH || host.split(".").length > MAX_LABELS) return no("That domain is too long to check.");
  if (!host.includes(".") || !host.split(".").every(isLabel)) return no("That doesn't look like a domain. Try something like example.com.");

  const { domain: zone, publicSuffix, isIcann, isPrivate } = parse(host, { allowPrivateDomains: true });
  if (publicSuffix === null || NOT_PUBLIC.has(publicSuffix.split(".").at(-1) ?? "") || !(isIcann || isPrivate)) {
    return no("That doesn't end in a public domain ending we know.");
  }
  if (zone === null) return no("That's a domain ending, not a domain. Try something like example.com.");
  return { ok: true, target: { domain: host !== zone && host.startsWith("www.") ? host.slice(4) : host, zone } };
}
