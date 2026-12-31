/** The four labels a visitor sees. There is deliberately no letter grade. */
export type Status = "action" | "review" | "unknown" | "healthy";

export type Area = "email" | "https" | "dns" | "web";

export interface Evidence {
  label: string;
  value: string;
}

export interface Reference {
  label: string;
  url: string;
}

/** One finding is one ticket: everything an IT provider needs to act on it. */
export interface Finding {
  id: string;
  area: Area;
  title: string;
  status: Status;
  /** What was seen, in one or two plain sentences. */
  observed: string;
  evidence: Evidence[];
  /** What this evidence cannot establish. Always filled in. */
  limits: string;
  why?: string;
  fix?: string[];
  /** A DNS record to publish, when there is one safe answer. */
  record?: { name: string; type: string; value: string };
  /** What the fix could break. */
  caution?: string;
  /** Who usually does this work. */
  owner?: string;
  verify?: string;
  references?: Reference[];
}

/** Hardening that's worth having but isn't a problem when it's absent. */
export interface OptionalItem {
  id: string;
  title: string;
  summary: string;
  references?: Reference[];
}

export interface SkippedCheck {
  id: string;
  title: string;
  reason: string;
}

export type CheckResult =
  | { kind: "finding"; finding: Finding }
  | { kind: "optional"; item: OptionalItem }
  | { kind: "skipped"; check: SkippedCheck };

export type MailProvider = "microsoft365" | "google" | "other" | "none";

export interface DnsRequest {
  name: string;
  type: string;
  outcome: string;
}

export interface ServiceRequest {
  service: string;
  purpose: string;
  outcome: string;
}

export interface DirectRequest {
  /** "GET https://…" or "TLS host:443". */
  request: string;
  outcome: string;
}

/** Every request made for a report, so a visitor can check the footprint. */
export interface RequestLog {
  dns: DnsRequest[];
  services: ServiceRequest[];
  direct: DirectRequest[];
}

export interface BlindSpot {
  id: string;
  title: string;
  detail: string;
  references?: Reference[];
}

/** What the public certificate logs give away. The names themselves are for a verified owner only. */
export interface Footprint {
  /** A minimum. null when the logs couldn't be searched. */
  names: number | null;
  detail: string;
}

export interface Report {
  schema: 1;
  /** Version of the rules that produced the labels. */
  rules: string;
  domain: string;
  checkedAt: string;
  counts: Record<Status, number>;
  coverage: { completed: number; applicable: number };
  findings: Finding[];
  optional: OptionalItem[];
  skipped: SkippedCheck[];
  mail: MailProvider;
  footprint: Footprint;
  blindSpots: { intro: string; items: BlindSpot[] };
  requests: RequestLog;
}

/** What a visitor needs to prove control of a domain. The proof stays in their browser. */
export interface Challenge {
  record: { name: string; type: "TXT"; value: string };
  proof: string;
  expires: string;
}

export interface CertificateName {
  name: string;
  issuers: string[];
  /** Latest expiry of any logged certificate for the name. */
  expires: string;
}

export interface Inventory {
  names: CertificateName[];
  complete: boolean;
  issuers: { issuer: string; certificates: number }[];
}

export interface NameReview {
  name: string;
  state: "resolves" | "no-ipv4" | "possibly-dangling" | "broken-alias" | "needs-review" | "not-in-dns" | "unknown";
  /** The last CNAME target, when there is one. */
  target: string | null;
  service: string | null;
}

const MOST_EVIDENCE = 20;

/** A domain can publish hundreds of records. The report shows enough of them to act on. */
function shorten(evidence: Evidence[]): Evidence[] {
  const rest = evidence.length - MOST_EVIDENCE;
  return rest <= 0 ? evidence : [...evidence.slice(0, MOST_EVIDENCE), { label: "Not listed", value: `${rest} more` }];
}

export const finding = (value: Finding): CheckResult => ({ kind: "finding", finding: { ...value, evidence: shorten(value.evidence) } });
export const optional = (item: OptionalItem): CheckResult => ({ kind: "optional", item });
export const skipped = (check: SkippedCheck): CheckResult => ({ kind: "skipped", check });

/** "a", "a and b", "a, b and c". */
export function list(items: string[]): string {
  if (items.length < 2) return items[0] ?? "";
  return `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;
}

/** Marks text as code. A backtick inside would end the marks early, so it's spelled out like an invisible character. */
export const asCode = (text: string): string => `\`${text.replaceAll("`", "<U+0060>")}\``;

/**
 * Text from a record inside a sentence. The page and the copied text both show it as code, so it can't
 * pass for our own words, or become a link or an image where it's pasted.
 */
export const quote = (text: string): string => asCode(text.length > 60 ? `${text.slice(0, 60)}…` : text);

export const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;
