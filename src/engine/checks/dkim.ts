import { answered, texts, type DnsClient } from "../dns/client.ts";
import { finding, list, plural, type CheckResult, type Evidence, type MailProvider, type Status } from "../types.ts";

/**
 * Owner-only. Selectors can't be listed from outside, so the owner supplies them.
 * A provider's documented defaults are tried as well.
 */
const DEFAULTS: Partial<Record<MailProvider, string[]>> = {
  microsoft365: ["selector1", "selector2"],
  google: ["google"],
};
const COMMON = ["default", "dkim", "k1", "s1", "s2"];

export type KeyState =
  | { state: "ok"; kind: string }
  | { state: "short" | "weak"; bits: number }
  | { state: "revoked" | "unreadable" | "missing" | "unknown" };

/** RFC 8301: keys under 1024 bits don't count, and 2048 bits is what signers should use. */
export async function readKey(records: string[]): Promise<KeyState> {
  const record = records.find((text) => /(?:^|;)\s*p\s*=/i.test(text));
  if (record === undefined) return { state: "missing" };
  const tags = new Map(
    record.split(";").flatMap((part) => {
      const equals = part.indexOf("=");
      return equals < 1 ? [] : [[part.slice(0, equals).trim().toLowerCase(), part.slice(equals + 1).replace(/\s+/g, "")] as const];
    }),
  );
  const key = tags.get("p") ?? "";
  if (key === "") return { state: "revoked" };
  try {
    const der = Uint8Array.from(atob(key), (char) => char.charCodeAt(0));
    // RFC 8463: an Ed25519 record holds the bare 32-byte key.
    if ((tags.get("k") ?? "rsa").toLowerCase() === "ed25519") return der.length === 32 ? { state: "ok", kind: "Ed25519" } : { state: "unreadable" };
    const imported = await crypto.subtle.importKey("spki", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, true, ["verify"]);
    const bits = (imported.algorithm as { modulusLength?: number }).modulusLength ?? 0;
    if (bits < 1024) return { state: "short", bits };
    if (bits < 2048) return { state: "weak", bits };
    return { state: "ok", kind: `RSA ${bits}` };
  } catch {
    return { state: "unreadable" };
  }
}

function describe(key: KeyState): string {
  switch (key.state) {
    case "ok": return `${key.kind} key`;
    case "short": return `${key.bits}-bit key: too short, receivers ignore it`;
    case "weak": return `${key.bits}-bit key: 2048 is recommended`;
    case "revoked": return "revoked: the record is there but holds no key";
    case "unreadable": return "a record is there but its key can't be read";
    case "missing": return "nothing published";
    case "unknown": return "lookup failed";
  }
}

export async function checkDkim(domain: string, supplied: string[], mail: MailProvider, dns: DnsClient): Promise<CheckResult> {
  const defaults = DEFAULTS[mail] ?? [];
  const tried = [...new Set([...supplied, ...defaults, ...COMMON])];
  const keys = await Promise.all(
    tried.map(async (selector) => {
      const lookup = await dns.lookup(`${selector}._domainkey.${domain}`, "TXT");
      const key: KeyState = answered(lookup) ? await readKey(texts(lookup)) : { state: "unknown" };
      return { selector, key, named: supplied.includes(selector) };
    }),
  );
  // Only mention a guess when it found something. Selectors the owner named are always reported.
  const reported = keys.filter(({ key, named }) => named || (key.state !== "missing" && key.state !== "unknown"));
  const evidence: Evidence[] = reported.map(({ selector, key }) => ({ label: `${selector}._domainkey`, value: describe(key) }));
  const having = (...states: KeyState["state"][]) => reported.filter(({ key }) => states.includes(key.state)).map(({ selector }) => selector);

  const working = having("ok", "weak");
  const broken = having("short", "unreadable");
  const missing = having("missing");
  const revoked = having("revoked").filter((selector) => supplied.includes(selector));
  const weak = having("weak");
  const failed = having("unknown");

  const rotate = mail === "microsoft365"
    ? ["In Microsoft Defender, rotate the DKIM keys for this domain. The DNS records stay the same.", `To get 2048-bit keys, use PowerShell: Rotate-DkimSigningConfig -Identity ${domain} -KeySize 2048. It takes two rotations to replace both keys.`]
    : ["Create a new 2048-bit key at the service that uses this selector.", "Publish the new record, then switch signing over."];

  let status: Status;
  let title: string;
  let observed: string;
  let fix: string[] | undefined;
  if (broken.length > 0) {
    status = "action";
    title = `${plural(broken.length, "DKIM key")} won't be accepted`;
    observed = `Receivers can't use the key at ${list(broken)}.`;
    fix = rotate;
  } else if (missing.length > 0) {
    status = "review";
    title = `No DKIM key is published for ${list(missing)}`;
    observed = `You named ${missing.length === 1 ? "this selector" : "these selectors"}, but there's no key in DNS. Mail signed with ${missing.length === 1 ? "it" : "them"} fails DKIM.`;
    fix = ["Check the selector name in a delivered message: it's the s= value in the DKIM-Signature header.", "Publish the record your provider gives you."];
  } else if (revoked.length > 0) {
    status = "review";
    title = `The DKIM key for ${list(revoked)} has been withdrawn`;
    observed = "The record is still there but holds no key. That's normal for a selector you've retired. If something still signs with it, that mail fails DKIM.";
    fix = ["Check that nothing signs with this selector any more.", "If something does, publish a new key for it."];
  } else if (weak.length > 0) {
    status = "review";
    title = `${plural(weak.length, "DKIM key")} should be longer`;
    observed = `The key at ${list(weak)} is shorter than the recommended 2048 bits.`;
    fix = rotate;
  } else if (working.length > 0) {
    status = failed.length > 0 ? "unknown" : "healthy";
    title = `DKIM keys are published for ${plural(working.length, "selector")}`;
    observed = `We found usable keys at ${list(working)}.${failed.length > 0 ? ` The lookup for ${list(failed)} failed.` : ""}`;
  } else {
    status = "unknown";
    title = "No DKIM key found yet";
    observed = `We tried ${list(tried)}. A key could be published under another name.`;
    fix = ["Open a delivered message and find s= in its DKIM-Signature header.", "Enter that selector and run this check again."];
  }
  return finding({
    id: "dkim", area: "email", status, title, observed, evidence,
    limits: "A published key doesn't prove that your mail is signed with it. Selectors can't be listed from outside, so there may be others.",
    ...(fix ? { why: "DKIM signs your mail, so receivers can tell it's really from you even after forwarding. DMARC depends on it.", fix } : {}),
    owner: mail === "microsoft365" ? "Microsoft 365 administrator" : "Email administrator",
    verify: "Send a message to an outside mailbox and check that its headers say dkim=pass.",
    references: [
      mail === "microsoft365"
        ? { label: "Set up DKIM in Microsoft 365", url: "https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure" }
        : { label: "RFC 8301, DKIM key sizes", url: "https://www.rfc-editor.org/rfc/rfc8301.html" },
    ],
  });
}
