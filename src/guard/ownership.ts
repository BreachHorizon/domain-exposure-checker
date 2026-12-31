import { answered, texts, type DnsClient } from "../engine/dns/client.ts";
import type { Target } from "../engine/run.ts";
import type { Challenge } from "../engine/types.ts";
import { same, sign } from "./sign.ts";

/**
 * Domain ownership without a database.
 *
 * The visitor gets two values: a TXT record to publish, and a signed proof that stays in their
 * browser. The record is public, so on its own it proves nothing. Both are needed, and the record
 * is looked up again before every owner check, so deleting it ends access.
 */

export const RECORD_NAME = "_breach-horizon";
const LIFETIME = 72 * 60 * 60 * 1000;

const recordValue = async (secret: string, message: string) => `bh-verify=${await sign(secret, "record", message)}`;

export async function createChallenge(domain: string, secret: string, now: number): Promise<Challenge> {
  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url");
  const expires = now + LIFETIME;
  const message = `${domain}|${nonce}|${expires}`;
  return {
    record: { name: `${RECORD_NAME}.${domain}`, type: "TXT", value: await recordValue(secret, message) },
    proof: `${nonce}.${expires}.${await sign(secret, "proof", message)}`,
    expires: new Date(expires).toISOString(),
  };
}

/** Returns the TXT value this proof belongs to, or null when it's forged, expired or for another domain. */
export async function readProof(proof: string, domain: string, secret: string, now: number): Promise<string | null> {
  const match = /^([\w-]{22})\.(\d{13})\.([\w-]{43})$/.exec(proof);
  if (!match) return null;
  const [, nonce = "", expires = "", signature = ""] = match;
  const message = `${domain}|${nonce}|${expires}`;
  if (!same(signature, await sign(secret, "proof", message)) || Number(expires) <= now) return null;
  return recordValue(secret, message);
}

export async function recordPublished(domain: string, value: string, dns: DnsClient): Promise<"yes" | "no" | "unknown"> {
  const lookup = await dns.lookup(`${RECORD_NAME}.${domain}`, "TXT");
  if (!answered(lookup)) return "unknown";
  // Behind an alias, someone else could be answering.
  if (lookup.aliases.length > 0) return "no";
  return texts(lookup).some((text) => same(text.trim(), value)) ? "yes" : "no";
}

/**
 * A domain opts out with a TXT record at the same name, or by asking to be put on the list.
 * Opting out covers everything below that name.
 */
export async function optedOut({ domain, zone }: Target, listed: string[], dns: DnsClient): Promise<"yes" | "no" | "unknown"> {
  const names = [domain];
  for (let name = domain; name !== zone && name.includes("."); names.push(name)) name = name.slice(name.indexOf(".") + 1);
  if (names.some((name) => listed.includes(name))) return "yes";
  const lookups = await Promise.all(names.map((name) => dns.lookup(`${RECORD_NAME}.${name}`, "TXT")));
  if (lookups.some((lookup) => texts(lookup).some((text) => text.trim().toLowerCase() === "opt-out"))) return "yes";
  return lookups.every(answered) ? "no" : "unknown";
}
