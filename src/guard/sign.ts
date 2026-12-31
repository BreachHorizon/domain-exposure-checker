import { timingSafeEqual } from "node:crypto";

/** HMAC-SHA-256 in base64url. The purpose keeps a value made for one use from working in another. */
export async function sign(secret: string, purpose: "proof" | "record" | "limit", message: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(`${purpose}\n${message}`));
  return Buffer.from(signature).toString("base64url");
}

export function same(a: string, b: string): boolean {
  const [left, right] = [Buffer.from(a), Buffer.from(b)];
  return left.length === right.length && timingSafeEqual(left, right);
}
