import type { Fetcher } from "../engine/site.ts";

export interface TurnstileOptions {
  secret: string;
  hostname: string;
  action: string;
  /** Cloudflare's published test keys only work here. */
  development: boolean;
  fetcher: Fetcher;
}

/** Any doubt counts as a failure. The visitor's IP address isn't passed on. */
export async function passesTurnstile(token: unknown, options: TurnstileOptions): Promise<boolean> {
  const { secret, hostname, action, development, fetcher } = options;
  if (typeof token !== "string" || token === "" || token.length > 2048) return false;
  if (!development && /^[123]x0{10}/.test(secret)) return false;
  try {
    const response = await fetcher("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ secret, response: token }),
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) return false;
    const result = (await response.json()) as { success?: unknown; hostname?: unknown; action?: unknown };
    if (result.success !== true) return false;
    return development || (result.hostname === hostname && result.action === action);
  } catch {
    return false;
  }
}
