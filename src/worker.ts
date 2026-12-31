import { connect } from "cloudflare:sockets";
import { DurableObject } from "cloudflare:workers";
import { handle, type App } from "./app.ts";
import { dohTransport } from "./engine/dns/client.ts";
import type { Dial } from "./engine/tls.ts";

interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
  BURST: { limit(options: { key: string }): Promise<{ success: boolean }> };
  COUNTER: { getByName(name: string): Pick<Counter, "take"> };
  ENVIRONMENT: string;
  SERVICE_MODE: string;
  OWNER_CHECKS: string;
  TURNSTILE_SITE_KEY: string;
  /** Secrets. Set with `wrangler secret put`, or in .dev.vars for local development. */
  APP_SECRET?: string;
  TURNSTILE_SECRET?: string;
  CT_API_KEY?: string;
  OPT_OUT_DOMAINS?: string;
}

/** Counts uses of one thing on one day, then deletes itself. It never learns what it's counting. */
export class Counter extends DurableObject {
  async take(limit: number): Promise<boolean> {
    const used = (await this.ctx.storage.get<number>("used")) ?? 0;
    if (used >= limit) return false;
    await this.ctx.storage.put("used", used + 1);
    if (used === 0) await this.ctx.storage.setAlarm(Date.now() + 25 * 60 * 60 * 1000);
    return true;
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}

const dial: Dial = async (address, port) => {
  const socket = connect({ hostname: address, port }, { secureTransport: "off" });
  await socket.opened;
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  return {
    write: (bytes) => writer.write(bytes),
    read: async () => (await reader.read()).value ?? null,
    close: () => socket.close(),
  };
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (!new URL(request.url).pathname.startsWith("/api/")) return env.ASSETS.fetch(request);

    const { APP_SECRET, TURNSTILE_SECRET, TURNSTILE_SITE_KEY } = env;
    if (!APP_SECRET || APP_SECRET.length < 32 || !TURNSTILE_SECRET || !TURNSTILE_SITE_KEY) {
      return Response.json({ error: { code: "setup", message: "This site isn't fully set up yet." } }, { status: 503, headers: { "cache-control": "no-store" } });
    }
    const app: App = {
      // Anything misspelled switches checks off, not on.
      mode: env.SERVICE_MODE === "on" || env.SERVICE_MODE === "dns-only" ? env.SERVICE_MODE : "off",
      ownerChecks: env.OWNER_CHECKS === "on",
      development: env.ENVIRONMENT === "development",
      secret: APP_SECRET,
      turnstile: { siteKey: TURNSTILE_SITE_KEY, secret: TURNSTILE_SECRET },
      ctKey: env.CT_API_KEY,
      optOuts: (env.OPT_OUT_DOMAINS ?? "").toLowerCase().split(/[\s,]+/).filter(Boolean),
      fetcher: (url, init) => fetch(url, init),
      dnsTransport: dohTransport("https://cloudflare-dns.com/dns-query", (url, init) => fetch(url, init)),
      dial,
      limits: {
        burst: async (key) => (await env.BURST.limit({ key })).success,
        take: (key, limit) => env.COUNTER.getByName(key).take(limit),
      },
      now: Date.now,
    };
    return handle(request, app);
  },
};
