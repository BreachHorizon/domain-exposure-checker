import type { Challenge, Finding, Inventory, NameReview, Report, RequestLog } from "../src/engine/types.ts";

export interface Config {
  siteKey: string;
  mode: "on" | "dns-only" | "off";
  ownerChecks: boolean;
}

export type Ownership = Challenge & { domain: string };

export interface StepResults {
  inventory: { inventory: Inventory; requests: RequestLog };
  names: { names: NameReview[]; findings: Finding[]; requests: RequestLog };
  dkim: { findings: Finding[]; requests: RequestLog };
  tls: { findings: Finding[]; requests: RequestLog };
}

/** Its message is written for the visitor. */
export class ApiError extends Error {
  override name = "ApiError";
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

async function call<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch(path, {
    ...(body === undefined ? {} : { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }),
    signal: AbortSignal.timeout(90_000),
  }).catch(() => null);
  if (!response) throw new ApiError("network", "We couldn't reach Breach Horizon. Check your connection and try again.");
  // When the service is overloaded or broken, the host answers with a page of its own.
  const reply: { error?: { code: string; message: string } } | null = await response.json().catch(() => null);
  if (!reply) throw new ApiError("down", "The check isn't available right now. Please try again later.");
  if (!response.ok || reply.error) throw new ApiError(reply.error?.code ?? "failed", reply.error?.message ?? "Something went wrong. Try again in a minute.");
  return reply as T;
}

let config: Promise<Config> | null = null;
export function getConfig(): Promise<Config> {
  config ??= call<Config>("/api/config").catch((error: unknown) => {
    config = null; // let the next attempt try again
    throw error;
  });
  return config;
}

export const requestReport = (domain: string, token: string) => call<{ report: Report }>("/api/check", { domain, authorized: true, token });
export const requestChallenge = (domain: string, token: string) => call<Ownership>("/api/owner/challenge", { domain, authorized: true, token });
export const requestSample = () => call<Report>("/sample.json");
export const runStep = <S extends keyof StepResults>(step: S, owned: Ownership, more: Record<string, unknown> = {}) =>
  call<StepResults[S]>("/api/owner/run", { domain: owned.domain, proof: owned.proof, step, ...more });

export const messageOf = (error: unknown): string => (error instanceof ApiError ? error.message : "Something went wrong on this page. Reload it and try again.");
