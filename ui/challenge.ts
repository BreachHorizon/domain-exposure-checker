import { ApiError, getConfig } from "./api.ts";

/** Cloudflare Turnstile, loaded only once someone starts using the form. */

interface Turnstile {
  render(container: HTMLElement, options: Record<string, unknown>): string | undefined;
  remove(id: string): void;
}
declare global {
  interface Window {
    turnstile?: Turnstile;
  }
}

const UNAVAILABLE = "The bot check couldn't load. A content blocker may be stopping challenges.cloudflare.com.";
let loading: Promise<Turnstile> | null = null;

export function loadChallenge(): Promise<Turnstile> {
  loading ??= new Promise<Turnstile>((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    script.onload = () => (window.turnstile ? resolve(window.turnstile) : reject(new ApiError("challenge", UNAVAILABLE)));
    script.onerror = () => reject(new ApiError("challenge", UNAVAILABLE));
    document.head.append(script);
  }).catch((error: unknown) => {
    loading = null;
    throw error;
  });
  return loading;
}

/** Runs one bot check and returns its single-use token. Most people never see anything. */
export async function passChallenge(container: HTMLElement, action: "check" | "verify"): Promise<string> {
  const [turnstile, { siteKey }] = await Promise.all([loadChallenge(), getConfig()]);
  let id: string | undefined;
  try {
    return await new Promise<string>((resolve, reject) => {
      const fail = () => {
        reject(new ApiError("challenge", "The bot check didn't pass. Reload the page and try again."));
        return true;
      };
      id = turnstile.render(container, {
        sitekey: siteKey, action, theme: "dark", appearance: "interaction-only", retry: "never",
        callback: resolve, "error-callback": fail, "timeout-callback": fail, "unsupported-callback": fail,
      });
    });
  } finally {
    if (id !== undefined) turnstile.remove(id);
  }
}
