import { sign } from "./sign.ts";

/** Most uses per UTC day. */
export const DAILY = {
  /** Checks and verification requests from one visitor. */
  visitor: 30,
  /** Checks and verification requests across the whole service. */
  service: 2000,
  /** Reports that contact one site directly, whoever asks. Later ones rely on public records. */
  site: 3,
  /** Owner check steps from one visitor, whether or not their record is found. */
  attempts: 120,
  /** Owner check steps across the whole service, counted once the record is found. */
  steps: 4000,
  /** Owner check steps for one domain, counted once its record is found. */
  owner: 60,
} as const;

export type LimitKind = keyof typeof DAILY;

export interface LimitStore {
  /** Short-term limit for one visitor. */
  burst(key: string): Promise<boolean>;
  /** Counts one use and says whether it was within the limit. */
  take(key: string, limit: number): Promise<boolean>;
}

/** Counters are named by a keyed hash that changes every day, so they can't be traced to a person or a domain. */
export class Limits {
  private readonly store: LimitStore;
  private readonly secret: string;
  private readonly today: string;

  constructor(store: LimitStore, secret: string, now: number) {
    this.store = store;
    this.secret = secret;
    this.today = new Date(now).toISOString().slice(0, 10);
  }

  async burst(visitor: string): Promise<boolean> {
    return this.store.burst(await this.key("burst", visitor));
  }

  async take(kind: LimitKind, subject: string): Promise<boolean> {
    return this.store.take(await this.key(kind, subject), DAILY[kind]);
  }

  private key(kind: string, subject: string): Promise<string> {
    return sign(this.secret, "limit", `${kind}|${this.today}|${subject}`);
  }
}

/** One home or office usually holds a whole IPv6 /64, so that counts as one visitor. */
export function visitorOf(address: string | null): string {
  if (address === null || address === "") return "unknown";
  if (!address.includes(":")) return address;
  const [before = "", after] = address.toLowerCase().split("::");
  const head = before === "" ? [] : before.split(":");
  const tail = after === undefined || after === "" ? [] : after.split(":");
  const gap = after === undefined ? 0 : Math.max(0, 8 - head.length - tail.length);
  const groups = [...head, ...Array<string>(gap).fill("0"), ...tail];
  return `${groups.slice(0, 4).map((group) => group.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}
