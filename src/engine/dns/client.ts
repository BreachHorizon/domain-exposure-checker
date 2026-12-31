import { readBytes } from "../body.ts";
import type { DnsRequest } from "../types.ts";
import { decodeMessage, encodeQuery, plainName, TYPES, type DnsRecord, type RecordData, type RecordType } from "./wire.ts";

/** Sends one DNS message and returns the reply. */
export type DnsTransport = (message: Uint8Array, signal: AbortSignal) => Promise<Uint8Array>;

/**
 * ok / nodata / nxdomain are answers. The rest mean "we don't know", and no check
 * may treat them as "the record is missing".
 */
export type Outcome = "ok" | "nodata" | "nxdomain" | "servfail" | "timeout" | "error" | "limit";

export interface Lookup {
  name: string;
  type: RecordType;
  outcome: Outcome;
  /** Records of the requested type. */
  records: DnsRecord[];
  /** CNAME targets followed on the way, in order. */
  aliases: string[];
  authenticated: boolean;
  /** The resolver itself says DNSSEC validation failed (RFC 8914 codes 6 to 12). */
  bogus: boolean;
}

export interface DnsClientOptions {
  /** Most queries one report may send. */
  limit: number;
  timeoutMs?: number;
  concurrency?: number;
}

export const answered = (lookup: Lookup): boolean =>
  lookup.outcome === "ok" || lookup.outcome === "nodata" || lookup.outcome === "nxdomain";

export function dataOf<T extends RecordData["type"]>(lookup: Lookup, type: T): Extract<RecordData, { type: T }>[] {
  return lookup.records.flatMap((record) =>
    record.data.type === type ? [record.data as Extract<RecordData, { type: T }>] : [],
  );
}

export const texts = (lookup: Lookup): string[] => dataOf(lookup, "TXT").map((data) => data.text);

const OUTCOME_TEXT: Record<Outcome, string> = {
  ok: "answered",
  nodata: "no such record",
  nxdomain: "name does not exist",
  servfail: "resolver could not answer",
  timeout: "timed out",
  error: "failed",
  limit: "not sent: request limit reached",
};

export class DnsClient {
  /** Asks the resolver to skip DNSSEC validation. Set once a zone is known to be broken. */
  checkingDisabled = false;
  readonly log: DnsRequest[] = [];

  private readonly transport: DnsTransport;
  private readonly timeoutMs: number;
  private readonly cache = new Map<string, Promise<Lookup>>();
  private readonly waiting: (() => void)[] = [];
  private free: number;
  private remaining: number;

  constructor(transport: DnsTransport, options: DnsClientOptions) {
    this.transport = transport;
    this.remaining = options.limit;
    this.timeoutMs = options.timeoutMs ?? 4000;
    // Workers holds a seventh simultaneous connection back, which would eat into the timeout.
    this.free = options.concurrency ?? 5;
  }

  lookup(name: string, type: RecordType): Promise<Lookup> {
    const asked = name.toLowerCase().replace(/\.$/, ""); // a record may write a name with its final dot
    const key = `${this.checkingDisabled ? "cd " : ""}${type} ${asked}`;
    let pending = this.cache.get(key);
    if (!pending) {
      pending = this.ask(asked, type);
      this.cache.set(key, pending);
    }
    return pending;
  }

  private async ask(name: string, type: RecordType): Promise<Lookup> {
    let result = await this.send(name, type);
    // One retry, for transport trouble only. SERVFAIL is an answer about the zone.
    if ((result.outcome === "timeout" || result.outcome === "error") && this.remaining > 0) result = await this.send(name, type);
    return result;
  }

  private async send(name: string, type: RecordType): Promise<Lookup> {
    const base = { name, type, records: [], aliases: [], authenticated: false, bogus: false };
    if (this.remaining <= 0) return this.record({ ...base, outcome: "limit" });
    this.remaining -= 1;
    await this.acquire();
    try {
      const reply = decodeMessage(
        await this.transport(encodeQuery(name, type, this.checkingDisabled), AbortSignal.timeout(this.timeoutMs)),
      );
      if (reply.question?.name !== plainName(name) || reply.question.code !== TYPES[type]) {
        return this.record({ ...base, outcome: "error" });
      }
      const records = reply.answers.filter((record) => record.data.type === type);
      const aliases = reply.answers.flatMap((record) => (record.data.type === "CNAME" ? [record.data.target] : []));
      const outcome: Outcome =
        reply.rcode === 0 ? (records.length > 0 ? "ok" : "nodata")
        : reply.rcode === 3 ? "nxdomain"
        : reply.rcode === 2 ? "servfail"
        : "error";
      const bogus = reply.extendedErrors.some((code) => code >= 6 && code <= 12);
      return this.record({ name, type, outcome, records, aliases, authenticated: reply.authenticated, bogus });
    } catch (error) {
      const timedOut = error instanceof Error && (error.name === "TimeoutError" || error.name === "AbortError");
      return this.record({ ...base, outcome: timedOut ? "timeout" : "error" });
    } finally {
      this.release();
    }
  }

  private record(lookup: Lookup): Lookup {
    this.log.push({ name: lookup.name, type: lookup.type, outcome: OUTCOME_TEXT[lookup.outcome] });
    return lookup;
  }

  private async acquire(): Promise<void> {
    if (this.free > 0) {
      this.free -= 1;
      return;
    }
    await new Promise<void>((resolve) => this.waiting.push(resolve));
  }

  private release(): void {
    const next = this.waiting.shift();
    if (next) next();
    else this.free += 1;
  }
}

/** The largest DNS message there can be. */
const MAX_BYTES = 65_535;

/** DNS over HTTPS by POST, so the name being asked about is never in a URL. */
export function dohTransport(url: string, fetcher: typeof fetch): DnsTransport {
  return async (message, signal) => {
    const response = await fetcher(url, {
      method: "POST",
      headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
      body: message,
      redirect: "manual",
      signal,
    });
    if (!response.ok) throw new Error(`resolver returned ${response.status}`);
    const reply = await readBytes(response, MAX_BYTES);
    if (reply === null) throw new Error("resolver reply too large");
    return reply;
  };
}
