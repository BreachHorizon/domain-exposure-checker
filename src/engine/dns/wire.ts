/**
 * A small DNS message codec for DNS over HTTPS (RFC 1035, 6891, 8484, 8659, 8914).
 *
 * It reads the wire format because the resolver's JSON has no specification, and its field
 * formatting has already changed once.
 */

export const TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 } as const;
export type RecordType = keyof typeof TYPES;

/** The internet class. The others are historical. */
const IN = 1;
const OPT = 41;
const EXTENDED_ERROR = 15;

export type RecordData =
  | { type: "A"; address: string; bytes: Uint8Array }
  | { type: "AAAA"; address: string; bytes: Uint8Array }
  | { type: "NS"; target: string }
  | { type: "CNAME"; target: string }
  | { type: "MX"; preference: number; exchange: string }
  | { type: "TXT"; text: string }
  | { type: "DS"; keyTag: number; algorithm: number }
  | { type: "CAA"; tag: string; value: string }
  | { type: "unparsed"; code: number };

export interface DnsRecord {
  name: string;
  data: RecordData;
}

export interface DnsMessage {
  rcode: number;
  /** The AD bit: the resolver validated every record with DNSSEC. */
  authenticated: boolean;
  question: { name: string; code: number } | null;
  answers: DnsRecord[];
  extendedErrors: number[];
}

export function encodeName(name: string): Uint8Array {
  const trimmed = name.replace(/\.$/, "");
  const labels = trimmed === "" ? [] : trimmed.split(".");
  const out: number[] = [];
  for (const label of labels) {
    const bytes = labelBytes(label);
    if (bytes.length === 0 || bytes.length > 63) throw new RangeError("invalid DNS label");
    out.push(bytes.length, ...bytes);
  }
  out.push(0);
  if (out.length > 255) throw new RangeError("DNS name too long");
  return Uint8Array.from(out);
}

export function encodeQuery(name: string, type: RecordType, checkingDisabled = false): Uint8Array {
  const qname = encodeName(name);
  const message = new Uint8Array(12 + qname.length + 4 + 11);
  const view = new DataView(message.buffer);
  // ID stays 0 (RFC 8484 section 4.1). RD asks for recursion; AD asks to be told about validation.
  view.setUint16(2, 0x0100 | 0x0020 | (checkingDisabled ? 0x0010 : 0));
  view.setUint16(4, 1); // one question
  view.setUint16(10, 1); // one additional record: EDNS, which carries extended errors
  message.set(qname, 12);
  let offset = 12 + qname.length;
  view.setUint16(offset, TYPES[type]);
  view.setUint16(offset + 2, IN);
  offset += 4;
  view.setUint16(offset + 1, OPT); // root name (0), then type
  view.setUint16(offset + 3, 4096); // advertised payload size
  return message;
}

class Reader {
  offset = 0;
  private readonly bytes: Uint8Array;
  private readonly view: DataView;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }

  u8(): number {
    const value = this.view.getUint8(this.offset);
    this.offset += 1;
    return value;
  }

  u16(): number {
    const value = this.view.getUint16(this.offset);
    this.offset += 2;
    return value;
  }

  take(length: number): Uint8Array {
    const end = this.offset + length;
    if (end > this.bytes.length) throw new RangeError("DNS message ends early");
    const slice = this.bytes.slice(this.offset, end);
    this.offset = end;
    return slice;
  }

  name(): string {
    const labels: string[] = [];
    let position = this.offset;
    let lowest = this.offset;
    let resume = -1;
    let length = 0;
    for (;;) {
      const size = this.view.getUint8(position);
      if (size === 0) {
        position += 1;
        break;
      }
      if ((size & 0xc0) === 0xc0) {
        const target = this.view.getUint16(position) & 0x3fff;
        // Pointers must go backwards. That rules out loops.
        if (target >= lowest) throw new RangeError("invalid DNS compression pointer");
        if (resume < 0) resume = position + 2;
        lowest = target;
        position = target;
        continue;
      }
      if (size > 63) throw new RangeError("invalid DNS label length");
      const end = position + 1 + size;
      if (end > this.bytes.length) throw new RangeError("DNS message ends early");
      length += size + 1;
      if (length > 254) throw new RangeError("DNS name too long");
      labels.push(printable(this.bytes.subarray(position + 1, end)));
      position = end;
    }
    this.offset = resume < 0 ? position : resume;
    return labels.length === 0 ? "." : labels.join(".").toLowerCase();
  }
}

const isPlain = (byte: number): boolean =>
  (byte >= 0x61 && byte <= 0x7a) || (byte >= 0x30 && byte <= 0x39) || byte === 0x2d || byte === 0x5f || (byte >= 0x41 && byte <= 0x5a);

/** Keeps letters, digits, hyphens, underscores and a lone wildcard. Any other byte is written as `\DDD`, the way DNS tools do it. */
function printable(label: Uint8Array | number[]): string {
  if (label.length === 1 && label[0] === 0x2a) return "*";
  let text = "";
  for (const byte of label) text += isPlain(byte) ? String.fromCharCode(byte) : `\\${String(byte).padStart(3, "0")}`;
  return text;
}

/** The way back: the exact bytes of a label, with `\DDD` read as one byte. */
function labelBytes(label: string): number[] {
  const parts = label.match(/\\(?:[01]\d\d|2[0-4]\d|25[0-5])|[^]/gu) ?? [];
  return parts.flatMap((part) => (part.length === 4 ? [Number(part.slice(1))] : [...new TextEncoder().encode(part)]));
}

/** The one form names have in this code: lowercase, without a final dot, and unusual characters as `\DDD`. */
export function normalName(name: string): string {
  if (name === "" || name === ".") return ".";
  // Only one final dot belongs to a name. Dropping it from "a.test.." would turn a mistake into a valid name.
  return name.replace(/([^.])\.$/, "$1").split(".").map((label) => printable(labelBytes(label)).toLowerCase()).join(".");
}

/** The same for a name in someone's text, where a backslash is only a backslash. */
export const plainName = (text: string): string => normalName(text.replaceAll("\\", "\\092"));

/** A name with an empty or oversized part can't exist. */
export function canExist(name: string): boolean {
  try {
    return encodeName(name).length > 1;
  } catch {
    return false;
  }
}

function ipv6(bytes: Uint8Array): string {
  const groups = Array.from({ length: 8 }, (_, i) => ((bytes[i * 2] ?? 0) << 8) | (bytes[i * 2 + 1] ?? 0));
  let best = { start: -1, length: 1 };
  for (let start = 0; start < 8; start += 1) {
    let end = start;
    while (end < 8 && groups[end] === 0) end += 1;
    if (end - start > best.length) best = { start, length: end - start };
  }
  const hex = (part: number[]) => part.map((group) => group.toString(16)).join(":");
  if (best.start < 0) return hex(groups);
  return `${hex(groups.slice(0, best.start))}::${hex(groups.slice(best.start + best.length))}`;
}

function characterStrings(reader: Reader, end: number): Uint8Array {
  const parts: number[] = [];
  while (reader.offset < end) parts.push(...reader.take(reader.u8()));
  return Uint8Array.from(parts);
}

function recordData(reader: Reader, code: number, length: number): RecordData {
  const end = reader.offset + length;
  const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
  switch (code) {
    case TYPES.A: {
      if (length !== 4) throw new RangeError("invalid A record");
      const bytes = reader.take(4);
      return { type: "A", address: bytes.join("."), bytes };
    }
    case TYPES.AAAA: {
      if (length !== 16) throw new RangeError("invalid AAAA record");
      const bytes = reader.take(16);
      return { type: "AAAA", address: ipv6(bytes), bytes };
    }
    case TYPES.NS:
      return { type: "NS", target: reader.name() };
    case TYPES.CNAME:
      return { type: "CNAME", target: reader.name() };
    case TYPES.MX:
      return { type: "MX", preference: reader.u16(), exchange: reader.name() };
    case TYPES.TXT:
      return { type: "TXT", text: text(characterStrings(reader, end)) };
    case TYPES.DS:
      return { type: "DS", keyTag: reader.u16(), algorithm: reader.u8() };
    case TYPES.CAA: {
      reader.u8(); // flags
      const tag = text(reader.take(reader.u8())).toLowerCase();
      return { type: "CAA", tag, value: text(reader.take(Math.max(0, end - reader.offset))) };
    }
    default:
      return { type: "unparsed", code };
  }
}

/** Throws a RangeError on any malformed message. */
export function decodeMessage(bytes: Uint8Array): DnsMessage {
  const reader = new Reader(bytes);
  reader.u16(); // ID
  const flags = reader.u16();
  if ((flags & 0x8000) === 0) throw new RangeError("not a DNS response");
  if ((flags & 0x0200) !== 0) throw new RangeError("truncated DNS response");
  const questions = reader.u16();
  const answerCount = reader.u16();
  const authorityCount = reader.u16();
  const additionalCount = reader.u16();

  let question: DnsMessage["question"] = null;
  for (let i = 0; i < questions; i += 1) {
    const name = reader.name();
    const code = reader.u16();
    reader.u16(); // class
    question ??= { name, code };
  }

  const answers: DnsRecord[] = [];
  const extendedErrors: number[] = [];
  const total = answerCount + authorityCount + additionalCount;
  for (let i = 0; i < total; i += 1) {
    const name = reader.name();
    const code = reader.u16();
    const internet = reader.u16() === IN;
    reader.take(4); // TTL, or EDNS flags
    const length = reader.u16();
    const end = reader.offset + length;
    if (end > bytes.length) throw new RangeError("DNS message ends early");
    if (i < answerCount) {
      if (internet) answers.push({ name, data: recordData(reader, code, length) });
    } else if (code === OPT) {
      while (reader.offset + 4 <= end) {
        const option = reader.u16();
        const value = reader.take(reader.u16());
        if (option === EXTENDED_ERROR && value.length >= 2) extendedErrors.push(((value[0] ?? 0) << 8) | (value[1] ?? 0));
      }
    }
    reader.offset = end;
  }

  return { rcode: flags & 0x000f, authenticated: (flags & 0x0020) !== 0, question, answers, extendedErrors };
}
