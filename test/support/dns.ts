import type { DnsTransport } from "../../src/engine/dns/client.ts";
import { encodeName, TYPES, type RecordType } from "../../src/engine/dns/wire.ts";

/** Records in the usual text form: { "example.com": { MX: ["10 mail.example.com"] } }. */
export type ZoneData = Record<string, Partial<Record<RecordType, string[]>>>;

/** bogus: SERVFAIL with the DNSSEC error code, unless validation is switched off. */
export type Failure = "servfail" | "bogus" | "timeout" | "error" | "garbage";

export interface FakeDns {
  zone: ZoneData;
  /** Keys are "name TYPE", or "name *" for every type. */
  failures?: Record<string, Failure>;
  /** Names answered with the "authenticated" flag, along with everything under them. */
  signed?: string[];
}

const TYPE_NAMES = new Map(Object.entries(TYPES).map(([name, code]) => [code as number, name as RecordType]));
const u16 = (value: number): number[] => [value >> 8, value & 0xff];

function ipv6Bytes(text: string): number[] {
  const [before = "", after] = text.split("::");
  const parse = (part: string) => part.split(":").filter(Boolean).map((group) => parseInt(group, 16));
  const [head, tail] = [parse(before), parse(after ?? "")];
  return [...head, ...Array<number>(8 - head.length - tail.length).fill(0), ...tail].flatMap(u16);
}

function rdata(type: RecordType, value: string): number[] {
  const words = value.split(" ");
  const chunk = (text: string): number[] => {
    const bytes = [...new TextEncoder().encode(text)];
    const out: number[] = [];
    for (let i = 0; i < Math.max(1, bytes.length); i += 255) out.push(Math.min(255, bytes.length - i), ...bytes.slice(i, i + 255));
    return out;
  };
  switch (type) {
    case "A": return value.split(".").map(Number);
    case "AAAA": return ipv6Bytes(value);
    case "NS": case "CNAME": return [...encodeName(value)];
    case "MX": return [...u16(Number(words[0])), ...encodeName(words[1] === "." ? "" : (words[1] ?? ""))];
    case "TXT": return chunk(value);
    case "DS": return [...u16(Number(words[0])), Number(words[1]), 2, ...Array<number>(32).fill(7)];
    case "CAA": {
      const [tag = "", ...rest] = words;
      return [0, tag.length, ...new TextEncoder().encode(tag), ...new TextEncoder().encode(rest.join(" "))];
    }
  }
}

export function readQuestion(query: Uint8Array): { name: string; type: RecordType; checkingDisabled: boolean; end: number } {
  const labels: string[] = [];
  let offset = 12;
  for (let size = query[offset] ?? 0; size > 0; size = query[offset] ?? 0) {
    labels.push(new TextDecoder().decode(query.subarray(offset + 1, offset + 1 + size)));
    offset += size + 1;
  }
  const code = ((query[offset + 1] ?? 0) << 8) | (query[offset + 2] ?? 0);
  const type = TYPE_NAMES.get(code);
  if (!type) throw new Error(`unexpected query type ${code}`);
  return { name: labels.join("."), type, checkingDisabled: ((query[3] ?? 0) & 0x10) !== 0, end: offset + 5 };
}

/** Answers a real DNS query message from the zone data. */
export function answer(query: Uint8Array, { zone, failures = {}, signed = [] }: FakeDns): Uint8Array<ArrayBuffer> {
  const { name, type, checkingDisabled, end } = readQuestion(query);
  const failure = failures[`${name} ${type}`] ?? failures[`${name} *`];
  if (failure === "timeout") throw new DOMException("too slow", "TimeoutError");
  if (failure === "error") throw new TypeError("network failure");
  if (failure === "garbage") return Uint8Array.from([1, 2, 3]);

  const question = query.subarray(12, end);
  const reply = (rcode: number, answers: number[][], extendedError?: number) => {
    const authenticated = signed.some((zoneName) => name === zoneName || name.endsWith(`.${zoneName}`)) && !checkingDisabled;
    const option = extendedError === undefined ? [] : [...u16(15), ...u16(2), ...u16(extendedError)];
    return Uint8Array.from([
      0, 0, 0x81, 0x80 | (authenticated ? 0x20 : 0) | (checkingDisabled ? 0x10 : 0) | rcode,
      ...u16(1), ...u16(answers.length), ...u16(0), ...u16(1),
      ...question, ...answers.flat(),
      0, ...u16(41), ...u16(1232), 0, 0, 0, 0, ...u16(option.length), ...option,
    ]);
  };
  if (failure === "servfail") return reply(2, []);
  if (failure === "bogus" && !checkingDisabled) return reply(2, [], 6);

  const find = (owner: string) => {
    if (zone[owner]) return zone[owner];
    if (Object.keys(zone).some((key) => key.endsWith(`.${owner}`))) return {}; // an empty name in the tree
    return zone[`*.${owner.slice(owner.indexOf(".") + 1)}`];
  };
  const answers: number[][] = [];
  const add = (owner: string, recordType: RecordType, value: string) => {
    const data = rdata(recordType, value);
    // Point back to the question where possible, as real servers do.
    answers.push([...(owner === name ? [0xc0, 12] : encodeName(owner)), ...u16(TYPES[recordType]), ...u16(1), 0, 0, 1, 44, ...u16(data.length), ...data]);
  };
  let owner = name;
  let node = find(owner);
  while (node?.CNAME?.[0] !== undefined && type !== "CNAME") {
    const target = node.CNAME[0];
    add(owner, "CNAME", target);
    owner = target;
    node = find(owner);
  }
  for (const value of node?.[type] ?? []) add(owner, type, value);
  return reply(node === undefined ? 3 : 0, answers);
}

export const fakeDns = (data: FakeDns): DnsTransport => async (message) => answer(message, data);
