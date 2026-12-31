import { answered, dataOf, type DnsClient } from "./dns/client.ts";

type Range = [base: number, prefix: number];

const range = (text: string): Range => {
  const [address = "", prefix] = text.split("/");
  return [address.split(".").reduce((value, octet) => value * 256 + Number(octet), 0), Number(prefix)];
};
const inside = (bytes: Uint8Array, ranges: Range[]): boolean => {
  const value = new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0);
  return ranges.some(([base, prefix]) => value >>> (32 - prefix) === base >>> (32 - prefix));
};

/** IPv4 ranges that aren't ordinary public hosts (IANA special-purpose registry). */
const NOT_PUBLIC = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
  "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
].map(range);

/** Published at https://www.cloudflare.com/ips-v4. Workers can't open raw connections to these. */
const CLOUDFLARE = [
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
  "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
].map(range);

export const onCloudflare = (bytes: Uint8Array): boolean => bytes.length === 4 && inside(bytes, CLOUDFLARE);

export function isPublicAddress(bytes: Uint8Array): boolean {
  if (bytes.length === 4) return !inside(bytes, NOT_PUBLIC);
  if (bytes.length !== 16) return false;
  const view = new DataView(bytes.buffer, bytes.byteOffset, 16);
  const first = view.getUint16(0);
  const second = view.getUint16(2);
  // Only 2000::/3 is global unicast. Loopback, link-local, private, mapped and NAT64 all fall outside it.
  if (first >>> 13 !== 0b001) return false;
  if (first === 0x2001 && (second < 0x0200 || second === 0x0db8)) return false; // protocol use, documentation
  if (first === 0x2002) return false; // 6to4 can wrap a private IPv4 address
  if (first === 0x3fff && second < 0x1000) return false; // documentation
  return true;
}

export interface Address {
  text: string;
  bytes: Uint8Array;
  public: boolean;
}

export interface HostAddresses {
  addresses: Address[];
  /** False when a lookup failed, so an empty list never passes for "it has no address". */
  complete: boolean;
}

export const hasNoAddress = ({ addresses, complete }: HostAddresses): boolean => complete && addresses.length === 0;

export async function addressesOf(dns: DnsClient, host: string): Promise<HostAddresses> {
  const lookups = await Promise.all([dns.lookup(host, "A"), dns.lookup(host, "AAAA")]);
  return {
    complete: lookups.every(answered),
    addresses: lookups.flatMap((lookup) =>
      [...dataOf(lookup, "A"), ...dataOf(lookup, "AAAA")].map(({ address, bytes }) => ({ text: address, bytes, public: isPublicAddress(bytes) })),
    ),
  };
}
