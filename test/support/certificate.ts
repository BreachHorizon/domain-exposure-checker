import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";

/** Builds throwaway certificates, so no private key ever has to be stored in the repository. */

const tlv = (tag: number, ...parts: Uint8Array[]): Buffer => {
  const body = Buffer.concat(parts);
  const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const sequence = (...parts: Uint8Array[]) => tlv(0x30, ...parts);
const oid = (text: string) => {
  const [first = 0, second = 0, ...rest] = text.split(".").map(Number);
  const bytes = [first * 40 + second];
  for (const value of rest) {
    const groups = [value & 0x7f];
    for (let left = value >>> 7; left > 0; left >>>= 7) groups.unshift((left & 0x7f) | 0x80);
    bytes.push(...groups);
  }
  return tlv(0x06, Buffer.from(bytes));
};
const name = (commonName: string) => sequence(tlv(0x31, sequence(oid("2.5.4.3"), tlv(0x0c, Buffer.from(commonName)))));
const time = (value: number) => tlv(0x18, Buffer.from(new Date(value).toISOString().replace(/\.\d+Z$/, "Z").replace(/[-:T]/g, "")));

export interface TestCertificate {
  der: Buffer;
  pem: string;
  key: string;
}

export function createCertificate(options: {
  names: string[]; issuer?: string; notBefore: number; notAfter: number; rsa?: boolean;
}): TestCertificate {
  const { names, issuer = "Test CA", notBefore, notAfter, rsa = false } = options;
  const pair: { publicKey: KeyObject; privateKey: KeyObject } = rsa
    ? generateKeyPairSync("rsa", { modulusLength: 2048 })
    : generateKeyPairSync("ec", { namedCurve: "P-256" });
  const algorithm = rsa ? sequence(oid("1.2.840.113549.1.1.11"), Buffer.from([5, 0])) : sequence(oid("1.2.840.10045.4.3.2"));
  const alternatives = sequence(...names.map((value) => tlv(0x82, Buffer.from(value))));
  const body = sequence(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))), tlv(0x02, Buffer.from([1])), algorithm, name(issuer),
    sequence(time(notBefore), time(notAfter)), name(names[0] ?? "nobody"),
    pair.publicKey.export({ type: "spki", format: "der" }),
    tlv(0xa3, sequence(sequence(oid("2.5.29.17"), tlv(0x04, alternatives)))),
  );
  const der = sequence(body, algorithm, tlv(0x03, Buffer.from([0]), sign("sha256", body, pair.privateKey)));
  return {
    der,
    pem: `-----BEGIN CERTIFICATE-----\n${der.toString("base64").replace(/.{64}/g, "$&\n")}\n-----END CERTIFICATE-----\n`,
    key: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}
