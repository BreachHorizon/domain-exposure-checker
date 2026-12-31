/**
 * Reads the certificate a server presents. It opens an ordinary TLS handshake, stops as soon as the
 * certificate arrives and closes the connection. No application data is ever sent.
 *
 * Workers has no API for a peer's certificate, so the start of the handshake is done here:
 * TLS 1.3 (RFC 8446) with X25519 or P-256, or TLS 1.2, where the certificate isn't encrypted.
 * This only reports what was presented. Whether it's trusted is a separate check.
 */

type Bytes = Uint8Array<ArrayBuffer>;

export interface ByteStream {
  write(bytes: Uint8Array): Promise<void>;
  /** Resolves to null at the end of the stream. */
  read(): Promise<Uint8Array | null>;
  close(): Promise<void>;
}

/** Connects to an IP address that has already been checked, never to a name. */
export type Dial = (address: string, port: number) => Promise<ByteStream>;

export interface Presented {
  protocol: "TLS 1.3" | "TLS 1.2";
  /** DER certificates, the server's own first. */
  chain: Uint8Array[];
}

export class TlsError extends Error {
  override name = "TlsError";
}

const MAX_HANDSHAKE_BYTES = 64 * 1024;
const RECORD = { changeCipherSpec: 20, alert: 21, handshake: 22, encrypted: 23 } as const;
const MESSAGE = { serverHello: 2, certificate: 11 } as const;
const GROUP = { x25519: 0x001d, p256: 0x0017, p384: 0x0018 } as const;
const RETRY_REQUEST = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";

const concat = (...parts: Uint8Array[]): Bytes => {
  const out = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const uint = (value: number, size: 1 | 2 | 3): Bytes =>
  Uint8Array.from({ length: size }, (_, i) => (value >>> (8 * (size - 1 - i))) & 0xff);
const sized = (size: 1 | 2 | 3, body: Bytes): Bytes => concat(uint(body.length, size), body);
const ascii = (text: string): Bytes => new TextEncoder().encode(text);
const u16s = (...values: number[]): Bytes => concat(...values.map((value) => uint(value, 2)));
const extension = (type: number, body: Bytes): Bytes => concat(uint(type, 2), sized(2, body));

class Cursor {
  offset = 0;
  private readonly bytes: Bytes;
  constructor(bytes: Bytes) {
    this.bytes = bytes;
  }
  get left(): number {
    return this.bytes.length - this.offset;
  }
  take(size: number): Bytes {
    if (size > this.left) throw new TlsError("the server's reply was cut short");
    this.offset += size;
    return this.bytes.subarray(this.offset - size, this.offset);
  }
  uint(size: 1 | 2 | 3): number {
    return this.take(size).reduce((value, byte) => value * 256 + byte, 0);
  }
  sized(size: 1 | 2 | 3): Bytes {
    return this.take(this.uint(size));
  }
}

/** Grows by doubling, so a server that sends one byte at a time can't make this slow. */
class Inbox {
  private bytes: Bytes = new Uint8Array(8192);
  private start = 0;
  private end = 0;
  get length(): number {
    return this.end - this.start;
  }
  add(chunk: Uint8Array): void {
    if (this.end + chunk.length > this.bytes.length) {
      const next = new Uint8Array(Math.max(this.bytes.length, (this.length + chunk.length) * 2));
      next.set(this.bytes.subarray(this.start, this.end));
      this.end -= this.start;
      this.start = 0;
      this.bytes = next;
    }
    this.bytes.set(chunk, this.end);
    this.end += chunk.length;
  }
  peek(size: number): Bytes {
    return this.bytes.subarray(this.start, this.start + size);
  }
  take(size: number): Bytes {
    const taken = this.peek(size).slice();
    this.start += size;
    return taken;
  }
}

interface KeyPair {
  group: number;
  algorithm: { name: string; namedCurve?: string };
  privateKey: CryptoKey;
  share: Bytes;
}

async function keyPair(group: number, algorithm: KeyPair["algorithm"]): Promise<KeyPair> {
  const pair = (await crypto.subtle.generateKey(algorithm, false, ["deriveBits"])) as { publicKey: CryptoKey; privateKey: CryptoKey };
  return { group, algorithm, privateKey: pair.privateKey, share: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)) };
}

function clientHello(serverName: string, keys: KeyPair[]): Bytes {
  const extensions = concat(
    extension(0, sized(2, concat(uint(0, 1), sized(2, ascii(serverName))))), // server_name
    extension(10, sized(2, u16s(GROUP.x25519, GROUP.p256, GROUP.p384))), // supported_groups
    extension(11, sized(1, uint(0, 1))), // ec_point_formats
    extension(13, sized(2, u16s(0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807))), // signature_algorithms
    extension(16, sized(2, concat(sized(1, ascii("h2")), sized(1, ascii("http/1.1"))))), // ALPN
    extension(23, new Uint8Array()), // extended_master_secret
    extension(0xff01, uint(0, 1)), // renegotiation_info
    extension(43, sized(1, u16s(0x0304, 0x0303))), // supported_versions
    extension(45, sized(1, uint(1, 1))), // psk_key_exchange_modes
    extension(51, sized(2, concat(...keys.map(({ group, share }) => concat(uint(group, 2), sized(2, share)))))), // key_share
  );
  const suites = u16s(
    0x1301, 0x1302, // TLS 1.3, AES-GCM only: Web Crypto has no ChaCha20
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
  );
  const body = concat(
    uint(0x0303, 2), crypto.getRandomValues(new Uint8Array(32)), sized(1, crypto.getRandomValues(new Uint8Array(32))),
    sized(2, suites), sized(1, uint(0, 1)), sized(2, extensions),
  );
  return concat(uint(1, 1), sized(3, body));
}

interface ServerHello {
  version: number;
  suite: number;
  share: { group: number; key: Bytes } | null;
}

function parseServerHello(body: Bytes): ServerHello {
  const cursor = new Cursor(body);
  const hello: ServerHello = { version: cursor.uint(2), suite: 0, share: null };
  const random = cursor.take(32);
  if (Buffer.from(random).toString("hex") === RETRY_REQUEST) throw new TlsError("the server wants a key type this check doesn't support");
  cursor.sized(1);
  hello.suite = cursor.uint(2);
  cursor.uint(1);
  if (cursor.left < 2) return hello;
  const extensions = new Cursor(cursor.sized(2));
  while (extensions.left >= 4) {
    const type = extensions.uint(2);
    const value = new Cursor(extensions.sized(2));
    if (type === 43) hello.version = value.uint(2);
    if (type === 51) hello.share = { group: value.uint(2), key: value.sized(2) };
  }
  return hello;
}

function parseCertificates(body: Bytes, tls13: boolean): Bytes[] {
  const cursor = new Cursor(body);
  if (tls13) cursor.sized(1); // certificate_request_context
  const entries = new Cursor(cursor.sized(3));
  const chain: Bytes[] = [];
  while (entries.left > 0 && chain.length < 10) {
    chain.push(entries.sized(3).slice());
    if (tls13) entries.sized(2); // per-certificate extensions
  }
  if (chain.length === 0) throw new TlsError("the server sent no certificate");
  return chain;
}

type HashName = "SHA-256" | "SHA-384";

async function hmac(hash: HashName, key: Bytes, data: Bytes): Promise<Bytes> {
  const imported = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", imported, data));
}

/** HKDF-Expand-Label. Every output used here fits in one HMAC block. */
async function expand(hash: HashName, secret: Bytes, label: string, context: Bytes, length: number): Promise<Bytes> {
  const info = concat(uint(length, 2), sized(1, ascii(`tls13 ${label}`)), sized(1, context));
  return (await hmac(hash, secret, concat(info, uint(1, 1)))).slice(0, length);
}

type Decrypt = (header: Bytes, body: Bytes) => Promise<{ type: number; body: Bytes }>;

/** Derives the server's handshake key (RFC 8446 section 7.1) and returns a record decrypter. */
async function serverDecrypter(hello: ServerHello, keys: KeyPair[], transcript: Bytes): Promise<Decrypt> {
  const hash: HashName = hello.suite === 0x1302 ? "SHA-384" : "SHA-256";
  if (hello.suite !== 0x1301 && hello.suite !== 0x1302) throw new TlsError("the server chose a cipher this check doesn't support");
  const pair = keys.find(({ group }) => group === hello.share?.group);
  if (!pair || !hello.share) throw new TlsError("the server chose a key type this check doesn't support");
  const peer = await crypto.subtle.importKey("raw", hello.share.key, pair.algorithm, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: pair.algorithm.name, public: peer }, pair.privateKey, 256));

  const digest = async (data: Bytes) => new Uint8Array(await crypto.subtle.digest(hash, data));
  const size = hash === "SHA-384" ? 48 : 32;
  const zeros = new Uint8Array(size);
  const early = await hmac(hash, zeros, zeros);
  const derived = await expand(hash, early, "derived", await digest(new Uint8Array()), size);
  const handshake = await hmac(hash, derived, shared);
  const traffic = await expand(hash, handshake, "s hs traffic", await digest(transcript), size);
  const key = await crypto.subtle.importKey("raw", await expand(hash, traffic, "key", new Uint8Array(), hello.suite === 0x1302 ? 32 : 16), "AES-GCM", false, ["decrypt"]);
  const iv = await expand(hash, traffic, "iv", new Uint8Array(), 12);

  let sequence = 0;
  return async (header, body) => {
    const nonce = iv.slice();
    new DataView(nonce.buffer).setUint32(8, new DataView(nonce.buffer).getUint32(8) ^ sequence);
    sequence += 1;
    let plain: Bytes;
    try {
      plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: header }, key, body));
    } catch {
      throw new TlsError("the server's reply couldn't be decrypted");
    }
    let end = plain.length;
    while (end > 0 && plain[end - 1] === 0) end -= 1; // padding
    if (end === 0) throw new TlsError("the server sent an empty record");
    return { type: plain[end - 1] ?? 0, body: plain.subarray(0, end - 1) };
  };
}

async function handshake(stream: ByteStream, serverName: string): Promise<Presented> {
  const keys = await Promise.all([keyPair(GROUP.x25519, { name: "X25519" }), keyPair(GROUP.p256, { name: "ECDH", namedCurve: "P-256" })]);
  const hello = clientHello(serverName, keys);
  await stream.write(concat(uint(RECORD.handshake, 1), uint(0x0301, 2), sized(2, hello)));

  const incoming = new Inbox();
  let received = 0;
  const take = async (size: number): Promise<Bytes> => {
    while (incoming.length < size) {
      const chunk = await stream.read();
      if (chunk === null) throw new TlsError("the server closed the connection");
      received += chunk.length;
      if (received > MAX_HANDSHAKE_BYTES) throw new TlsError("the server's reply was too large");
      incoming.add(chunk);
    }
    return incoming.take(size);
  };

  const messages = new Inbox();
  let decrypt: Decrypt | null = null;
  let protocol: Presented["protocol"] | null = null;
  for (;;) {
    const header = await take(5);
    const length = ((header[3] ?? 0) << 8) | (header[4] ?? 0);
    if (length > 16_640) throw new TlsError("the server didn't answer with TLS");
    let record = { type: header[0] ?? 0, body: await take(length) };

    if (record.type === RECORD.changeCipherSpec) continue;
    if (record.type === RECORD.encrypted && decrypt) record = await decrypt(header, record.body);
    if (record.type === RECORD.alert) throw new TlsError(`the server refused the handshake (alert ${record.body[1] ?? 0})`);
    if (record.type !== RECORD.handshake) throw new TlsError("the server didn't answer with TLS");

    messages.add(record.body);
    while (messages.length >= 4) {
      const [, high = 0, middle = 0, low = 0] = messages.peek(4);
      const size = (high << 16) | (middle << 8) | low;
      if (messages.length < 4 + size) break;
      const raw = messages.take(4 + size);
      const body = raw.subarray(4);
      if (raw[0] === MESSAGE.serverHello && protocol === null) {
        const server = parseServerHello(body);
        if (server.version === 0x0304) {
          decrypt = await serverDecrypter(server, keys, concat(hello, raw));
          protocol = "TLS 1.3";
        } else if (server.version === 0x0303) {
          protocol = "TLS 1.2";
        } else {
          throw new TlsError("the server only offers an outdated TLS version");
        }
      } else if (raw[0] === MESSAGE.certificate && protocol !== null) {
        return { protocol, chain: parseCertificates(body, protocol === "TLS 1.3") };
      }
    }
  }
}

/** Every failure is a TlsError whose message can be shown to a visitor. */
export async function readPresented(dial: Dial, address: string, serverName: string, timeoutMs = 6000): Promise<Presented> {
  const explain = (reason: string) => (error: unknown): never => {
    throw error instanceof TlsError ? error : new TlsError(reason);
  };
  let done = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new TlsError("the connection timed out")), timeoutMs);
  });
  const dialed = dial(address, 443).then((stream) => {
    // Opened after the deadline, so nobody is left to close it.
    if (done) stream.close().catch(() => undefined);
    return stream;
  });
  try {
    const stream = await Promise.race([dialed, deadline]).catch(explain("the connection was refused"));
    try {
      return await Promise.race([handshake(stream, serverName), deadline]).catch(explain("the connection broke off"));
    } finally {
      stream.close().catch(() => undefined);
    }
  } finally {
    done = true;
    clearTimeout(timer);
  }
}
