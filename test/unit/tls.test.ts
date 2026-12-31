import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import { after, describe, it } from "node:test";
import tls, { type TlsOptions } from "node:tls";
import { certificateFacts } from "../../src/engine/owner.ts";
import { readPresented, TlsError, type ByteStream, type Dial } from "../../src/engine/tls.ts";
import { createCertificate } from "../support/certificate.ts";
import { DAY, NOW } from "../support/world.ts";

/** These run against real TLS servers on this machine. */

const open: { close(): unknown }[] = [];
after(() => open.forEach((item) => item.close()));

function dialTo(server: net.Server): Dial {
  return async () => {
    const socket = net.connect((server.address() as net.AddressInfo).port, "127.0.0.1");
    await once(socket, "connect");
    socket.on("error", () => undefined);
    const chunks = socket[Symbol.asyncIterator]();
    return {
      write: async (bytes) => void socket.write(bytes),
      read: async () => {
        const next = await chunks.next();
        return next.done ? null : new Uint8Array(next.value as Buffer);
      },
      close: async () => void socket.destroy(),
    };
  };
}
async function listen<T extends net.Server>(server: T): Promise<T> {
  // A server only stops once its sockets are gone, and some of these never read from theirs.
  server.on("connection", (socket) => open.push({ close: () => socket.destroy() }));
  open.push(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server;
}
const valid = { names: ["example.com", "www.example.com"], notBefore: NOW - DAY, notAfter: NOW + 89 * DAY };
const ec = createCertificate(valid);

async function serve(options: TlsOptions, certificate = ec) {
  const names: (string | false)[] = [];
  const server = await listen(tls.createServer({ key: certificate.key, cert: certificate.pem, ...options, SNICallback: (name, done) => (names.push(name), done(null)) }));
  server.on("tlsClientError", () => undefined);
  const sockets: net.Socket[] = [];
  server.on("connection", (socket: net.Socket) => sockets.push(socket));
  return { read: () => readPresented(dialTo(server), "192.0.2.1", "example.com", 3000), names, received: () => sockets.reduce((sum, socket) => sum + socket.bytesRead, 0) };
}

describe("reading the certificate a server presents", () => {
  it("works with TLS 1.3 in every supported combination", async () => {
    for (const ciphers of ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"]) {
      for (const ecdhCurve of ["X25519", "P-256"]) {
        const { read, names } = await serve({ minVersion: "TLSv1.3", ciphers, ecdhCurve });
        const { protocol, chain } = await read();
        assert.equal(protocol, "TLS 1.3");
        assert.ok(ec.der.equals(chain[0] ?? new Uint8Array()), `${ciphers} ${ecdhCurve}`);
        assert.deepEqual(names, ["example.com"]);
      }
    }
  });

  it("works with TLS 1.2, for both kinds of key", async () => {
    for (const certificate of [ec, createCertificate({ ...valid, rsa: true })]) {
      const { protocol, chain } = await (await serve({ maxVersion: "TLSv1.2" }, certificate)).read();
      assert.equal(protocol, "TLS 1.2");
      assert.ok(certificate.der.equals(chain[0] ?? new Uint8Array()));
    }
  });

  it("puts a certificate back together when it spans many records", async () => {
    const big = createCertificate({ ...valid, names: Array.from({ length: 1500 }, (_, i) => `host-${i}.example.com`) });
    assert.ok(big.der.length > 20_000);
    for (const options of [{ minVersion: "TLSv1.3" }, { maxVersion: "TLSv1.2" }] as TlsOptions[]) {
      assert.ok(big.der.equals((await (await serve(options, big)).read()).chain[0] ?? new Uint8Array()));
    }
  });

  it("sends its greeting and nothing more", async () => {
    const { read, received } = await serve({ minVersion: "TLSv1.3" });
    await read();
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.ok(received() > 200 && received() < 700, `${received()} bytes`);
  });

  it("explains what it can't read", async () => {
    const reject = async (server: net.Server, pattern: RegExp, timeout = 3000) =>
      assert.rejects(readPresented(dialTo(server), "192.0.2.1", "example.com", timeout), (error) => error instanceof TlsError && pattern.test(error.message));
    const p384 = tls.createServer({ key: ec.key, cert: ec.pem, minVersion: "TLSv1.3", ecdhCurve: "P-384" });
    p384.on("tlsClientError", () => undefined);
    await reject(await listen(p384), /key type/);
    const answering = (reply: string | Buffer = "") => listen(net.createServer((socket) => void socket.once("data", () => socket.end(reply))));
    await reject(await answering("HTTP/1.1 400 Bad Request\r\n\r\n"), /didn't answer with TLS/);
    await reject(await answering(), /closed the connection/);
    await reject(await answering(Buffer.from([21, 3, 3, 0, 2, 2, 112])), /refused the handshake \(alert 112\)/);
    await reject(await listen(net.createServer((socket) => void socket.on("error", () => undefined))), /timed out/, 150);
    const flood = net.createServer((socket) => {
      socket.on("error", () => undefined);
      const record = Buffer.concat([Buffer.from([22, 3, 3, 0x40, 0]), Buffer.alloc(0x4000, 1)]);
      for (let i = 0; i < 20; i += 1) socket.write(record);
    });
    await reject(await listen(flood), /too large/);
    const gone: Dial = async () => Promise.reject(new Error("proxy request failed"));
    await assert.rejects(readPresented(gone, "192.0.2.1", "example.com"), { name: "TlsError", message: "the connection was refused" });
  });

  it("keeps to one deadline, and closes a connection that opens too late", async () => {
    const stream = (read: ByteStream["read"]): ByteStream & { closed: boolean } => ({ closed: false, write: async () => undefined, read, async close() { this.closed = true; } });
    const wait = (milliseconds: number) => new Promise((resolve) => setTimeout(resolve, milliseconds));
    const late = stream(async () => null);
    await assert.rejects(readPresented(async () => (await wait(60), late), "192.0.2.1", "example.com", 20), /timed out/);
    assert.equal(late.closed, false);
    await wait(80);
    assert.equal(late.closed, true);
    const slow = stream(async () => (await wait(500), null));
    const started = Date.now();
    await assert.rejects(readPresented(async () => (await wait(100), slow), "192.0.2.1", "example.com", 150), /timed out/);
    assert.ok(Date.now() - started < 240, "connecting and reading share the same allowance");
    assert.equal(slow.closed, true);
  });

  it("isn't slowed down by a server that sends one byte at a time", async () => {
    const reply = Buffer.concat([Buffer.from([22, 3, 3, 0x40, 0, 2, 0, 0xff, 0xff]), Buffer.alloc(70_000, 0)]);
    let sent = 0;
    const drip: Dial = async () => ({ write: async () => undefined, read: async () => reply.subarray(sent, (sent += 1)), close: async () => undefined });
    const started = Date.now();
    await assert.rejects(readPresented(drip, "192.0.2.1", "example.com", 5000), TlsError);
    assert.ok(sent > 15_000 && Date.now() - started < 1500, `${sent} reads in ${Date.now() - started} ms`);
  });

  it("extracts the facts that matter from a certificate", () => {
    const facts = certificateFacts(ec.der);
    assert.deepEqual(facts, { names: ["example.com", "www.example.com"], issuer: "Test CA", selfSigned: false, notBefore: valid.notBefore, notAfter: valid.notAfter });
    assert.equal(certificateFacts(createCertificate({ ...valid, issuer: "example.com" }).der)?.selfSigned, true);
    assert.equal(certificateFacts(Uint8Array.from([1, 2, 3])), null);
  });
});
