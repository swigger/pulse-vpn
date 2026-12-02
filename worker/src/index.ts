import { connect } from "cloudflare:sockets";

export interface Env {
  PSK: string;
  CIPHER?: string;
  WS_PATH?: string;
  UPSTREAM_SOCKS5_HOST?: string;
  UPSTREAM_SOCKS5_PORT?: string;
  UPSTREAM_SOCKS5_USER?: string;
  UPSTREAM_SOCKS5_PASS?: string;
}

const PROTOCOL_VERSION = 0x01;
const CMD_TCP = 0x01;
const ATYP_IPV4 = 0x01;
const ATYP_DOMAIN = 0x03;
const ATYP_IPV6 = 0x04;

const SALT_LEN = 16;
const TAG_LEN = 16;
const MAX_HEADER_LEN = 16384;
const MAX_CHUNK_LEN = 16384;
const MAX_TIMESTAMP_SKEW = 30;

const INFO_TCP_C2S = new TextEncoder().encode("pulse-tcp-c2s");
const INFO_TCP_S2C = new TextEncoder().encode("pulse-tcp-s2c");

const CAMOUFLAGE_404 =
  "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

// Per-isolate dual-buffer 60s ClientSalt anti-replay set (design.md §3)
let saltCurrent = new Set<string>();
let saltPrevious = new Set<string>();
let saltLastRotateMs = Date.now();

function checkAndInsertSalt(salt: Uint8Array): boolean {
  const now = Date.now();
  const elapsed = now - saltLastRotateMs;
  if (elapsed >= 60_000) {
    if (elapsed >= 120_000) {
      saltCurrent = new Set();
      saltPrevious = new Set();
    } else {
      saltPrevious = saltCurrent;
      saltCurrent = new Set();
    }
    saltLastRotateMs = now;
  }
  let hex = "";
  for (let i = 0; i < salt.length; i++) {
    hex += salt[i].toString(16).padStart(2, "0");
  }
  if (saltCurrent.has(hex) || saltPrevious.has(hex)) {
    return false;
  }
  if (saltCurrent.size >= 32768) {
    saltPrevious = saltCurrent;
    saltCurrent = new Set();
    saltLastRotateMs = now;
  }
  saltCurrent.add(hex);
  return true;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

async function deriveAes128GcmKey(
  pskBytes: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array
): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", pskBytes, "HKDF", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info },
    ikm,
    { name: "AES-GCM", length: 128 },
    false,
    ["encrypt", "decrypt"]
  );
}

class StreamAead {
  private counter = 0n;
  private exhausted = false;

  constructor(private readonly key: CryptoKey) {}

  private nextNonce(): Uint8Array {
    if (this.exhausted) throw new Error("nonce exhausted");
    const c = this.counter;
    if (c === 0xffff_ffff_ffff_ffffn) {
      this.exhausted = true;
    } else {
      this.counter += 1n;
    }
    const nonce = new Uint8Array(12);
    const dv = new DataView(nonce.buffer);
    dv.setBigUint64(4, c, false);
    return nonce;
  }

  async encrypt(plaintext: Uint8Array): Promise<Uint8Array> {
    const iv = this.nextNonce();
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      this.key,
      plaintext
    );
    return new Uint8Array(ct);
  }

  async decrypt(ciphertextWithTag: Uint8Array): Promise<Uint8Array> {
    if (ciphertextWithTag.length < TAG_LEN) {
      throw new Error("short ciphertext");
    }
    const iv = this.nextNonce();
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      this.key,
      ciphertextWithTag
    );
    return new Uint8Array(pt);
  }
}

/**
 * Self-framing byte stream over WebSocket binary messages (independent of WS frame boundaries).
 */
class WsByteReader {
  private chunks: Uint8Array[] = [];
  private buffered = 0;
  private closed = false;
  private waiters: Array<() => void> = [];

  constructor(ws: WebSocket) {
    ws.addEventListener("message", (evt) => {
      let bytes: Uint8Array;
      if (evt.data instanceof ArrayBuffer) {
        bytes = new Uint8Array(evt.data);
      } else if (typeof evt.data === "string") {
        bytes = new TextEncoder().encode(evt.data);
      } else {
        return;
      }
      if (bytes.length > 0) {
        this.chunks.push(bytes);
        this.buffered += bytes.length;
        this.wake();
      }
    });
    ws.addEventListener("close", () => {
      this.closed = true;
      this.wake();
    });
    ws.addEventListener("error", () => {
      this.closed = true;
      this.wake();
    });
  }

  private wake() {
    const ws = this.waiters;
    this.waiters = [];
    for (const fn of ws) fn();
  }

  async readExact(n: number): Promise<Uint8Array | null> {
    while (this.buffered < n) {
      if (this.closed) {
        if (this.buffered === 0) return null;
        throw new Error("unexpected EOF");
      }
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
    const out = new Uint8Array(n);
    let offset = 0;
    while (offset < n) {
      const head = this.chunks[0];
      const take = Math.min(head.length, n - offset);
      out.set(head.subarray(0, take), offset);
      offset += take;
      this.buffered -= take;
      if (take === head.length) {
        this.chunks.shift();
      } else {
        this.chunks[0] = head.subarray(take);
      }
    }
    return out;
  }
}

interface ParsedTarget {
  atyp: number;
  host: string;
  port: number;
  rawAddrBytes: Uint8Array; // ATYP + Addr + Port
  consumed: number;
}

function decodeTargetAddr(buf: Uint8Array): ParsedTarget {
  if (buf.length < 1) throw new Error("empty target");
  const atyp = buf[0];
  if (atyp === ATYP_IPV4) {
    if (buf.length < 7) throw new Error("short ipv4");
    const host = `${buf[1]}.${buf[2]}.${buf[3]}.${buf[4]}`;
    const port = (buf[5] << 8) | buf[6];
    return { atyp, host, port, rawAddrBytes: buf.subarray(0, 7), consumed: 7 };
  }
  if (atyp === ATYP_DOMAIN) {
    if (buf.length < 2) throw new Error("short domain len");
    const dlen = buf[1];
    if (dlen === 0 || buf.length < 2 + dlen + 2) throw new Error("short domain");
    const host = new TextDecoder().decode(buf.subarray(2, 2 + dlen));
    const port = (buf[2 + dlen] << 8) | buf[2 + dlen + 1];
    return {
      atyp,
      host,
      port,
      rawAddrBytes: buf.subarray(0, 4 + dlen),
      consumed: 4 + dlen,
    };
  }
  if (atyp === ATYP_IPV6) {
    if (buf.length < 19) throw new Error("short ipv6");
    const parts: string[] = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(((buf[1 + i] << 8) | buf[2 + i]).toString(16));
    }
    const host = `[${parts.join(":")}]`;
    const port = (buf[17] << 8) | buf[18];
    return { atyp, host, port, rawAddrBytes: buf.subarray(0, 19), consumed: 19 };
  }
  throw new Error(`bad atyp ${atyp}`);
}

class StreamReaderHelper {
  private buf: Uint8Array<ArrayBuffer> = new Uint8Array(new ArrayBuffer(0));
  constructor(private readonly reader: ReadableStreamDefaultReader<Uint8Array>) {}

  async readExact(n: number): Promise<Uint8Array<ArrayBuffer>> {
    while (this.buf.length < n) {
      const { value, done } = await this.reader.read();
      if (done || !value) throw new Error("socks5 EOF");
      this.buf = concatBytes(this.buf, value);
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  takeRemainder(): Uint8Array<ArrayBuffer> {
    const r = this.buf;
    this.buf = new Uint8Array(new ArrayBuffer(0));
    return r;
  }
}

async function openUpstreamSocket(
  env: Env,
  target: ParsedTarget
): Promise<{
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  initialRemainder: Uint8Array;
  close: () => void;
}> {
  if (env.UPSTREAM_SOCKS5_HOST && env.UPSTREAM_SOCKS5_PORT) {
    const s5Port = parseInt(env.UPSTREAM_SOCKS5_PORT, 10);
    const sock = connect({ hostname: env.UPSTREAM_SOCKS5_HOST, port: s5Port });
    const writer = sock.writable.getWriter();
    const reader = sock.readable.getReader();
    const helper = new StreamReaderHelper(reader);

    const user = env.UPSTREAM_SOCKS5_USER || "";
    const pass = env.UPSTREAM_SOCKS5_PASS || "";
    const useAuth = user.length > 0 || pass.length > 0;

    await writer.write(
      useAuth ? new Uint8Array([0x05, 0x02, 0x00, 0x02]) : new Uint8Array([0x05, 0x01, 0x00])
    );
    const greeting = await helper.readExact(2);
    if (greeting[0] !== 0x05) throw new Error("bad socks5 greeting");
    if (greeting[1] === 0x02) {
      const ub = new TextEncoder().encode(user);
      const pb = new TextEncoder().encode(pass);
      await writer.write(
        concatBytes(
          new Uint8Array([0x01, ub.length]),
          ub,
          new Uint8Array([pb.length]),
          pb
        )
      );
      const authResp = await helper.readExact(2);
      if (authResp[1] !== 0x00) throw new Error("socks5 auth failed");
    } else if (greeting[1] !== 0x00) {
      throw new Error("socks5 unsupported method");
    }

    await writer.write(
      concatBytes(new Uint8Array([0x05, 0x01, 0x00]), target.rawAddrBytes)
    );
    const replyHdr = await helper.readExact(4);
    if (replyHdr[0] !== 0x05 || replyHdr[1] !== 0x00) {
      throw new Error(`socks5 connect failed rep=${replyHdr[1]}`);
    }
    if (replyHdr[3] === ATYP_IPV4) {
      await helper.readExact(6);
    } else if (replyHdr[3] === ATYP_IPV6) {
      await helper.readExact(18);
    } else if (replyHdr[3] === ATYP_DOMAIN) {
      const dl = (await helper.readExact(1))[0];
      await helper.readExact(dl + 2);
    } else {
      throw new Error("bad socks5 bnd atyp");
    }

    const rem = helper.takeRemainder();
    reader.releaseLock();
    writer.releaseLock();
    return {
      readable: sock.readable,
      writable: sock.writable,
      initialRemainder: rem,
      close: () => {
        try {
          sock.close();
        } catch {}
      },
    };
  }

  const sock = connect({ hostname: target.host, port: target.port });
  return {
    readable: sock.readable,
    writable: sock.writable,
    initialRemainder: new Uint8Array(0),
    close: () => {
      try {
        sock.close();
      } catch {}
    },
  };
}

async function handlePulseSession(ws: WebSocket, env: Env) {
  const reader = new WsByteReader(ws);
  try {
    if (!env.PSK) throw new Error("missing PSK");
    const cipherName = (env.CIPHER || "aes-128-gcm").toLowerCase();
    if (cipherName !== "aes-128-gcm") {
      throw new Error("Workers supports aes-128-gcm");
    }
    const pskBytes = base64ToBytes(env.PSK);
    if (pskBytes.length !== 32) throw new Error("invalid PSK len");

    // 1. Read ClientSalt(16B) + AEAD(HeaderLen:2B)+Tag16B
    const clientSalt = await reader.readExact(SALT_LEN);
    if (!clientSalt) return;
    if (!checkAndInsertSalt(clientSalt)) throw new Error("replay salt");

    const c2sKey = await deriveAes128GcmKey(pskBytes, clientSalt, INFO_TCP_C2S);
    const c2s = new StreamAead(c2sKey);

    const encLen = await reader.readExact(2 + TAG_LEN);
    if (!encLen) return;
    const lenPlain = await c2s.decrypt(encLen);
    const headerLen = (lenPlain[0] << 8) | lenPlain[1];
    if (headerLen === 0 || headerLen > MAX_HEADER_LEN) {
      throw new Error("invalid header len");
    }

    const encHdr = await reader.readExact(headerLen + TAG_LEN);
    if (!encHdr) return;
    const hdr = await c2s.decrypt(encHdr);
    if (hdr.length < 6) throw new Error("short header");

    const ver = hdr[0];
    const cmd = hdr[1];
    const ts = new DataView(hdr.buffer, hdr.byteOffset + 2, 4).getUint32(0, false);
    const nowSec = Math.floor(Date.now() / 1000);
    if (ver !== PROTOCOL_VERSION || Math.abs(nowSec - ts) > MAX_TIMESTAMP_SKEW) {
      throw new Error("bad ver or timestamp skew");
    }

    // Workers emergency fallback ONLY supports Cmd=0x01 (TCP); reject Cmd=0x02 (UoT)
    if (cmd !== CMD_TCP) {
      ws.close(1000);
      return;
    }

    const target = decodeTargetAddr(hdr.subarray(6));
    const initData = hdr.subarray(6 + target.consumed);

    // 2. Prepare S2C cipher (ServerSalt emitted lazily on first S2C write)
    const serverSalt = new Uint8Array(SALT_LEN);
    crypto.getRandomValues(serverSalt);
    const s2cKey = await deriveAes128GcmKey(
      pskBytes,
      concatBytes(clientSalt, serverSalt),
      INFO_TCP_S2C
    );
    const s2c = new StreamAead(s2cKey);
    let sentServerSalt = false;

    const sendS2cChunk = async (chunk: Uint8Array) => {
      let off = 0;
      while (off < chunk.length) {
        const slice = chunk.subarray(off, Math.min(chunk.length, off + MAX_CHUNK_LEN));
        off += slice.length;
        const lenBytes = new Uint8Array([(slice.length >> 8) & 0xff, slice.length & 0xff]);
        const eLen = await s2c.encrypt(lenBytes);
        const eBody = await s2c.encrypt(slice);
        if (!sentServerSalt) {
          sentServerSalt = true;
          ws.send(concatBytes(serverSalt, eLen, eBody));
        } else {
          ws.send(concatBytes(eLen, eBody));
        }
      }
    };

    // 3. Dial remote (direct or optional upstream SOCKS5)
    const upstream = await openUpstreamSocket(env, target);
    const remoteWriter = upstream.writable.getWriter();
    const remoteReader = upstream.readable.getReader();

    if (initData.length > 0) {
      await remoteWriter.write(initData);
    }

    const c2sPump = (async () => {
      try {
        while (true) {
          const eLen = await reader.readExact(2 + TAG_LEN);
          if (!eLen) break;
          const pLenBytes = await c2s.decrypt(eLen);
          const pLen = (pLenBytes[0] << 8) | pLenBytes[1];
          if (pLen > MAX_CHUNK_LEN) break;
          const eBody = await reader.readExact(pLen + TAG_LEN);
          if (!eBody) break;
          const plain = await c2s.decrypt(eBody);
          if (plain.length > 0) {
            await remoteWriter.write(plain);
          }
        }
      } catch {
      } finally {
        try {
          await remoteWriter.close();
        } catch {}
      }
    })();

    const s2cPump = (async () => {
      try {
        if (upstream.initialRemainder.length > 0) {
          await sendS2cChunk(upstream.initialRemainder);
        }
        while (true) {
          const { value, done } = await remoteReader.read();
          if (done) break;
          if (value && value.length > 0) {
            await sendS2cChunk(value);
          }
        }
      } catch {
      } finally {
        try {
          ws.close(1000);
        } catch {}
      }
    })();

    await Promise.allSettled([c2sPump, s2cPump]);
    upstream.close();
  } catch {
    // Anti-probing: silent close without plaintext protocol errors
    try {
      ws.close(1000);
    } catch {}
  }
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const expectedPath = env.WS_PATH || "/tunnel";
    const upgrade = request.headers.get("Upgrade");

    if (
      request.method !== "GET" ||
      url.pathname !== expectedPath ||
      !upgrade ||
      upgrade.toLowerCase() !== "websocket"
    ) {
      return new Response(CAMOUFLAGE_404, {
        status: 404,
        headers: {
          "Content-Type": "text/html",
          Server: "nginx",
        },
      });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    ctx.waitUntil(handlePulseSession(server, env));

    return new Response(null, { status: 101, webSocket: client });
  },
};
