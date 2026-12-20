/**
 * Web Crypto & RFC 8785 (JCS) Canonical JSON Utilities.
 * Works identically in Node 22+ and modern browsers (no node:crypto imports).
 */

const textEncoder = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function fromHex(hex: string): Uint8Array {
  const clean = hex.trim();
  const len = Math.floor(clean.length / 2);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const buf = new Uint8Array(data.byteLength);
  buf.set(data);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', buf);
  return toHex(new Uint8Array(digest));
}

export async function hmacSha256Hex(keyHex: string, message: string): Promise<string> {
  const keyRaw = fromHex(keyHex);
  const keyBuf = new Uint8Array(keyRaw.byteLength);
  keyBuf.set(keyRaw);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBuf,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const msgBytes = textEncoder.encode(message);
  const msgBuf = new Uint8Array(msgBytes.byteLength);
  msgBuf.set(msgBytes);
  const sig = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, msgBuf);
  return toHex(new Uint8Array(sig));
}

export function randomHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return toHex(bytes);
}

/**
 * Validates that a JS string contains no unpaired UTF-16 surrogates per RFC 8785 §3.2.2.2.
 */
function assertValidUnicode(str: string): void {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++; // valid surrogate pair
      } else {
        throw new TypeError('RFC 8785 JCS does not permit unpaired high UTF-16 surrogates');
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new TypeError('RFC 8785 JCS does not permit unpaired low UTF-16 surrogates');
    }
  }
}

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 * - Object keys sorted by UTF-16 code units (standard JS `<` / `>` comparison)
 * - Rejects unpaired UTF-16 surrogates in both keys and string values (§3.2.2.2)
 * - Undefined object properties omitted; undefined array items serialized as null
 * - Numbers serialized per ES6 Number.prototype.toString (IEEE 754 shortest representation)
 * - No insignificant whitespace
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null || typeof value === 'boolean') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('RFC 8785 JCS does not permit NaN or Infinity');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    assertValidUnicode(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : canonicalizeJcs(item)));
    return `[${items.join(',')}]`;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map((k) => {
      assertValidUnicode(k);
      return `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`;
    });
    return `{${pairs.join(',')}}`;
  }
  return 'null';
}

export async function canonicalSha256Hex(value: unknown): Promise<string> {
  return sha256Hex(canonicalizeJcs(value));
}
