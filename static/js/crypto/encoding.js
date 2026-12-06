// encoding.js — conversions between text, bytes, hex and BigInt shared by every algorithm.

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export const utf8Encode = (text) => encoder.encode(text);
export const utf8Decode = (bytes) => decoder.decode(bytes);

export function bytesToHex(bytes) {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('invalid hex string');
  if (hex.length % 2) hex = '0' + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(2 * i, 2), 16);
  return out;
}

export const bitLength = (n) => (n === 0n ? 0 : n.toString(2).length);
export const byteLength = (n) => Math.ceil(bitLength(n) / 8);

export function bytesToBigInt(bytes) {
  return bytes.length === 0 ? 0n : BigInt('0x' + bytesToHex(bytes));
}

// Big-endian; pads with leading zeros to `length` bytes when given.
export function bigIntToBytes(n, length) {
  if (n < 0n) throw new RangeError('negative integer');
  const raw = n === 0n ? new Uint8Array(0) : hexToBytes(n.toString(16));
  if (length === undefined) return raw.length ? raw : new Uint8Array([0]);
  if (raw.length > length) throw new RangeError('integer does not fit in ' + length + ' bytes');
  const out = new Uint8Array(length);
  out.set(raw, length - raw.length);
  return out;
}

export const big2hex = (n) => n.toString(16);
export function hex2big(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex)) throw new Error('invalid hex integer');
  return BigInt('0x' + hex);
}

export function concatBytes(...parts) {
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// Always returns at least one (possibly empty) chunk so an empty message still encrypts.
export function chunkBytes(bytes, size) {
  if (size < 1) throw new RangeError('chunk size must be positive');
  const chunks = [];
  for (let i = 0; i < bytes.length; i += size) chunks.push(bytes.slice(i, i + size));
  return chunks.length ? chunks : [new Uint8Array(0)];
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
