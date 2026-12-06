// sha256.js — SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104).
// Implemented here instead of using crypto.subtle, because browsers only expose crypto.subtle
// on https:// or localhost — teammates joining over plain http on the LAN would lose it.
// Used for key derivation (turning a DH/ECDH shared secret into AES + MAC keys) and fingerprints.

import { concatBytes, utf8Encode } from './encoding.js';

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const ror = (x, n) => (x >>> n) | (x << (32 - n));

export function sha256(msg) {
  const len = msg.length;
  const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(msg);
  padded[len] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(len / 0x20000000));
  view.setUint32(padded.length - 4, (len << 3) >>> 0);

  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const W = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + 4 * i);
    for (let i = 16; i < 64; i++) {
      const w15 = W[i - 15];
      const w2 = W[i - 2];
      const s0 = ror(w15, 7) ^ ror(w15, 18) ^ (w15 >>> 3);
      const s1 = ror(w2, 17) ^ ror(w2, 19) ^ (w2 >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(4 * i, H[i]);
  return out;
}

export function hmacSha256(key, msg) {
  if (key.length > 64) key = sha256(key);
  const k = new Uint8Array(64);
  k.set(key);
  const ipad = k.map((x) => x ^ 0x36);
  const opad = k.map((x) => x ^ 0x5c);
  return sha256(concatBytes(opad, sha256(concatBytes(ipad, msg))));
}

// Key derivation with a domain-separation label: SHA-256(label ‖ 0x00 ‖ secret).
export const kdf = (label, secret) => sha256(concatBytes(utf8Encode(label), new Uint8Array([0]), secret));

// ---------- PBKDF2-HMAC-SHA256 (RFC 8018), for turning a password into account keys ----------
// A naive loop over hmacSha256() costs ~25 µs per iteration in the browser. Here the inner and outer
// pad blocks are hashed once, and each iteration is exactly two compression calls on reused buffers.

function compress(H, W, M) {
  for (let i = 0; i < 16; i++) W[i] = M[i];
  for (let i = 16; i < 64; i++) {
    const w15 = W[i - 15];
    const w2 = W[i - 2];
    W[i] = (W[i - 16] + (ror(w15, 7) ^ ror(w15, 18) ^ (w15 >>> 3)) + W[i - 7] + (ror(w2, 17) ^ ror(w2, 19) ^ (w2 >>> 10))) >>> 0;
  }
  let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) >>> 0;
    const t2 = ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
    h = g; g = f; f = e; e = (d + t1) >>> 0;
    d = c; c = b; b = a; a = (t1 + t2) >>> 0;
  }
  H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
  H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
}

const IV256 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

function padState(key64, byte) {
  const M = new Uint32Array(16);
  const v = new DataView(key64.map((x) => x ^ byte).buffer);
  for (let i = 0; i < 16; i++) M[i] = v.getUint32(4 * i);
  const H = Uint32Array.from(IV256);
  compress(H, new Uint32Array(64), M);
  return H;
}

export function pbkdf2Sha256(password, salt, iterations, dkLen = 32) {
  let key = password.length > 64 ? sha256(password) : password;
  const k = new Uint8Array(64);
  k.set(key);
  const inner = padState(k, 0x36);
  const outer = padState(k, 0x5c);
  const H = new Uint32Array(8);
  const W = new Uint32Array(64);
  const M = new Uint32Array(16);
  const out = new Uint8Array(Math.ceil(dkLen / 32) * 32);
  for (let block = 1; block * 32 - 32 < dkLen; block++) {
    const u1 = hmacSha256(password, concatBytes(salt, new Uint8Array([block >>> 24, block >>> 16, block >>> 8, block])));
    const uv = new DataView(u1.buffer);
    const u = new Uint32Array(8);
    for (let i = 0; i < 8; i++) u[i] = uv.getUint32(4 * i);
    const t = Uint32Array.from(u);
    for (let it = 1; it < iterations; it++) {
      // inner: H(ipad-state, U ‖ padding), message length 64 + 32 bytes = 768 bits
      H.set(inner);
      M.set(u); M[8] = 0x80000000; M.fill(0, 9, 15); M[15] = 768;
      compress(H, W, M);
      // outer: H(opad-state, inner-hash ‖ padding)
      M.set(H); M[8] = 0x80000000; M.fill(0, 9, 15); M[15] = 768;
      H.set(outer);
      compress(H, W, M);
      u.set(H);
      for (let i = 0; i < 8; i++) t[i] ^= u[i];
    }
    const ov = new DataView(out.buffer, (block - 1) * 32, 32);
    for (let i = 0; i < 8; i++) ov.setUint32(4 * i, t[i]);
  }
  return out.slice(0, dkLen);
}
