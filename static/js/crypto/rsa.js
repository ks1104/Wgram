// rsa.js — RSA (report chapter 3), following RSA-GMP.c / String_RSA.cpp.
//
// Changes from the templates:
//  • primes come from a CSPRNG (RSA-GMP.c seeded GMP's Mersenne Twister with time(NULL), so
//    anyone who knows roughly when the key was made can regenerate p and q);
//  • key sizes are 1024/2048 bits instead of 339 bits (166 + 173), which can be factored on a laptop;
//  • e = 65537 and d = e⁻¹ mod φ(n) (the report text says "mod n" — the code correctly uses φ(n));
//  • text is UTF-8 encoded and split into chunks; each chunk gets PKCS#1 v1.5 random padding so the
//    same message never encrypts to the same ciphertext (textbook RSA is deterministic);
//  • decryption uses the CRT (String_CRT.cpp), about 3–4× faster than c^d mod n.

import { modPow, modInv, gcd, mod, generatePrime, randomBytes } from './bigint.js';
import { bigIntToBytes, bytesToBigInt, byteLength, chunkBytes, concatBytes } from './encoding.js';

export const DEFAULT_E = 65537n;

export async function generateKeyPair(bits = 2048, { e = DEFAULT_E, onProgress } = {}) {
  const half = bits >> 1;
  const accept = (p) => gcd(e, p - 1n) === 1n;
  const P = await generatePrime(half, { accept, onProgress: (t) => onProgress?.(`prime p: ${t} candidates tested`) });
  let Q;
  do {
    Q = await generatePrime(bits - half, { accept, onProgress: (t) => onProgress?.(`prime q: ${t} candidates tested`) });
  } while (Q.prime === P.prime);
  const p = P.prime;
  const q = Q.prime;
  const n = p * q;
  const phi = (p - 1n) * (q - 1n);
  const d = modInv(e, phi);
  return {
    pub: { n, e },
    priv: { n, e, d, p, q, dp: d % (p - 1n), dq: d % (q - 1n), qinv: modInv(q, p) },
    stats: { tries: P.tries + Q.tries, ms: P.ms + Q.ms },
  };
}

export const encryptInt = (m, { n, e }) => modPow(m, e, n);

// Garner/CRT: m₁ = c^dp mod p, m₂ = c^dq mod q, h = q⁻¹(m₁ − m₂) mod p, m = m₂ + h·q.
export function decryptInt(c, k) {
  const m1 = modPow(c, k.dp, k.p);
  const m2 = modPow(c, k.dq, k.q);
  const h = mod(k.qinv * (m1 - m2), k.p);
  return { m: m2 + h * k.q, m1, m2, h };
}

// PKCS#1 v1.5 (type 2): EM = 00 ‖ 02 ‖ PS (≥ 8 random non-zero bytes) ‖ 00 ‖ M.
export function pad(msg, k) {
  if (msg.length > k - 11) throw new RangeError('chunk too long for this modulus');
  const ps = randomBytes(k - 3 - msg.length);
  for (let i = 0; i < ps.length; i++) while (ps[i] === 0) ps[i] = randomBytes(1)[0];
  return concatBytes(new Uint8Array([0, 2]), ps, new Uint8Array([0]), msg);
}

export function unpad(em) {
  if (em[0] !== 0 || em[1] !== 2) throw new Error('RSA padding check failed');
  const sep = em.indexOf(0, 2);
  if (sep < 10) throw new Error('RSA padding check failed');
  return em.slice(sep + 1);
}

export const maxChunk = (n) => byteLength(n) - 11;

export function encryptBytes(bytes, pub) {
  const k = byteLength(pub.n);
  return chunkBytes(bytes, k - 11).map((chunk) => {
    const em = pad(chunk, k);
    const m = bytesToBigInt(em);
    return { chunk, em, m, c: encryptInt(m, pub) };
  });
}

export function decryptBytes(cs, priv) {
  const k = byteLength(priv.n);
  const parts = cs.map((c) => {
    if (c <= 0n || c >= priv.n) throw new Error('ciphertext out of range');
    const r = decryptInt(c, priv);
    const em = bigIntToBytes(r.m, k);
    return { ...r, c, em, chunk: unpad(em) };
  });
  return { bytes: concatBytes(...parts.map((p) => p.chunk)), parts };
}
