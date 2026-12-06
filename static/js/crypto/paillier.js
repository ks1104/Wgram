// paillier.js — Paillier cryptosystem, following Pallier_CyrptoSystem.ipynb.
//
//   n = p·q, λ = lcm(p−1, q−1), g = n + 1, μ = L(g^λ mod n²)⁻¹ mod n, L(x) = (x − 1) / n
//   Enc(m) = g^m · r^n mod n²,   Dec(c) = L(c^λ mod n²) · μ mod n
//   Enc(m₁) · Enc(m₂) = Enc(m₁ + m₂)   ← additive homomorphism, used by the "secret sum" feature
//
// Changes from the notebook: fresh primes per user instead of hard-coded ones (the notebook's p and q
// are published, so its key is public), and r comes from a CSPRNG instead of Python's `random`.
// Because g = n + 1, g^m mod n² = 1 + m·n, which saves one big exponentiation.

import { modPow, modInv, gcd, lcm, generatePrime, randomRange } from './bigint.js';
import { bigIntToBytes, bytesToBigInt, byteLength, chunkBytes, concatBytes } from './encoding.js';

export const L = (x, n) => (x - 1n) / n;

export async function generateKeyPair(bits = 2048, { onProgress } = {}) {
  const half = bits >> 1;
  for (;;) {
    const P = await generatePrime(half, { onProgress: (t) => onProgress?.(`prime p: ${t} candidates`) });
    const Q = await generatePrime(bits - half, { onProgress: (t) => onProgress?.(`prime q: ${t} candidates`) });
    const p = P.prime;
    const q = Q.prime;
    if (p === q) continue;
    const n = p * q;
    if (gcd(n, (p - 1n) * (q - 1n)) !== 1n) continue;
    const n2 = n * n;
    const g = n + 1n;
    const lam = lcm(p - 1n, q - 1n);
    const mu = modInv(L(modPow(g, lam, n2), n), n);
    return { pub: { n }, priv: { n, n2, p, q, lam, mu }, stats: { tries: P.tries + Q.tries, ms: P.ms + Q.ms } };
  }
}

export function encrypt(m, { n }) {
  if (m < 0n || m >= n) throw new RangeError('Paillier plaintext must satisfy 0 ≤ m < n');
  const n2 = n * n;
  let r;
  do { r = randomRange(1n, n); } while (gcd(r, n) !== 1n);
  const gm = (1n + m * n) % n2;
  const rn = modPow(r, n, n2);
  return { c: (gm * rn) % n2, r, gm, rn };
}

export function decrypt(c, priv) {
  if (c <= 0n || c >= priv.n2) throw new Error('ciphertext out of range');
  const u = modPow(c, priv.lam, priv.n2);
  const Lu = L(u, priv.n);
  return { m: (Lu * priv.mu) % priv.n, u, Lu };
}

export const addCiphertexts = (c1, c2, n) => (c1 * c2) % (n * n);

// Proof of decryption. With the factorisation, the owner can recover the r inside any ciphertext:
// c·(1 − m·n) = rⁿ mod n² (because (1 + m·n)(1 − m·n) ≡ 1), and x ↦ xⁿ is invertible mod n with
// exponent n⁻¹ mod φ(n). Publishing (m, r) lets anyone check (1 + m·n)·rⁿ ≡ c (mod n²) without the
// private key, so the owner cannot announce a total the ciphertext does not contain.
export function recoverRandomness(c, m, priv) {
  const { n, n2, p, q } = priv;
  const rn = (c * ((1n - m * n) % n2 + n2)) % n2;
  const r = modPow(rn % n, modInv(n, (p - 1n) * (q - 1n)), n);
  if (modPow(r, n, n2) !== rn) throw new Error('ciphertext does not decrypt to m');
  return r;
}

export function verifyDecryption(c, m, r, n) {
  const n2 = n * n;
  return m >= 0n && m < n && r > 0n && r < n && ((1n + m * n) * modPow(r, n, n2)) % n2 === c;
}

// Text messages: chunks of k − 1 bytes are always < n. The total byte length travels with the
// ciphertext so leading zero bytes in a chunk survive the trip through an integer.
export const maxChunk = (n) => byteLength(n) - 1;

export function encryptBytes(bytes, pub) {
  return chunkBytes(bytes, maxChunk(pub.n)).map((chunk) => {
    const m = bytesToBigInt(chunk);
    return { chunk, m, ...encrypt(m, pub) };
  });
}

export function decryptBytes(cs, priv, totalLen) {
  const size = maxChunk(priv.n);
  const parts = cs.map((c, i) => {
    const len = Math.min(size, totalLen - i * size);
    if (len < 0) throw new Error('length mismatch');
    const r = decrypt(c, priv);
    return { c, ...r, chunk: bigIntToBytes(r.m, len) };
  });
  return { bytes: concatBytes(...parts.map((p) => p.chunk)), parts };
}
