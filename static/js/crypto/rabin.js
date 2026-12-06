// rabin.js — Rabin cryptosystem, following Rabin_Cryptosystem.ipynb.
//
// Encryption is c = m² mod n with n = p·q and p ≡ q ≡ 3 (mod 4). Decryption finds the four square
// roots of c with the CRT and must pick the right one; the notebook does this by appending a tag
// (m·10 + 2) and keeping the root that ends in it. Same idea here, scaled up:
//     EM = PS (random, non-zero) ‖ 00 ‖ M ‖ "EqEq-TAG"
// The random PS fills the block so m is close to n in size. Without it, a short message has
// m² < n, c = m² exactly over the integers, and anyone can take an ordinary square root.
// (The notebook's commented-out "realistic" p and q are also not prime — checked in the README.)

import { modPow, modInv, mod, generatePrime, randomBytes } from './bigint.js';
import { bigIntToBytes, bytesToBigInt, byteLength, chunkBytes, concatBytes, utf8Encode, equalBytes } from './encoding.js';

export const TAG = utf8Encode('EqEq-TAG');
const MIN_PS = 8;

export async function generateKeyPair(bits = 2048, { onProgress } = {}) {
  const half = bits >> 1;
  const P = await generatePrime(half, { mod4: 3, onProgress: (t) => onProgress?.(`prime p ≡ 3 (mod 4): ${t} candidates`) });
  let Q;
  do {
    Q = await generatePrime(bits - half, { mod4: 3, onProgress: (t) => onProgress?.(`prime q ≡ 3 (mod 4): ${t} candidates`) });
  } while (Q.prime === P.prime);
  const p = P.prime;
  const q = Q.prime;
  return { pub: { n: p * q }, priv: { n: p * q, p, q }, stats: { tries: P.tries + Q.tries, ms: P.ms + Q.ms } };
}

// EM is k − 1 bytes long, so EM < 256^(k−1) ≤ n.
export const maxChunk = (n) => byteLength(n) - 1 - MIN_PS - 1 - TAG.length;

export function pad(msg, k) {
  const psLen = k - 1 - msg.length - 1 - TAG.length;
  if (psLen < MIN_PS) throw new RangeError('chunk too long for this modulus');
  const ps = randomBytes(psLen);
  for (let i = 0; i < ps.length; i++) while (ps[i] === 0) ps[i] = randomBytes(1)[0];
  return concatBytes(ps, new Uint8Array([0]), msg, TAG);
}

function unpad(em) {
  if (!equalBytes(em.slice(em.length - TAG.length), TAG)) return null;
  const sep = em.indexOf(0);
  if (sep < MIN_PS || sep > em.length - TAG.length - 1) return null;
  return em.slice(sep + 1, em.length - TAG.length);
}

export function encryptBytes(bytes, pub) {
  const k = byteLength(pub.n);
  return chunkBytes(bytes, maxChunk(pub.n)).map((chunk) => {
    const em = pad(chunk, k);
    const m = bytesToBigInt(em);
    return { chunk, em, m, c: (m * m) % pub.n };
  });
}

// The four roots, exactly as rabin_decrypt() builds them:
//   m_p = c^((p+1)/4) mod p,  m_q = c^((q+1)/4) mod q,
//   x = (±m_p · q · (q⁻¹ mod p) ± m_q · p · (p⁻¹ mod q)) mod n.
export function squareRoots(c, { n, p, q }) {
  const mp1 = modPow(c, (p + 1n) / 4n, p);
  const mq1 = modPow(c, (q + 1n) / 4n, q);
  const mp2 = p - mp1;
  const mq2 = q - mq1;
  const yq = modInv(q, p);
  const yp = modInv(p, q);
  const combine = (a, b) => mod(a * q * yq + b * p * yp, n);
  return { mp: mp1, mq: mq1, roots: [combine(mp1, mq1), combine(mp1, mq2), combine(mp2, mq1), combine(mp2, mq2)] };
}

export function decryptBytes(cs, priv) {
  const k = byteLength(priv.n);
  const parts = cs.map((c) => {
    if (c <= 0n || c >= priv.n) throw new Error('ciphertext out of range');
    const { mp, mq, roots } = squareRoots(c, priv);
    let match = -1;
    let chunk = null;
    roots.forEach((r, i) => {
      if (match !== -1 || r >= 1n << BigInt(8 * (k - 1))) return;
      const msg = unpad(bigIntToBytes(r, k - 1));
      if (msg) { match = i; chunk = msg; }
    });
    if (match === -1) throw new Error('no square root carries the padding tag');
    return { c, mp, mq, roots, match, chunk };
  });
  return { bytes: concatBytes(...parts.map((p) => p.chunk)), parts };
}
