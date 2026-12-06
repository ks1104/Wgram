// classical.js — Affine and Hill ciphers (Affine_encryption.cpp, Hill_Cipher_algorithm.py).
// Both are breakable; the messenger keys them from an ECDH shared secret to show that a strong
// key exchange does not rescue a weak cipher (the Eve console brute-forces Affine in milliseconds).

import { sha256 } from './sha256.js';
import { concatBytes } from './encoding.js';

const smallModInv = (a, m) => {
  a = ((a % m) + m) % m;
  for (let i = 1; i < m; i++) if ((a * i) % m === 1) return i;
  return null;
};

// ---------- Affine: E(x) = (a·x + b) mod 26, D(y) = a⁻¹(y − b) mod 26 ----------
// The C++ version accepts upper-case letters only; here letters keep their case and every other
// character passes through unchanged.

export const AFFINE_UNITS = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]; // a with gcd(a, 26) = 1

export function affineKeyFromSecret(bytes) {
  return { a: AFFINE_UNITS[1 + (bytes[0] % 11)], b: bytes[1] % 26 }; // a ≠ 1 so it is never a plain shift
}

function affineMap(text, f) {
  let out = '';
  for (const ch of text) {
    const code = ch.charCodeAt(0);
    if (ch.length === 1 && code >= 65 && code <= 90) out += String.fromCharCode(65 + f(code - 65));
    else if (ch.length === 1 && code >= 97 && code <= 122) out += String.fromCharCode(97 + f(code - 97));
    else out += ch;
  }
  return out;
}

export function affineEncrypt(text, { a, b }) {
  return affineMap(text, (x) => (a * x + b) % 26);
}

export function affineDecrypt(text, { a, b }) {
  const ai = smallModInv(a, 26);
  if (ai === null) throw new Error('a has no inverse mod 26');
  return affineMap(text, (y) => (((ai * (y - b)) % 26) + 26) % 26);
}

export const affineInverse = (a) => smallModInv(a, 26);

// ---------- Hill: 3×3 key matrix K over Z_27 (A–Z = 0..25, space = 26), C = K·P mod 27 ----------

export const HILL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ ';
export const HILL_MOD = 27;

// The cipher only knows 27 symbols: letters are upper-cased, whitespace becomes a space,
// anything else is dropped (the notebook would silently turn it into garbage).
export function hillSanitize(text) {
  let clean = '';
  let dropped = 0;
  for (const ch of text.toUpperCase()) {
    if (HILL_ALPHABET.includes(ch) && ch.length === 1) clean += ch;
    else if (/\s/.test(ch)) clean += ' ';
    else dropped++;
  }
  return { clean, dropped };
}

export function det3(M) {
  return (
    M[0][0] * (M[1][1] * M[2][2] - M[1][2] * M[2][1]) -
    M[0][1] * (M[1][0] * M[2][2] - M[1][2] * M[2][0]) +
    M[0][2] * (M[1][0] * M[2][1] - M[1][1] * M[2][0])
  );
}

const m27 = (x) => ((x % HILL_MOD) + HILL_MOD) % HILL_MOD;

// Adjugate method from mod_matrix_inverse(), with exact integer determinants instead of
// np.linalg.det + rounding.
export function hillInverse(M) {
  const det = m27(det3(M));
  const detInv = smallModInv(det, HILL_MOD);
  if (detInv === null) throw new Error('key matrix is not invertible mod 27');
  const cof = [[0, 0, 0], [0, 0, 0], [0, 0, 0]];
  for (let r = 0; r < 3; r++) {
    for (let c = 0; c < 3; c++) {
      const minor = M.filter((_, i) => i !== r).map((row) => row.filter((_, j) => j !== c));
      cof[r][c] = ((r + c) % 2 ? -1 : 1) * (minor[0][0] * minor[1][1] - minor[0][1] * minor[1][0]);
    }
  }
  return [0, 1, 2].map((r) => [0, 1, 2].map((c) => m27(detInv * cof[c][r]))); // (adj = cofactorᵀ)
}

// Deterministic invertible matrix from a shared secret (det must be coprime to 27, i.e. not a multiple of 3).
export function hillKeyFromSecret(secret) {
  for (let counter = 0; ; counter++) {
    const h = sha256(concatBytes(secret, new Uint8Array([counter])));
    const K = [0, 1, 2].map((r) => [0, 1, 2].map((c) => h[3 * r + c] % HILL_MOD));
    if (m27(det3(K)) % 3 !== 0) return K;
  }
}

const mulVec = (M, v) => M.map((row) => m27(row[0] * v[0] + row[1] * v[1] + row[2] * v[2]));

function hillApply(text, M) {
  const nums = [...text].map((ch) => HILL_ALPHABET.indexOf(ch));
  while (nums.length % 3) nums.push(26); // pad with spaces, as in encryption()
  const blocks = [];
  let out = '';
  for (let i = 0; i < nums.length; i += 3) {
    const v = nums.slice(i, i + 3);
    const w = mulVec(M, v);
    blocks.push({ in: v, out: w });
    out += w.map((x) => HILL_ALPHABET[x]).join('');
  }
  return { text: out, blocks };
}

export function hillEncrypt(cleanText, K) {
  return hillApply(cleanText, K);
}

export function hillDecrypt(cipherText, K) {
  if ([...cipherText].some((ch) => !HILL_ALPHABET.includes(ch))) throw new Error('ciphertext has symbols outside the Hill alphabet');
  const Kinv = hillInverse(K);
  const r = hillApply(cipherText, Kinv);
  return { ...r, text: r.text.replace(/ +$/, ''), Kinv };
}
