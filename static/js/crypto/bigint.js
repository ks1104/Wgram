// bigint.js — number theory on native BigInt.
// JavaScript BigInt plays the role GMP (mpz_t) and the String_* functions played in the
// team's C/C++ code: modular exponentiation, extended Euclid, inverses, CRT, Miller–Rabin
// and modular square roots (Tonelli–Shanks, ported from y_2() in ECDH.c / elgamal.c).

import { bitLength, bytesToBigInt } from './encoding.js';

export const mod = (a, m) => {
  const r = a % m;
  return r < 0n ? r + m : r;
};

// Binary exponentiation (report §2.2) — String_Modulo_Exponentiation / mpz_powm.
export function modPow(base, exp, m) {
  if (m === 1n) return 0n;
  if (exp < 0n) throw new RangeError('negative exponent');
  let result = 1n;
  base = mod(base, m);
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return result;
}

export function gcd(a, b) {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) [a, b] = [b, a % b];
  return a;
}

export const lcm = (a, b) => (a / gcd(a, b)) * b;

// Iterative extended Euclid, same recurrence as String_Extended_GCD: returns [g, x, y] with a·x + b·y = g.
export function egcd(a, b) {
  let [oldR, r] = [a, b];
  let [oldS, s] = [1n, 0n];
  let [oldT, t] = [0n, 1n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
    [oldT, t] = [t, oldT - q * t];
  }
  return [oldR, oldS, oldT];
}

// String_Modulo_Inverse / mpz_invert. Throws instead of returning a sentinel when no inverse exists.
export function modInv(a, m) {
  const [g, x] = egcd(mod(a, m), m);
  if (g !== 1n) throw new RangeError('value is not invertible modulo m');
  return mod(x, m);
}

// Chinese Remainder Theorem, same construction as CRT() in String_CRT.cpp:
// x = Σ aᵢ·Mᵢ·(Mᵢ⁻¹ mod mᵢ)  (mod M), M = Π mᵢ, Mᵢ = M / mᵢ.
export function crt(residues, moduli) {
  const M = moduli.reduce((acc, m) => acc * m, 1n);
  let x = 0n;
  for (let i = 0; i < moduli.length; i++) {
    const Mi = M / moduli[i];
    x += residues[i] * Mi * modInv(Mi % moduli[i], moduli[i]);
  }
  return mod(x, M);
}

// ---------- randomness (Web Crypto CSPRNG — works on plain http too) ----------

export function randomBytes(n) {
  const out = new Uint8Array(n);
  for (let off = 0; off < n; off += 65536) crypto.getRandomValues(out.subarray(off, Math.min(n, off + 65536)));
  return out;
}

export function randomBits(bits) {
  const nBytes = Math.ceil(bits / 8);
  const b = randomBytes(nBytes);
  b[0] &= 0xff >> (nBytes * 8 - bits);
  return bytesToBigInt(b);
}

// Uniform in [0, n) by rejection sampling.
export function randomBelow(n) {
  if (n <= 0n) throw new RangeError('upper bound must be positive');
  const bits = bitLength(n);
  for (;;) {
    const r = randomBits(bits);
    if (r < n) return r;
  }
}

// Uniform in [lo, hi).
export const randomRange = (lo, hi) => lo + randomBelow(hi - lo);

// ---------- primality (report §2.8) ----------

const SMALL_PRIMES = (() => {
  const limit = 2000;
  const sieve = new Uint8Array(limit + 1);
  const out = [];
  for (let i = 2; i <= limit; i++) {
    if (sieve[i]) continue;
    out.push(BigInt(i));
    for (let j = i * i; j <= limit; j += i) sieve[j] = 1;
  }
  return out;
})();

// Trial division by small primes, then Miller–Rabin with random bases.
export function isProbablePrime(n, rounds) {
  if (n < 2n) return false;
  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  if (rounds === undefined) rounds = bitLength(n) >= 512 ? 16 : 40;
  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) { d >>= 1n; s++; }
  witness: for (let i = 0; i < rounds; i++) {
    const a = randomRange(2n, n - 1n);
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let r = 1; r < s; r++) {
      x = (x * x) % n;
      if (x === n - 1n) continue witness;
    }
    return false;
  }
  return true;
}

// Yield to the event loop without the 1-second clamp browsers apply to setTimeout in busy loops.
const yieldNow = typeof MessageChannel !== 'undefined'
  ? () => new Promise((resolve) => {
      const ch = new MessageChannel();
      ch.port1.onmessage = () => { ch.port1.close(); resolve(); };
      ch.port2.postMessage(0);
    })
  : () => new Promise((resolve) => setTimeout(resolve, 0));

// Random prime with exactly `bits` bits (top two bits set so p·q has exactly 2·bits bits).
// Unlike RSA-GMP.c, candidates come from a CSPRNG rather than a time-seeded Mersenne Twister.
export async function generatePrime(bits, { mod4 = null, accept = null, onProgress = null } = {}) {
  if (bits < 8) throw new RangeError('prime too small');
  const t0 = performance.now();
  let tries = 0;
  for (;;) {
    let c = randomBits(bits) | (1n << BigInt(bits - 1)) | (1n << BigInt(bits - 2)) | 1n;
    if (mod4 === 3) c |= 3n;
    tries++;
    if (isProbablePrime(c) && (!accept || accept(c))) {
      return { prime: c, tries, ms: performance.now() - t0 };
    }
    if (tries % 12 === 0) {
      onProgress?.(tries);
      await yieldNow();
    }
  }
}

// ---------- square roots modulo a prime ----------

export function legendre(a, p) {
  const l = modPow(mod(a, p), (p - 1n) / 2n, p);
  return l === p - 1n ? -1 : Number(l);
}

// Returns one square root of a mod p, or null if a is a non-residue (y_2() in ECDH.c).
export function sqrtMod(a, p) {
  a = mod(a, p);
  if (a === 0n) return 0n;
  if (legendre(a, p) !== 1) return null;
  if (p % 4n === 3n) return modPow(a, (p + 1n) / 4n, p); // fast path
  // Tonelli–Shanks
  let q = p - 1n;
  let s = 0n;
  while ((q & 1n) === 0n) { q >>= 1n; s++; }
  let z = 2n;
  while (legendre(z, p) !== -1) z++;
  let m = s;
  let c = modPow(z, q, p);
  let t = modPow(a, q, p);
  let r = modPow(a, (q + 1n) / 2n, p);
  while (t !== 1n) {
    let i = 0n;
    let t2 = t;
    while (t2 !== 1n) {
      t2 = (t2 * t2) % p;
      i++;
      if (i === m) return null;
    }
    const b = modPow(c, 1n << (m - i - 1n), p);
    m = i;
    c = (b * b) % p;
    t = (t * c) % p;
    r = (r * b) % p;
  }
  return r;
}
