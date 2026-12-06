// ecc.js — elliptic curves over F_p, ECDH and EC-ElGamal (report §2.4–2.7, §4.2, §5.2),
// following ecc_finite.c, ECDH.c and elgamal.c.
//
// Differences from the C templates:
//  • the point at infinity is `null` instead of (0, 0);
//  • scalar multiplication uses Jacobian coordinates (no modular inverse per step) — same
//    double-and-add idea as point_multiplier(), roughly 10× faster for 256-bit curves;
//  • messages are mapped to points with Koblitz's method: x = m·K + j for the first j that makes
//    x³ + ax + b a square, and decoded as m = ⌊x / K⌋. elgamal.c instead shifts x by a counter
//    `count` and subtracts it after decryption — but `count` is never sent, so a real receiver
//    could not undo the shift.

import { mod, modInv, sqrtMod, randomRange } from './bigint.js';
import { bitLength } from './encoding.js';

export class Curve {
  constructor({ id, name, equation, p, a, b, G, n, note }) {
    Object.assign(this, { id, name, equation, p, a, b, G, n, note });
    this.byteLen = Math.ceil(bitLength(p) / 8);
  }

  isOnCurve(P) {
    if (P === null) return true;
    const { x, y } = P;
    if (x < 0n || x >= this.p || y < 0n || y >= this.p) return false;
    return mod(y * y - (x * x * x + this.a * x + this.b), this.p) === 0n;
  }

  neg(P) {
    return P === null ? null : { x: P.x, y: mod(-P.y, this.p) };
  }

  // Affine chord-and-tangent addition, exactly the case analysis in add_points() (ECDH.c).
  add(P, Q) {
    if (P === null) return Q;
    if (Q === null) return P;
    const p = this.p;
    if (P.x === Q.x && mod(P.y + Q.y, p) === 0n) return null; // P = −Q (includes y = 0 doubling)
    let lam;
    if (P.x === Q.x) lam = mod((3n * P.x * P.x + this.a) * modInv(2n * P.y, p), p); // tangent
    else lam = mod((Q.y - P.y) * modInv(Q.x - P.x, p), p); // chord
    const x3 = mod(lam * lam - P.x - Q.x, p);
    const y3 = mod(lam * (P.x - x3) - P.y, p);
    return { x: x3, y: y3 };
  }

  // Reference double-and-add over affine points, scanning bits LSB → MSB like point_multiplier().
  mulAffine(k, P) {
    let result = null;
    let base = P;
    while (k > 0n) {
      if (k & 1n) result = this.add(result, base);
      base = this.add(base, base);
      k >>= 1n;
    }
    return result;
  }

  _jdbl([X, Y, Z]) {
    if (Z === 0n || Y === 0n) return [0n, 1n, 0n];
    const p = this.p;
    const YY = (Y * Y) % p;
    const S = (4n * X * YY) % p;
    const ZZ = (Z * Z) % p;
    const M = (3n * X * X + this.a * ZZ * ZZ) % p;
    const X3 = mod(M * M - 2n * S, p);
    const Y3 = mod(M * (S - X3) - 8n * YY * YY, p);
    return [X3, Y3, (2n * Y * Z) % p];
  }

  _jaddAffine(J, P) {
    const [X1, Y1, Z1] = J;
    if (Z1 === 0n) return [P.x, P.y, 1n];
    const p = this.p;
    const Z1Z1 = (Z1 * Z1) % p;
    const U2 = (P.x * Z1Z1) % p;
    const S2 = (P.y * Z1 * Z1Z1) % p;
    const H = mod(U2 - X1, p);
    const R = mod(S2 - Y1, p);
    if (H === 0n) return R === 0n ? this._jdbl(J) : [0n, 1n, 0n];
    const HH = (H * H) % p;
    const HHH = (H * HH) % p;
    const V = (X1 * HH) % p;
    const X3 = mod(R * R - HHH - 2n * V, p);
    const Y3 = mod(R * (V - X3) - Y1 * HHH, p);
    return [X3, Y3, (Z1 * H) % p];
  }

  _toAffine([X, Y, Z]) {
    if (Z === 0n) return null;
    const p = this.p;
    const zi = modInv(Z, p);
    const zi2 = (zi * zi) % p;
    return { x: (X * zi2) % p, y: (Y * zi2 * zi) % p };
  }

  // k·P. Both curves here have prime order n with cofactor 1, so k may be reduced mod n.
  mul(k, P) {
    k = mod(k, this.n);
    if (P === null || k === 0n) return null;
    let R = [0n, 1n, 0n];
    for (let i = bitLength(k) - 1; i >= 0; i--) {
      R = this._jdbl(R);
      if ((k >> BigInt(i)) & 1n) R = this._jaddAffine(R, P);
    }
    return this._toAffine(R);
  }

  // Point with this x-coordinate, if x³ + ax + b is a square mod p.
  liftX(x) {
    const rhs = mod(x * x * x + this.a * x + this.b, this.p);
    const y = sqrtMod(rhs, this.p);
    return y === null ? null : { x, y };
  }
}

export const CURVES = {
  secp256k1: new Curve({
    id: 'secp256k1',
    name: 'secp256k1',
    equation: 'y² = x³ + 7 over F_p, p = 2²⁵⁶ − 2³² − 977',
    p: 2n ** 256n - 2n ** 32n - 977n,
    a: 0n,
    b: 7n,
    G: {
      x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
      y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
    },
    n: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
    note: 'Standard 256-bit curve (used by Bitcoin); best known attack needs about 2¹²⁸ steps.',
  }),
  toy: new Curve({
    id: 'toy',
    name: 'report curve (p = 524287)',
    equation: 'y² = x³ + 5x + 87 over F_524287',
    p: 524287n, // 2¹⁹ − 1, the Mersenne prime used in ECDH.c and elgamal.c
    a: 5n,
    b: 87n,
    G: { x: 3n, y: 47926n },
    // #E(F_p) = 524521, which is prime, so G = (3, 47926) generates the whole group.
    n: 524521n,
    note: 'The curve from ECDH.c / elgamal.c. Its group has only 524 521 points, so baby-step giant-step recovers any private key in about 725 steps.',
  }),
};

// ---------- ECDH ----------

export function ecKeyPair(curve) {
  const d = randomRange(1n, curve.n);
  return { d, Q: curve.mul(d, curve.G) };
}

export function validatePoint(curve, Q) {
  if (Q === null || !curve.isOnCurve(Q)) throw new Error(`public key is not a point on ${curve.name}`);
}

export function ecdhShared(curve, d, Q) {
  validatePoint(curve, Q);
  const S = curve.mul(d, Q);
  if (S === null) throw new Error('shared point is the point at infinity');
  return S;
}

// ---------- EC-ElGamal with Koblitz message encoding ----------

// chunkBytes message bytes per point; K candidate x-values per message value, with 256^chunkBytes · K ≤ p.
export function koblitzParams(curve) {
  const chunkBytes = Math.max(1, Math.floor((bitLength(curve.p) - 9) / 8));
  const K = curve.p / (1n << BigInt(8 * chunkBytes));
  return { chunkBytes, K };
}

export function encodeToPoint(curve, m) {
  const { K } = koblitzParams(curve);
  for (let j = 0n; j < K; j++) {
    const P = curve.liftX(m * K + j);
    if (P) return { M: P, j };
  }
  throw new Error('could not map message chunk to a curve point');
}

export const decodeFromPoint = (curve, M) => M.x / koblitzParams(curve).K;

// C₁ = k·G, C₂ = M + k·P (P = recipient public key).
export function ecegEncryptPoint(curve, pub, M) {
  for (;;) {
    const k = randomRange(1n, curve.n);
    const S = curve.mul(k, pub);
    const C2 = curve.add(M, S);
    if (C2 === null) continue; // M = −k·P: astronomically rare on secp256k1, possible on the toy curve
    return { k, C1: curve.mul(k, curve.G), S, C2 };
  }
}

// S = d·C₁, M = C₂ − S.
export function ecegDecryptPoint(curve, d, C1, C2) {
  validatePoint(curve, C1);
  validatePoint(curve, C2);
  const S = curve.mul(d, C1);
  return { S, M: curve.add(C2, curve.neg(S)) };
}
