// dh.js — finite-field Diffie–Hellman (report §4.1), following String_Difflie-Hellmam_Key_Exchange.cpp.
//
// The template's modulus "Safe_Prime" is an 876-digit (2909-bit) number that is NOT prime — it is
// divisible by 67 and by 97 — so the discrete-log assumption DH relies on does not hold for it.
// (The exchange still "works", because g^(ab) = g^(ba) for any modulus.) This module uses the
// standard 2048-bit safe prime from RFC 3526 (group 14) with generator g = 2.

import { modPow, randomRange } from './bigint.js';

const P_HEX =
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
  '15728E5A8AACAA68FFFFFFFFFFFFFFFF';

const p = BigInt('0x' + P_HEX);

export const MODP_2048 = {
  id: 'modp2048',
  name: 'RFC 3526 group 14 — 2048-bit safe prime p = 2q + 1, g = 2',
  p,
  g: 2n,
  q: (p - 1n) / 2n,
};

// Private exponent x ∈ [2, q), public value y = g^x mod p.
export function generateKeyPair(group = MODP_2048) {
  const x = randomRange(2n, group.q);
  return { x, y: modPow(group.g, x, group.p) };
}

// Rejects values outside the prime-order subgroup (y must satisfy 1 < y < p − 1 and y^q ≡ 1).
export function validatePublic(group, y) {
  if (y <= 1n || y >= group.p - 1n) throw new Error('invalid Diffie–Hellman public value');
  if (modPow(y, group.q, group.p) !== 1n) throw new Error('Diffie–Hellman public value is not in the subgroup');
}

export function computeShared(group, x, peerY) {
  return modPow(peerY, x, group.p);
}
