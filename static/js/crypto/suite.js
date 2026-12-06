// suite.js — glue between the algorithms and the messenger: identities, public-key bundles,
// fingerprints, and one encrypt/decrypt pair per algorithm. Every encrypt/decrypt also returns a
// `trace` (sections of labelled values) that the inspector panel renders as the math behind the message.

import {
  utf8Encode, utf8Decode, bytesToHex, hexToBytes, big2hex, hex2big, bigIntToBytes, bytesToBigInt,
  bitLength, byteLength, chunkBytes, concatBytes, equalBytes,
} from './encoding.js';
import { randomBytes } from './bigint.js';
import { sha256, hmacSha256, kdf } from './sha256.js';
import * as AES from './aes.js';
import * as RSA from './rsa.js';
import * as DH from './dh.js';
import * as RABIN from './rabin.js';
import * as PAILLIER from './paillier.js';
import * as CL from './classical.js';
import {
  CURVES, ecKeyPair, ecdhShared, validatePoint, koblitzParams, encodeToPoint, decodeFromPoint,
  ecegEncryptPoint, ecegDecryptPoint,
} from './ecc.js';

export { CURVES };

// ---------------------------------------------------------------- formatting helpers

export const dec = (n) => n.toString(10);
export const hex = (bytes) => bytesToHex(bytes);
export const fmtPoint = (P) => (P === null ? 'O (point at infinity)' : `(${P.x}, ${P.y})`);
const row = (label, value, type = 'mono') => [label, value, type];
const text = (label, value) => row(label, value, 'text');

// ---------------------------------------------------------------- algorithm catalogue

export const ALGORITHMS = [
  {
    id: 'aes-ecdh', label: 'AES-128 + ECDH (secp256k1)', group: 'Recommended (hybrid)', strength: 'strong',
    blurb: 'Both sides derive the same AES key from an elliptic-curve Diffie–Hellman shared point. The message is AES-128-CBC encrypted with a random IV and authenticated with HMAC-SHA256.',
  },
  {
    id: 'aes-dh', label: 'AES-128 + Diffie–Hellman (2048-bit)', group: 'Recommended (hybrid)', strength: 'strong',
    blurb: 'Same AES pipeline, but the key comes from classic Diffie–Hellman g^(ab) mod p over the RFC 3526 2048-bit safe prime.',
  },
  {
    id: 'rsa', label: 'RSA', group: 'Public-key (direct)', strength: 'strong',
    blurb: "The text is split into chunks; each is PKCS#1-padded and raised to e mod n with the recipient's public key. Only their d can undo it (decrypted with the CRT).",
  },
  {
    id: 'rabin', label: 'Rabin', group: 'Public-key (direct)', strength: 'strong',
    blurb: 'c = m² mod n. The recipient finds all four square roots with the CRT and keeps the one that ends in the padding tag.',
  },
  {
    id: 'eceg', label: 'EC-ElGamal (secp256k1)', group: 'Public-key (direct)', strength: 'strong',
    blurb: 'Each 30-byte chunk is mapped to a curve point M (Koblitz encoding) and sent as the pair (k·G, M + k·P).',
  },
  {
    id: 'paillier', label: 'Paillier', group: 'Public-key (direct)', strength: 'strong',
    blurb: 'c = g^m · r^n mod n². Probabilistic and additively homomorphic, Enc(a)·Enc(b) = Enc(a+b), which is what the Secret sum panel uses.',
  },
  {
    id: 'aes-ecdh-toy', label: 'AES-128 + ECDH on the report curve', group: 'Weak parameters (Eve can break)', strength: 'weak',
    blurb: 'The AES pipeline again, but keyed by ECDH on y² = x³ + 5x + 87 mod 524287 from ECDH.c. That group has only 524 521 points, so Eve recovers a private key with baby-step giant-step.',
  },
  {
    id: 'eceg-toy', label: 'EC-ElGamal on the report curve', group: 'Weak parameters (Eve can break)', strength: 'weak',
    blurb: "elgamal.c's curve (one byte per point). Eve solves the discrete logarithm of the recipient's public key and reads the message.",
  },
  {
    id: 'affine', label: 'Affine cipher', group: 'Classical ciphers', strength: 'classical',
    blurb: '(a·x + b) mod 26 on letters, with (a, b) derived from the ECDH shared secret. There are only 312 keys, and Eve tries them all.',
  },
  {
    id: 'hill', label: 'Hill cipher (3×3 mod 27)', group: 'Classical ciphers', strength: 'classical',
    blurb: 'Blocks of three symbols multiplied by a key matrix mod 27 (derived from the ECDH secret). Only A–Z and spaces survive.',
  },
];

export const algorithmById = (id) => ALGORITHMS.find((a) => a.id === id);
const PUBLIC_KEY_ALGS = new Set(['rsa', 'rabin', 'eceg', 'eceg-toy', 'paillier']);
export const senderCanDecrypt = (algId) => !PUBLIC_KEY_ALGS.has(algId);

// ---------------------------------------------------------------- identities

export const KEY_PROFILES = {
  standard: { label: 'Standard: 2048-bit RSA, Rabin and Paillier', rsa: 2048, rabin: 2048, paillier: 2048 },
  fast: { label: 'Fast demo: 1024-bit RSA, Rabin and Paillier', rsa: 1024, rabin: 1024, paillier: 1024 },
};

// onStep(stepId, label, status, detail) — status is 'run' | 'done'.
export async function createIdentity(name, profileId = 'standard', onStep = () => {}) {
  const prof = KEY_PROFILES[profileId] || KEY_PROFILES.standard;
  const keys = {};
  const timed = async (id, label, fn, detailFn) => {
    onStep(id, label, 'run', '');
    const t0 = performance.now();
    const res = await fn((msg) => onStep(id, label, 'run', msg));
    onStep(id, label, 'done', `${detailFn(res)} · ${((performance.now() - t0) / 1000).toFixed(2)} s`);
    return res;
  };
  const rsa = await timed('rsa', `RSA-${prof.rsa} key pair`, (p) => RSA.generateKeyPair(prof.rsa, { onProgress: p }),
    (r) => `${r.stats.tries} prime candidates tested`);
  keys.rsa = rsa.priv;
  const rabin = await timed('rabin', `Rabin-${prof.rabin} key pair (p ≡ q ≡ 3 mod 4)`, (p) => RABIN.generateKeyPair(prof.rabin, { onProgress: p }),
    (r) => `${r.stats.tries} prime candidates tested`);
  keys.rabin = rabin.priv;
  const pail = await timed('paillier', `Paillier-${prof.paillier} key pair`, (p) => PAILLIER.generateKeyPair(prof.paillier, { onProgress: p }),
    (r) => `${r.stats.tries} prime candidates tested`);
  keys.paillier = pail.priv;
  keys.dh = await timed('dh', 'Diffie–Hellman key (2048-bit MODP group)', async () => DH.generateKeyPair(DH.MODP_2048),
    () => 'random exponent a, A = 2ᵃ mod p');
  const ec = await timed('ec', 'Elliptic-curve keys (secp256k1 + report curve)', async () => ({
    ecdh: { secp256k1: ecKeyPair(CURVES.secp256k1), toy: ecKeyPair(CURVES.toy) },
    eceg: { secp256k1: ecKeyPair(CURVES.secp256k1), toy: ecKeyPair(CURVES.toy) },
  }), () => '4 key pairs: ECDH and EC-ElGamal on each curve');
  keys.ecdh = ec.ecdh;
  keys.eceg = ec.eceg;
  return { name, profile: profileId, created: Date.now(), keys };
}

const ptHex = (P) => ({ x: big2hex(P.x), y: big2hex(P.y) });
const ptBig = (P) => ({ x: hex2big(P.x), y: hex2big(P.y) });

// The JSON that is sent to the server and to everyone else. Never contains private values.
export function publicBundle(id) {
  const k = id.keys;
  return {
    v: 1,
    rsa: { n: big2hex(k.rsa.n), e: big2hex(k.rsa.e) },
    rabin: { n: big2hex(k.rabin.n) },
    paillier: { n: big2hex(k.paillier.n) },
    dh: { group: DH.MODP_2048.id, y: big2hex(k.dh.y) },
    ecdh: { secp256k1: ptHex(k.ecdh.secp256k1.Q), toy: ptHex(k.ecdh.toy.Q) },
    eceg: { secp256k1: ptHex(k.eceg.secp256k1.Q), toy: ptHex(k.eceg.toy.Q) },
  };
}

// Parses and sanity-checks someone else's bundle.
export function parseBundle(b) {
  if (!b || b.v !== 1) throw new Error('unsupported key bundle');
  if (b.dh.group !== DH.MODP_2048.id) throw new Error('unknown Diffie–Hellman group');
  const out = {
    rsa: { n: hex2big(b.rsa.n), e: hex2big(b.rsa.e) },
    rabin: { n: hex2big(b.rabin.n) },
    paillier: { n: hex2big(b.paillier.n) },
    dh: { y: hex2big(b.dh.y) },
    ecdh: { secp256k1: ptBig(b.ecdh.secp256k1), toy: ptBig(b.ecdh.toy) },
    eceg: { secp256k1: ptBig(b.eceg.secp256k1), toy: ptBig(b.eceg.toy) },
  };
  for (const scheme of ['ecdh', 'eceg']) for (const c of ['secp256k1', 'toy']) validatePoint(CURVES[c], out[scheme][c]);
  return out;
}

function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}

const groups = (h, n) => h.slice(0, 4 * n).match(/.{4}/g).join(' ');

// Short hash of a public-key bundle, shown next to each name.
export const fingerprint = (bundle) => groups(hex(sha256(utf8Encode(canonical(bundle)))), 8);

// Same value on both sides of a conversation; compare it out of band to rule out a key swap.
export function safetyNumber(fpA, fpB) {
  const [x, y] = [fpA, fpB].sort();
  return groups(hex(sha256(utf8Encode(x + '|' + y))), 6);
}

// Identity <-> JSON for sessionStorage (BigInts become {$big: hex}).
export const serializeIdentity = (id) =>
  JSON.stringify(id, (_, v) => (typeof v === 'bigint' ? { $big: v.toString(16) } : v));
export const deserializeIdentity = (s) =>
  JSON.parse(s, (_, v) => (v && typeof v === 'object' && typeof v.$big === 'string' ? BigInt('0x' + v.$big) : v));

// ---------------------------------------------------------------- shared secrets (DH / ECDH)

const secretCache = new Map();

// kind: 'dh' | 'ecdh-secp256k1' | 'ecdh-toy'. `peer` = { name, fingerprint, bundle } (parsed bundle).
function sharedSecret(me, peer, kind) {
  const cacheKey = `${me.name}|${peer.fingerprint}|${kind}`;
  if (secretCache.has(cacheKey)) return secretCache.get(cacheKey);
  let res;
  if (kind === 'dh') {
    const g = DH.MODP_2048;
    const Y = peer.bundle.dh.y;
    DH.validatePublic(g, Y);
    const s = DH.computeShared(g, me.keys.dh.x, Y);
    res = {
      bytes: bigIntToBytes(s, byteLength(g.p)),
      section: {
        title: 'Key agreement: Diffie–Hellman',
        rows: [
          text('Group', g.name),
          row('p (2048 bits)', dec(g.p)),
          row('Your private exponent a (never leaves this tab)', dec(me.keys.dh.x)),
          row('Your public value A = gᵃ mod p', dec(me.keys.dh.y)),
          row(`${peer.name}'s public value B`, dec(Y)),
          row('Shared secret s = Bᵃ mod p = g^(ab) mod p', dec(s)),
        ],
      },
    };
  } else {
    const curve = CURVES[kind === 'ecdh-toy' ? 'toy' : 'secp256k1'];
    const mine = me.keys.ecdh[curve.id];
    const Q = peer.bundle.ecdh[curve.id];
    const S = ecdhShared(curve, mine.d, Q);
    res = {
      bytes: bigIntToBytes(S.x, curve.byteLen),
      section: {
        title: `Key agreement: ECDH on ${curve.name}`,
        rows: [
          text('Curve', curve.equation),
          row('Generator G', fmtPoint(curve.G)),
          row('Group order n', dec(curve.n)),
          row('Your private key d (never leaves this tab)', dec(mine.d)),
          row('Your public key d·G', fmtPoint(mine.Q)),
          row(`${peer.name}'s public key Q`, fmtPoint(Q)),
          row('Shared point S = d·Q (both sides get d·d′·G)', fmtPoint(S)),
          row('Shared secret = x-coordinate of S', hex(bigIntToBytes(S.x, curve.byteLen))),
        ],
      },
    };
  }
  secretCache.set(cacheKey, res);
  return res;
}

export function deriveSymmetricKeys(secretBytes) {
  return { enc: kdf('EE/aes-128-cbc', secretBytes).slice(0, 16), mac: kdf('EE/hmac-sha256', secretBytes) };
}

const kdfSection = (keys) => ({
  title: 'Key derivation',
  rows: [
    row('AES key = SHA-256("EE/aes-128-cbc" ‖ 0x00 ‖ secret)[0..16]', hex(keys.enc)),
    row('MAC key = SHA-256("EE/hmac-sha256" ‖ 0x00 ‖ secret)', hex(keys.mac)),
  ],
});

const roundsView = (title, steps, roundKeys) => ({
  title,
  steps: steps.map((s) => ({ round: s.round, step: s.step, state: hex(s.state) })),
  roundKeys: roundKeys.map(hex),
});

// ---------------------------------------------------------------- AES-CBC + HMAC (hybrid modes)

const AES_KIND = { 'aes-ecdh': 'ecdh-secp256k1', 'aes-dh': 'dh', 'aes-ecdh-toy': 'ecdh-toy' };

function macInput(algId, iv, ct) {
  return concatBytes(utf8Encode(algId), iv, ct);
}

export function aesSeal(algId, keys, plaintext) {
  const iv = randomBytes(16);
  const r = AES.cbcEncrypt(keys.enc, plaintext, iv);
  const tag = hmacSha256(keys.mac, macInput(algId, iv, r.ciphertext)).slice(0, 16);
  const shown = r.blocks.slice(0, 3);
  const rows = [
    row('Plaintext (UTF-8)', `${plaintext.length} bytes: ${hex(plaintext)}`),
    row('PKCS#7 padding', `${r.padLen} × 0x${r.padLen.toString(16).padStart(2, '0')}`),
    row('IV (fresh random 16 bytes)', hex(iv)),
  ];
  shown.forEach((b, i) => {
    rows.push(row(`Block ${i + 1}: P${i + 1} ⊕ ${i ? 'C' + i : 'IV'}`, hex(b.x)));
    rows.push(row(`C${i + 1} = AES-128_K(block ${i + 1})`, hex(b.c)));
  });
  if (r.blocks.length > shown.length) rows.push(text('…', `${r.blocks.length - shown.length} more block(s)`));
  rows.push(row('Ciphertext C', hex(r.ciphertext)));
  return {
    payload: { iv: hex(iv), ct: hex(r.ciphertext), tag: hex(tag) },
    sections: [
      { title: 'AES-128-CBC encryption', rows },
      { title: 'Authentication', rows: [row('Tag = HMAC-SHA256(MAC key, alg ‖ IV ‖ C)[0..16]', hex(tag))] },
    ],
    rounds: roundsView('AES-128 rounds for block 1 (encryption)', r.rounds, r.roundKeys),
  };
}

// Exported so the Eve console can reuse it after breaking a weak key exchange.
export function aesOpen(algId, keys, payload) {
  const iv = hexToBytes(payload.iv);
  const ct = hexToBytes(payload.ct);
  const tag = hexToBytes(payload.tag);
  const expect = hmacSha256(keys.mac, macInput(algId, iv, ct)).slice(0, 16);
  if (!equalBytes(tag, expect)) throw new Error('MAC check failed: the message was altered or the keys do not match');
  const r = AES.cbcDecrypt(keys.enc, ct, iv);
  const plain = utf8Decode(r.plaintext);
  const shown = r.blocks.slice(0, 3);
  const rows = [row('IV', hex(iv)), row('Ciphertext C', hex(ct))];
  shown.forEach((b, i) => {
    rows.push(row(`AES⁻¹_K(C${i + 1})`, hex(b.x)));
    rows.push(row(`P${i + 1} = AES⁻¹_K(C${i + 1}) ⊕ ${i ? 'C' + i : 'IV'}`, hex(b.p)));
  });
  if (r.blocks.length > shown.length) rows.push(text('…', `${r.blocks.length - shown.length} more block(s)`));
  rows.push(row('Strip PKCS#7 padding', `${r.padLen} byte(s) removed`));
  return {
    text: plain,
    sections: [
      { title: 'Authentication', rows: [row('Received tag', hex(tag)), text('Recomputed HMAC-SHA256', 'matches ✓ (checked before decrypting)')] },
      { title: 'AES-128-CBC decryption', rows },
      { title: 'Result', rows: [text('Plaintext', plain)] },
    ],
    rounds: roundsView('AES-128 rounds for block 1 (decryption)', r.rounds, r.roundKeys),
  };
}

// ---------------------------------------------------------------- EC-ElGamal payloads

const ECEG_CURVE = { eceg: 'secp256k1', 'eceg-toy': 'toy' };

function ecegSeal(curve, pub, peerName, bytes) {
  const { chunkBytes: cb, K } = koblitzParams(curve);
  const items = chunkBytes(bytes, cb).map((chunk) => {
    const m = bytesToBigInt(chunk);
    const { M, j } = encodeToPoint(curve, m);
    return { m, j, M, ...ecegEncryptPoint(curve, pub, M) };
  });
  const f = items[0];
  return {
    payload: { len: bytes.length, pts: items.map((it) => [it.C1.x, it.C1.y, it.C2.x, it.C2.y].map(big2hex)) },
    sections: [
      {
        title: `${peerName}'s EC-ElGamal public key`,
        rows: [text('Curve', curve.equation), row('Generator G', fmtPoint(curve.G)), row('P = d·G', fmtPoint(pub))],
      },
      {
        title: 'Message → curve points (Koblitz encoding)',
        rows: [
          text('Rule', `${cb} byte(s) per point, K = ${K}: x = m·K + j for the first j that makes x³ + ax + b a square; decode with m = ⌊x / K⌋`),
          row('Chunks', `${items.length} point(s) for ${bytes.length} byte(s)`),
          row('m (chunk 1 as an integer)', dec(f.m)),
          row('j', dec(f.j)),
          row('M = (m·K + j, √(x³ + ax + b))', fmtPoint(f.M)),
        ],
      },
      {
        title: 'Encryption (chunk 1)',
        rows: [
          row('Ephemeral k (random, discarded after use)', dec(f.k)),
          row('C₁ = k·G', fmtPoint(f.C1)),
          row('k·P', fmtPoint(f.S)),
          row('C₂ = M + k·P', fmtPoint(f.C2)),
        ],
      },
    ],
  };
}

export function ecegOpen(curve, d, payload, keyLabel = 'Your private key d') {
  const { chunkBytes: cb } = koblitzParams(curve);
  if (!Array.isArray(payload.pts) || !Number.isInteger(payload.len)) throw new Error('malformed EC-ElGamal payload');
  if (Math.ceil(Math.max(payload.len, 1) / cb) !== payload.pts.length) throw new Error('length does not match number of points');
  const items = payload.pts.map((p, i) => {
    const [c1x, c1y, c2x, c2y] = p.map(hex2big);
    const C1 = { x: c1x, y: c1y };
    const C2 = { x: c2x, y: c2y };
    const { S, M } = ecegDecryptPoint(curve, d, C1, C2);
    if (M === null) throw new Error('decrypted to the point at infinity');
    const m = decodeFromPoint(curve, M);
    const len = Math.min(cb, payload.len - i * cb);
    return { C1, C2, S, M, m, chunk: bigIntToBytes(m, Math.max(len, 0)) };
  });
  const plain = utf8Decode(concatBytes(...items.map((it) => it.chunk)));
  const f = items[0];
  return {
    text: plain,
    sections: [
      {
        title: 'Decryption (chunk 1)',
        rows: [
          row(keyLabel, dec(d)),
          row('C₁', fmtPoint(f.C1)),
          row('C₂', fmtPoint(f.C2)),
          row('S = d·C₁ (= k·d·G = k·P)', fmtPoint(f.S)),
          row('M = C₂ − S', fmtPoint(f.M)),
          row('m = ⌊x / K⌋', dec(f.m)),
          row('Points decrypted', dec(BigInt(items.length))),
        ],
      },
      { title: 'Result', rows: [text('Plaintext', plain)] },
    ],
  };
}

// ---------------------------------------------------------------- encrypt / decrypt dispatch

export async function encryptMessage(algId, plaintext, me, peer) {
  const bytes = utf8Encode(plaintext);
  switch (algId) {
    case 'aes-ecdh':
    case 'aes-dh':
    case 'aes-ecdh-toy': {
      const sec = sharedSecret(me, peer, AES_KIND[algId]);
      const keys = deriveSymmetricKeys(sec.bytes);
      const s = aesSeal(algId, keys, bytes);
      return { payload: s.payload, trace: { sections: [sec.section, kdfSection(keys), ...s.sections], rounds: s.rounds } };
    }
    case 'rsa': {
      const pub = peer.bundle.rsa;
      const parts = RSA.encryptBytes(bytes, pub);
      const f = parts[0];
      return {
        payload: { c: parts.map((p) => big2hex(p.c)) },
        trace: {
          sections: [
            { title: `${peer.name}'s RSA public key`, rows: [row('n', dec(pub.n)), row('Size of n', `${bitLength(pub.n)} bits`), row('e', dec(pub.e))] },
            {
              title: 'Encryption (chunk 1)',
              rows: [
                row('Message', `${bytes.length} byte(s) of UTF-8 in ${parts.length} chunk(s) of ≤ ${RSA.maxChunk(pub.n)} bytes`),
                row('EM = 00 ‖ 02 ‖ PS (random, non-zero) ‖ 00 ‖ M', hex(f.em)),
                row('m = EM read as an integer', dec(f.m)),
                row('c = mᵉ mod n', dec(f.c)),
              ],
            },
          ],
        },
      };
    }
    case 'rabin': {
      const pub = peer.bundle.rabin;
      const parts = RABIN.encryptBytes(bytes, pub);
      const f = parts[0];
      return {
        payload: { c: parts.map((p) => big2hex(p.c)) },
        trace: {
          sections: [
            { title: `${peer.name}'s Rabin public key`, rows: [row('n = p·q', dec(pub.n)), row('Size of n', `${bitLength(pub.n)} bits`)] },
            {
              title: 'Encryption (chunk 1)',
              rows: [
                row('Message', `${bytes.length} byte(s) in ${parts.length} chunk(s)`),
                row('EM = PS (random) ‖ 00 ‖ M ‖ "EqEq-TAG"', hex(f.em)),
                row('m = EM read as an integer', dec(f.m)),
                row('c = m² mod n', dec(f.c)),
              ],
            },
          ],
        },
      };
    }
    case 'eceg':
    case 'eceg-toy': {
      const curve = CURVES[ECEG_CURVE[algId]];
      const s = ecegSeal(curve, peer.bundle.eceg[curve.id], peer.name, bytes);
      return { payload: s.payload, trace: { sections: s.sections } };
    }
    case 'paillier': {
      const pub = peer.bundle.paillier;
      const parts = PAILLIER.encryptBytes(bytes, pub);
      const f = parts[0];
      return {
        payload: { len: bytes.length, c: parts.map((p) => big2hex(p.c)) },
        trace: {
          sections: [
            { title: `${peer.name}'s Paillier public key`, rows: [row('n', dec(pub.n)), row('g = n + 1', 'n + 1'), row('Size of n', `${bitLength(pub.n)} bits`)] },
            {
              title: 'Encryption (chunk 1)',
              rows: [
                row('m (chunk 1 as an integer)', dec(f.m)),
                row('r (random, gcd(r, n) = 1)', dec(f.r)),
                row('gᵐ mod n² = 1 + m·n', dec(f.gm)),
                row('rⁿ mod n²', dec(f.rn)),
                row('c = gᵐ · rⁿ mod n²', dec(f.c)),
                row('Chunks', `${parts.length}`),
              ],
            },
          ],
        },
      };
    }
    case 'affine': {
      const sec = sharedSecret(me, peer, 'ecdh-secp256k1');
      const key = CL.affineKeyFromSecret(kdf('EE/affine', sec.bytes));
      const ct = CL.affineEncrypt(plaintext, key);
      return { payload: { ct }, trace: { sections: [sec.section, affineKeySection(key), affineMapSection(plaintext, key, true)] } };
    }
    case 'hill': {
      const { clean, dropped } = CL.hillSanitize(plaintext);
      if (!clean.trim()) throw new Error('Hill cipher needs at least one letter (A–Z)');
      const sec = sharedSecret(me, peer, 'ecdh-secp256k1');
      const K = CL.hillKeyFromSecret(kdf('EE/hill', sec.bytes));
      const r = CL.hillEncrypt(clean, K);
      const rows = [
        text('Input after mapping to the 27-symbol alphabet', JSON.stringify(clean)),
        ...(dropped ? [text('Dropped', `${dropped} character(s) outside A–Z and space`)] : []),
        ...hillBlockRows(r.blocks, 'P', 'C = K·P mod 27'),
        text('Ciphertext', JSON.stringify(r.text)),
      ];
      return { payload: { ct: r.text }, trace: { sections: [sec.section, hillKeySection(K), { title: 'Encryption', rows }] } };
    }
    default:
      throw new Error('unknown algorithm ' + algId);
  }
}

// Decrypts an envelope addressed to (or, for key-agreement modes, sent by) `me`.
// `peer` is the other party in the conversation.
export async function decryptMessage(env, me, peer) {
  const p = env.payload;
  switch (env.alg) {
    case 'aes-ecdh':
    case 'aes-dh':
    case 'aes-ecdh-toy': {
      const sec = sharedSecret(me, peer, AES_KIND[env.alg]);
      const keys = deriveSymmetricKeys(sec.bytes);
      const o = aesOpen(env.alg, keys, p);
      return { text: o.text, trace: { sections: [sec.section, kdfSection(keys), ...o.sections], rounds: o.rounds } };
    }
    case 'rsa': {
      const k = me.keys.rsa;
      const r = RSA.decryptBytes(p.c.map(hex2big), k);
      const f = r.parts[0];
      const plain = utf8Decode(r.bytes);
      return {
        text: plain,
        trace: {
          sections: [
            {
              title: 'Your RSA private key',
              rows: [row('p', dec(k.p)), row('q', dec(k.q)), row('φ(n) = (p − 1)(q − 1)', dec((k.p - 1n) * (k.q - 1n))), row('d = e⁻¹ mod φ(n)', dec(k.d))],
            },
            {
              title: 'Decryption with the CRT (chunk 1)',
              rows: [
                row('c', dec(f.c)),
                row('m₁ = c^(d mod (p − 1)) mod p', dec(f.m1)),
                row('m₂ = c^(d mod (q − 1)) mod q', dec(f.m2)),
                row('h = q⁻¹ · (m₁ − m₂) mod p', dec(f.h)),
                row('m = m₂ + h·q  (= c^d mod n)', dec(f.m)),
                row('EM', hex(f.em)),
                row('M after removing 00 02 ‖ PS ‖ 00', hex(f.chunk)),
              ],
            },
            { title: 'Result', rows: [text('Plaintext', plain)] },
          ],
        },
      };
    }
    case 'rabin': {
      const k = me.keys.rabin;
      const r = RABIN.decryptBytes(p.c.map(hex2big), k);
      const f = r.parts[0];
      const plain = utf8Decode(r.bytes);
      return {
        text: plain,
        trace: {
          sections: [
            { title: 'Your Rabin private key', rows: [row('p (≡ 3 mod 4)', dec(k.p)), row('q (≡ 3 mod 4)', dec(k.q))] },
            {
              title: 'Decryption (chunk 1)',
              rows: [
                row('c', dec(f.c)),
                row('m_p = c^((p+1)/4) mod p', dec(f.mp)),
                row('m_q = c^((q+1)/4) mod q', dec(f.mq)),
                ...f.roots.map((x, i) => row(`Root ${i + 1} (${['+m_p, +m_q', '+m_p, −m_q', '−m_p, +m_q', '−m_p, −m_q'][i]})${i === f.match ? '  ✓ ends in the tag' : ''}`, dec(x))),
                row('M (root with the tag, padding removed)', hex(f.chunk)),
              ],
            },
            { title: 'Result', rows: [text('Plaintext', plain)] },
          ],
        },
      };
    }
    case 'eceg':
    case 'eceg-toy': {
      const curve = CURVES[ECEG_CURVE[env.alg]];
      const o = ecegOpen(curve, me.keys.eceg[curve.id].d, p);
      return { text: o.text, trace: { sections: o.sections } };
    }
    case 'paillier': {
      const k = me.keys.paillier;
      const r = PAILLIER.decryptBytes(p.c.map(hex2big), k, p.len);
      const f = r.parts[0];
      const plain = utf8Decode(r.bytes);
      return {
        text: plain,
        trace: {
          sections: [
            { title: 'Your Paillier private key', rows: [row('λ = lcm(p − 1, q − 1)', dec(k.lam)), row('μ = L(g^λ mod n²)⁻¹ mod n', dec(k.mu))] },
            {
              title: 'Decryption (chunk 1)',
              rows: [row('c', dec(f.c)), row('u = c^λ mod n²', dec(f.u)), row('L(u) = (u − 1) / n', dec(f.Lu)), row('m = L(u) · μ mod n', dec(f.m))],
            },
            { title: 'Result', rows: [text('Plaintext', plain)] },
          ],
        },
      };
    }
    case 'affine': {
      const sec = sharedSecret(me, peer, 'ecdh-secp256k1');
      const key = CL.affineKeyFromSecret(kdf('EE/affine', sec.bytes));
      const plain = CL.affineDecrypt(p.ct, key);
      return { text: plain, trace: { sections: [sec.section, affineKeySection(key), affineMapSection(p.ct, key, false), { title: 'Result', rows: [text('Plaintext', plain)] }] } };
    }
    case 'hill': {
      const sec = sharedSecret(me, peer, 'ecdh-secp256k1');
      const K = CL.hillKeyFromSecret(kdf('EE/hill', sec.bytes));
      const r = CL.hillDecrypt(p.ct, K);
      return {
        text: r.text,
        trace: {
          sections: [
            sec.section,
            hillKeySection(K, r.Kinv),
            { title: 'Decryption', rows: [...hillBlockRows(r.blocks, 'C', 'P = K⁻¹·C mod 27'), text('Plaintext', JSON.stringify(r.text))] },
          ],
        },
      };
    }
    default:
      throw new Error('unknown algorithm ' + env.alg);
  }
}

function affineKeySection(key) {
  return {
    title: 'Affine key',
    rows: [
      row('(a, b) from SHA-256("EE/affine" ‖ 0x00 ‖ secret)', `a = ${key.a}, b = ${key.b}`),
      row('a⁻¹ mod 26', String(CL.affineInverse(key.a))),
    ],
  };
}

function affineMapSection(input, key, encrypting) {
  const rows = [];
  const ai = CL.affineInverse(key.a);
  for (const ch of input) {
    if (rows.length >= 8) break;
    const up = ch.toUpperCase();
    if (up < 'A' || up > 'Z' || up.length !== 1) continue;
    const x = up.charCodeAt(0) - 65;
    const y = encrypting ? (key.a * x + key.b) % 26 : (((ai * (x - key.b)) % 26) + 26) % 26;
    const formula = encrypting ? `(${key.a}·${x} + ${key.b}) mod 26 = ${y}` : `${ai}·(${x} − ${key.b}) mod 26 = ${y}`;
    rows.push(row(`${ch} = ${x}`, `${formula} → ${String.fromCharCode(65 + y)}`));
  }
  rows.push(text(encrypting ? 'Ciphertext' : 'Non-letters', encrypting ? CL.affineEncrypt(input, key) : 'pass through unchanged'));
  return { title: encrypting ? 'Encryption: y = (a·x + b) mod 26' : 'Decryption: x = a⁻¹·(y − b) mod 26', rows };
}

const matStr = (M) => '[' + M.map((r) => r.join(' ')).join('; ') + ']';

function hillKeySection(K, Kinv) {
  const det = CL.det3(K);
  return {
    title: 'Hill key',
    rows: [
      row('K from SHA-256("EE/hill" ‖ 0x00 ‖ secret), rows separated by ;', matStr(K)),
      row('det K (must not be a multiple of 3)', `${det} ≡ ${((det % 27) + 27) % 27} (mod 27)`),
      row('K⁻¹ mod 27 (adjugate method)', matStr(Kinv || CL.hillInverse(K))),
    ],
  };
}

function hillBlockRows(blocks, inName, rule) {
  const show = (v) => '(' + v.join(', ') + ') "' + v.map((x) => CL.HILL_ALPHABET[x]).join('') + '"';
  const rows = blocks.slice(0, 4).map((b, i) => row(`Block ${i + 1}: ${inName} → ${rule}`, `${show(b.in)} → ${show(b.out)}`));
  if (blocks.length > 4) rows.push(text('…', `${blocks.length - 4} more block(s)`));
  return rows;
}

// ---------------------------------------------------------------- Paillier secret sum

export function encryptVote(value, ownerPaillierN) {
  const m = BigInt(value);
  const r = PAILLIER.encrypt(m, { n: ownerPaillierN });
  return {
    c: big2hex(r.c),
    trace: {
      sections: [
        {
          title: 'Your encrypted contribution',
          rows: [
            row("Poll owner's Paillier n", dec(ownerPaillierN)),
            row('m', dec(m)),
            row('r (random)', dec(r.r)),
            row('c = (1 + m·n) · rⁿ mod n²', dec(r.c)),
          ],
        },
        {
          title: 'What happens next',
          rows: [text('Server', 'multiplies every contribution together: Π cᵢ mod n² = Enc(Σ mᵢ). It never sees any mᵢ. The product stays on the server until the owner closes the poll, so the owner can decrypt only the final sum, never a running one.')],
        },
      ],
    },
  };
}

export function decryptTally(productHex, me) {
  const k = me.keys.paillier;
  const c = hex2big(productHex);
  const r = PAILLIER.decrypt(c, k);
  const rand = PAILLIER.recoverRandomness(c, r.m, k);
  return {
    total: r.m,
    r: rand,
    trace: {
      sections: [
        {
          title: 'Decrypting the homomorphic sum',
          rows: [
            row('C = Π cᵢ mod n² (computed by the server)', dec(c)),
            row('u = C^λ mod n²', dec(r.u)),
            row('L(u) = (u − 1) / n', dec(r.Lu)),
            row('Σ mᵢ = L(u) · μ mod n', dec(r.m)),
          ],
        },
        {
          title: 'Proof for everyone else',
          rows: [
            row('r = (C·(1 − Σ·n) mod n)^(n⁻¹ mod φ(n)) mod n', dec(rand)),
            text('Check', 'Publishing (Σ, r) lets anyone confirm (1 + Σ·n)·rⁿ ≡ C (mod n²) with public values only. The server refuses a total that fails this check.'),
          ],
        },
      ],
    },
  };
}

// Anyone can check a revealed total against the public product, without the private key.
export function verifyTally(productHex, nHex, total, rHex) {
  return PAILLIER.verifyDecryption(hex2big(productHex), BigInt(total), hex2big(rHex), hex2big(nHex));
}
