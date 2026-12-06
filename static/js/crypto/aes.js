// aes.js — AES-128, ported from the team's AES_128bit_encryption.ipynb (report chapter 6).
//
// One deliberate change from the notebook: the notebook loads the 16 input bytes into the
// State row by row (row i = bytes 4i..4i+3), so its ShiftRows and MixColumns act on the
// transpose of the FIPS-197 State. Decryption still inverts encryption, but ciphertexts do not
// match the standard test vectors (key 2b7e1516…, plaintext 3243f6a8… gives b822fe47… instead
// of 3925841d…). Here the State is column-major as FIPS-197 §3.4 specifies: s[r][c] = in[r + 4c],
// and the output matches the standard (verified in tests/crypto.test.mjs).
//
// The notebook encrypted each 16-byte block independently (ECB), which leaks repeated blocks;
// the messenger uses CBC with a random IV plus an HMAC tag (see suite.js).

export const SBOX = [
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
  0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
  0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
  0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
  0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
  0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
  0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
  0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
  0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
  0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

export const INV_SBOX = [
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
  0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
  0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
  0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
  0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
  0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
  0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
  0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
  0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
  0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
  0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
  0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
  0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
  0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
  0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

export const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

// GF(2⁸) multiplication modulo x⁸ + x⁴ + x³ + x + 1 (report §2.1, Galois_multiplication in the notebook).
export function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

// Key expansion to 44 words → 11 round keys (RotWord, SubWord, Rcon), as in key_expansion().
export function expandKey(key) {
  if (key.length !== 16) throw new RangeError('AES-128 needs a 16-byte key');
  const w = [];
  for (let i = 0; i < 4; i++) w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
  for (let i = 4; i < 44; i++) {
    let t = w[i - 1].slice();
    if (i % 4 === 0) {
      t = [t[1], t[2], t[3], t[0]].map((x) => SBOX[x]);
      t[0] ^= RCON[i / 4 - 1];
    }
    w.push(t.map((x, j) => x ^ w[i - 4][j]));
  }
  const roundKeys = [];
  for (let r = 0; r < 11; r++) {
    const rk = new Uint8Array(16);
    for (let c = 0; c < 4; c++) for (let j = 0; j < 4; j++) rk[4 * c + j] = w[4 * r + c][j];
    roundKeys.push(rk);
  }
  return roundKeys;
}

const addRoundKey = (s, k) => s.map((x, i) => x ^ k[i]);
const subBytes = (s) => s.map((x) => SBOX[x]);
const invSubBytes = (s) => s.map((x) => INV_SBOX[x]);

// Row r of the State is rotated left by r positions.
function shiftRows(s) {
  const t = new Uint8Array(16);
  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
  return t;
}

function invShiftRows(s) {
  const t = new Uint8Array(16);
  for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) t[r + 4 * ((c + r) % 4)] = s[r + 4 * c];
  return t;
}

// Each column (4 consecutive bytes) is multiplied by [2 3 1 1; 1 2 3 1; 1 1 2 3; 3 1 1 2].
function mixColumns(s) {
  const t = new Uint8Array(16);
  for (let c = 0; c < 4; c++) {
    const [a0, a1, a2, a3] = s.subarray(4 * c, 4 * c + 4);
    t[4 * c] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
    t[4 * c + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
    t[4 * c + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
    t[4 * c + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
  }
  return t;
}

function invMixColumns(s) {
  const t = new Uint8Array(16);
  for (let c = 0; c < 4; c++) {
    const [a0, a1, a2, a3] = s.subarray(4 * c, 4 * c + 4);
    t[4 * c] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
    t[4 * c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
    t[4 * c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
    t[4 * c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
  }
  return t;
}

// `trace`, when given, receives {round, step, state} after every transformation (for the round viewer).
export function encryptBlock(block, roundKeys, trace) {
  const log = (round, step, state) => trace?.push({ round, step, state: Uint8Array.from(state) });
  log(0, 'Input', block);
  let s = addRoundKey(block, roundKeys[0]);
  log(0, 'AddRoundKey', s);
  for (let r = 1; r <= 9; r++) {
    s = subBytes(s); log(r, 'SubBytes', s);
    s = shiftRows(s); log(r, 'ShiftRows', s);
    s = mixColumns(s); log(r, 'MixColumns', s);
    s = addRoundKey(s, roundKeys[r]); log(r, 'AddRoundKey', s);
  }
  s = subBytes(s); log(10, 'SubBytes', s);
  s = shiftRows(s); log(10, 'ShiftRows', s);
  s = addRoundKey(s, roundKeys[10]); log(10, 'AddRoundKey', s);
  return s;
}

// Same order of inverse steps as Decryption() in the notebook.
export function decryptBlock(block, roundKeys, trace) {
  const log = (round, step, state) => trace?.push({ round, step, state: Uint8Array.from(state) });
  log(10, 'Input', block);
  let s = addRoundKey(block, roundKeys[10]); log(10, 'AddRoundKey', s);
  s = invShiftRows(s); log(10, 'InvShiftRows', s);
  s = invSubBytes(s); log(10, 'InvSubBytes', s);
  for (let r = 9; r >= 1; r--) {
    s = addRoundKey(s, roundKeys[r]); log(r, 'AddRoundKey', s);
    s = invMixColumns(s); log(r, 'InvMixColumns', s);
    s = invShiftRows(s); log(r, 'InvShiftRows', s);
    s = invSubBytes(s); log(r, 'InvSubBytes', s);
  }
  s = addRoundKey(s, roundKeys[0]); log(0, 'AddRoundKey', s);
  return s;
}

// PKCS#7 padding — pad()/unpad() from the notebook, with validation on removal.
export function pkcs7Pad(bytes) {
  const padLen = 16 - (bytes.length % 16);
  const out = new Uint8Array(bytes.length + padLen);
  out.set(bytes);
  out.fill(padLen, bytes.length);
  return out;
}

export function pkcs7Unpad(bytes) {
  if (bytes.length === 0 || bytes.length % 16) throw new Error('bad padding');
  const padLen = bytes[bytes.length - 1];
  if (padLen < 1 || padLen > 16) throw new Error('bad padding');
  for (let i = bytes.length - padLen; i < bytes.length; i++) if (bytes[i] !== padLen) throw new Error('bad padding');
  return bytes.slice(0, bytes.length - padLen);
}

// CBC: Cᵢ = AES_K(Pᵢ ⊕ Cᵢ₋₁), C₀ = IV. Returns the ciphertext plus per-block details for the inspector
// and the round-by-round states of the first block.
export function cbcEncrypt(key, plaintext, iv) {
  const rk = expandKey(key);
  const padded = pkcs7Pad(plaintext);
  const out = new Uint8Array(padded.length);
  const blocks = [];
  const rounds = [];
  let prev = iv;
  for (let off = 0; off < padded.length; off += 16) {
    const p = padded.subarray(off, off + 16);
    const x = p.map((b, i) => b ^ prev[i]);
    const c = encryptBlock(x, rk, off === 0 ? rounds : undefined);
    out.set(c, off);
    blocks.push({ p: Uint8Array.from(p), x, c });
    prev = c;
  }
  return { ciphertext: out, padLen: padded.length - plaintext.length, blocks, rounds, roundKeys: rk };
}

export function cbcDecrypt(key, ciphertext, iv) {
  if (ciphertext.length === 0 || ciphertext.length % 16) throw new Error('ciphertext is not a whole number of blocks');
  const rk = expandKey(key);
  const out = new Uint8Array(ciphertext.length);
  const blocks = [];
  const rounds = [];
  let prev = iv;
  for (let off = 0; off < ciphertext.length; off += 16) {
    const c = ciphertext.subarray(off, off + 16);
    const x = decryptBlock(c, rk, off === 0 ? rounds : undefined);
    const p = x.map((b, i) => b ^ prev[i]);
    out.set(p, off);
    blocks.push({ c: Uint8Array.from(c), x, p });
    prev = c;
  }
  const plaintext = pkcs7Unpad(out);
  return { plaintext, padLen: out.length - plaintext.length, blocks, rounds, roundKeys: rk };
}

// ---------- Fast path for bulk data (photos, files) ----------
// The functions above keep every intermediate State for the round viewer, which costs ~37 µs per
// block. Attachments use this version instead: the same cipher (same S-box, key schedule and
// column-major State) with precomputed GF(2⁸) multiplication tables and no per-step allocations.
// tests/crypto.test.mjs checks that it produces exactly the same bytes as cbcEncrypt().

const MUL = (k) => Uint8Array.from({ length: 256 }, (_, x) => gmul(x, k));
const M2 = MUL(2), M3 = MUL(3), M9 = MUL(9), M11 = MUL(11), M13 = MUL(13), M14 = MUL(14);
const SB = Uint8Array.from(SBOX);
const ISB = Uint8Array.from(INV_SBOX);
// SHIFT[i]: index in the old State that ShiftRows moves to position i (i = r + 4c ← r + 4((c + r) mod 4)).
const SHIFT = Uint8Array.from({ length: 16 }, (_, i) => (i & 3) + 4 * (((i >> 2) + (i & 3)) & 3));
const ISHIFT = Uint8Array.from({ length: 16 }, (_, i) => (i & 3) + 4 * (((i >> 2) - (i & 3) + 4) & 3));

function flatKey(key) {
  const rk = expandKey(key);
  const flat = new Uint8Array(176);
  rk.forEach((k, r) => flat.set(k, 16 * r));
  return flat;
}

function encFast(s, t, rk) {
  for (let i = 0; i < 16; i++) s[i] ^= rk[i];
  for (let r = 1; r <= 10; r++) {
    for (let i = 0; i < 16; i++) t[i] = SB[s[SHIFT[i]]];
    if (r < 10) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = t[c], a1 = t[c + 1], a2 = t[c + 2], a3 = t[c + 3];
        s[c] = M2[a0] ^ M3[a1] ^ a2 ^ a3;
        s[c + 1] = a0 ^ M2[a1] ^ M3[a2] ^ a3;
        s[c + 2] = a0 ^ a1 ^ M2[a2] ^ M3[a3];
        s[c + 3] = M3[a0] ^ a1 ^ a2 ^ M2[a3];
      }
    } else s.set(t);
    const o = 16 * r;
    for (let i = 0; i < 16; i++) s[i] ^= rk[o + i];
  }
}

function decFast(s, t, rk) {
  for (let i = 0; i < 16; i++) s[i] ^= rk[160 + i];
  for (let r = 9; r >= 0; r--) {
    for (let i = 0; i < 16; i++) t[i] = ISB[s[ISHIFT[i]]];
    const o = 16 * r;
    for (let i = 0; i < 16; i++) t[i] ^= rk[o + i];
    if (r > 0) {
      for (let c = 0; c < 16; c += 4) {
        const a0 = t[c], a1 = t[c + 1], a2 = t[c + 2], a3 = t[c + 3];
        s[c] = M14[a0] ^ M11[a1] ^ M13[a2] ^ M9[a3];
        s[c + 1] = M9[a0] ^ M14[a1] ^ M11[a2] ^ M13[a3];
        s[c + 2] = M13[a0] ^ M9[a1] ^ M14[a2] ^ M11[a3];
        s[c + 3] = M11[a0] ^ M13[a1] ^ M9[a2] ^ M14[a3];
      }
    } else s.set(t);
  }
}

export function cbcEncryptFast(key, plaintext, iv) {
  const rk = flatKey(key);
  const padded = pkcs7Pad(plaintext);
  const s = new Uint8Array(16);
  const t = new Uint8Array(16);
  let prev = iv;
  for (let off = 0; off < padded.length; off += 16) {
    for (let i = 0; i < 16; i++) s[i] = padded[off + i] ^ prev[i];
    encFast(s, t, rk);
    padded.set(s, off);
    prev = padded.subarray(off, off + 16);
  }
  return padded;
}

export function cbcDecryptFast(key, ciphertext, iv) {
  if (ciphertext.length === 0 || ciphertext.length % 16) throw new Error('ciphertext is not a whole number of blocks');
  const rk = flatKey(key);
  const out = new Uint8Array(ciphertext.length);
  const s = new Uint8Array(16);
  const t = new Uint8Array(16);
  let prev = iv;
  for (let off = 0; off < ciphertext.length; off += 16) {
    s.set(ciphertext.subarray(off, off + 16));
    decFast(s, t, rk);
    for (let i = 0; i < 16; i++) out[off + i] = s[i] ^ prev[i];
    prev = ciphertext.subarray(off, off + 16);
  }
  return pkcs7Unpad(out);
}
