// protocol.js — how the messenger uses the algorithms (message format v2).
//
// Every message is encrypted once with a fresh random 128-bit key K (AES-128-CBC + HMAC-SHA256),
// and K is then "wrapped" separately for every member of the chat, the sender included, with the
// chat's chosen scheme:
//
//     envelope = { v: 2, scheme, body: AES_K(message), keys: { alice: wrap(K), bob: wrap(K), … } }
//
// This is the same shape WhatsApp and Signal use for groups (client-side fan-out). It means:
//   • groups work with every scheme: RSA, Rabin, EC-ElGamal and Paillier wrap K to each member's
//     public key; the DH/ECDH schemes wrap it under a key agreed between sender and member;
//   • the sender can read their own messages later, from any browser, because K is also wrapped
//     for them;
//   • someone added to a group later cannot read older messages: no copy of K was made for them.
// The classical ciphers (Affine, Hill) are kept as demo modes for one-to-one chats: they encrypt
// the text itself with a key taken from the ECDH secret, exactly as before.

import { utf8Encode, utf8Decode, bytesToHex, hexToBytes, concatBytes, equalBytes } from './encoding.js';
import { randomBytes } from './bigint.js';
import { hmacSha256, kdf, pbkdf2Sha256 } from './sha256.js';
import { cbcEncryptFast, cbcDecryptFast } from './aes.js';
import * as Suite from './suite.js';

const hex = bytesToHex;

export const SCHEMES = [
  {
    id: 'aes-ecdh', label: 'ECDH + AES-128', group: 'Recommended', strength: 'strong',
    long: 'Elliptic-curve Diffie–Hellman on secp256k1, then AES-128-CBC with HMAC-SHA256',
    how: 'The message key K is encrypted for each member with an AES key derived from the ECDH shared point between the sender and that member.',
  },
  {
    id: 'aes-dh', label: 'DH-2048 + AES-128', group: 'Recommended', strength: 'strong',
    long: 'Diffie–Hellman over the RFC 3526 2048-bit group, then AES-128-CBC with HMAC-SHA256',
    how: 'K is encrypted for each member with an AES key derived from g^(ab) mod p, agreed between the sender and that member.',
  },
  {
    id: 'rsa', label: 'RSA + AES-128', group: 'Public-key wrap', strength: 'strong',
    long: "RSA (PKCS#1 v1.5 padding) wraps the AES message key to each member's public key",
    how: "K is padded and raised to e mod n with each member's RSA key; only their d (via the CRT) recovers it.",
  },
  {
    id: 'rabin', label: 'Rabin + AES-128', group: 'Public-key wrap', strength: 'strong',
    long: "Rabin (c = m² mod n) wraps the AES message key to each member's public key",
    how: 'Each member finds the four square roots of their copy with the CRT and keeps the one carrying the tag.',
  },
  {
    id: 'eceg', label: 'EC-ElGamal + AES-128', group: 'Public-key wrap', strength: 'strong',
    long: 'EC-ElGamal on secp256k1 wraps the AES message key as curve points',
    how: "K is mapped to curve points (Koblitz encoding) and sent as (k·G, M + k·P) for each member's key P.",
  },
  {
    id: 'paillier', label: 'Paillier + AES-128', group: 'Public-key wrap', strength: 'strong',
    long: "Paillier wraps the AES message key to each member's public key",
    how: 'K is encrypted as c = (1 + K·n)·rⁿ mod n² for each member. Slower to decrypt than the others.',
  },
  {
    id: 'aes-ecdh-toy', label: 'Report-curve ECDH (weak)', group: 'Weak, for demonstration', strength: 'weak',
    long: 'ECDH on y² = x³ + 5x + 87 mod 524287 (from ECDH.c), then AES-128',
    how: 'Same as ECDH + AES, but the curve has only 524 521 points. The server (Eve) solves the discrete log and reads everything.',
  },
  {
    id: 'eceg-toy', label: 'Report-curve EC-ElGamal (weak)', group: 'Weak, for demonstration', strength: 'weak',
    long: "EC-ElGamal on elgamal.c's curve wraps the AES message key",
    how: "K is wrapped with EC-ElGamal on the 524 521-point curve. Eve recovers a member's private key in milliseconds.",
  },
  {
    id: 'affine', label: 'Affine cipher (classical)', group: 'Classical, one-to-one only', strength: 'classical', direct: true, textOnly: true,
    long: '(a·x + b) mod 26 on letters, key from the ECDH secret',
    how: 'Only 312 possible keys: Eve tries them all. Text only; photos, files and replies are disabled.',
  },
  {
    id: 'hill', label: 'Hill cipher (classical)', group: 'Classical, one-to-one only', strength: 'classical', direct: true, textOnly: true,
    long: '3×3 key matrix mod 27 on A–Z and space, key from the ECDH secret',
    how: 'Only capital letters and spaces survive. Text only; photos, files and replies are disabled.',
  },
];

export const schemeById = (id) => SCHEMES.find((s) => s.id === id);
export const DEFAULT_SCHEME = 'aes-ecdh';

// ---------------------------------------------------------------- peers

const peerCache = new Map();
// user = { username, fingerprint, bundle } as the server lists it.
export function peerOf(user) {
  const key = `${user.username}|${user.fingerprint}`;
  if (!peerCache.has(key)) {
    peerCache.set(key, { name: user.username, fingerprint: user.fingerprint, bundle: Suite.parseBundle(user.bundle) });
  }
  return peerCache.get(key);
}

// ---------------------------------------------------------------- message keys

const msgKeys = (K) => ({ enc: kdf('EE/msg-enc', K).slice(0, 16), mac: kdf('EE/msg-mac', K) });
const bodyLabel = (scheme) => `EE/msg/${scheme}`;
const prefix = (p, sections) => sections.map((s) => ({ ...s, title: `${p} ${s.title}` }));
const row = (label, value, type = 'mono') => [label, value, type];

// body = { t: 'text', text, reply? } | { t: 'image' | 'file', … } | { t: 'poll', question }
// members = peers of everyone in the chat, including me.
export async function seal(scheme, body, me, members) {
  const info = schemeById(scheme);
  if (!info) throw new Error('unknown scheme ' + scheme);
  if (info.textOnly) {
    if (body.t !== 'text') throw new Error(`${info.label} can only carry text`);
    const other = members.find((m) => m.name !== me.name);
    if (!other || members.length !== 2) throw new Error(`${info.label} works in one-to-one chats only`);
    const r = await Suite.encryptMessage(scheme, body.text, me, other);
    return { envelope: { v: 2, scheme, body: r.payload }, trace: { sections: r.trace.sections } };
  }
  const K = randomBytes(16);
  const keys = msgKeys(K);
  const sealed = Suite.aesSeal(bodyLabel(scheme), keys, utf8Encode(JSON.stringify(body)));
  const wrapped = {};
  const wrapTraces = [];
  for (const m of members) {
    const w = await Suite.encryptMessage(scheme, hex(K), me, m);
    wrapped[m.name] = w.payload;
    wrapTraces.push({ name: m.name, sections: w.trace.sections, bytes: JSON.stringify(w.payload).length });
  }
  const shown = wrapTraces.find((w) => w.name !== me.name) || wrapTraces[0];
  const sections = [
    {
      title: '① Fresh message key',
      rows: [
        row('K (16 random bytes, new for every message)', hex(K)),
        row('AES key = SHA-256("EE/msg-enc" ‖ 0 ‖ K)[0..16]', hex(keys.enc)),
        row('MAC key = SHA-256("EE/msg-mac" ‖ 0 ‖ K)', hex(keys.mac)),
      ],
    },
    ...prefix('② Message:', sealed.sections),
    ...prefix(`③ K wrapped for ${shown.name}:`, shown.sections),
    {
      title: '④ One copy of K per member',
      rows: wrapTraces.map((w) => row(w.name === me.name ? `${w.name} (you, so you can reread it)` : w.name, `${w.bytes} bytes of ${info.label} ciphertext`, 'text')),
    },
  ];
  return { envelope: { v: 2, scheme, body: sealed.payload, keys: wrapped }, trace: { sections, rounds: sealed.rounds } };
}

export class NoKeyError extends Error {}

// sender = peer of the message's author; other = for classical chats, the other member.
export async function open(env, me, sender, other) {
  if (!env || env.v !== 2) throw new Error('unsupported message format');
  const info = schemeById(env.scheme);
  if (!info) throw new Error('unknown scheme ' + env.scheme);
  if (info.textOnly) {
    const peer = sender.name === me.name ? other : sender;
    if (!peer) throw new Error('missing chat partner');
    const r = await Suite.decryptMessage({ alg: env.scheme, payload: env.body }, me, peer);
    return { body: { t: 'text', text: r.text }, trace: { sections: r.trace.sections } };
  }
  const w = env.keys?.[me.name];
  if (!w) throw new NoKeyError('This message was not encrypted for you (you joined after it was sent).');
  const u = await Suite.decryptMessage({ alg: env.scheme, payload: w }, me, sender);
  if (!/^[0-9a-f]{32}$/.test(u.text)) throw new Error('unwrapped key has the wrong format');
  const K = hexToBytes(u.text);
  const keys = msgKeys(K);
  const o = Suite.aesOpen(bodyLabel(env.scheme), keys, env.body);
  const body = JSON.parse(o.text);
  const sections = [
    ...prefix('① Your copy of K:', u.trace.sections.filter((s) => s.title !== 'Result')),
    {
      title: '② Message keys from K',
      rows: [row('K', hex(K)), row('AES key', hex(keys.enc)), row('MAC key', hex(keys.mac))],
    },
    ...prefix('③ Message:', o.sections.filter((s) => s.title !== 'Result')),
  ];
  return { body, trace: { sections, rounds: o.rounds } };
}

// ---------------------------------------------------------------- attachments

// Photos and files: encrypted with their own random key (fast AES path), uploaded as opaque bytes.
// The key, IV and tag travel inside the (encrypted) message, never to the server in the clear.
export function sealFile(bytes) {
  const K = randomBytes(16);
  const keys = msgKeys(K);
  const iv = randomBytes(16);
  const ct = cbcEncryptFast(keys.enc, bytes, iv);
  const tag = hmacSha256(keys.mac, concatBytes(utf8Encode('EE/file'), iv, ct)).slice(0, 16);
  return { ct, meta: { key: hex(K), iv: hex(iv), tag: hex(tag) } };
}

export function openFile(ct, meta) {
  const keys = msgKeys(hexToBytes(meta.key));
  const iv = hexToBytes(meta.iv);
  const tag = hmacSha256(keys.mac, concatBytes(utf8Encode('EE/file'), iv, ct)).slice(0, 16);
  if (!equalBytes(tag, hexToBytes(meta.tag))) throw new Error('attachment failed its integrity check');
  return cbcDecryptFast(keys.enc, ct, iv);
}

// ---------------------------------------------------------------- account vault

// The password never leaves the browser. PBKDF2 turns it into a master key, which splits into
//   • authKey: sent to the server to log in (the server stores only a salted hash of it), and
//   • vault keys: encrypt the private keys before they are uploaded, so the server stores a blob
//     it cannot open, and the user can sign in from any browser.
export const KDF_ITERATIONS = 300000;

export function accountKeys(password, salt, iterations = KDF_ITERATIONS) {
  const master = pbkdf2Sha256(utf8Encode(password.normalize('NFKC')), salt, iterations, 32);
  return {
    authKey: hex(kdf('EE/auth', master)),
    vault: { enc: kdf('EE/vault-enc', master).slice(0, 16), mac: kdf('EE/vault-mac', master) },
  };
}

export function sealVault(identity, keys) {
  const iv = randomBytes(16);
  const ct = cbcEncryptFast(keys.vault.enc, utf8Encode(Suite.serializeIdentity(identity)), iv);
  const tag = hmacSha256(keys.vault.mac, concatBytes(utf8Encode('EE/vault'), iv, ct)).slice(0, 16);
  return { iv: hex(iv), ct: hex(ct), tag: hex(tag) };
}

export function openVault(vault, keys) {
  const iv = hexToBytes(vault.iv);
  const ct = hexToBytes(vault.ct);
  const tag = hmacSha256(keys.vault.mac, concatBytes(utf8Encode('EE/vault'), iv, ct)).slice(0, 16);
  if (!equalBytes(tag, hexToBytes(vault.tag))) throw new Error('wrong password');
  return Suite.deserializeIdentity(utf8Decode(cbcDecryptFast(keys.vault.enc, ct, iv)));
}

// Opens a body once K is known by other means. Used by the Eve console after it breaks a weak scheme.
export function openWithKey(env, Khex) {
  const K = hexToBytes(Khex);
  const keys = msgKeys(K);
  const o = Suite.aesOpen(bodyLabel(env.scheme), keys, env.body);
  return {
    body: JSON.parse(o.text),
    sections: [{ title: 'Message keys from K', rows: [row('K', Khex), row('AES key', hex(keys.enc)), row('MAC key', hex(keys.mac))] },
      ...o.sections.filter((s) => s.title !== 'Result')],
    rounds: o.rounds,
  };
}
