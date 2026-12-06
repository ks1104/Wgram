// attacks.js — what Eve (the server, or anyone on the wire) can actually do with the traffic.
// Only the weak configurations fall: the Affine cipher (312 keys) and anything on the report's
// toy curve (a group of 524 521 points, so the discrete log takes ~725 baby-step giant-step steps).

import { mod } from './bigint.js';
import { bigIntToBytes } from './encoding.js';
import { CURVES, ecdhShared } from './ecc.js';
import { AFFINE_UNITS, affineDecrypt } from './classical.js';
import { deriveSymmetricKeys, aesOpen, ecegOpen, fmtPoint, dec, hex } from './suite.js';
import { openWithKey } from './protocol.js';

// ---------- Affine brute force with English scoring ----------

const FREQ = [8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025, 2.406,
  6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.36, 0.15, 1.974, 0.074];

const COMMON = new Set(`the be to of and a in that have i it for not on with he as you do at this but his by from they
we say her she or an will my one all would there their what so up out if about who get which go me when make can like
time no just him know take people into year your good some could them see other than then now look only come its over
think also back after use two how our work first well way even new want because any these give day most us is are was
were am has had hello hi hey meet tomorrow tonight today thanks thank please yes ok okay secret message where why here
let lets see soon dear love great nice cool sure fine got did does done see sent send call class lab exam project`.split(/\s+/));

function chiSquared(text) {
  const counts = new Array(26).fill(0);
  let total = 0;
  for (const ch of text.toUpperCase()) {
    const c = ch.charCodeAt(0) - 65;
    if (c >= 0 && c < 26) { counts[c]++; total++; }
  }
  if (!total) return Infinity;
  return counts.reduce((s, o, i) => {
    const e = (FREQ[i] / 100) * total;
    return s + ((o - e) ** 2) / e;
  }, 0);
}

const wordHits = (text) => (text.toLowerCase().match(/[a-z]+/g) || []).filter((w) => COMMON.has(w)).length;

export function affineBruteForce(ciphertext, top = 6) {
  const t0 = performance.now();
  const all = [];
  for (const a of AFFINE_UNITS) {
    for (let b = 0; b < 26; b++) {
      const text = affineDecrypt(ciphertext, { a, b });
      all.push({ a, b, text, words: wordHits(text), chi2: chiSquared(text) });
    }
  }
  all.sort((x, y) => y.words - x.words || x.chi2 - y.chi2);
  return { tried: all.length, ms: performance.now() - t0, best: all.slice(0, top) };
}

// ---------- Baby-step giant-step for small elliptic-curve groups ----------

const key = (P) => (P === null ? 'O' : P.x + ',' + P.y);

export function bsgs(curve, Q, limit = 1n << 40n) {
  if (curve.n > limit) return null;
  const t0 = performance.now();
  const m = BigInt(Math.ceil(Math.sqrt(Number(curve.n))));
  const table = new Map();
  let P = null;
  for (let j = 0n; j < m; j++) {
    if (!table.has(key(P))) table.set(key(P), j);
    P = curve.add(P, curve.G);
  }
  const giant = curve.neg(P); // −m·G
  let gamma = Q;
  for (let i = 0n; i <= m; i++) {
    const j = table.get(key(gamma));
    if (j !== undefined) return { d: mod(i * m + j, curve.n), m, giantSteps: i, ms: performance.now() - t0 };
    gamma = curve.add(gamma, giant);
  }
  return null;
}

// ---------- Attack dispatcher used by the Eve console ----------

const INFEASIBLE = {
  'aes-ecdh': 'The AES key comes from ECDH on secp256k1. Recovering it means solving a 256-bit elliptic-curve discrete log (about 2¹²⁸ group operations), or breaking AES-128 itself.',
  'aes-dh': 'The AES key comes from Diffie–Hellman modulo a 2048-bit safe prime. Eve would need the discrete log of gᵃ, which is far beyond any known algorithm at this size.',
  rsa: "Eve would have to factor the recipient's 1024/2048-bit modulus n. The template's 339-bit modulus could be factored on a laptop; this one cannot.",
  rabin: 'Breaking Rabin is provably as hard as factoring n, and n here is 1024/2048 bits.',
  eceg: 'Eve would need the recipient’s secp256k1 private key: a 256-bit elliptic-curve discrete log.',
  paillier: 'Paillier security rests on factoring n (the composite residuosity problem). Each ciphertext also uses fresh randomness r, so equal messages look different.',
  hill: 'Hill is linear: with three known plaintext/ciphertext blocks Eve could solve K = C·P⁻¹ mod 27 directly. Without a known-plaintext crib there is no automatic attack here.',
};

// users: Map name → { bundle } (parsed bundles). Returns { ok, text?, sections, reason? }.
export function attack(env, users) {
  if (INFEASIBLE[env.alg]) return { ok: false, reason: INFEASIBLE[env.alg] };
  const sender = users.get(env.from);
  const recipient = users.get(env.to);

  if (env.alg === 'affine') {
    const r = affineBruteForce(env.payload.ct);
    const best = r.best[0];
    return {
      ok: true,
      text: best.text,
      sections: [
        {
          title: `Brute force: all ${r.tried} Affine keys in ${r.ms.toFixed(1)} ms`,
          rows: r.best.map((c, i) => [`${i === 0 ? '★ ' : ''}a = ${c.a}, b = ${c.b}  (${c.words} common words, χ² = ${c.chi2.toFixed(1)})`, c.text, 'text']),
        },
      ],
    };
  }

  if (env.alg === 'eceg-toy') {
    if (!recipient) return { ok: false, reason: 'Recipient public key not known yet.' };
    const curve = CURVES.toy;
    const Q = recipient.bundle.eceg.toy;
    const r = bsgs(curve, Q);
    if (!r) return { ok: false, reason: 'Discrete log not found.' };
    const opened = ecegOpen(curve, r.d, env.payload, `Recovered private key d of ${env.to}`);
    return {
      ok: true,
      text: opened.text,
      sections: [bsgsSection(curve, Q, r, `${env.to}'s EC-ElGamal public key`), ...opened.sections],
    };
  }

  if (env.alg === 'aes-ecdh-toy') {
    if (!sender || !recipient) return { ok: false, reason: 'Public keys not known yet.' };
    const curve = CURVES.toy;
    const Qs = sender.bundle.ecdh.toy;
    const r = bsgs(curve, Qs);
    if (!r) return { ok: false, reason: 'Discrete log not found.' };
    const S = ecdhShared(curve, r.d, recipient.bundle.ecdh.toy);
    const keys = deriveSymmetricKeys(bigIntToBytes(S.x, curve.byteLen));
    const opened = aesOpen(env.alg, keys, env.payload);
    return {
      ok: true,
      text: opened.text,
      sections: [
        bsgsSection(curve, Qs, r, `${env.from}'s ECDH public key`),
        {
          title: 'Rebuilding the shared AES key',
          rows: [
            ['S = d·Q (Q = ' + env.to + "'s ECDH public key)", fmtPoint(S), 'mono'],
            ['AES key', hex(keys.enc), 'mono'],
            ['MAC key', hex(keys.mac), 'mono'],
          ],
        },
        ...opened.sections,
      ],
      rounds: opened.rounds,
    };
  }

  return { ok: false, reason: 'No attack implemented for this algorithm.' };
}

function bsgsSection(curve, Q, r, whose) {
  return {
    title: `Baby-step giant-step on ${curve.name}: solved in ${r.ms.toFixed(1)} ms`,
    rows: [
      ['Target: ' + whose, fmtPoint(Q), 'mono'],
      ['Group order n', dec(curve.n), 'mono'],
      ['m = ⌈√n⌉', dec(r.m), 'mono'],
      ['Baby steps: table of j·G for 0 ≤ j < m', `${r.m} points`, 'mono'],
      ['Giant steps: Q − i·(m·G) until it hits the table', `${r.giantSteps + 1n} steps`, 'mono'],
      ['Recovered private key d = i·m + j', dec(r.d), 'mono'],
      ['Check d·G', fmtPoint(curve.mul(r.d, curve.G)), 'mono'],
    ],
  };
}

// ---------- Message format v2 (protocol.js): break the wrap, then open the body ----------
// env = { v: 2, scheme, body, keys }, sender = author's username, users = Map name → peer.
// Returns { ok, body?, sections, rounds?, reason? }.
export function attackEnvelope(env, sender, users) {
  if (!env) return { ok: false, reason: 'The message was deleted.' };
  if (INFEASIBLE[env.scheme]) return { ok: false, reason: INFEASIBLE[env.scheme] };

  if (env.scheme === 'affine') {
    const r = affineBruteForce(env.body.ct);
    const best = r.best[0];
    return {
      ok: true,
      body: { t: 'text', text: best.text },
      sections: [{
        title: `Brute force: all ${r.tried} Affine keys in ${r.ms.toFixed(1)} ms`,
        rows: r.best.map((c, i) => [`${i === 0 ? '★ ' : ''}a = ${c.a}, b = ${c.b}  (${c.words} common words, χ² = ${c.chi2.toFixed(1)})`, c.text, 'text']),
      }],
    };
  }

  const holders = Object.keys(env.keys || {});
  const target = holders.find((n) => n !== sender) || holders[0];
  if (!target) return { ok: false, reason: 'No wrapped keys in this message.' };

  if (env.scheme === 'aes-ecdh-toy') {
    const from = users.get(sender);
    const to = users.get(target);
    if (!from || !to) return { ok: false, reason: 'Public keys not known yet.' };
    const curve = CURVES.toy;
    const Qs = from.bundle.ecdh.toy;
    const r = bsgs(curve, Qs);
    if (!r) return { ok: false, reason: 'Discrete log not found.' };
    const S = ecdhShared(curve, r.d, to.bundle.ecdh.toy);
    const kek = deriveSymmetricKeys(bigIntToBytes(S.x, curve.byteLen));
    const Khex = aesOpen('aes-ecdh-toy', kek, env.keys[target]).text;
    const opened = openWithKey(env, Khex);
    return {
      ok: true,
      body: opened.body,
      sections: [
        bsgsSection(curve, Qs, r, `${sender}'s ECDH public key`),
        {
          title: `Unwrapping ${target}'s copy of the message key`,
          rows: [
            [`S = d·Q (Q = ${target}'s ECDH public key)`, fmtPoint(S), 'mono'],
            ['Key-wrapping AES key', hex(kek.enc), 'mono'],
            ['Recovered message key K', Khex, 'mono'],
          ],
        },
        ...opened.sections,
      ],
      rounds: opened.rounds,
    };
  }

  if (env.scheme === 'eceg-toy') {
    const victim = users.get(target);
    if (!victim) return { ok: false, reason: 'Public key not known yet.' };
    const curve = CURVES.toy;
    const Q = victim.bundle.eceg.toy;
    const r = bsgs(curve, Q);
    if (!r) return { ok: false, reason: 'Discrete log not found.' };
    const u = ecegOpen(curve, r.d, env.keys[target], `Recovered private key d of ${target}`);
    const opened = openWithKey(env, u.text);
    return {
      ok: true,
      body: opened.body,
      sections: [bsgsSection(curve, Q, r, `${target}'s EC-ElGamal public key`), ...u.sections.filter((s) => s.title !== 'Result'), ...opened.sections],
      rounds: opened.rounds,
    };
  }

  return { ok: false, reason: 'No attack implemented for this scheme.' };
}
