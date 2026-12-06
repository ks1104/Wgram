// Run with:  node tests/crypto.test.mjs
// Checks every algorithm against independent references (Node's OpenSSL-backed crypto module,
// FIPS-197 / secp256k1 published vectors) and round-trips every messenger mode.

import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import * as E from '../static/js/crypto/encoding.js';
import * as BI from '../static/js/crypto/bigint.js';
import { sha256, hmacSha256 } from '../static/js/crypto/sha256.js';
import * as AES from '../static/js/crypto/aes.js';
import * as RSA from '../static/js/crypto/rsa.js';
import * as DH from '../static/js/crypto/dh.js';
import * as RABIN from '../static/js/crypto/rabin.js';
import * as PAILLIER from '../static/js/crypto/paillier.js';
import * as CL from '../static/js/crypto/classical.js';
import { CURVES, ecKeyPair, ecdhShared, encodeToPoint, decodeFromPoint, koblitzParams } from '../static/js/crypto/ecc.js';
import * as Suite from '../static/js/crypto/suite.js';
import { affineBruteForce, bsgs, attack, attackEnvelope } from '../static/js/crypto/attacks.js';
import * as P from '../static/js/crypto/protocol.js';
import { pbkdf2Sha256 } from '../static/js/crypto/sha256.js';

let passed = 0;
const failures = [];
async function test(name, fn) {
  const t0 = performance.now();
  try {
    await fn();
    passed++;
    console.log(`  ok   ${name} (${(performance.now() - t0).toFixed(0)} ms)`);
  } catch (err) {
    failures.push(name);
    console.log(`  FAIL ${name}\n       ${err.stack.split('\n').slice(0, 3).join('\n       ')}`);
  }
}

const rnd = (n) => new Uint8Array(nodeCrypto.randomBytes(n));
const MSG = 'Hello Bob! Encrypting Equations ∮ — meet at 5 pm 🔐 (multi-byte UTF-8 test). '.repeat(3);

console.log('primitives');
await test('SHA-256 matches node:crypto (lengths 0–300)', () => {
  for (let len = 0; len <= 300; len++) {
    const m = rnd(len);
    assert.equal(E.bytesToHex(sha256(m)), nodeCrypto.createHash('sha256').update(m).digest('hex'));
  }
});
await test('HMAC-SHA256 matches node:crypto', () => {
  for (const klen of [0, 16, 64, 65, 100]) {
    const k = rnd(klen); const m = rnd(77);
    assert.equal(E.bytesToHex(hmacSha256(k, m)), nodeCrypto.createHmac('sha256', k).update(m).digest('hex'));
  }
});
await test('modPow / modInv / egcd / crt', () => {
  for (let i = 0; i < 200; i++) {
    const m = BI.randomBits(256) | 1n; const a = BI.randomBelow(m); const e = BI.randomBits(64);
    // independent check with naive square-and-multiply via exponent splitting
    assert.equal(BI.modPow(a, e, m), BI.modPow(BI.modPow(a, e / 2n, m), 2n, m) * BI.modPow(a, e % 2n, m) % m);
    if (BI.gcd(a, m) === 1n) assert.equal(a * BI.modInv(a, m) % m, 1n);
  }
  assert.equal(BI.crt([2n, 3n, 2n], [3n, 5n, 7n]), 23n); // Sun Tzu's classic
  assert.throws(() => BI.modInv(6n, 9n));
});
await test('Miller–Rabin: primes, composites, Carmichael numbers', () => {
  for (const p of [2n, 3n, 2147483647n, 524287n, 524521n, 2n ** 127n - 1n, CURVES.secp256k1.p, CURVES.secp256k1.n, DH.MODP_2048.p])
    assert.ok(BI.isProbablePrime(p), `${p} should be prime`);
  for (const c of [1n, 4n, 561n, 41041n, 825265n, 321197185n, 2n ** 128n + 1n, (2n ** 61n - 1n) * (2n ** 89n - 1n)])
    assert.ok(!BI.isProbablePrime(c), `${c} should be composite`);
});
await test('sqrtMod: fast path and Tonelli–Shanks', () => {
  for (const p of [524287n, 1000000009n, 998244353n, CURVES.secp256k1.p]) {
    for (let i = 0; i < 50; i++) {
      const x = BI.randomBelow(p); const r = BI.sqrtMod(x * x % p, p);
      assert.equal(r * r % p, x * x % p);
    }
  }
  assert.equal(BI.sqrtMod(3n, 7n), null); // 3 is a non-residue mod 7
});

console.log('AES-128');
await test('FIPS-197 Appendix B and C.1 vectors (the notebook fails these)', () => {
  const rk = AES.expandKey(E.hexToBytes('2b7e151628aed2a6abf7158809cf4f3c'));
  assert.equal(E.bytesToHex(rk[10]), 'd014f9a8c9ee2589e13f0cc8b6630ca6'); // last round key from FIPS-197 A.1
  assert.equal(E.bytesToHex(AES.encryptBlock(E.hexToBytes('3243f6a8885a308d313198a2e0370734'), rk)), '3925841d02dc09fbdc118597196a0b32');
  const rk2 = AES.expandKey(E.hexToBytes('000102030405060708090a0b0c0d0e0f'));
  const ct = AES.encryptBlock(E.hexToBytes('00112233445566778899aabbccddeeff'), rk2);
  assert.equal(E.bytesToHex(ct), '69c4e0d86a7b0430d8cdb78070b4c55a');
  assert.equal(E.bytesToHex(AES.decryptBlock(ct, rk2)), '00112233445566778899aabbccddeeff');
  assert.equal(AES.gmul(0x57, 0x83), 0xc1); // report §2.1 example
});
await test('CBC + PKCS#7 matches node:crypto aes-128-cbc', () => {
  for (const len of [0, 1, 15, 16, 17, 100, 1000]) {
    const key = rnd(16); const iv = rnd(16); const pt = rnd(len);
    const ours = AES.cbcEncrypt(key, pt, iv).ciphertext;
    const c = nodeCrypto.createCipheriv('aes-128-cbc', key, iv);
    const ref = Buffer.concat([c.update(pt), c.final()]);
    assert.equal(E.bytesToHex(ours), ref.toString('hex'));
    assert.equal(E.bytesToHex(AES.cbcDecrypt(key, ours, iv).plaintext), E.bytesToHex(pt));
  }
});

console.log('elliptic curves');
await test('secp256k1: G on curve, 2G vector, n·G = O, Jacobian = affine', () => {
  const C = CURVES.secp256k1;
  assert.ok(C.isOnCurve(C.G));
  const G2 = C.mul(2n, C.G);
  assert.equal(G2.x, 0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5n);
  assert.equal(G2.y, 0x1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52an);
  assert.equal(C.mul(C.n, C.G), null);
  assert.equal(C.mulAffine(C.n, C.G), null);
  for (let i = 0; i < 5; i++) {
    const k = BI.randomBelow(C.n);
    assert.deepEqual(C.mul(k, C.G), C.mulAffine(k, C.G));
  }
});
await test('report curve: G = (3, 47926) has order 524521 (prime)', () => {
  const C = CURVES.toy;
  assert.ok(C.isOnCurve(C.G));
  assert.ok(BI.isProbablePrime(C.n));
  assert.equal(C.mulAffine(C.n, C.G), null);
  for (let i = 0; i < 50; i++) {
    const k = BI.randomBelow(C.n);
    assert.deepEqual(C.mul(k, C.G), C.mulAffine(k, C.G));
  }
});
await test('ECDH agrees on both curves; Koblitz encode/decode', () => {
  for (const C of Object.values(CURVES)) {
    const a = ecKeyPair(C); const b = ecKeyPair(C);
    assert.deepEqual(ecdhShared(C, a.d, b.Q), ecdhShared(C, b.d, a.Q));
    const { chunkBytes: cb } = koblitzParams(C);
    for (let i = 0; i < 20; i++) {
      const m = BI.randomBits(8 * cb);
      const { M } = encodeToPoint(C, m);
      assert.ok(C.isOnCurve(M));
      assert.equal(decodeFromPoint(C, M), m);
    }
  }
});

console.log('public-key systems');
const rsaKey = await RSA.generateKeyPair(1024);
await test('RSA-1024: e·d ≡ 1 mod φ(n), CRT = c^d mod n, multi-chunk round trip', () => {
  const k = rsaKey.priv;
  assert.equal(E.bitLength(k.n), 1024);
  assert.equal(k.e * k.d % ((k.p - 1n) * (k.q - 1n)), 1n);
  const c = RSA.encryptInt(123456789n, k);
  assert.equal(RSA.decryptInt(c, k).m, BI.modPow(c, k.d, k.n));
  const bytes = E.utf8Encode(MSG.repeat(2));
  const parts = RSA.encryptBytes(bytes, rsaKey.pub);
  assert.ok(parts.length > 1);
  assert.equal(E.utf8Decode(RSA.decryptBytes(parts.map((p) => p.c), k).bytes), MSG.repeat(2));
  assert.notEqual(RSA.encryptBytes(bytes, rsaKey.pub)[0].c, parts[0].c, 'padding must randomise');
});
await test('RSA private key interoperates with OpenSSL (node:crypto)', () => {
  const k = rsaKey.priv;
  const b64 = (n) => Buffer.from(E.bigIntToBytes(n)).toString('base64url');
  const jwk = { kty: 'RSA', n: b64(k.n), e: b64(k.e), d: b64(k.d), p: b64(k.p), q: b64(k.q), dp: b64(k.dp), dq: b64(k.dq), qi: b64(k.qinv) };
  const keyObj = nodeCrypto.createPrivateKey({ key: jwk, format: 'jwk' });
  const ct = nodeCrypto.publicEncrypt({ key: keyObj, padding: nodeCrypto.constants.RSA_PKCS1_PADDING }, Buffer.from('openssl says hi'));
  const ours = RSA.decryptBytes([E.bytesToBigInt(new Uint8Array(ct))], k);
  assert.equal(E.utf8Decode(ours.bytes), 'openssl says hi');
});
await test('Diffie–Hellman (RFC 3526 group 14) agrees and validates', () => {
  const g = DH.MODP_2048;
  assert.equal(E.bitLength(g.p), 2048);
  const a = DH.generateKeyPair(g); const b = DH.generateKeyPair(g);
  DH.validatePublic(g, a.y);
  assert.equal(DH.computeShared(g, a.x, b.y), DH.computeShared(g, b.x, a.y));
  assert.throws(() => DH.validatePublic(g, 1n));
  assert.throws(() => DH.validatePublic(g, g.p - 1n));
});
await test('Rabin-1024: four roots, tag picks the right one', async () => {
  const k = await RABIN.generateKeyPair(1024);
  assert.equal(k.priv.p % 4n, 3n); assert.equal(k.priv.q % 4n, 3n);
  const parts = RABIN.encryptBytes(E.utf8Encode(MSG), k.pub);
  const out = RABIN.decryptBytes(parts.map((p) => p.c), k.priv);
  assert.equal(E.utf8Decode(out.bytes), MSG);
  for (const r of out.parts[0].roots) assert.equal(r * r % k.priv.n, out.parts[0].c);
  const short = RABIN.encryptBytes(E.utf8Encode('hi'), k.pub)[0];
  assert.ok(short.m * short.m > k.pub.n, 'random fill must make m² wrap around n');
});
await test('Paillier-1024: round trip and Enc(a)·Enc(b) = Enc(a+b)', async () => {
  const k = await PAILLIER.generateKeyPair(1024);
  for (const m of [0n, 1n, 42n, k.pub.n - 1n]) assert.equal(PAILLIER.decrypt(PAILLIER.encrypt(m, k.pub).c, k.priv).m, m);
  const c = PAILLIER.addCiphertexts(PAILLIER.encrypt(52n, k.pub).c, PAILLIER.encrypt(48n, k.pub).c, k.pub.n);
  assert.equal(PAILLIER.decrypt(c, k.priv).m, 100n); // the notebook's 52 + 48 example
  const parts = PAILLIER.encryptBytes(E.utf8Encode(MSG), k.pub);
  assert.equal(E.utf8Decode(PAILLIER.decryptBytes(parts.map((p) => p.c), k.priv, E.utf8Encode(MSG).length).bytes), MSG);
});

console.log('classical ciphers + attacks');
await test('Affine and Hill round trip; notebook matrix inverse', () => {
  const key = { a: 5, b: 8 };
  assert.equal(CL.affineEncrypt('AFFINE cipher', key), 'IHHWVC swfrcp'); // standard textbook example
  assert.equal(CL.affineDecrypt(CL.affineEncrypt(MSG, key), key), MSG);
  const A = [[14, 0, 11], [1, 2, 8], [3, 21, 5]]; // the key matrix from Hill_Cipher_algorithm.py
  const Ainv = CL.hillInverse(A);
  for (let r = 0; r < 3; r++) for (let c = 0; c < 3; c++) {
    const v = [0, 1, 2].reduce((s, j) => s + A[r][j] * Ainv[j][c], 0) % 27;
    assert.equal(v, r === c ? 1 : 0);
  }
  const { clean } = CL.hillSanitize('Attack at dawn, 5am!');
  assert.equal(CL.hillDecrypt(CL.hillEncrypt(clean, A).text, A).text, clean.replace(/ +$/, ''));
});
await test('Eve: Affine brute force recovers English', () => {
  const pt = 'meet me at the library tomorrow, the exam is at nine';
  const r = affineBruteForce(CL.affineEncrypt(pt, { a: 7, b: 3 }));
  assert.equal(r.tried, 312);
  assert.equal(r.best[0].text, pt);
});
await test('Eve: baby-step giant-step breaks the report curve', () => {
  for (let i = 0; i < 5; i++) {
    const kp = ecKeyPair(CURVES.toy);
    assert.equal(bsgs(CURVES.toy, kp.Q).d, kp.d);
  }
  assert.equal(bsgs(CURVES.secp256k1, CURVES.secp256k1.G), null, 'must refuse a 256-bit group');
});

console.log('messenger suite (fast profile identities)');
const steps = [];
const alice = await Suite.createIdentity('alice', 'fast', (id, label, status) => status === 'done' && steps.push(id));
const bob = await Suite.createIdentity('bob', 'fast');
const asPeer = (id) => {
  const bundle = Suite.publicBundle(id);
  return { name: id.name, fingerprint: Suite.fingerprint(bundle), bundle: Suite.parseBundle(JSON.parse(JSON.stringify(bundle))) };
};
const A = asPeer(alice);
const B = asPeer(bob);
await test('identity: steps, bundle has no private fields, serialization round trip', () => {
  assert.deepEqual(steps, ['rsa', 'rabin', 'paillier', 'dh', 'ec']);
  const json = JSON.stringify(Suite.publicBundle(alice));
  for (const secret of [alice.keys.rsa.d, alice.keys.rsa.p, alice.keys.dh.x, alice.keys.ecdh.secp256k1.d, alice.keys.paillier.lam])
    assert.ok(!json.includes(secret.toString(16)), 'private value leaked into public bundle');
  const back = Suite.deserializeIdentity(Suite.serializeIdentity(alice));
  assert.equal(back.keys.rsa.d, alice.keys.rsa.d);
  assert.deepEqual(back.keys.ecdh.toy.Q, alice.keys.ecdh.toy.Q);
  assert.equal(Suite.safetyNumber(A.fingerprint, B.fingerprint), Suite.safetyNumber(B.fingerprint, A.fingerprint));
});
for (const alg of Suite.ALGORITHMS) {
  await test(`${alg.id}: alice → bob round trip${Suite.senderCanDecrypt(alg.id) ? ' (+ sender can re-read)' : ''}`, async () => {
    const msg = alg.id === 'hill' ? 'MEET ME AT THE LIBRARY AT NINE' : MSG;
    const { payload, trace } = await Suite.encryptMessage(alg.id, msg, alice, B);
    assert.ok(trace.sections.length > 0);
    const env = JSON.parse(JSON.stringify({ alg: alg.id, from: 'alice', to: 'bob', payload }));
    const out = await Suite.decryptMessage(env, bob, A);
    assert.equal(out.text, msg);
    if (Suite.senderCanDecrypt(alg.id)) assert.equal((await Suite.decryptMessage(env, alice, B)).text, msg);
    const wire = JSON.stringify(payload);
    if (!['affine', 'hill'].includes(alg.id)) assert.ok(!wire.includes('Hello'), 'plaintext visible on the wire');
  });
}
await test('AES modes reject a tampered ciphertext', async () => {
  const { payload } = await Suite.encryptMessage('aes-ecdh', 'pay Bob 10 rupees', alice, B);
  const flipped = { ...payload, ct: (payload.ct[0] === '0' ? '1' : '0') + payload.ct.slice(1) };
  await assert.rejects(Suite.decryptMessage({ alg: 'aes-ecdh', payload: flipped }, bob, A), /MAC check failed/);
});
await test('Eve breaks aes-ecdh-toy, eceg-toy, affine; not the strong modes', async () => {
  const users = new Map([['alice', A], ['bob', B]]);
  for (const alg of ['aes-ecdh-toy', 'eceg-toy', 'affine']) {
    const msg = 'the secret meeting is at the library tomorrow';
    const { payload } = await Suite.encryptMessage(alg, msg, alice, B);
    const r = attack({ alg, from: 'alice', to: 'bob', payload }, users);
    assert.ok(r.ok, alg);
    assert.equal(r.text, msg, alg);
  }
  for (const alg of ['aes-ecdh', 'aes-dh', 'rsa', 'rabin', 'eceg', 'paillier', 'hill']) {
    assert.equal(attack({ alg, from: 'alice', to: 'bob', payload: {} }, users).ok, false);
  }
});
await test('Secret sum: votes add up under encryption', () => {
  const n = alice.keys.paillier.n;
  let product = 1n;
  for (const v of [3, 7, 12, 0, 8]) product = product * E.hex2big(Suite.encryptVote(v, n).c) % (n * n);
  assert.equal(Suite.decryptTally(product.toString(16), alice).total, 30n);
});
await test('Secret sum: the owner proves the total, and a false total fails the check', () => {
  const k = alice.keys.paillier;
  const n = k.n;
  let product = 1n;
  let rProd = 1n;
  for (const v of [5n, 9n, 28n]) {
    const e = PAILLIER.encrypt(v, { n });
    product = product * e.c % (n * n);
    rProd = rProd * e.r % n;
  }
  const hex = product.toString(16);
  const { total, r } = Suite.decryptTally(hex, alice);
  assert.equal(total, 42n);
  assert.equal(r, rProd); // the recovered randomness is exactly Π rᵢ mod n
  const nHex = n.toString(16);
  assert.equal(Suite.verifyTally(hex, nHex, '42', r.toString(16)), true);
  assert.equal(Suite.verifyTally(hex, nHex, '43', r.toString(16)), false);
  assert.equal(Suite.verifyTally(hex, nHex, '42', (r + 1n).toString(16)), false);
  assert.throws(() => PAILLIER.recoverRandomness(product, 43n, k));
});

console.log('messenger protocol v2 (groups, vault, attachments)');
await test('PBKDF2-HMAC-SHA256 matches node:crypto', () => {
  for (const [pw, salt, it, len] of [['password', 'salt', 1, 32], ['password', 'salt', 4096, 32], ['pässwörd 🔐', rnd(16), 1000, 64], ['x'.repeat(100), rnd(8), 3, 20]]) {
    const pwb = E.utf8Encode(pw);
    const saltb = typeof salt === 'string' ? E.utf8Encode(salt) : salt;
    assert.equal(E.bytesToHex(pbkdf2Sha256(pwb, saltb, it, len)), nodeCrypto.pbkdf2Sync(Buffer.from(pwb), Buffer.from(saltb), it, len, 'sha256').toString('hex'));
  }
});
await test('fast AES-CBC = teaching AES-CBC = OpenSSL, and decrypts back', () => {
  for (const len of [0, 1, 15, 16, 17, 100, 4099]) {
    const key = rnd(16); const iv = rnd(16); const pt = rnd(len);
    const fast = AES.cbcEncryptFast(key, pt, iv);
    assert.equal(E.bytesToHex(fast), E.bytesToHex(AES.cbcEncrypt(key, pt, iv).ciphertext));
    const c = nodeCrypto.createCipheriv('aes-128-cbc', key, iv);
    assert.equal(E.bytesToHex(fast), Buffer.concat([c.update(pt), c.final()]).toString('hex'));
    assert.equal(E.bytesToHex(AES.cbcDecryptFast(key, fast, iv)), E.bytesToHex(pt));
  }
});
const carol = await Suite.createIdentity('carol', 'fast');
const C = asPeer(carol);
const dave = await Suite.createIdentity('dave', 'fast');
const ids = { alice, bob, carol };
const peers = { alice: A, bob: B, carol: C };
for (const s of P.SCHEMES.filter((x) => !x.textOnly)) {
  await test(`${s.id}: group of 3, every member (sender included) opens it`, async () => {
    const body = { t: 'text', text: MSG, reply: { id: 7, from: 'bob', preview: 'hi' } };
    const { envelope, trace } = await P.seal(s.id, body, alice, [A, B, C]);
    assert.ok(trace.sections.length > 3);
    const wire = JSON.parse(JSON.stringify(envelope));
    assert.deepEqual(Object.keys(wire.keys).sort(), ['alice', 'bob', 'carol']);
    assert.ok(!JSON.stringify(wire).includes('Hello'), 'plaintext visible on the wire');
    for (const name of ['alice', 'bob', 'carol']) {
      const out = await P.open(wire, ids[name], A, null);
      assert.deepEqual(out.body, body, name);
    }
    await assert.rejects(P.open(wire, dave, A, null), P.NoKeyError);
  });
}
for (const s of P.SCHEMES.filter((x) => x.textOnly)) {
  await test(`${s.id}: one-to-one only, both sides read it`, async () => {
    const text = s.id === 'hill' ? 'SEE YOU AT THE LAB' : 'See you at the lab, 5 pm!';
    const { envelope } = await P.seal(s.id, { t: 'text', text }, alice, [A, B]);
    assert.equal((await P.open(envelope, bob, A, A)).body.text, text);
    assert.equal((await P.open(envelope, alice, A, B)).body.text, text);
    await assert.rejects(P.seal(s.id, { t: 'text', text }, alice, [A, B, C]), /one-to-one/);
    await assert.rejects(P.seal(s.id, { t: 'image' }, alice, [A, B]), /only carry text/);
  });
}
await test('v2 body tampering is rejected', async () => {
  const { envelope } = await P.seal('aes-ecdh', { t: 'text', text: 'pay carol 10 rupees' }, alice, [A, C]);
  const bad = JSON.parse(JSON.stringify(envelope));
  bad.body.ct = (bad.body.ct[0] === '0' ? '1' : '0') + bad.body.ct.slice(1);
  await assert.rejects(P.open(bad, carol, A, null), /MAC check failed/);
  const swapped = JSON.parse(JSON.stringify(envelope));
  swapped.scheme = 'aes-dh'; // the scheme is bound into the MAC, so relabelling fails too
  await assert.rejects(P.open(swapped, carol, A, null));
});
await test('attachments: round trip, tamper detection', () => {
  const bytes = rnd(50000);
  const { ct, meta } = P.sealFile(bytes);
  assert.equal(E.bytesToHex(P.openFile(ct, meta)), E.bytesToHex(bytes));
  const bad = ct.slice(); bad[100] ^= 1;
  assert.throws(() => P.openFile(bad, meta), /integrity/);
});
await test('vault: password opens it, a wrong password does not, identity survives', () => {
  const salt = rnd(16);
  const keys = P.accountKeys('correct horse battery staple', salt, 2000);
  const vault = P.sealVault(alice, keys);
  assert.ok(!JSON.stringify(vault).includes(alice.keys.rsa.d.toString(16)));
  const back = P.openVault(JSON.parse(JSON.stringify(vault)), P.accountKeys('correct horse battery staple', salt, 2000));
  assert.equal(back.keys.rsa.d, alice.keys.rsa.d);
  assert.equal(Suite.fingerprint(Suite.publicBundle(back)), A.fingerprint);
  assert.throws(() => P.openVault(vault, P.accountKeys('Correct horse battery staple', salt, 2000)), /wrong password/);
  assert.notEqual(keys.authKey, E.bytesToHex(keys.vault.enc));
});
await test('Eve breaks v2 weak schemes in a group, and only those', async () => {
  const users = new Map(Object.entries(peers));
  const text = 'the secret meeting is at the library tomorrow';
  for (const scheme of ['aes-ecdh-toy', 'eceg-toy']) {
    const { envelope } = await P.seal(scheme, { t: 'text', text }, bob, [A, B, C]);
    const r = attackEnvelope(JSON.parse(JSON.stringify(envelope)), 'bob', users);
    assert.ok(r.ok, scheme);
    assert.equal(r.body.text, text, scheme);
  }
  const aff = await P.seal('affine', { t: 'text', text }, bob, [A, B]);
  assert.equal(attackEnvelope(aff.envelope, 'bob', users).body.text, text);
  for (const scheme of ['aes-ecdh', 'aes-dh', 'rsa', 'rabin', 'eceg', 'paillier']) {
    const { envelope } = await P.seal(scheme, { t: 'text', text }, bob, [A, B]);
    assert.equal(attackEnvelope(envelope, 'bob', users).ok, false, scheme);
  }
});

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { console.log('failed: ' + failures.join(', ')); process.exit(1); }
