# Wgram

Wgram is a WhatsApp/Telegram-style messenger built on the algorithms from the SciMathSoc **Encrypting
Equations** project (IIT Kanpur;
[group repository](https://github.com/Bing-Chilling-07/SciMathSoc-Encrypting-Eqns), and
[fork](https://github.com/ks1104/SciMathSoc-Encrypting-Eqns)). It has accounts, one-to-one and group chats, photos, files, ticks
and typing indicators. Every message is encrypted in the browser with RSA, Rabin, Paillier,
Diffie–Hellman, ECDH, EC-ElGamal and AES-128, all implemented from scratch. The server stores only
ciphertext.

**Try it: [encrypting-equations-messenger.onrender.com](https://encrypting-equations-messenger.onrender.com)**
(and the eavesdropper's view at [/eve](https://encrypting-equations-messenger.onrender.com/eve)).
It runs on Render's free plan: after 15 idle minutes it sleeps, the next visit takes about a minute,
and accounts and messages are wiped. Anyone can open `/eve` there, so don't use a password you use
anywhere else.

- **A normal messenger**:
  - Sign up with your full name, age, a Gmail address or contact number (at least one), a username
    and a password, then log in from any browser. One Gmail address or number gives one account:
    `j.doe+x@gmail.com` counts as `jdoe@gmail.com`, and `098765 43210` as `+91 98765 43210`.
  - With [Sign in with Google](#sign-in-with-google) set up, the Gmail address is confirmed with
    Google instead of typed, so nobody can sign up with someone else's address.
  - Direct chats and groups of up to 64 people, with admins.
  - Photos and documents up to 10 MB each, sent from the attach menu, by drag and drop, or by
    pasting.
  - Replies, delete for everyone, and emoji.
  - Sent, delivered and read ticks, online and last-seen status, typing indicators.
  - Unread counts, browser notifications, and light and dark themes.
  - Works on phones.
- **End-to-end encrypted**: every message gets a fresh AES-128 key. That key is locked separately
  for each member of the chat with the chat's chosen scheme.
- **The math is one click away**: *Message info* shows every value used to encrypt and decrypt a
  message, the AES rounds, and the exact JSON the server stored.
- **Secret sums**: everyone in a group adds a number. The server totals them with Paillier's
  homomorphism without seeing any of them.
- **Eve, the eavesdropper** (`/eve`) shows everything the server holds about chats and breaks the
  deliberately weak schemes live. The strong ones stay locked. Ages and sign-up contact details are
  left out, because `/eve` can be public.
- **No dependencies**: Python standard library and SQLite on the server, plain JavaScript (`BigInt`)
  in the browser.

## Run it

```
git clone https://github.com/ks1104/Wgram.git
cd Wgram
python server.py
```

Or download the code as a ZIP from
[github.com/ks1104/Wgram](https://github.com/ks1104/Wgram)
(*Code* → *Download ZIP*).

1. Open **http://127.0.0.1:8000** and create an account: your name, age (13 or over), a Gmail
   address and/or contact number, a username and a password.
   - Your browser generates RSA, Rabin, Paillier, Diffie–Hellman and elliptic-curve keys. This takes
     about 2 s for 2048-bit keys; pick the 1024-bit profile on slow machines.
2. Create a second account in another browser, a private window or another profile. Sessions are
   kept per tab, so a second tab of the same browser also works.
3. Start a chat.
4. Open **http://127.0.0.1:8000/eve** to watch from the server's side. It opens only on the
   server's own machine; other devices get "not found" unless you start with `--eve-remote`.

Options:

| Option | Effect |
|---|---|
| `--host 0.0.0.0` | Let others on your network join at `http://<your-ip>:8000` |
| `--https` | Serve over HTTPS with a certificate made for this machine (see below) |
| `--cert FILE`, `--key FILE` | Serve over HTTPS with your own certificate and key (PEM) |
| `--port N` | Use another port (default 8000) |
| `--db PATH` | Where to keep the SQLite database (default `data/messenger.db`) |
| `--reset` | Delete the database and start empty |
| `--no-eve` | Turn off the `/eve` console |
| `--eve-remote` | Let other devices open `/eve` too (by default only the server's machine can) |
| `--allow-host NAME` | Accept another host name, such as `mypc.lan`. IP addresses, `localhost` and this computer's name always work; other names are refused to stop DNS rebinding |
| `--trust-proxy [HOPS]` | Running behind HOPS reverse proxies (default 1; Render needs 3): take each visitor's address from `X-Forwarded-For`. Never use it when clients connect directly |
| `--public-url URL` | The address visitors use, such as `https://chat.example.org`, for the Google redirect. On Render it is read from `RENDER_EXTERNAL_URL` |

### On your Wi-Fi, over HTTPS

```
python server.py --host 0.0.0.0 --https
```

The server prints the address for other devices ("On your network", for example
`https://192.168.1.20:8000`). Someone who types `http://` is redirected to `https://`.

`--https` needs the `openssl` command, which comes with Git for Windows and with macOS and Linux.
On first use it creates, in `data/tls/`:

- **A private certificate authority** (`ca.crt`, `ca.key`). Its certificate carries X.509 name
  constraints: it can only vouch for `localhost`, 127.x.x.x and private network addresses (10.x,
  172.16–31.x, 192.168.x). So a device that trusts it still cannot be fooled about any real
  website. Keep `ca.key` private all the same.
- **A server certificate** for `localhost`, `127.0.0.1` and this machine's network address,
  signed by that authority. It is made again automatically when the address changes, or after 300
  days.

Browsers do not know this authority, so the first visit shows a warning such as "Your connection
is not private". Either continue past it, or install the authority once on each device to get a
normal padlock:

- **This Windows PC** (Edge, Chrome), in PowerShell from the project folder. Windows asks you to
  confirm:
  `Import-Certificate -FilePath data\tls\ca.crt -CertStoreLocation Cert:\CurrentUser\Root`
- **Android**: open `https://<address>/ca.crt` and download it. Then go to Settings → Security →
  Encryption & credentials → Install a certificate → CA certificate.
- **iPhone**: open `https://<address>/ca.crt` in Safari and allow the profile. Install it in
  Settings → Profile Downloaded. Then turn it on in Settings → General → About → Certificate
  Trust Settings.

Pages served over `http://` and `https://` are different sites to the browser, so a session
started on one is not carried over to the other: sign in again. Accounts and messages are not
affected.

On Windows the firewall may still block other devices. If your Wi-Fi is marked *Public*, Windows
blocks Python unless you allow it on public networks. For a home network, set the Wi-Fi to
*Private* and allow the port, in PowerShell opened as Administrator:

```
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
New-NetFirewallRule -DisplayName "Encrypting Equations Messenger" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8000 -RemoteAddress LocalSubnet -Profile Private
```

### Put it online (Render)

The repository includes a [Render](https://render.com) Blueprint, `render.yaml`. To run your own
copy on Render's free plan:

1. Sign in at render.com.
2. Choose **New** → **Blueprint**, then pick your copy of this repository (connect GitHub) or paste
   its public URL, and deploy.

Render serves the app over HTTPS at `https://<service-name>.onrender.com`, so devices need no
certificate setup. Render passes the port and public name to the server, which runs with
`--trust-proxy 3` (each request passes a Cloudflare edge and a Render balancer, and the visitor's
address is the third `X-Forwarded-For` entry from the right) and `--eve-remote` (`/eve` is public, as
a demo). Free services sleep after 15 idle minutes; the next visit takes about a minute, and accounts
and messages are wiped. See [SECURITY.md](SECURITY.md#7-on-a-public-host-behind-a-proxy-render).

### Sign in with Google

Off by default. When it is on, sign-up asks the person to confirm their Gmail address with Google
(the contact number becomes optional), and a typed address is refused. Logging in still uses the
username and password, because the password is what unlocks the private keys in the browser.

1. In the [Google Cloud console](https://console.cloud.google.com), create a project.
2. Under **APIs & Services** → **OAuth consent screen**, choose *External*, name the app (for
   example Wgram) and add the scopes `openid` and `email`. Publish the app, or only the test users
   you list can sign in.
3. Under **Credentials** → **Create credentials** → **OAuth client ID**, choose *Web application*
   and add the redirect URI the server prints at startup:
   - on Render: `https://<service-name>.onrender.com/auth/google/callback`
   - on your own machine: `http://localhost:8000/auth/google/callback` (Google accepts plain
     `http://` only for `localhost`)
4. Give the server the client ID and secret as environment variables, never on the command line:
   - on Render: **Environment** → add `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, then save
     (the service restarts);
   - locally, in PowerShell: `$env:GOOGLE_CLIENT_ID="…"; $env:GOOGLE_CLIENT_SECRET="…"; python server.py`,
     then open `http://localhost:8000`, not `127.0.0.1`: Google sends people back only to the
     exact address you registered.

The startup log says "Sign in with Google: on" and `/api/health` reports `"google": true`. Behind a
proxy other than Render, pass `--public-url` so the redirect URI matches. See
[SECURITY.md](SECURITY.md#9-sign-in-with-google) for what the server checks.

Requirements: Python 3.9 or newer. Node 18 or newer, only for the tests.

## A tour

1. **Chat.** Pick *New chat* (pencil icon), choose a person and send a message. The ticks behave as
   you would expect:
   - One grey tick: sent to the server.
   - Two grey ticks: delivered to every recipient.
   - Two blue ticks: read by everyone.
2. **Photos and files.** Use the paper clip, or drag files onto the conversation. Photos are
   resized in the browser, encrypted with a fresh key, and only then uploaded.
3. **Groups.** Pick *New group*, choose members, give the group a name and choose an encryption
   scheme. Admins can rename the group, add or remove people and change the scheme. People who join
   later can read only messages sent after they joined.
4. **Verify keys.** Click the chat header. The *Security code* is computed from both people's key
   fingerprints. If both of you see the same code, the server did not swap keys between you.
5. **See the math.** Hover a message, open its menu and choose **Message info**. It shows:
   - who has received and read the message;
   - **Encryption**: the fresh key K and how it was locked for each member (sender only);
   - **Decryption**: how your browser unlocked your copy of K and opened the message;
   - **AES rounds**: the 4×4 State after every step of every round;
   - **On the wire**: the exact JSON the server stored.
6. **Secret sum.** Choose *Secret sum poll* from the paper-clip menu and ask something like "How
   many hours did you study this week?". Everyone adds a number. The owner closes the poll and
   decrypts only the total, with a proof every browser checks.
7. **Weak schemes.** In the chat info, switch to *Report-curve ECDH (weak)* and send something. On
   `/eve` the message turns **BROKEN**: the recovered text or photo, plus each step of the attack.

## How it works

```
 alice's browser                          server.py + SQLite                      bob's browser
 ───────────────                          ──────────────────                      ─────────────
 sign up: keygen, then lock the     ──►  accounts: public keys,            ──►  key directory
   private keys with the password         encrypted key vault
 send: fresh K, body = AES_K(msg),  ──►  stores the envelope, relays it    ──►  unlock K with own private
   keys = { member: lock(K) }              (Server-Sent Events)                   key, open the body
                                           │
                                           └────────►  /eve: sees all of it, breaks the weak schemes
```

### Accounts and the key vault

Keys are generated in the browser at sign-up. Your password unlocks them on any device, but the
server never gets either the password or the keys:

1. The browser derives a master key: PBKDF2-HMAC-SHA256(password, random salt, 300 000 iterations).
2. Two separate keys come from it:
   - an **authentication key**, which is all the server ever receives;
   - a **vault key**, which encrypts the private keys with AES-128-CBC and an HMAC-SHA256 tag.
3. The server stores the public keys, the encrypted vault, and a salted hash of the authentication
   key.

At login the browser fetches the salt, derives the same keys, proves the authentication key, and
decrypts the vault locally. A wrong password is refused by the server, and would also fail the
vault's HMAC check. For unknown usernames the server returns a stable fake salt, so the login form
does not reveal who has an account. Decrypted keys stay in the tab's `sessionStorage`, which is
cleared when the tab closes. *Stay signed in* also copies them to `localStorage`, unencrypted, so
use it only on your own device.

### Messages: one key per message, one lock per member

Every message, photo caption, poll question and reply is a small JSON body:

```
envelope = {
  v: 2, scheme,
  body: AES-128-CBC(body, enc key) + HMAC-SHA256 tag   ← keys derived from a fresh random K
  keys: { alice: lock(K), bob: lock(K), carol: lock(K) }
}
```

- K is 16 fresh random bytes. The encryption and MAC keys are SHA-256(label ‖ K) with different
  labels. The tag covers the scheme name, the IV and the ciphertext, and it is checked before
  anything is decrypted.
- The sender locks a copy of K for **every member, including themselves**. That is how your own
  messages stay readable on another device after you log in there.
- The server rejects a message whose key copies do not match the chat's current members. The
  browser then re-encrypts it for the new member list, so nobody is left out and nobody is added.
- Photos and files are encrypted with their own random key (AES-128-CBC + HMAC) and uploaded as raw
  ciphertext. That key and a tiny blurred thumbnail travel inside the encrypted message body.

How K is locked depends on the chat's scheme:

| Scheme | How each copy of K is locked | Built from | Strength |
|---|---|---|---|
| ECDH + AES-128 (default) | AES key from ECDH on secp256k1 between sender and member | `ECDH.c`, `ecc_finite.c`, `AES_128bit_encryption.ipynb` | strong |
| DH-2048 + AES-128 | AES key from Diffie–Hellman, RFC 3526 2048-bit group | `String_Difflie-Hellmam_Key_Exchange.cpp` | strong |
| RSA + AES-128 | RSA (PKCS#1 v1.5) to the member's key, CRT decryption | `RSA-GMP.c`, `String_RSA.cpp`, `String_CRT.cpp` | strong |
| Rabin + AES-128 | Rabin with padding and a tag to pick the right root | `Rabin_Cryptosystem.ipynb` | strong |
| EC-ElGamal + AES-128 | EC-ElGamal on secp256k1, Koblitz encoding | `elgamal.c` | strong |
| Paillier + AES-128 | Paillier to the member's key | `Pallier_CyrptoSystem.ipynb` | strong |
| Report-curve ECDH (weak) | ECDH on y² = x³ + 5x + 87 mod 524287 | `ECDH.c` | weak, breakable |
| Report-curve EC-ElGamal (weak) | EC-ElGamal on the same curve | `elgamal.c` | weak, breakable |
| Affine (one-to-one, text only) | The text itself, key from the ECDH secret | `Affine_encryption.cpp` | classical, broken |
| Hill (one-to-one, text only) | The text itself, 3×3 key mod 27 from the ECDH secret | `Hill_Cipher _algorithm.py` | classical |

Changing a chat's scheme affects new messages only. Each message records the scheme it was sent
with, so older messages still open.

Shared number theory (binary exponentiation, extended Euclid, inverses, CRT, Miller–Rabin,
Tonelli–Shanks) comes from `String_Functions_Snippet.cpp`, `String_CRT.cpp` and the `y_2()` square
root in `ECDH.c` / `elgamal.c`. It is rewritten on JavaScript `BigInt`, which plays the role of GMP
and the `String_*` arithmetic.

### Secret sums (Paillier)

Each person encrypts a number m under the poll owner's Paillier key: c = (1 + m·n)·rⁿ mod n². The
server multiplies the ciphertexts together. The product is an encryption of the sum, because
Enc(a)·Enc(b) = Enc(a + b).

- The product is **kept on the server until the owner closes the poll**. Otherwise the owner could
  decrypt the running product after each vote and subtract, recovering every individual number.
- A poll needs **at least two contributions** to close.
- The owner publishes the total **with a proof**: the randomness r inside the product, recovered with
  the private key. Anyone can check (1 + total·n)·rⁿ ≡ product (mod n²) from public values. The
  server refuses a total that fails the check, and every browser checks it again.

### What Eve sees and can break

`/eve` mirrors the database:

- accounts, public keys and the encrypted vaults;
- who is in which chat and when messages were sent, delivered and read;
- every envelope and attachment, as ciphertext.

That metadata is the honest cost of a central server. The contents are a different matter:

- **Report-curve schemes**: the curve's group has 524 521 points (a prime). Baby-step giant-step
  recovers a private key with a table of ⌈√524521⌉ = 725 points and at most 725 giant steps. That
  takes a few milliseconds. Eve then unlocks a member's copy of K, opens the message, and downloads
  and decrypts any photo or file in it.
- **Affine**: only 312 keys. All are tried, and the English-looking result wins (common words plus a
  χ² letter-frequency score).
- **Hill**: shown as locked. A known-plaintext attack works with three known blocks, but Eve has no
  plaintext to start from.
- **Everything else** is shown as locked, with the reason: factoring a 1024/2048-bit n, or a
  discrete log in a 2048-bit group or on secp256k1.

## Changes from the project templates

The original templates and the project's end-term report are in [`original-project/`](original-project),
unchanged: the templates in
[`original-project/algorithms/`](original-project/algorithms), and the report at
[`original-project/report/Encrypting_equations_report.pdf`](original-project/report/Encrypting_equations_report.pdf).

| Template | What changed in the app, and why |
|---|---|
| `AES_128bit_encryption.ipynb` | The notebook fills the State row by row, so its ShiftRows and MixColumns act on the transpose of the FIPS-197 State. It decrypts its own output, but does not match the standard: key `2b7e1516…` with plaintext `3243f6a8…` gives `b822fe47…` instead of `3925841d…`. The app uses the column-major State and matches FIPS-197. The notebook also used ECB, which leaks repeated blocks; the app uses CBC with a random IV plus an HMAC. A table-based fast path (checked against the step-by-step version and OpenSSL) handles photos and files; the step-by-step version produces the round viewer. |
| `RSA-GMP.c`, `String_RSA.cpp` | The primes come from a CSPRNG. `RSA-GMP.c` seeds GMP's Mersenne Twister with `time(NULL)`, so anyone who knows roughly when a key was made can regenerate it. Keys are 1024/2048 bits instead of a 339-bit modulus. e = 65537. PKCS#1 v1.5 padding is added, because textbook RSA is deterministic. Decryption uses the CRT. |
| `String_Difflie-Hellmam_Key_Exchange.cpp` | The template's `Safe_Prime` is a 2909-bit number that is **not prime**: it is divisible by 67 and by 97. The exchange still "works" (g^(ab) = g^(ba) for any modulus), but the discrete-log assumption does not hold. The app uses the RFC 3526 2048-bit safe prime, and checks that the other side's public value is in the subgroup of order q. |
| `ECDH.c`, `ecc_finite.c` | The toy curve is kept as the deliberately weak option. The strong option is secp256k1. Scalar multiplication uses Jacobian coordinates (about 10× faster). Received points are checked to lie on the curve. |
| `elgamal.c` | The template shifts x by a counter `count` to land on the curve and subtracts it after decryption, but `count` is never transmitted, so a real receiver could not undo the shift. The app uses Koblitz encoding: x = m·K + j, decoded as ⌊x / K⌋. |
| `Rabin_Cryptosystem.ipynb` | Same tag idea for picking the right root out of four, on random-padded blocks. Without the padding, a short message has m² < n and anyone can take an ordinary square root. The notebook's commented-out "realistic" p and q are **not prime**: both are divisible by 3. |
| `Pallier_CyrptoSystem.ipynb` | Fresh primes per user: the notebook's p and q are published, so its key is public. r comes from a CSPRNG instead of Python's `random`. |
| `Affine_encryption.cpp` | Keys come from the ECDH secret instead of `rand()`. Letters keep their case, and other characters pass through unchanged. |
| `Hill_Cipher _algorithm.py` | The key matrix comes from the ECDH secret, retrying until its determinant is invertible mod 27. The matrix inverse uses exact integer determinants. |

### Other things worth fixing in the templates

These do not affect the app, which reimplements everything, but they are bugs in the originals:

- **`Affine_encryption.cpp`**, `Affine_Key_Generation()`: calls `srand(time(0))` before every
  `rand()`. Inside the loop for `a`, every retry gets the same seed until the clock ticks. `b` is
  then drawn from the same seed, so in practice **b = a**. Seed once, in `main()`, or better, use a
  real random source.
- **`String_Functions_Snippet.cpp`**, `String_Modulo_Inverse()`: `return 0;` in a function that
  returns `std::string` constructs a string from a null pointer. That is undefined behaviour, and
  usually a crash when no inverse exists. Return `""` or throw.
- **`String_Functions_Snippet.cpp`**, `String_Modulo()`: when the dividend is negative and smaller in
  size than the divisor, the early return skips the "make remainder positive" step.
  `String_Modulo("-3", "26")` returns `"-3"` instead of `"23"`, and callers expect a value in [0, m).
- **`String_RSA.cpp`**: the comment calls e = 99999999999999999999999999999999999999999999999989 a
  "standard RSA public exponent". It is not prime and not standard (65537 is). It works only
  because it happens to be coprime to φ(n).
- **Report, chapter 3**: says d is the inverse of e "mod n". It should be mod φ(n). The code does it
  correctly.

## Tests

```
node tests/crypto.test.mjs
python tests/security_test.py
```

The second command attacks a throw-away copy of the server, as an outsider would: 133 checks for
eavesdropping, man-in-the-middle, malicious websites, password guessing, nosy users, denial of
service, the hosted (Render) setup, duplicate accounts and Sign in with Google (against a local
stand-in for Google, so no Google account is needed). [SECURITY.md](SECURITY.md) has the threat
model, what each check means, and how to test with Wireshark, nmap or OWASP ZAP.

49 tests cover the crypto modules, the message protocol and the attacks. Where possible they check
against independent references:

- SHA-256, HMAC and PBKDF2 against `node:crypto`.
- AES against the FIPS-197 vectors and OpenSSL's AES-128-CBC, for both the step-by-step and fast
  versions.
- RSA interoperability with OpenSSL.
- secp256k1 test points; the toy curve's order.
- Miller–Rabin on Carmichael numbers; Rabin's four roots.
- The Paillier homomorphism and the decryption proof; Affine and Hill (including the notebook's
  matrix).
- A three-person group for every scheme:
  - every member can read each message, and a non-member cannot;
  - a tampered body, or a message relabelled with another scheme, is rejected;
  - Affine and Hill are refused in groups.
- Attachments, including tamper detection, and the password vault.
- Eve breaking exactly the weak schemes, and nothing else.

## Project layout

```
server.py                  accounts, chats, messages, attachments, polls, SSE streams, HTTPS (stdlib + SQLite)
data/messenger.db          created on first run
data/contact.key           key for the sign-up contact hashes, kept apart from the database
data/tls/                  local certificate authority and server certificate (--https)
static/index.html          the messenger
static/eve.html            the eavesdropper console
static/manifest.webmanifest
static/css/app.css         messenger styles (light/dark, responsive)
static/css/eve.css         Eve styles
static/js/app.js           sign-in, chat list, conversation, composer, live updates
static/js/panels.js        chat/contact/message info, new chat/group, settings, menus and dialogs
static/js/store.js         client state and the decryption queue
static/js/net.js           HTTP and Server-Sent Events
static/js/media.js         photo resizing, encrypted attachment download
static/js/ui.js            DOM helpers, formatting, math traces, AES round viewer
static/js/icons.js         inline SVG icons
static/js/eve.js           Eve: traffic, metadata, attacks
static/js/crypto/
  encoding.js              bytes ↔ hex ↔ BigInt, UTF-8
  bigint.js                modPow, egcd, modInv, CRT, Miller–Rabin, prime generation, Tonelli–Shanks
  sha256.js                SHA-256, HMAC, key derivation, PBKDF2
  aes.js                   AES-128 (FIPS-197), CBC, PKCS#7, round traces, fast path
  rsa.js  rabin.js  paillier.js  dh.js  ecc.js  classical.js
  suite.js                 identities, key bundles, fingerprints, per-scheme encryption
  protocol.js              message envelopes, attachments, the password vault
  attacks.js               Affine brute force, baby-step giant-step, attacks on envelopes
tests/crypto.test.mjs      crypto and protocol tests
tests/security_test.py     attack suite against a throw-away server
SECURITY.md                threat model, defences, how to test, what is not protected
render.yaml                Render Blueprint for the online demo
original-project/
  algorithms/              the original templates (C, C++, Python, notebooks)
  report/                  the project's end-term report (PDF)
```

## Limitations

This is a prototype built for learning. It is built carefully, but it is not a replacement for
Signal:

- **TLS is opt-in.** Without `--https`, someone on the network could read session tokens or serve
  modified JavaScript. With `--https`, that protection is only as strong as the trust in the local
  certificate authority. Clicking past the browser warning without checking leaves room for an
  impostor on the same network. For anything public, put the server behind a real certificate,
  for example from Let's Encrypt.
- **You trust the server for the code and for the keys.** The JavaScript comes from the server.
  The server could also hand out a fake public key; comparing security codes out of band detects
  that.
- **No forward secrecy.** Long-term keys lock every message key, so stolen private keys decrypt
  past messages. A real messenger adds ephemeral keys and a ratchet (Signal's double ratchet).
- **Passwords can be attacked offline.** Someone with a copy of the database can try passwords
  against a vault. PBKDF2 with 300 000 iterations slows that down; a weak password is still weak.
  Online guessing is rate-limited (see [SECURITY.md](SECURITY.md)).
- **Metadata is visible.** The server knows who talks to whom, when, and how much. Only the
  contents are protected.
- **Not constant-time.** `BigInt` arithmetic leaks timing. That is acceptable for a demo, not for
  production.
- **No account recovery.** Forget the password and the private keys, and the messages they protect,
  are gone. That is the price of the server not holding them.
- **Poll privacy assumes the server does not collude with the owner.** A malicious server could
  hand the owner a running product. With two contributors, an owner who also voted can work out
  the other number from the total; that is inherent to publishing a sum.
- **/eve shows what the server holds.** It opens only on the server's own machine, because on a
  shared Wi-Fi it would show everyone who talks to whom. `--eve-remote` opens it to other devices;
  `--no-eve` turns it off.
- **Senders are not signed.** In RSA, Rabin, EC-ElGamal and Paillier chats, a malicious server could
  insert a message that seems to come from someone else. ECDH and DH chats are not affected. See
  [SECURITY.md](SECURITY.md) for this and the other attacks that are and are not covered.
- **About 6 open connections per host per browser.** Each tab holds one live stream, so more than
  about 5 tabs of the same browser on one server will stall. Use a second browser or profile.
