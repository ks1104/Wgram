# Security

This document covers four things:

- who could attack the messenger and what stops each of them;
- how to check that with the automated attack suite and with standard tools;
- what the security review found and fixed;
- what is still not protected.

## Run the attack suite

```
python tests/security_test.py
```

The suite starts its own server on port 8799, with a throw-away database and certificate authority.
Your real accounts and certificate are never touched. It then attacks that server the way an outsider
would, and prints one line per attack:

```
== 4. A signed-up user poking at chats they are not in
  ok    cannot read a private chat's messages
  ok    cannot download a private chat's photo
  ...
133 attacks and checks, 133 blocked or passed, 0 failed
```

It needs the `openssl` command, like `--https` does, and takes about a minute. It exits with 1 if any
attack gets through, so it can run in CI. Two environment variables change its target:

- `SECURITY_TEST_PORT`: use another port.
- `SECURITY_TEST_SERVER`: attack another copy of `server.py`.

The suite tells the two versions apart:

- The version from before the review fails **18 checks**. Its denial-of-service section also stops
  partway: a deeply nested JSON body drops the connection.
- The current version passes all **133**. Later additions: nine checks for the hosted (Render) setup,
  twenty for the details asked at sign-up, and 21 for Sign in with Google.

What the suite cannot do from one computer:

- **Another device on the Wi-Fi.** Requests to this machine's own network address come from that
  address, not from 127.0.0.1, so the server treats them as another device. They stand in for a phone
  on the Wi-Fi.
- **Real browsers.** The TLS checks use Python's OpenSSL. To check what browsers negotiate, use the
  tools under [Check it with other tools](#check-it-with-other-tools).

## Who could attack, and what stops them

The server is assumed to be on a home or campus Wi-Fi, started with `--https`.

### 1. Someone on the same Wi-Fi, listening or sitting in the middle

The attacker can capture every packet. With ARP or DNS spoofing they can also intercept and change
traffic.

| Attack | Defence | Tested |
|---|---|---|
| Read traffic, including session tokens | TLS 1.2 minimum. TLS 1.3 with AES-256-GCM is negotiated. Old TLS 1.0 and 1.1 are refused | yes |
| Pose as the server with their own certificate | Devices verify the certificate against the local CA. An impostor's certificate fails | yes |
| Use the local CA to fake a real website such as a bank | The CA carries X.509 name constraints. It can only sign for `localhost` and private addresses, so even a leaked `ca.key` cannot fake a public site | yes |
| Make the victim send a password over `http://` | Nothing is answered over plain HTTP. The port only redirects to `https://`, so a login sent over `http://` gets no session back | yes |

Even without TLS, message contents stay end-to-end encrypted. The server never has the keys. But TLS
protects three things that end-to-end encryption does not:

- the session token;
- the JavaScript itself, which a man in the middle could otherwise change to steal passwords;
- the metadata.

**On a shared network, always use `--https`.**

### 2. A malicious website open in the victim's browser

A page on `evil.example`, open in another tab, tries to use the victim's browser against the messenger.

| Attack | Defence | Tested |
|---|---|---|
| Read the victim's chats with `fetch()` | No CORS headers, so the browser blocks the read. Preflight requests are refused | yes |
| Send messages as the victim (CSRF) | The session token travels in an `Authorization` header, never in a cookie. A cross-site form carries no token and gets 401 | yes |
| DNS rebinding: point `evil.example` at the server so the browser treats it as same-origin | Requests whose `Host` is not an IP address, `localhost` or this machine's name get 421. Over HTTPS the certificate would not match either | yes |
| Inject script through a profile name, message or file (XSS) | The frontend never turns text into HTML: no `innerHTML`, `eval` or inline scripts in any of the 21 scripts. The Content-Security-Policy only allows the server's own scripts. Uploaded files are served as `application/octet-stream` with `nosniff` | yes |
| Load the messenger in a hidden frame (clickjacking) | `X-Frame-Options: DENY` and `frame-ancestors 'none'` | yes |
| Read server files through `../` paths | Paths are resolved and must stay inside `static/`. 14 traversal tricks (encoded, backslash, drive letters, null byte) all get 404 | yes |

### 3. Password guessing and stolen sessions

| Attack | Defence | Tested |
|---|---|---|
| Learn the password from the server | The browser turns the password into keys with PBKDF2 (300 000 iterations). Only a derived login key is sent, and the server stores a salted, slow hash of that | yes |
| Guess one account's password | After 10 wrong guesses, that account is locked for 15 minutes, from every address. Each wrong guess also takes 0.4 s | yes |
| Try one common password on many accounts | After 20 failures, an address is cut off for 15 minutes. Other devices are unaffected | yes |
| Dodge the limit with `X-Forwarded-For` | The server uses the real TCP address and ignores such headers | yes |
| Find out who has an account | Unknown usernames get a fake but stable salt. The error message and the timing are the same as for a wrong password (measured difference: about 1 ms) | yes |
| Use tokens from a stolen copy of the database | Sessions are stored as SHA-256 hashes, and a hash does not work as a token | yes |
| Reuse an old token | Logging out deletes the session. Sessions expire after 30 days. Tokens are 256-bit random values | yes |
| Create thousands of accounts | 20 sign-ups per address per hour | yes |

### 4. A signed-up user poking at chats they are not in

Anyone on the network can create an account, so a registered user ("mallory") is also an attacker.
Every endpoint checks membership. The suite tries each attack and expects 403 or 404:

- reading, posting into or guessing the ids of others' chats;
- downloading their photos;
- adding themself to a group;
- renaming a group or switching it to a breakable cipher;
- removing members, deleting others' messages, voting in or closing others' polls;
- sending typing notices.

It also checks these:

- **Sender.** The sender of a message is always the signed-in account. A forged `sender` field is
  ignored.
- **Message keys.** If an envelope wraps the message key for someone outside the chat, the server
  refuses it (409).
- **Live updates.** The live stream sends each event only to that chat's members. An outsider never
  sees other people's messages, polls or group names.
- **Eve console.** `/eve` and its live feed open only on the server's own machine, unless the server
  is started with `--eve-remote`. Otherwise anyone on the Wi-Fi could watch who talks to whom. The
  check runs on the resolved file, so tricks like `/static/JS/EVE.JS` on Windows do not get round it.

### 5. Knocking the server over

| Attack | Defence | Tested |
|---|---|---|
| Slowloris: open connections and send headers very slowly | Each request must arrive within 30 s, and the TLS handshake within 10 s | yes |
| Slow body: promise 1000 bytes, send 4 | Same timeout | yes |
| Connection flood | At most 40 connections per address. Others are still served during the flood | yes |
| Negative, huge or non-numeric `Content-Length`; chunked bodies | Refused at once (400 or 411). Before the review, a negative length hung a thread forever | yes |
| Huge bodies | Bodies over 2 MB of JSON, or uploads over 10 MB, are refused before they are read | yes |
| JSON nested a million levels deep, numbers with 100 000 digits | Clean 400. Before the review, deep nesting crashed the request | yes |
| Very long request lines, hundreds of headers, random bytes | Refused, and the server keeps running | yes |
| Message, poll or upload spam | 120 messages and polls, and 30 uploads, per account per minute | yes |
| Many logins at once to freeze everyone | Password hashing runs outside the server's global lock. Before the review, a burst of logins blocked every user | by design |

### 6. The server itself

This is the attacker the project is about, and `/eve` plays it. End-to-end encryption means a curious
or compromised server cannot read messages in the strong schemes. It can still do these things:

- **See metadata:** who talks to whom, when, and how much.
- **Hand a user a false public key.** Comparing security codes in the chat info detects that.
- **Serve different JavaScript.** Every web-based messenger has this weakness.
- **Forge senders in some schemes.** See below.

### 7. On a public host, behind a proxy (Render)

On Render (`render.yaml`), Render's proxy serves HTTPS with a real certificate and forwards each
request to the app over plain HTTP. That changes four things:

| Concern | What the server does | Tested |
|---|---|---|
| Every connection now comes from the proxy, so per-address limits would treat all visitors as one | With `--trust-proxy N`, the client's address comes from `X-Forwarded-For`. Render appends to that header rather than replacing it, so a visitor can write anything at its start. The server counts N entries from the right and never trusts the first one | yes |
| Counting the wrong number of hops | On Render the header ends `visitor, Cloudflare edge, Render balancer`, so `render.yaml` uses `--trust-proxy 3`. With 1, the server would see Render's balancers, which change from one request to the next: visitors would share limits and one person could spread requests across them | yes |
| The connection itself comes from this machine (Render's sidecar) | `/eve` without `--eve-remote` is only for visitors the proxies record as local. A request with too short an `X-Forwarded-For` is refused, not treated as local | yes |
| The per-address connection cap would cap the proxy itself | Lifted behind a proxy. Holding back connection floods is then the proxy's job | yes |
| The DNS-rebinding check would refuse the public name | Render's `RENDER_EXTERNAL_HOSTNAME` is accepted automatically. `--allow-host` adds a custom domain | yes |
| Render's health checker may use an internal host name | `/api/health` skips the host check. It reveals nothing | yes |

Never use `--trust-proxy` when clients connect directly: anyone could then choose their own address.
The hop count was measured in December 2026. If Render adds a proxy, the access log will show
Cloudflare or `10.x` addresses instead of visitors' own; if it removes one, a visitor could choose
their own address. Check the access log after a platform change.

On the public demo, `/eve` is open on purpose (`--eve-remote`): showing what the server sees is the
point of the project. Anyone can watch who talks to whom and when. Don't use a password there that
you use anywhere else. Free Render services sleep after 15 idle minutes and lose their database when
they do.

### 8. Details asked at sign-up

Sign-up asks for a full name, an age (13 or over) and a Gmail address or contact number, so that one
person does not open several accounts. Collecting these makes the server a target for them, so it keeps
as little as it can:

| Concern | What the server does | Tested |
|---|---|---|
| The same person signs up twice with the address or number written differently | Both are normalised first. Gmail ignores dots and `+tags` and treats `googlemail.com` as `gmail.com`. Numbers become `+<country code><number>`, and one written without a country code is taken as Indian (+91), with or without the leading 0 | yes |
| A copied database would hand out everyone's email address and phone number | The server stores only an HMAC-SHA-256 of each, keyed with `data/contact.key` (or `WGRAM_CONTACT_KEY`), plus a masked hint such as `j•••e@gmail.com` for the owner | yes |
| Other users or the public Eve console would see them | Age and the hints go only to the account's owner. Other users get the name, as before. Eve gets neither | yes |
| An account from before this change | Still signs in. Its age and contact details are empty | yes |

What this does not do:

- **Without Sign in with Google, the address or number is not verified.** Anyone can type an address
  that is not theirs. With it (section 9) the Gmail address is verified, but someone set on a second
  account can still use a second Google account. Phone numbers are never verified: that would take a
  code sent by SMS.
- **Sign-up reveals whether an address or number is taken.** That is what refusing a duplicate means.
  The per-address sign-up limit (20 an hour) slows down anyone checking a list.
- **Phone numbers are guessable if the key leaks too.** Indian mobile numbers are only ten digits, so
  with both the database and `contact.key` an attacker could try them all. Keep the key apart from
  backups of the database. If the key is lost, the stored hashes no longer match, and old addresses
  could sign up again.

### 9. Sign in with Google

When `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are set, sign-up proves the Gmail address with
Google (the OAuth 2.0 authorization-code flow with PKCE, and OpenID Connect) instead of taking it as
typed. Setup is in the [README](README.md#sign-in-with-google).

| Concern | What the server does | Tested |
|---|---|---|
| Google's script would run in the pages that hold the private keys | None does. The browser leaves for Google's own page and comes back to `/auth/google/callback`. The Content-Security-Policy is unchanged | by design |
| Someone signs up with an address they don't own | The address comes only from an ID token signed by Google, with `email_verified` true. A typed address is refused while Google is on | yes |
| A forged or altered ID token | The server checks the RS256 signature itself against Google's published keys, rebuilding the whole PKCS #1 v1.5 block rather than parsing it, and refuses keys under 2048 bits. A bad signature, an unknown key id or `alg: none` is refused | yes |
| A real token meant for another app, or a stale one | `iss` must be Google, `aud` this server's client ID, and `exp` in the future | yes |
| A sign-in started by an attacker and finished in the victim's browser (login CSRF), or a replayed answer | `state`, `nonce` and the PKCE verifier are random per attempt and kept in a sealed (HMAC-signed), HttpOnly, `SameSite=Lax` cookie that expires in 10 minutes and is scoped to `/auth/google`. An answer whose state does not match is refused before Google is contacted. The token's `nonce` must match too | yes |
| A stolen authorization code | Useless without the PKCE verifier and the client secret. Google accepts each code once | yes |
| Codes or tickets in logs | The callback's query string is not logged. The client secret is read only from the environment, so it never appears in the process list | yes |
| Forging the proof handed to the sign-up form | The callback passes a ticket in the URL fragment (never sent to servers, removed from the address bar at once). It is sealed with a key derived from the server's secret and expires after 30 minutes. A forged or altered ticket is refused | yes |
| One Gmail address, two accounts | The verified address goes through the same normalising and unique index as in section 8, so `J.Doe@gmail.com` and `jdoe@googlemail.com` are one account | yes |

Logging in still takes the username and password, not Google. The password derives the key that
unlocks the private keys stored on the server. If Google could log someone in, the server (or anyone
with that Google account) would hold everything needed to read their messages.

The suite stands in for Google with a local server that signs tokens with its own 2048-bit RSA key,
so the checks need no network and no Google account. What that does not cover is Google's real
consent screen and its rules for redirect URIs; try one real sign-up after setting it up.

## What the review found and fixed

| Found | Fixed |
|---|---|
| No limit on login attempts | Per-account and per-address limits, with `Retry-After` |
| Password hashing ran while holding the global lock, so a burst of logins froze the server | Hashing runs outside the lock |
| A negative `Content-Length` made the server wait forever; chunked bodies hung | Strict `Content-Length` parsing, chunked bodies refused |
| No timeouts, so slow clients could hold every thread | 30 s request timeout, 10 s TLS handshake |
| No cap on connections | 40 per address, listen backlog 128 |
| Deeply nested JSON crashed the request | Answered with 400 |
| `/eve` and its live feed were open to the whole Wi-Fi | Server's own machine only; `--eve-remote` to open it |
| Session tokens stored as plain text, never expiring | Stored as SHA-256 hashes, 30-day expiry |
| DNS rebinding possible when serving plain HTTP | `Host` check; `--allow-host NAME` adds a name |
| `Server` header revealed the Python version | Version removed |

## Check it with other tools

Only test servers you run yourself.

- **Wireshark.** Capture on the Wi-Fi interface with the filter `tcp.port == 8765`, then send a
  message from a phone:
  - with `--https`, you see only TLS records;
  - without it, you see the JSON, including the `Authorization: Bearer` token.

  This makes a good before-and-after demonstration for the report.
- **TLS configuration.** Either tool lists the protocol versions and ciphers the server accepts:
  - `nmap --script ssl-enum-ciphers -p 8765 <address>`
  - `testssl.sh https://<address>:8765`
- **OWASP ZAP.** A baseline scan crawls the app and reports missing headers and common web flaws:
  `docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://<address>:8765`
- **The browser console, from another site.** Open any other website and run
  `fetch("https://<address>:8765/api/health")`. The browser blocks the response (a CORS error), which
  is what stops a malicious page from reading your chats.
- **curl.** For example, the attack that used to hang the server:

  ```
  curl -k -X POST -H "Content-Length: -1" https://127.0.0.1:8765/api/login
  ```

  It now answers `400 invalid Content-Length` at once. On Windows, type `curl.exe` in PowerShell
  (plain `curl` there is a different command). If it complains about revocation, add
  `--ssl-no-revoke`.

## What is still not protected

- **Plain HTTP.** Without `--https`, the network protections in section 1 do not apply. Anyone on the
  Wi-Fi can read session tokens and change the JavaScript.
- **No HSTS.** HSTS would make browsers refuse `http://` for good. With a private certificate authority,
  it would also lock out every device that has not installed the CA. So the first `http://` visit can
  be intercepted (SSL stripping). Bookmark the `https://` address.
- **Sender authenticity in RSA, Rabin, EC-ElGamal and Paillier chats rests on the server.** These
  schemes lock the message key with the recipients' public keys, which anyone can do, and nothing is
  signed. Other users cannot forge a sender, because the server sets it from the session. A malicious
  server could, though. ECDH and DH chats do not have this gap: the lock comes from a secret only the
  sender and that recipient share. The fix is to sign each envelope, for example with ECDSA over the
  body and the key list.
- **The lockout can be abused.** Ten wrong guesses lock an account for 15 minutes for everyone,
  including its owner. That is the price of stopping guessing. Real services add CAPTCHAs, or trust
  devices that have signed in before.
- **Limits are per address and kept in memory.** An attacker with many addresses gets more tries.
  Devices behind one router share a limit. A restart clears the counters.
- **Not built for the open internet.** Python's `http.server` is fine for a classroom or home network.
  For anything public, put it behind a hardened reverse proxy (nginx, Caddy) with a real certificate.
- **Metadata, forward secrecy, offline password guessing and timing.** See the
  [Limitations](README.md#limitations) section of the README:
  - the server sees who talks to whom;
  - stolen long-term keys decrypt past messages;
  - a copied database allows offline guessing against weak passwords;
  - `BigInt` arithmetic is not constant-time.
- **Weak schemes are weak on purpose.** The report-curve schemes, Affine and Hill exist to be broken
  in `/eve`.
