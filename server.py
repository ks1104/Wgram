#!/usr/bin/env python3
"""
Wgram (Encrypting Equations Messenger): server.

A messaging server in the style of WhatsApp or Telegram, with one rule: it never sees a message.
Everything is encrypted in the sender's browser (static/js/crypto/) and decrypted in the
recipients' browsers. The server stores and relays:

  • accounts: username, display name, public keys, and the user's private keys *encrypted with a
    key derived from their password* (it cannot open them; the password never reaches it);
  • chats and memberships, delivery and read receipts, presence, typing notifications;
  • message envelopes and attachments as ciphertext;
  • secret-sum polls, where it multiplies Paillier ciphertexts without decrypting them.

Everything it holds is mirrored at /eve, the eavesdropper console, on this machine only (open it to
other devices with --eve-remote, disable it with --no-eve). Defences against outside attackers, and
the attack suite that checks them, are described in SECURITY.md.

Standard library only (SQLite for storage, OpenSSL's command-line tool to make a certificate):
    python server.py                            # http://127.0.0.1:8000
    python server.py --host 0.0.0.0 --https     # https://, reachable from your network
"""

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from math import gcd
from urllib.parse import parse_qs, urlencode, urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(ROOT, "static")
EVE_FILES = {os.path.normcase(os.path.realpath(os.path.join(STATIC_DIR, *p)))
             for p in (("eve.html",), ("js", "eve.js"), ("css", "eve.css"))}

USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")
HEX_RE = re.compile(r"^[0-9a-f]+$")
SCHEMES = {"aes-ecdh", "aes-dh", "rsa", "rabin", "eceg", "paillier", "aes-ecdh-toy", "eceg-toy", "affine", "hill"}
DIRECT_ONLY = {"affine", "hill"}  # classical ciphers encrypt the text itself, so they need exactly two people
DEFAULT_SCHEME = "aes-ecdh"
DEFAULT_ITERATIONS = 300_000
MAX_JSON = 2 * 1024 * 1024
MAX_ENVELOPE = 512 * 1024
MAX_ATTACHMENT = 10 * 1024 * 1024
MAX_GROUP = 64
MIN_CONTRIBUTIONS = 2  # a "sum" of one number would hand it straight to the poll owner
KEEPALIVE_SECONDS = 15
PAGE_SIZE = 50
REQUEST_TIMEOUT = 30  # seconds a client may stay silent while sending a request (slow-client attacks)
MAX_CONNECTIONS_PER_IP = 40  # one browser tab uses 1 live stream + a few requests at a time
SESSION_DAYS = 30

# Sliding-window limits, (events, seconds). Failed logins are limited per address and per username,
# so neither guessing many passwords for one account nor one password across many accounts is fast.
LIMITS = {
    "login-ip": (20, 15 * 60),
    "login-user": (10, 15 * 60),
    "register-ip": (20, 60 * 60),
    "google-ip": (30, 60 * 60),
    "send-user": (120, 60),
    "upload-user": (30, 60),
}

MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json",
    ".webmanifest": "application/manifest+json",
}

# Scripts only from this origin: an end-to-end encrypted web app is only as safe as the code it runs.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' blob: data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  username TEXT PRIMARY KEY, display_name TEXT NOT NULL, about TEXT NOT NULL DEFAULT '',
  salt TEXT NOT NULL, iterations INTEGER NOT NULL, auth_hash TEXT NOT NULL, auth_salt TEXT NOT NULL,
  bundle TEXT NOT NULL, fingerprint TEXT NOT NULL, vault TEXT NOT NULL,
  created REAL NOT NULL, last_seen REAL,
  age INTEGER, email_index TEXT, phone_index TEXT, contact_hint TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, username TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS chats (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, title TEXT, scheme TEXT NOT NULL,
  direct_key TEXT UNIQUE, created_by TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS members (
  chat_id INTEGER NOT NULL, username TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member',
  joined REAL NOT NULL, joined_after INTEGER NOT NULL DEFAULT 0,
  delivered_id INTEGER NOT NULL DEFAULT 0, read_id INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (chat_id, username));
CREATE INDEX IF NOT EXISTS members_user ON members(username);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER NOT NULL, sender TEXT NOT NULL,
  kind TEXT NOT NULL, envelope TEXT, system TEXT, cid TEXT, ts REAL NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS messages_chat ON messages(chat_id, id);
CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY, chat_id INTEGER NOT NULL, uploader TEXT NOT NULL, size INTEGER NOT NULL,
  data BLOB NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS polls (
  msg_id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL, owner TEXT NOT NULL, n TEXT NOT NULL,
  votes TEXT NOT NULL DEFAULT '{}', product TEXT NOT NULL DEFAULT '1', closed INTEGER NOT NULL DEFAULT 0,
  result TEXT, proof_r TEXT);
"""


class ApiError(Exception):
    def __init__(self, status, message, extra=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.extra = extra or {}


def now():
    return time.time() * 1000


def token_hash(token):
    """Sessions are stored as hashes, so a copied database does not hand out working logins."""
    return hashlib.sha256(token.encode()).hexdigest()


class RateLimiter:
    """Sliding-window counters keyed by (kind, who)."""

    def __init__(self):
        self.events = {}
        self.lock = threading.Lock()

    def retry_after(self, kind, key):
        limit, window = LIMITS[kind]
        t = time.time()
        with self.lock:
            q = self.events.get((kind, key))
            if not q:
                return 0
            while q and q[0] <= t - window:
                q.popleft()
            if not q:
                del self.events[(kind, key)]
                return 0
            return 0 if len(q) < limit else int(q[0] + window - t) + 1

    def hit(self, kind, key):
        t = time.time()
        with self.lock:
            if len(self.events) > 5000:  # forget counters that have gone quiet, so memory stays bounded
                oldest = t - max(w for _, w in LIMITS.values())
                for k in [k for k, q in self.events.items() if q[-1] <= oldest]:
                    del self.events[k]
            self.events.setdefault((kind, key), deque()).append(t)

    def check(self, kind, key, hit=False):
        wait = self.retry_after(kind, key)
        if wait:
            raise ApiError(HTTPStatus.TOO_MANY_REQUESTS, f"too many attempts, try again in {wait} s", {"retry_after": wait})
        if hit:
            self.hit(kind, key)


def req_str(body, key, max_len, required=True):
    v = body.get(key)
    if v is None and not required:
        return None
    if not isinstance(v, str) or (required and not v.strip()):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"'{key}' is required")
    v = v.strip()
    if len(v) > max_len:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"'{key}' is too long (max {max_len})")
    return v


def req_hex(body, key, length=None, max_len=8192):
    v = body.get(key)
    if not isinstance(v, str) or not HEX_RE.match(v) or len(v) > max_len or (length and len(v) != length):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"'{key}' must be lower-case hex")
    return v


def req_int(body, key):
    v = body.get(key)
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"'{key}' must be a non-negative integer")
    return v


# ---------------------------------------------------------------------- contact details at sign-up
# An email address or phone number is asked for only so that one person does not end up with several
# accounts. The server keeps a keyed hash of each (enough to spot a repeat), a masked hint for the
# owner, and never the address or number itself.

MIN_AGE, MAX_AGE = 13, 120
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,24}$")
GMAIL_DOMAINS = {"gmail.com", "googlemail.com"}


def normalize_email(raw):
    """Lower-case it, and for Gmail drop dots and +tags: Gmail delivers j.doe+x@gmail.com and
    jdoe@googlemail.com to the same inbox as jdoe@gmail.com, so they are one person."""
    e = raw.strip().lower()
    if len(e) > 254 or not EMAIL_RE.match(e):
        raise ApiError(HTTPStatus.BAD_REQUEST, "enter a valid email address, like name@gmail.com")
    local, domain = e.rsplit("@", 1)
    if domain in GMAIL_DOMAINS:
        local, domain = local.split("+", 1)[0].replace(".", ""), "gmail.com"
        if not local:
            raise ApiError(HTTPStatus.BAD_REQUEST, "enter a valid email address, like name@gmail.com")
    return f"{local}@{domain}"


def normalize_phone(raw):
    """The number in international form, +<country code><number>. A number written without a country
    code is taken as Indian (+91), with or without the leading 0."""
    s = raw.strip()
    bad = ApiError(HTTPStatus.BAD_REQUEST, "enter a valid phone number, like +91 98765 43210")
    if not s or re.search(r"[^\d+\s().-]", s) or "+" in s[1:]:
        raise bad
    digits = re.sub(r"\D", "", s)
    if s.startswith("+"):
        pass
    elif s.startswith("00"):
        digits = digits[2:]
    elif len(digits) == 10:
        digits = "91" + digits
    elif len(digits) == 11 and digits.startswith("0"):
        digits = "91" + digits[1:]
    elif len(digits) == 12 and digits.startswith("91"):
        pass
    else:
        raise ApiError(HTTPStatus.BAD_REQUEST, "add the country code, like +91 98765 43210")
    if not 8 <= len(digits) <= 15 or digits.startswith("0"):
        raise bad
    if digits.startswith("91") and not re.fullmatch(r"91[6-9]\d{9}", digits):  # country codes are prefix-free
        raise ApiError(HTTPStatus.BAD_REQUEST, "an Indian mobile number has 10 digits and starts with 6, 7, 8 or 9")
    return "+" + digits


def mask_email(e):
    local, domain = e.split("@", 1)
    return f"{local[0]}•••{local[-1] if len(local) > 1 else ''}@{domain}"


def mask_phone(p):
    if p.startswith("+91"):
        return "+91 ••••••" + p[-4:]
    return "+" + "•" * (len(p) - 5) + p[-4:]


def load_contact_key(db_path):
    """The key for the contact hashes lives outside the database (or in WGRAM_CONTACT_KEY), so a copied
    database alone cannot be searched for a given phone number."""
    env = os.environ.get("WGRAM_CONTACT_KEY")
    if env:
        return hashlib.sha256(env.encode()).digest()
    path = os.path.join(os.path.dirname(os.path.abspath(db_path)), "contact.key")
    for _ in range(2):
        try:
            with open(path, "rb") as f:
                key = f.read()
            if len(key) == 32:
                return key
            raise RuntimeError(f"{path} is damaged; delete it only together with the database")
        except FileNotFoundError:
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                continue  # another server process made it first
            with os.fdopen(fd, "wb") as f:
                f.write(secrets.token_bytes(32))
    raise RuntimeError(f"could not create {path}")


# ---------------------------------------------------------------------- Sign in with Google
# Used to confirm the Gmail address at sign-up. The browser goes to Google's own page and comes back:
# no Google script ever runs in Wgram's pages, which hold the private keys. The server trades the one-time
# code for Google's ID token and checks its RS256 signature itself, with the same modular exponentiation
# as the project's RSA. Signing in to Wgram afterwards still takes the password: it unlocks the keys.

GOOGLE_AUTH_URL = os.environ.get("WGRAM_GOOGLE_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth")
GOOGLE_TOKEN_URL = os.environ.get("WGRAM_GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token")
GOOGLE_JWKS_URL = os.environ.get("WGRAM_GOOGLE_JWKS_URL", "https://www.googleapis.com/oauth2/v3/certs")
# (Those three overrides exist only so the test suite can stand in for Google.)
GOOGLE_ISSUERS = {"https://accounts.google.com", "accounts.google.com"}
OAUTH_COOKIE = "wg_oauth"
OAUTH_SECONDS = 600     # to finish signing in at Google
TICKET_SECONDS = 1800   # to finish the sign-up form after that
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def rs256_verify(signed, signature, n, e):
    """RSASSA-PKCS1-v1_5 with SHA-256: s^e mod n must be exactly 00 01 FF..FF 00 DigestInfo SHA-256(signed).
    The whole expected block is rebuilt and compared, rather than parsed, which is the safe way."""
    k = (n.bit_length() + 7) // 8
    if k < 256 or len(signature) != k:  # Google's keys are 2048-bit; refuse anything weaker
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    t = SHA256_DIGEST_INFO + hashlib.sha256(signed).digest()
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return hmac.compare_digest(pow(s, e, n).to_bytes(k, "big"), expected)


class GoogleError(Exception):
    """A Google sign-in that must be refused. The message is shown to the person signing up."""


class GoogleSignIn:
    def __init__(self, client_id, client_secret, key):
        self.client_id, self.client_secret, self.key = client_id, client_secret, key
        self.jwks, self.jwks_time, self.lock = {}, 0.0, threading.Lock()

    def seal(self, purpose, obj):
        """A value the browser carries but cannot change or forge: JSON plus an HMAC over it."""
        body = b64url(json.dumps(obj, separators=(",", ":")).encode())
        return body + "." + b64url(hmac.new(self.key, f"{purpose}.{body}".encode(), hashlib.sha256).digest())

    def unseal(self, purpose, blob):
        try:
            body, mac = str(blob).split(".")
            good = b64url(hmac.new(self.key, f"{purpose}.{body}".encode(), hashlib.sha256).digest())
            obj = json.loads(unb64url(body)) if hmac.compare_digest(mac, good) else None
        except (ValueError, TypeError):
            return None
        return obj if isinstance(obj, dict) and isinstance(obj.get("exp"), (int, float)) and obj["exp"] > time.time() else None

    def start(self, redirect_uri):
        """Google's sign-in address, and the cookie that ties the answer to this browser (state, nonce,
        PKCE verifier). Sealed, so the server keeps nothing between the two steps."""
        state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
        url = GOOGLE_AUTH_URL + "?" + urlencode({
            "client_id": self.client_id, "redirect_uri": redirect_uri, "response_type": "code",
            "scope": "openid email", "state": state, "nonce": nonce, "prompt": "select_account",
            "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"})
        cookie = self.seal("oauth", {"state": state, "nonce": nonce, "verifier": verifier, "redirect_uri": redirect_uri,
                                     "exp": time.time() + OAUTH_SECONDS})
        return url, cookie

    def finish(self, query, cookie):
        """Google's answer at the callback. Returns the verified, normalised email address."""
        flow = self.unseal("oauth", cookie)
        if not flow or not hmac.compare_digest(str(query.get("state", "")), str(flow.get("state"))):
            raise GoogleError("that Google sign-in was not started in this browser, or took too long; try again")
        if query.get("error"):
            raise GoogleError("Google sign-in was cancelled" if query["error"] == "access_denied" else "Google refused the sign-in")
        if not query.get("code"):
            raise GoogleError("Google sent no sign-in code; try again")
        reply = self._fetch(GOOGLE_TOKEN_URL, {
            "code": query["code"], "client_id": self.client_id, "client_secret": self.client_secret,
            "redirect_uri": flow["redirect_uri"], "grant_type": "authorization_code", "code_verifier": flow["verifier"]})
        claims = self.verify_id_token(reply.get("id_token"), flow["nonce"])
        try:
            return normalize_email(claims["email"])
        except ApiError as e:
            raise GoogleError(e.message)

    def verify_id_token(self, token, nonce):
        try:
            head_b, body_b, sig_b = str(token).split(".")
            head, claims, sig = json.loads(unb64url(head_b)), json.loads(unb64url(body_b)), unb64url(sig_b)
        except (ValueError, TypeError):
            raise GoogleError("Google's answer could not be read")
        if not isinstance(head, dict) or not isinstance(claims, dict) or head.get("alg") != "RS256":
            raise GoogleError("Google's answer was not signed the expected way")
        key = self._key(head.get("kid"))
        if not key or not rs256_verify(f"{head_b}.{body_b}".encode(), sig, *key):
            raise GoogleError("Google's signature on the answer did not check out")
        t = time.time()
        if claims.get("iss") not in GOOGLE_ISSUERS or claims.get("aud") != self.client_id:
            raise GoogleError("that answer from Google was meant for another app")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < t - 60 or claims.get("iat", 0) > t + 300:
            raise GoogleError("Google's answer has expired; try again")
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise GoogleError("that answer belongs to another sign-in; try again")
        if claims.get("email_verified") not in (True, "true") or not isinstance(claims.get("email"), str) or not claims.get("sub"):
            raise GoogleError("Google has not verified that account's email address")
        return claims

    def _key(self, kid):
        """Google's current public keys, cached for an hour; fetched again for a key we have not seen
        (Google rotates them), but at most once a minute."""
        with self.lock:
            age = time.time() - self.jwks_time
            if (kid not in self.jwks and age > 60) or age > 3600:
                try:
                    self.jwks = {k["kid"]: (int.from_bytes(unb64url(k["n"]), "big"), int.from_bytes(unb64url(k["e"]), "big"))
                                 for k in self._fetch(GOOGLE_JWKS_URL).get("keys", []) if k.get("kty") == "RSA" and k.get("kid")}
                except (KeyError, TypeError, ValueError, AttributeError):
                    raise GoogleError("Google's public keys could not be read; try again")
                self.jwks_time = time.time()
            return self.jwks.get(kid)

    def _fetch(self, url, form=None):
        req = urllib.request.Request(url, data=urlencode(form).encode() if form is not None else None,
                                     headers={"Accept": "application/json", "User-Agent": "Wgram"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                reply = json.loads(r.read(1_000_000))
        except urllib.error.HTTPError:
            raise GoogleError("Google did not accept the sign-in code; try again")  # e.g. a code used twice
        except (OSError, ValueError):
            raise GoogleError("could not reach Google; try again in a moment")
        if not isinstance(reply, dict):
            raise GoogleError("Google's answer could not be read")
        return reply

    def ticket(self, email):
        """Proof for /api/register that Google confirmed this address. Carried in the page's URL fragment."""
        return self.seal("ticket", {"email": email, "exp": time.time() + TICKET_SECONDS})

    def read_ticket(self, blob):
        t = self.unseal("ticket", blob)
        if not t or not isinstance(t.get("email"), str):
            raise ApiError(HTTPStatus.BAD_REQUEST, "your Google check has expired; verify your Gmail again")
        return t["email"]


class Hub:
    """All server state. SQLite holds what must survive a restart; queues fan events out to streams."""

    def __init__(self, db_path, eve_enabled=True, eve_remote=False):
        self.lock = threading.RLock()
        self.eve_enabled = eve_enabled
        self.eve_remote = eve_remote
        self.limiter = RateLimiter()
        self.google = None  # a GoogleSignIn when GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are set
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        # Databases from before sign-up asked for age and contact details: add the columns. Their
        # accounts keep working without them.
        cols = {r["name"] for r in self.db.execute("PRAGMA table_info(users)")}
        for col, decl in (("age", "INTEGER"), ("email_index", "TEXT"), ("phone_index", "TEXT"),
                          ("contact_hint", "TEXT NOT NULL DEFAULT '{}'")):
            if col not in cols:
                self.db.execute(f"ALTER TABLE users ADD COLUMN {col} {decl}")
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users(email_index)")  # NULLs may repeat
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_phone ON users(phone_index)")
        self.contact_key = load_contact_key(db_path)
        row = self.db.execute("SELECT v FROM meta WHERE k = 'secret'").fetchone()
        if row:
            self.secret = bytes.fromhex(row["v"])
        else:
            self.secret = secrets.token_bytes(32)
            self.db.execute("INSERT INTO meta (k, v) VALUES ('secret', ?)", (self.secret.hex(),))
            self.db.commit()
        # Older databases kept session tokens in the clear: replace each by its hash.
        for row in self.db.execute("SELECT token FROM sessions").fetchall():
            if not re.fullmatch(r"[0-9a-f]{64}", row["token"]):
                self.db.execute("UPDATE sessions SET token = ? WHERE token = ?", (token_hash(row["token"]), row["token"]))
        self.db.execute("DELETE FROM sessions WHERE created < ?", (now() - SESSION_DAYS * 86400_000,))
        self.db.commit()
        self.streams = {}  # username -> set of queues (one per open tab)
        self.eve_streams = set()

    # ------------------------------------------------------------------ db helpers

    def all(self, sql, args=()):
        return self.db.execute(sql, args).fetchall()

    def one(self, sql, args=()):
        return self.db.execute(sql, args).fetchone()

    def run(self, sql, args=()):
        return self.db.execute(sql, args)

    # ------------------------------------------------------------------ views

    def online(self, username):
        return bool(self.streams.get(username))

    def user_view(self, u):
        return {
            "username": u["username"],
            "display_name": u["display_name"],
            "about": u["about"],
            "fingerprint": u["fingerprint"],
            "bundle": json.loads(u["bundle"]),
            "online": self.online(u["username"]),
            "last_seen": u["last_seen"],
            "created": u["created"],
        }

    def me_view(self, u):
        """A user's own record: the public one plus what only they may see. Never pushed to others or Eve."""
        v = self.user_view(u)
        v["private"] = {"age": u["age"], "contact": json.loads(u["contact_hint"] or "{}")}
        return v

    def users_view(self):
        return [self.user_view(u) for u in self.all("SELECT * FROM users ORDER BY created")]

    @staticmethod
    def message_view(m):
        return {
            "id": m["id"],
            "chat_id": m["chat_id"],
            "sender": m["sender"],
            "kind": m["kind"],
            "envelope": json.loads(m["envelope"]) if m["envelope"] else None,
            "system": json.loads(m["system"]) if m["system"] else None,
            "cid": m["cid"],
            "ts": m["ts"],
            "deleted": bool(m["deleted"]),
            "size": m["size"],
        }

    def members_of(self, chat_id):
        return self.all("SELECT * FROM members WHERE chat_id = ? ORDER BY joined", (chat_id,))

    def member_names(self, chat_id):
        return [m["username"] for m in self.members_of(chat_id)]

    def chat_view(self, chat, for_user=None):
        members = self.members_of(chat["id"])
        view = {
            "id": chat["id"],
            "kind": chat["kind"],
            "title": chat["title"],
            "scheme": chat["scheme"],
            "created_by": chat["created_by"],
            "created": chat["created"],
            "members": [
                {"username": m["username"], "role": m["role"], "joined": m["joined"], "joined_after": m["joined_after"],
                 "delivered": m["delivered_id"], "read": m["read_id"]}
                for m in members
            ],
        }
        if for_user:
            me = next((m for m in members if m["username"] == for_user), None)
            after = me["joined_after"] if me else 0
            last = self.one("SELECT * FROM messages WHERE chat_id = ? AND id > ? ORDER BY id DESC LIMIT 1", (chat["id"], after))
            view["last"] = self.message_view(last) if last else None
            view["unread"] = self.one(
                "SELECT COUNT(*) AS c FROM messages WHERE chat_id = ? AND id > ? AND id > ? AND sender != ? "
                "AND kind != 'system' AND deleted = 0",
                (chat["id"], after, me["read_id"] if me else 0, for_user),
            )["c"]
        return view

    def chats_for(self, username):
        rows = self.all("SELECT c.* FROM chats c JOIN members m ON m.chat_id = c.id WHERE m.username = ?", (username,))
        return [self.chat_view(c, username) for c in rows]

    @staticmethod
    def poll_view(p, for_eve=False):
        if not p:
            return None
        votes = json.loads(p["votes"])
        view = {
            "msg_id": p["msg_id"],
            "chat_id": p["chat_id"],
            "owner": p["owner"],
            "n": p["n"],
            "voters": list(votes.keys()),
            "closed": bool(p["closed"]),
            "result": p["result"],
            "proof_r": p["proof_r"],
        }
        # The running product is withheld from users until the owner closes the poll. If it were
        # published after every vote, the owner could decrypt it each time and subtract, recovering
        # every individual number.
        if for_eve or p["closed"]:
            view["product"] = p["product"]
        if for_eve:
            view["votes"] = votes
        return view

    # ------------------------------------------------------------------ fan-out

    def push(self, usernames, event, data):
        for name in set(usernames):
            for q in self.streams.get(name, ()):
                q.put((event, data))

    def push_chat(self, chat_id, event, data, exclude=None):
        self.push([n for n in self.member_names(chat_id) if n != exclude], event, data)

    def push_all(self, event, data):
        self.push(list(self.streams.keys()), event, data)

    def push_eve(self, event, data):
        for q in self.eve_streams:
            q.put((event, data))

    def broadcast_chat(self, chat_id):
        chat = self.one("SELECT * FROM chats WHERE id = ?", (chat_id,))
        for name in self.member_names(chat_id):
            if self.streams.get(name):
                self.push([name], "chat", self.chat_view(chat, name))
        self.push_eve("chat", self.chat_view(chat))

    # ------------------------------------------------------------------ accounts

    def auth(self, token):
        if token and len(token) <= 128:
            s = self.one("SELECT username, created FROM sessions WHERE token = ?", (token_hash(token),))
            if s and s["created"] >= now() - SESSION_DAYS * 86400_000:
                u = self.one("SELECT * FROM users WHERE username = ?", (s["username"],))
                if u:
                    return u
        raise ApiError(HTTPStatus.UNAUTHORIZED, "your session has expired, please sign in again")

    def new_session(self, username):
        token = secrets.token_urlsafe(32)  # 256 random bits
        self.run("INSERT INTO sessions (token, username, created) VALUES (?, ?, ?)", (token_hash(token), username, now()))
        return token

    @staticmethod
    def hash_auth(auth_key_hex, salt_hex):
        return hashlib.pbkdf2_hmac("sha256", bytes.fromhex(auth_key_hex), bytes.fromhex(salt_hex), 20_000).hex()

    def register(self, body, ip):
        self.limiter.check("register-ip", ip, hit=True)
        username = req_str(body, "username", 20).lower()
        if not USERNAME_RE.match(username):
            raise ApiError(HTTPStatus.BAD_REQUEST, "username must be 3–20 characters: a–z, 0–9 or _")
        display = req_str(body, "display_name", 40)
        age = body.get("age")
        if not isinstance(age, int) or isinstance(age, bool) or not 0 < age <= MAX_AGE:
            raise ApiError(HTTPStatus.BAD_REQUEST, "enter your age in years")
        if age < MIN_AGE:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"you must be {MIN_AGE} or older to sign up")
        email = req_str(body, "email", 254, required=False) or None
        phone = req_str(body, "phone", 32, required=False) or None
        ticket = body.get("google_ticket")
        if self.google:  # then the Gmail address must be one Google confirmed; a typed one is not enough
            if not ticket:
                raise ApiError(HTTPStatus.BAD_REQUEST, "verify your Gmail with Google first")
            email = self.google.read_ticket(ticket)
        elif ticket:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Sign in with Google is not set up on this server")
        elif not email and not phone:
            raise ApiError(HTTPStatus.BAD_REQUEST, "give an email address or a phone number")
        else:
            email = normalize_email(email) if email else None
        phone = normalize_phone(phone) if phone else None
        email_index = self.contact_index("email", email)
        phone_index = self.contact_index("phone", phone)
        hint = {k: v for k, v in (("email", email and mask_email(email)), ("phone", phone and mask_phone(phone))) if v}
        if self.google:
            hint["google"] = True
        salt = req_hex(body, "salt", 32)
        iterations = req_int(body, "iterations")
        if not 10_000 <= iterations <= 5_000_000:
            raise ApiError(HTTPStatus.BAD_REQUEST, "iterations out of range")
        auth_key = req_hex(body, "auth_key", 64)
        bundle = body.get("bundle")
        if not isinstance(bundle, dict) or bundle.get("v") != 1 or not all(k in bundle for k in ("rsa", "rabin", "paillier", "dh", "ecdh", "eceg")):
            raise ApiError(HTTPStatus.BAD_REQUEST, "missing public key bundle")
        if not HEX_RE.match(str(bundle["paillier"].get("n", ""))):
            raise ApiError(HTTPStatus.BAD_REQUEST, "bad Paillier key")
        fingerprint = req_str(body, "fingerprint", 64)
        vault = body.get("vault")
        if not isinstance(vault, dict) or not all(isinstance(vault.get(k), str) and HEX_RE.match(vault[k]) for k in ("iv", "ct", "tag")):
            raise ApiError(HTTPStatus.BAD_REQUEST, "missing encrypted key vault")
        auth_salt = secrets.token_hex(16)
        auth_hash = self.hash_auth(auth_key, auth_salt)  # slow on purpose, so not while holding the lock
        with self.lock:
            if self.one("SELECT 1 FROM users WHERE username = ?", (username,)):
                raise ApiError(HTTPStatus.CONFLICT, f"'{username}' is taken, pick another username")
            if email_index and self.one("SELECT 1 FROM users WHERE email_index = ?", (email_index,)):
                raise ApiError(HTTPStatus.CONFLICT, "an account with this email address already exists")
            if phone_index and self.one("SELECT 1 FROM users WHERE phone_index = ?", (phone_index,)):
                raise ApiError(HTTPStatus.CONFLICT, "an account with this phone number already exists")
            self.run(
                "INSERT INTO users (username, display_name, about, salt, iterations, auth_hash, auth_salt, bundle, fingerprint, vault, "
                "created, age, email_index, phone_index, contact_hint) VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (username, display, salt, iterations, auth_hash, auth_salt,
                 json.dumps(bundle), fingerprint, json.dumps(vault), now(), age, email_index, phone_index, json.dumps(hint)),
            )
            token = self.new_session(username)
            self.db.commit()
            row = self.one("SELECT * FROM users WHERE username = ?", (username,))
            user = self.user_view(row)
            self.push_all("user", user)
            self.push_eve("user", user)
            return {"token": token, "user": self.me_view(row)}

    def contact_index(self, kind, value):
        """A keyed hash of a normalised email or phone number: equal for the same person, useless without the key."""
        if not value:
            return None
        return hmac.new(self.contact_key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()

    def prelogin(self, body):
        username = str(body.get("username", "")).strip().lower()
        with self.lock:
            u = self.one("SELECT salt, iterations FROM users WHERE username = ?", (username,))
        if u:
            return {"salt": u["salt"], "iterations": u["iterations"]}
        # Unknown names get a stable fake salt, so this endpoint does not reveal who has an account.
        fake = hmac.new(self.secret, username.encode(), hashlib.sha256).hexdigest()[:32]
        return {"salt": fake, "iterations": DEFAULT_ITERATIONS}

    def login(self, body, ip):
        username = str(body.get("username", "")).strip().lower()[:64]
        auth_key = str(body.get("auth_key", ""))
        self.limiter.check("login-ip", ip)
        self.limiter.check("login-user", username)
        with self.lock:
            u = self.one("SELECT * FROM users WHERE username = ?", (username,))
        # The same slow hash runs for unknown usernames, so timing does not reveal who has an account.
        salt = u["auth_salt"] if u else self.secret.hex()[:32]
        key_ok = bool(HEX_RE.match(auth_key)) and len(auth_key) == 64
        computed = self.hash_auth(auth_key if key_ok else "00" * 32, salt)
        if u and key_ok and hmac.compare_digest(computed, u["auth_hash"]):
            with self.lock:
                token = self.new_session(username)
                self.db.commit()
            return {"token": token, "user": self.me_view(u), "vault": json.loads(u["vault"])}
        self.limiter.hit("login-ip", ip)
        self.limiter.hit("login-user", username)
        time.sleep(0.4)
        raise ApiError(HTTPStatus.UNAUTHORIZED, "wrong username or password")

    def logout(self, token):
        with self.lock:
            self.run("DELETE FROM sessions WHERE token = ?", (token_hash(token),))
            self.db.commit()
        return {"ok": True}

    def update_profile(self, user, body):
        display = req_str(body, "display_name", 40, required=False)
        about = body.get("about")
        if about is not None and (not isinstance(about, str) or len(about) > 140):
            raise ApiError(HTTPStatus.BAD_REQUEST, "about must be at most 140 characters")
        with self.lock:
            if display:
                self.run("UPDATE users SET display_name = ? WHERE username = ?", (display, user["username"]))
            if about is not None:
                self.run("UPDATE users SET about = ? WHERE username = ?", (about.strip(), user["username"]))
            self.db.commit()
            row = self.one("SELECT * FROM users WHERE username = ?", (user["username"],))
            view = self.user_view(row)
            self.push_all("user", view)
            self.push_eve("user", view)
            return {"user": self.me_view(row)}

    # ------------------------------------------------------------------ chats

    def member(self, chat_id, username):
        m = self.one("SELECT * FROM members WHERE chat_id = ? AND username = ?", (chat_id, username))
        if not m:
            raise ApiError(HTTPStatus.FORBIDDEN, "you are not a member of this chat")
        return m

    def chat(self, chat_id):
        c = self.one("SELECT * FROM chats WHERE id = ?", (chat_id,))
        if not c:
            raise ApiError(HTTPStatus.NOT_FOUND, "no such chat")
        return c

    def max_message_id(self):
        return self.one("SELECT COALESCE(MAX(id), 0) AS m FROM messages")["m"]

    def system_message(self, chat_id, actor, data):
        cur = self.run("INSERT INTO messages (chat_id, sender, kind, system, ts) VALUES (?, ?, 'system', ?, ?)",
                       (chat_id, actor, json.dumps(data), now()))
        return self.message_view(self.one("SELECT * FROM messages WHERE id = ?", (cur.lastrowid,)))

    def announce(self, msg, poll=None):
        self.push_chat(msg["chat_id"], "message", {"message": msg, "poll": poll})
        self.push_eve("message", {"message": msg})

    def create_chat(self, user, body):
        me = user["username"]
        kind = body.get("kind")
        with self.lock:
            if kind == "direct":
                other = str(body.get("with", "")).lower()
                if other == me or not self.one("SELECT 1 FROM users WHERE username = ?", (other,)):
                    raise ApiError(HTTPStatus.BAD_REQUEST, "pick someone else to chat with")
                key = "|".join(sorted((me, other)))
                existing = self.one("SELECT * FROM chats WHERE direct_key = ?", (key,))
                if existing:
                    return {"chat": self.chat_view(existing, me)}
                cur = self.run("INSERT INTO chats (kind, scheme, direct_key, created_by, created) VALUES ('direct', ?, ?, ?, ?)",
                               (DEFAULT_SCHEME, key, me, now()))
                chat_id = cur.lastrowid
                for name in (me, other):
                    self.run("INSERT INTO members (chat_id, username, joined) VALUES (?, ?, ?)", (chat_id, name, now()))
                self.db.commit()
                self.broadcast_chat(chat_id)
                return {"chat": self.chat_view(self.chat(chat_id), me)}
            if kind == "group":
                title = req_str(body, "title", 60)
                scheme = body.get("scheme") or DEFAULT_SCHEME
                if scheme not in SCHEMES or scheme in DIRECT_ONLY:
                    raise ApiError(HTTPStatus.BAD_REQUEST, "that encryption scheme cannot be used in groups")
                names = body.get("members")
                if not isinstance(names, list):
                    raise ApiError(HTTPStatus.BAD_REQUEST, "members must be a list")
                others = sorted({str(n).lower() for n in names} - {me})
                if not others:
                    raise ApiError(HTTPStatus.BAD_REQUEST, "add at least one other person")
                if len(others) + 1 > MAX_GROUP:
                    raise ApiError(HTTPStatus.BAD_REQUEST, f"groups are limited to {MAX_GROUP} people")
                for n in others:
                    if not self.one("SELECT 1 FROM users WHERE username = ?", (n,)):
                        raise ApiError(HTTPStatus.BAD_REQUEST, f"no user called '{n}'")
                cur = self.run("INSERT INTO chats (kind, title, scheme, created_by, created) VALUES ('group', ?, ?, ?, ?)",
                               (title, scheme, me, now()))
                chat_id = cur.lastrowid
                after = self.max_message_id()
                self.run("INSERT INTO members (chat_id, username, role, joined, joined_after) VALUES (?, ?, 'admin', ?, ?)",
                         (chat_id, me, now(), after))
                for n in others:
                    self.run("INSERT INTO members (chat_id, username, joined, joined_after) VALUES (?, ?, ?, ?)",
                             (chat_id, n, now(), after))
                msg = self.system_message(chat_id, me, {"type": "created", "actor": me, "title": title, "targets": others})
                self.db.commit()
                self.broadcast_chat(chat_id)
                self.announce(msg)
                return {"chat": self.chat_view(self.chat(chat_id), me)}
        raise ApiError(HTTPStatus.BAD_REQUEST, "kind must be 'direct' or 'group'")

    def update_chat(self, user, chat_id, body):
        me = user["username"]
        with self.lock:
            chat = self.chat(chat_id)
            mem = self.member(chat_id, me)
            if chat["kind"] == "group" and mem["role"] != "admin":
                raise ApiError(HTTPStatus.FORBIDDEN, "only group admins can change group settings")
            notes = []
            if "title" in body:
                if chat["kind"] != "group":
                    raise ApiError(HTTPStatus.BAD_REQUEST, "only groups have titles")
                title = req_str(body, "title", 60)
                if title != chat["title"]:
                    self.run("UPDATE chats SET title = ? WHERE id = ?", (title, chat_id))
                    notes.append({"type": "title", "actor": me, "title": title})
            if "scheme" in body:
                scheme = body.get("scheme")
                if scheme not in SCHEMES:
                    raise ApiError(HTTPStatus.BAD_REQUEST, "unknown encryption scheme")
                if scheme in DIRECT_ONLY and chat["kind"] != "direct":
                    raise ApiError(HTTPStatus.BAD_REQUEST, "classical ciphers work in one-to-one chats only")
                if scheme != chat["scheme"]:
                    self.run("UPDATE chats SET scheme = ? WHERE id = ?", (scheme, chat_id))
                    notes.append({"type": "scheme", "actor": me, "scheme": scheme})
            msgs = [self.system_message(chat_id, me, n) for n in notes]
            self.db.commit()
            self.broadcast_chat(chat_id)
            for m in msgs:
                self.announce(m)
            return {"chat": self.chat_view(self.chat(chat_id), me)}

    def add_members(self, user, chat_id, body):
        me = user["username"]
        with self.lock:
            chat = self.chat(chat_id)
            if chat["kind"] != "group":
                raise ApiError(HTTPStatus.BAD_REQUEST, "people can only be added to groups")
            if self.member(chat_id, me)["role"] != "admin":
                raise ApiError(HTTPStatus.FORBIDDEN, "only group admins can add people")
            names = body.get("usernames")
            if not isinstance(names, list) or not names:
                raise ApiError(HTTPStatus.BAD_REQUEST, "usernames must be a non-empty list")
            current = set(self.member_names(chat_id))
            new = sorted({str(n).lower() for n in names} - current)
            if len(current) + len(new) > MAX_GROUP:
                raise ApiError(HTTPStatus.BAD_REQUEST, f"groups are limited to {MAX_GROUP} people")
            for n in new:
                if not self.one("SELECT 1 FROM users WHERE username = ?", (n,)):
                    raise ApiError(HTTPStatus.BAD_REQUEST, f"no user called '{n}'")
            if not new:
                return {"chat": self.chat_view(chat, me)}
            # New members see only what is sent from now on: older messages carry no copy of the key for them.
            after = self.max_message_id()
            for n in new:
                self.run("INSERT INTO members (chat_id, username, joined, joined_after) VALUES (?, ?, ?, ?)", (chat_id, n, now(), after))
            msg = self.system_message(chat_id, me, {"type": "added", "actor": me, "targets": new})
            self.db.commit()
            self.broadcast_chat(chat_id)
            self.announce(msg)
            return {"chat": self.chat_view(self.chat(chat_id), me)}

    def _drop_member(self, chat_id, username, data):
        self.run("DELETE FROM members WHERE chat_id = ? AND username = ?", (chat_id, username))
        remaining = self.members_of(chat_id)
        if remaining and not any(m["role"] == "admin" for m in remaining):
            self.run("UPDATE members SET role = 'admin' WHERE chat_id = ? AND username = ?", (chat_id, remaining[0]["username"]))
        msg = self.system_message(chat_id, data["actor"], data)
        self.db.commit()
        self.push([username], "chat_removed", {"chat_id": chat_id})
        self.broadcast_chat(chat_id)
        self.announce(msg)

    def remove_member(self, user, chat_id, body):
        me = user["username"]
        target = str(body.get("username", "")).lower()
        with self.lock:
            chat = self.chat(chat_id)
            if chat["kind"] != "group":
                raise ApiError(HTTPStatus.BAD_REQUEST, "people can only be removed from groups")
            if self.member(chat_id, me)["role"] != "admin":
                raise ApiError(HTTPStatus.FORBIDDEN, "only group admins can remove people")
            if target == me:
                raise ApiError(HTTPStatus.BAD_REQUEST, "use 'leave group' instead")
            self.member(chat_id, target)
            self._drop_member(chat_id, target, {"type": "removed", "actor": me, "target": target})
            return {"ok": True}

    def leave_chat(self, user, chat_id):
        me = user["username"]
        with self.lock:
            chat = self.chat(chat_id)
            if chat["kind"] != "group":
                raise ApiError(HTTPStatus.BAD_REQUEST, "you can only leave groups")
            self.member(chat_id, me)
            self._drop_member(chat_id, me, {"type": "left", "actor": me})
            return {"ok": True}

    def messages(self, user, chat_id, before=None, limit=PAGE_SIZE):
        with self.lock:
            mem = self.member(chat_id, user["username"])
            limit = max(1, min(int(limit), 200))
            args = [chat_id, mem["joined_after"]]
            sql = "SELECT * FROM messages WHERE chat_id = ? AND id > ?"
            if before:
                sql += " AND id < ?"
                args.append(int(before))
            rows = self.all(sql + " ORDER BY id DESC LIMIT ?", (*args, limit + 1))
            more = len(rows) > limit
            rows = list(reversed(rows[:limit]))
            ids = [r["id"] for r in rows if r["kind"] == "poll"]
            polls = [self.poll_view(p) for p in self.all(
                f"SELECT * FROM polls WHERE msg_id IN ({','.join('?' * len(ids))})", ids)] if ids else []
            return {"messages": [self.message_view(r) for r in rows], "more": more, "polls": polls}

    def _check_envelope(self, chat, env):
        if not isinstance(env, dict) or env.get("v") != 2 or env.get("scheme") not in SCHEMES or not isinstance(env.get("body"), dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "malformed message envelope")
        if env["scheme"] in DIRECT_ONLY:
            if chat["kind"] != "direct":
                raise ApiError(HTTPStatus.BAD_REQUEST, "classical ciphers work in one-to-one chats only")
        else:
            keys = env.get("keys")
            members = set(self.member_names(chat["id"]))
            if not isinstance(keys, dict) or set(keys) != members:
                # Someone joined or left while this was being encrypted: the client re-encrypts.
                raise ApiError(HTTPStatus.CONFLICT, "the members of this chat changed, re-encrypting",
                               {"members": sorted(members)})
        raw = json.dumps(env)
        if len(raw) > MAX_ENVELOPE:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "message too large")
        return raw

    def _store_message(self, user, body, kind):
        me = user["username"]
        chat_id = req_int(body, "chat_id")
        chat = self.chat(chat_id)
        self.member(chat_id, me)
        raw = self._check_envelope(chat, body.get("envelope"))
        cid = str(body.get("cid", ""))[:40]
        cur = self.run("INSERT INTO messages (chat_id, sender, kind, envelope, cid, ts, size) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (chat_id, me, kind, raw, cid, now(), len(raw)))
        msg_id = cur.lastrowid
        self.run("UPDATE members SET delivered_id = ?, read_id = ? WHERE chat_id = ? AND username = ?", (msg_id, msg_id, chat_id, me))
        return chat, msg_id

    def send_message(self, user, body):
        with self.lock:
            chat, msg_id = self._store_message(user, body, "msg")
            self.db.commit()
            msg = self.message_view(self.one("SELECT * FROM messages WHERE id = ?", (msg_id,)))
            self.announce(msg)
            return {"id": msg_id, "ts": msg["ts"]}

    def delete_message(self, user, msg_id):
        with self.lock:
            m = self.one("SELECT * FROM messages WHERE id = ?", (msg_id,))
            if not m or m["sender"] != user["username"] or m["kind"] == "system":
                raise ApiError(HTTPStatus.FORBIDDEN, "you can only delete your own messages")
            self.member(m["chat_id"], user["username"])
            self.run("UPDATE messages SET envelope = NULL, deleted = 1, size = 0 WHERE id = ?", (msg_id,))
            self.db.commit()
            msg = self.message_view(self.one("SELECT * FROM messages WHERE id = ?", (msg_id,)))
            self.push_chat(m["chat_id"], "message_update", {"message": msg})
            self.push_eve("message_update", {"message": msg})
            return {"ok": True}

    def receipts(self, user, body):
        me = user["username"]
        chat_id = req_int(body, "chat_id")
        with self.lock:
            mem = self.member(chat_id, me)
            top = self.one("SELECT COALESCE(MAX(id), 0) AS m FROM messages WHERE chat_id = ?", (chat_id,))["m"]
            read = min(max(mem["read_id"], int(body.get("read") or 0)), top)
            delivered = min(max(mem["delivered_id"], int(body.get("delivered") or 0), read), top)
            if (read, delivered) == (mem["read_id"], mem["delivered_id"]):
                return {"ok": True}
            self.run("UPDATE members SET read_id = ?, delivered_id = ? WHERE chat_id = ? AND username = ?", (read, delivered, chat_id, me))
            self.db.commit()
            data = {"chat_id": chat_id, "username": me, "delivered": delivered, "read": read}
            self.push_chat(chat_id, "receipt", data)
            self.push_eve("receipt", data)
            return {"ok": True}

    def typing(self, user, body):
        chat_id = req_int(body, "chat_id")
        with self.lock:
            self.member(chat_id, user["username"])
            self.push_chat(chat_id, "typing", {"chat_id": chat_id, "username": user["username"]}, exclude=user["username"])
        return {"ok": True}

    # ------------------------------------------------------------------ attachments

    def upload(self, user, chat_id, data):
        if not data or len(data) > MAX_ATTACHMENT:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, f"attachments are limited to {MAX_ATTACHMENT // (1024 * 1024)} MB")
        with self.lock:
            self.member(chat_id, user["username"])
            att_id = secrets.token_hex(12)
            self.run("INSERT INTO attachments (id, chat_id, uploader, size, data, created) VALUES (?, ?, ?, ?, ?, ?)",
                     (att_id, chat_id, user["username"], len(data), sqlite3.Binary(data), now()))
            self.db.commit()
            self.push_eve("attachment", {"id": att_id, "chat_id": chat_id, "uploader": user["username"], "size": len(data), "created": now()})
            return {"id": att_id, "size": len(data)}

    def download(self, user, att_id, eve=False):
        with self.lock:
            a = self.one("SELECT * FROM attachments WHERE id = ?", (att_id,))
            if not a:
                raise ApiError(HTTPStatus.NOT_FOUND, "no such attachment")
            if not eve:
                self.member(a["chat_id"], user["username"])
            return bytes(a["data"])

    # ------------------------------------------------------------------ secret-sum polls (Paillier)

    def create_poll(self, user, body):
        with self.lock:
            chat, msg_id = self._store_message(user, body, "poll")
            n = json.loads(user["bundle"])["paillier"]["n"]  # the owner's registered Paillier key
            self.run("INSERT INTO polls (msg_id, chat_id, owner, n) VALUES (?, ?, ?, ?)", (msg_id, chat["id"], user["username"], n))
            self.db.commit()
            msg = self.message_view(self.one("SELECT * FROM messages WHERE id = ?", (msg_id,)))
            p = self.one("SELECT * FROM polls WHERE msg_id = ?", (msg_id,))
            self.push_chat(chat["id"], "message", {"message": msg, "poll": self.poll_view(p)})
            self.push_eve("message", {"message": msg, "poll": self.poll_view(p, for_eve=True)})
            return {"id": msg_id, "ts": msg["ts"]}

    def _poll(self, msg_id):
        p = self.one("SELECT * FROM polls WHERE msg_id = ?", (msg_id,))
        if not p:
            raise ApiError(HTTPStatus.NOT_FOUND, "no such poll")
        return p

    def _broadcast_poll(self, msg_id):
        p = self._poll(msg_id)
        self.push_chat(p["chat_id"], "poll", self.poll_view(p))
        self.push_eve("poll", self.poll_view(p, for_eve=True))

    def poll_vote(self, user, msg_id, body):
        me = user["username"]
        with self.lock:
            p = self._poll(msg_id)
            self.member(p["chat_id"], me)
            if p["closed"]:
                raise ApiError(HTTPStatus.CONFLICT, "this poll is closed")
            votes = json.loads(p["votes"])
            if me in votes:
                raise ApiError(HTTPStatus.CONFLICT, "you already added your number")
            c_hex = req_hex(body, "c", max_len=2200)
            n = int(p["n"], 16)
            n2 = n * n
            c = int(c_hex, 16)
            if not 0 < c < n2 or gcd(c, n) != 1:
                raise ApiError(HTTPStatus.BAD_REQUEST, "not a valid Paillier ciphertext for this poll")
            votes[me] = c_hex
            product = int(p["product"], 16) * c % n2  # Enc(a)·Enc(b) = Enc(a + b)
            self.run("UPDATE polls SET votes = ?, product = ? WHERE msg_id = ?", (json.dumps(votes), format(product, "x"), msg_id))
            self.db.commit()
            self._broadcast_poll(msg_id)
            return {"ok": True}

    def poll_close(self, user, msg_id):
        """Stop accepting numbers and publish the final product, which the owner then decrypts."""
        with self.lock:
            p = self._poll(msg_id)
            if p["owner"] != user["username"]:
                raise ApiError(HTTPStatus.FORBIDDEN, "only the person who started the poll can close it")
            if not p["closed"]:
                if len(json.loads(p["votes"])) < MIN_CONTRIBUTIONS:
                    raise ApiError(HTTPStatus.CONFLICT, f"needs at least {MIN_CONTRIBUTIONS} numbers before it can close")
                self.run("UPDATE polls SET closed = 1 WHERE msg_id = ?", (msg_id,))
                self.db.commit()
                self._broadcast_poll(msg_id)
            return {"product": self._poll(msg_id)["product"]}

    def poll_reveal(self, user, msg_id, body):
        """Accept the total only with a proof: the randomness r such that
        (1 + total·n)·rⁿ ≡ product (mod n²). Anyone can run the same check."""
        with self.lock:
            p = self._poll(msg_id)
            if p["owner"] != user["username"]:
                raise ApiError(HTTPStatus.FORBIDDEN, "only the person who started the poll can reveal it")
            if not p["closed"]:
                raise ApiError(HTTPStatus.CONFLICT, "close the poll first")
            if p["result"] is not None:
                raise ApiError(HTTPStatus.CONFLICT, "total already revealed")
            total_s = str(body.get("total", ""))
            r_hex = req_hex(body, "r", max_len=1100)
            if not total_s.isdigit() or len(total_s) > 1300:
                raise ApiError(HTTPStatus.BAD_REQUEST, "total must be a non-negative integer")
            total, r, n = int(total_s), int(r_hex, 16), int(p["n"], 16)
            n2 = n * n
            if total >= n or not 0 < r < n or (1 + total * n) * pow(r, n, n2) % n2 != int(p["product"], 16):
                raise ApiError(HTTPStatus.BAD_REQUEST, "the proof does not match the encrypted total")
            self.run("UPDATE polls SET result = ?, proof_r = ? WHERE msg_id = ?", (total_s, r_hex, msg_id))
            self.db.commit()
            self._broadcast_poll(msg_id)
            return {"ok": True}

    # ------------------------------------------------------------------ streams

    def open_stream(self, user):
        name = user["username"]
        with self.lock:
            q = queue.Queue()
            was_online = self.online(name)
            self.streams.setdefault(name, set()).add(q)
            boot = {"me": self.me_view(user), "users": self.users_view(), "chats": self.chats_for(name), "now": now()}
            if not was_online:
                self.push_all("presence", {"username": name, "online": True, "last_seen": user["last_seen"]})
            return q, [("bootstrap", boot)]

    def close_stream(self, name, q):
        with self.lock:
            self.streams.get(name, set()).discard(q)
            if not self.streams.get(name):
                self.streams.pop(name, None)
                t = now()
                self.run("UPDATE users SET last_seen = ? WHERE username = ?", (t, name))
                self.db.commit()
                self.push_all("presence", {"username": name, "online": False, "last_seen": t})

    def open_eve(self):
        with self.lock:
            q = queue.Queue()
            self.eve_streams.add(q)
            msgs = self.all("SELECT * FROM messages ORDER BY id DESC LIMIT 400")
            snapshot = {
                "users": self.users_view(),
                "chats": [self.chat_view(c) for c in self.all("SELECT * FROM chats ORDER BY id")],
                "messages": [self.message_view(m) for m in reversed(msgs)],
                "polls": [self.poll_view(p, for_eve=True) for p in self.all("SELECT * FROM polls")],
                "attachments": [dict(a) for a in self.all("SELECT id, chat_id, uploader, size, created FROM attachments ORDER BY created")],
            }
            return q, [("snapshot", snapshot)]

    def close_eve(self, q):
        with self.lock:
            self.eve_streams.discard(q)


class Handler(BaseHTTPRequestHandler):
    hub = None
    ca_cert = None  # path of the local certificate authority, offered at /ca.crt when serving HTTPS
    allowed_hosts = set()  # host names, besides IP addresses and localhost, this server answers to
    proxy_hops = 0  # --trust-proxy: how many proxies in front of us append to X-Forwarded-For
    public_url = None  # --public-url or Render's address, for the Google redirect
    server_version = "EEMessenger"  # no version numbers for attackers to match against
    sys_version = ""
    body_read = False

    def version_string(self):
        return self.server_version
    timeout = REQUEST_TIMEOUT  # applied to the socket by BaseHTTPRequestHandler.setup()

    def _forwarded_ip(self):
        """The client address our proxies recorded (--trust-proxy N), or None without one. Proxies append to
        X-Forwarded-For and a client can put anything at the start of it, so count N entries from the right:
        those are the ones our own proxies added. On Render the header ends "client, Cloudflare edge, Render
        balancer", so N is 3."""
        hops = self.proxy_hops
        headers = getattr(self, "headers", None)
        if not hops or headers is None:
            return None
        chain = [p.strip() for p in (headers.get("X-Forwarded-For") or "").split(",") if p.strip()]
        if len(chain) < hops:
            return None
        try:
            return str(ipaddress.ip_address(chain[-hops]))
        except ValueError:
            return None

    def _ip(self):
        """The client's address. Behind a proxy every connection comes from the proxy, so use the address it
        recorded; a request it did not forward (the platform's own health checks) keeps the connection's."""
        return self._forwarded_ip() or self.client_address[0]

    def address_string(self):  # what the access log shows
        return self._ip()

    def _eve_allowed(self):
        if not self.hub.eve_enabled:
            return False
        if self.hub.eve_remote:
            return True
        # Behind a proxy the connection itself often comes from this machine (a local proxy or the host's
        # sidecar), so only the proxies' record can show the visitor is local. Without one, refuse.
        ip = self._forwarded_ip() if self.proxy_hops else self.client_address[0]
        if ip is None:
            return False
        try:
            return ipaddress.ip_address(ip).is_loopback
        except ValueError:
            return False

    def _eve_guard(self):
        if not self._eve_allowed():
            raise ApiError(HTTPStatus.NOT_FOUND, "the eavesdropper console is only available on the server's own machine")

    def _host_ok(self):
        """Refuse a Host header naming some other website: that is a DNS-rebinding attack, where a page on
        evil.example points its own name at this server so the visitor's browser treats it as same-origin.
        IP addresses, localhost and this computer's own name are fine; a request without Host is not a browser."""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return True
        name = host[1:host.find("]")] if host.startswith("[") else host.rsplit(":", 1)[0]
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            pass
        return name == "localhost" or name.endswith(".localhost") or name in self.allowed_hosts

    def _check_host(self):
        if not self._host_ok():
            raise ApiError(HTTPStatus.MISDIRECTED_REQUEST, "this server does not answer to that host name")

    def log_message(self, fmt, *args):
        if any(s in getattr(self, "path", "") for s in ("/api/stream", "/api/eve/stream", "/api/typing", "/api/receipts")):
            return
        # Google's one-time code and state arrive in the callback's query: keep them out of the log.
        args = tuple(re.sub(r"(/auth/google/callback)\?\S*", r"\1?(hidden)", a) if isinstance(a, str) else a for a in args)
        super().log_message(fmt, *args)

    # ------------------------------------------------------------------ responses

    def _headers(self, status, ctype, length, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _json(self, status, obj):
        data = json.dumps(obj).encode()
        self._headers(status, "application/json", len(data), {"Cache-Control": "no-store"})
        self.wfile.write(data)

    def _drain(self):
        """Read a request body we are about to refuse unread. Closing a socket that still holds unread
        bytes resets the connection, and the client then never sees the error message."""
        if self.command != "POST" or self.body_read:
            return
        self.body_read = True
        raw = (self.headers.get("Content-Length") or "0").strip()
        if not self.headers.get("Transfer-Encoding") and re.fullmatch(r"[0-9]{1,12}", raw) and 0 < int(raw) <= MAX_JSON:
            try:
                self.rfile.read(int(raw))
            except OSError:
                pass

    def _error(self, err):
        self._drain()
        data = json.dumps({"error": err.message, **err.extra}).encode()
        extra = {"Cache-Control": "no-store"}
        if "retry_after" in err.extra:
            extra["Retry-After"] = str(err.extra["retry_after"])
        self._headers(err.status, "application/json", len(data), extra)
        self.wfile.write(data)

    def _static(self, rel):
        base = os.path.realpath(STATIC_DIR)
        path = os.path.realpath(os.path.join(base, rel))
        if not path.startswith(base + os.sep) or not os.path.isfile(path):
            raise ApiError(HTTPStatus.NOT_FOUND, "not found")
        if os.path.normcase(path) in EVE_FILES:  # judged on the resolved file, so /static/JS/EVE.JS is caught too
            self._eve_guard()
        with open(path, "rb") as f:
            data = f.read()
        ext = os.path.splitext(path)[1].lower()
        extra = {"Cache-Control": "no-cache"}
        if ext == ".html":
            extra["Content-Security-Policy"] = CSP
            extra["X-Frame-Options"] = "DENY"
            extra["Cross-Origin-Opener-Policy"] = "same-origin"
            extra["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        self._headers(HTTPStatus.OK, MIME.get(ext, "application/octet-stream"), len(data), extra)
        self.wfile.write(data)

    def _redirect(self, location, cookie=None):
        self.send_response(HTTPStatus.FOUND)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    # ------------------------------------------------------------------ Sign in with Google

    def _public_origin(self):
        if self.public_url:
            return self.public_url
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip() if self.proxy_hops else ""
        https = isinstance(self.connection, ssl.SSLSocket) or proto == "https"
        return f"{'https' if https else 'http'}://{self.headers.get('Host')}"  # Host was checked by _check_host

    def _oauth_cookie(self, value, max_age):
        secure = "; Secure" if self._public_origin().startswith("https://") else ""
        return f"{OAUTH_COOKIE}={value}; Max-Age={max_age}; Path=/auth/google; HttpOnly; SameSite=Lax{secure}"

    def _google(self):
        if not self.hub.google:
            raise ApiError(HTTPStatus.NOT_FOUND, "Sign in with Google is not set up on this server")
        return self.hub.google

    def _google_start(self):
        google = self._google()
        self.hub.limiter.check("google-ip", self._ip(), hit=True)
        url, cookie = google.start(self._public_origin() + "/auth/google/callback")
        self._redirect(url, self._oauth_cookie(cookie, OAUTH_SECONDS))

    def _google_callback(self, qs):
        google = self._google()
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie") or "")
        except CookieError:
            pass
        cookie = jar[OAUTH_COOKIE].value if OAUTH_COOKIE in jar else ""
        try:
            email = google.finish({k: v[0] for k, v in qs.items()}, cookie)
            target = "/#" + urlencode({"google": google.ticket(email)})
        except GoogleError as e:
            target = "/#" + urlencode({"google-error": str(e)})
        self._redirect(target, self._oauth_cookie("", 0))

    def _fail(self, e):
        self.close_connection = True
        if isinstance(e, socket.timeout):  # a client that stopped sending halfway through its body
            err = ApiError(HTTPStatus.REQUEST_TIMEOUT, "request timed out")
        else:
            self.log_error("internal error: %r", e)
            err = ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "internal error")
        try:
            self._error(err)
        except OSError:
            pass

    def _bytes(self, data):
        self._headers(HTTPStatus.OK, "application/octet-stream", len(data), {"Cache-Control": "private, max-age=86400"})
        self.wfile.write(data)

    def _sse(self, q, initial, on_close):
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        self.close_connection = True

        def emit(event, data):
            self.wfile.write(f"event: {event}\ndata: {json.dumps(data)}\n\n".encode())
            self.wfile.flush()

        try:
            self.wfile.write(b"retry: 2000\n\n")
            for event, data in initial:
                emit(event, data)
            while True:
                try:
                    event, data = q.get(timeout=KEEPALIVE_SECONDS)
                except queue.Empty:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    continue
                emit(event, data)
        except (OSError, ValueError):
            pass
        finally:
            on_close()

    # ------------------------------------------------------------------ request parsing

    def _token(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip()
        return parse_qs(urlparse(self.path).query).get("token", [""])[0]

    def _user(self):
        with self.hub.lock:
            return self.hub.auth(self._token())

    def _raw_body(self, limit):
        self.body_read = True
        if self.headers.get("Transfer-Encoding"):
            raise ApiError(HTTPStatus.LENGTH_REQUIRED, "send a Content-Length, not a chunked body")
        raw = (self.headers.get("Content-Length") or "0").strip()
        if not re.fullmatch(r"[0-9]{1,12}", raw):  # rejects negative and non-numeric lengths
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid Content-Length")
        length = int(raw)
        if length > limit:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
        return self.rfile.read(length) if length else b""

    def _body(self):
        raw = self._raw_body(MAX_JSON)
        try:
            body = json.loads(raw or b"{}")
        except (ValueError, RecursionError):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid JSON")
        if not isinstance(body, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "expected a JSON object")
        return body

    # ------------------------------------------------------------------ routing

    def do_GET(self):
        url = urlparse(self.path)
        p = url.path
        qs = parse_qs(url.query)
        hub = self.hub
        try:
            if p != "/api/health":  # the host's health checker may use an internal name; the answer reveals nothing
                self._check_host()
            if p in ("/", "/index.html"):
                return self._static("index.html")
            if p in ("/eve", "/eve.html"):
                return self._static("eve.html")
            if p.startswith("/static/"):
                return self._static(p[len("/static/"):])
            if p == "/manifest.webmanifest":
                return self._static("manifest.webmanifest")
            if p == "/ca.crt" and self.ca_cert:
                with open(self.ca_cert, "rb") as f:
                    data = f.read()
                self._headers(HTTPStatus.OK, "application/x-x509-ca-cert", len(data), {
                    "Content-Disposition": 'attachment; filename="encrypting-equations-ca.crt"', "Cache-Control": "no-cache"})
                return self.wfile.write(data)
            if p == "/api/health":
                return self._json(HTTPStatus.OK, {"ok": True, "eve": self._eve_allowed(), "google": bool(hub.google)})
            if p == "/auth/google/start":
                return self._google_start()
            if p == "/auth/google/callback":
                return self._google_callback(qs)
            if p == "/api/me":
                user = self._user()
                with hub.lock:
                    return self._json(HTTPStatus.OK, {"user": hub.me_view(user)})
            if p == "/api/stream":
                user = self._user()
                q, initial = hub.open_stream(user)
                return self._sse(q, initial, lambda: hub.close_stream(user["username"], q))
            if p == "/api/eve/stream":
                self._eve_guard()
                q, initial = hub.open_eve()
                return self._sse(q, initial, lambda: hub.close_eve(q))
            m = re.match(r"^/api/chats/(\d+)/messages$", p)
            if m:
                before = qs.get("before", [None])[0]
                return self._json(HTTPStatus.OK, hub.messages(self._user(), int(m.group(1)), before, qs.get("limit", [PAGE_SIZE])[0]))
            m = re.match(r"^/api/attachments/([0-9a-f]{24})$", p)
            if m:
                return self._bytes(hub.download(self._user(), m.group(1)))
            m = re.match(r"^/api/eve/attachments/([0-9a-f]{24})$", p)
            if m:
                self._eve_guard()
                return self._bytes(hub.download(None, m.group(1), eve=True))
            raise ApiError(HTTPStatus.NOT_FOUND, "not found")
        except ApiError as e:
            self._error(e)
        except (ValueError, TypeError) as e:
            self._error(ApiError(HTTPStatus.BAD_REQUEST, str(e)))
        except (OSError, RecursionError, MemoryError) as e:
            self._fail(e)

    def do_POST(self):
        url = urlparse(self.path)
        p = url.path
        hub = self.hub
        try:
            self._check_host()
            if p == "/api/attachments":
                data = self._raw_body(MAX_ATTACHMENT)  # read first: closing on unread bytes would reset the connection
                user = self._user()
                hub.limiter.check("upload-user", user["username"], hit=True)
                chat_id = int(parse_qs(url.query).get("chat_id", ["0"])[0])
                return self._json(HTTPStatus.OK, hub.upload(user, chat_id, data))
            body = self._body()
            if p == "/api/register":
                return self._json(HTTPStatus.OK, hub.register(body, self._ip()))
            if p == "/api/login":
                return self._json(HTTPStatus.OK, hub.login(body, self._ip()))
            if p == "/api/prelogin":
                return self._json(HTTPStatus.OK, hub.prelogin(body))
            if p == "/api/logout":
                return self._json(HTTPStatus.OK, hub.logout(self._token()))
            user = self._user()
            if p in ("/api/messages", "/api/polls"):
                hub.limiter.check("send-user", user["username"], hit=True)
            simple = {
                "/api/profile": hub.update_profile,
                "/api/chats": hub.create_chat,
                "/api/messages": hub.send_message,
                "/api/receipts": hub.receipts,
                "/api/typing": hub.typing,
                "/api/polls": hub.create_poll,
            }
            if p in simple:
                return self._json(HTTPStatus.OK, simple[p](user, body))
            m = re.match(r"^/api/chats/(\d+)/(update|members|remove|leave)$", p)
            if m:
                cid, action = int(m.group(1)), m.group(2)
                fn = {"update": lambda: hub.update_chat(user, cid, body), "members": lambda: hub.add_members(user, cid, body),
                      "remove": lambda: hub.remove_member(user, cid, body), "leave": lambda: hub.leave_chat(user, cid)}[action]
                return self._json(HTTPStatus.OK, fn())
            m = re.match(r"^/api/messages/(\d+)/delete$", p)
            if m:
                return self._json(HTTPStatus.OK, hub.delete_message(user, int(m.group(1))))
            m = re.match(r"^/api/polls/(\d+)/(vote|close|reveal)$", p)
            if m:
                mid, action = int(m.group(1)), m.group(2)
                fn = {"vote": lambda: hub.poll_vote(user, mid, body), "close": lambda: hub.poll_close(user, mid),
                      "reveal": lambda: hub.poll_reveal(user, mid, body)}[action]
                return self._json(HTTPStatus.OK, fn())
            raise ApiError(HTTPStatus.NOT_FOUND, "not found")
        except ApiError as e:
            self._error(e)
        except (ValueError, TypeError) as e:
            self._error(ApiError(HTTPStatus.BAD_REQUEST, str(e)))
        except (OSError, RecursionError, MemoryError) as e:
            self._fail(e)


# ---------------------------------------------------------------------- HTTPS

OPENSSL_PATHS = [  # where OpenSSL usually lives when it is not on PATH (Git for Windows ships one)
    r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    "/opt/homebrew/bin/openssl",
    "/usr/local/bin/openssl",
    "/usr/bin/openssl",
]

# The local certificate authority may only vouch for these names. Even if someone installs it on a
# phone and its key later leaks, it cannot be used to impersonate a real website.
CA_CONFIG = """[req]
distinguished_name = dn
prompt = no
x509_extensions = ca
[dn]
CN = Encrypting Equations local CA
O = Encrypting Equations Messenger
[ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, permitted;IP:127.0.0.0/255.0.0.0, permitted;IP:10.0.0.0/255.0.0.0, permitted;IP:172.16.0.0/255.240.0.0, permitted;IP:192.168.0.0/255.255.0.0, permitted;DNS:localhost
"""

SERVER_CONFIG = """[req]
distinguished_name = dn
prompt = no
[dn]
CN = Encrypting Equations Messenger
[server]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = {san}
"""


def find_openssl():
    found = shutil.which("openssl")
    if found:
        return found
    return next((p for p in OPENSSL_PATHS if os.path.isfile(p)), None)


def ensure_certificate(hosts, tls_dir):
    """Make (once) a private certificate authority, and a server certificate for `hosts`, signed by it.
    The server certificate is made again when the hosts change (a new Wi-Fi address) or it is close to
    expiring. Returns (certificate, key, authority certificate)."""
    openssl = find_openssl()
    if not openssl:
        raise SystemExit("--https needs the 'openssl' command to create a certificate, and it was not found.\n"
                         "Install OpenSSL (it comes with Git for Windows), or pass your own --cert and --key.")
    os.makedirs(tls_dir, exist_ok=True)
    f = lambda name: os.path.join(tls_dir, name)

    def run(*args):
        r = subprocess.run([openssl, *args], capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit(f"openssl {args[0]} failed:\n{r.stderr.strip()}")

    if not (os.path.isfile(f("ca.crt")) and os.path.isfile(f("ca.key"))):
        with open(f("ca.cnf"), "w") as out:
            out.write(CA_CONFIG)
        run("req", "-x509", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "825",
            "-keyout", f("ca.key"), "-out", f("ca.crt"), "-config", f("ca.cnf"))
        for name in ("server.crt", "server.json"):
            if os.path.exists(f(name)):
                os.remove(f(name))

    hosts = sorted(set(hosts))
    try:
        with open(f("server.json")) as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        meta = {}
    fresh = time.time() - meta.get("created", 0) < 300 * 86400
    if meta.get("hosts") != hosts or not fresh or not os.path.isfile(f("server.crt")):
        names = []
        for h in hosts:
            try:
                names.append(f"IP:{ipaddress.ip_address(h)}")
            except ValueError:
                names.append(f"DNS:{h}")
        with open(f("server.cnf"), "w") as out:
            out.write(SERVER_CONFIG.format(san=", ".join(names)))
        run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", f("server.key"), "-out", f("server.csr"),
            "-config", f("server.cnf"))
        run("x509", "-req", "-in", f("server.csr"), "-CA", f("ca.crt"), "-CAkey", f("ca.key"),
            "-set_serial", "0x" + secrets.token_hex(16), "-days", "397", "-sha256",
            "-extfile", f("server.cnf"), "-extensions", "server", "-out", f("server.crt"))
        with open(f("server.json"), "w") as out:
            json.dump({"hosts": hosts, "created": time.time()}, out)
    return f("server.crt"), f("server.key"), f("ca.crt")


def redirect_to_https(sock):
    """Someone opened http:// on the HTTPS port: answer with a redirect to the https:// address."""
    data = b""
    try:
        while b"\r\n\r\n" not in data and len(data) < 8192:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    lines = data.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ") if lines else []
    path = parts[1] if len(parts) >= 2 and re.fullmatch(r"/\S*", parts[1]) else "/"
    host = next((line.split(":", 1)[1].strip() for line in lines[1:] if line.lower().startswith("host:")), "")
    if re.fullmatch(r"[A-Za-z0-9.\-]+(:\d+)?|\[[0-9A-Fa-f:.]+\](:\d+)?", host):
        reply = f"HTTP/1.1 301 Moved Permanently\r\nLocation: https://{host}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    else:
        reply = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    try:
        sock.sendall(reply.encode())
    except OSError:
        pass


class GuardedServer(ThreadingHTTPServer):
    """Caps simultaneous connections per client address, so one device cannot use up every thread."""

    daemon_threads = True
    request_queue_size = 128  # the default backlog of 5 refuses connections in an ordinary burst
    max_per_ip = MAX_CONNECTIONS_PER_IP

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.conn_lock = threading.Lock()
        self.conns = {}

    def process_request(self, request, client_address):
        ip = client_address[0]
        with self.conn_lock:
            if self.conns.get(ip, 0) >= self.max_per_ip:
                self.shutdown_request(request)
                return
            self.conns[ip] = self.conns.get(ip, 0) + 1
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            ip = client_address[0]
            with self.conn_lock:
                left = self.conns.get(ip, 1) - 1
                if left > 0:
                    self.conns[ip] = left
                else:
                    self.conns.pop(ip, None)


class TLSServer(GuardedServer):
    """HTTPS. The TLS handshake runs in each connection's own thread, so a slow or broken client
    cannot hold up everyone else, and a plain http:// request gets a redirect instead of an error."""

    def __init__(self, address, handler, context):
        super().__init__(address, handler)
        self.context = context

    def finish_request(self, request, client_address):
        request.settimeout(min(10, REQUEST_TIMEOUT))
        try:
            first = request.recv(1, socket.MSG_PEEK)
        except OSError:
            return
        if not first:
            return
        if first != b"\x16":  # every TLS connection starts with a handshake record (type 22)
            return redirect_to_https(request)
        try:
            conn = self.context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return  # e.g. the browser rejected the certificate; it shows its own warning
        conn.settimeout(None)
        try:
            self.RequestHandlerClass(conn, client_address, self)
        finally:
            try:
                conn.close()
            except OSError:
                pass


def lan_address():
    """This machine's address on the local network. Connecting a UDP socket only picks the outgoing
    interface; no packet is sent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return None


def main():
    global REQUEST_TIMEOUT
    ap = argparse.ArgumentParser(description="Wgram server")
    ap.add_argument("--host", default="127.0.0.1", help="interface to listen on (0.0.0.0 for your whole network)")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT") or 8000),
                    help="port to listen on (default: $PORT if set, else 8000)")
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "messenger.db"), help="SQLite database file")
    ap.add_argument("--reset", action="store_true", help="delete all accounts and messages before starting")
    ap.add_argument("--no-eve", action="store_true", help="disable the /eve eavesdropper console")
    ap.add_argument("--eve-remote", action="store_true",
                    help="let other devices open /eve too (by default only this machine can)")
    ap.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                    help="another host name this server may be reached by (IP addresses and localhost always work)")
    ap.add_argument("--trust-proxy", type=int, nargs="?", const=1, default=0, metavar="HOPS",
                    help="running behind HOPS reverse proxies (default 1; Render needs 3): take the client's "
                         "address from X-Forwarded-For. Never use this when clients connect directly")
    ap.add_argument("--public-url", metavar="URL",
                    help="this server's public address, for the Sign in with Google redirect (default: Render's)")
    ap.add_argument("--request-timeout", type=float, default=REQUEST_TIMEOUT, help=argparse.SUPPRESS)
    ap.add_argument("--https", action="store_true",
                    help="serve over HTTPS with a certificate made for this machine (needs the openssl command)")
    ap.add_argument("--cert", help="your own certificate (PEM) for HTTPS; implies --https")
    ap.add_argument("--key", help="private key (PEM) for --cert, if it is not in the same file")
    args = ap.parse_args()
    if args.reset:
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(args.db + suffix):
                os.remove(args.db + suffix)
    REQUEST_TIMEOUT = Handler.timeout = args.request_timeout
    Handler.hub = Hub(args.db, eve_enabled=not args.no_eve, eve_remote=args.eve_remote)
    me = socket.gethostname().lower()
    Handler.allowed_hosts = {me, me + ".local", args.host.lower(), *(h.lower() for h in args.allow_host)}
    if os.environ.get("RENDER_EXTERNAL_HOSTNAME"):  # set by Render: the service's public onrender.com name
        Handler.allowed_hosts.add(os.environ["RENDER_EXTERNAL_HOSTNAME"].lower())
    Handler.proxy_hops = args.trust_proxy
    Handler.public_url = (args.public_url or os.environ.get("RENDER_EXTERNAL_URL") or "").rstrip("/") or None
    google_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    google_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()  # from the environment only: not on the command line
    if google_id and google_secret:
        Handler.hub.google = GoogleSignIn(google_id, google_secret,
                                          hmac.new(Handler.hub.secret, b"google-signin", hashlib.sha256).digest())
    everywhere = args.host in ("0.0.0.0", "")
    lan = lan_address() if everywhere else None
    shown = "127.0.0.1" if everywhere else args.host
    scheme = "http"
    if args.https or args.cert:
        if args.cert:
            cert, key = args.cert, args.key or args.cert
        else:
            hosts = ["localhost", "127.0.0.1"] + ([lan] if lan else []) + ([] if everywhere else [args.host])
            tls_dir = os.path.join(os.path.dirname(os.path.abspath(args.db)), "tls")
            cert, key, Handler.ca_cert = ensure_certificate(hosts, tls_dir)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        httpd = TLSServer((args.host, args.port), Handler, context)
        scheme = "https"
    else:
        httpd = GuardedServer((args.host, args.port), Handler)
    if args.trust_proxy:
        httpd.max_per_ip = 100_000  # every connection comes from the proxy; limiting clients is its job
    print(f"Wgram:  {scheme}://{shown}:{args.port}")
    if os.environ.get("RENDER_EXTERNAL_URL"):
        print(f"Public address:                  {os.environ['RENDER_EXTERNAL_URL']}")
    if args.trust_proxy:
        print(f"Behind {args.trust_proxy} proxy hop(s): client addresses come from X-Forwarded-For")
    if not args.no_eve:
        print(f"Eavesdropper console:            {scheme}://{shown}:{args.port}/eve"
              + ("" if args.eve_remote else " (this machine only)"))
    if lan:
        print(f"On your network:                 {scheme}://{lan}:{args.port}")
    if Handler.ca_cert:
        print(f"Certificate authority:           {scheme}://{lan or shown}:{args.port}/ca.crt "
              "(install it on a device to remove the browser warning)")
    if Handler.hub.google:
        origin = Handler.public_url or f"{scheme}://localhost:{args.port}"
        print(f"Sign in with Google:             on; the redirect URI to register is {origin}/auth/google/callback")
    elif google_id or google_secret:
        print("Sign in with Google:             off; set both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET")
    print(f"Data:                            {os.path.abspath(args.db)}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
