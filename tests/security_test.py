#!/usr/bin/env python3
"""Attack the messenger the way an outsider would, and check that every attack fails.

    python tests/security_test.py

It starts its own server on a spare port (8799, or SECURITY_TEST_PORT) with a throw-away database and
certificate authority, so your real accounts, messages and certificate are never touched. Needs the
openssl command, like --https does. Takes about a minute; prints one line per attack and exits 1 if
any attack got through.

Sections (see SECURITY.md for the full threat model):
  1. someone on the same Wi-Fi, listening or sitting in the middle of the connection
  2. a malicious website open in another tab of the victim's browser
  3. stealing passwords and sessions
  4. a signed-up user poking at chats they are not in
  5. anyone trying to knock the server over
  6. guessing passwords (last on the main server, since it locks this address out)
  7. the same attacks' weak spot when hosted: the server behind a proxy, as deployed on Render
"""
import hashlib
import http.client
import json
import os
import secrets
import socket
import sqlite3
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import types
import warnings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import server as S  # noqa: E402  (limits, find_openssl, lan_address)

PORT = int(os.environ.get("SECURITY_TEST_PORT", "8799"))
SERVER = os.environ.get("SECURITY_TEST_SERVER", os.path.join(ROOT, "server.py"))  # to attack another build
TIMEOUT = 2  # the test server's --request-timeout, so slow-client attacks resolve quickly
TMP = tempfile.mkdtemp(prefix="ee-security-")
DB = os.path.join(TMP, "t.db")
CA = os.path.join(TMP, "tls", "ca.crt")
CA_KEY = os.path.join(TMP, "tls", "ca.key")
LAN = S.lan_address()
OPENSSL = S.find_openssl()

results = []  # (section, name, passed, detail)
section = ""


def heading(title):
    global section
    section = title
    print(f"\n== {title}")


def check(name, ok, detail=""):
    results.append((section, name, bool(ok), detail))
    print(("  ok    " if ok else "  FAIL  ") + name + ("" if ok or not detail else f"   [{detail}]"))
    return ok


def info(text):
    print("  note  " + text)


# ---------------------------------------------------------------------------- clients

def trust_ca():
    ctx = ssl.create_default_context(cafile=CA)
    return ctx


def request(method, path, body=None, token=None, headers=None, host="127.0.0.1", raw=None, timeout=15):
    """One HTTPS request. Returns (status, headers, parsed JSON or bytes)."""
    conn = http.client.HTTPSConnection(host, PORT, context=trust_ca(), timeout=timeout)
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    h.update(headers or {})
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        out = r.read()
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        if "json" in hdrs.get("content-type", ""):
            try:
                out = json.loads(out)
            except ValueError:
                pass
        return r.status, hdrs, out
    finally:
        conn.close()


def get(path, token=None, **kw):
    return request("GET", path, token=token, **kw)


def post(path, body=None, token=None, **kw):
    return request("POST", path, body if body is not None else {}, token=token, **kw)


def tls_socket(host="127.0.0.1", timeout=10):
    raw = socket.create_connection((host, PORT), timeout=timeout)
    return trust_ca().wrap_socket(raw, server_hostname=host)


def read_all(sock, limit=10.0):
    """Read until the server closes the connection or `limit` seconds pass. Returns (bytes, closed_by_server)."""
    sock.settimeout(0.25)
    data, end = b"", time.time() + limit
    while time.time() < end:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            continue
        except (ssl.SSLError, OSError):
            return data, True
        if not chunk:
            return data, True
        data += chunk
    return data, False


def raw_https(payload, host="127.0.0.1", limit=10.0):
    s = tls_socket(host)
    try:
        s.sendall(payload)
        return read_all(s, limit)[0]
    finally:
        s.close()


def status_of(response_bytes):
    try:
        return int(response_bytes.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return None


def openssl(*args):
    r = subprocess.run([OPENSSL, *args], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"openssl {args[0]} failed: {r.stderr.strip()}")


def fake_tls_server(cert, key, port):
    """A TLS server presenting someone else's certificate: what an attacker in the middle would run."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    lsock = socket.create_server(("127.0.0.1", port))

    def serve():
        while True:
            try:
                c, _ = lsock.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(c, server_side=True).close()
            except (ssl.SSLError, OSError):
                c.close()

    threading.Thread(target=serve, daemon=True).start()
    return lsock


def handshake_error(port, server_hostname, ctx):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_hostname):
                return None
    except ssl.SSLCertVerificationError as e:
        return e.verify_message or str(e)
    except (ssl.SSLError, OSError) as e:
        return str(e)


# ---------------------------------------------------------------------------- test data

P_, Q_ = 2147483647, 2305843009213693951
N_ = P_ * Q_
VAULT = {"iv": "00" * 16, "ct": "ab" * 40, "tag": "11" * 16}
registrations = 0  # every attempt counts against the per-address registration limit


def register(username, auth_key=None, display=None):
    global registrations
    registrations += 1
    auth_key = auth_key or secrets.token_hex(32)
    bundle = {"v": 1, "rsa": {}, "rabin": {}, "paillier": {"n": format(N_, "x")}, "dh": {}, "ecdh": {}, "eceg": {}}
    s, _, r = post("/api/register", {"username": username, "display_name": display or username.title(), "age": 21,
                                     "email": f"{username}@example.org", "salt": secrets.token_hex(16),
                                     "iterations": 300000, "auth_key": auth_key, "bundle": bundle, "fingerprint": "fp-" + username,
                                     "vault": VAULT})
    return s, r, auth_key


def envelope(keys, marker, scheme="aes-ecdh"):
    return {"v": 2, "scheme": scheme, "body": {"iv": "00" * 16, "ct": marker, "tag": "aa" * 32}, "keys": {k: {"iv": "11", "ct": "22"} for k in keys}}


class Stream:
    """Listens to a user's live event stream in the background."""

    def __init__(self, token):
        self.events = []
        self.sock = tls_socket()
        self.sock.sendall(f"GET /api/stream?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n\r\n".encode())
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        buf, event = b"", None
        self.sock.settimeout(None)
        try:
            while True:
                chunk = self.sock.recv(65536)
                if not chunk:
                    return
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.decode("utf-8", "replace").rstrip("\r")
                    if line.startswith("event: "):
                        event = line[7:]
                    elif line.startswith("data: "):
                        self.events.append((event, line[6:]))
        except (OSError, ssl.SSLError):
            return

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------- the run

def start_server():
    log = []
    proc = subprocess.Popen([sys.executable, "-u", SERVER, "--host", "0.0.0.0", "--port", str(PORT), "--https",
                             "--db", DB, "--request-timeout", str(TIMEOUT)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    # Drain the log continuously: a full pipe would freeze the server mid-test.
    threading.Thread(target=lambda: [log.append(line.decode("utf-8", "replace")) for line in proc.stdout], daemon=True).start()
    for _ in range(150):
        if proc.poll() is not None:
            raise SystemExit("the test server exited:\n" + "".join(log))
        if os.path.exists(CA):
            try:
                if get("/api/health", timeout=2)[0] == 200:
                    return proc, log
            except (OSError, ssl.SSLError):
                pass
        time.sleep(0.1)
    proc.kill()
    raise SystemExit("the test server did not start:\n" + "".join(log))


def main():
    if not OPENSSL:
        raise SystemExit("needs the openssl command (it comes with Git for Windows)")
    proc, log = start_server()
    t = types.SimpleNamespace(tokens={}, failed_logins=0)
    try:
        setup(t)
        for section_fn in SECTIONS:
            try:
                section_fn(t)
            except Exception as e:  # one broken section must not hide the results of the others
                check("section ran to the end (every attack got an answer)", False, f"{type(e).__name__}: {e}")
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()

    heading("Secrets in the server log")
    text = "".join(log)
    check("no session token appears in the server's log", not any(tok and tok in text for tok in t.tokens.values()))
    check("the server never printed a Python traceback", "Traceback" not in text,
          next((ln for ln in text.splitlines() if "Error" in ln), ""))

    failed = [r for r in results if not r[2]]
    print(f"\n{len(results)} attacks and checks, {len(results) - len(failed)} blocked or passed, {len(failed)} failed")
    for sec, name, _, detail in failed:
        print(f"  FAILED  [{sec}] {name}  {detail}")
    sys.exit(1 if failed else 0)


def setup(t):
    tokens = t.tokens
    marker = "c0ffee" + secrets.token_hex(8)  # ciphertext only alice and bob should ever see
    title = "Secret-" + secrets.token_hex(4)  # group title only its members should ever see

    s, r, alice_key = register("alice")
    tokens["alice"] = r.get("token")
    s, r, bob_key = register("bob")
    tokens["bob"] = r.get("token")
    s, r, carol_key = register("carol")
    tokens["carol"] = r.get("token")
    s, r, _ = register("mallory")  # an attacker with a normal account
    tokens["mallory"] = r.get("token")
    A, B, M = tokens["alice"], tokens["bob"], tokens["mallory"]
    if not all(tokens.values()):
        raise SystemExit("could not create the test accounts")

    s, _, r = post("/api/chats", {"kind": "direct", "with": "bob"}, A)
    dm = r["chat"]["id"]
    s, _, r = post("/api/messages", {"chat_id": dm, "envelope": envelope(["alice", "bob"], marker)}, A)
    m1 = r["id"]
    s, _, r = post(f"/api/attachments?chat_id={dm}", token=A, raw=os.urandom(3000))
    att = r["id"]
    s, _, r = post("/api/chats", {"kind": "group", "title": title, "members": ["bob"]}, A)
    group = r["chat"]["id"]
    s, _, r = post("/api/polls", {"chat_id": group, "envelope": envelope(["alice", "bob"], marker, "rsa")}, A)
    poll = r["id"]
    t.__dict__.update(A=A, B=B, M=M, alice_key=alice_key, bob_key=bob_key, carol_key=carol_key,
                      dm=dm, m1=m1, att=att, group=group, poll=poll, marker=marker, title=title)


def wifi_attacker(t):
    alice_key = t.alice_key
    heading("1. Someone on the same Wi-Fi: listening, or sitting in the middle")
    with tls_socket() as s:
        version, cipher = s.version(), s.cipher()[0]
    check(f"connection uses modern TLS ({version}, {cipher})", version in ("TLSv1.2", "TLSv1.3"))
    check("cipher is authenticated encryption (AES-GCM / ChaCha20)",
          version == "TLSv1.3" or any(x in cipher for x in ("GCM", "CHACHA20", "CCM")), cipher)

    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    old.check_hostname, old.verify_mode = False, ssl.CERT_NONE
    try:
        with warnings.catch_warnings():  # Python rightly warns that these versions are obsolete: that is the point
            warnings.simplefilter("ignore", DeprecationWarning)
            old.minimum_version = ssl.TLSVersion.TLSv1
            old.maximum_version = ssl.TLSVersion.TLSv1_1
        old.set_ciphers("ALL:@SECLEVEL=0")
        err = handshake_error(PORT, "127.0.0.1", old)
    except (ValueError, ssl.SSLError) as e:
        err = str(e)
    check("TLS 1.0 / 1.1 downgrade is refused", err is not None)

    for host in ["127.0.0.1", "localhost"] + ([LAN] if LAN else []):
        err = handshake_error(PORT, host, trust_ca())
        check(f"certificate verifies for {host} with the local CA", err is None, err)

    err = handshake_error(PORT, "127.0.0.1", ssl.create_default_context())
    check("a device that has not installed the CA gets a warning, not a silent connection", err is not None)

    # An attacker in the middle presents their own certificate.
    imp_key, imp_crt = os.path.join(TMP, "impostor.key"), os.path.join(TMP, "impostor.crt")
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", imp_key, "-out", imp_crt,
            "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1")
    fake = fake_tls_server(imp_crt, imp_key, PORT + 1)
    err = handshake_error(PORT + 1, "127.0.0.1", trust_ca())
    fake.close()
    check("man in the middle with a self-made certificate is rejected", err is not None, err)

    # If the CA's private key ever leaked, could it be used to impersonate a real website?
    leaf_key, leaf_csr, leaf_crt = (os.path.join(TMP, f"rogue.{x}") for x in ("key", "csr", "crt"))
    ext = os.path.join(TMP, "rogue.cnf")
    with open(ext, "w") as f:
        f.write("subjectAltName=DNS:www.google.com\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", leaf_key, "-out", leaf_csr,
            "-subj", "/CN=www.google.com")
    openssl("x509", "-req", "-in", leaf_csr, "-CA", CA, "-CAkey", CA_KEY, "-set_serial", "0x" + secrets.token_hex(8), "-days", "2",
            "-out", leaf_crt, "-extfile", ext)
    fake = fake_tls_server(leaf_crt, leaf_key, PORT + 2)
    err = handshake_error(PORT + 2, "www.google.com", trust_ca())
    fake.close()
    check("even the local CA cannot vouch for a real website (name constraints)",
          err is not None and ("subtree" in err or "constraint" in err.lower()), err)

    plain = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    body = json.dumps({"username": "alice", "auth_key": alice_key}).encode()
    plain.sendall(b"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n"
                  % (PORT, len(body)) + body)
    reply, _ = read_all(plain, 5)
    plain.close()
    check("plain http:// is redirected to https://, never answered", reply.startswith(b"HTTP/1.1 301") and b"Location: https://" in reply,
          reply[:60])
    check("a login sent over plain http:// gets no session back", b"token" not in reply)


def malicious_website(t):
    A, M, dm = t.A, t.M, t.dm
    heading("2. A malicious website open in the victim's browser")
    s, h, page = get("/")
    csp = h.get("content-security-policy", "")
    check("page has a Content-Security-Policy that only allows our own scripts",
          "script-src 'self'" in csp and "unsafe-inline" not in csp.split("script-src")[1].split(";")[0], csp)
    check("page cannot be framed (clickjacking)", h.get("x-frame-options") == "DENY" and "frame-ancestors 'none'" in csp)
    check("MIME sniffing off, no Referer leak, own browsing group",
          h.get("x-content-type-options") == "nosniff" and h.get("referrer-policy") == "no-referrer"
          and h.get("cross-origin-opener-policy") == "same-origin")
    check("server header gives no software versions", h.get("server") == "EEMessenger", h.get("server"))

    s, h, _ = get("/api/me", A, headers={"Origin": "https://evil.example"})
    check("API answers carry no CORS permission for other sites", "access-control-allow-origin" not in h)
    s, h, _ = request("OPTIONS", "/api/messages", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
                                                           "Access-Control-Request-Headers": "authorization"})
    check("CORS preflight from another site is refused", s >= 400 and "access-control-allow-origin" not in h, s)
    s, _, _ = request("POST", "/api/messages", raw=json.dumps({"chat_id": dm, "envelope": envelope(["alice", "bob"], "00")}).encode(),
                      headers={"Content-Type": "text/plain", "Origin": "https://evil.example"})
    check("cross-site form post (CSRF) without the session token is rejected", s == 401, s)

    s, _, _ = get("/", headers={"Host": f"evil.example:{PORT}"})
    s2, _, _ = post("/api/prelogin", {"username": "alice"}, headers={"Host": "evil.example"})
    check("DNS rebinding: requests for another site's host name are refused", s == 421 and s2 == 421, (s, s2))
    s, _, _ = get("/", headers={"Host": f"localhost:{PORT}"})
    check("... while localhost and IP addresses still work", s == 200, s)

    traversal = ["/static/../server.py", "/static/..%2fserver.py", "/static/%2e%2e/server.py", "/static/..\\server.py",
                 "/static/....//server.py", "/static/js/../../data/tls/ca.key", "/static/..%5c..%5cdata%5ctls%5cca.key",
                 "/static/../tls/ca.key", "/static//etc/passwd", "/static/C:/Windows/win.ini", "/static/C:\\Windows\\win.ini",
                 "/../server.py", "/static/../data/messenger.db", "/static/%00../server.py"]
    leaked = []
    for path in traversal:
        s, _, out = get(path)
        text = out if isinstance(out, bytes) else json.dumps(out).encode()
        if s != 404 or any(x in text for x in (b"PRIVATE KEY", b"import ", b"SQLite format", b"[fonts]", b"root:")):
            leaked.append(f"{path} -> {s}")
    check(f"path traversal: {len(traversal)} tricks to read server files all get 404", not leaked, leaked)

    sinks = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "DOMParser",
             "createContextualFragment", "srcdoc", "javascript:")
    found = []
    scripts = [os.path.join(d, n) for d, _, names in os.walk(os.path.join(ROOT, "static")) for n in names if n.endswith(".js")]
    for path in scripts:
        name = os.path.relpath(path, os.path.join(ROOT, "static"))
        with open(path, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                code = "" if line.lstrip().startswith(("//", "*", "/*")) else line
                found += [f"{name}:{i} {s}" for s in sinks if s in code]
    for name in ("index.html", "eve.html"):
        with open(os.path.join(ROOT, "static", name), encoding="utf-8") as f:
            html = f.read().lower()
        if "<script>" in html or " onclick=" in html or " onerror=" in html or " onload=" in html:
            found.append(name + ": inline script")
    check(f"frontend never turns text into HTML: {len(scripts)} scripts, no innerHTML / eval / inline scripts", not found, found)

    xss = '<img src=x onerror=alert(document.domain)>'
    s, _, r = post("/api/profile", {"display_name": xss, "about": "<script>alert(1)</script>"}, M)
    s, h, r = get("/api/me", M)
    check("stored-XSS payload in a profile comes back only as JSON data",
          h.get("content-type") == "application/json" and h.get("x-content-type-options") == "nosniff")
    s, r, _ = register("<script>")
    check("usernames cannot contain markup", s == 400, s)

    s, _, r = post("/api/chats", {"kind": "direct", "with": "alice"}, M)
    md = r["chat"]["id"]
    s, _, r = post(f"/api/attachments?chat_id={md}", token=M, raw=b"<html><script>alert(document.cookie)</script></html>")
    s, h, out = get(f"/api/attachments/{r['id']}", A)
    check("an uploaded HTML file is served as raw bytes, never as a page",
          h.get("content-type") == "application/octet-stream" and h.get("x-content-type-options") == "nosniff", h.get("content-type"))


def account_theft(t):
    tokens, A, B, M, alice_key, carol_key, failed_logins = t.tokens, t.A, t.B, t.M, t.alice_key, t.carol_key, t.failed_logins
    heading("3. Stealing passwords and sessions")
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    row = con.execute("SELECT auth_hash FROM users WHERE username = 'alice'").fetchone()
    dbbytes = b"".join(open(DB + x, "rb").read() for x in ("", "-wal") if os.path.exists(DB + x))
    check("the server never receives or stores the password (only a slow hash of a derived key)",
          row["auth_hash"] != alice_key and alice_key.encode() not in dbbytes)
    check("session tokens are 256-bit random values", len(A) >= 43 and len({A, B, M, tokens["carol"]}) == 4)
    stored = [r["token"] for r in con.execute("SELECT token FROM sessions")]
    check("sessions are stored hashed: a copied database holds no usable token",
          A not in stored and hashlib.sha256(A.encode()).hexdigest() in stored and A.encode() not in dbbytes)
    s, _, _ = get("/api/me", stored[0])
    check("... and a stored hash does not work as a token", s == 401, s)

    s, _, r = post("/api/login", {"username": "alice", "auth_key": alice_key})
    second = r.get("token")
    post("/api/logout", {}, second)
    s, _, _ = get("/api/me", second)
    check("a logged-out session is dead", s == 401, s)

    s, _, r = post("/api/login", {"username": "carol", "auth_key": carol_key})
    old_token = r.get("token")
    con.execute("UPDATE sessions SET created = ? WHERE token = ?",
                (S.now() - (S.SESSION_DAYS + 1) * 86400_000, hashlib.sha256(old_token.encode()).hexdigest()))
    con.commit()
    s, _, _ = get("/api/me", old_token)
    check(f"a session older than {S.SESSION_DAYS} days is refused", s == 401, s)
    con.close()
    s, _, _ = get("/api/me", "A" * 20000)
    check("an absurdly long token is refused, not processed", s in (400, 401, 431), s)

    _, _, real = post("/api/prelogin", {"username": "alice"})
    _, _, ghost = post("/api/prelogin", {"username": "ghost_user"})
    check("prelogin looks the same for real and made-up usernames (no account discovery)",
          set(real) == set(ghost) and len(ghost["salt"]) == 32 and real["iterations"] == ghost["iterations"])
    t_real, t_ghost, e_real, e_ghost = [], [], set(), set()
    for _ in range(3):
        t0 = time.perf_counter()
        s, _, r = post("/api/login", {"username": "alice", "auth_key": "ab" * 32})
        t_real.append(time.perf_counter() - t0)
        e_real.add((s, json.dumps(r)))
        t0 = time.perf_counter()
        s, _, r = post("/api/login", {"username": "ghost_user", "auth_key": "ab" * 32})
        t_ghost.append(time.perf_counter() - t0)
        e_ghost.add((s, json.dumps(r)))
    check("wrong password and unknown user give the identical error", e_real == e_ghost and len(e_real) == 1, (e_real, e_ghost))
    gap = abs(statistics.median(t_real) - statistics.median(t_ghost))
    check(f"... and take the same time (difference {gap * 1000:.0f} ms)", gap < 0.15)
    t.failed_logins = failed_logins = 6


def nosy_member(t):
    A, B, M, dm, m1, att, group, poll, marker, title = t.A, t.B, t.M, t.dm, t.m1, t.att, t.group, t.poll, t.marker, t.title
    heading("4. A signed-up user poking at chats they are not in")
    mstream = Stream(M)
    time.sleep(0.4)
    attempts = {
        "read a private chat's messages": get(f"/api/chats/{dm}/messages", M),
        "download a private chat's photo": get(f"/api/attachments/{att}", M),
        "post into someone else's chat": post("/api/messages", {"chat_id": dm, "envelope": envelope(["alice", "bob", "mallory"], "00")}, M),
        "add themself to a group": post(f"/api/chats/{group}/members", {"usernames": ["mallory"]}, M),
        "rename a group / switch it to a breakable cipher": post(f"/api/chats/{group}/update", {"title": "pwned", "scheme": "eceg-toy"}, M),
        "remove a member from a group": post(f"/api/chats/{group}/remove", {"username": "bob"}, M),
        "delete someone else's message": post(f"/api/messages/{m1}/delete", {}, M),
        "vote in another group's poll": post(f"/api/polls/{poll}/vote", {"c": "ab" * 16}, M),
        "close another group's poll": post(f"/api/polls/{poll}/close", {}, M),
        "send read receipts / typing into a private chat": post("/api/typing", {"chat_id": dm}, M),
        "guess chat ids": get("/api/chats/99999/messages", M),
    }
    for what, (s, _, _) in attempts.items():
        check(f"cannot {what}", s in (403, 404), s)
    s, _, _ = post(f"/api/chats/{group}/update", {"scheme": "affine"}, B)
    check("a group member who is not admin cannot downgrade the cipher", s in (400, 403), s)
    s, _, _ = post(f"/api/messages/{m1}/delete", {}, B)
    check("even the other person in a chat cannot delete your messages", s == 403, s)
    s, _, r = post("/api/messages", {"chat_id": dm, "envelope": envelope(["alice", "bob", "mallory"], marker)}, A)
    check("server refuses to hand a message key to an outsider", s == 409 and r.get("members") == ["alice", "bob"], (s, r))
    s, _, r = post("/api/messages", {"chat_id": dm, "sender": "bob", "from": "bob", "envelope": envelope(["alice", "bob"], marker)}, A)
    spoof = r.get("id")
    _, _, r = get(f"/api/chats/{dm}/messages", B)
    sent = next((m for m in r["messages"] if m["id"] == spoof), {})
    check("a forged 'sender' field is ignored: messages carry the real account", sent.get("sender") == "alice", sent.get("sender"))
    post("/api/typing", {"chat_id": dm}, A)
    post("/api/polls", {"chat_id": group, "envelope": envelope(["alice", "bob"], marker, "rsa")}, A)
    time.sleep(0.6)
    mstream.close()
    seen = json.dumps(mstream.events)
    check("live stream never shows an outsider other people's messages, polls or group names",
          mstream.events and marker not in seen and title not in seen, f"{len(mstream.events)} events")

    if LAN:
        lan_paths = ["/eve", "/eve.html", "/static/eve.html", "/static/js/eve.js", "/static/JS/EVE.JS", "/static/css/eve.css",
                     "/static/./eve.html", "/api/eve/stream", f"/api/eve/attachments/{att}"]
        def lan_status(path):
            try:
                return get(path, host=LAN, timeout=5)[0]
            except (OSError, ssl.SSLError):
                return "no answer"
        open_ = [p for p in lan_paths if lan_status(p) != 404]
        check(f"the eavesdropper console is closed to other devices ({len(lan_paths)} paths via {LAN})", not open_, open_)
        check("... and the app says so", get("/api/health", host=LAN)[2].get("eve") is False)
    else:
        info("no Wi-Fi address found, skipped the 'eve from another device' checks")
    s = get("/eve")[0]
    conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=trust_ca(), timeout=5)
    conn.request("GET", "/api/eve/stream")
    s2 = conn.getresponse().status
    conn.close()
    check("... but still works on the server's own machine", s == 200 and s2 == 200, (s, s2))


def denial_of_service(t):
    A, B, dm = t.A, t.B, t.dm
    heading("5. Knocking the server over")

    def timed(payload, **kw):
        t0 = time.time()
        out = raw_https(payload, **kw)
        return status_of(out), time.time() - t0

    head = f"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nContent-Type: application/json\r\n"
    for label, extra, want in [
        ("negative Content-Length", "Content-Length: -1\r\n", {400}),
        ("non-numeric Content-Length", "Content-Length: lots\r\n", {400}),
        ("20-digit Content-Length", "Content-Length: 99999999999999999999\r\n", {400, 413}),
        ("chunked body (request smuggling)", "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n", {400, 411}),
        (f"JSON body over {S.MAX_JSON // 2**20} MB", f"Content-Length: {S.MAX_JSON + 1}\r\n", {413}),
    ]:
        st, took = timed((head + extra + "\r\n").encode())
        check(f"{label}: answered {st or 'nothing'} in {took:.1f} s", st in want and took < 3, st)
    st, took = timed(f"POST /api/attachments?chat_id={dm} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {A}\r\n"
                     f"Content-Length: {S.MAX_ATTACHMENT + 1}\r\n\r\n".encode())
    check(f"upload over {S.MAX_ATTACHMENT // 2**20} MB refused before it is read ({st})", st == 413 and took < 3, st)
    for label, body in [("malformed JSON", b"{\"username\": "), ("JSON nested a million deep", b"[" * 1_000_000),
                        ("JSON that is not an object", b"[1,2,3]"), ("a 100,000-digit number", b"{\"n\": " + b"9" * 100000 + b"}")]:
        s, _, r = request("POST", "/api/prelogin", raw=body)
        check(f"{label}: clean 400", s == 400, s)
    # The server stops reading at the limit, so its reply can be lost to a connection reset; either way it must stay up.
    st, _ = timed(("GET /" + "a" * 70000 + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").encode())
    check(f"70 KB request line: refused ({st or 'connection reset'})", st in (400, 414, None) and get("/api/health")[0] == 200, st)
    st, _ = timed(("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n" + "".join(f"X-{i}: y\r\n" for i in range(300)) + "\r\n").encode())
    check(f"300 headers: refused ({st or 'connection reset'})", st in (400, 431, None) and get("/api/health")[0] == 200, st)

    def closes_within(sock, seconds):
        t0 = time.time()
        _, closed = read_all(sock, seconds)
        return closed, time.time() - t0

    s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    closed, took = closes_within(s, TIMEOUT + 4)
    s.close()
    check(f"silent connection (no TLS handshake) dropped after {took:.1f} s", closed, took)
    s = tls_socket()
    s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")  # slowloris: never finish the headers
    closed, took = closes_within(s, TIMEOUT + 4)
    s.close()
    check(f"slowloris (headers never finished) dropped after {took:.1f} s", closed, took)
    s = tls_socket()
    s.sendall(b"POST /api/prelogin HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 1000\r\n\r\n{\"u")  # slow body
    closed, took = closes_within(s, TIMEOUT + 4)
    s.close()
    check(f"slow body (promised 1000 bytes, sent 4) dropped after {took:.1f} s", closed, took)

    flood, dropped = [], 0
    for _ in range(S.MAX_CONNECTIONS_PER_IP + 20):
        try:
            flood.append(socket.create_connection(("127.0.0.1", PORT), timeout=5))
        except OSError:
            dropped += 1
    time.sleep(0.5)
    for c in flood:
        c.setblocking(False)
        try:
            if c.recv(1) == b"":
                dropped += 1
        except BlockingIOError:
            pass
        except OSError:
            dropped += 1
    check(f"connection flood: {S.MAX_CONNECTIONS_PER_IP + 20} at once from one address, {dropped} turned away",
          dropped >= 15, dropped)
    if LAN:
        s, _, _ = get("/api/health", host=LAN, timeout=5)
        check("... while another device is still served during the flood", s == 200, s)
    for c in flood:
        c.close()
    time.sleep(0.3)
    check("... and the server recovers as soon as it stops", get("/api/health", timeout=5)[0] == 200)

    g = socket.create_connection(("127.0.0.1", PORT), timeout=5)
    g.sendall(os.urandom(4096))
    read_all(g, TIMEOUT + 2)
    g.close()
    out = raw_https(os.urandom(2048) + b"\r\n\r\n", limit=TIMEOUT + 2)
    check("random garbage, plain and inside TLS, does not crash it", get("/api/health")[0] == 200, out[:40])

    sent = limited = 0
    retry = None
    for i in range(S.LIMITS["send-user"][0] + 10):
        s, h, _ = post("/api/messages", {"chat_id": dm, "envelope": envelope(["alice", "bob"], "aa")}, A)
        if s == 429:
            limited, retry = i + 1, h.get("retry-after")
            break
        sent += 1
    check(f"message flood: cut off after {sent} messages in a minute, with Retry-After",
          limited and sent <= S.LIMITS["send-user"][0] and retry, (sent, retry))
    for i in range(S.LIMITS["upload-user"][0] + 5):
        s, _, _ = post(f"/api/attachments?chat_id={dm}", token=B, raw=b"x" * 100)
        if s == 429:
            break
    check(f"upload flood: cut off after {i} uploads in a minute", s == 429 and i <= S.LIMITS["upload-user"][0], (s, i))


def password_guessing(t):
    bob_key, carol_key, failed_logins = t.bob_key, t.carol_key, t.failed_logins
    heading("6. Guessing passwords")
    tries, s, h = 0, None, {}
    for tries in range(1, S.LIMITS["login-user"][0] + 3):
        s, h, _ = post("/api/login", {"username": "bob", "auth_key": secrets.token_hex(32)})
        if s == 429:
            break
    failed_logins += tries - 1
    check(f"guessing one account's password: locked after {tries - 1} wrong tries, Retry-After {h.get('retry-after')} s",
          s == 429 and tries - 1 <= S.LIMITS["login-user"][0] and h.get("retry-after"), (s, tries))
    s, _, _ = post("/api/login", {"username": "bob", "auth_key": "cd" * 32}, headers={"X-Forwarded-For": "203.0.113.7", "X-Real-IP": "203.0.113.7"})
    check("pretending to be another address (X-Forwarded-For) does not reset the lock", s == 429, s)
    s, _, _ = post("/api/login", {"username": "bob", "auth_key": bob_key})
    check("while locked, even bob's real password waits (the price of the lock)", s == 429, s)
    info("anyone can lock an account for 15 minutes this way; SECURITY.md explains the trade-off")

    spray = 0
    for spray in range(1, S.LIMITS["login-ip"][0] + 3):
        s, _, _ = post("/api/login", {"username": f"victim{spray}", "auth_key": "ab" * 32})
        if s == 429:
            break
    check(f"one password tried across many accounts: this address cut off after {failed_logins + spray - 1} failures",
          s == 429 and failed_logins + spray - 1 <= S.LIMITS["login-ip"][0], (s, failed_logins + spray - 1))
    if LAN:
        s, _, _ = post("/api/login", {"username": "carol", "auth_key": carol_key}, host=LAN)
        check("... while other devices can still sign in", s == 200, s)

    for i in range(S.LIMITS["register-ip"][0] + 2):
        s, _, _ = register(f"spam{secrets.token_hex(3)}")
        if s == 429:
            break
    check(f"mass sign-ups: cut off after {registrations - 1} accounts from one address", s == 429
          and registrations - 1 <= S.LIMITS["register-ip"][0], (s, registrations))


def behind_proxy(t):
    """The public deployment: plain HTTP behind a hosting proxy (Render), started as in render.yaml.

    Measured on Render: the app's connection comes from a local sidecar (127.0.0.1) and X-Forwarded-For
    ends "visitor, Cloudflare edge, Render balancer", with a different edge and balancer from one request
    to the next. Anything the visitor sent comes before those three."""
    heading("7. Behind a hosting proxy, as deployed on Render")
    public = "demo-messenger.onrender.com"

    def start(port, *extra):
        env = dict(os.environ, RENDER_EXTERNAL_HOSTNAME=public, PORT=str(port))
        return subprocess.Popen([sys.executable, "-u", SERVER, "--host", "127.0.0.1", "--trust-proxy", "3", *extra,
                                 "--db", os.path.join(TMP, f"proxy{port}.db"), "--request-timeout", str(TIMEOUT)],
                                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def call(port, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                         headers={"Host": public, "Content-Type": "application/json", **(headers or {})})
            r = conn.getresponse()
            r.read()
            return r.status
        finally:
            conn.close()

    def wait_up(port):
        for _ in range(100):
            try:
                if call(port, "GET", "/api/health") == 200:
                    return
            except OSError:
                time.sleep(0.1)

    def rand_ip(*prefix):
        return ".".join([*map(str, prefix)] + [str(secrets.randbelow(250) + 1) for _ in range(4 - len(prefix))])

    def via_render(visitor, sent=None):
        """X-Forwarded-For as Render delivers it: what the visitor sent, then the three added entries."""
        added = [visitor, rand_ip(172, 68), rand_ip(10)]
        return {"X-Forwarded-For": ", ".join(([sent] if sent else []) + added)}

    port = PORT + 3
    proc = start(port, "--eve-remote")
    try:
        wait_up(port)
        check(f"answers on its public name ({public})", call(port, "GET", "/", via_render("198.51.100.1")) == 200)
        check("still refuses other host names (DNS rebinding)",
              call(port, "GET", "/", {"Host": "evil.example", **via_render("198.51.100.1")}) == 421)
        check("the platform's health check works under an internal name, with no X-Forwarded-For",
              call(port, "GET", "/api/health", {"Host": "srv-internal:10000"}) == 200)

        # Every request arrives from the proxy, so limits must follow the address the proxies recorded, three
        # entries from the right. Counting one would land on Render's balancers, which change per request.
        limit, s, n = S.LIMITS["register-ip"][0], None, 0
        bundle = {"v": 1, "rsa": {}, "rabin": {}, "paillier": {"n": format(N_, "x")}, "dh": {}, "ecdh": {}, "eceg": {}}

        def signup(visitor):
            return call(port, "POST", "/api/register", via_render(visitor, sent=rand_ip()),
                        {"username": "p" + secrets.token_hex(4), "display_name": "Proxy Visitor", "age": 21,
                         "email": secrets.token_hex(6) + "@example.org", "salt": "aa" * 16, "iterations": 300000,
                         "auth_key": secrets.token_hex(32), "bundle": bundle, "fingerprint": "fp", "vault": VAULT})

        for n in range(1, limit + 3):
            s = signup("198.51.100.7")
            if s == 429:
                break
        check(f"limits follow the real visitor across changing Cloudflare edges and Render balancers, "
              f"and a faked X-Forwarded-For start does not help: cut off after {n - 1} sign-ups",
              s == 429 and n - 1 <= limit, (s, n))
        check("... while another visitor behind the same proxies is unaffected", signup("198.51.100.8") == 200)

        held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(S.MAX_CONNECTIONS_PER_IP + 10)]
        ok = call(port, "GET", "/api/health") == 200
        for c in held:
            c.close()
        check(f"{S.MAX_CONNECTIONS_PER_IP + 10} open connections from the proxy's one address are not refused", ok)
    finally:
        stop(proc)

    # Without --eve-remote, /eve is for this machine only. Behind Render the connection itself comes from
    # 127.0.0.1, so that must not count as local.
    port = PORT + 4
    proc = start(port)
    try:
        wait_up(port)
        check("without --eve-remote, a request with no X-Forwarded-For from the local sidecar does not open /eve",
              call(port, "GET", "/eve") == 404)
        check("... nor does a visitor who writes 127.0.0.1 at the start of X-Forwarded-For",
              call(port, "GET", "/eve", via_render("198.51.100.9", sent="127.0.0.1")) == 404)
        check("... nor a header too short to hold the proxies' record",
              call(port, "GET", "/eve", {"X-Forwarded-For": "127.0.0.1, 127.0.0.1"}) == 404)
    finally:
        stop(proc)


def stop(proc):
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()


def signup_details(t):
    """Sign-up asks for a name, an age and a Gmail address or phone number, so that one person cannot open
    several accounts. Runs on its own server, started on a database from before these details existed."""
    heading("8. Duplicate accounts and the details asked at sign-up")
    port, db = PORT + 5, os.path.join(TMP, "signup.db")
    bundle = {"v": 1, "rsa": {}, "rabin": {}, "paillier": {"n": format(N_, "x")}, "dh": {}, "ecdh": {}, "eceg": {}}

    legacy_key, legacy_salt = secrets.token_hex(32), secrets.token_hex(16)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE users (username TEXT PRIMARY KEY, display_name TEXT NOT NULL, about TEXT NOT NULL DEFAULT '', "
                "salt TEXT NOT NULL, iterations INTEGER NOT NULL, auth_hash TEXT NOT NULL, auth_salt TEXT NOT NULL, "
                "bundle TEXT NOT NULL, fingerprint TEXT NOT NULL, vault TEXT NOT NULL, created REAL NOT NULL, last_seen REAL)")
    con.execute("INSERT INTO users VALUES ('oldtimer', 'Old Timer', '', ?, 300000, ?, ?, ?, 'fp-old', ?, 0, NULL)",
                ("aa" * 16, S.Hub.hash_auth(legacy_key, legacy_salt), legacy_salt, json.dumps(bundle), json.dumps(VAULT)))
    con.commit()
    con.close()

    log_path = os.path.join(TMP, "signup.log")
    with open(log_path, "wb") as log:
        proc = subprocess.Popen([sys.executable, "-u", SERVER, "--host", "127.0.0.1", "--port", str(port), "--db", db,
                                 "--request-timeout", str(TIMEOUT)], stdout=log, stderr=subprocess.STDOUT)

    def call(method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                         headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            out = r.read()
            try:
                out = json.loads(out)
            except ValueError:
                pass
            return r.status, out
        finally:
            conn.close()

    def signup(username, **fields):
        body = {"username": username, "display_name": username.title(), "age": 21, "salt": "aa" * 16, "iterations": 300000,
                "auth_key": secrets.token_hex(32), "bundle": bundle, "fingerprint": "fp-" + username, "vault": VAULT, **fields}
        return call("POST", "/api/register", body)

    def first_event(path, name):
        """The first event of that name on a live stream (the bootstrap or Eve's snapshot)."""
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            sock.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            buf, event, deadline = b"", None, time.time() + 5
            while time.time() < deadline:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.decode("utf-8", "replace").rstrip("\r")
                    if line.startswith("event: "):
                        event = line[7:]
                    elif line.startswith("data: ") and event == name:
                        return json.loads(line[6:])
        finally:
            sock.close()
        return None

    try:
        for _ in range(100):
            try:
                if call("GET", "/api/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.1)
        s, _ = call("POST", "/api/login", {"username": "oldtimer", "auth_key": legacy_key})
        check("a database from before this change opens, and its accounts still sign in", s == 200, s)

        s, r = signup("jane", display_name="Jane Doe", email="Jane.Doe@gmail.com", phone="+91 98765 43210")
        check("signs up with name, age, Gmail and contact number", s == 200, (s, r))
        mine = r.get("user", {}).get("private") if isinstance(r, dict) else None
        check("... and gives only the new user their age and masked details back",
              mine == {"age": 21, "contact": {"email": "j•••e@gmail.com", "phone": "+91 ••••••3210"}}, mine)

        for label, fields in [("the same Gmail with dots, capitals and a +tag", {"email": "JANEDOE+second@gmail.com"}),
                              ("the same Gmail at googlemail.com", {"email": "j.a.n.e.d.o.e@googlemail.com"}),
                              ("the same number without +91", {"phone": "98765-43210"}),
                              ("the same number with a leading 0", {"phone": "098765 43210"})]:
            s, r = signup("dup" + secrets.token_hex(3), **fields)
            check(f"refuses a second account with {label}", s == 409, (s, r))

        for label, fields in [("neither a Gmail address nor a number", {}),
                              ("an age under 13", {"email": "kid@gmail.com", "age": 12}),
                              ("no age", {"email": "noage@gmail.com", "age": None}),
                              ("a blank name", {"email": "noname@gmail.com", "display_name": "   "}),
                              ("a malformed email address", {"email": "jane@"}),
                              ("an Indian number that cannot exist", {"phone": "+91 12345 67890"})]:
            s, r = signup("bad" + secrets.token_hex(3), **fields)
            check(f"refuses a sign-up with {label}", s == 400, (s, r))

        s, r = signup("arjun", phone="+91 91234 56789")
        check("a contact number alone is enough", s == 200, (s, r))
        arjun = r.get("token") if isinstance(r, dict) else None
        s, r = signup("meera", email="meera@iitk.ac.in")
        check("an email address alone is enough, Gmail or not", s == 200, (s, r))

        boot = first_event(f"/api/stream?token={arjun}", "bootstrap") or {}
        users = json.dumps(boot.get("users", []), ensure_ascii=False)
        jane = next((u for u in boot.get("users", []) if u["username"] == "jane"), None)
        check("other users see Jane's name, but not her age or contact details",
              jane is not None and jane["display_name"] == "Jane Doe" and '"private"' not in users and '"age"' not in users
              and "•" not in users and "3210" not in users, users[:200])

        con = sqlite3.connect(db)
        indexes = [v for row in con.execute("SELECT email_index, phone_index FROM users") for v in row if v]
        con.close()
        snap = json.dumps(first_event("/api/eve/stream", "snapshot") or {}, ensure_ascii=False)
        check("Eve's console shows no ages, masked details or contact hashes",
              '"age"' not in snap and "•" not in snap and not any(i in snap for i in indexes) and '"users"' in snap, snap[:200])

        raw = b"".join(open(f, "rb").read() for f in (db, db + "-wal") if os.path.exists(f))
        leaked = [v for v in ("janedoe", "Jane.Doe", "9876543210", "98765 43210", "9123456789", "meera@iitk") if v.encode() in raw]
        check("a copied database holds no email address or phone number, only keyed hashes and masked hints", not leaked, leaked)
        key_file = os.path.join(TMP, "contact.key")
        check("the key for those hashes is kept outside the database",
              os.path.exists(key_file) and open(key_file, "rb").read() not in raw)
    finally:
        stop(proc)
    text = open(log_path, encoding="utf-8", errors="replace").read()
    check("this server never printed a Python traceback either", "Traceback" not in text,
          next((ln for ln in text.splitlines() if "Error" in ln), ""))


def google_signin(t):
    """Sign in with Google, against a stand-in for Google run by this test: its own RSA key, token
    endpoint and key list, made to send each kind of bad answer a real attacker could arrange."""
    heading("9. Sign in with Google (against a stand-in for Google)")
    import base64
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs as qs_parse, urlparse as url_parse

    def b64(data):
        return base64.urlsafe_b64encode(data if isinstance(data, bytes) else json.dumps(data).encode()).rstrip(b"=").decode()

    def prime(bits):
        small = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]
        while True:
            p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
            if any(p % q == 0 for q in small):
                continue
            d, r = p - 1, 0
            while d % 2 == 0:
                d, r = d // 2, r + 1
            for _ in range(20):  # Miller-Rabin
                x = pow(secrets.randbelow(p - 3) + 2, d, p)
                if x in (1, p - 1):
                    continue
                for _ in range(r - 1):
                    x = pow(x, 2, p)
                    if x == p - 1:
                        break
                else:
                    break
            else:
                return p

    p_, q_ = prime(1024), prime(1024)
    n, e = p_ * q_, 65537
    d = pow(e, -1, (p_ - 1) * (q_ - 1))
    client_id, client_secret = "test-client.apps.googleusercontent.com", secrets.token_urlsafe(16)

    def jwt(claims, kid="k1", alg="RS256", bad_sig=False):
        head = b64({"alg": alg, "kid": kid, "typ": "JWT"})
        body = b64(claims)
        k = (n.bit_length() + 7) // 8
        digest = S.SHA256_DIGEST_INFO + hashlib.sha256(f"{head}.{body}".encode()).digest()
        sig = pow(int.from_bytes(b"\x00\x01" + b"\xff" * (k - len(digest) - 3) + b"\x00" + digest, "big"), d, n).to_bytes(k, "big")
        if bad_sig:
            sig = sig[:-1] + bytes([sig[-1] ^ 1])
        return f"{head}.{body}.{b64(sig)}"

    fake = types.SimpleNamespace(codes={}, token_calls=0)

    class FakeGoogle(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, status, obj):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply(200, {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
                                       "n": b64(n.to_bytes(256, "big")), "e": b64(e.to_bytes(3, "big"))}]})

        def do_POST(self):
            fake.token_calls += 1
            form = {k: v[0] for k, v in qs_parse(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
            flow = fake.codes.pop(form.get("code"), None)  # a code works once
            ok = (flow and form.get("client_id") == client_id and form.get("client_secret") == client_secret
                  and form.get("grant_type") == "authorization_code" and form.get("redirect_uri") == flow["redirect_uri"]
                  and b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest()) == flow["challenge"])
            if not ok:
                return self.reply(400, {"error": "invalid_grant"})
            now_s = int(time.time())
            claims = {"iss": "https://accounts.google.com", "aud": client_id, "sub": "1" + secrets.token_hex(8),
                      "email": flow["email"], "email_verified": True, "nonce": flow["nonce"], "iat": now_s, "exp": now_s + 3600}
            claims.update(flow["claims"])
            self.reply(200, {"id_token": jwt(claims, **flow["jwt"]), "token_type": "Bearer"})

    gport, port = PORT + 7, PORT + 6
    google = ThreadingHTTPServer(("127.0.0.1", gport), FakeGoogle)
    threading.Thread(target=google.serve_forever, daemon=True).start()
    env = dict(os.environ, GOOGLE_CLIENT_ID=client_id, GOOGLE_CLIENT_SECRET=client_secret,
               WGRAM_GOOGLE_AUTH_URL=f"http://127.0.0.1:{gport}/auth", WGRAM_GOOGLE_TOKEN_URL=f"http://127.0.0.1:{gport}/token",
               WGRAM_GOOGLE_JWKS_URL=f"http://127.0.0.1:{gport}/certs")
    log_path = os.path.join(TMP, "google.log")
    with open(log_path, "wb") as log:
        proc = subprocess.Popen([sys.executable, "-u", SERVER, "--host", "127.0.0.1", "--port", str(port),
                                 "--db", os.path.join(TMP, "google.db"), "--request-timeout", str(TIMEOUT)],
                                env=env, stdout=log, stderr=subprocess.STDOUT)

    def call(method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            conn.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                         headers={"Content-Type": "application/json", **(headers or {})})
            r = conn.getresponse()
            out = r.read()
            try:
                out = json.loads(out)
            except ValueError:
                pass
            return r.status, {k.lower(): v for k, v in r.getheaders()}, out
        finally:
            conn.close()

    def round_trip(email="Ada.Lovelace@gmail.com", send_cookie=True, state=None, claims=None, jwt_args=None):
        """Start at Wgram, play Google's part, come back. Returns (ticket, error, start headers, auth params, code)."""
        s, h, _ = call("GET", "/auth/google/start")
        params = {k: v[0] for k, v in qs_parse(url_parse(h.get("location", "")).query).items()}
        code = secrets.token_urlsafe(12)
        fake.codes[code] = {"nonce": params.get("nonce"), "challenge": params.get("code_challenge"),
                            "redirect_uri": params.get("redirect_uri"), "email": email,
                            "claims": claims or {}, "jwt": jwt_args or {}}
        cookie = {"Cookie": h.get("set-cookie", "").split(";")[0]} if send_cookie else {}
        s, back, _ = call("GET", f"/auth/google/callback?code={code}&state={state or params.get('state')}", headers=cookie)
        frag = {k: v[0] for k, v in qs_parse(url_parse(back.get("location", "")).fragment).items()}
        return frag.get("google"), frag.get("google-error"), h, params, code, cookie

    def signup(username, **fields):
        body = {"username": username, "display_name": username.title(), "age": 21, "salt": "aa" * 16, "iterations": 300000,
                "auth_key": secrets.token_hex(32), "fingerprint": "fp-" + username, "vault": VAULT,
                "bundle": {"v": 1, "rsa": {}, "rabin": {}, "paillier": {"n": format(N_, "x")}, "dh": {}, "ecdh": {}, "eceg": {}}, **fields}
        s, _, r = call("POST", "/api/register", body)
        return s, r

    try:
        for _ in range(100):
            try:
                if call("GET", "/api/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.1)
        check("the server says Sign in with Google is on", call("GET", "/api/health")[2].get("google") is True)

        ticket, err, h, params, code, cookie = round_trip()
        cookie_attrs = h.get("set-cookie", "")
        check("sends the browser to Google with state, nonce, PKCE (S256), scope 'openid email' and its callback address",
              h.get("location", "").startswith(f"http://127.0.0.1:{gport}/auth?") and params.get("client_id") == client_id
              and params.get("code_challenge_method") == "S256" and len(params.get("state", "")) >= 32
              and len(params.get("nonce", "")) >= 32 and params.get("scope") == "openid email"
              and params.get("redirect_uri") == f"http://127.0.0.1:{port}/auth/google/callback", params)
        check("... and ties the answer to this browser with an HttpOnly, SameSite=Lax cookie",
              all(a in cookie_attrs for a in ("HttpOnly", "SameSite=Lax", "Path=/auth/google")), cookie_attrs)
        check("a genuine answer from Google comes back as a ticket for the sign-up form", bool(ticket) and not err, err)
        s, r = signup("ada", google_ticket=ticket, phone="+91 98765 43210")
        mine = r.get("user", {}).get("private", {}) if isinstance(r, dict) else {}
        check("the ticket creates the account, with the Gmail marked as confirmed by Google",
              s == 200 and mine.get("contact", {}).get("email") == "a•••e@gmail.com" and mine["contact"].get("google") is True, (s, r))

        ticket2, _, _, _, _, _ = round_trip(email="adalovelace+second@googlemail.com")
        s, r = signup("ada2", google_ticket=ticket2)
        check("a second account for the same Google address, spelt differently, is refused", s == 409, (s, r))
        s, r = signup("typed", email="someone@gmail.com")
        check("a typed Gmail address is not enough once Google is on", s == 400, (s, r))
        _, mac = ticket.split(".")
        forged = b64({"email": "victim@gmail.com", "exp": time.time() + 900}) + "." + mac
        s, r = signup("forger", google_ticket=forged)
        check("a forged ticket (another address, same signature) is refused", s == 400, (s, r))

        before = fake.token_calls
        _, err, *_ = round_trip(send_cookie=False)
        check("an answer arriving in a browser that did not start the sign-in is refused, before asking Google",
              err and fake.token_calls == before, err)
        before = fake.token_calls
        _, err, *_ = round_trip(state="x" * 32)
        check("an answer with the wrong state is refused, before asking Google", err and fake.token_calls == before, err)

        for label, kw in [("a token with a broken signature", {"jwt_args": {"bad_sig": True}}),
                          ("a token signed with a key Google does not publish", {"jwt_args": {"kid": "k9"}}),
                          ("an unsigned token (alg: none)", {"jwt_args": {"alg": "none"}}),
                          ("a token meant for another app", {"claims": {"aud": "other.apps.googleusercontent.com"}}),
                          ("a token from another issuer", {"claims": {"iss": "https://evil.example"}}),
                          ("an expired token", {"claims": {"exp": int(time.time()) - 600}}),
                          ("a token from another sign-in (nonce)", {"claims": {"nonce": "n" * 32}}),
                          ("a token whose email Google has not verified", {"claims": {"email_verified": False}})]:
            tk, err, *_ = round_trip(**kw)
            check(f"refuses {label}", err and not tk, (tk, err))

        _, _, _, params2, code2, cookie2 = round_trip()
        s, back2, _ = call("GET", f"/auth/google/callback?code={code2}&state={params2.get('state')}", headers=cookie2)
        frag = {k: v[0] for k, v in qs_parse(url_parse(back2.get("location", "")).fragment).items()}
        check("a sign-in code used a second time is refused", "google-error" in frag and "google" not in frag, frag)
    finally:
        stop(proc)
        google.shutdown()
    text = open(log_path, encoding="utf-8", errors="replace").read()
    check("Google's codes and the tickets stay out of the server log",
          code not in text and code2 not in text and ticket[:40] not in text and "/auth/google/callback?(hidden)" in text)
    check("this server never printed a Python traceback either", "Traceback" not in text,
          next((ln for ln in text.splitlines() if "Error" in ln), ""))


SECTIONS = [wifi_attacker, malicious_website, account_theft, nosy_member, denial_of_service, password_guessing, behind_proxy,
            signup_details, google_signin]


if __name__ == "__main__":
    main()
