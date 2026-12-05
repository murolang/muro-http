#!/usr/bin/env python3
"""Static file server checks for plain HTTP/1.1, TLS HTTP/1.1, and h2.

usage: test_static.py PLAIN_BIN TLS_BIN

The fixture is a temporary directory. Precompressed .br siblings are
fixed bytes, not brotli. .gz siblings are real gzip of the original.
"""

import gzip
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_h2_tls as h2

HOST = "127.0.0.1"
AE = "br;q=1, gzip;q=0.8"
OUTSIDE = b"OUTSIDE-SECRET-BYTES-not-a-static-file\n"

# HttpArena names. The five binary files have no precompressed sibling.
FILES = [
    ("reset.css", 8 * 1024, "text/css", True),
    ("layout.css", 40 * 1024, "text/css", True),
    ("theme.css", 80 * 1024, "text/css", True),
    ("components.css", 150 * 1024, "text/css", True),
    ("utilities.css", 200 * 1024, "text/css", True),
    ("analytics.js", 12 * 1024, "text/javascript", True),
    ("helpers.js", 40 * 1024, "text/javascript", True),
    ("app.js", 100 * 1024, "text/javascript", True),
    ("vendor.js", 200 * 1024, "text/javascript", True),
    ("router.js", 300 * 1024, "text/javascript", True),
    ("header.html", 55 * 1024, "text/html; charset=utf-8", True),
    ("footer.html", 120 * 1024, "text/html; charset=utf-8", True),
    ("regular.woff2", 18 * 1024, "font/woff2", False),
    ("bold.woff2", 22 * 1024, "font/woff2", False),
    ("logo.svg", 15 * 1024, "image/svg+xml", True),
    ("icon-sprite.svg", 70 * 1024, "image/svg+xml", True),
    ("hero.webp", 45 * 1024, "image/webp", False),
    ("thumb1.webp", 6 * 1024, "image/webp", False),
    ("thumb2.webp", 20 * 1024, "image/webp", False),
    ("manifest.json", 3 * 1024, "application/json", True),
]


class Fail(Exception):
    pass


results = []


def check(name, fn):
    try:
        fn()
    except Exception as e:
        results.append((name, False))
        print("FAIL %s: %s: %s" % (name, type(e).__name__, e))
        return
    results.append((name, True))
    print("PASS %s" % name)


def blob(name, n):
    prefix = (name + "\n").encode()
    if n < len(prefix):
        return prefix[:n]
    body = bytearray(prefix)
    body.extend((i * 17 + n) % 251 for i in range(n - len(prefix)))
    return bytes(body)


def build_fixture(root):
    files = {}
    br = {}
    gz = {}
    for name, n, _typ, sib in FILES:
        data = blob(name, n)
        path = os.path.join(root, name)
        with open(path, "wb") as f:
            f.write(data)
        files[name] = data
        if sib:
            raw_br = b"BR-STANDIN\n" + name.encode() + b"\n" + data[:32]
            with open(path + ".br", "wb") as f:
                f.write(raw_br)
            br[name] = raw_br
            raw_gz = gzip.compress(data)
            with open(path + ".gz", "wb") as f:
                f.write(raw_gz)
            gz[name] = raw_gz
    extras = {
        "tick.txt": b"tick\n",
        "empty.txt": b"",
        "wide.bin": b"W" * 65536,
        "my file.txt": b"space name\n",
        "café.txt": "café\n".encode(),
        "a..b.txt": b"dots\n",
        "%2e%2e": b"percent-dotdot-name\n",
        os.path.join("sub", "nested.txt"): b"nested\n",
    }
    os.mkdir(os.path.join(root, "sub"))
    for name, data in extras.items():
        path = os.path.join(root, name)
        with open(path, "wb") as f:
            f.write(data)
        files[name] = data
    with open(os.path.join(root, ".secret"), "wb") as f:
        f.write(b"hidden\n")
    outside = os.path.join(root, "..", "outside-secret")
    outside = os.path.abspath(outside)
    with open(outside, "wb") as f:
        f.write(OUTSIDE)
    os.symlink(outside, os.path.join(root, "escape"))
    os.symlink(os.path.dirname(outside), os.path.join(root, "escape-dir"))
    os.symlink("tick.txt", os.path.join(root, "inside"))
    os.symlink("loop-b", os.path.join(root, "loop-a"))
    os.symlink("loop-a", os.path.join(root, "loop-b"))
    os.mkfifo(os.path.join(root, "pipe"))
    os.mkdir(os.path.join(root, "adir"))
    unread = os.path.join(root, "unread.txt")
    with open(unread, "wb") as f:
        f.write(b"secret-unreadable\n")
    if os.geteuid() == 0:
        print("SKIP unreadable file: euid is 0, chmod 0 would still be readable")
        os.remove(unread)
        unread = None
    else:
        os.chmod(unread, 0)
    return files, br, gz, outside, unread


def http_req(method, path, headers=None, body=b"", close=False):
    lines = ["%s %s HTTP/1.1" % (method, path), "Host: h"]
    if headers:
        for k, v in headers:
            lines.append("%s: %s" % (k, v))
    if close:
        lines.append("Connection: close")
    if body:
        lines.append("Content-Length: %d" % len(body))
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


class Conn:
    def __init__(self, port, tls_ctx=None, timeout=5):
        raw = socket.create_connection((HOST, port), timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if tls_ctx is not None:
            self.s = tls_ctx.wrap_socket(raw, server_hostname=HOST)
        else:
            self.s = raw
        self.s.settimeout(timeout)
        self.buf = b""

    def send(self, data):
        self.s.sendall(data)

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass

    def _fill(self):
        chunk = self.s.recv(65536)
        if not chunk:
            return False
        self.buf += chunk
        return True

    def response(self, allow_short=False, head=False):
        while b"\r\n\r\n" not in self.buf:
            if not self._fill():
                raise Fail("eof before headers %r" % self.buf[:120])
        head_b, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head_b.decode("latin1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2 or not parts[1].isdigit():
            raise Fail("bad status %r" % lines[0])
        status = int(parts[1])
        hdrs = {}
        for line in lines[1:]:
            if ":" not in line:
                raise Fail("bad header %r" % line)
            k, v = line.split(":", 1)
            hdrs[k.lower()] = v.strip()
        if "content-length" not in hdrs:
            raise Fail("no content-length %s" % status)
        # HEAD carries Content-Length and no body. Leave any pipelined
        # bytes in the buffer for the next response.
        if head:
            return status, hdrs, b""
        n = int(hdrs["content-length"])
        while len(self.buf) < n:
            if not self._fill():
                if allow_short:
                    body = self.buf
                    self.buf = b""
                    return status, hdrs, body
                raise Fail("short body %d/%d" % (len(self.buf), n))
        body, self.buf = self.buf[:n], self.buf[n:]
        return status, hdrs, body


class Srv:
    def __init__(self, binary, args, env=None):
        popen_env = os.environ.copy()
        if env:
            popen_env.update(env)
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", "300"] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=popen_env,
        )
        line = self.proc.stdout.readline().decode("ascii", "replace").strip()
        if not line.startswith("listening "):
            err = self.proc.stderr.read().decode("utf-8", "replace")
            self.stop()
            raise Fail("banner %r %s" % (line, err))
        self.port = int(line.split()[-1])

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(15)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        err = b""
        if self.proc.stderr:
            err = self.proc.stderr.read() or b""
        text = err.decode("utf-8", "replace")
        if "AddressSanitizer" in text or "runtime error" in text:
            raise Fail(text[-500:])
        return self.proc.returncode


def must(cond, msg):
    if not cond:
        raise Fail(msg)


def hdr_has(hdrs, name, pred, what):
    got = hdrs.get(name)
    must(got is not None and pred(got), "%s: %r" % (what, got))


def etag_shape(value, suf):
    if not value.startswith('"') or not value.endswith('"'):
        return False
    inner = value[1:-1]
    if suf:
        if not inner.endswith(suf):
            return False
        inner = inner[: -len(suf)]
    parts = inner.split("-")
    if len(parts) != 3:
        return False
    for p in parts:
        if not p or any(c not in "0123456789abcdef" for c in p):
            return False
    return True


def one(port, method, path, headers=None, body=b"", close=True, tls=None, timeout=5):
    c = Conn(port, tls, timeout)
    try:
        c.send(http_req(method, path, headers, body, close))
        return c.response()
    finally:
        c.close()


def h2_open(port, ctx):
    raw = socket.create_connection((HOST, port), 5)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    if sock.selected_alpn_protocol() != "h2":
        sock.close()
        raise Fail("alpn %r" % sock.selected_alpn_protocol())
    conn = h2.H2(sock)
    conn.send(h2.PREFACE + h2.settings([(4, 1 << 20)]) + h2.window_update(0, 32 << 20))
    return conn


def h2_block(path, extra=()):
    block = h2.req_block(2, path.encode() if isinstance(path, str) else path)
    for name, val in extra:
        if isinstance(name, str):
            name = name.encode()
        if isinstance(val, str):
            val = val.encode()
        block += h2.enc_lit_name(name, val)
    return block


def h2_get(port, ctx, path, extra=(), timeout=8):
    conn = h2_open(port, ctx)
    try:
        conn.send(h2.headers(1, h2_block(path, extra), end_stream=True))
        ok = conn.until(
            lambda: (conn.streams.get(1) or {}).get("end") and (conn.streams.get(1) or {}).get("headers"),
            timeout,
        )
        st = conn.streams.get(1) or h2.new_stream()
        if not ok:
            raise Fail("h2 %s status %s rst %s goaway %s data %d" % (
                path, h2.status_of(st), st.get("rst"), conn.goaway, len(st.get("data") or b"")))
        return h2.status_of(st), st
    finally:
        conn.s.close()


def test_plain_files(port, files, br, gz):
    for name, _n, typ, sib in FILES:
        st, hdrs, body = one(port, "GET", "/static/" + name, [("Accept-Encoding", AE)])
        must(st == 200, name + " status %s" % st)
        if sib:
            must(body == br[name], name + " br bytes")
            must(hdrs.get("content-encoding") == "br", name + " encoding")
            must(hdrs.get("content-length") == str(len(br[name])), name + " br len")
        else:
            must(body == files[name], name + " identity bytes")
            must("content-encoding" not in hdrs, name + " unexpected encoding")
            must(hdrs.get("content-length") == str(len(files[name])), name + " len")
        must(hdrs.get("content-type") == typ, "%s type %r" % (name, hdrs.get("content-type")))
        must(hdrs.get("x-content-type-options") == "nosniff", name + " nosniff")
        hdr_has(hdrs, "last-modified", lambda v: v.endswith(" GMT") and len(v) == 29, name + " lm")
        suf = "-br" if sib else ""
        hdr_has(hdrs, "etag", lambda v: etag_shape(v, suf), name + " etag")
        if sib:
            must(hdrs.get("vary") == "Accept-Encoding", name + " vary")
        else:
            must("vary" not in hdrs, name + " vary on binary")


def test_identity_and_q(port, files, br, gz):
    st, hdrs, body = one(port, "GET", "/static/app.js")
    must(st == 200 and body == files["app.js"], "no ae body")
    must("content-encoding" not in hdrs, "no ae encoding")
    must(hdrs.get("vary") == "Accept-Encoding", "no ae vary")
    must(hdrs.get("accept-ranges") == "bytes", "identity ranges %r" % hdrs.get("accept-ranges"))
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "gzip;q=1, br;q=0")])
    must(body == gz["app.js"] and hdrs.get("content-encoding") == "gzip", "gzip selected")
    must(hdrs.get("content-type") == "text/javascript", "gzip type")
    must(etag_shape(hdrs.get("etag", ""), "-gz"), "gzip etag")
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "br;q=0.8, gzip;q=0.8")])
    must(body == files["app.js"] and "content-encoding" not in hdrs, "implicit identity q=1 wins")
    st, hdrs, body = one(
        port, "GET", "/static/app.js", [("Accept-Encoding", "identity;q=0.8, br;q=0.8, gzip;q=0.8")]
    )
    must(hdrs.get("content-encoding") == "br" and body == br["app.js"], "equal q prefers br")
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "identity;q=1, br;q=0.5")])
    must(body == files["app.js"] and "content-encoding" not in hdrs, "identity q=1 beats br 0.5")
    st, hdrs, body = one(
        port, "GET", "/static/app.js", [("Accept-Encoding", "identity;q=0.9, gzip;q=0.2")]
    )
    must(body == files["app.js"] and "content-encoding" not in hdrs, "identity q=0.9 beats gzip 0.2")
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "br;q=0, gzip;q=0")])
    must(body == files["app.js"] and "content-encoding" not in hdrs, "both q=0 is identity")
    st, hdrs, _body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "identity;q=0")])
    must(st == 406, "identity q=0 with no listed br is %s" % st)
    st, hdrs, body = one(
        port, "GET", "/static/app.js", [("Accept-Encoding", "identity;q=0, br;q=1")]
    )
    must(st == 200 and body == br["app.js"], "explicit br when identity forbidden")
    st, _hdrs, _body = one(port, "GET", "/static/hero.webp", [("Accept-Encoding", "identity;q=0")])
    must(st == 406, "webp identity q=0 is %s" % st)
    st, hdrs, body = one(port, "GET", "/static/hero.webp", [("Accept-Encoding", AE)])
    must(st == 200 and body == files["hero.webp"] and "content-encoding" not in hdrs, "webp identity")
    must("vary" not in hdrs, "webp vary")
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "*;q=0")])
    must(st == 406, "star q=0 is %s" % st)
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "*;q=0, gzip;q=0.5")])
    must(st == 200 and body == gz["app.js"], "explicit gzip beats star 0")
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "br;q=nope")])
    must(st == 200 and body == files["app.js"], "bad ae ignored")
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", "GZip;q=1, BR;q=0")])
    must(body == gz["app.js"], "ae case")


def test_follow_disk(port, root, files, br, gz):
    path = os.path.join(root, "tick.txt")
    app_path = os.path.join(root, "app.js")
    br_path = os.path.join(root, "app.js.br")
    gz_path = os.path.join(root, "app.js.gz")
    c = Conn(port)
    try:
        c.send(http_req("GET", "/static/tick.txt"))
        st, hdrs, body = c.response()
        must(st == 200 and body == files["tick.txt"], "tick before")
        etag = hdrs["etag"]
        new = b"replaced-bytes-longer\n"
        with open(path, "wb") as f:
            f.write(new)
        c.send(http_req("GET", "/static/tick.txt"))
        st, hdrs, body = c.response()
        must(st == 200 and body == new, "replaced bytes")
        must(hdrs["etag"] != etag, "etag changed with bytes")
        etag = hdrs["etag"]
        same = b"Z" * len(new)
        with open(path, "wb") as f:
            f.write(same)
        os.utime(path, (time.time() + 2, time.time() + 2))
        c.send(http_req("GET", "/static/tick.txt"))
        st, hdrs, body = c.response()
        must(body == same and hdrs["etag"] != etag, "same size new mtime")
        with open(br_path, "wb") as f:
            f.write(b"NEW-BR")
        c.send(http_req("GET", "/static/app.js", [("Accept-Encoding", AE)]))
        st, hdrs, body = c.response()
        must(body == b"NEW-BR" and hdrs.get("content-encoding") == "br", "replaced br")
        br_etag = hdrs["etag"]
        # .gz is still there. AE lists gzip at 0.8, so implicit identity
        # q=1 wins. gzip;q=1 ties identity and prefers gzip.
        os.remove(br_path)
        c.send(http_req("GET", "/static/app.js", [("Accept-Encoding", AE)]))
        st, hdrs, body = c.response()
        must(
            st == 200 and "content-encoding" not in hdrs and body == files["app.js"],
            "br gone implicit identity beats gzip 0.8",
        )
        c.send(http_req("GET", "/static/app.js", [("Accept-Encoding", "gzip;q=1")]))
        st, hdrs, body = c.response()
        must(st == 200 and hdrs.get("content-encoding") == "gzip" and body == gz["app.js"], "br gone gzip q=1 is gzip")
        must(hdrs["etag"] != br_etag, "gzip etag differs")
        # A client that only accepts br falls back to the original.
        c.send(http_req("GET", "/static/app.js", [("Accept-Encoding", "br")]))
        st, hdrs, body = c.response()
        must(st == 200 and "content-encoding" not in hdrs and body == files["app.js"], "br only falls back")
        new_app = b"new-app-identity\n"
        with open(app_path, "wb") as f:
            f.write(new_app)
        os.remove(gz_path)
        c.send(http_req("GET", "/static/app.js", [("Accept-Encoding", AE)]))
        st, hdrs, body = c.response()
        must(st == 200 and "content-encoding" not in hdrs and body == new_app, "variants gone is identity")
        os.remove(path)
        c.send(http_req("GET", "/static/tick.txt", close=True))
        st, _hdrs, body = c.response()
        must(st == 404 and body == b"not found\n", "deleted")
    finally:
        c.close()
        with open(path, "wb") as f:
            f.write(files["tick.txt"])
        with open(app_path, "wb") as f:
            f.write(files["app.js"])
        with open(br_path, "wb") as f:
            f.write(br["app.js"])
        with open(gz_path, "wb") as f:
            f.write(gz["app.js"])


def test_paths(port, files, unread, binary=None, root=None):
    outside_hits = []
    cases = [
        ("/static/../tick.txt", 404),
        ("/static/..", 404),
        ("/static/%2e%2e/tick.txt", 404),
        ("/static/%2E%2E/tick.txt", 404),
        ("/static/..%2ftick.txt", 404),
        ("/static/%2e%2e%2ftick.txt", 404),
        ("/static/....//tick.txt", 404),
        ("/static/foo\\bar", 404),
        ("/static/%5cetc", 404),
        ("/etc/passwd", 404),
        ("/static//etc/passwd", 404),
        ("/static/%2fetc/passwd", 404),
        ("/static/%2Fetc/passwd", 404),
        ("/static/%00tick.txt", 400),
        ("/static/%", 400),
        ("/static/%4", 400),
        ("/static/%zz", 400),
        ("/static/app.js.br", 404),
        ("/static/app.js.gz", 404),
        ("/static/.secret", 404),
        ("/static/adir", 404),
        ("/static/escape", 404),
        ("/static/escape-dir", 404),
        ("/static/escape-dir/outside-secret", 404),
        ("/static/loop-a", 404),
        ("/static", 404),
        ("/static/", 404),
        ("/nope", 404),
        ("/static/missing.txt", 404),
    ]
    for path, want in cases:
        st, _hdrs, body = one(port, "GET", path)
        must(st == want, "%s -> %s want %s" % (path, st, want))
        if OUTSIDE in body:
            outside_hits.append(path)
        must(body != files["tick.txt"] or path.endswith("tick.txt") and ".." not in path, path)
    must(not outside_hits, "outside bytes via %s" % outside_hits)
    st, _hdrs, body = one(port, "GET", "/static/" + "a" * 9000)
    must(st == 400, "overlong %s" % st)
    raw = b"GET /static/tick.txt%00 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
    c = Conn(port)
    try:
        c.send(raw)
        st, _hdrs, body = c.response()
    finally:
        c.close()
    must(st in (400, 404), "raw nul %s" % st)
    must(OUTSIDE not in body, "raw nul body")
    st, _hdrs, body = one(port, "GET", "/static/" + urllib.parse.quote("my file.txt"))
    must(st == 200 and body == files["my file.txt"], "space name")
    st, _hdrs, body = one(port, "GET", "/static/" + urllib.parse.quote("café.txt"))
    must(st == 200 and body == files["café.txt"], "unicode name")
    st, _hdrs, body = one(port, "GET", "/static/a..b.txt")
    must(st == 200 and body == files["a..b.txt"], "dots in name")
    st, _hdrs, body = one(port, "GET", "/static/%252e%252e")
    must(st == 200 and body == files["%2e%2e"], "double encoding is the literal name")
    st, _hdrs, body = one(port, "GET", "/static/sub/nested.txt")
    must(st == 200 and body == files[os.path.join("sub", "nested.txt")], "nested")
    st, _hdrs, body = one(port, "GET", "/static/app.js?x=1")
    must(st == 200 and body == files["app.js"], "query ignored")
    st, hdrs, body = one(port, "GET", "/static/inside", timeout=3)
    if st == 200:
        must(body == files["tick.txt"], "inside symlink bytes")
    else:
        must(st == 404 and OUTSIDE not in body, "inside symlink %s" % st)
    c = Conn(port, timeout=2)
    try:
        c.send(http_req("GET", "/static/pipe", close=True))
        st, _hdrs, body = c.response()
        must(st == 404 and OUTSIDE not in body, "fifo %s" % st)
    finally:
        c.close()
    if unread:
        st, _hdrs, body = one(port, "GET", "/static/unread.txt")
        must(st == 404 and b"secret-unreadable" not in body, "unreadable %s" % st)
    if binary and root:
        walk = Srv(binary, ["--static-dir", root], env={"MURO_HTTP_STATIC_OPENAT2": "0"})
        try:
            for path in (
                "/static/escape",
                "/static/escape-dir",
                "/static/escape-dir/outside-secret",
            ):
                st, _hdrs, body = one(walk.port, "GET", path)
                must(st == 404 and OUTSIDE not in body, "walk %s -> %s" % (path, st))
            st, _hdrs, body = one(walk.port, "GET", "/static/inside")
            must(st == 404 and OUTSIDE not in body, "walk inside symlink %s" % st)
            st, _hdrs, body = one(walk.port, "GET", "/static/tick.txt")
            must(st == 200 and body == files["tick.txt"], "walk still serves a real file")
        finally:
            walk.stop()


def test_methods(port, files):
    c = Conn(port)
    try:
        c.send(http_req("HEAD", "/static/tick.txt"))
        st, hdrs, body = c.response(head=True)
        must(st == 200 and body == b"", "head body")
        must(hdrs.get("content-length") == str(len(files["tick.txt"])), "head len")
        must(hdrs.get("etag") and hdrs.get("last-modified"), "head validators")
        c.send(http_req("GET", "/static/tick.txt"))
        st, hdrs2, body = c.response()
        must(st == 200 and body == files["tick.txt"], "after head")
        must(hdrs2.get("etag") == hdrs.get("etag"), "head etag matches get")
        c.send(http_req("OPTIONS", "/static/no-such"))
        st, hdrs, body = c.response()
        must(st == 204 and body == b"", "options missing")
        must("GET" in hdrs.get("allow", "") and "HEAD" in hdrs.get("allow", ""), "options allow")
        c.send(http_req("GET", "/static/tick.txt", close=True))
        st, _hdrs, body = c.response()
        must(body == files["tick.txt"], "after options")
    finally:
        c.close()
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        st, hdrs, body = one(port, method, "/static/tick.txt", body=b"abc")
        must(st == 405 and body == b"method\n", method)
        must("GET" in hdrs.get("allow", "") and "HEAD" in hdrs.get("allow", ""), method + " allow")
    st, _hdrs, body = one(port, "OPTIONS", "/static/")
    must(st == 404, "options collection %s" % st)
    st, _hdrs, _body = one(port, "GET", "/static/tick.txt")
    must(st == 200, "after 405")


def test_conditional(port, files):
    st, hdrs, body = one(port, "GET", "/static/manifest.json")
    etag = hdrs["etag"]
    lm = hdrs["last-modified"]
    must(body == files["manifest.json"], "manifest")
    c = Conn(port)
    try:
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", etag)]))
        st, h, body = c.response()
        must(st == 304 and body == b"" and h.get("content-length") == "0", "inm match")
        must(h.get("etag") == etag and h.get("last-modified") == lm, "304 validators")
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", '"nope"')]))
        st, _h, body = c.response()
        must(st == 200 and body == files["manifest.json"], "inm miss")
        listed = '"nope", %s' % etag
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", listed)]))
        st, _h, body = c.response()
        must(st == 304 and body == b"", "inm list")
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", "*")]))
        st, _h, body = c.response()
        must(st == 304 and body == b"", "inm star")
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", "W/" + etag)]))
        st, _h, body = c.response()
        must(st == 304 and body == b"", "inm weak")
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", "not-a-tag")]))
        st, _h, body = c.response()
        must(st == 200 and body == files["manifest.json"], "inm malformed")
        c.send(http_req("GET", "/static/manifest.json", [("If-Modified-Since", lm)]))
        st, _h, body = c.response()
        must(st == 304 and body == b"", "ims equal")
        c.send(http_req("GET", "/static/manifest.json", [("If-Modified-Since", "Sun, 06 Nov 1994 08:49:37 GMT")]))
        st, _h, body = c.response()
        must(st == 200 and body == files["manifest.json"], "ims older")
        c.send(http_req("GET", "/static/manifest.json", [("If-Modified-Since", "Fri, 01 Jan 2099 00:00:00 GMT")]))
        st, _h, body = c.response()
        must(st == 200, "ims future")
        c.send(http_req("GET", "/static/manifest.json", [("If-Modified-Since", "not-a-date")]))
        st, _h, body = c.response()
        must(st == 200, "ims malformed")
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", '"nope"'), ("If-Modified-Since", lm)]))
        st, _h, body = c.response()
        must(st == 200 and body == files["manifest.json"], "inm precedes ims")
        c.send(http_req("GET", "/static/manifest.json", [("If-None-Match", etag), ("If-Modified-Since", "Sun, 06 Nov 1994 08:49:37 GMT")]))
        st, _h, body = c.response()
        must(st == 304 and body == b"", "inm match ignores older ims")
        c.send(http_req("GET", "/static/manifest.json"))
        st, _h, body = c.response()
        must(st == 200 and body == files["manifest.json"] and c.buf == b"", "keepalive after 304s")
    finally:
        c.close()
    st, _h, body = one(port, "GET", "/static/manifest.json", [("If-Match", '"nope"')])
    must(st == 412 and body == b"precondition failed\n", "if-match miss")
    st, _h, body = one(port, "GET", "/static/manifest.json", [("If-Match", etag)])
    must(st == 200 and body == files["manifest.json"], "if-match hit")
    st, _h, _b = one(port, "GET", "/static/manifest.json", [("If-Match", "*")])
    must(st == 200, "if-match star")
    st, _h, _b = one(port, "GET", "/static/manifest.json", [("If-Match", "W/" + etag)])
    must(st == 412, "if-match weak")
    st, _h, _b = one(port, "GET", "/static/manifest.json", [("If-Match", "not-a-tag")])
    must(st == 200, "if-match malformed ignored")
    st, _h, _b = one(port, "GET", "/static/manifest.json", [("If-Unmodified-Since", "Sun, 06 Nov 1994 08:49:37 GMT")])
    must(st == 412, "ius older")
    st, _h, body = one(port, "GET", "/static/manifest.json", [("If-Unmodified-Since", lm)])
    must(st == 200 and body == files["manifest.json"], "ius equal")
    st, _h, _b = one(port, "GET", "/static/manifest.json", [("If-Unmodified-Since", "not-a-date")])
    must(st == 200, "ius malformed")
    st, hdrs, body = one(
        port, "GET", "/static/manifest.json", [("Range", "bytes=0-3"), ("If-Range", etag)]
    )
    must(st == 206 and body == files["manifest.json"][:4], "if-range etag")
    st, _h, body = one(
        port, "GET", "/static/manifest.json", [("Range", "bytes=0-3"), ("If-Range", '"nope"')]
    )
    must(st == 200 and body == files["manifest.json"], "if-range miss is full")
    st, _h, body = one(
        port, "GET", "/static/manifest.json", [("Range", "bytes=0-3"), ("If-Range", lm)]
    )
    must(st == 206 and body == files["manifest.json"][:4], "if-range date")
    st, _h, body = one(
        port,
        "GET",
        "/static/manifest.json",
        [("Range", "bytes=0-3"), ("If-Range", "Sun, 06 Nov 1994 08:49:37 GMT")],
    )
    must(st == 200 and body == files["manifest.json"], "if-range date miss")


def test_range(port, files, tls=None):
    data = files["tick.txt"]
    n = len(data)
    st, hdrs, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=0-2")], tls=tls)
    must(st == 206 and body == data[:3], "range first")
    must(hdrs.get("content-range") == "bytes 0-2/%d" % n, "range cr")
    st, _h, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=-2")], tls=tls)
    must(st == 206 and body == data[-2:], "range suffix")
    st, hdrs, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=1-3")], tls=tls)
    must(st == 206 and body == data[1:4], "range middle")
    st, hdrs, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=2-")], tls=tls)
    must(st == 206 and body == data[2:] and hdrs.get("content-range") == "bytes 2-%d/%d" % (n - 1, n), "range open")
    st, hdrs, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=0-100")], tls=tls)
    must(st == 206 and body == data and hdrs.get("content-range") == "bytes 0-%d/%d" % (n - 1, n), "range clamp")
    st, hdrs, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=100-120")], tls=tls)
    must(st == 416 and body == b"range not satisfiable\n", "range 416")
    must(hdrs.get("content-range") == "bytes */%d" % n, "416 cr")
    st, _h, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=abc")], tls=tls)
    must(st == 200 and body == data, "range malformed")
    st, _h, body = one(port, "GET", "/static/tick.txt", [("Range", "items=0-1")], tls=tls)
    must(st == 200 and body == data, "range unit")
    st, _h, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=0-1,3-4")], tls=tls)
    must(st == 200 and body == data, "multi range is full")
    st, _h, body = one(port, "GET", "/static/tick.txt", [("Range", "bytes=4-1")], tls=tls)
    must(st == 200 and body == data, "inverted range ignored")
    c = Conn(port, tls)
    try:
        c.send(http_req("HEAD", "/static/tick.txt", [("Range", "bytes=0-2")]))
        st, hdrs, body = c.response(head=True)
        must(st == 206 and body == b"" and hdrs.get("content-length") == "3", "range head")
        c.send(http_req("GET", "/static/tick.txt", close=True))
        st, _h, body = c.response()
        must(body == data, "after range head")
    finally:
        c.close()
    st, hdrs, body = one(
        port,
        "GET",
        "/static/app.js",
        [("Range", "bytes=0-3"), ("Accept-Encoding", AE)],
        tls=tls,
    )
    must(st == 206 and body == files["app.js"][:4], "range ignores ae")
    must("content-encoding" not in hdrs and hdrs.get("content-type") == "text/javascript", "range identity headers")
    must(hdrs.get("vary") == "Accept-Encoding", "range vary")
    st, hdrs, body = one(port, "GET", "/static/empty.txt", [("Range", "bytes=0-")], tls=tls)
    must(st == 416 and hdrs.get("content-range") == "bytes */0", "empty range")
    st, _h, body = one(port, "GET", "/static/empty.txt", tls=tls)
    must(st == 200 and body == b"", "empty get")


def test_pipeline(port, files, tls=None):
    data = files["tick.txt"]
    st0, hdrs, _body = one(port, "GET", "/static/tick.txt", tls=tls)
    etag = hdrs["etag"]
    reqs = []
    expect = []
    for i in range(8):
        reqs.append(http_req("GET", "/static/tick.txt"))
        expect.append((200, data, False))
    reqs.append(http_req("HEAD", "/static/tick.txt"))
    expect.append((200, b"", True))
    reqs.append(http_req("GET", "/static/tick.txt", [("If-None-Match", etag)]))
    expect.append((304, b"", False))
    reqs.append(http_req("GET", "/static/tick.txt", [("Range", "bytes=0-2")]))
    expect.append((206, data[:3], False))
    reqs.append(http_req("GET", "/static/tick.txt"))
    expect.append((200, data, False))
    reqs.append(http_req("GET", "/static/missing-pipe", close=True))
    expect.append((404, b"not found\n", False))
    must(len(reqs) == 13, "pipeline count")
    c = Conn(port, tls, timeout=8)
    try:
        c.send(b"".join(reqs))
        for i, item in enumerate(expect):
            want_st, want_body, is_head = item
            st, _h, body = c.response(head=is_head)
            must(st == want_st and body == want_body, "pipe %d got %s %r" % (i, st, body[:20]))
    finally:
        c.close()
    must(st0 == 200, "pipeline setup")


def test_slow_and_abort(port, files, tls=None):
    ctx_sock = socket.create_connection((HOST, port), 5)
    try:
        ctx_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        if tls is not None:
            sock = tls.wrap_socket(ctx_sock, server_hostname=HOST)
        else:
            sock = ctx_sock
        sock.settimeout(20)
        sock.sendall(http_req("GET", "/static/router.js", close=True))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(1024)
            if not chunk:
                raise Fail("slow eof")
            buf += chunk
            time.sleep(0.002)
        head, rest = buf.split(b"\r\n\r\n", 1)
        hdrs = {}
        for line in head.decode("latin1").split("\r\n")[1:]:
            k, v = line.split(":", 1)
            hdrs[k.lower()] = v.strip()
        need = int(hdrs["content-length"])
        body = rest
        while len(body) < need:
            chunk = sock.recv(1024)
            if not chunk:
                break
            body += chunk
            time.sleep(0.002)
        must(body == files["router.js"], "slow len %d" % len(body))
    finally:
        try:
            ctx_sock.close()
        except Exception:
            pass
    c = Conn(port, tls, timeout=5)
    try:
        c.send(http_req("GET", "/static/wide.bin"))
        while b"\r\n\r\n" not in c.buf:
            if not c._fill():
                raise Fail("abort headers")
        _head, c.buf = c.buf.split(b"\r\n\r\n", 1)
        if len(c.buf) < 8:
            c._fill()
    finally:
        c.close()
    st, _h, body = one(port, "GET", "/static/tick.txt", tls=tls)
    must(st == 200 and body == files["tick.txt"], "alive after abort")


def test_truncate(port, root):
    path = os.path.join(root, "wide.bin")
    # Larger than the usual TCP send buffer, so the server is still
    # reading when the file shrinks. A smaller file fits in that buffer
    # and the truncate lands too late.
    announced = 6 * 1024 * 1024
    with open(path, "wb") as f:
        f.write(b"T" * announced)
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    if hasattr(socket, "TCP_WINDOW_CLAMP"):
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP, 4096)
    raw.settimeout(5)
    raw.connect((HOST, port))
    try:
        raw.sendall(http_req("GET", "/static/wide.bin", close=True))
        time.sleep(0.3)
        os.truncate(path, 0)
        buf = b""
        while True:
            try:
                chunk = raw.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        must(b"200" in head.split(b"\r\n", 1)[0], "truncate status %r" % head[:40])
        cl = None
        for line in head.decode("latin1").split("\r\n"):
            if line.lower().startswith("content-length:"):
                cl = int(line.split(":", 1)[1].strip())
        must(cl == announced, "announced %s" % cl)
        must(len(rest) < cl, "padded or full body %d" % len(rest))
    finally:
        raw.close()
        with open(path, "wb") as f:
            f.write(b"W" * 65536)
    st, _h, body = one(port, "GET", "/static/tick.txt")
    must(st == 200 and body == b"tick\n", "alive after truncate")


def test_fd_loop(port, pid):
    if not os.path.isdir("/proc/%d/fd" % pid):
        print("SKIP fd count: /proc/%d/fd is not available" % pid)
        return
    def count():
        return len(os.listdir("/proc/%d/fd" % pid))
    one(port, "GET", "/static/tick.txt")
    time.sleep(0.1)
    base = count()
    c = Conn(port, timeout=10)
    try:
        for _ in range(8000):
            c.send(http_req("GET", "/static/tick.txt"))
            st, _h, body = c.response()
            if st != 200 or body != b"tick\n":
                raise Fail("loop %s" % st)
    finally:
        c.close()
    for _ in range(1000):
        st, _h, body = one(port, "GET", "/static/no-such-fd")
        if st != 404:
            raise Fail("loop 404 %s" % st)
    for _ in range(1000):
        c = Conn(port, timeout=3)
        try:
            c.send(http_req("GET", "/static/wide.bin"))
            while b"\r\n\r\n" not in c.buf:
                if not c._fill():
                    break
        finally:
            c.close()
    time.sleep(0.3)
    after = count()
    if after != base:
        time.sleep(0.5)
        after = count()
    must(after == base, "fd count base %d after %d" % (base, after))


def test_tls_h1_alpn(port, ctx_h1, files):
    st, hdrs, body = one(port, "GET", "/static/app.js", [("Accept-Encoding", AE)], tls=ctx_h1)
    must(st == 200 and hdrs.get("content-encoding") == "br", "tls h1 br")
    must(hdrs.get("content-type") == "text/javascript", "tls type")
    raw = socket.create_connection((HOST, port), 3)
    offered = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    offered.check_hostname = False
    offered.verify_mode = ssl.CERT_NONE
    offered.set_alpn_protocols(["h2", "http/1.1"])
    try:
        sock = offered.wrap_socket(raw, server_hostname=HOST)
        must(sock.selected_alpn_protocol() == "http/1.1", "http1-only alpn %r" % sock.selected_alpn_protocol())
    finally:
        raw.close()
    test_range(port, files, tls=ctx_h1)
    st, _h, body = one(port, "GET", "/static/manifest.json", tls=ctx_h1)
    must(body == files["manifest.json"], "tls manifest")


def test_h2_files(port, ctx, files, br):
    for name, _n, typ, sib in FILES:
        extra = [("accept-encoding", AE)]
        st, stream = h2_get(port, ctx, "/static/" + name, extra, timeout=15)
        must(st == 200, "h2 %s status %s" % (name, st))
        want = br[name] if sib else files[name]
        must(stream["data"] == want, "h2 %s bytes %d" % (name, len(stream["data"])))
        got_type = h2.field(stream["headers"], b"content-type")
        must(got_type == typ.encode(), "h2 %s type %r" % (name, got_type))
        if sib:
            must(h2.field(stream["headers"], b"content-encoding") == b"br", "h2 " + name + " enc")
        else:
            must(h2.field(stream["headers"], b"content-encoding") is None, "h2 " + name + " enc")
        et = h2.field(stream["headers"], b"etag")
        must(et is not None and etag_shape(et.decode(), "-br" if sib else ""), "h2 etag " + name)


def test_h2_behavior(port, ctx, files, root):
    st, stream = h2_get(port, ctx, "/static/tick.txt")
    etag = h2.field(stream["headers"], b"etag")
    must(st == 200 and stream["data"] == files["tick.txt"] and etag, "h2 tick")
    conn = h2_open(port, ctx)
    try:
        block = h2.enc_lit(2, b"HEAD") + h2.enc_indexed(7) + h2.enc_lit(4, b"/static/tick.txt")
        conn.send(h2.headers(1, block, end_stream=True))
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("end") and (conn.streams.get(1) or {}).get("headers"), 5)
        head = conn.streams.get(1)
        must(ok and h2.status_of(head) == 200 and head["data"] == b"", "h2 head data")
        must(h2.field(head["headers"], b"content-length") == str(len(files["tick.txt"])).encode(), "h2 head len")
        conn.send(h2.headers(3, h2_block("/static/tick.txt", [("if-none-match", etag.decode())]), end_stream=True))
        ok = conn.until(lambda: (conn.streams.get(3) or {}).get("end") and (conn.streams.get(3) or {}).get("headers"), 5)
        inm = conn.streams.get(3)
        must(ok and h2.status_of(inm) == 304 and inm["data"] == b"", "h2 304 data")
    finally:
        conn.s.close()
    st, stream = h2_get(port, ctx, "/static/tick.txt", [("range", "bytes=0-2")])
    must(st == 206 and stream["data"] == files["tick.txt"][:3], "h2 range")
    must(h2.field(stream["headers"], b"content-range") == b"bytes 0-2/%d" % len(files["tick.txt"]), "h2 cr")
    # 32 streams, round robin, large windows already on the connection.
    conn = h2_open(port, ctx)
    try:
        blob = b""
        order = []
        for i in range(32):
            name = FILES[i % len(FILES)][0]
            order.append(name)
            blob += h2.headers(1 + 2 * i, h2_block("/static/" + name), end_stream=True)
        conn.send(blob)
        def done():
            for i in range(32):
                st = conn.streams.get(1 + 2 * i)
                if not st or not st["end"] or not st["headers"]:
                    return False
            return True
        ok = conn.until(done, 20)
        must(ok and not conn.goaway, "h2 multiplex goaway %s" % (conn.goaway,))
        for i, name in enumerate(order):
            stream = conn.streams[1 + 2 * i]
            must(h2.status_of(stream) == 200, "h2 multi %s" % name)
            must(stream["data"] == files[name], "h2 multi bytes " + name)
    finally:
        conn.s.close()
    # Flow-control stall, then a window update.
    raw = socket.create_connection((HOST, port), 5)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)
    conn = h2.H2(sock)
    try:
        conn.send(
            h2.PREFACE
            + h2.settings([(4, 1500)])
            + h2.headers(1, h2_block("/static/manifest.json"), end_stream=True)
        )
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            st = conn.streams.get(1)
            if st and st["headers"] and st["data"] and not st["end"]:
                break
            if not conn.read_some(0.2):
                break
        st = conn.streams.get(1) or h2.new_stream()
        must(st["data"] and len(st["data"]) < len(files["manifest.json"]) and not st["end"],
             "h2 stall %d end %s" % (len(st["data"] or b""), st["end"]))
        conn.send(h2.window_update(0, 1 << 20) + h2.window_update(1, 1 << 20))
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("end"), 5)
        must(ok and conn.streams[1]["data"] == files["manifest.json"], "h2 stall finish")
    finally:
        conn.s.close()
    # RST mid-file, then another stream on a fresh connection works.
    conn = h2_open(port, ctx)
    try:
        conn.send(h2.headers(1, h2_block("/static/router.js"), end_stream=True))
        conn.until(lambda: len((conn.streams.get(1) or {}).get("data") or b"") > 0, 5)
        conn.send(h2.rst_frame(1, 8))
        time.sleep(0.05)
    finally:
        conn.s.close()
    st, stream = h2_get(port, ctx, "/static/tick.txt")
    must(st == 200 and stream["data"] == files["tick.txt"], "after rst")
    # Slow reader over h2.
    raw = socket.create_connection((HOST, port), 5)
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    sock = ctx.wrap_socket(raw, server_hostname=HOST)

    class Slow:
        def __init__(self, inner):
            self.inner = inner
        def recv(self, n):
            time.sleep(0.004)
            return self.inner.recv(min(n, 4096))
        def sendall(self, data):
            return self.inner.sendall(data)
        def close(self):
            return self.inner.close()
        def settimeout(self, t):
            return self.inner.settimeout(t)
        def selected_alpn_protocol(self):
            return self.inner.selected_alpn_protocol()

    conn = h2.H2(Slow(sock))
    try:
        conn.send(h2.PREFACE + h2.settings([(4, 1 << 20)]) + h2.window_update(0, 1 << 20))
        conn.send(h2.headers(1, h2_block("/static/router.js"), end_stream=True))
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("end"), 30)
        must(ok and conn.streams[1]["data"] == files["router.js"], "h2 slow")
    finally:
        conn.s.close()


def head_block(path):
    return (
        h2.enc_lit(2, b"HEAD")
        + h2.enc_indexed(7)
        + h2.enc_lit(1, b"127.0.0.1")
        + h2.enc_lit(4, path)
    )


def test_h2_head_get(port, ctx, files):
    conn = h2_open(port, ctx)
    try:
        blob = b"".join(
            [
                h2.headers(1, head_block(b"/static/app.js"), end_stream=True),
                h2.headers(3, h2_block("/static/app.js"), end_stream=True),
                h2.headers(5, head_block(b"/static/vendor.js"), end_stream=True),
                h2.headers(7, h2_block("/static/vendor.js"), end_stream=True),
            ]
        )
        conn.send(blob)

        def done():
            for sid in (1, 3, 5, 7):
                st = conn.streams.get(sid) or {}
                if not st.get("end") or not st.get("headers"):
                    return False
            return True

        must(conn.until(done, 15), "head/get did not finish goaway %s" % (conn.goaway,))
        for sid, name in ((1, "app.js"), (5, "vendor.js")):
            st = conn.streams[sid]
            must(h2.status_of(st) == 200, "head %s status %s" % (name, h2.status_of(st)))
            must(st["data"] == b"", "head %s sent %d body bytes" % (name, len(st["data"])))
            must(
                h2.field(st["headers"], b"content-length") == str(len(files[name])).encode(),
                "head %s len %s" % (name, h2.field(st["headers"], b"content-length")),
            )
        for sid, name in ((3, "app.js"), (7, "vendor.js")):
            st = conn.streams[sid]
            must(h2.status_of(st) == 200 and st["data"] == files[name], "get %s" % name)
            must(
                h2.field(st["headers"], b"content-length") == str(len(files[name])).encode(),
                "get %s len %s" % (name, h2.field(st["headers"], b"content-length")),
            )
    finally:
        conn.s.close()


def test_h2_many(tls_bin, cert, key, root):
    srv = Srv(
        tls_bin,
        [
            "--static-dir", root,
            "--workers", "1",
            "--max-connections", "32",
            "--h2-max-streams", "100",
            "--tls-cert", cert,
            "--tls-key", key,
        ],
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    conns = []
    try:
        for _ in range(12):
            raw = socket.create_connection((HOST, srv.port), 5)
            sock = ctx.wrap_socket(raw, server_hostname=HOST)
            conn = h2.H2(sock)
            conn.send(h2.PREFACE + h2.settings([(4, 1)]) + h2.window_update(0, 1 << 20))
            frames = b""
            for i in range(100):
                frames += h2.headers(1 + 2 * i, h2_block("/static/tick.txt"), end_stream=True)
            conn.send(frames)
            conns.append(conn)
        for conn in conns:
            must(
                conn.until(
                    lambda c=conn: sum(
                        1 for i in range(100) if (c.streams.get(1 + 2 * i) or {}).get("headers")
                    )
                    == 100,
                    15,
                ),
                "many headers goaway %s" % (conn.goaway,),
            )
        for conn in conns:
            wu = h2.window_update(0, 1 << 20)
            for i in range(100):
                wu += h2.window_update(1 + 2 * i, 1 << 20)
            conn.send(wu)

            def finished(c=conn):
                for i in range(100):
                    st = c.streams.get(1 + 2 * i) or {}
                    if not st.get("end"):
                        return False
                return True

            must(conn.until(finished, 15), "many bodies goaway %s" % (conn.goaway,))
            for i in range(100):
                st = conn.streams[1 + 2 * i]
                must(
                    h2.status_of(st) == 200 and st["data"] == b"tick\n" and not st.get("rst"),
                    "stream %d status %s rst %s len %d"
                    % (i, h2.status_of(st), st.get("rst"), len(st["data"] or b"")),
                )
    finally:
        for conn in conns:
            try:
                conn.s.close()
            except Exception:
                pass
        srv.stop()


def test_over_max_body(plain_bin, tls_bin, cert, key):
    tmp = tempfile.TemporaryDirectory()
    root = os.path.join(tmp.name, "static")
    os.mkdir(root)
    blob = bytes((i * 17 + 3) & 0xFF for i in range(2 * 1024 * 1024))
    with open(os.path.join(root, "big.bin"), "wb") as f:
        f.write(blob)
    plain = Srv(plain_bin, ["--static-dir", root, "--max-body", "1024"])
    tls = Srv(
        tls_bin,
        ["--static-dir", root, "--max-body", "1024", "--tls-cert", cert, "--tls-key", key],
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    try:
        st, hdrs, body = one(plain.port, "GET", "/static/big.bin", timeout=20)
        must(
            st == 200 and hdrs.get("content-length") == str(len(blob)) and body == blob,
            "h1 big %s %d" % (st, len(body)),
        )
        # The shared opener grants a 1 MiB stream window. This file is
        # larger, so the stream window has to cover the whole body.
        raw = socket.create_connection((HOST, tls.port), 5)
        sock = ctx.wrap_socket(raw, server_hostname=HOST)
        conn = h2.H2(sock)
        try:
            conn.send(h2.PREFACE + h2.settings([(4, 8 << 20)]) + h2.window_update(0, 32 << 20))
            conn.send(h2.headers(1, h2_block("/static/big.bin"), end_stream=True))
            ok = conn.until(
                lambda: (conn.streams.get(1) or {}).get("end") and (conn.streams.get(1) or {}).get("headers"),
                20,
            )
            stream = conn.streams.get(1) or h2.new_stream()
            must(
                ok and h2.status_of(stream) == 200 and stream["data"] == blob and not conn.goaway,
                "h2 big status %s end %s goaway %s len %d"
                % (h2.status_of(stream), stream.get("end"), conn.goaway, len(stream.get("data") or b"")),
            )
            must(
                h2.field(stream["headers"], b"content-length") == str(len(blob)).encode(),
                "h2 len %s" % h2.field(stream["headers"], b"content-length"),
            )
        finally:
            conn.s.close()
    finally:
        plain.stop()
        tls.stop()
        tmp.cleanup()


def main():
    if len(sys.argv) != 3:
        print("usage: test_static.py PLAIN_BIN TLS_BIN", file=sys.stderr)
        return 2
    plain_bin, tls_bin = sys.argv[1], sys.argv[2]
    tmp = tempfile.TemporaryDirectory()
    root = os.path.join(tmp.name, "static")
    os.mkdir(root)
    files, br, gz, outside, unread = build_fixture(root)
    cert, key = h2.make_certs(tmp.name)
    plain = Srv(plain_bin, ["--static-dir", root])
    tls_h1 = Srv(tls_bin, ["--static-dir", root, "--http1-only", "--tls-cert", cert, "--tls-key", key])
    tls_h2 = Srv(tls_bin, ["--static-dir", root, "--tls-cert", cert, "--tls-key", key])
    ctx_h1 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx_h1.check_hostname = False
    ctx_h1.verify_mode = ssl.CERT_NONE
    ctx_h1.set_alpn_protocols(["http/1.1"])
    ctx_h2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx_h2.check_hostname = False
    ctx_h2.verify_mode = ssl.CERT_NONE
    ctx_h2.set_alpn_protocols(["h2"])
    try:
        check("plain-20", lambda: test_plain_files(plain.port, files, br, gz))
        check("identity-q", lambda: test_identity_and_q(plain.port, files, br, gz))
        check("follow-disk", lambda: test_follow_disk(plain.port, root, files, br, gz))
        check("paths", lambda: test_paths(plain.port, files, unread, binary=plain_bin, root=root))
        check("methods", lambda: test_methods(plain.port, files))
        check("conditional", lambda: test_conditional(plain.port, files))
        check("range", lambda: test_range(plain.port, files))
        check("pipeline", lambda: test_pipeline(plain.port, files))
        check("pipeline-tls", lambda: test_pipeline(tls_h1.port, files, tls=ctx_h1))
        check("slow-abort", lambda: test_slow_and_abort(plain.port, files))
        check("slow-abort-tls", lambda: test_slow_and_abort(tls_h1.port, files, tls=ctx_h1))
        check("truncate", lambda: test_truncate(plain.port, root))
        check("tls-h1", lambda: test_tls_h1_alpn(tls_h1.port, ctx_h1, files))
        check("h2-20", lambda: test_h2_files(tls_h2.port, ctx_h2, files, br))
        check("h2-behavior", lambda: test_h2_behavior(tls_h2.port, ctx_h2, files, root))
        check("h2-head-get", lambda: test_h2_head_get(tls_h2.port, ctx_h2, files))
        check("h2-many", lambda: test_h2_many(tls_bin, cert, key, root))
        check("over-max-body", lambda: test_over_max_body(plain_bin, tls_bin, cert, key))
        check("fd-loop", lambda: test_fd_loop(plain.port, plain.proc.pid))
    finally:
        for srv in (plain, tls_h1, tls_h2):
            try:
                srv.stop()
            except Exception as e:
                results.append(("stop", False))
                print("FAIL stop: %s" % e)
        if unread and os.path.exists(unread):
            os.chmod(unread, 0o644)
        if os.path.exists(outside):
            os.remove(outside)
        tmp.cleanup()
    failed = [name for name, ok in results if not ok]
    print("test_static.py: %d checks, %d failed" % (len(results), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
