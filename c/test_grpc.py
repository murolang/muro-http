#!/usr/bin/env python3
"""gRPC unary GetSum over HTTP/2, cleartext and TLS.

usage: test_grpc.py TLS_BIN PLAIN_BIN

The client speaks the frames itself. HPACK lives in this file.
No third-party modules. curl, when it is installed with HTTP/2,
sends one call and is skipped when it is not.
"""

import os
import random
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
PATH = b"/benchmark.BenchmarkService/GetSum"
ARENA_REQ = bytes([0x00, 0x00, 0x00, 0x00, 0x04, 0x08, 0x01, 0x10, 0x02])
ARENA_REPLY = bytes([0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x03])

STATIC = [None] * 62
_STATIC_ROWS = [
    (1, b":authority", b""),
    (2, b":method", b"GET"),
    (3, b":method", b"POST"),
    (4, b":path", b"/"),
    (5, b":path", b"/index.html"),
    (6, b":scheme", b"http"),
    (7, b":scheme", b"https"),
    (8, b":status", b"200"),
    (9, b":status", b"204"),
    (10, b":status", b"206"),
    (11, b":status", b"304"),
    (12, b":status", b"400"),
    (13, b":status", b"404"),
    (14, b":status", b"500"),
    (15, b"accept-charset", b""),
    (16, b"accept-encoding", b"gzip, deflate"),
    (17, b"accept-language", b""),
    (18, b"accept-ranges", b""),
    (19, b"accept", b""),
    (20, b"access-control-allow-origin", b""),
    (21, b"age", b""),
    (22, b"allow", b""),
    (23, b"authorization", b""),
    (24, b"cache-control", b""),
    (25, b"content-disposition", b""),
    (26, b"content-encoding", b""),
    (27, b"content-language", b""),
    (28, b"content-length", b""),
    (29, b"content-location", b""),
    (30, b"content-range", b""),
    (31, b"content-type", b""),
    (32, b"cookie", b""),
    (33, b"date", b""),
    (34, b"etag", b""),
    (35, b"expect", b""),
    (36, b"expires", b""),
    (37, b"from", b""),
    (38, b"host", b""),
    (39, b"if-match", b""),
    (40, b"if-modified-since", b""),
    (41, b"if-none-match", b""),
    (42, b"if-range", b""),
    (43, b"if-unmodified-since", b""),
    (44, b"last-modified", b""),
    (45, b"link", b""),
    (46, b"location", b""),
    (47, b"max-forwards", b""),
    (48, b"proxy-authenticate", b""),
    (49, b"proxy-authorization", b""),
    (50, b"range", b""),
    (51, b"referer", b""),
    (52, b"refresh", b""),
    (53, b"retry-after", b""),
    (54, b"server", b""),
    (55, b"set-cookie", b""),
    (56, b"strict-transport-security", b""),
    (57, b"transfer-encoding", b""),
    (58, b"user-agent", b""),
    (59, b"vary", b""),
    (60, b"via", b""),
    (61, b"www-authenticate", b""),
]
for _i, _n, _v in _STATIC_ROWS:
    STATIC[_i] = (_n, _v)


class Fail(Exception):
    pass


class Skip(Exception):
    pass


def check(name, fn):
    try:
        fn()
    except Skip as e:
        print("SKIP %s: %s" % (name, e))
        return
    except Exception as e:
        results.append((name, False))
        print("FAIL %s: %s: %s" % (name, type(e).__name__, e))
        return
    results.append((name, True))
    print("PASS %s" % name)


results = []


def enc_int(value, nbits, tag):
    limit = (1 << nbits) - 1
    if value < limit:
        return bytes([tag | value])
    out = bytearray([tag | limit])
    value -= limit
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def enc_raw(data):
    if isinstance(data, str):
        data = data.encode("ascii")
    return enc_int(len(data), 7, 0) + data


def enc_indexed(idx):
    return enc_int(idx, 7, 0x80)


def enc_lit(name_idx, value):
    return enc_int(name_idx, 4, 0x00) + enc_raw(value)


def enc_lit_name(name, value):
    return bytes([0x00]) + enc_raw(name) + enc_raw(value)


def frame(ty, flags, sid, payload=b""):
    return (
        len(payload).to_bytes(3, "big")
        + bytes([ty, flags])
        + (sid & 0x7FFFFFFF).to_bytes(4, "big")
        + payload
    )


def settings(pairs):
    payload = b"".join(i.to_bytes(2, "big") + v.to_bytes(4, "big") for i, v in pairs)
    return frame(4, 0, 0, payload)


def headers(sid, block, end_stream=False):
    flags = 0x04 | (1 if end_stream else 0)
    return frame(1, flags, sid, block)


def data_frame(sid, payload, end_stream=False):
    return frame(0, 1 if end_stream else 0, sid, payload)


class Dyn:
    def __init__(self):
        self.cap = 4096
        self.ents = []
        self.used = 0

    def _evict(self):
        self.used -= self.ents.pop()[2]

    def set_cap(self, cap):
        self.cap = cap
        while self.ents and self.used > self.cap:
            self._evict()

    def add(self, name, value):
        size = len(name) + len(value) + 32
        while self.ents and self.used + size > self.cap:
            self._evict()
        if size > self.cap:
            self.ents.clear()
            self.used = 0
            return
        self.ents.insert(0, (name, value, size))
        self.used += size

    def lookup(self, idx):
        if 1 <= idx <= 61:
            return STATIC[idx]
        k = idx - 62
        if k < 0 or k >= len(self.ents):
            raise Fail("hpack index %d" % idx)
        return self.ents[k][0], self.ents[k][1]


def dec_int(buf, i, nbits):
    limit = (1 << nbits) - 1
    value = buf[i] & limit
    i += 1
    if value < limit:
        return value, i
    shift = 0
    while True:
        if i >= len(buf):
            raise Fail("truncated integer")
        byte = buf[i]
        i += 1
        value += (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            return value, i


def dec_str(buf, i):
    if i >= len(buf):
        raise Fail("truncated string")
    huff = buf[i] & 0x80
    length, i = dec_int(buf, i, 7)
    if i + length > len(buf):
        raise Fail("truncated string")
    raw = buf[i : i + length]
    i += length
    if huff:
        raise Fail("response used huffman")
    return raw, i


def parse_block(block, dyn):
    i = 0
    fields = []
    while i < len(block):
        b0 = block[i]
        if b0 & 0x80:
            idx, i = dec_int(block, i, 7)
            name, value = dyn.lookup(idx)
            fields.append((name, value))
        elif b0 & 0x40:
            idx, i = dec_int(block, i, 6)
            if idx:
                name, _value = dyn.lookup(idx)
            else:
                name, i = dec_str(block, i)
            value, i = dec_str(block, i)
            dyn.add(name, value)
            fields.append((name, value))
        elif b0 & 0x20:
            cap, i = dec_int(block, i, 5)
            dyn.set_cap(cap)
        else:
            idx, i = dec_int(block, i, 4)
            if idx:
                name, _value = dyn.lookup(idx)
            else:
                name, i = dec_str(block, i)
            value, i = dec_str(block, i)
            fields.append((name, value))
    return fields


def new_stream():
    return {
        "hdr": b"",
        "thdr": b"",
        "headers": None,
        "trailers": None,
        "in_trail": False,
        "data": b"",
        "end": False,
        "rst": None,
        "order": [],
    }


class H2:
    def __init__(self, sock):
        self.s = sock
        self.buf = b""
        self.dyn = Dyn()
        self.streams = {}
        self.goaway = None
        self.settings_ack = False
        self.saw_settings = False

    def stream(self, sid):
        st = self.streams.get(sid)
        if st is None:
            st = new_stream()
            self.streams[sid] = st
        return st

    def send(self, data):
        self.s.sendall(data)

    def read_some(self, timeout):
        self.s.settimeout(max(timeout, 0.05))
        try:
            chunk = self.s.recv(65536)
        except socket.timeout:
            return False
        if not chunk:
            return False
        self.buf += chunk
        self.pump()
        return True

    def pump(self):
        while len(self.buf) >= 9:
            length = int.from_bytes(self.buf[0:3], "big")
            if len(self.buf) < 9 + length:
                return
            ty = self.buf[3]
            flags = self.buf[4]
            sid = int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF
            payload = self.buf[9 : 9 + length]
            self.buf = self.buf[9 + length :]
            self.on_frame(ty, flags, sid, payload)

    def on_frame(self, ty, flags, sid, payload):
        if ty == 4:
            if flags & 1:
                self.settings_ack = True
            else:
                self.saw_settings = True
            return
        if ty == 6 or ty == 8:
            return
        if ty == 7:
            if len(payload) < 8:
                raise Fail("short goaway")
            code = int.from_bytes(payload[4:8], "big")
            last = int.from_bytes(payload[0:4], "big") & 0x7FFFFFFF
            self.goaway = (last, code)
            return
        st = self.stream(sid)
        if ty in (1, 9):
            body = payload
            if ty == 1 and (flags & 0x08):
                if not body:
                    raise Fail("padded headers")
                pad = body[0]
                body = body[1 : len(body) - pad]
            if ty == 1 and (flags & 0x20):
                body = body[5:]
            if ty == 1 and st["headers"] is not None and not st["in_trail"]:
                st["in_trail"] = True
                st["thdr"] = b""
            if st["in_trail"]:
                st["thdr"] += body
            else:
                st["hdr"] += body
            if flags & 0x04:
                if st["in_trail"]:
                    st["trailers"] = parse_block(st["thdr"], self.dyn)
                    st["in_trail"] = False
                    st["order"].append("trailers")
                elif st["headers"] is None:
                    st["headers"] = parse_block(st["hdr"], self.dyn)
                    st["order"].append("headers")
            if flags & 0x01:
                st["end"] = True
            return
        if ty == 0:
            body = payload
            if flags & 0x08:
                if not body:
                    raise Fail("padded data")
                pad = body[0]
                body = body[1 : len(body) - pad]
            st["data"] += body
            st["order"].append("data")
            if flags & 0x01:
                st["end"] = True
            return
        if ty == 3:
            if len(payload) < 4:
                raise Fail("short rst")
            st["rst"] = int.from_bytes(payload[0:4], "big")
            st["end"] = True

    def until(self, pred, timeout=3):
        deadline = time.monotonic() + timeout
        while not pred():
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            if not self.read_some(left) and not pred():
                if time.monotonic() >= deadline:
                    return False
        return True


def field(headers, name):
    for n, v in headers or []:
        if n == name:
            return v
    return None


def status_of(st):
    raw = field(st["headers"], b":status")
    if raw is None:
        return None
    return int(raw)


def enc_varint(v):
    n = v & 0xFFFFFFFF
    if n >= 0x80000000:
        x = n | 0xFFFFFFFF00000000
        out = bytearray()
        for i in range(10):
            b = x & 0x7F
            x >>= 7
            if i < 9:
                b |= 0x80
            out.append(b)
        return bytes(out)
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def dec_varint(buf, i):
    x = 0
    shift = 0
    start = i
    while i < len(buf) and i - start < 10:
        b = buf[i]
        i += 1
        x |= (b & 0x7F) << shift
        if not (b & 0x80):
            return x & 0xFFFFFFFF, i
        shift += 7
    raise Fail("bad varint")


def sum_frame(a, b):
    body = bytes([0x08]) + enc_varint(a) + bytes([0x10]) + enc_varint(b)
    return b"\x00" + len(body).to_bytes(4, "big") + body


def reply_of(data):
    if len(data) < 5 or data[0] != 0:
        raise Fail("reply frame %r" % data)
    n = int.from_bytes(data[1:5], "big")
    if n != len(data) - 5:
        raise Fail("reply length %d vs %d" % (n, len(data) - 5))
    body = data[5:]
    if not body or body[0] != 0x08:
        raise Fail("reply tag %r" % body)
    value, j = dec_varint(body, 1)
    if j != len(body):
        raise Fail("reply tail")
    return value


def grpc_block(path, ctype=b"application/grpc", te=b"trailers", method=b"POST", https=False):
    block = enc_indexed(3 if method == b"POST" else 2)
    block += enc_indexed(7 if https else 6)
    block += enc_lit(1, b"127.0.0.1")
    if path == b"/":
        block += enc_indexed(4)
    else:
        block += enc_lit(4, path)
    if ctype is not None:
        block += enc_lit(31, ctype)
    if te is not None:
        block += enc_lit_name(b"te", te)
    return block


def call_bytes(sid, body, path=PATH, ctype=b"application/grpc", te=b"trailers", method=b"POST", https=False):
    block = grpc_block(path, ctype, te, method, https)
    if body is None:
        return headers(sid, block, end_stream=True)
    return headers(sid, block, end_stream=False) + data_frame(sid, body, end_stream=True)


def open_h2(sock):
    conn = H2(sock)
    conn.send(PREFACE + settings([]))
    if not conn.until(lambda: conn.saw_settings, 3):
        raise Fail("no settings")
    conn.send(frame(4, 1, 0, b""))
    return conn


def make_certs(d):
    cert = os.path.join(d, "server.pem")
    key = os.path.join(d, "server.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-days", "1", "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", key, "-out", cert,
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


def clean_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("MURO_")}


class Srv:
    def __init__(self, binary, args):
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", "300", "--idle-ms", "5000"] + args,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env(),
        )
        line = self.proc.stdout.readline().decode("ascii", "replace").strip()
        if not line.startswith("listening "):
            err = self.proc.stderr.read()
            self.stop()
            raise Fail("banner %r: %r" % (line, err))
        self.port = int(line.split()[-1])

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(15)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if not hasattr(self, "err"):
            self.err = b""
            if self.proc.stderr is not None:
                self.err = self.proc.stderr.read() or b""

    def fault(self):
        text = self.err.decode("utf-8", "replace") if getattr(self, "err", None) else ""
        if "Sanitizer" in text or "runtime error:" in text:
            return text
        code = self.proc.returncode
        if code not in (0, None, -15):
            return "server exit %s\n%s" % (code, text)
        return ""


def plain_sock(port):
    return socket.create_connection((HOST, port), timeout=5)


def tls_sock(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((HOST, port), timeout=5)
    try:
        return ctx.wrap_socket(raw, suppress_ragged_eofs=True)
    except Exception:
        raw.close()
        raise


def done(conn, sid):
    st = conn.streams.get(sid)
    return st is not None and st["end"] and st["headers"] is not None and conn.goaway is None


def expect(conn, sid, http, body, grpc_status=None, message=None, order=None, timeout=5):
    ok = conn.until(lambda: done(conn, sid) or conn.goaway is not None, timeout)
    st = conn.streams.get(sid) or new_stream()
    if not ok or conn.goaway is not None or st["rst"] is not None:
        raise Fail("sid %d status %s data %r rst %s goaway %s order %s" % (
            sid, status_of(st), st["data"], st["rst"], conn.goaway, st["order"]))
    got = status_of(st)
    if got != http:
        raise Fail("status %s want %s headers %r" % (got, http, st["headers"]))
    if body is not None and st["data"] != body:
        raise Fail("body %r want %r" % (st["data"], body))
    if order is not None and st["order"] != order:
        raise Fail("order %s want %s" % (st["order"], order))
    if grpc_status is None:
        if st["trailers"]:
            raise Fail("trailers %r" % (st["trailers"],))
        return st
    got_st = field(st["trailers"], b"grpc-status")
    if got_st != str(grpc_status).encode():
        raise Fail("grpc-status %r want %s trailers %r" % (got_st, grpc_status, st["trailers"]))
    if field(st["headers"], b"grpc-status") is not None:
        raise Fail("grpc-status on response headers")
    if field(st["headers"], b"content-type") != b"application/grpc":
        raise Fail("content-type %r" % field(st["headers"], b"content-type"))
    if message is not None and field(st["trailers"], b"grpc-message") != message:
        raise Fail("grpc-message %r" % field(st["trailers"], b"grpc-message"))
    return st


def test_arena(port, sock_of, https):
    conn = open_h2(sock_of(port))
    try:
        conn.send(call_bytes(1, ARENA_REQ, https=https))
        expect(conn, 1, 200, ARENA_REPLY, 0, order=["headers", "data", "trailers"])
    finally:
        conn.s.close()


def test_random_pairs(port, sock_of, https):
    rng = random.Random()
    pairs = [(rng.randint(100, 999), rng.randint(100, 999)) for _ in range(2)]
    if pairs[0] == pairs[1]:
        pairs[1] = (pairs[1][0], 100 if pairs[1][1] != 100 else 101)
    conn = open_h2(sock_of(port))
    try:
        blob = b""
        for i, (a, b) in enumerate(pairs):
            blob += call_bytes(1 + 2 * i, sum_frame(a, b), https=https)
        conn.send(blob)
        for i, (a, b) in enumerate(pairs):
            sid = 1 + 2 * i
            expect(conn, sid, 200, None, 0, order=["headers", "data", "trailers"])
            st = conn.streams[sid]
            got = reply_of(st["data"])
            want = (a + b) & 0xFFFFFFFF
            if got != want:
                raise Fail("sum %d+%d = %d want %d frame %r" % (a, b, got, want, st["data"]))
    finally:
        conn.s.close()


def test_negative(port, sock_of, https):
    conn = open_h2(sock_of(port))
    try:
        conn.send(call_bytes(1, sum_frame(-1, -2), https=https))
        expect(conn, 1, 200, None, 0, order=["headers", "data", "trailers"])
        got = reply_of(conn.streams[1]["data"])
        if got != 0xFFFFFFFD:
            raise Fail("neg sum %d" % got)
    finally:
        conn.s.close()


def test_plus_proto(port, sock_of, https):
    conn = open_h2(sock_of(port))
    try:
        conn.send(call_bytes(1, ARENA_REQ, ctype=b"application/grpc+proto", https=https))
        expect(conn, 1, 200, ARENA_REPLY, 0)
    finally:
        conn.s.close()


def test_case_type(port, sock_of, https):
    # Header names are lowercase on the wire. h2sem accepts te only
    # when the value is exactly "trailers", so this case fold is the
    # content-type value. The book still folds te for a direct call.
    conn = open_h2(sock_of(port))
    try:
        conn.send(call_bytes(1, ARENA_REQ, ctype=b"Application/gRPC", https=https))
        expect(conn, 1, 200, ARENA_REPLY, 0)
    finally:
        conn.s.close()


def test_faults(port, sock_of, https):
    cases = [
        ("type", call_bytes(1, ARENA_REQ, ctype=b"text/plain", https=https), 415, b"unsupported\n", None, None, ["headers", "data"]),
        ("grpcx", call_bytes(1, ARENA_REQ, ctype=b"application/grpcx", https=https), 415, b"unsupported\n", None, None, ["headers", "data"]),
        ("get", call_bytes(1, None, path=b"/", ctype=None, te=None, method=b"GET", https=https), 415, b"unsupported\n", None, None, ["headers", "data"]),
        ("method", call_bytes(1, None, ctype=b"application/grpc", te=b"trailers", method=b"GET", https=https), 405, b"method\n", None, None, ["headers", "data"]),
        ("te", call_bytes(1, ARENA_REQ, te=None, https=https), 400, b"bad\n", None, None, ["headers", "data"]),
        ("path", call_bytes(1, ARENA_REQ, path=b"/nope", https=https), 200, b"", 12, b"unimplemented", ["headers", "trailers"]),
        ("path-trunc", call_bytes(1, bytes([0, 0, 0, 0, 4, 0x08, 0x01]), path=b"/nope", https=https), 200, b"", 12, b"unimplemented", ["headers", "trailers"]),
        ("path-flag", call_bytes(1, bytes([0x02, 0, 0, 0, 0]), path=b"/other.Service/Method", https=https), 200, b"", 12, b"unimplemented", ["headers", "trailers"]),
        ("compressed", call_bytes(1, bytes([0x01, 0, 0, 0, 0]), https=https), 200, b"", 12, b"compressed", ["headers", "trailers"]),
        ("bad-flag", call_bytes(1, bytes([0x02, 0, 0, 0, 0]), https=https), 200, b"", 13, b"bad-flag", ["headers", "trailers"]),
        ("trunc", call_bytes(1, bytes([0, 0, 0, 0, 4, 0x08, 0x01]), https=https), 200, b"", 13, b"truncated", ["headers", "trailers"]),
        ("extra", call_bytes(1, bytes([0, 0, 0, 0, 2, 0x08, 0x01, 0xFF]), https=https), 200, b"", 13, b"truncated", ["headers", "trailers"]),
        ("oversize", call_bytes(1, bytes([0x00, 0x00, 0x40, 0x00, 0x01]), https=https), 200, b"", 8, b"oversize", ["headers", "trailers"]),
        ("proto", call_bytes(1, bytes([0, 0, 0, 0, 3, 0x0A, 0x01, 0x00]), https=https), 200, b"", 3, b"bad-body", ["headers", "trailers"]),
    ]
    for name, blob, http, body, gst, msg, order in cases:
        conn = open_h2(sock_of(port))
        try:
            conn.send(blob)
            expect(conn, 1, http, body, gst, msg, order)
        except Exception as e:
            raise Fail("%s: %s" % (name, e))
        finally:
            conn.s.close()


def test_unknown_then_ok(port, sock_of, https):
    conn = open_h2(sock_of(port))
    try:
        conn.send(call_bytes(1, ARENA_REQ, path=b"/nope", https=https) + call_bytes(3, ARENA_REQ, https=https))
        expect(conn, 1, 200, b"", 12, b"unimplemented", ["headers", "trailers"])
        expect(conn, 3, 200, ARENA_REPLY, 0, order=["headers", "data", "trailers"])
    finally:
        conn.s.close()


def test_concurrent(port, sock_of, https):
    rng = random.Random(137)
    pairs = [(rng.randint(100, 999), rng.randint(100, 999)) for _ in range(100)]
    conn = open_h2(sock_of(port))
    try:
        blob = b"".join(call_bytes(1 + 2 * i, sum_frame(a, b), https=https) for i, (a, b) in enumerate(pairs))
        conn.send(blob)
        for i, (a, b) in enumerate(pairs):
            sid = 1 + 2 * i
            expect(conn, sid, 200, None, 0, timeout=8)
            got = reply_of(conn.streams[sid]["data"])
            want = (a + b) & 0xFFFFFFFF
            if got != want:
                raise Fail("stream %d %d+%d = %d want %d" % (sid, a, b, got, want))
            if conn.streams[sid]["order"] != ["headers", "data", "trailers"]:
                raise Fail("stream %d order %s" % (sid, conn.streams[sid]["order"]))
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_tls_props(port, cert_path):
    sock = tls_sock(port)
    try:
        if sock.selected_alpn_protocol() != "h2":
            raise Fail("alpn %r" % sock.selected_alpn_protocol())
        if sock.version() != "TLSv1.3":
            raise Fail("version %r" % sock.version())
        cipher = sock.cipher()[0]
        if not any(tok in cipher for tok in ("GCM", "CHACHA", "CCM", "POLY1305")):
            raise Fail("cipher %r" % cipher)
        der = sock.getpeercert(binary_form=True)
        want = subprocess.check_output(["openssl", "x509", "-in", cert_path, "-outform", "DER"])
        if der != want:
            raise Fail("peer certificate does not match the mounted chain")
        conn = open_h2(sock)
        conn.send(call_bytes(1, ARENA_REQ, https=True))
        expect(conn, 1, 200, ARENA_REPLY, 0, order=["headers", "data", "trailers"])
    finally:
        sock.close()


def test_curl(port):
    curl = shutil.which("curl")
    if not curl:
        raise Skip("curl is not installed")
    ver = subprocess.run([curl, "--version"], check=True, capture_output=True, text=True).stdout
    if "HTTP2" not in ver:
        raise Skip("curl has no HTTP/2")
    tmp = tempfile.TemporaryDirectory()
    try:
        frame_path = os.path.join(tmp.name, "frame.bin")
        body_path = os.path.join(tmp.name, "body.bin")
        with open(frame_path, "wb") as f:
            f.write(ARENA_REQ)
        r = subprocess.run(
            [
                curl, "--http2-prior-knowledge", "-sS", "-D", "-",
                "-o", body_path,
                "-H", "content-type: application/grpc",
                "-H", "te: trailers",
                "--data-binary", "@" + frame_path,
                "http://%s:%d/benchmark.BenchmarkService/GetSum" % (HOST, port),
            ],
            capture_output=True, text=True, timeout=10,
        )
        if r.returncode != 0:
            raise Fail("curl %s %s" % (r.returncode, r.stderr))
        head = r.stdout.lower()
        if " 200" not in head and "200" not in head.split("\n", 1)[0]:
            raise Fail("curl status %r" % r.stdout)
        with open(body_path, "rb") as f:
            body = f.read()
        if body != ARENA_REPLY:
            raise Fail("curl body %r" % body)
    finally:
        tmp.cleanup()


def run_pair(label, port, sock_of, https):
    check(label + "-arena", lambda: test_arena(port, sock_of, https))
    check(label + "-random", lambda: test_random_pairs(port, sock_of, https))
    check(label + "-negative", lambda: test_negative(port, sock_of, https))
    check(label + "-plus", lambda: test_plus_proto(port, sock_of, https))
    check(label + "-case", lambda: test_case_type(port, sock_of, https))
    check(label + "-faults", lambda: test_faults(port, sock_of, https))
    check(label + "-unknown-then-ok", lambda: test_unknown_then_ok(port, sock_of, https))
    check(label + "-concurrent", lambda: test_concurrent(port, sock_of, https))


def main():
    if len(sys.argv) != 3:
        print("usage: test_grpc.py TLS_BIN PLAIN_BIN", file=sys.stderr)
        return 2
    tls_bin = sys.argv[1]
    plain_bin = sys.argv[2]
    tmp = tempfile.TemporaryDirectory()
    cert, key = make_certs(tmp.name)
    tls = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key])
    plain = Srv(plain_bin, [])
    server_bad = False
    try:
        run_pair("h2c", plain.port, plain_sock, False)
        run_pair("tls", tls.port, tls_sock, True)
        check("tls-props", lambda: test_tls_props(tls.port, cert))
        check("curl-getsum", lambda: test_curl(plain.port))
    finally:
        plain.stop()
        tls.stop()
        bad = plain.fault() or tls.fault()
        tmp.cleanup()
        if bad and all(ok for _n, ok in results):
            print("FAIL server: %s" % bad)
            server_bad = True
    failed = [name for name, ok in results if not ok]
    print("%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    if server_bad or failed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
