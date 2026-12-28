#!/usr/bin/env python3
"""HTTP/2 over TLS ALPN, and HTTP/1.1 when ALPN does not select h2.

usage: test_h2_tls.py TLS_BIN [PLAIN_BIN]

The client speaks TLS with the stdlib ssl module and hand-rolled
HTTP/2 frames. HPACK encoding and decoding live in this file. No
third-party modules. PLAIN_BIN, when given, is the same server
without TLS: a connection preface on that port is prior-knowledge
HTTP/2, and the server's first frame is SETTINGS.
"""

import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"
DEFAULT_STREAMS = 100
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# RFC 7541 Appendix A. Index 0 is unused.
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


def check(name, fn):
    try:
        fn()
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


def enc_lit(name_idx, value, incremental=False):
    if incremental:
        return enc_int(name_idx, 6, 0x40) + enc_raw(value)
    return enc_int(name_idx, 4, 0x00) + enc_raw(value)


def enc_lit_name(name, value):
    return bytes([0x00]) + enc_raw(name) + enc_raw(value)


def enc_inc_name(name, value):
    return bytes([0x40]) + enc_raw(name) + enc_raw(value)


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


def headers(sid, block, end_stream=False, end_headers=True):
    flags = (4 if end_headers else 0) | (1 if end_stream else 0)
    return frame(1, flags, sid, block)


def continuation(sid, block, end_stream=False, end_headers=True):
    flags = (4 if end_headers else 0) | (1 if end_stream else 0)
    return frame(9, flags, sid, block)


def data_frame(sid, payload, end_stream=False):
    return frame(0, 1 if end_stream else 0, sid, payload)


def rst_frame(sid, code):
    return frame(3, 0, sid, code.to_bytes(4, "big"))


def window_update(sid, incr):
    return frame(8, 0, sid, (incr & 0x7FFFFFFF).to_bytes(4, "big"))


def req_block(method_idx, path, authority=b"127.0.0.1", path_incremental=False):
    block = enc_indexed(method_idx) + enc_indexed(7) + enc_lit(1, authority)
    if path == b"/":
        block += enc_indexed(4)
    else:
        block += enc_lit(4, path, path_incremental)
    return block


def head_block(path=b"/"):
    if path == b"/":
        return enc_lit(2, b"HEAD") + enc_indexed(7) + enc_indexed(4)
    return enc_lit(2, b"HEAD") + enc_indexed(7) + enc_lit(1, b"127.0.0.1") + enc_lit(4, path)


class Dyn:
    def __init__(self):
        self.cap = 4096
        self.ents = []
        self.used = 0
        self.size_updates = []

    def _evict(self):
        self.used -= self.ents.pop()[2]

    def set_cap(self, cap):
        self.cap = cap
        self.size_updates.append(cap)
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
    return {"hdr": b"", "headers": None, "hdr_es": False, "data": b"", "data_frames": 0, "end": False, "rst": None}


class H2:
    def __init__(self, sock):
        self.s = sock
        self.buf = b""
        self.dyn = Dyn()
        self.streams = {}
        self.goaway = None
        self.settings_ack = False
        self.saw_settings = False
        self.server_settings = {}
        self.conn_wu = 0
        self.pings = []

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
                for o in range(0, len(payload) - 5, 6):
                    ident = int.from_bytes(payload[o : o + 2], "big")
                    self.server_settings[ident] = int.from_bytes(payload[o + 2 : o + 6], "big")
            return
        if ty == 6:
            self.pings.append((flags, payload))
            return
        if ty == 7:
            if len(payload) < 8:
                raise Fail("short goaway")
            last = int.from_bytes(payload[0:4], "big") & 0x7FFFFFFF
            code = int.from_bytes(payload[4:8], "big")
            self.goaway = (last, code)
            return
        if ty == 8:
            if sid == 0 and len(payload) == 4:
                self.conn_wu += int.from_bytes(payload, "big") & 0x7FFFFFFF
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
            st["hdr"] += body
            if flags & 0x04 and st["headers"] is None:
                st["headers"] = parse_block(st["hdr"], self.dyn)
            if flags & 0x01:
                st["hdr_es"] = True
                st["end"] = True
            return
        if ty == 0:
            body = payload
            if flags & 0x08:
                if not body:
                    raise Fail("padded data")
                pad = body[0]
                body = body[1 : len(body) - pad]
            st["data_frames"] += 1
            st["data"] += body
            if flags & 0x01:
                st["end"] = True
            return
        if ty == 3:
            if len(payload) < 4:
                raise Fail("short rst")
            st["rst"] = int.from_bytes(payload[0:4], "big")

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
    def __init__(self, binary, args, env=None):
        full = clean_env()
        full.update(env or {})
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", "300", "--idle-ms", "5000"] + args,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=full,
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
        if code not in (0, None):
            return "server exit %s\n%s" % (code, text)
        return ""


def client_ctx(alpn=("h2", "http/1.1")):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn is not None:
        ctx.set_alpn_protocols(list(alpn))
    return ctx


def tls_sock(port, alpn=("h2", "http/1.1")):
    raw = socket.create_connection((HOST, port), timeout=5)
    try:
        return client_ctx(alpn).wrap_socket(raw, suppress_ragged_eofs=True)
    except Exception:
        raw.close()
        raise


def h2_conn(port):
    sock = tls_sock(port)
    if sock.selected_alpn_protocol() != "h2":
        sock.close()
        raise Fail("alpn %r" % sock.selected_alpn_protocol())
    conn = H2(sock)
    return conn


def open_h2(port, extra=b"", pairs=()):
    conn = h2_conn(port)
    conn.send(PREFACE + settings(pairs) + extra)
    return conn


def expect_response(conn, sid, status, body, timeout=3):
    ok = conn.until(
        lambda: (conn.streams.get(sid) or {}).get("end") and (conn.streams.get(sid) or {}).get("headers"),
        timeout,
    )
    st = conn.streams.get(sid) or new_stream()
    if not ok:
        raise Fail("sid %d status %s data %r rst %s goaway %s" % (
            sid, status_of(st), st["data"], st["rst"], conn.goaway))
    got = status_of(st)
    if got != status:
        raise Fail("status %s want %s headers %r" % (got, status, st["headers"]))
    if st["data"] != body:
        raise Fail("body %r want %r" % (st["data"], body))
    return st


def test_get(port):
    conn = open_h2(port, headers(1, req_block(2, b"/"), end_stream=True))
    try:
        expect_response(conn, 1, 200, b"hello\n")
        if not conn.saw_settings or not conn.settings_ack:
            raise Fail("settings saw %s ack %s" % (conn.saw_settings, conn.settings_ack))
    finally:
        conn.s.close()


def test_post(port):
    block = req_block(3, b"/echo")
    body = b"abc-body"
    conn = open_h2(port, headers(1, block, end_stream=False) + data_frame(1, body, end_stream=True))
    try:
        expect_response(conn, 1, 200, body)
    finally:
        conn.s.close()


def test_head(port):
    conn = open_h2(port, headers(1, head_block(), end_stream=True))
    try:
        st = expect_response(conn, 1, 405, b"")
        if field(st["headers"], b"content-length") != b"7":
            raise Fail("content-length %r" % field(st["headers"], b"content-length"))
        if st["data_frames"] != 0 or not st["hdr_es"]:
            raise Fail("head data_frames=%d hdr_es=%s" % (st["data_frames"], st["hdr_es"]))
    finally:
        conn.s.close()


def test_head_pull_repeat(port):
    """Repeated HEAD on a pull route (unchanged HPACK table hitting rq_h1)
    must send HEADERS(END_STREAM) and zero DATA frames."""
    blk = head_block(b"/gz/100?pull=len")
    conn = open_h2(port, headers(1, blk, end_stream=True))
    try:
        for sid in (1, 3, 5):
            if sid > 1:
                conn.send(headers(sid, blk, end_stream=True))
            st = expect_response(conn, sid, 200, b"")
            if field(st["headers"], b"content-length") != b"300":
                raise Fail("sid %d content-length %r" % (sid, field(st["headers"], b"content-length")))
            if st["data_frames"] != 0 or not st["hdr_es"]:
                raise Fail("sid %d data_frames=%d hdr_es=%s" % (sid, st["data_frames"], st["hdr_es"]))
            if st["rst"] is not None or conn.goaway is not None:
                raise Fail("sid %d rst=%s goaway=%s" % (sid, st["rst"], conn.goaway))
    finally:
        conn.s.close()


def test_head_buffered_slow_path(port):
    """Repeated buffered HEAD while another stream is busy (skipping direct
    emit) must send HEADERS(END_STREAM) and zero DATA frames."""
    blk = head_block(b"/gz/16")
    conn = open_h2(port, headers(1, req_block(3, b"/echo"), end_stream=False))
    try:
        for sid in (3, 5):
            conn.send(headers(sid, blk, end_stream=True))
            st = expect_response(conn, sid, 200, b"")
            if field(st["headers"], b"content-length") != b"16":
                raise Fail("sid %d content-length %r" % (sid, field(st["headers"], b"content-length")))
            if st["data_frames"] != 0 or not st["hdr_es"]:
                raise Fail("sid %d data_frames=%d hdr_es=%s" % (sid, st["data_frames"], st["hdr_es"]))
            if st["rst"] is not None or conn.goaway is not None:
                raise Fail("sid %d rst=%s goaway=%s" % (sid, st["rst"], conn.goaway))
        conn.send(data_frame(1, b"done", end_stream=True))
        expect_response(conn, 1, 200, b"done")
        if conn.goaway is not None:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_multiplex(port):
    blob = headers(1, req_block(2, b"/a"), end_stream=True) + headers(3, req_block(2, b"/b"), end_stream=True)
    conn = open_h2(port, blob)
    try:
        expect_response(conn, 1, 200, b"hello\n")
        expect_response(conn, 3, 200, b"hello\n")
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_hpack_reuse(port):
    first = req_block(3, b"/echo", path_incremental=True)
    second = enc_indexed(3) + enc_indexed(7) + enc_lit(1, b"127.0.0.1") + enc_indexed(62)
    conn = open_h2(
        port,
        headers(1, first, end_stream=False)
        + data_frame(1, b"one", end_stream=True)
        + headers(3, second, end_stream=False)
        + data_frame(3, b"two", end_stream=True),
    )
    try:
        expect_response(conn, 1, 200, b"one")
        expect_response(conn, 3, 200, b"two")
    finally:
        conn.s.close()


def test_flow(port):
    block = req_block(3, b"/echo")
    body = b"x" * 500
    conn = h2_conn(port)
    try:
        conn.send(
            PREFACE
            + settings([(4, 100)])
            + headers(1, block, end_stream=False)
            + data_frame(1, body, end_stream=True)
        )
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            st = conn.streams.get(1)
            if st and st["headers"] and st["data"]:
                break
            if not conn.read_some(0.2):
                break
        st = conn.streams.get(1) or new_stream()
        n = len(st["data"])
        if n == 0 or n > 100:
            raise Fail("first data %d headers %s" % (n, st["headers"] is not None))
        if st["end"]:
            raise Fail("stream ended before window update, %d bytes" % n)
        conn.send(window_update(1, 1000))
        expect_response(conn, 1, 200, body)
    finally:
        conn.s.close()


def test_ping(port):
    payload = b"pingping"
    conn = open_h2(port, frame(6, 0, 0, payload))
    try:
        ok = conn.until(lambda: conn.settings_ack and any(f & 1 and p == payload for f, p in conn.pings), 3)
        if not ok:
            raise Fail("ack %s pings %r settings %s" % (conn.settings_ack, conn.pings, conn.saw_settings))
        if not conn.saw_settings:
            raise Fail("no server settings")
    finally:
        conn.s.close()


def test_bad_preface(port):
    conn = h2_conn(port)
    try:
        conn.send(b"PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n")
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway[1] != 1:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_first_frame_not_settings(port):
    conn = h2_conn(port)
    try:
        conn.send(PREFACE + headers(1, req_block(2, b"/"), end_stream=True))
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway[1] != 1:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_first_frame_settings_ack(port):
    conn = h2_conn(port)
    try:
        conn.send(PREFACE + frame(4, 1, 0, b""))
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway[1] != 1:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_data_stream0(port):
    conn = open_h2(port, data_frame(0, b"x"))
    try:
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway[1] != 1:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_upper_then_good(port):
    bad = req_block(2, b"/") + enc_lit_name(b"Bad", b"x")
    conn = open_h2(port, headers(1, bad, end_stream=True) + headers(3, req_block(2, b"/"), end_stream=True))
    try:
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("rst") is not None, 3)
        st = conn.streams.get(1) or new_stream()
        if not ok or st["rst"] != 1:
            raise Fail("rst %s goaway %s" % (st["rst"], conn.goaway))
        expect_response(conn, 3, 200, b"hello\n")
        if conn.goaway:
            raise Fail("connection closed %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_missing_method(port):
    bad = enc_indexed(7) + enc_indexed(4)
    conn = open_h2(port, headers(1, bad, end_stream=True) + headers(3, req_block(2, b"/"), end_stream=True))
    try:
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("rst") is not None, 3)
        st = conn.streams.get(1) or new_stream()
        if not ok or st["rst"] != 1:
            raise Fail("rst %s goaway %s" % (st["rst"], conn.goaway))
        expect_response(conn, 3, 200, b"hello\n")
    finally:
        conn.s.close()


def test_data_closed(port):
    conn = open_h2(port, headers(1, req_block(2, b"/"), end_stream=True))
    try:
        expect_response(conn, 1, 200, b"hello\n")
        conn.send(data_frame(1, b"z", end_stream=True) + headers(3, req_block(2, b"/"), end_stream=True))
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("rst") == 5, 3)
        if not ok:
            raise Fail("rst %s goaway %s" % ((conn.streams.get(1) or {}).get("rst"), conn.goaway))
        expect_response(conn, 3, 200, b"hello\n")
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_continuation(port):
    block = req_block(2, b"/cont")
    cut = 2
    conn = open_h2(
        port,
        headers(1, block[:cut], end_stream=True, end_headers=False)
        + continuation(1, block[cut:], end_stream=False, end_headers=True),
    )
    try:
        expect_response(conn, 1, 200, b"hello\n")
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_continuation_undefined_flags(port):
    """PADDED|PRIORITY|END_STREAM on CONTINUATION are ignored.

    END_STREAM is only on the following DATA frame. The continuation
    payload is the rest of the field block, with no pad or priority
    prefix. Honouring those flags would desync HPACK or end the stream
    before the body arrives.
    """
    block = req_block(3, b"/echo")
    cut = 2
    flags = 0x01 | 0x04 | 0x08 | 0x20
    conn = open_h2(
        port,
        headers(1, block[:cut], end_stream=False, end_headers=False)
        + frame(9, flags, 1, block[cut:])
        + data_frame(1, b"xyzzy", end_stream=True),
    )
    try:
        expect_response(conn, 1, 200, b"xyzzy")
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_discard_hpack(port):
    """A refused block that indexes incrementally still updates HPACK.

    A hundred open streams, the default limit, make stream 201
    REFUSED_STREAM. Its block inserts four dynamic entries. After those
    streams are reset, stream 203 addresses the entries by index.
    """
    parts = []
    for i in range(DEFAULT_STREAMS):
        parts.append(headers(1 + 2 * i, req_block(2, b"/"), end_stream=False))
    inserted = (
        enc_lit(2, b"GET", True)
        + enc_lit(7, b"https", True)
        + enc_lit(1, b"127.0.0.1", True)
        + enc_lit(4, b"/", True)
    )
    parts.append(headers(2 * DEFAULT_STREAMS + 1, inserted, end_stream=True))
    for i in range(DEFAULT_STREAMS):
        parts.append(rst_frame(1 + 2 * i, 8))
    reused = enc_indexed(65) + enc_indexed(64) + enc_indexed(63) + enc_indexed(62)
    parts.append(headers(2 * DEFAULT_STREAMS + 3, reused, end_stream=True))
    conn = open_h2(port, b"".join(parts))
    try:
        def ready():
            bad = conn.streams.get(2 * DEFAULT_STREAMS + 1) or {}
            good = conn.streams.get(2 * DEFAULT_STREAMS + 3) or {}
            return bad.get("rst") == 7 and good.get("end") and good.get("headers")

        if not conn.until(ready, 5):
            st = conn.streams.get(2 * DEFAULT_STREAMS + 1) or {}
            raise Fail("rst %s goaway %s streams %d" % (st.get("rst"), conn.goaway, len(conn.streams)))
        expect_response(conn, 2 * DEFAULT_STREAMS + 3, 200, b"hello\n")
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_reclaim_last_sid(port):
    conn = open_h2(
        port,
        headers(1, req_block(2, b"/"), end_stream=True)
        + headers(3, req_block(2, b"/"), end_stream=True),
    )
    try:
        expect_response(conn, 1, 200, b"hello\n")
        expect_response(conn, 3, 200, b"hello\n")
        conn.send(headers(3, req_block(2, b"/"), end_stream=True))
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway[1] != 5:
            raise Fail("goaway %s" % (conn.goaway,))
        st = conn.streams.get(3) or new_stream()
        if st["data"] != b"hello\n":
            raise Fail("body %r" % st["data"])
    finally:
        conn.s.close()


def test_trailers_need_end_stream(port):
    trailer = enc_inc_name(b"x-trail", b"yes")
    later = req_block(2, b"/") + enc_indexed(62)
    conn = open_h2(
        port,
        headers(1, req_block(3, b"/echo"), end_stream=False)
        + data_frame(1, b"body-1", end_stream=False)
        + headers(1, trailer, end_stream=False)
        + data_frame(1, b"more", end_stream=True)
        + headers(3, later, end_stream=True),
    )
    try:
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("rst") == 1, 3)
        st = conn.streams.get(1) or new_stream()
        if not ok or st["rst"] != 1:
            raise Fail("rst %s status %s data %r goaway %s" % (
                st["rst"], status_of(st), st["data"], conn.goaway))
        if status_of(st) == 200:
            raise Fail("echoed %r" % st["data"])
        expect_response(conn, 3, 200, b"hello\n")
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_priority_even_sid(port):
    prio = frame(2, 0, 2, b"\x00\x00\x00\x00\x0f")
    conn = open_h2(
        port,
        prio
        + headers(1, req_block(2, b"/"), end_stream=True)
        + headers(3, req_block(2, b"/"), end_stream=True),
    )
    try:
        expect_response(conn, 1, 200, b"hello\n")
        expect_response(conn, 3, 200, b"hello\n")
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_headers_even_sid(port):
    conn = open_h2(port, headers(2, req_block(2, b"/"), end_stream=True))
    try:
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway[1] != 1:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_headers_even_after_odd(port):
    conn = open_h2(port, headers(3, req_block(2, b"/"), end_stream=True))
    try:
        expect_response(conn, 3, 200, b"hello\n")
        conn.send(headers(2, req_block(2, b"/"), end_stream=True))
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway != (3, 1):
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_header_block_cap(port):
    """Server advertises SETTINGS_MAX_HEADER_LIST_SIZE=65536 and rejects an
    assembled header block past 65536 octets with GOAWAY ENHANCE_YOUR_CALM (11)."""
    chunk = b"a" * 16384
    wire = (
        headers(1, chunk, end_stream=True, end_headers=False)
        + continuation(1, chunk, end_headers=False)
        + continuation(1, chunk, end_headers=False)
        + continuation(1, chunk, end_headers=False)
        + continuation(1, b"z", end_headers=True)
    )
    conn = open_h2(port, wire)
    try:
        ok = conn.until(lambda: conn.goaway is not None and conn.saw_settings, 3)
        if not ok:
            raise Fail("goaway %s settings %s" % (conn.goaway, conn.server_settings))
        if conn.server_settings.get(6) != 65536:
            raise Fail("advertised MAX_HEADER_LIST_SIZE %s want 65536" % (conn.server_settings.get(6),))
        if conn.goaway[1] != 11:
            raise Fail("goaway %s want code 11" % (conn.goaway,))
    finally:
        conn.s.close()


def test_header_table_cap(port):
    """Server advertises SETTINGS_HEADER_TABLE_SIZE=4096, caps its encoder
    dynamic table at 4096 when the peer sends larger values, and rejects a
    request Dynamic Table Size Update above 4096 with COMPRESSION_ERROR (9)."""
    conn = open_h2(port, headers(1, req_block(2, b"/"), end_stream=True))
    try:
        expect_response(conn, 1, 200, b"hello\n")
        if conn.server_settings.get(1) != 4096:
            raise Fail("advertised HEADER_TABLE_SIZE %s want 4096" % (conn.server_settings.get(1),))
        if conn.dyn.size_updates:
            raise Fail("unexpected initial size updates %s" % (conn.dyn.size_updates,))
        # Peer raises SETTINGS_HEADER_TABLE_SIZE past 4096 -> encoder stays at 4096.
        conn.send(settings([(1, 65536)]) + headers(3, req_block(2, b"/"), end_stream=True))
        expect_response(conn, 3, 200, b"hello\n")
        if conn.dyn.size_updates or conn.dyn.cap != 4096:
            raise Fail("raised >4096 emitted %s cap %d" % (conn.dyn.size_updates, conn.dyn.cap))
        # Lower to 64, then raise to 65536 -> server signals 64 then 4096 (capped).
        conn.send(
            settings([(1, 64)])
            + settings([(1, 65536)])
            + headers(5, req_block(2, b"/"), end_stream=True)
        )
        expect_response(conn, 5, 200, b"hello\n")
        if conn.dyn.size_updates != [64, 4096] or conn.dyn.cap != 4096:
            raise Fail("64->65536 updates %s cap %d" % (conn.dyn.size_updates, conn.dyn.cap))
        # Request Dynamic Table Size Update to 4097 (> advertised 4096) -> GOAWAY COMPRESSION_ERROR (9).
        conn.send(headers(7, b"\x3f\xe2\x1f" + req_block(2, b"/"), end_stream=True))
        ok = conn.until(lambda: conn.goaway is not None, 3)
        if not ok or conn.goaway[1] != 9:
            raise Fail("4097 update goaway %s want code 9" % (conn.goaway,))
    finally:
        conn.s.close()


def test_recv_window_policy(tls_bin, cert, key):
    """--max-body sizes SETTINGS_INITIAL_WINDOW_SIZE and conn raise with
    16 KiB headroom, holds connection credit until release, rejects
    content-length > max-body at HEADERS and max-body + 1 DATA with
    413 + RST_STREAM(NO_ERROR) without stalling, and refuses concurrent
    uploads past the connection body budget with REFUSED_STREAM."""
    limit = 100000
    win = limit + 16384
    srv = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key, "--max-body", str(limit)])
    try:
        conn = open_h2(srv.port, settings([(4, 200000)]) + window_update(0, 200000))
        try:
            if not conn.until(lambda: conn.saw_settings and conn.conn_wu >= win - 65535, 3):
                raise Fail("settings %s conn_wu %d" % (conn.server_settings, conn.conn_wu))
            if conn.server_settings.get(4) != win:
                raise Fail("advertised initial window %s want %d" % (conn.server_settings.get(4), win))
            if conn.conn_wu != win - 65535:
                raise Fail("initial conn_wu %d want %d" % (conn.conn_wu, win - 65535))
            base_wu = conn.conn_wu

            # 1. Hold 60000 on stream 1 and 40000 on stream 3 (= budget 100000).
            # Stream 1 finishes -> releases 60000 -> stream 3 finishes cleanly.
            body1 = b"a" * 60000
            body3a = b"b" * 40000
            body3b = b"c" * 10000
            wire = headers(1, req_block(3, b"/echo"), end_stream=False)
            for off in range(0, len(body1), 16384):
                wire += data_frame(1, body1[off : off + 16384], end_stream=False)
            wire += headers(3, req_block(3, b"/echo"), end_stream=False)
            for off in range(0, len(body3a), 16384):
                wire += data_frame(3, body3a[off : off + 16384], end_stream=False)
            wire += data_frame(1, b"", end_stream=True)
            conn.send(wire)
            expect_response(conn, 1, 200, body1)
            if not conn.until(lambda: conn.conn_wu >= base_wu + len(body1), 3):
                raise Fail("conn_wu after stream 1 %d want %d" % (conn.conn_wu, base_wu + len(body1)))
            conn.send(data_frame(3, body3b, end_stream=True))
            expect_response(conn, 3, 200, body3a + body3b)
            if not conn.until(lambda: conn.conn_wu == base_wu + len(body1) + len(body3a) + len(body3b), 3):
                raise Fail("conn_wu after stream 3 %d" % conn.conn_wu)

            # 2. Upload max_body + 1 (100001) without content-length or END_STREAM:
            # 16 KiB headroom lets the overflowing frame arrive -> 413 + RST_STREAM(NO_ERROR).
            over = b"x" * (limit + 1)
            wire = headers(5, req_block(3, b"/echo"), end_stream=False)
            for off in range(0, len(over), 16384):
                wire += data_frame(5, over[off : off + 16384], end_stream=False)
            conn.send(wire)
            expect_response(conn, 5, 413, b"")
            if not conn.until(lambda: conn.stream(5)["rst"] == 0, 3):
                raise Fail("stream 5 rst %s want 0 (NO_ERROR)" % (conn.stream(5)["rst"],))

            # 3. HEADERS with content-length > max_body (no END_STREAM) -> immediate
            # 413 + RST_STREAM(NO_ERROR) before any DATA is sent.
            cl_hdr = req_block(3, b"/echo") + enc_lit_name(b"content-length", str(limit + 1).encode())
            conn.send(headers(7, cl_hdr, end_stream=False))
            expect_response(conn, 7, 413, b"")
            if not conn.until(lambda: conn.stream(7)["rst"] == 0, 3):
                raise Fail("stream 7 rst %s want 0 (NO_ERROR)" % (conn.stream(7)["rst"],))

            # 4. Concurrent streams exceeding connection body budget (100000):
            # stream 9 holds 60000, stream 11 holds 40000 then sends 1000 more ->
            # stream 11 gets REFUSED_STREAM (7) and releases 40000, stream 9 finishes 200.
            wire = headers(9, req_block(3, b"/echo"), end_stream=False)
            for off in range(0, 60000, 16384):
                wire += data_frame(9, body1[off : off + 16384], end_stream=False)
            wire += headers(11, req_block(3, b"/echo"), end_stream=False)
            for off in range(0, 40000, 16384):
                wire += data_frame(11, body3a[off : off + 16384], end_stream=False)
            wire += data_frame(11, b"z" * 1000, end_stream=False)
            conn.send(wire)
            if not conn.until(lambda: conn.stream(11)["rst"] == 7, 3):
                raise Fail("stream 11 rst %s want 7 (REFUSED_STREAM)" % (conn.stream(11)["rst"],))
            conn.send(data_frame(9, b"", end_stream=True))
            expect_response(conn, 9, 200, body1)
            if conn.goaway:
                raise Fail("goaway %s" % (conn.goaway,))
        finally:
            conn.s.close()
    finally:
        srv.stop()
        bad = srv.fault()
        if bad and sys.exc_info()[0] is None:
            raise Fail(bad)


def test_body_over_max(tls_bin, cert, key):
    srv = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key, "--max-body", "8"])
    try:
        conn = open_h2(
            srv.port,
            headers(1, req_block(3, b"/echo"), end_stream=False)
            + data_frame(1, b"0123456789abcdef", end_stream=True)
            + headers(3, req_block(2, b"/"), end_stream=True),
        )
        try:
            expect_response(conn, 1, 413, b"")
            expect_response(conn, 3, 200, b"hello\n")
            if conn.goaway:
                raise Fail("goaway %s" % (conn.goaway,))
        finally:
            conn.s.close()
    finally:
        srv.stop()
        bad = srv.fault()
        if bad and sys.exc_info()[0] is None:
            raise Fail(bad)


def test_max_concurrent(port, limit=DEFAULT_STREAMS):
    """limit streams in one burst are served; stream limit+1 is refused.

    The server also advertises SETTINGS_MAX_CONCURRENT_STREAMS = limit.
    """
    total = limit + 1
    parts = []
    for i in range(total):
        sid = 1 + 2 * i
        parts.append(headers(sid, req_block(2, b"/"), end_stream=True))
    conn = open_h2(port, b"".join(parts))
    try:
        def ready():
            rst = [sid for sid, st in conn.streams.items() if st["rst"] is not None]
            done = [sid for sid, st in conn.streams.items() if st["end"] and st["headers"]]
            return len(rst) + len(done) >= total

        if not conn.until(ready, 10):
            raise Fail("streams %d goaway %s" % (len(conn.streams), conn.goaway))
        advertised = conn.server_settings.get(3)
        if advertised != limit:
            raise Fail("advertised %s want %d" % (advertised, limit))
        refused = [sid for sid, st in conn.streams.items() if st["rst"] == 7]
        ok = [sid for sid, st in conn.streams.items() if status_of(st) == 200 and st["data"] == b"hello\n"]
        if refused != [2 * limit + 1]:
            raise Fail("refused %s ok %d goaway %s" % (refused, len(ok), conn.goaway))
        if len(ok) != limit:
            raise Fail("ok %d want %d" % (len(ok), limit))
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
        # The burst is answered, so every slot is free again.
        sid = 2 * limit + 3
        conn.send(headers(sid, req_block(2, b"/"), end_stream=True))
        expect_response(conn, sid, 200, b"hello\n")
        if conn.goaway:
            raise Fail("goaway after reuse %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_trailers_at_max_concurrent(tls_bin, cert, key):
    """At max_streams=1, trailers on the open stream succeed while a new stream is refused."""
    srv = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key, "--h2-max-streams", "1"])
    try:
        trailer = enc_inc_name(b"x-trail", b"yes")
        conn = open_h2(
            srv.port,
            headers(1, req_block(3, b"/echo"), end_stream=False)
            + headers(3, req_block(2, b"/"), end_stream=True)
            + data_frame(1, b"body-ok", end_stream=False)
            + headers(1, trailer, end_stream=True),
        )
        try:
            ok = conn.until(
                lambda: (conn.streams.get(3) or {}).get("rst") == 7
                and (conn.streams.get(1) or {}).get("end")
                and (conn.streams.get(1) or {}).get("headers"),
                5,
            )
            if not ok:
                raise Fail("streams %r goaway %s" % (conn.streams, conn.goaway))
            expect_response(conn, 1, 200, b"body-ok")
            if (conn.streams.get(3) or {}).get("rst") != 7:
                raise Fail("stream 3 rst %s" % ((conn.streams.get(3) or {}).get("rst"),))
            if conn.goaway:
                raise Fail("goaway %s" % (conn.goaway,))
            conn.send(headers(5, req_block(2, b"/"), end_stream=True))
            expect_response(conn, 5, 200, b"hello\n")
            if conn.goaway:
                raise Fail("goaway after reuse %s" % (conn.goaway,))
        finally:
            conn.s.close()
    finally:
        srv.stop()
        bad = srv.fault()
        if bad and sys.exc_info()[0] is None:
            raise Fail(bad)


def test_max_concurrent_flag(tls_bin, cert, key, limit, flag="--h2-max-streams", env=None):
    args = ["--tls-cert", cert, "--tls-key", key]
    if flag:
        args += [flag, str(limit)]
    srv = Srv(tls_bin, args, env)
    try:
        test_max_concurrent(srv.port, limit)
    finally:
        srv.stop()
        bad = srv.fault()
        if bad and sys.exc_info()[0] is None:
            raise Fail(bad)


def test_max_concurrent_bad_flag(tls_bin, cert, key, args):
    """A value outside 1..256, or junk, is a usage error before listen."""
    p = subprocess.run(
        [tls_bin, "--bind", HOST, "--port", "0", "--tls-cert", cert, "--tls-key", key] + args,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env(), timeout=10,
    )
    if p.returncode == 0 or p.stdout.startswith(b"listening"):
        raise Fail("%r accepted: exit %s" % (args, p.returncode))
    if b"h2-max-streams" not in p.stderr and b"H2_MAX_STREAMS" not in p.stderr:
        raise Fail("%r: no diagnostic: %r" % (args, p.stderr))


def test_max_concurrent_bad_env(tls_bin, cert, key, value):
    env = clean_env()
    env["MURO_HTTP_H2_MAX_STREAMS"] = value
    p = subprocess.run(
        [tls_bin, "--bind", HOST, "--port", "0", "--tls-cert", cert, "--tls-key", key],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=10,
    )
    if p.returncode == 0 or p.stdout.startswith(b"listening"):
        raise Fail("env %r accepted: exit %s" % (value, p.returncode))
    if b"H2_MAX_STREAMS" not in p.stderr:
        raise Fail("env %r: no diagnostic: %r" % (value, p.stderr))


def http11_get(sock):
    sock.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    buf = b""
    sock.settimeout(3)
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    if not buf.startswith(b"HTTP/1.1 200"):
        raise Fail("status line %r" % buf[:80])
    if b"hello\n" not in buf:
        raise Fail("body %r" % buf[:200])


def test_alpn_http11(port):
    sock = tls_sock(port, ("http/1.1",))
    try:
        if sock.selected_alpn_protocol() != "http/1.1":
            raise Fail("alpn %r" % sock.selected_alpn_protocol())
        http11_get(sock)
    finally:
        sock.close()


def test_alpn_none(port):
    sock = tls_sock(port, None)
    try:
        if sock.selected_alpn_protocol() not in (None, ""):
            raise Fail("alpn %r" % sock.selected_alpn_protocol())
        http11_get(sock)
    finally:
        sock.close()


def test_plain_preface(plain):
    srv = Srv(plain, [])
    try:
        raw = socket.create_connection((HOST, srv.port), timeout=3)
        try:
            raw.sendall(PREFACE)
            raw.settimeout(3)
            buf = b""
            while len(buf) < 9:
                chunk = raw.recv(256)
                if not chunk:
                    break
                buf += chunk
        finally:
            raw.close()
        if len(buf) < 9 or buf[3] != 4 or buf.startswith(b"HTTP/"):
            raise Fail("plain preface got %r" % buf[:80])
    finally:
        srv.stop()
        bad = srv.fault()
        if bad and sys.exc_info()[0] is None:
            raise Fail(bad)


def main():
    if len(sys.argv) < 2:
        print("usage: test_h2_tls.py TLS_BIN [PLAIN_BIN]", file=sys.stderr)
        return 2
    tls_bin = sys.argv[1]
    plain_bin = sys.argv[2] if len(sys.argv) > 2 else None
    tmp = tempfile.TemporaryDirectory()
    cert, key = make_certs(tmp.name)
    srv = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key])
    try:
        port = srv.port
        check("h2-get", lambda: test_get(port))
        check("h2-post", lambda: test_post(port))
        check("h2-head", lambda: test_head(port))
        check("h2-head-pull-repeat", lambda: test_head_pull_repeat(port))
        check("h2-head-buffered-slow-path", lambda: test_head_buffered_slow_path(port))
        check("h2-multiplex", lambda: test_multiplex(port))
        check("h2-hpack-dynamic", lambda: test_hpack_reuse(port))
        check("h2-flow-control", lambda: test_flow(port))
        check("h2-settings-ping", lambda: test_ping(port))
        check("h2-bad-preface", lambda: test_bad_preface(port))
        check("h2-first-frame-not-settings", lambda: test_first_frame_not_settings(port))
        check("h2-first-frame-settings-ack", lambda: test_first_frame_settings_ack(port))
        check("h2-data-stream0", lambda: test_data_stream0(port))
        check("h2-uppercase-then-good", lambda: test_upper_then_good(port))
        check("h2-missing-method-then-good", lambda: test_missing_method(port))
        check("h2-data-on-closed-then-good", lambda: test_data_closed(port))
        check("h2-continuation", lambda: test_continuation(port))
        check("h2-continuation-undefined-flags", lambda: test_continuation_undefined_flags(port))
        check("h2-discard-hpack", lambda: test_discard_hpack(port))
        check("h2-reclaim-last-sid", lambda: test_reclaim_last_sid(port))
        check("h2-trailers-end-stream", lambda: test_trailers_need_end_stream(port))
        check("h2-priority-even-sid", lambda: test_priority_even_sid(port))
        check("h2-headers-even-sid", lambda: test_headers_even_sid(port))
        check("h2-headers-even-after-odd", lambda: test_headers_even_after_odd(port))
        check("h2-header-block-cap", lambda: test_header_block_cap(port))
        check("h2-header-table-cap", lambda: test_header_table_cap(port))
        check("h2-recv-window-policy", lambda: test_recv_window_policy(tls_bin, cert, key))
        check("h2-body-over-max", lambda: test_body_over_max(tls_bin, cert, key))
        check("h2-max-concurrent", lambda: test_max_concurrent(port))
        check("h2-trailers-at-max-concurrent",
              lambda: test_trailers_at_max_concurrent(tls_bin, cert, key))
        for n in (1, 4, 32, 256):
            check("h2-max-concurrent-flag-%d" % n,
                  lambda n=n: test_max_concurrent_flag(tls_bin, cert, key, n))
        check("h2-max-concurrent-env",
              lambda: test_max_concurrent_flag(tls_bin, cert, key, 7, None, {"MURO_HTTP_H2_MAX_STREAMS": "7"}))
        for bad in ("0", "257", "-1", "abc", "", "1.5"):
            check("h2-max-concurrent-bad-flag-%r" % bad,
                  lambda bad=bad: test_max_concurrent_bad_flag(tls_bin, cert, key, ["--h2-max-streams", bad]))
        check("h2-max-concurrent-missing-value",
              lambda: test_max_concurrent_bad_flag(tls_bin, cert, key, ["--h2-max-streams"]))
        for bad in ("0", "257", "abc"):
            check("h2-max-concurrent-bad-env-%s" % bad,
                  lambda bad=bad: test_max_concurrent_bad_env(tls_bin, cert, key, bad))
        check("alpn-http/1.1", lambda: test_alpn_http11(port))
        check("alpn-none", lambda: test_alpn_none(port))
        if plain_bin:
            check("plain-preface-is-h2c", lambda: test_plain_preface(plain_bin))
    finally:
        srv.stop()
        err = srv.fault()
        if err.strip():
            print(err, file=sys.stderr)
            results.append(("server-exit", False))
        tmp.cleanup()
    failed = [name for name, ok in results if not ok]
    print("%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
