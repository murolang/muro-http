#!/usr/bin/env python3
"""CVE audit and production-server quirks regression suite.

usage: test_security_audit.py PLAIN_BIN [TLS_BIN]

Reproduces HTTP/1.1 smuggling/parser CVEs, HTTP/2 protocol-legal DoS
CVEs, transport/host Slowloris/slow-read/half-open boundaries, and
real-world production-server quirks (Kestrel, nginx, Envoy, hyper,
Go net/http) against live muro-http servers on 127.0.0.1.
"""

import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

HOST = "127.0.0.1"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

results = []


class Fail(Exception):
    pass


def check(name, fn):
    try:
        fn()
    except Exception as e:
        results.append((name, False))
        print("FAIL %s: %s: %s" % (name, type(e).__name__, e), flush=True)
        return
    results.append((name, True))
    print("PASS %s" % name, flush=True)


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("MURO_")}
    env.update(extra or {})
    return env


class Srv:
    def __init__(self, binary, args=None, env=None):
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", "300"] + list(args or []),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(env),
        )
        line = self.proc.stdout.readline().decode("ascii", "replace").strip()
        if not line.startswith("listening "):
            self.stop()
            raise Fail("banner %r: %r" % (line, self.proc.stderr.read()))
        self.port = int(line.split()[-1])

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(15)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        return self.proc.returncode

    def stop_rusage(self):
        if self.proc.poll() is None:
            self.proc.send_signal(15)
        _pid, status, ru = os.wait4(self.proc.pid, 0)
        rc = os.waitstatus_to_exitcode(status)
        self.proc.returncode = rc
        return rc, ru


def make_cert(d):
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
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def raw_connect(port, timeout=3.0):
    s = socket.create_connection((HOST, port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.settimeout(timeout)
    return s


def read_h1_resp(s, buf=b""):
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            raise Fail("eof before headers (got %r)" % buf[:80])
        buf += chunk
    head, buf = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ", 2)
    status = int(parts[1])
    hdrs = {}
    for ln in lines[1:]:
        k, v = ln.split(b":", 1)
        hdrs[k.strip().lower().decode("latin1")] = v.strip().decode("latin1")
    if status == 100 or status == 204:
        return status, hdrs, b"", buf
    if "content-length" in hdrs:
        n = int(hdrs["content-length"])
        while len(buf) < n:
            chunk = s.recv(65536)
            if not chunk:
                raise Fail("short body (%d/%d)" % (len(buf), n))
            buf += chunk
        return status, hdrs, buf[:n], buf[n:]
    if hdrs.get("transfer-encoding", "").lower() == "chunked":
        body = bytearray()
        while True:
            while b"\r\n" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    raise Fail("eof in chunked")
                buf += chunk
            line, buf = buf.split(b"\r\n", 1)
            size = int(line.split(b";", 1)[0], 16)
            while len(buf) < size + 2:
                chunk = s.recv(65536)
                if not chunk:
                    raise Fail("eof in chunk payload")
                buf += chunk
            body += buf[:size]
            buf = buf[size + 2:]
            if size == 0:
                return status, hdrs, bytes(body), buf
    raise Fail("no framing header in response %r" % hdrs)


def expect_h1_reject(port, payload, want_status=400, label=""):
    s = raw_connect(port)
    try:
        s.sendall(payload)
        st, hdrs, _body, rest = read_h1_resp(s)
        if st != want_status:
            raise Fail("%s: status %d, want %d" % (label, st, want_status))
        if hdrs.get("connection", "").lower() != "close":
            raise Fail("%s: expected Connection: close, got %r" % (label, hdrs.get("connection")))
        if rest:
            raise Fail("%s: extra response bytes %r" % (label, rest[:60]))
        try:
            tail = s.recv(4096)
        except ConnectionResetError:
            tail = b""
        if tail:
            raise Fail("%s: server sent bytes after close: %r" % (label, tail[:60]))
    finally:
        s.close()


def expect_h1_ok(port, payload, want_body=None, label=""):
    s = raw_connect(port)
    try:
        s.sendall(payload)
        st, hdrs, body, rest = read_h1_resp(s)
        if st != 200:
            raise Fail("%s: status %d, want 200 (body=%r)" % (label, st, body[:60]))
        if want_body is not None and body != want_body:
            raise Fail("%s: body %r, want %r" % (label, body[:60], want_body[:60]))
        return hdrs, body, rest
    finally:
        s.close()


# ---- HTTP/2 framing & HPACK helpers ----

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


def enc_lit_name(name, value, incremental=False):
    tag = 0x40 if incremental else 0x00
    return bytes([tag]) + enc_raw(name) + enc_raw(value)


def enc_lit_idx(idx, value, incremental=False):
    if incremental:
        return enc_int(idx, 6, 0x40) + enc_raw(value)
    return enc_int(idx, 4, 0x00) + enc_raw(value)


def h2_frame(ty, flags, sid, payload=b""):
    return (
        len(payload).to_bytes(3, "big")
        + bytes([ty, flags])
        + (sid & 0x7FFFFFFF).to_bytes(4, "big")
        + payload
    )


def h2_settings(pairs=(), ack=False):
    payload = b"".join(i.to_bytes(2, "big") + v.to_bytes(4, "big") for i, v in pairs)
    return h2_frame(4, 1 if ack else 0, 0, payload)


def h2_headers(sid, block, end_stream=False, end_headers=True, flags_extra=0):
    flags = (4 if end_headers else 0) | (1 if end_stream else 0) | flags_extra
    return h2_frame(1, flags, sid, block)


def h2_continuation(sid, block, end_headers=True):
    return h2_frame(9, 4 if end_headers else 0, sid, block)


def h2_data(sid, payload, end_stream=False, flags_extra=0):
    return h2_frame(0, (1 if end_stream else 0) | flags_extra, sid, payload)


def h2_rst(sid, code=8):
    return h2_frame(3, 0, sid, code.to_bytes(4, "big"))


def h2_ping(data=b"01234567", ack=False):
    return h2_frame(6, 1 if ack else 0, 0, data)


def h2_priority(sid, dep=0, weight=16):
    return h2_frame(2, 0, sid, (dep & 0x7FFFFFFF).to_bytes(4, "big") + bytes([weight]))


def h2_wu(sid, incr):
    return h2_frame(8, 0, sid, (incr & 0x7FFFFFFF).to_bytes(4, "big"))


GET_H2 = bytes([0x82, 0x86, 0x84])  # :method GET, :scheme http, :path /
POST_H2 = bytes([0x83, 0x86]) + enc_lit_idx(4, b"/echo")  # :method POST, :scheme http, :path /echo


class H2Reader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def pop_frame(self):
        if len(self.buf) < 9:
            return None
        length = int.from_bytes(self.buf[0:3], "big")
        if len(self.buf) < 9 + length:
            return None
        ty = self.buf[3]
        flags = self.buf[4]
        sid = int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF
        payload = bytes(self.buf[9 : 9 + length])
        del self.buf[: 9 + length]
        return ty, flags, sid, payload

    def next_frame(self, timeout=3.0):
        self.sock.settimeout(timeout)
        while len(self.buf) < 9:
            try:
                chunk = self.sock.recv(65536)
            except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                return None
            if not chunk:
                return None
            self.buf += chunk
        length = int.from_bytes(self.buf[0:3], "big")
        ty = self.buf[3]
        flags = self.buf[4]
        sid = int.from_bytes(self.buf[5:9], "big") & 0x7FFFFFFF
        while len(self.buf) < 9 + length:
            try:
                chunk = self.sock.recv(65536)
            except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                return None
            if not chunk:
                return None
            self.buf += chunk
        payload = bytes(self.buf[9 : 9 + length])
        del self.buf[: 9 + length]
        return ty, flags, sid, payload


def h2_open_h2c(port, timeout=3.0, rcvbuf=None, init_window=None):
    if rcvbuf is not None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        s.settimeout(timeout)
        s.connect((HOST, port))
    else:
        s = raw_connect(port, timeout=timeout)
    pairs = [(4, init_window)] if init_window is not None else ()
    init_flight = PREFACE + h2_settings(pairs)
    if init_window is not None and init_window > 65535:
        init_flight += h2_wu(0, init_window - 65535)
    s.sendall(init_flight)
    r = H2Reader(s)
    saw_srv_settings = False
    saw_ack = False
    deadline = time.monotonic() + timeout
    while not (saw_srv_settings and saw_ack):
        if time.monotonic() > deadline:
            s.close()
            raise Fail("h2c handshake timeout")
        f = r.next_frame(timeout=max(0.2, deadline - time.monotonic()))
        if f is None:
            s.close()
            raise Fail("h2c handshake eof")
        ty, flags, sid, _ = f
        if ty == 4 and sid == 0 and not (flags & 1):
            saw_srv_settings = True
            s.sendall(h2_settings(ack=True))
        elif ty == 4 and sid == 0 and (flags & 1):
            saw_ack = True
    return s, r


def wait_goaway(r, want_code, label, timeout=4.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        f = r.next_frame(timeout=max(0.2, deadline - time.monotonic()))
        if f is None:
            raise Fail("%s: eof before GOAWAY(%d)" % (label, want_code))
        ty, _flags, sid, payload = f
        if ty == 7 and sid == 0 and len(payload) >= 8:
            code = int.from_bytes(payload[4:8], "big")
            if code != want_code:
                raise Fail("%s: GOAWAY code %d, want %d" % (label, code, want_code))
            return
    raise Fail("%s: timeout waiting for GOAWAY(%d)" % (label, want_code))


def wait_rst(r, want_sid, want_code, label, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        f = r.next_frame(timeout=max(0.2, deadline - time.monotonic()))
        if f is None:
            raise Fail("%s: eof before RST_STREAM" % label)
        ty, _flags, sid, payload = f
        if ty == 3 and sid == want_sid and len(payload) == 4:
            code = int.from_bytes(payload, "big")
            if code != want_code:
                raise Fail("%s: RST_STREAM code %d, want %d" % (label, code, want_code))
            return
        if ty == 7:
            code = int.from_bytes(payload[4:8], "big") if len(payload) >= 8 else -1
            raise Fail("%s: got GOAWAY(%d) instead of RST_STREAM" % (label, code))
    raise Fail("%s: timeout waiting for RST_STREAM" % label)


def wait_stream_headers(r, want_sid, label, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        f = r.next_frame(timeout=max(0.2, deadline - time.monotonic()))
        if f is None:
            raise Fail("%s: eof before HEADERS on stream %d" % (label, want_sid))
        ty, flags, sid, payload = f
        if ty == 1 and sid == want_sid:
            return flags, payload
        if ty == 3 and sid == want_sid:
            code = int.from_bytes(payload, "big") if len(payload) == 4 else -1
            raise Fail("%s: unexpected RST_STREAM(%d)" % (label, code))
        if ty == 7:
            code = int.from_bytes(payload[4:8], "big") if len(payload) >= 8 else -1
            raise Fail("%s: unexpected GOAWAY(%d)" % (label, code))
    raise Fail("%s: timeout waiting for HEADERS" % label)


def send_ignoring_broken_pipe(s, data):
    try:
        s.sendall(data)
    except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
        pass


# =========================================================================
# Part 1A: HTTP/1.1 Smuggling and Parser CVEs
# =========================================================================

def run_h1_cves(port):
    def cl_te():
        req = (
            b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"
        )
        expect_h1_reject(port, req, 400, "cl-te")

    def te_cl():
        req = (
            b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Length: 4\r\n\r\n0\r\n\r\n"
            b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"
        )
        expect_h1_reject(port, req, 400, "te-cl")

    def te_te_obfuscation():
        rejects = [
            ("dup-te", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
            ("double-chunked", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n", 400),
            ("chunked-not-final", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n", 400),
            ("gzip-chunked", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501),
            ("te-param", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked; q=1\r\n\r\n0\r\n\r\n", 400),
            ("te-vtab", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\x0b\r\n\r\n0\r\n\r\n", 400),
            ("te-unknown", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n", 501),
            ("te-http10", b"POST /echo HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        ]
        for lbl, payload, status in rejects:
            expect_h1_reject(port, payload, status, lbl)
        # Valid RFC 9110 OWS and mixed casing on chunked must decode cleanly (no desync).
        for lbl, hdr in [
            ("te-tab-ows", b"Transfer-Encoding: \tchunked\t"),
            ("te-sp-ows", b"Transfer-Encoding:   chunked  "),
            ("te-mixed-case", b"Transfer-Encoding: ChUnKeD"),
        ]:
            req = b"POST /echo HTTP/1.1\r\nHost: t\r\n" + hdr + b"\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            expect_h1_ok(port, req, b"hello", lbl)

    def dup_cl():
        cases = [
            ("dup-same", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"),
            ("dup-diff", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"),
            ("comma-same", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5, 5\r\n\r\nhello"),
            ("comma-diff", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5, 6\r\n\r\nhello!"),
            ("plus-sign", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: +5\r\n\r\nhello"),
            ("minus-sign", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: -5\r\n\r\n"),
            ("empty-cl", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: \r\n\r\n"),
            ("overflow-cl", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 99999999999999999999\r\n\r\n"),
            ("too-many-digits", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: " + b"0" * 32 + b"5\r\n\r\nhello"),
        ]
        for lbl, payload in cases:
            expect_h1_reject(port, payload, 400, lbl)

    def bare_cr_lf():
        cases = [
            ("bare-lf-req", b"GET / HTTP/1.1\nHost: t\n\n"),
            ("bare-lf-hdr", b"GET / HTTP/1.1\r\nHost: t\n\r\n"),
            ("bare-cr-req", b"GET / HTTP/1.1\rHost: t\r\n\r\n"),
            ("bare-cr-val", b"GET / HTTP/1.1\r\nHost: t\r\nX-A: a\rb\r\n\r\n"),
            ("double-cr", b"GET / HTTP/1.1\r\nHost: t\r\r\n\r\n"),
            ("bare-lf-chunk", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n"),
            ("bare-cr-chunk", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\rhello\r\n0\r\n\r\n"),
        ]
        for lbl, payload in cases:
            expect_h1_reject(port, payload, 400, lbl)

    def obs_fold():
        cases = [
            ("fold-sp", b"GET / HTTP/1.1\r\nHost: t\r\nX-A: 1\r\n cont\r\n\r\n"),
            ("fold-tab", b"GET / HTTP/1.1\r\nHost: t\r\nX-A: 1\r\n\tcont\r\n\r\n"),
            ("fold-colon", b"GET / HTTP/1.1\r\nHost: t\r\nX-A: 1\r\n Host: evil\r\n\r\n"),
        ]
        for lbl, payload in cases:
            expect_h1_reject(port, payload, 400, lbl)

    def ws_before_colon():
        cases = [
            ("sp-host", b"GET / HTTP/1.1\r\nHost : t\r\n\r\n"),
            ("sp-cl", b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length : 5\r\n\r\nhello"),
            ("tab-te", b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding\t: chunked\r\n\r\n0\r\n\r\n"),
            ("sp-hdr", b"GET / HTTP/1.1\r\nHost: t\r\nX-Test : v\r\n\r\n"),
        ]
        for lbl, payload in cases:
            expect_h1_reject(port, payload, 400, lbl)

    def nul_and_ctl():
        cases = [
            ("nul-target", b"GET /\x00 HTTP/1.1\r\nHost: t\r\n\r\n"),
            ("ctl-target", b"GET /\x01 HTTP/1.1\r\nHost: t\r\n\r\n"),
            ("del-target", b"GET /\x7f HTTP/1.1\r\nHost: t\r\n\r\n"),
            ("high-target", b"GET /\x80 HTTP/1.1\r\nHost: t\r\n\r\n"),
            ("nul-name", b"GET / HTTP/1.1\r\nHost: t\r\nX\x00A: 1\r\n\r\n"),
            ("ctl-name", b"GET / HTTP/1.1\r\nHost: t\r\nX\x07A: 1\r\n\r\n"),
            ("nul-val", b"GET / HTTP/1.1\r\nHost: t\r\nX-A: a\x00b\r\n\r\n"),
            ("ctl-val", b"GET / HTTP/1.1\r\nHost: t\r\nX-A: a\x07b\r\n\r\n"),
            ("del-val", b"GET / HTTP/1.1\r\nHost: t\r\nX-A: a\x7fb\r\n\r\n"),
        ]
        for lbl, payload in cases:
            expect_h1_reject(port, payload, 400, lbl)

    def chunk_size_and_ext():
        hdr = b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
        bad = [
            ("overflow", b"ffffffffffffffff0\r\n0\r\n\r\n"),
            ("plus", b"+5\r\nhello\r\n0\r\n\r\n"),
            ("minus", b"-5\r\n0\r\n\r\n"),
            ("0x-prefix", b"0x5\r\nhello\r\n0\r\n\r\n"),
            ("leading-sp", b" 5\r\nhello\r\n0\r\n\r\n"),
            ("empty-ext", b"5;\r\nhello\r\n0\r\n\r\n"),
            ("empty-ext-val", b"5;a=\r\nhello\r\n0\r\n\r\n"),
            ("bad-ext-name", b"5;a[b=1\r\nhello\r\n0\r\n\r\n"),
            ("unterm-qstr", b'5;a="hello\r\nhello\r\n0\r\n\r\n'),
            ("ctl-in-ext", b"5;a=b\x00\r\nhello\r\n0\r\n\r\n"),
            ("bare-lf-ext", b"5;a=b\nhello\r\n0\r\n\r\n"),
            # Bounded chunk line (>4096 bytes) on buffered chunked request
            ("long-zeros-buf", b"0" * 4100 + b"5\r\nhello\r\n0\r\n\r\n"),
            ("long-ext-buf", b"5;x=" + b"a" * 4100 + b"\r\nhello\r\n0\r\n\r\n"),
        ]
        for lbl, body in bad:
            expect_h1_reject(port, hdr + body, 400, lbl)
        # Valid small leading zeros and valid RFC 9112 §7.1.1 chunk extension accepted.
        expect_h1_ok(port, hdr + b"000005;ext=1;q=\"ok\"\r\nhello\r\n0\r\n\r\n", b"hello", "valid-ext")
        # Streamed chunked request past bodyLimit (16384): split sends so the first
        # read leaves the chunked body incomplete with tail > 16384 (streamTake == 1),
        # genuinely routing the second chunk line through read_chunk -> feed_ck.
        first_chunk = b"4100\r\n" + b"a" * 0x4100 + b"\r\n"
        for lbl, bad_second in [
            ("streamed-long-zeros", b"0" * 4200 + b"\r\n\r\n"),
            ("streamed-long-ext", b"5;x=" + b"a" * 4200 + b"\r\nhello\r\n0\r\n\r\n"),
        ]:
            s = raw_connect(port)
            try:
                s.sendall(hdr + first_chunk)
                time.sleep(0.05)
                send_ignoring_broken_pipe(s, bad_second)
                st, hdrs, _b, _r = read_h1_resp(s)
                if st != 400 or hdrs.get("connection", "").lower() != "close":
                    raise Fail("%s: status %d hdrs %r, want 400 close" % (lbl, st, hdrs))
            finally:
                s.close()

    def malformed_trailers():
        hdr = b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n"
        bad = [
            ("no-colon", b"BadTrailer\r\n\r\n"),
            ("bad-name", b"X(A): 1\r\n\r\n"),
            ("bare-lf", b"X-A: 1\n\r\n"),
            ("ctl-val", b"X-A: \x00\r\n\r\n"),
            ("obs-fold", b"X-A: 1\r\n cont\r\n\r\n"),
        ]
        for lbl, tr in bad:
            expect_h1_reject(port, hdr + tr, 400, lbl)
        # Framing headers in trailers are syntactically valid and safely discarded (never smuggled).
        tr_smuggle = (
            hdr
            + b"Content-Length: 99\r\nTransfer-Encoding: chunked\r\nHost: evil\r\n\r\n"
            + b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
        )
        s = raw_connect(port)
        try:
            s.sendall(tr_smuggle)
            st1, _h1, b1, rest = read_h1_resp(s)
            st2, _h2, b2, _r2 = read_h1_resp(s, rest)
            if st1 != 200 or b1 != b"hello" or st2 != 200 or b2 != b"hello\n":
                raise Fail("trailer framing desync: %d/%r %d/%r" % (st1, b1, st2, b2))
        finally:
            s.close()
        # Streamed oversized trailers (>16384 bytes) via split send (streamTake == 1 -> read_chunk).
        big_first = (
            b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n4100\r\n"
            + b"a" * 0x4100
            + b"\r\n"
        )
        big_tr = b"0\r\n" + (b"X-T: " + b"t" * 100 + b"\r\n") * 200 + b"\r\n"
        s = raw_connect(port)
        try:
            s.sendall(big_first)
            time.sleep(0.05)
            send_ignoring_broken_pipe(s, big_tr)
            st, hdrs, _b, _r = read_h1_resp(s)
            if st != 400 or hdrs.get("connection", "").lower() != "close":
                raise Fail("streamed-oversize-trailers: status %d hdrs %r, want 400 close" % (st, hdrs))
        finally:
            s.close()

    def authority_mismatch():
        # RFC 9112 §3.2.2: valid absolute-form with Host present (even mismatched) is accepted
        # and URI authority takes precedence over Host.
        expect_h1_ok(port, b"GET http://real.example/ HTTP/1.1\r\nHost: other.example\r\n\r\n", b"hello\n", "abs-mismatch-handled")
        bad = [
            ("abs-no-host", b"GET http://real.example/ HTTP/1.1\r\n\r\n"),
            ("abs-userinfo", b"GET http://user@real.example/ HTTP/1.1\r\nHost: real.example\r\n\r\n"),
            ("abs-empty-auth", b"GET http:/// HTTP/1.1\r\nHost: real.example\r\n\r\n"),
            ("abs-frag", b"GET http://real.example/#frag HTTP/1.1\r\nHost: real.example\r\n\r\n"),
            ("abs-bad-port", b"GET http://real.example:99999/ HTTP/1.1\r\nHost: real.example\r\n\r\n"),
            ("abs-opaque", b"GET http:foo HTTP/1.1\r\nHost: real.example\r\n\r\n"),
            ("connect-abs", b"CONNECT http://real.example:443 HTTP/1.1\r\nHost: real.example:443\r\n\r\n"),
            ("connect-bad-host-port", b"CONNECT real.example:abc HTTP/1.1\r\nHost: real.example:abc\r\n\r\n"),
        ]
        for lbl, req in bad:
            expect_h1_reject(port, req, 400, lbl)
        # CONNECT is an unimplemented method (methodCode == 1 -> 501 close before handler).
        expect_h1_reject(port, b"CONNECT real.example:443 HTTP/1.1\r\nHost: real.example:443\r\n\r\n", 501, "connect-501")

    def header_exhaustion():
        expect_h1_reject(port, b"GET /" + b"a" * 17000 + b" HTTP/1.1\r\nHost: t\r\n\r\n", 414, "long-target")
        expect_h1_reject(port, b"M" * 17000 + b" / HTTP/1.1\r\nHost: t\r\n\r\n", 501, "long-method")
        expect_h1_reject(port, b"GET / HTTP/1.1\r\nHost: t\r\nX-Big: " + b"v" * 17000 + b"\r\n\r\n", 431, "long-single-hdr")
        many = b"GET / HTTP/1.1\r\nHost: t\r\n" + b"X-A: 1\r\n" * 2200 + b"\r\n"
        expect_h1_reject(port, many, 431, "many-headers")

    def trailing_garbage_and_pipeline():
        # Bad request followed by pipelined valid request: only 400 close, second never served.
        expect_h1_reject(
            port,
            b"BAD REQUEST\r\nHost: t\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n",
            400,
            "pipeline-after-bad",
        )
        # Valid POST followed by trailing garbage: first gets 200, garbage gets 400 close.
        s = raw_connect(port)
        try:
            s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\nhelloGARBAGE\r\n\r\n")
            st1, _h1, b1, rest = read_h1_resp(s)
            if st1 != 200 or b1 != b"hello":
                raise Fail("first resp %d %r" % (st1, b1))
            st2, h2, _b2, rest2 = read_h1_resp(s, rest)
            if st2 != 400 or h2.get("connection", "").lower() != "close" or rest2:
                raise Fail("garbage resp %d %r %r" % (st2, h2, rest2))
        finally:
            s.close()

    check("cve-h1-cl-te", cl_te)
    check("cve-h1-te-cl", te_cl)
    check("cve-h1-te-te-obfuscation", te_te_obfuscation)
    check("cve-h1-duplicate-content-length", dup_cl)
    check("cve-h1-bare-cr-lf", bare_cr_lf)
    check("cve-h1-obs-fold", obs_fold)
    check("cve-h1-ws-before-colon", ws_before_colon)
    check("cve-h1-nul-and-ctl", nul_and_ctl)
    check("cve-h1-chunk-size-and-ext", chunk_size_and_ext)
    check("cve-h1-malformed-trailers", malformed_trailers)
    check("cve-h1-authority-mismatch", authority_mismatch)
    check("cve-h1-header-exhaustion", header_exhaustion)
    check("cve-h1-trailing-garbage-and-pipeline-error", trailing_garbage_and_pipeline)


# =========================================================================
# Part 1B: HTTP/2 Protocol-Legal DoS and Resource-Exhaustion CVEs
# =========================================================================

def run_h2_cves(port):
    def rapid_reset():
        s, r = h2_open_h2c(port)
        try:
            burst = bytearray()
            for i in range(205):
                sid = 2 * i + 1
                burst += h2_headers(sid, POST_H2, end_stream=False, end_headers=True)
                burst += h2_rst(sid, 8)
            send_ignoring_broken_pipe(s, bytes(burst))
            wait_goaway(r, 11, "rapid-reset")
        finally:
            s.close()

    def continuation_flood():
        s, r = h2_open_h2c(port)
        try:
            burst = bytearray(h2_headers(1, GET_H2, end_stream=True, end_headers=False))
            for _ in range(35):
                burst += h2_continuation(1, b"", end_headers=False)
            send_ignoring_broken_pipe(s, bytes(burst))
            wait_goaway(r, 11, "continuation-flood")
        finally:
            s.close()

    def madeyoureset():
        s, r = h2_open_h2c(port)
        try:
            burst = bytearray()
            for i in range(105):
                sid = 2 * i + 1
                burst += h2_headers(sid, POST_H2, end_stream=False, end_headers=True)
                burst += h2_wu(sid, 0)  # stream PROTOCOL_ERROR -> server RST_STREAM
            send_ignoring_broken_pipe(s, bytes(burst))
            wait_goaway(r, 11, "madeyoureset")
        finally:
            s.close()

    def ping_flood():
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_ping() * 70)
            wait_goaway(r, 11, "ping-flood")
        finally:
            s.close()

    def settings_flood():
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_settings() * 70)
            wait_goaway(r, 11, "settings-flood")
        finally:
            s.close()
        # Single SETTINGS frame with 65 parameters (> 64 cap).
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_settings([(3, 100)] * 65))
            wait_goaway(r, 11, "settings-params-flood")
        finally:
            s.close()

    def reset_flood():
        # RST_STREAM on idle stream is immediate GOAWAY PROTOCOL_ERROR (1).
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_rst(1, 8))
            wait_goaway(r, 1, "reset-idle")
        finally:
            s.close()
        # Repeated RST_STREAM on already-closed stream hits peer-reset flood bound (11).
        s, r = h2_open_h2c(port)
        try:
            burst = bytearray(h2_headers(1, POST_H2, end_stream=False, end_headers=True))
            burst += h2_rst(1, 8) * 205
            send_ignoring_broken_pipe(s, bytes(burst))
            wait_goaway(r, 11, "reset-closed-flood")
        finally:
            s.close()

    def empty_frames_flood():
        # 33 consecutive empty DATA frames without END_STREAM.
        s, r = h2_open_h2c(port)
        try:
            burst = bytearray(h2_headers(1, POST_H2, end_stream=False, end_headers=True))
            burst += h2_data(1, b"", end_stream=False) * 35
            send_ignoring_broken_pipe(s, bytes(burst))
            wait_goaway(r, 11, "empty-data-flood")
        finally:
            s.close()
        # 33 unknown frame types (ignored per RFC 9113 §4.1).
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_frame(0xFE, 0, 0, b"") * 35)
            wait_goaway(r, 11, "unknown-frame-flood")
        finally:
            s.close()

    def data_dribble_and_zero_wu():
        # Zero-increment WINDOW_UPDATE on stream 0 -> GOAWAY PROTOCOL_ERROR (1).
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_wu(0, 0))
            wait_goaway(r, 1, "zero-wu-conn")
        finally:
            s.close()
        # Zero-increment WINDOW_UPDATE on open stream -> RST_STREAM PROTOCOL_ERROR (1).
        s, r = h2_open_h2c(port)
        try:
            s.sendall(h2_headers(1, POST_H2, end_stream=False) + h2_wu(1, 0))
            wait_rst(r, 1, 1, "zero-wu-stream")
        finally:
            s.close()
        # 260 tiny WINDOW_UPDATE(1) frames -> GOAWAY ENHANCE_YOUR_CALM (11).
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_wu(0, 1) * 260)
            wait_goaway(r, 11, "small-wu-flood")
        finally:
            s.close()

    def hpack_bomb_and_churn():
        # HPACK bomb on kept stream: insert 4064-byte entry ("k" + 4031 'a's) and reference 17x.
        bomb = GET_H2 + enc_lit_name(b"k", b"a" * 4031, incremental=True) + bytes([0xBE]) * 17
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_headers(1, bomb, end_stream=True))
            wait_goaway(r, 11, "hpack-bomb-kept")
        finally:
            s.close()
        # HPACK bomb on discarded stream (self-dependency stream error -> keep == 0).
        prio_self = (1).to_bytes(4, "big") + bytes([16])
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_headers(1, prio_self + bomb, end_stream=True, flags_extra=0x20))
            wait_goaway(r, 11, "hpack-bomb-discarded")
        finally:
            s.close()
        # Dynamic table size update churn (9 updates at start of block).
        churn = bytes([0x20, 0x21] * 4 + [0x20]) + GET_H2
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_headers(1, churn, end_stream=True))
            wait_goaway(r, 11, "hpack-table-churn")
        finally:
            s.close()
        # Dynamic table size update exceeding 4096 -> GOAWAY COMPRESSION_ERROR (9).
        over_upd = bytes([0x3F, 0xE2, 0x1F]) + GET_H2
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_headers(1, over_upd, end_stream=True))
            wait_goaway(r, 9, "hpack-size-over-4096")
        finally:
            s.close()

    def priority_abuse():
        # Self-dependency PRIORITY -> RST_STREAM PROTOCOL_ERROR (1).
        s, r = h2_open_h2c(port)
        try:
            s.sendall(h2_priority(1, dep=1))
            wait_rst(r, 1, 1, "priority-self-dep")
        finally:
            s.close()
        # 130 PRIORITY frames -> GOAWAY ENHANCE_YOUR_CALM (11).
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_priority(1, dep=0) * 130)
            wait_goaway(r, 11, "priority-flood")
        finally:
            s.close()

    def zero_byte_header_and_oversize_list():
        # Zero-byte header name -> RST_STREAM PROTOCOL_ERROR (1).
        s, r = h2_open_h2c(port)
        try:
            blk = GET_H2 + enc_lit_name(b"", b"val")
            s.sendall(h2_headers(1, blk, end_stream=True))
            wait_rst(r, 1, 1, "zero-byte-hdr-name")
        finally:
            s.close()
        # >128 header fields -> GOAWAY ENHANCE_YOUR_CALM (11).
        s, r = h2_open_h2c(port)
        try:
            blk = GET_H2 + bytes([0x82]) * 126
            send_ignoring_broken_pipe(s, h2_headers(1, blk, end_stream=True))
            wait_goaway(r, 11, "over-128-fields")
        finally:
            s.close()

    def control_frame_aggregate():
        # Unsolicited PING ACK flood hits aggregate defaultMaxControlFrames (512).
        s, r = h2_open_h2c(port)
        try:
            send_ignoring_broken_pipe(s, h2_ping(ack=True) * 520)
            wait_goaway(r, 11, "ping-ack-aggregate")
        finally:
            s.close()
        # Mixed control frames all below individual caps still hit aggregate 512.
        s, r = h2_open_h2c(port)
        try:
            burst = bytearray()
            burst += h2_settings() * 55
            burst += h2_ping() * 55
            burst += h2_priority(1, dep=0) * 120
            burst += h2_wu(0, 1) * 200
            for i in range(90):
                sid = 2 * i + 1
                burst += h2_headers(sid, POST_H2, end_stream=False) + h2_rst(sid, 8)
            send_ignoring_broken_pipe(s, bytes(burst))
            wait_goaway(r, 11, "mixed-control-aggregate")
        finally:
            s.close()

    check("cve-h2-rapid-reset", rapid_reset)
    check("cve-h2-continuation-flood", continuation_flood)
    check("cve-h2-madeyoureset", madeyoureset)
    check("cve-h2-ping-flood", ping_flood)
    check("cve-h2-settings-flood", settings_flood)
    check("cve-h2-reset-flood", reset_flood)
    check("cve-h2-empty-frames-flood", empty_frames_flood)
    check("cve-h2-data-dribble-and-zero-wu", data_dribble_and_zero_wu)
    check("cve-h2-hpack-bomb-and-churn", hpack_bomb_and_churn)
    check("cve-h2-priority-abuse", priority_abuse)
    check("cve-h2-zero-byte-header-and-oversize-list", zero_byte_header_and_oversize_list)
    check("cve-h2-control-frame-aggregate", control_frame_aggregate)


# =========================================================================
# Part 1C: Transport and Host Boundary Checks
# =========================================================================

def run_transport_checks(plain_bin):
    srv = Srv(plain_bin, ["--idle-ms", "400", "--max-connections", "16", "--max-body", "1048576"])
    port = srv.port
    try:
        def slowloris_h1():
            s = raw_connect(port, timeout=3.0)
            try:
                t0 = time.monotonic()
                s.sendall(b"GET / HTTP/1.1\r\n")
                closed = False
                for i in range(12):
                    time.sleep(0.1)
                    try:
                        s.sendall(b"X-%d: a\r\n" % i)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        closed = True
                        break
                    s.setblocking(False)
                    try:
                        data = s.recv(1024)
                        if data == b"":
                            closed = True
                            break
                    except BlockingIOError:
                        pass
                    except ConnectionResetError:
                        closed = True
                        break
                    finally:
                        s.settimeout(3.0)
                elapsed = time.monotonic() - t0
                if not closed:
                    raise Fail("slowloris h1 stayed open %.2fs" % elapsed)
                if elapsed > 2.0:
                    raise Fail("slowloris h1 took %.2fs" % elapsed)
            finally:
                s.close()

        def slowloris_probe():
            s = raw_connect(port, timeout=3.0)
            try:
                t0 = time.monotonic()
                closed = False
                for b in PREFACE[:15]:
                    try:
                        s.sendall(bytes([b]))
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        closed = True
                        break
                    time.sleep(0.1)
                    s.setblocking(False)
                    try:
                        data = s.recv(1024)
                        if data == b"":
                            closed = True
                            break
                    except BlockingIOError:
                        pass
                    except ConnectionResetError:
                        closed = True
                        break
                    finally:
                        s.settimeout(3.0)
                if not closed:
                    raise Fail("slowloris probe stayed open")
                if time.monotonic() - t0 > 2.0:
                    raise Fail("slowloris probe took too long")
            finally:
                s.close()

        def slowloris_h2():
            # Trickle up to 25 empty CONTINUATION frames at 0.1 s intervals (2.5 s total,
            # well under the 32-frame count cap) against --idle-ms 400. Server must
            # emit GOAWAY or close DURING the trickle (<= 2.0 s), without letting
            # incomplete frames extend idle past hdr_deadline.
            s, r = h2_open_h2c(port, timeout=3.0)
            try:
                t0 = time.monotonic()
                s.sendall(h2_headers(1, GET_H2, end_stream=True, end_headers=False))
                got_goaway = False
                for _ in range(25):
                    time.sleep(0.1)
                    try:
                        s.sendall(h2_continuation(1, b"", end_headers=False))
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        got_goaway = True
                        break
                    s.setblocking(False)
                    try:
                        while True:
                            chunk = s.recv(4096)
                            if chunk == b"":
                                got_goaway = True
                                break
                            r.buf += chunk
                    except BlockingIOError:
                        pass
                    except ConnectionResetError:
                        got_goaway = True
                    finally:
                        s.settimeout(3.0)
                    while True:
                        f = r.pop_frame()
                        if f is None:
                            break
                        if f[0] == 7:
                            got_goaway = True
                            break
                    if got_goaway:
                        break
                elapsed = time.monotonic() - t0
                if not got_goaway:
                    raise Fail("slowloris h2 stayed open during %.2fs trickle" % elapsed)
                if elapsed > 2.0:
                    raise Fail("slowloris h2 took %.2fs (want <= 2.0s, idle_ms=0.4s)" % elapsed)
            finally:
                s.close()

        def slowloris_h2_skip():
            # Send a 9-byte oversized DATA frame header (len = 32768 > 16384 max_frame)
            # triggering stream FRAME_SIZE_ERROR and c->skip = 32768 with in_have == 0,
            # then trickle 1 byte every 0.1 s for up to 2.5 s. hdr_deadline must fire
            # during the trickle (~0.4 s, bounded <= 2.0 s) rather than letting c->skip
            # refresh idle.
            s, r = h2_open_h2c(port, timeout=3.0)
            try:
                s.sendall(h2_headers(1, POST_H2, end_stream=False, end_headers=True))
                t0 = time.monotonic()
                # 9-byte DATA header claiming 32768-byte payload on stream 1.
                oversize_hdr = (32768).to_bytes(3, "big") + bytes([0, 0]) + (1).to_bytes(4, "big")
                s.sendall(oversize_hdr)
                got_goaway = False
                for _ in range(25):
                    time.sleep(0.1)
                    try:
                        s.sendall(b"x")
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        got_goaway = True
                        break
                    s.setblocking(False)
                    try:
                        while True:
                            chunk = s.recv(4096)
                            if chunk == b"":
                                got_goaway = True
                                break
                            r.buf += chunk
                    except BlockingIOError:
                        pass
                    except ConnectionResetError:
                        got_goaway = True
                    finally:
                        s.settimeout(3.0)
                    while True:
                        f = r.pop_frame()
                        if f is None:
                            break
                        if f[0] == 7:
                            got_goaway = True
                            break
                    if got_goaway:
                        break
                elapsed = time.monotonic() - t0
                if not got_goaway:
                    raise Fail("slowloris h2 skip stayed open during %.2fs trickle" % elapsed)
                if elapsed > 2.0:
                    raise Fail("slowloris h2 skip took %.2fs (want <= 2.0s, idle_ms=0.4s)" % elapsed)
            finally:
                s.close()

        def h2_backpressure_survives():
            # Healthy pipelined HTTP/2 burst held by output backpressure longer than
            # --idle-ms (700 ms) must survive while making steady write progress, and
            # must not be killed by a stale hdr_deadline after draining.
            # 80 * 200 KiB = 16 MiB exceeds kernel loopback SO_SNDBUF so the server
            # stays backpressured across H2_OUT_PAUSE and writes continuously past 2x idle_ms.
            bp_srv = Srv(plain_bin, ["--idle-ms", "700", "--max-connections", "16", "--max-body", "1048576"])
            try:
                s, r = h2_open_h2c(bp_srv.port, timeout=8.0, rcvbuf=65536, init_window=32 * 1024 * 1024)
                try:
                    get_200k = bytes([0x82, 0x86]) + enc_lit_idx(4, b"/gz/200000?pad=bin")
                    n_streams = 80
                    burst1 = b"".join(h2_headers(2 * i + 1, get_200k, end_stream=True) for i in range(40))
                    s.sendall(burst1)
                    # Let server fill H2_OUT_PAUSE and kernel send buffer, then queue more
                    # complete frames behind output backpressure.
                    time.sleep(0.05)
                    burst2 = b"".join(h2_headers(2 * i + 1, get_200k, end_stream=True) for i in range(40, n_streams))
                    burst2 += h2_ping(b"bp-alive")
                    s.sendall(burst2)

                    # Pace reads over the first 10 MiB (26 * 0.055 s = ~1.43 s, > 2x idle_ms)
                    # while > 6 MiB still remains to be written, leaving > 600 ms stall slack
                    # per pause before draining the tail at full speed.
                    t0 = time.monotonic()
                    done = {}
                    body_len = {}
                    tot = 0
                    step = 384 * 1024
                    next_pause = step
                    deadline = t0 + 15.0
                    while len(done) < n_streams:
                        if time.monotonic() > deadline:
                            raise Fail("h2 backpressure timeout (%d/%d done)" % (len(done), n_streams))
                        chunk = s.recv(65536)
                        if not chunk:
                            raise Fail("h2 backpressure closed early at %.2fs (%d/%d done)" % (time.monotonic() - t0, len(done), n_streams))
                        tot += len(chunk)
                        r.buf += chunk
                        while True:
                            f = r.pop_frame()
                            if f is None:
                                break
                            ty, flags, sid, payload = f
                            if ty == 7:
                                code = int.from_bytes(payload[4:8], "big") if len(payload) >= 8 else -1
                                raise Fail("h2 backpressure got GOAWAY(%d) at %.2fs (%d/%d done)" % (code, time.monotonic() - t0, len(done), n_streams))
                            if ty == 0:
                                body_len[sid] = body_len.get(sid, 0) + len(payload)
                            if ty in (0, 1) and (flags & 1):
                                done[sid] = True
                        if tot < 10 * 1024 * 1024 and tot >= next_pause:
                            next_pause += step
                            time.sleep(0.055)
                    elapsed = time.monotonic() - t0
                    if elapsed < 1.0:
                        raise Fail("h2 backpressure finished too fast (%.2fs) to test > idle_ms (0.7s)" % elapsed)
                    for i in range(n_streams):
                        sid = 2 * i + 1
                        if body_len.get(sid) != 200000:
                            raise Fail("h2 backpressure stream %d len %r != 200000" % (sid, body_len.get(sid)))
                    # Wait briefly and send a follow-up request: no stale hdr_deadline may kill it.
                    time.sleep(0.10)
                    follow_sid = 2 * n_streams + 1
                    s.sendall(h2_headers(follow_sid, GET_H2, end_stream=True))
                    wait_stream_headers(r, follow_sid, "h2-bp-followup")
                finally:
                    s.close()
            finally:
                bp_rc = bp_srv.stop()
            if bp_rc != 0:
                raise Fail("h2 backpressure server exit %r" % bp_rc)

        def slow_read_h1():
            # 1. Verify a stalled slow reader does not block another client on the shared server.
            n_req = 250
            expected_total = n_req * 60000
            req = b"GET /gz/60000?pad=bin HTTP/1.1\r\nHost: t\r\n\r\n" * n_req
            s_iso = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_iso.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s_iso.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s_iso.settimeout(4.0)
            s_iso.connect((HOST, port))
            try:
                s_iso.sendall(req)
                t_iso = time.monotonic()
                expect_h1_ok(port, b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", b"hello\n", "slow-read-isolation")
                if time.monotonic() - t_iso > 1.5:
                    raise Fail("slow reader blocked other client")
            finally:
                s_iso.close()

            # 2. On a 1-slot server (--max-connections 1, --idle-ms 400), stall writes on
            # 250 pipelined GET /gz/60000?pad=bin responses (each ~60 KiB < OUT_CAP, 15 MiB total).
            # A second client blocks in the listen backlog until Slot.write_deadline closes
            # slot 1, measuring the exact server close time portably without reading slot 1.
            sr_srv = Srv(plain_bin, ["--idle-ms", "400", "--max-connections", "1", "--max-body", "1048576"])
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                s.settimeout(4.0)
                s.connect((HOST, sr_srv.port))
                try:
                    t0 = time.monotonic()
                    s.sendall(req)
                    time.sleep(0.05)
                    probe = raw_connect(sr_srv.port, timeout=4.0)
                    try:
                        probe.sendall(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
                        pst, _ph, pbody, _pr = read_h1_resp(probe)
                        close_elapsed = time.monotonic() - t0
                    finally:
                        probe.close()
                    if pst != 200 or pbody != b"hello\n":
                        raise Fail("slow reader probe resp %d %r" % (pst, pbody))
                    if close_elapsed < 0.25:
                        raise Fail("slow reader closed immediately in %.3fs (did not wait for write_deadline)" % close_elapsed)
                    if close_elapsed > 2.5:
                        raise Fail("slow reader took %.2fs to close (write_deadline did not fire)" % close_elapsed)
                    # Drain buffered response bytes to EOF: must have written real 200 OK bytes
                    # (got > 0) and stopped well short of the full 15 MiB.
                    got = 0
                    head_sample = b""
                    s.settimeout(3.0)
                    while True:
                        try:
                            chunk = s.recv(65536)
                        except (ConnectionResetError, socket.timeout):
                            break
                        if not chunk:
                            break
                        if len(head_sample) < 32:
                            head_sample += chunk[: 32 - len(head_sample)]
                        got += len(chunk)
                    if got <= 0:
                        raise Fail("slow reader got 0 bytes (mitigation not exercised)")
                    if not head_sample.startswith(b"HTTP/1.1 200 OK\r\n"):
                        raise Fail("slow reader unexpected response prefix %r" % head_sample)
                    if got >= expected_total:
                        raise Fail("slow reader received full %d bytes instead of timing out" % got)
                finally:
                    s.close()
            finally:
                sr_rc = sr_srv.stop()
            if sr_rc != 0:
                raise Fail("slow reader server exit %r" % sr_rc)

        def half_open_and_idle():
            # Open 16 half-open idle connections (filling max-connections=16), wait past idle_ms,
            # verify all expire cleanly and server accepts new traffic immediately.
            socks = [raw_connect(port, timeout=3.0) for _ in range(16)]
            try:
                time.sleep(0.75)
                for s in socks:
                    s.settimeout(1.5)
                    try:
                        b = s.recv(64)
                    except ConnectionResetError:
                        b = b""
                    if b:
                        raise Fail("idle socket received unexpected bytes %r" % b[:40])
            finally:
                for s in socks:
                    s.close()
            expect_h1_ok(port, b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", b"hello\n", "after-half-open")

        def memory_cap_under_load():
            # Run mixed HPACK bombs, oversized HTTP/1.1 headers, and valid keep-alive requests;
            # ASan/LSan verifies 0 leaks and bounded allocations on clean exit.
            bomb = GET_H2 + enc_lit_name(b"k", b"a" * 4031, incremental=True) + bytes([0xBE]) * 20
            for _ in range(10):
                s, r = h2_open_h2c(port)
                try:
                    send_ignoring_broken_pipe(s, h2_headers(1, bomb, end_stream=True))
                    wait_goaway(r, 11, "mem-bomb")
                finally:
                    s.close()
            for _ in range(10):
                expect_h1_reject(port, b"GET / HTTP/1.1\r\nHost: t\r\nX-A: " + b"v" * 17000 + b"\r\n\r\n", 431, "mem-431")
            s = raw_connect(port)
            try:
                for _ in range(50):
                    s.sendall(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
                    st, _h, body, _r = read_h1_resp(s)
                    if st != 200 or body != b"hello\n":
                        raise Fail("post-load keep-alive failed")
            finally:
                s.close()

        check("transport-slowloris-h1", slowloris_h1)
        check("transport-slowloris-probe", slowloris_probe)
        check("transport-slowloris-h2", slowloris_h2)
        check("transport-slowloris-h2-skip", slowloris_h2_skip)
        check("transport-h2-backpressure-survives", h2_backpressure_survives)
        check("transport-slow-read-h1", slow_read_h1)
        check("transport-half-open-and-idle", half_open_and_idle)
        check("transport-memory-cap-under-load", memory_cap_under_load)
    finally:
        rc = srv.stop()
    check("transport-server-clean-exit", lambda: None if rc == 0 else (_ for _ in ()).throw(Fail("exit %r" % rc)))

    def streamed_body_no_spin():
        # Split HTTP/1.1 headers across 2 reads (arming hdr_deadline), then stream
        # a 24 KiB body over ~2.12 s (> 2x idle_ms=1000 ms) with 90 ms gaps and
        # TCP_NODELAY so loaded runners stay well inside the idle window while a
        # 1 ms spin over the ~1.12 s past idle_ms still exceeds the context-switch cap.
        spin_srv = Srv(plain_bin, ["--idle-ms", "1000", "--max-connections", "8", "--max-body", "1048576"])
        try:
            s = raw_connect(spin_srv.port, timeout=5.0)
            try:
                s.sendall(b"POST / HTTP/1.1\r\nHost: t\r\n")
                time.sleep(0.05)
                s.sendall(b"Content-Length: 24576\r\nConnection: close\r\n\r\n" + b"a" * 1024)
                for _ in range(23):
                    time.sleep(0.09)
                    s.sendall(b"a" * 1024)
                st, _h, body, _r = read_h1_resp(s)
                if st != 200 or body != b"hello\n":
                    raise Fail("streamed upload resp %d %r" % (st, body))
            finally:
                s.close()
        finally:
            spin_rc, ru = spin_srv.stop_rusage()
        if spin_rc != 0:
            raise Fail("streamed upload server exit %r" % spin_rc)
        cpu = ru.ru_utime + ru.ru_stime
        if cpu > 0.5:
            raise Fail("streamed upload burned %.3fs CPU (expected <= 0.5s)" % cpu)
        if ru.ru_nvcsw > 400:
            raise Fail("streamed upload caused %d voluntary context switches (expected <= 400; timer spin)" % ru.ru_nvcsw)

    check("transport-streamed-body-no-spin", streamed_body_no_spin)


# =========================================================================
# Part 2: Real-World Production-Server Quirks
# (Kestrel, nginx, Envoy, hyper, Go net/http)
# =========================================================================

def run_quirks(plain_bin, tls_bin=None):
    srv = Srv(plain_bin, ["--idle-ms", "2000", "--max-connections", "64", "--max-body", "4096"])
    port = srv.port
    try:
        def h1_legacy_framing():
            rejects = [
                ("lf-only", b"GET / HTTP/1.1\nHost: t\n\n"),
                ("double-sp-target", b"GET  / HTTP/1.1\r\nHost: t\r\n\r\n"),
                ("double-sp-ver", b"GET /  HTTP/1.1\r\nHost: t\r\n\r\n"),
                ("leading-sp", b" GET / HTTP/1.1\r\nHost: t\r\n\r\n"),
                ("trailing-sp", b"GET / HTTP/1.1 \r\nHost: t\r\n\r\n"),
                ("leading-empty-crlf", b"\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n"),
                ("leading-two-crlf", b"\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n"),
                ("http09-style-end", b"GET /\r\n\r\n"),
            ]
            for lbl, req in rejects:
                expect_h1_reject(port, req, 400, lbl)
            # Single-line HTTP/0.9 followed by peer FIN closes without answering 200.
            s = raw_connect(port)
            try:
                s.sendall(b"GET /\r\n")
                s.shutdown(socket.SHUT_WR)
                data = s.recv(4096)
                if data.startswith(b"HTTP/1.1 200") or data.startswith(b"HTTP/1.0 200"):
                    raise Fail("http09-style answered 200: %r" % data[:60])
            finally:
                s.close()

        def h1_ws_casing_folding_dups():
            # Whitespace before colon and obs-fold are strictly rejected.
            expect_h1_reject(port, b"GET / HTTP/1.1\r\nHost: t\r\nX-A : 1\r\n\r\n", 400, "sp-colon")
            expect_h1_reject(port, b"GET / HTTP/1.1\r\nHost: t\r\nX-A: 1\r\n 2\r\n\r\n", 400, "obs-fold")
            # Non-tchar in header name rejected.
            expect_h1_reject(port, b"GET / HTTP/1.1\r\nHost: t\r\nX(Bad): 1\r\n\r\n", 400, "non-tchar")
            # Valid tchar underscore (nginx rejects by default; RFC 9110 allows), trailing OWS,
            # mixed header casing, duplicate Cookie and X-Forwarded-For all accepted cleanly.
            req = (
                b"POST /echo HTTP/1.1\r\n"
                b"hOsT: t\r\n"
                b"cOnTeNt-LeNgTh: 4   \t \r\n"
                b"X_Custom_Header: val   \t\r\n"
                b"Cookie: a=1\r\n"
                b"Cookie: b=2\r\n"
                b"X-Forwarded-For: 10.0.0.1\r\n"
                b"X-Forwarded-For: 10.0.0.2\r\n"
                b"cOnNeCtIoN: ClOsE\r\n\r\n"
                b"ping"
            )
            hdrs, body, _ = expect_h1_ok(port, req, b"ping", "mixed-case-dups-underscore")
            if hdrs.get("connection", "").lower() != "close":
                raise Fail("mixed-case Connection: close not honored: %r" % hdrs)

        def h1_connection_keepalive_upgrade():
            # Connection: keep-alive, close, x-foo -> close wins.
            for conn_val in [b"keep-alive, close, x-foo", b"close, keep-alive", b"close"]:
                s = raw_connect(port)
                try:
                    s.sendall(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: " + conn_val + b"\r\n\r\n")
                    st, hdrs, body, _ = read_h1_resp(s)
                    if st != 200 or body != b"hello\n" or hdrs.get("connection", "").lower() != "close":
                        raise Fail("conn %r -> %d %r" % (conn_val, st, hdrs))
                    if s.recv(64):
                        raise Fail("conn %r did not close" % conn_val)
                finally:
                    s.close()
            # HTTP/1.0 with Connection: foo, keep-alive keeps connection open for a 2nd request.
            s = raw_connect(port)
            try:
                s.sendall(b"GET / HTTP/1.0\r\nConnection: foo, keep-alive\r\n\r\n")
                st1, h1, b1, rest = read_h1_resp(s)
                if st1 != 200 or b1 != b"hello\n" or h1.get("connection", "").lower() != "keep-alive":
                    raise Fail("h10 keep-alive: %d %r" % (st1, h1))
                s.sendall(b"GET / HTTP/1.0\r\n\r\n")
                st2, h2, b2, _ = read_h1_resp(s, rest)
                if st2 != 200 or b2 != b"hello\n" or h2.get("connection", "").lower() != "close":
                    raise Fail("h10 default close: %d %r" % (st2, h2))
                if s.recv(64):
                    raise Fail("h10 default did not close")
            finally:
                s.close()
            # Proxy-Connection: keep-alive on HTTP/1.0 is ignored (strict RFC: still closes).
            s = raw_connect(port)
            try:
                s.sendall(b"GET / HTTP/1.0\r\nProxy-Connection: keep-alive\r\n\r\n")
                st, hdrs, _b, _r = read_h1_resp(s)
                if st != 200 or hdrs.get("connection", "").lower() != "close":
                    raise Fail("Proxy-Connection enabled keep-alive on HTTP/1.0: %r" % hdrs)
                if s.recv(64):
                    raise Fail("Proxy-Connection did not close")
            finally:
                s.close()
            # Non-WebSocket Upgrade: h2c is ignored as ordinary HTTP/1.1 (no 101).
            req_up = (
                b"GET / HTTP/1.1\r\nHost: t\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                b"Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"
            )
            expect_h1_ok(port, req_up, b"hello\n", "upgrade-h2c-ignored")

        def tcp_half_closed():
            # Pipelined requests followed immediately by client SHUT_WR: both responses delivered.
            s = raw_connect(port)
            try:
                s.sendall(
                    b"GET / HTTP/1.1\r\nHost: t\r\n\r\n"
                    b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\n\r\nhalf"
                )
                s.shutdown(socket.SHUT_WR)
                st1, _h1, b1, rest = read_h1_resp(s)
                st2, _h2, b2, rest2 = read_h1_resp(s, rest)
                if st1 != 200 or b1 != b"hello\n" or st2 != 200 or b2 != b"half" or rest2:
                    raise Fail("half-close responses: %d/%r %d/%r" % (st1, b1, st2, b2))
                if s.recv(64):
                    raise Fail("half-close did not close after responses")
            finally:
                s.close()

        def pipelined_error_drain_and_close():
            # Oversized POST body (50000 > max-body 4096) sent with 32 KiB already queued in kernel
            # recv buffer: server drains unread bytes before close so client reads full 413 cleanly.
            s = raw_connect(port)
            try:
                hdr = b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 50000\r\n\r\n"
                s.sendall(hdr + b"X" * 32768)
                st, hdrs, _body, rest = read_h1_resp(s)
                if st != 413 or hdrs.get("connection", "").lower() != "close" or rest:
                    raise Fail("413 drain resp: %d %r" % (st, hdrs))
                tail = s.recv(4096)
                if tail:
                    raise Fail("extra bytes after 413: %r" % tail[:40])
            finally:
                s.close()
            # Pipelined invalid request + extra bytes: client reads full 400 cleanly (no RST).
            s = raw_connect(port)
            try:
                s.sendall(b"GET / HTTP/1.1\r\nBad Header : 1\r\n\r\n" + b"GET / HTTP/1.1\r\nHost: t\r\n\r\n" * 20)
                st, hdrs, _body, rest = read_h1_resp(s)
                if st != 400 or hdrs.get("connection", "").lower() != "close" or rest:
                    raise Fail("400 drain resp: %d %r" % (st, hdrs))
                tail = s.recv(4096)
                if tail:
                    raise Fail("extra bytes after 400: %r" % tail[:40])
            finally:
                s.close()

        def reset_after_response_race():
            # Repeated hard TCP RST (SO_LINGER 1,0) concurrently with healthy keep-alive traffic.
            errs = []

            def healthy():
                try:
                    s = raw_connect(port)
                    for i in range(40):
                        b = b"ok-%d" % i
                        s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
                        st, _h, body, _r = read_h1_resp(s)
                        if st != 200 or body != b:
                            errs.append("healthy mismatch %d %r" % (st, body))
                            break
                    s.close()
                except Exception as e:
                    errs.append(repr(e))

            th = threading.Thread(target=healthy)
            th.start()
            for i in range(25):
                s = raw_connect(port)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                try:
                    if i % 2 == 0:
                        s.sendall(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
                    else:
                        s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4000\r\n\r\n" + b"Z" * 4000)
                        s.recv(16)
                except OSError:
                    pass
                s.close()
            th.join()
            if errs:
                raise Fail("healthy client disrupted by RST race: %s" % errs[0])
            expect_h1_ok(port, b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", b"hello\n", "post-rst-race")

        def expect_100_continue():
            # 1. HTTP/1.1 Expect: 100-continue with delayed body -> 100 then 200.
            s = raw_connect(port)
            try:
                s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n")
                st1, _h1, _b1, rest = read_h1_resp(s)
                if st1 != 100:
                    raise Fail("expected 100, got %d" % st1)
                s.sendall(b"body")
                st2, _h2, b2, _r2 = read_h1_resp(s, rest)
                if st2 != 200 or b2 != b"body":
                    raise Fail("expected 200 body, got %d %r" % (st2, b2))
            finally:
                s.close()
            # 2. HTTP/1.1 Expect: 100-continue with body sent immediately -> 200 without 100.
            s = raw_connect(port)
            try:
                s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nearly")
                st, _h, body, _r = read_h1_resp(s)
                if st != 200 or body != b"early":
                    raise Fail("early body expected 200, got %d %r" % (st, body))
            finally:
                s.close()
            # 3. HTTP/1.1 Expect: 100-continue with Content-Length > max-body -> 413 (no 100).
            expect_h1_reject(
                port,
                b"POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 10000\r\n\r\n",
                413,
                "100-oversize-413",
            )
            # 4. HTTP/1.1 Expect: 100-continue with chunked body -> 100 then 200.
            s = raw_connect(port)
            try:
                s.sendall(b"POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n")
                st1, _h1, _b1, rest = read_h1_resp(s)
                if st1 != 100:
                    raise Fail("chunked expected 100, got %d" % st1)
                s.sendall(b"4\r\nchnk\r\n0\r\n\r\n")
                st2, _h2, b2, _r2 = read_h1_resp(s, rest)
                if st2 != 200 or b2 != b"chnk":
                    raise Fail("chunked expected 200, got %d %r" % (st2, b2))
            finally:
                s.close()
            # 5. Unknown Expect on HTTP/1.1 -> 417 close.
            expect_h1_reject(
                port,
                b"GET / HTTP/1.1\r\nHost: t\r\nExpect: bogus\r\n\r\n",
                417,
                "unknown-expect-417",
            )
            # 6. Expect: 100-continue and unknown Expect on HTTP/1.0 -> ignored, 200 directly.
            expect_h1_ok(
                port,
                b"POST /echo HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi",
                b"hi",
                "h10-expect-100",
            )
            expect_h1_ok(
                port,
                b"GET / HTTP/1.0\r\nExpect: bogus\r\n\r\n",
                b"hello\n",
                "h10-expect-bogus",
            )

        def h2_flow_control_quirks():
            # 1. SETTINGS_INITIAL_WINDOW_SIZE lowered drives stream window negative,
            # pausing DATA until WINDOW_UPDATE restores it.
            s, r = h2_open_h2c(port)
            try:
                # Set client initial window to 4 bytes so a 6-byte "hello\n" response splits.
                s.sendall(h2_settings([(4, 4)]))
                # Wait for SETTINGS ACK.
                while True:
                    f = r.next_frame()
                    if f is None:
                        raise Fail("eof before settings ack")
                    if f[0] == 4 and (f[1] & 1):
                        break
                s.sendall(h2_headers(1, GET_H2, end_stream=True))
                got_data = bytearray()
                saw_end = False
                while len(got_data) < 4:
                    f = r.next_frame()
                    if f is None:
                        raise Fail("eof before first DATA")
                    if f[0] == 0 and f[2] == 1:
                        got_data += f[3]
                        if f[1] & 1:
                            saw_end = True
                if saw_end or bytes(got_data) != b"hell":
                    raise Fail("expected 4-byte paused DATA, got %r end=%s" % (bytes(got_data), saw_end))
                # Drive stream window negative: lower INITIAL_WINDOW_SIZE from 4 to 0 -> delta -4 -> win = -4!
                s.sendall(h2_settings([(4, 0)]))
                # Send WINDOW_UPDATE +4 (brings win from -4 to 0: still cannot send!) then +10 (win +10 -> sends "o\n").
                s.sendall(h2_wu(1, 4))
                s.sendall(h2_wu(1, 10))
                while not saw_end:
                    f = r.next_frame()
                    if f is None:
                        raise Fail("eof waiting for remaining DATA")
                    if f[0] == 0 and f[2] == 1:
                        got_data += f[3]
                        if f[1] & 1:
                            saw_end = True
                if bytes(got_data) != b"hello\n":
                    raise Fail("negative-window resume body %r" % bytes(got_data))
            finally:
                s.close()
            # 2. WINDOW_UPDATE overflow (> 2^31 - 1): stream -> RST FLOW_CONTROL_ERROR (3), conn -> GOAWAY (3).
            s, r = h2_open_h2c(port)
            try:
                s.sendall(h2_headers(1, POST_H2, end_stream=False) + h2_wu(1, 0x7FFFFFFF))
                wait_rst(r, 1, 3, "wu-overflow-stream")
                send_ignoring_broken_pipe(s, h2_wu(0, 0x7FFFFFFF))
                wait_goaway(r, 3, "wu-overflow-conn")
            finally:
                s.close()
            # 3. DATA after END_STREAM -> RST_STREAM STREAM_CLOSED (5).
            s, r = h2_open_h2c(port)
            try:
                s.sendall(h2_headers(1, POST_H2, end_stream=True) + h2_data(1, b"late", end_stream=True))
                wait_rst(r, 1, 5, "data-after-end-stream")
            finally:
                s.close()

        def h2_hpack_quirks():
            # Two valid table size updates at start of block (0 then 4096) -> 200 OK.
            s, r = h2_open_h2c(port)
            try:
                blk = bytes([0x20, 0x3F, 0xE1, 0x1F]) + GET_H2
                s.sendall(h2_headers(1, blk, end_stream=True))
                wait_stream_headers(r, 1, "hpack-two-updates")
            finally:
                s.close()
            # Mid-block table size update (after a header field) -> GOAWAY COMPRESSION_ERROR (9).
            s, r = h2_open_h2c(port)
            try:
                blk = GET_H2 + bytes([0x20])
                send_ignoring_broken_pipe(s, h2_headers(1, blk, end_stream=True))
                wait_goaway(r, 9, "hpack-mid-block-update")
            finally:
                s.close()

        def h2_priority_padding_continuation():
            # Valid PRIORITY + HEADERS with PRIORITY and PADDED flags -> 200 OK.
            s, r = h2_open_h2c(port)
            try:
                s.sendall(h2_priority(1, dep=0, weight=200))
                # Pad length 3 + 5-byte priority (dep=0, weight=10) + GET_H2 + 3 pad bytes.
                payload = bytes([3]) + (0).to_bytes(4, "big") + bytes([10]) + GET_H2 + b"\x00\x00\x00"
                s.sendall(h2_headers(1, payload, end_stream=True, end_headers=True, flags_extra=0x28))
                wait_stream_headers(r, 1, "h2-prio-padded-headers")
            finally:
                s.close()
            # Interleaved PING during open CONTINUATION -> GOAWAY PROTOCOL_ERROR (1).
            s, r = h2_open_h2c(port)
            try:
                send_ignoring_broken_pipe(
                    s,
                    h2_headers(1, GET_H2[:1], end_stream=True, end_headers=False)
                    + h2_ping()
                    + h2_continuation(1, GET_H2[1:], end_headers=True),
                )
                wait_goaway(r, 1, "h2-cont-interleaved-ping")
            finally:
                s.close()
            # Pad length >= payload length on DATA -> GOAWAY PROTOCOL_ERROR (1).
            s, r = h2_open_h2c(port)
            try:
                send_ignoring_broken_pipe(
                    s,
                    h2_headers(1, POST_H2, end_stream=False)
                    + h2_data(1, bytes([4, 0, 0, 0]), end_stream=True, flags_extra=0x08),
                )
                wait_goaway(r, 1, "h2-bad-padding")
            finally:
                s.close()

        check("quirk-h1-legacy-framing", h1_legacy_framing)
        check("quirk-h1-whitespace-casing-folding-duplicates", h1_ws_casing_folding_dups)
        check("quirk-h1-connection-keepalive-upgrade", h1_connection_keepalive_upgrade)
        check("quirk-tcp-half-closed", tcp_half_closed)
        check("quirk-pipelined-error-drain-and-close-ordering", pipelined_error_drain_and_close)
        check("quirk-reset-after-response-race", reset_after_response_race)
        check("quirk-expect-100-continue", expect_100_continue)
        check("quirk-h2-flow-control-edge-cases", h2_flow_control_quirks)
        check("quirk-h2-hpack-churn-and-size-updates", h2_hpack_quirks)
        check("quirk-h2-priority-padding-continuation", h2_priority_padding_continuation)
    finally:
        rc = srv.stop()
    check("quirks-server-clean-exit", lambda: None if rc == 0 else (_ for _ in ()).throw(Fail("exit %r" % rc)))

    if tls_bin:
        run_tls_alpn_quirks(tls_bin)


def run_tls_alpn_quirks(tls_bin):
    with tempfile.TemporaryDirectory() as d:
        cert, key = make_cert(d)
        srv = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key, "--idle-ms", "2000", "--max-connections", "32"])
        port = srv.port
        try:
            def mk_ctx(alpn):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                if alpn is not None:
                    ctx.set_alpn_protocols(list(alpn))
                return ctx

            def tls_connect(alpn):
                raw = raw_connect(port, timeout=3.0)
                try:
                    return mk_ctx(alpn).wrap_socket(raw, suppress_ragged_eofs=False)
                except Exception:
                    raw.close()
                    raise

            def tls_alpn_edges():
                # 1. No ALPN -> HTTP/1.1 works.
                s = tls_connect(None)
                try:
                    if s.selected_alpn_protocol() is not None:
                        raise Fail("no-alpn selected %r" % s.selected_alpn_protocol())
                    s.sendall(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
                    st, _h, b, _r = read_h1_resp(s)
                    if st != 200 or b != b"hello\n":
                        raise Fail("no-alpn resp %d %r" % (st, b))
                    # Clean TLS close_notify check (suppress_ragged_eofs=False).
                    if s.recv(64):
                        raise Fail("no-alpn extra bytes")
                finally:
                    s.close()

                # 2. ALPN offering only unsupported protocol -> handshake fails (no_application_protocol).
                rejected = False
                try:
                    s = tls_connect(["spdy/3.1"])
                    s.close()
                except (ssl.SSLError, OSError):
                    rejected = True
                if not rejected:
                    raise Fail("unsupported ALPN spdy/3.1 was accepted")

                # 3. ALPN negotiated http/1.1, then client sends HTTP/2 preface -> 400 close (no protocol switch).
                s = tls_connect(["http/1.1"])
                try:
                    if s.selected_alpn_protocol() != "http/1.1":
                        raise Fail("expected http/1.1 ALPN")
                    s.sendall(PREFACE + h2_settings())
                    st, hdrs, _b, _r = read_h1_resp(s)
                    if st != 400 or hdrs.get("connection", "").lower() != "close":
                        raise Fail("h2-on-h1-alpn expected 400 close, got %d %r" % (st, hdrs))
                finally:
                    s.close()

                # 4. ALPN negotiated h2, then client sends HTTP/1.1 request -> GOAWAY PROTOCOL_ERROR (1).
                s = tls_connect(["h2"])
                try:
                    if s.selected_alpn_protocol() != "h2":
                        raise Fail("expected h2 ALPN")
                    send_ignoring_broken_pipe(s, b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
                    r = H2Reader(s)
                    wait_goaway(r, 1, "h1-on-h2-alpn")
                finally:
                    s.close()

                # 5. HTTP/2 Rapid Reset over TLS h2 -> GOAWAY ENHANCE_YOUR_CALM (11).
                s = tls_connect(["h2"])
                try:
                    s.sendall(PREFACE + h2_settings())
                    r = H2Reader(s)
                    burst = bytearray()
                    for i in range(205):
                        sid = 2 * i + 1
                        burst += h2_headers(sid, POST_H2, end_stream=False) + h2_rst(sid, 8)
                    send_ignoring_broken_pipe(s, bytes(burst))
                    wait_goaway(r, 11, "tls-h2-rapid-reset")
                finally:
                    s.close()

            check("quirk-tls-alpn-edge-cases", tls_alpn_edges)
        finally:
            rc = srv.stop()
        check("tls-server-clean-exit", lambda: None if rc == 0 else (_ for _ in ()).throw(Fail("exit %r" % rc)))


def main():
    if len(sys.argv) < 2 or len(sys.argv) > 3:
        print("usage: %s PLAIN_BIN [TLS_BIN]" % sys.argv[0], file=sys.stderr)
        return 2
    plain_bin = sys.argv[1]
    tls_bin = sys.argv[2] if len(sys.argv) == 3 else None

    # Main server for HTTP/1.1 and HTTP/2 CVE vectors.
    srv = Srv(plain_bin, ["--idle-ms", "2000", "--max-connections", "64", "--max-body", "1048576"])
    try:
        run_h1_cves(srv.port)
        run_h2_cves(srv.port)
    finally:
        rc = srv.stop()
    check("cve-server-clean-exit", lambda: None if rc == 0 else (_ for _ in ()).throw(Fail("exit %r" % rc)))

    run_transport_checks(plain_bin)
    run_quirks(plain_bin, tls_bin)

    passed = sum(1 for _, ok in results if ok)
    failed = sum(1 for _, ok in results if not ok)
    print("security-audit: %d passed, %d failed" % (passed, failed), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
