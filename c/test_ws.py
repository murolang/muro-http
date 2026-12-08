#!/usr/bin/env python3
"""A scripted WebSocket client against c/muro-ws-echo.

usage: test_ws.py ECHO_BIN

Plain TCP, then TLS with a throwaway certificate (openssl CLI). On
the wire: the RFC 6455 1.3 accept key, echo of text and binary in
all three length forms, fragmented messages with a Ping in between,
UTF-8 split across fragments, octet-at-a-time writes, the closing
handshake, Close codes the books choose for violations (1002, 1007,
1009), handshake refusals (400, 426), the plain HTTP answer,
concurrent clients, the idle timeout, the CLI and environment, and
a clean exit on SIGTERM with nothing on stderr (so sanitizer
reports fail the run). TLS ALPN offers only http/1.1: a client
that also offers h2 is served HTTP/1.1 and one that offers only
h2 is rejected. An oversize declared payload is 1009 before the
body is read. Idle is no read and no write progress, so a slow
echo under backpressure stays up and a stalled handshake closes.
"""

import base64
import errno
import hashlib
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

HOST = "127.0.0.1"
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
results = []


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


def expect(cond, what):
    if not cond:
        raise Fail(what)


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("MURO_")}
    env.update(extra or {})
    return env


class Srv:
    def __init__(self, binary, args=(), env=None):
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0"] + list(args),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env(env),
        )
        line = self.proc.stdout.readline().decode("ascii", "replace").strip()
        if not line.startswith("listening "):
            err = self.proc.stderr.read()
            self.proc.kill()
            self.proc.wait()
            raise Fail("banner %r: %r" % (line, err))
        self.port = int(line.split()[-1])

    def stop(self):
        """SIGTERM; returns (exit code, stderr)."""
        if self.proc.poll() is None:
            self.proc.send_signal(15)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        err = self.proc.stderr.read().decode("utf-8", "replace")
        return self.proc.returncode, err


class Client:
    def __init__(self, port, tls=None, timeout=5):
        raw = socket.create_connection((HOST, port), timeout=timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.s = tls.wrap_socket(raw) if tls else raw
        self.buf = b""

    def send(self, data, slow=False):
        if slow:
            for i in range(len(data)):
                self.s.sendall(data[i:i + 1])
        else:
            self.s.sendall(data)

    def fill(self, n):
        while len(self.buf) < n:
            b = self.s.recv(1 << 16)
            if not b:
                raise Fail("eof after %d of %d bytes" % (len(self.buf), n))
            self.buf += b

    def take(self, n):
        self.fill(n)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def http(self):
        while b"\r\n\r\n" not in self.buf:
            b = self.s.recv(1 << 16)
            if not b:
                raise Fail("eof in response head: %r" % self.buf)
            self.buf += b
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        status = int(lines[0].split()[1])
        hdrs = {}
        for ln in lines[1:]:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
        body = b""
        if "content-length" in hdrs:
            body = self.take(int(hdrs["content-length"]))
        return status, hdrs, body

    def frame(self):
        """(fin, opcode, payload). The server must not mask."""
        b0, b1 = self.take(2)
        expect(not (b1 & 0x80), "server frame is masked")
        n = b1 & 0x7F
        if n == 126:
            (n,) = struct.unpack(">H", self.take(2))
        elif n == 127:
            (n,) = struct.unpack(">Q", self.take(8))
        return bool(b0 & 0x80), b0 & 0x0F, self.take(n)

    def eof(self, timeout=3):
        """True when the server closes the stream."""
        self.s.settimeout(timeout)
        try:
            while True:
                b = self.s.recv(1 << 16)
                if not b:
                    return True
                self.buf += b
        except (ConnectionResetError, ssl.SSLError):
            return True
        except socket.timeout:
            return False

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def mask_frame_declared(op, declared, payload=b"", fin=True, key=b"\x12\x34\x56\x78"):
    """A 64-bit length header with declared payload length, plus payload."""
    b0 = (0x80 if fin else 0) | op
    h = bytes([b0, 0x80 | 127]) + struct.pack(">Q", declared) + key
    body = bytes(c ^ key[i & 3] for i, c in enumerate(payload))
    return h + body


def mask_frame(op, payload, fin=True, masked=True, rsv=0, key=b"\x12\x34\x56\x78"):
    b0 = (0x80 if fin else 0) | (rsv << 4) | op
    mbit = 0x80 if masked else 0
    n = len(payload)
    if n < 126:
        h = bytes([b0, mbit | n])
    elif n <= 0xFFFF:
        h = bytes([b0, mbit | 126]) + struct.pack(">H", n)
    else:
        h = bytes([b0, mbit | 127]) + struct.pack(">Q", n)
    if not masked:
        return h + payload
    body = bytes(c ^ key[i & 3] for i, c in enumerate(payload)) if n < 4096 else _xor(payload, key)
    return h + key + body


def _xor(payload, key):
    k = (key * (len(payload) // 4 + 1))[: len(payload)]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(k, "big")).to_bytes(len(payload), "big")


KEY = "dGhlIHNhbXBsZSBub25jZQ=="


def upgrade_req(key=KEY, extra="", version="13", method="GET"):
    return (
        "%s /chat HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: %s\r\n%s\r\n"
        % (method, HOST, key, version, extra)
    ).encode()


def open_ws(port, tls=None, key=None):
    key = key or base64.b64encode(os.urandom(16)).decode()
    c = Client(port, tls)
    c.send(upgrade_req(key))
    status, hdrs, _ = c.http()
    expect(status == 101, "status %d" % status)
    want = base64.b64encode(hashlib.sha1(key.encode() + GUID).digest()).decode()
    expect(hdrs.get("sec-websocket-accept") == want, "accept %r" % hdrs)
    expect(hdrs.get("upgrade", "").lower() == "websocket", "upgrade header")
    return c


def expect_close(c, code):
    fin, op, p = c.frame()
    while op in (9, 10):
        fin, op, p = c.frame()
    expect(op == 8, "want Close, got opcode %d" % op)
    got = struct.unpack(">H", p[:2])[0] if len(p) >= 2 else 0
    expect(got == code, "close code %d, want %d" % (got, code))
    expect(c.eof(), "server did not close the stream")


def suite(port, tls, label):
    def t(name, fn):
        check("%s %s" % (label, name), fn)

    def rfc_key():
        c = Client(port, tls)
        c.send(upgrade_req(KEY))
        status, hdrs, _ = c.http()
        expect(status == 101, "status %d" % status)
        expect(hdrs.get("sec-websocket-accept") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", repr(hdrs))
        c.close()

    def echo_sizes():
        c = open_ws(port, tls)
        for n in (0, 1, 125, 126, 127, 65535, 65536, 200000):
            data = os.urandom(n)
            c.send(mask_frame(2, data))
            fin, op, p = c.frame()
            expect(fin and op == 2 and p == data, "binary %d" % n)
        text = ("héllo wörld €𝄞 " * 50).encode()
        c.send(mask_frame(1, text))
        fin, op, p = c.frame()
        expect(op == 1 and p == text, "text echo")
        c.send(mask_frame(8, struct.pack(">H", 1000) + b"bye"))
        expect_close(c, 1000)

    def fragments_with_ping():
        c = open_ws(port, tls)
        euro = "€".encode()
        c.send(mask_frame(1, b"frag" + euro[:1], fin=False))
        c.send(mask_frame(9, b"ping!"))
        c.send(mask_frame(0, euro[1:], fin=False))
        c.send(mask_frame(0, b"ment", fin=True))
        fin, op, p = c.frame()
        expect(op == 10 and p == b"ping!", "pong first: %d %r" % (op, p))
        fin, op, p = c.frame()
        expect(op == 1 and p == b"frag" + euro + b"ment", "reassembled %r" % p)
        c.send(mask_frame(8, b""))
        expect_close(c, 0)

    def slow_writes():
        c = Client(port, tls)
        c.send(upgrade_req(), slow=True)
        status, _, _ = c.http()
        expect(status == 101, "status %d" % status)
        c.send(mask_frame(1, b"one octet at a time"), slow=True)
        fin, op, p = c.frame()
        expect(p == b"one octet at a time", repr(p))
        c.close()

    def frames_after_handshake_in_one_write():
        c = Client(port, tls)
        c.send(upgrade_req() + mask_frame(1, b"early"))
        status, _, _ = c.http()
        expect(status == 101, "status %d" % status)
        fin, op, p = c.frame()
        expect(p == b"early", repr(p))
        c.close()

    def violation(code, data):
        def run():
            c = open_ws(port, tls)
            c.send(data)
            expect_close(c, code)
        return run

    def fail_fast_partial():
        # The invalid octet arrives; the rest of the frame never does.
        c = open_ws(port, tls)
        whole = mask_frame(1, b"abc\xff" + b"x" * 1000)
        c.send(whole[:20])
        expect_close(c, 1007)

    def refusals():
        for req, status in (
            (upgrade_req(version="8"), 426),
            (upgrade_req(key="c2hvcnQ="), 400),
            (upgrade_req(method="POST", extra="Content-Length: 0\r\n"), 400),
            (b"GET / HTTP/1.1\r\nHost h\r\n\r\n", 400),
        ):
            c = Client(port, tls)
            c.send(req)
            got, hdrs, _ = c.http()
            expect(got == status, "%r: %d want %d" % (req[:40], got, status))
            if status == 426:
                expect(hdrs.get("sec-websocket-version") == "13", "426 names version 13")
            expect(c.eof(), "refusal closes")

    def plain_http():
        c = Client(port, tls)
        c.send(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n")
        status, _, body = c.http()
        expect(status == 200 and body == b"ws echo\n", "%d %r" % (status, body))
        expect(c.eof(), "plain HTTP closes")

    def concurrent():
        errs = []

        def one(i):
            try:
                c = open_ws(port, tls)
                for j in range(20):
                    msg = ("client %d message %d " % (i, j)).encode() * (j + 1)
                    c.send(mask_frame(1, msg))
                    fin, op, p = c.frame()
                    if p != msg:
                        raise Fail("client %d got %r" % (i, p[:40]))
                c.send(mask_frame(8, struct.pack(">H", 1000)))
                expect_close(c, 1000)
            except Exception as e:  # noqa: BLE001
                errs.append(e)

        th = [threading.Thread(target=one, args=(i,)) for i in range(16)]
        for x in th:
            x.start()
        for x in th:
            x.join()
        expect(not errs, repr(errs[:3]))

    t("rfc-accept-key", rfc_key)
    t("echo-length-forms", echo_sizes)
    t("fragments-and-ping", fragments_with_ping)
    t("octet-at-a-time", slow_writes)
    t("frames-with-handshake", frames_after_handshake_in_one_write)
    t("unmasked-1002", violation(1002, mask_frame(1, b"x", masked=False)))
    t("rsv-1002", violation(1002, mask_frame(1, b"x", rsv=2)))
    t("reserved-opcode-1002", violation(1002, mask_frame(5, b"x")))
    t("big-ping-1002", violation(1002, mask_frame(9, b"x" * 126)))
    t("fragmented-ping-1002", violation(1002, mask_frame(9, b"x", fin=False)))
    t("orphan-continuation-1002", violation(1002, mask_frame(0, b"x")))
    t("interleaved-1002", violation(1002, mask_frame(1, b"a", fin=False) + mask_frame(2, b"b")))
    t("bad-utf8-1007", violation(1007, mask_frame(1, b"\xed\xa0\x80")))
    t("close-1-octet-1002", violation(1002, mask_frame(8, b"\x03")))
    t("close-code-999-1002", violation(1002, mask_frame(8, struct.pack(">H", 999))))
    t("close-reason-utf8-1007", violation(1007, mask_frame(8, struct.pack(">H", 1000) + b"\xff")))
    t("fail-fast-partial-1007", fail_fast_partial)
    t("handshake-refusals", refusals)
    t("plain-http", plain_http)
    t("concurrent-clients", concurrent)


def limits(binary):
    def run():
        srv = Srv(binary, ["--max-message", "1000"])
        try:
            c = open_ws(srv.port)
            c.send(mask_frame(2, b"x" * 1000))
            expect(c.frame()[2] == b"x" * 1000, "at the limit")
            c.send(mask_frame(2, b"x" * 1001))
            expect_close(c, 1009)
            c = open_ws(srv.port)
            c.send(mask_frame(2, b"x" * 600, fin=False) + mask_frame(0, b"x" * 600))
            expect_close(c, 1009)
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("max-message-1009", run)


def env_and_idle(binary):
    def run():
        srv = Srv(binary, [], env={"MURO_HTTP_IDLE_MS": "300", "MURO_WS_MAX_MESSAGE": "10"})
        try:
            c = open_ws(srv.port)
            c.send(mask_frame(2, b"y" * 11))
            expect_close(c, 1009)
            c = open_ws(srv.port)
            t0 = time.time()
            fin, op, p = c.frame()
            expect(op == 8 and struct.unpack(">H", p[:2])[0] == 1001, "idle close %r" % p)
            expect(time.time() - t0 < 3, "idle took too long")
            c.send(mask_frame(8, p[:2]))
            expect(c.eof(), "closed after idle")
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("env-max-message-and-idle", run)


def cli(binary):
    def run():
        out = subprocess.run([binary, "--help"], capture_output=True, env=clean_env())
        expect(out.returncode == 0 and b"--max-message" in out.stdout, "help")
        out = subprocess.run([binary, "--bogus", "1"], capture_output=True, env=clean_env())
        expect(out.returncode == 2, "unknown flag exit %d" % out.returncode)
        out = subprocess.run([binary, "--tls-cert", "x.pem"], capture_output=True, env=clean_env())
        expect(out.returncode == 2, "cert without key exit %d" % out.returncode)

    check("cli", run)


def oversize_header(binary):
    def run():
        srv = Srv(binary, ["--max-message", "1000"])
        try:
            c = open_ws(srv.port)
            # Header claims 2^40 octets; only a short trickle follows.
            c.send(mask_frame_declared(2, 1 << 40, b"x" * 200))
            expect_close(c, 1009)
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("oversize-declared-header-1009", run)


def tls_alpn(binary, cert, key):
    def make_ctx(protocols):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(list(protocols))
        return ctx

    def both():
        srv = Srv(binary, ["--tls-cert", cert, "--tls-key", key])
        try:
            c = Client(srv.port, make_ctx(["h2", "http/1.1"]))
            expect(c.s.selected_alpn_protocol() == "http/1.1",
                   "ALPN %r, want http/1.1" % (c.s.selected_alpn_protocol(),))
            key_b64 = base64.b64encode(os.urandom(16)).decode()
            c.send(upgrade_req(key_b64))
            status, hdrs, _ = c.http()
            expect(status == 101, "upgrade status %s" % status)
            accept = base64.b64encode(
                hashlib.sha1((key_b64 + GUID.decode()).encode()).digest()
            ).decode()
            expect(hdrs.get("sec-websocket-accept") == accept, "accept key")
            c.send(mask_frame(1, b"hi"))
            fin, op, payload = c.frame()
            expect(fin and op == 1 and payload == b"hi", "echo after ALPN")
            c.close()
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("tls-alpn-h2-and-http11-is-http11", both)

    def h2_only():
        srv = Srv(binary, ["--tls-cert", cert, "--tls-key", key])
        try:
            raw = socket.create_connection((HOST, srv.port), timeout=5)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                try:
                    sock = make_ctx(["h2"]).wrap_socket(raw)
                except (ssl.SSLError, ConnectionResetError, BrokenPipeError, OSError) as e:
                    expect(True, "rejected: %s" % e)
                    return
                proto = sock.selected_alpn_protocol()
                sock.close()
                raise Fail("only-h2 ALPN was accepted (%r)" % (proto,))
            finally:
                try:
                    raw.close()
                except OSError:
                    pass
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("tls-alpn-only-h2-rejected", h2_only)


def idle_progress_and_backpressure(binary):
    def slow_echo():
        # 5 MiB is above OUT_HIGH (4 MiB), so the server is in
        # backpressure while the client drains slowly. idle-ms is
        # much shorter than the transfer.
        payload = os.urandom(5 * 1024 * 1024)
        srv = Srv(binary, ["--idle-ms", "400", "--max-message", str(8 * 1024 * 1024)])
        try:
            c = open_ws(srv.port)
            try:
                c.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            except OSError:
                pass
            c.send(mask_frame(2, payload))
            c.s.settimeout(15)
            got = bytearray()
            # Read the frame header, then the payload in modest
            # pieces with a pause shorter than idle-ms.
            def recv_n(n):
                out = b""
                while len(out) < n:
                    time.sleep(0.03)
                    try:
                        chunk = c.s.recv(min(65536, n - len(out)))
                    except socket.timeout:
                        raise Fail("timeout after %d of %d; idle-killed?" %
                                   (len(got) + len(out), n))
                    if not chunk:
                        raise Fail("eof after %d of %d; idle-killed?" %
                                   (len(got) + len(out), n))
                    out += chunk
                return out

            b0, b1 = recv_n(2)
            expect(not (b1 & 0x80), "server frame is masked")
            n = b1 & 0x7F
            if n == 126:
                (n,) = struct.unpack(">H", recv_n(2))
            elif n == 127:
                (n,) = struct.unpack(">Q", recv_n(8))
            got = recv_n(n)
            expect(got == payload, "slow echo payload mismatch (%d vs %d)" %
                   (len(got), len(payload)))
            c.close()
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("slow-echo-under-backpressure-not-idle", slow_echo)

    def stalled_handshake():
        srv = Srv(binary, ["--idle-ms", "300"])
        try:
            s = socket.create_connection((HOST, srv.port), timeout=5)
            s.sendall(b"GET /chat HTTP/1.1\r\nHost: h\r\n")
            s.settimeout(3)
            t0 = time.time()
            closed = False
            try:
                while True:
                    b = s.recv(4096)
                    if not b:
                        closed = True
                        break
            except socket.timeout:
                closed = False
            s.close()
            expect(closed, "stalled handshake was not closed")
            expect(time.time() - t0 < 3, "stalled handshake close took %.2fs" %
                   (time.time() - t0,))
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("stalled-handshake-idle", stalled_handshake)

    def cap_then_trickle():
        # Default max_request is 64 KiB. Fill it with an incomplete
        # request, then keep sending junk. The server must close in
        # bounded time (431, not an idle pin).
        srv = Srv(binary, ["--idle-ms", "300"])
        try:
            s = socket.create_connection((HOST, srv.port), timeout=5)
            prefix = b"GET /chat HTTP/1.1\r\nHost: h\r\nX: "
            req = prefix + b"y" * (65536 - len(prefix))
            expect(len(req) == 65536, "request length %d" % len(req))
            # The server may answer 431 and close once the 64 KiB cap
            # is in its buffer. A close with unread octets is a RST,
            # which can arrive while this write is still finishing.
            data = b""
            closed = False
            try:
                s.sendall(req)
            except (BrokenPipeError, ConnectionResetError, OSError) as e:
                if not isinstance(e, (BrokenPipeError, ConnectionResetError)) and e.errno not in (
                    errno.ECONNRESET, errno.EPIPE, errno.ECONNABORTED
                ):
                    raise
                closed = True
                s.settimeout(0.2)
                try:
                    while True:
                        more = s.recv(4096)
                        if not more:
                            break
                        data += more
                except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
                    pass
            s.settimeout(0.05)
            t0 = time.time()
            while time.time() - t0 < 3:
                try:
                    s.sendall(b"z")
                except (BrokenPipeError, ConnectionResetError, OSError):
                    closed = True
                    break
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        closed = True
                        break
                    data += chunk
                    if b"HTTP/1.1 431" in data:
                        # drain until close
                        s.settimeout(2)
                        try:
                            while True:
                                more = s.recv(4096)
                                if not more:
                                    break
                                data += more
                        except (socket.timeout, ConnectionResetError, BrokenPipeError, OSError):
                            pass
                        closed = True
                        break
                except socket.timeout:
                    pass
                except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
                    # The server closed with unread octets, which is a
                    # RST on some platforms. That is a close.
                    closed = True
                    break
                time.sleep(0.05)
            s.close()
            expect(closed, "max_request trickle was not closed")
            expect(b"HTTP/1.1 431" in data or closed, "expected 431 or a close")
            expect(time.time() - t0 < 3, "max_request trickle took %.2fs" %
                   (time.time() - t0,))
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("max-request-incomplete-then-trickle", cap_then_trickle)


def tls_handshake_idle(binary, cert, key):
    def run():
        srv = Srv(binary, ["--tls-cert", cert, "--tls-key", key, "--idle-ms", "300"])
        try:
            s = socket.create_connection((HOST, srv.port), timeout=5)
            # A TLS handshake record that claims 256 octets; send only
            # a trickle, so SSL_accept never finishes.
            s.sendall(b"\x16\x03\x03\x01\x00")
            s.settimeout(0.05)
            t0 = time.time()
            closed = False
            while time.time() - t0 < 3:
                try:
                    s.sendall(b"\x00")
                except (BrokenPipeError, ConnectionResetError, OSError):
                    closed = True
                    break
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        closed = True
                        break
                except socket.timeout:
                    pass
                except (ConnectionResetError, BrokenPipeError, OSError):
                    closed = True
                    break
                time.sleep(0.05)
            s.close()
            expect(closed, "TLS trickle handshake was not closed")
            expect(time.time() - t0 < 3, "TLS trickle close took %.2fs" %
                   (time.time() - t0,))
        finally:
            code, err = srv.stop()
        expect(code == 0 and not err.strip(), "exit %r stderr %r" % (code, err[-2000:]))

    check("tls-trickle-handshake-idle", run)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    binary = sys.argv[1]
    cli(binary)
    srv = Srv(binary)
    try:
        suite(srv.port, None, "tcp")
    finally:
        code, err = srv.stop()
    check("tcp clean exit", lambda: expect(code == 0 and not err.strip(),
                                            "exit %r stderr %r" % (code, err[-2000:])))
    limits(binary)
    oversize_header(binary)
    env_and_idle(binary)
    idle_progress_and_backpressure(binary)
    if shutil.which("openssl"):
        d = tempfile.mkdtemp(prefix="muro-ws-")
        try:
            cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                 "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj",
                 "/CN=127.0.0.1", "-keyout", key, "-out", cert],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["http/1.1"])
            srv = Srv(binary, ["--tls-cert", cert, "--tls-key", key])
            try:
                suite(srv.port, ctx, "tls")
            finally:
                code, err = srv.stop()
            check("tls clean exit", lambda: expect(code == 0 and not err.strip(),
                                                    "exit %r stderr %r" % (code, err[-2000:])))
            tls_alpn(binary, cert, key)
            tls_handshake_idle(binary, cert, key)
        finally:
            shutil.rmtree(d, ignore_errors=True)
    else:
        print("SKIP tls: no openssl CLI")
    bad = [n for n, ok in results if not ok]
    print("test_ws.py: %d passed, %d failed" % (len(results) - len(bad), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
