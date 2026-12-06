#!/usr/bin/env python3
"""WebSocket on the main host, against c/muro-json.

usage: test_ws_host.py JSON_BIN HELLO_BIN DATASET

JSON_BIN is c/muro-json, which echoes /ws. HELLO_BIN is c/muro-hello,
which does not set a WebSocket path. DATASET is the 50-item file the
JSON server loads. The checks are one listener: the RFC sample
handshake, refused upgrades, text and binary echo, sixteen frames in
one send, a fragmented message, Ping, Close, invalid UTF-8, an
oversize frame, a keep-alive GET before the upgrade, a pipelined GET
and upgrade with a half-close, an upgrade
that arrives while a large response is still parked, a /delay hold
then a /ws upgrade on the same connection, Close 1001 on an idle
open socket, a stall before the handshake that drops TCP with no
Close, a peer Close that ends the 2 second idle wait early,
`--ws-max-message`, a 1 MiB
message in 64-byte fragments, /ws without Upgrade, and HTTP/1.1
plus cleartext HTTP/2 while a WebSocket stays open. A server with
no path ignores Upgrade. --ws-path and MURO_HTTP_WS_PATH name a
different path.
"""

import os
import select
import socket
import struct
import subprocess
import sys
import time

HOST = "127.0.0.1"
RFC_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
RFC_ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
MASK = b"\x37\xfa\x21\x3d"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
GET_BLOCK = bytes([0x82, 0x86, 0x01, 0x09]) + b"127.0.0.1" + bytes([0x84])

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


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("MURO_")}
    if extra:
        env.update(extra)
    return env


def read_line(stream, timeout):
    ready, _, _ = select.select([stream], [], [], timeout)
    if not ready:
        raise Fail("no banner")
    return stream.readline()


class Srv:
    def __init__(self, binary, args, env=None):
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", "200"] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(env),
        )
        line = read_line(self.proc.stdout, 3).decode("ascii", "replace").strip()
        if not line.startswith("listening "):
            err = b""
            if self.proc.stderr:
                ready, _, _ = select.select([self.proc.stderr], [], [], 0.2)
                if ready:
                    err = self.proc.stderr.read()
            self.stop()
            raise Fail("banner %r stderr %r" % (line, err))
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


def run_fail(binary, args, env=None, timeout=3):
    proc = subprocess.Popen(
        [binary] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=clean_env(env),
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        raise Fail("still running stdout %r stderr %r" % (out[:200], err[:300]))
    return proc.returncode, out, err


def connect(port):
    sock = socket.create_connection((HOST, port), timeout=3)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(3)
    return sock


# Linux TCP_WINDOW_CLAMP shrinks the advertised window so a large
# response stays in the host send buffer until this socket reads it.
# Other platforms reject that option (ENOPROTOOPT), so the test still
# sends the upgrade after the response has started and checks that
# HTTP goes quiet and the handshake completes, but the first write
# may already have left the host.
TCP_WINDOW_CLAMP = getattr(socket, "TCP_WINDOW_CLAMP", 10)


def connect_clamped(port):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
    if sys.platform.startswith("linux"):
        sock.setsockopt(socket.IPPROTO_TCP, TCP_WINDOW_CLAMP, 2048)
    sock.settimeout(3)
    sock.connect((HOST, port))
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise Fail("eof waiting for %d bytes" % n)
        buf += chunk
    return buf


def read_http(sock, buf=b""):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise Fail("eof before headers, have %r" % buf[:120])
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    parts = lines[0].split()
    if len(parts) < 2:
        raise Fail("status line %r" % lines[0])
    status = int(parts[1])
    hdrs = {}
    for ln in lines[1:]:
        if b":" not in ln:
            raise Fail("header %r" % ln)
        k, v = ln.split(b":", 1)
        hdrs[k.strip().lower()] = v.strip()
    n = int(hdrs.get(b"content-length", b"0"))
    while len(rest) < n:
        chunk = sock.recv(65536)
        if not chunk:
            raise Fail("short body")
        rest += chunk
    return status, hdrs, rest[:n], rest[n:]


def mask_frame(fin, op, payload, key=MASK):
    body = payload if isinstance(payload, bytes) else payload.encode()
    masked = bytes(b ^ key[i % 4] for i, b in enumerate(body))
    first = (0x80 if fin else 0) | (op & 0x0F)
    n = len(body)
    if n < 126:
        hdr = bytes([first, 0x80 | n]) + key
    elif n <= 0xFFFF:
        hdr = bytes([first, 0x80 | 126]) + struct.pack("!H", n) + key
    else:
        hdr = bytes([first, 0x80 | 127]) + struct.pack("!Q", n) + key
    return hdr + masked


def recv_frame(sock):
    head = recv_exact(sock, 2)
    op = head[0] & 0x0F
    if head[1] & 0x80:
        raise Fail("server frame is masked")
    ln = head[1] & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", recv_exact(sock, 8))[0]
    payload = recv_exact(sock, ln) if ln else b""
    return op, payload


def upgrade_req(path, key=RFC_KEY, version="13", key_line=True):
    lines = [
        "GET %s HTTP/1.1" % path,
        "Host: 127.0.0.1",
        "Upgrade: websocket",
        "Connection: Upgrade",
    ]
    if key_line:
        lines.append("Sec-WebSocket-Key: %s" % key)
    if version is not None:
        lines.append("Sec-WebSocket-Version: %s" % version)
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def expect_upgrade(sock, req, accept=RFC_ACCEPT):
    sock.sendall(req)
    status, hdrs, _body, rest = read_http(sock)
    if status != 101:
        raise Fail("status %s body follows" % status)
    got = hdrs.get(b"sec-websocket-accept", b"").decode()
    if got != accept:
        raise Fail("accept %r" % got)
    return rest


def expect_closed(sock):
    sock.settimeout(2)
    try:
        extra = sock.recv(64)
    except socket.timeout:
        raise Fail("connection stayed open")
    if extra:
        raise Fail("bytes after the response %r" % extra)


def close_code(payload):
    if len(payload) < 2:
        raise Fail("close payload %r" % payload)
    return struct.unpack("!H", payload[:2])[0]


def handshake(port, path="/ws"):
    sock = connect(port)
    rest = expect_upgrade(sock, upgrade_req(path))
    if rest:
        raise Fail("bytes after 101 %r" % rest)
    return sock


def main():
    if len(sys.argv) != 4:
        print("usage: test_ws_host.py JSON_BIN HELLO_BIN DATASET", file=sys.stderr)
        return 2
    json_bin, hello_bin, dataset = sys.argv[1:]

    def rfc_and_refusals():
        srv = Srv(json_bin, ["--dataset", dataset])
        try:
            sock = handshake(srv.port)
            sock.sendall(mask_frame(True, 0x8, struct.pack("!H", 1000)))
            op, payload = recv_frame(sock)
            if op != 0x8 or close_code(payload) != 1000:
                raise Fail("close echo op %s payload %r" % (op, payload))
            sock.close()

            sock = connect(srv.port)
            sock.sendall(upgrade_req("/ws", version="8"))
            status, _hdrs, body, _rest = read_http(sock)
            if status != 426:
                raise Fail("bad version %s %r" % (status, body))
            expect_closed(sock)
            sock.close()

            sock = connect(srv.port)
            sock.sendall(upgrade_req("/ws", key_line=False))
            status, _hdrs, body, _rest = read_http(sock)
            if status != 400:
                raise Fail("missing key %s %r" % (status, body))
            expect_closed(sock)
            sock.close()
        finally:
            if srv.stop() != 0:
                raise Fail("server exit")

    def messages():
        srv = Srv(json_bin, ["--dataset", dataset])
        try:
            sock = handshake(srv.port)
            sock.sendall(mask_frame(True, 0x1, b"hello"))
            op, payload = recv_frame(sock)
            if op != 0x1 or payload != b"hello":
                raise Fail("text %s %r" % (op, payload))
            blob = bytes(range(256))
            sock.sendall(mask_frame(True, 0x2, blob))
            op, payload = recv_frame(sock)
            if op != 0x2 or payload != blob:
                raise Fail("binary %s len %s" % (op, len(payload)))

            burst = b"".join(mask_frame(True, 0x1, b"hello") for _ in range(16))
            if sock.send(burst) != len(burst):
                raise Fail("short send of 16 frames")
            for i in range(16):
                op, payload = recv_frame(sock)
                if op != 0x1 or payload != b"hello":
                    raise Fail("echo %d %s %r" % (i, op, payload))

            sock.sendall(mask_frame(False, 0x1, b"hel") + mask_frame(True, 0x0, b"lo"))
            op, payload = recv_frame(sock)
            if op != 0x1 or payload != b"hello":
                raise Fail("fragment %s %r" % (op, payload))

            sock.sendall(mask_frame(True, 0x9, b"hi"))
            op, payload = recv_frame(sock)
            if op != 0xA or payload != b"hi":
                raise Fail("pong %s %r" % (op, payload))

            sock.sendall(mask_frame(True, 0x8, struct.pack("!H", 1000) + b"bye"))
            op, payload = recv_frame(sock)
            if op != 0x8 or close_code(payload) != 1000:
                raise Fail("close %s %r" % (op, payload))
            sock.close()

            sock = handshake(srv.port)
            sock.sendall(mask_frame(True, 0x1, b"\xff"))
            op, payload = recv_frame(sock)
            if op != 0x8 or close_code(payload) != 1007:
                raise Fail("utf-8 %s %r" % (op, payload))
            sock.close()

            sock = handshake(srv.port)
            huge = (64 << 20) + 1
            hdr = bytes([0x82, 0xFF]) + struct.pack("!Q", huge) + MASK
            sock.sendall(hdr)
            op, payload = recv_frame(sock)
            if op != 0x8 or close_code(payload) != 1009:
                raise Fail("oversize %s %r" % (op, payload))
            sock.close()
        finally:
            if srv.stop() != 0:
                raise Fail("server exit")

    def keep_alive_and_neighbors():
        srv = Srv(json_bin, ["--dataset", dataset])
        try:
            get = b"GET /baseline2?a=1&b=2 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            sock = connect(srv.port)
            sock.sendall(get)
            status, _hdrs, body, rest = read_http(sock)
            if status != 200 or body != b"3" or rest:
                raise Fail("baseline %s %r rest %r" % (status, body, rest))
            expect_upgrade(sock, upgrade_req("/ws"))
            sock.sendall(mask_frame(True, 0x1, b"after"))
            op, payload = recv_frame(sock)
            if op != 0x1 or payload != b"after":
                raise Fail("after keep-alive %s %r" % (op, payload))
            sock.close()

            sock = connect(srv.port)
            sock.sendall(get + upgrade_req("/ws"))
            status, _hdrs, body, rest = read_http(sock)
            if status != 200 or body != b"3":
                raise Fail("pipelined baseline %s %r" % (status, body))
            status, hdrs, _body, rest = read_http(sock, rest)
            if status != 101 or hdrs.get(b"sec-websocket-accept", b"").decode() != RFC_ACCEPT:
                raise Fail("pipelined upgrade %s" % status)
            if rest:
                raise Fail("bytes after pipelined 101 %r" % rest)
            sock.close()

            # A half-close with the pipelined GET and upgrade must still
            # answer the GET and complete the handshake. The HTTP close
            # is deferred so it cannot drop the held upgrade.
            sock = connect(srv.port)
            sock.sendall(get + upgrade_req("/ws"))
            sock.shutdown(socket.SHUT_WR)
            status, _hdrs, body, rest = read_http(sock)
            if status != 200 or body != b"3":
                raise Fail("pipelined+FIN baseline %s %r" % (status, body))
            status, hdrs, _body, rest = read_http(sock, rest)
            if status != 101 or hdrs.get(b"sec-websocket-accept", b"").decode() != RFC_ACCEPT:
                raise Fail("pipelined+FIN upgrade %s" % status)
            if rest:
                raise Fail("bytes after pipelined+FIN 101 %r" % rest)
            sock.close()

            sock = connect(srv.port)
            sock.sendall(b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            status, _hdrs, body, _rest = read_http(sock)
            if status != 404 or body != b"missing\n":
                raise Fail("plain /ws %s %r" % (status, body))
            sock.close()

            held = handshake(srv.port)
            try:
                other = connect(srv.port)
                other.sendall(get)
                status, _hdrs, body, _rest = read_http(other)
                other.close()
                if status != 200 or body != b"3":
                    raise Fail("http beside ws %s %r" % (status, body))

                h2 = connect(srv.port)
                settings = bytes([0, 0, 0, 0x04, 0, 0, 0, 0, 0])
                headers = bytes([0, 0, len(GET_BLOCK), 0x01, 0x05, 0, 0, 0, 1]) + GET_BLOCK
                h2.sendall(PREFACE + settings + headers)
                data = b""
                while b"missing\n" not in data:
                    chunk = h2.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > 1000000:
                        break
                h2.close()
                if b"missing\n" not in data:
                    raise Fail("h2c beside ws %r" % data[:80])
            finally:
                held.sendall(mask_frame(True, 0x1, b"still"))
                op, payload = recv_frame(held)
                if op != 0x1 or payload != b"still":
                    raise Fail("ws still open %s %r" % (op, payload))
                held.close()
        finally:
            if srv.stop() != 0:
                raise Fail("server exit")

    def no_option_and_flags():
        srv = Srv(hello_bin, [])
        try:
            sock = connect(srv.port)
            sock.sendall(upgrade_req("/ws"))
            status, _hdrs, body, _rest = read_http(sock)
            sock.close()
            if status == 101 or body != b"hello\n":
                raise Fail("hello upgrade %s %r" % (status, body))
        finally:
            if srv.stop() != 0:
                raise Fail("hello exit")

        srv = Srv(json_bin, ["--dataset", dataset, "--ws-path", "/echo"])
        try:
            sock = handshake(srv.port, "/echo")
            sock.close()
            sock = connect(srv.port)
            sock.sendall(upgrade_req("/ws"))
            status, _hdrs, body, _rest = read_http(sock)
            sock.close()
            if status != 404 or body != b"missing\n":
                raise Fail("/ws while path is /echo %s %r" % (status, body))
        finally:
            if srv.stop() != 0:
                raise Fail("ws-path server exit")

        srv = Srv(json_bin, ["--dataset", dataset], env={"MURO_HTTP_WS_PATH": "/echo"})
        try:
            sock = handshake(srv.port, "/echo")
            sock.close()
        finally:
            if srv.stop() != 0:
                raise Fail("env path server exit")

        code, out, err = run_fail(json_bin, ["--ws-path", "nope"])
        if code != 2 or b"listening" in out:
            raise Fail("bad path exit %s %r %r" % (code, out, err[:200]))
        code, out, err = run_fail(json_bin, ["--port", "9"], env={"MURO_HTTP_WS_PATH": "nope"})
        if code != 2 or b"listening" in out:
            raise Fail("bad env exit %s %r %r" % (code, out, err[:200]))
        code, out, _err = run_fail(json_bin, ["--help"])
        if code != 0 or b"--ws-path" not in out or b"MURO_HTTP_WS_PATH" not in out:
            raise Fail("help %s %r" % (code, out[:400]))

        probe = socket.socket()
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
        probe.close()
        proc = subprocess.Popen(
            [json_bin, "--bind", HOST, "--port", str(port), "--workers", "2", "--drain-ms", "200",
             "--dataset", dataset],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(),
        )
        try:
            line = read_line(proc.stdout, 3).decode("ascii", "replace").strip()
            if not line.startswith("listening "):
                raise Fail("workers banner %r" % line)
            sock = handshake(port)
            sock.sendall(mask_frame(True, 0x1, b"w"))
            op, payload = recv_frame(sock)
            sock.close()
            if op != 0x1 or payload != b"w":
                raise Fail("worker echo %s %r" % (op, payload))
        finally:
            if proc.poll() is None:
                proc.send_signal(15)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            if proc.returncode not in (0, None):
                raise Fail("workers exit %s" % proc.returncode)

    def parked_upgrade():
        get = b"GET /json/50?m=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        up = upgrade_req("/ws")

        def wait_started(sock):
            sock.setblocking(False)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(1, socket.MSG_PEEK)
                except BlockingIOError:
                    time.sleep(0.01)
                    continue
                if chunk:
                    sock.settimeout(3)
                    return
            raise Fail("response did not start")

        def finish(sock, srv):
            try:
                sock.settimeout(3)
                status, _hdrs, body, rest = read_http(sock)
                if status != 200 or len(body) < 8000:
                    raise Fail("json %s len %s" % (status, len(body)))
                status, hdrs, _body, rest = read_http(sock, rest)
                if status != 101 or hdrs.get(b"sec-websocket-accept", b"").decode() != RFC_ACCEPT:
                    raise Fail("upgrade %s" % status)
                if rest:
                    raise Fail("bytes after 101 %r" % rest[:40])
                sock.sendall(mask_frame(True, 0x1, b"parked"))
                op, payload = recv_frame(sock)
                if op != 0x1 or payload != b"parked":
                    raise Fail("echo %s %r" % (op, payload))
                sock.close()
            finally:
                if srv.stop() != 0:
                    raise Fail("server exit")

        srv = Srv(json_bin, ["--dataset", dataset])
        sock = connect_clamped(srv.port)
        sock.sendall(get + up)
        finish(sock, srv)

        srv = Srv(json_bin, ["--dataset", dataset])
        sock = connect_clamped(srv.port)
        sock.sendall(get)
        wait_started(sock)
        sock.sendall(up)
        finish(sock, srv)

    def idle_close():
        srv = Srv(json_bin, ["--dataset", dataset, "--idle-ms", "400"])
        try:
            sock = handshake(srv.port)
            sock.settimeout(3)
            t0 = time.monotonic()
            op, payload = recv_frame(sock)
            dt = time.monotonic() - t0
            if op != 0x8 or close_code(payload) != 1001 or not payload.endswith(b"idle timeout"):
                raise Fail("close %s %r after %.3fs" % (op, payload, dt))
            if dt < 0.2:
                raise Fail("closed too soon %.3fs" % dt)
            sock.settimeout(4)
            t1 = time.monotonic()
            try:
                extra = sock.recv(64)
            except socket.timeout:
                raise Fail("stayed open after close")
            if extra:
                raise Fail("bytes after close %r" % extra)
            wait = time.monotonic() - t1
            print("idle-close frame %.3fs tcp %.3fs" % (dt, wait))
            if wait < 1.0:
                raise Fail("tcp dropped too soon %.3fs" % wait)
            sock.close()
        finally:
            if srv.stop() != 0:
                raise Fail("server exit")

    def delay_then_upgrade():
        # A held /delay response is not a quiet HTTP boundary, so a
        # pipelined or mid-hold upgrade waits until the hold is released.
        # 400ms gives the mid-hold probe margin under load. The probe
        # window is 250ms from the request start, well before the hold
        # ends. finish() rejects a 200 that arrives before 300ms.
        delay = b"GET /delay/400 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        up = upgrade_req("/ws")
        probe_s = 0.25
        early_s = 0.30

        def no_upgrade_yet(sock, started):
            # The mid-hold case calls this 50ms after the /delay request.
            # A short recv or select timeout can overshoot on some
            # platforms and meet the delayed 200 at the hold deadline,
            # which is not an early write. Bound the wait from started.
            # Bytes at or after early_s are leftover for finish(), which
            # still checks the status and that the 200 is not early.
            deadline = started + probe_s
            leftover = b""
            prev = sock.gettimeout()
            now = time.monotonic()
            if now >= deadline:
                print(
                    "delay-then-upgrade: quiet window already elapsed at %.3fs"
                    % (now - started)
                )
                return leftover
            try:
                while True:
                    remain = deadline - time.monotonic()
                    if remain <= 0:
                        return leftover
                    try:
                        ready, _, _ = select.select([sock], [], [], remain)
                    except InterruptedError:
                        continue
                    if not ready:
                        continue
                    sock.settimeout(0)
                    try:
                        chunk = sock.recv(64)
                    except (socket.timeout, BlockingIOError, InterruptedError):
                        continue
                    dt = time.monotonic() - started
                    if chunk and dt >= early_s:
                        leftover = chunk
                        return leftover
                    if chunk and (b"101" in chunk or b"Switching" in chunk):
                        raise Fail("upgrade before delay released at %.3fs %r" % (dt, chunk[:80]))
                    if chunk:
                        raise Fail("bytes while hold pending at %.3fs %r" % (dt, chunk[:80]))
                    # Peer closed with no bytes; finish() will report it.
                    return leftover
            finally:
                sock.settimeout(3 if prev is None else prev)

        def finish(sock, srv, t0, leftover=b""):
            try:
                sock.settimeout(2.0)
                status, _hdrs, body, rest = read_http(sock, leftover)
                dt = time.monotonic() - t0
                if status != 200 or body != b"400":
                    raise Fail("delay %s %r after %.3fs" % (status, body, dt))
                if dt < early_s:
                    raise Fail("delay arrived too soon %.3fs" % dt)
                status, hdrs, _body, rest = read_http(sock, rest)
                if status != 101 or hdrs.get(b"sec-websocket-accept", b"").decode() != RFC_ACCEPT:
                    raise Fail("upgrade %s after delay" % status)
                if rest:
                    raise Fail("bytes after 101 %r" % rest[:40])
                sock.sendall(mask_frame(True, 0x1, b"after-delay"))
                op, payload = recv_frame(sock)
                if op != 0x1 or payload != b"after-delay":
                    raise Fail("echo %s %r" % (op, payload))
                sock.close()
            finally:
                if srv.stop() != 0:
                    raise Fail("server exit")

        srv = Srv(json_bin, ["--dataset", dataset])
        sock = connect(srv.port)
        t0 = time.monotonic()
        sock.sendall(delay + up)
        leftover = no_upgrade_yet(sock, t0)
        finish(sock, srv, t0, leftover)

        srv = Srv(json_bin, ["--dataset", dataset])
        sock = connect(srv.port)
        t0 = time.monotonic()
        sock.sendall(delay)
        time.sleep(0.05)
        sock.sendall(up)
        leftover = no_upgrade_yet(sock, t0)
        finish(sock, srv, t0, leftover)

    def idle_preopen():
        srv = Srv(json_bin, ["--dataset", dataset, "--idle-ms", "200"])
        try:
            sock = connect(srv.port)
            # Start the upgrade but do not finish the opening handshake.
            sock.sendall(
                b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            )
            sock.settimeout(1.2)
            t0 = time.monotonic()
            try:
                data = sock.recv(256)
            except socket.timeout:
                raise Fail("tcp stayed open")
            dt = time.monotonic() - t0
            if data:
                if len(data) >= 2 and (data[0] & 0x0F) == 0x8:
                    raise Fail("got Close %r after %.3fs" % (data[:20], dt))
                raise Fail("unexpected bytes %r after %.3fs" % (data[:40], dt))
            if dt < 0.1:
                raise Fail("dropped too soon %.3fs" % dt)
            sock.close()
        finally:
            if srv.stop() != 0:
                raise Fail("server exit")

    def idle_peer_close():
        srv = Srv(json_bin, ["--dataset", dataset, "--idle-ms", "200"])
        try:
            sock = handshake(srv.port)
            sock.settimeout(1.2)
            t0 = time.monotonic()
            op, payload = recv_frame(sock)
            dt = time.monotonic() - t0
            if op != 0x8 or close_code(payload) != 1001 or not payload.endswith(b"idle timeout"):
                raise Fail("close %s %r after %.3fs" % (op, payload, dt))
            if dt < 0.1:
                raise Fail("closed too soon %.3fs" % dt)
            sock.sendall(mask_frame(True, 0x8, struct.pack("!H", 1000)))
            sock.settimeout(1.0)
            t1 = time.monotonic()
            try:
                extra = sock.recv(64)
            except socket.timeout:
                raise Fail("tcp stayed open after peer close")
            wait = time.monotonic() - t1
            if extra:
                raise Fail("bytes after peer close %r" % extra)
            print("idle-peer-close frame %.3fs tcp %.3fs" % (dt, wait))
            if wait >= 0.8:
                raise Fail("tcp drop too slow %.3fs" % wait)
            sock.close()
        finally:
            if srv.stop() != 0:
                raise Fail("server exit")

    def max_message():
        def one(args, env, n, expect_close):
            srv = Srv(json_bin, ["--dataset", dataset] + args, env=env)
            try:
                sock = handshake(srv.port)
                sock.settimeout(3)
                payload = bytes((i * 131) & 0xFF for i in range(n))
                sock.sendall(mask_frame(True, 0x2, payload))
                op, got = recv_frame(sock)
                sock.close()
                if expect_close:
                    if op != 0x8 or close_code(got) != 1009:
                        raise Fail("over %s %r" % (op, got[:8]))
                elif op != 0x2 or got != payload:
                    raise Fail("echo %s len %s" % (op, len(got)))
            finally:
                if srv.stop() != 0:
                    raise Fail("server exit")

        one(["--ws-max-message", "1000"], None, 1000, False)
        one(["--ws-max-message", "1000"], None, 1001, True)
        one([], {"MURO_HTTP_WS_MAX_MESSAGE": "1000"}, 1001, True)
        code, out, err = run_fail(json_bin, ["--ws-max-message", "0"])
        if code != 2 or b"listening" in out:
            raise Fail("zero %s %r %r" % (code, out, err[:200]))
        code, out, err = run_fail(json_bin, [], env={"MURO_HTTP_WS_MAX_MESSAGE": "0"})
        if code != 2 or b"listening" in out:
            raise Fail("zero env %s %r %r" % (code, out, err[:200]))
        code, out, _err = run_fail(json_bin, ["--help"])
        if code != 0 or b"--ws-max-message" not in out or b"MURO_HTTP_WS_MAX_MESSAGE" not in out:
            raise Fail("help %s %r" % (code, out[:500]))

    def tiny_fragments():
        srv = Srv(json_bin, ["--dataset", dataset])
        try:
            sock = handshake(srv.port)
            sock.settimeout(5)
            n = 1024 * 1024
            chunk = 64
            payload = bytes((i * 131) & 0xFF for i in range(n))
            parts = []
            for off in range(0, n, chunk):
                piece = payload[off : off + chunk]
                fin = off + chunk >= n
                op = 0x2 if off == 0 else 0x0
                parts.append(mask_frame(fin, op, piece))
            blob = b"".join(parts)
            t0 = time.monotonic()
            sock.sendall(blob)
            op, got = recv_frame(sock)
            dt = time.monotonic() - t0
            sock.close()
            print("tiny-fragments %.3fs bytes %d" % (dt, len(got)))
            if op != 0x2 or got != payload:
                raise Fail("echo op %s len %s" % (op, len(got)))
            # The quadratic scan of this burst took several seconds.
            if dt >= 1.5:
                raise Fail("too slow %.3fs" % dt)
        finally:
            if srv.stop() != 0:
                raise Fail("server exit")

    check("handshake-and-refusals", rfc_and_refusals)
    check("messages", messages)
    check("keep-alive-and-neighbors", keep_alive_and_neighbors)
    check("parked-upgrade", parked_upgrade)
    check("delay-then-upgrade", delay_then_upgrade)
    check("idle-close", idle_close)
    check("idle-preopen", idle_preopen)
    check("idle-peer-close", idle_peer_close)
    check("max-message", max_message)
    check("tiny-fragments", tiny_fragments)
    check("config", no_option_and_flags)

    failed = [name for name, ok in results if not ok]
    print("ws-host: %d passed, %d failed" % (len(results) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
