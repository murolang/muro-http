#!/usr/bin/env python3
"""Loop delay-then-upgrade with MURO_HTTP_TRACE_HOLD traces on stderr.

usage: trace_delay_upgrade.py JSON_BIN DATASET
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


class Fail(Exception):
    pass


def upgrade_req(path):
    return (
        b"GET " + path.encode() + b" HTTP/1.1\r\n"
        b"Host: 127.0.0.1\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Key: " + RFC_KEY.encode() + b"\r\n"
        b"Sec-WebSocket-Version: 13\r\n\r\n"
    )


class Srv:
    def __init__(self, binary, args, env=None):
        # Inherit stderr so hold-trace lines are not blocked on a pipe.
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", "200"] + args,
            stdout=subprocess.PIPE,
            stderr=None,
            env=env,
        )
        ready, _, _ = select.select([self.proc.stdout], [], [], 3)
        if not ready:
            self.stop()
            raise Fail("no banner")
        line = self.proc.stdout.readline().decode("ascii", "replace").strip()
        if not line.startswith("listening "):
            self.stop()
            raise Fail("banner %r" % line)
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


def connect(port):
    sock = socket.create_connection((HOST, port), timeout=3)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(3)
    return sock


def read_http(sock, buf=b""):
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise Fail("eof before headers, have %r" % buf[:120])
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    parts = lines[0].split()
    status = int(parts[1])
    hdrs = {}
    for ln in lines[1:]:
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
    hdr = bytes([(0x80 if fin else 0) | op, 0x80 | len(payload)]) + key
    return hdr + bytes(b ^ key[i & 3] for i, b in enumerate(payload))


def recv_frame(sock):
    head = b""
    while len(head) < 2:
        chunk = sock.recv(2 - len(head))
        if not chunk:
            raise Fail("eof frame head")
        head += chunk
    ln = head[1] & 0x7F
    while len(head) < 2 + (2 if ln == 126 else 0):
        head += sock.recv(1)
    if ln == 126:
        ln = struct.unpack("!H", head[2:4])[0]
        want = 4 + ln
    else:
        want = 2 + ln
    while len(head) < want:
        head += sock.recv(want - len(head))
    off = 4 if (head[1] & 0x7F) == 126 else 2
    return head[0] & 0x0F, head[off:]


def no_upgrade_yet(sock, t0):
    deadline = time.monotonic() + 0.08
    while True:
        remain = deadline - time.monotonic()
        if remain <= 0:
            return
        ready, _, _ = select.select([sock], [], [], remain)
        if not ready:
            return
        sock.settimeout(0)
        try:
            chunk = sock.recv(64)
        except (socket.timeout, BlockingIOError):
            continue
        dt = time.monotonic() - t0
        if chunk:
            raise Fail("bytes at %.3fs while hold pending %r" % (dt, chunk[:80]))
        return


def finish(sock, t0):
    sock.settimeout(1.5)
    status, _hdrs, body, rest = read_http(sock)
    dt = time.monotonic() - t0
    if status != 200 or body != b"200":
        raise Fail("delay %s %r after %.3fs" % (status, body, dt))
    if dt < 0.15:
        raise Fail("delay arrived too soon %.3fs" % dt)
    status, hdrs, _body, rest = read_http(sock, rest)
    if status != 101 or hdrs.get(b"sec-websocket-accept", b"").decode() != RFC_ACCEPT:
        raise Fail("upgrade %s after delay" % status)
    sock.sendall(mask_frame(True, 0x1, b"after-delay"))
    op, payload = recv_frame(sock)
    if op != 0x1 or payload != b"after-delay":
        raise Fail("echo %s %r" % (op, payload))
    sock.close()
    return dt


def one_together(json_bin, dataset, env):
    delay = b"GET /delay/200 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    srv = Srv(json_bin, ["--dataset", dataset], env=env)
    try:
        sock = connect(srv.port)
        t0 = time.monotonic()
        sock.sendall(delay + upgrade_req("/ws"))
        no_upgrade_yet(sock, t0)
        return finish(sock, t0)
    finally:
        srv.stop()


def one_split(json_bin, dataset, env):
    delay = b"GET /delay/200 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    srv = Srv(json_bin, ["--dataset", dataset], env=env)
    try:
        sock = connect(srv.port)
        t0 = time.monotonic()
        sock.sendall(delay)
        time.sleep(0.05)
        sock.sendall(upgrade_req("/ws"))
        no_upgrade_yet(sock, t0)
        return finish(sock, t0)
    finally:
        srv.stop()


def clean_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("MURO_")}
    env["MURO_HTTP_TRACE_HOLD"] = "1"
    return env


def main():
    if len(sys.argv) != 3:
        print("usage: trace_delay_upgrade.py JSON_BIN DATASET", file=sys.stderr)
        return 2
    json_bin, dataset = sys.argv[1:]
    env = clean_env()
    fails = 0
    loops = int(os.environ.get("TRACE_HOLD_LOOPS", "30"))
    for i in range(loops):
        for name, fn in (("together", one_together), ("split", one_split)):
            print("client-loop %d %s start" % (i + 1, name), flush=True)
            try:
                dt = fn(json_bin, dataset, env)
                print("client-loop %d %s PASS delay=%.3fs" % (i + 1, name, dt), flush=True)
            except Exception as e:
                fails += 1
                print("client-loop %d %s FAIL %s: %s" % (i + 1, name, type(e).__name__, e), flush=True)
    # A few full test_ws_host runs, matching c-check order around this test.
    testdir = os.path.dirname(os.path.abspath(json_bin))
    hello = os.path.join(testdir, "muro-hello")
    tws = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_ws_host.py")
    if os.path.exists(hello) and os.path.exists(tws):
        full_env = clean_env()
        for i in range(5):
            print("client-full %d start" % (i + 1), flush=True)
            p = subprocess.run(
                [sys.executable, tws, json_bin, hello, dataset],
                env=full_env,
            )
            if p.returncode != 0:
                fails += 1
                print("client-full %d FAIL rc=%s" % (i + 1, p.returncode), flush=True)
            else:
                print("client-full %d PASS" % (i + 1), flush=True)
    print("trace-delay-upgrade: %d fails after %d together+split loops" % (fails, loops), flush=True)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
