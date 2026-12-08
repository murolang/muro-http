#!/usr/bin/env python3
"""Deferred responses (MuroHttpResponse.delay_ms) through c/muro-json.

usage: test_delay.py PLAIN_BIN DATASET

GET /delay/{ms} answers ms milliseconds later with ms as text/plain.
The checks follow the HttpArena async validator (body, Content-Type,
zero delay, 10 against 500, 32 overlapping distinct delays) and add
what the host owes: no response leaves before its own delay,
pipelined responses keep their order behind a held one, a peer FIN
or close cancels the hold and frees the connection, many timers run
at once on one worker, a drain still answers a held request, and an
HTTP/2 stream refuses a deferred response instead of answering early.
"""

import os
import random
import resource
import select
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"
# The server truncates its clock to 1 ms and arms the hold at
# floor(now) + delay + 1. This process samples the clock after
# sendall returns, which can be after the handler has run, so a
# response can look a little early. 5 ms covers that gap. A delay of
# 5 ms or less sits inside the same noise. A longer delay that was
# not waited still fails.
CLOCK_EARLY_MS = 5.0
results = []


def too_early(el, ms):
    return ms > CLOCK_EARLY_MS and el + CLOCK_EARLY_MS < ms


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


class Srv:
    def __init__(self, binary, dataset, args=None, drain_ms=200, env=None):
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", str(drain_ms),
             "--dataset", dataset] + (args or []),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=clean_env(env),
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

    def nfds(self):
        return len(os.listdir("/proc/%d/fd" % self.proc.pid))


def connect(port):
    s = socket.create_connection((HOST, port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def req(path):
    return ("GET %s HTTP/1.1\r\nHost: t\r\n\r\n" % path).encode()


def read_response(sock, buf=b""):
    """One Content-Length response. Returns (status, headers, body, rest)."""
    while b"\r\n\r\n" not in buf:
        d = sock.recv(65536)
        if not d:
            raise Fail("EOF before head, got %r" % buf[:200])
        buf += d
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for ln in lines[1:]:
        k, v = ln.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    n = int(headers.get("content-length", "0"))
    while len(rest) < n:
        d = sock.recv(65536)
        if not d:
            raise Fail("EOF in body")
        rest += d
    return status, headers, rest[:n], rest[n:]


def timed(port, ms):
    s = connect(port)
    try:
        t0 = time.monotonic()
        s.sendall(req("/delay/%d" % ms))
        st, h, body, _ = read_response(s)
        return st, h, body, (time.monotonic() - t0) * 1000.0
    finally:
        s.close()


def t_basic(port):
    for ms in (0, 1, 7, 37, random.randint(10, 90)):
        st, h, body, el = timed(port, ms)
        if st != 200 or body != str(ms).encode():
            raise Fail("ms %d: %d %r" % (ms, st, body))
        if h.get("content-type") != "text/plain":
            raise Fail("content-type %r" % h.get("content-type"))
        if too_early(el, ms):
            raise Fail("ms %d answered after %.2f ms" % (ms, el))
    st, _, body, el = timed(port, 0)
    if body != b"0" or el > 200:
        raise Fail("zero delay: %r after %.1f ms" % (body, el))


def t_bad(port):
    s = connect(port)
    try:
        for path in ("/delay/-1", "/delay/1x", "/delay/600001", "/delay/9999999999"):
            s.sendall(req(path))
            st, _, _, rest = read_response(s)
            if st != 400:
                raise Fail("%s: %d" % (path, st))
            if rest:
                raise Fail("extra bytes")
            # A 400 closes. Reconnect for the next one.
            s.close()
            s = connect(port)
        s.sendall(b"POST /delay/5 HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n")
        st, _, _, _ = read_response(s)
        if st != 405:
            raise Fail("POST: %d" % st)
    finally:
        s.close()


def t_tracks(port):
    _, _, _, a = timed(port, 10)
    _, _, _, b = timed(port, 500)
    if b - a < 300:
        raise Fail("10 took %.1f ms, 500 took %.1f ms" % (a, b))
    if a > 2000:
        raise Fail("10 took %.1f ms" % a)


def t_overlap(port):
    delays = random.sample(range(100, 500), 32)
    socks = []
    t0 = time.monotonic()
    for ms in delays:
        s = connect(port)
        s.sendall(req("/delay/%d" % ms))
        socks.append((s, ms, time.monotonic()))
    for s, ms, ts in socks:
        st, _, body, _ = read_response(s)
        el = (time.monotonic() - ts) * 1000.0
        if st != 200 or body != str(ms).encode():
            raise Fail("ms %d: %d %r" % (ms, st, body))
        if too_early(el, ms):
            raise Fail("ms %d answered after %.2f ms" % (ms, el))
        s.close()
    wall = (time.monotonic() - t0) * 1000.0
    # Serial would be the sum, about 9.6 s. Overlap is about the max.
    if wall > 1500:
        raise Fail("32 overlapping delays took %.0f ms" % wall)


def t_order(port):
    """A held response stays first. Responses behind it on the same
    connection, including ones with no delay, come after it, in order,
    and each delay counts from its own handler run."""
    s = connect(port)
    try:
        t0 = time.monotonic()
        s.sendall(req("/delay/300") + req("/delay/0") + req("/baseline2?a=2&b=3") +
                  req("/delay/100") + req("/json/1?m=1"))
        buf = b""
        got = []
        for _ in range(5):
            st, h, body, buf = read_response(s, buf)
            got.append((st, body, (time.monotonic() - t0) * 1000.0, h.get("content-type")))
        bodies = [g[1] for g in got[:4]]
        if bodies != [b"300", b"0", b"5", b"100"]:
            raise Fail("order %r" % bodies)
        if got[4][3] != "application/json":
            raise Fail("last %r" % (got[4][3],))
        if too_early(got[0][2], 300):
            raise Fail("first after %.1f ms" % got[0][2])
        if too_early(got[3][2], 400):
            raise Fail("second delay after %.1f ms" % got[3][2])
        if any(g[0] != 200 for g in got):
            raise Fail("status %r" % [g[0] for g in got])
    finally:
        s.close()


def read_to_eof(sock):
    buf = b""
    sock.settimeout(5)
    while True:
        d = sock.recv(65536)
        if not d:
            return buf
        buf += d


def t_close(port):
    """A held response that closes the connection (Connection: close,
    HTTP/1.0) still waits its delay, then the server closes."""
    for line, extra in (("HTTP/1.1", "Connection: close\r\n"), ("HTTP/1.0", "")):
        s = connect(port)
        try:
            t0 = time.monotonic()
            s.sendall(("GET /delay/200 %s\r\nHost: t\r\n%s\r\n" % (line, extra)).encode())
            buf = read_to_eof(s)
            el = (time.monotonic() - t0) * 1000.0
            if not buf.endswith(b"\r\n\r\n200") or too_early(el, 200):
                raise Fail("%s: %r after %.1f ms" % (line, buf[-60:], el))
        finally:
            s.close()
    # Behind an answered request in the same read: the close is held too.
    s = connect(port)
    try:
        t0 = time.monotonic()
        s.sendall(req("/delay/0") +
                  b"GET /delay/150 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        buf = read_to_eof(s)
        el = (time.monotonic() - t0) * 1000.0
        if buf.count(b"HTTP/1.1 200") != 2 or not buf.endswith(b"\r\n\r\n150") or too_early(el, 150):
            raise Fail("pipelined close: %r after %.1f ms" % (buf[-80:], el))
    finally:
        s.close()


def t_short_writes(binary, dataset):
    """MURO_TEST_WRITE_LIMIT makes every socket write short, so held
    spans meet the batch tail: order and timing still hold."""
    srv = Srv(binary, dataset, env={"MURO_TEST_WRITE_LIMIT": "37"})
    try:
        t_order(srv.port)
        t_close(srv.port)
        t_overlap(srv.port)
    finally:
        if srv.stop() != 0:
            raise Fail("exit %s" % srv.proc.returncode)


def t_cancel_fin(port):
    """A FIN while held cancels: the server closes without a response,
    long before the delay."""
    s = connect(port)
    try:
        t0 = time.monotonic()
        s.sendall(req("/delay/5000"))
        time.sleep(0.05)
        s.shutdown(socket.SHUT_WR)
        s.settimeout(3)
        d = s.recv(4096)
        el = (time.monotonic() - t0) * 1000.0
        if d:
            raise Fail("response after FIN: %r" % d[:60])
        if el > 1500:
            raise Fail("close took %.0f ms" % el)
    finally:
        s.close()


def t_cancel_close(srv):
    """Clients that close while held free their connections at once,
    and the worker keeps serving."""
    port = srv.port
    st, _, _, _ = timed(port, 0)
    time.sleep(0.1)
    base = srv.nfds()
    socks = [connect(port) for _ in range(50)]
    for s in socks:
        s.sendall(req("/delay/10000"))
    time.sleep(0.2)
    held = srv.nfds()
    if held < base + 50:
        raise Fail("expected 50 held connections: base %d held %d" % (base, held))
    for s in socks:
        s.close()
    deadline = time.monotonic() + 2.0
    while srv.nfds() > base and time.monotonic() < deadline:
        time.sleep(0.02)
    if srv.nfds() > base:
        raise Fail("connections still open: base %d now %d" % (base, srv.nfds()))
    st, _, body, el = timed(port, 5)
    if st != 200 or body != b"5":
        raise Fail("after cancel: %d %r" % (st, body))


def t_many(port, conns, rounds):
    """conns connections, each with rounds sequential random delays,
    all in flight at once on one worker."""
    sel = selectors.DefaultSelector()
    state = {}
    t0 = time.monotonic()
    total = 0
    for i in range(conns):
        s = socket.socket()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.connect((HOST, port))
        s.setblocking(False)
        ms = random.randint(10, 200)
        s.send(req("/delay/%d" % ms))
        state[s] = [ms, time.monotonic(), b"", rounds]
        sel.register(s, selectors.EVENT_READ)
    done = 0
    while done < conns:
        if time.monotonic() - t0 > 30:
            raise Fail("stalled: %d of %d connections finished" % (done, conns))
        for key, _ in sel.select(timeout=1.0):
            s = key.fileobj
            st = state[s]
            d = s.recv(65536)
            if not d:
                raise Fail("server closed a connection")
            st[2] += d
            if b"\r\n\r\n" not in st[2]:
                continue
            head, rest = st[2].split(b"\r\n\r\n", 1)
            want = str(st[0]).encode()
            if len(rest) < len(want):
                continue
            el = (time.monotonic() - st[1]) * 1000.0
            if not head.startswith(b"HTTP/1.1 200") or rest != want:
                raise Fail("bad response %r %r" % (head[:40], rest))
            if too_early(el, st[0]):
                raise Fail("ms %d answered after %.2f ms" % (st[0], el))
            total += 1
            st[3] -= 1
            if st[3] == 0:
                sel.unregister(s)
                s.close()
                done += 1
                continue
            st[0] = random.randint(10, 200)
            st[1] = time.monotonic()
            st[2] = b""
            s.send(req("/delay/%d" % st[0]))
    wall = time.monotonic() - t0
    # Serial would be conns * rounds * ~105 ms.
    if wall > 10:
        raise Fail("%d requests took %.1f s" % (total, wall))


def t_drain(binary, dataset):
    """SIGTERM while a response is held: the drain waits for it."""
    srv = Srv(binary, dataset, drain_ms=2000)
    try:
        s = connect(srv.port)
        t0 = time.monotonic()
        s.sendall(req("/delay/300"))
        time.sleep(0.05)
        srv.proc.send_signal(15)
        st, _, body, _ = read_response(s)
        el = (time.monotonic() - t0) * 1000.0
        s.close()
        if st != 200 or body != b"300" or too_early(el, 300):
            raise Fail("%d %r after %.1f ms" % (st, body, el))
        rc = srv.proc.wait(timeout=5)
        if rc != 0:
            raise Fail("exit %d" % rc)
    finally:
        srv.stop()


def t_h2_refuses(port):
    """HTTP/2 (h2c prior knowledge) does not defer: the stream is
    refused with 500 or RST_STREAM, quickly, and never answered
    with the delayed body."""
    curl = shutil.which("curl")
    if not curl:
        print("SKIP h2 refuses: no curl")
        return
    feat = subprocess.run([curl, "-V"], capture_output=True, text=True).stdout
    if "HTTP2" not in feat:
        print("SKIP h2 refuses: curl without HTTP/2")
        return
    body = os.path.join(tempfile.gettempdir(), "muro-delay-h2-refuse-%d" % os.getpid())
    t0 = time.monotonic()
    try:
        p = subprocess.run([curl, "-s", "--http2-prior-knowledge", "-o", body, "-w", "%{http_code}",
                            "--max-time", "5", "http://%s:%d/delay/2000" % (HOST, port)],
                           capture_output=True)
        try:
            data = open(body, "rb").read()
        except OSError:
            data = b""
    finally:
        try:
            os.unlink(body)
        except OSError:
            pass
    el = time.monotonic() - t0
    code = p.stdout.decode("ascii", "replace").strip()
    if data.startswith(b"2000") or code == "200":
        raise Fail("HTTP/2 answered a deferred response: code %s %r" % (code, data[:40]))
    rst = p.returncode != 0 and code in ("", "0", "000")
    if code != "500" and not rst:
        raise Fail("HTTP/2 refusal was code %s rc %d %r, not 500 or RST_STREAM"
                   % (code, p.returncode, data[:40]))
    if el > 1.5:
        raise Fail("HTTP/2 refusal took %.1f s" % el)
    p = subprocess.run([curl, "-s", "--http2-prior-knowledge", "-o", "-", "--max-time", "5",
                        "http://%s:%d/delay/0" % (HOST, port)], capture_output=True)
    if p.returncode != 0 or p.stdout != b"0":
        raise Fail("HTTP/2 /delay/0: rc %d %r" % (p.returncode, p.stdout[:40]))


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    binary, dataset = sys.argv[1], sys.argv[2]
    random.seed(os.environ.get("MURO_TEST_SEED") or time.time_ns())
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 4096
    if hard != resource.RLIM_INFINITY:
        want = min(want, hard)
    if soft != resource.RLIM_INFINITY and soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    conns = max(16, min(1000, want // 2 - 64))
    srv = Srv(binary, dataset, ["--max-connections", "1024"])
    try:
        port = srv.port
        check("basic", lambda: t_basic(port))
        check("bad", lambda: t_bad(port))
        check("tracks parameter", lambda: t_tracks(port))
        check("32 overlapping", lambda: t_overlap(port))
        check("pipelined order", lambda: t_order(port))
        check("held close", lambda: t_close(port))
        check("cancel on FIN", lambda: t_cancel_fin(port))
        if os.path.isdir("/proc/%d/fd" % srv.proc.pid):
            check("cancel on close", lambda: t_cancel_close(srv))
        else:
            print("SKIP cancel on close: no /proc")
        check("many timers (%d connections)" % conns, lambda: t_many(port, conns, 3))
        check("h2 refuses", lambda: t_h2_refuses(port))
        if srv.proc.poll() is not None:
            results.append(("alive", False))
            print("FAIL alive: server exited %s" % srv.proc.returncode)
    finally:
        rc = srv.stop()
        err = srv.proc.stderr.read().decode("utf-8", "replace") if srv.proc.stderr else ""
        if rc != 0:
            results.append(("exit", False))
            print("FAIL exit %s stderr %s" % (rc, err[-2000:]))
        for bad in ("AddressSanitizer", "runtime error", "LeakSanitizer"):
            if bad in err:
                results.append(("sanitizer", False))
                print("FAIL sanitizer: %s" % err[-3000:])
                break
    check("drain answers a held request", lambda: t_drain(binary, dataset))
    check("short writes", lambda: t_short_writes(binary, dataset))
    failed = [n for n, ok in results if not ok]
    if failed:
        print("%d failed: %s" % (len(failed), ", ".join(failed)))
        return 1
    print("OK %d checks" % len(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
