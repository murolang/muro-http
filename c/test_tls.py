#!/usr/bin/env python3
"""HTTPS and ALPN against a -tls build of the hello server.

usage: test_tls.py [--conformance-only] TLS_BIN [PLAIN_BIN]

Makes a throwaway self-signed P-256 certificate with the openssl
CLI, then checks on the wire: startup refusals for a bad certificate
or key, GET and POST (Content-Length, chunked, and bodies past the
streaming threshold, bodyLimit, 16384 by default), keep-alive reuse and pipelining,
ALPN (Python, openssl s_client, curl), TLS 1.2 as the floor,
rejection of plain HTTP and junk on the TLS port, a stalled handshake
that does not hold up other connections, close_notify on close,
workers, and drain. Then it runs c/test_conformance.py over HTTPS,
and once more over plain HTTP on the same binary without the TLS
flags. PLAIN_BIN, if given, must refuse the TLS flags.
"""

import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_conformance as conf  # noqa: E402

HOST = "127.0.0.1"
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


def make_certs(d):
    def gen(stem):
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                "-days", "1", "-subj", "/CN=127.0.0.1",
                "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", os.path.join(d, stem + ".key"),
                "-out", os.path.join(d, stem + ".pem"),
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        return os.path.join(d, stem + ".pem"), os.path.join(d, stem + ".key")

    return gen("server"), gen("other")


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("MURO_")}
    env.update(extra or {})
    return env


class Srv:
    def __init__(self, binary, args, env=None):
        self.proc = subprocess.Popen(
            [binary, "--bind", HOST, "--port", "0", "--drain-ms", "300"] + args,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env(env),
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


def client_ctx(alpn=("http/1.1",), maxv=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn is not None:
        ctx.set_alpn_protocols(list(alpn))
    if maxv is not None:
        ctx.maximum_version = maxv
    return ctx


def tls_conn(port, ctx=None, timeout=3):
    raw = socket.create_connection((HOST, port), timeout=timeout)
    try:
        return (ctx or client_ctx()).wrap_socket(raw, suppress_ragged_eofs=False)
    except Exception:
        raw.close()
        raise


def read_resp(s, buf=b""):
    """One response off s. Returns (status, headers, body, rest)."""
    while b"\r\n\r\n" not in buf:
        b = s.recv(65536)
        if not b:
            raise Fail("eof before headers")
        buf += b
    head, buf = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        k, v = ln.split(b":", 1)
        hdrs[k.strip().lower().decode()] = v.strip().decode()
    if "content-length" in hdrs:
        n = int(hdrs["content-length"])
        while len(buf) < n:
            b = s.recv(65536)
            if not b:
                raise Fail("short body")
            buf += b
        return status, hdrs, buf[:n], buf[n:]
    if hdrs.get("transfer-encoding", "").lower() == "chunked":
        body = b""
        while True:
            while b"\r\n" not in buf:
                buf += s.recv(65536)
            line, buf = buf.split(b"\r\n", 1)
            size = int(line.split(b";")[0], 16)
            while len(buf) < size + 2:
                buf += s.recv(65536)
            body += buf[:size]
            buf = buf[size + 2:]
            if size == 0:
                return status, hdrs, body, buf
    raise Fail("no length")


def expect(s, status, body=None, buf=b""):
    st, h, b, rest = read_resp(s, buf)
    if st != status:
        raise Fail("status %d %r" % (st, b[:60]))
    if body is not None and b != body:
        raise Fail("body %d bytes, want %d" % (len(b), len(body)))
    return rest


def get(path="/", close=False):
    c = "Connection: close\r\n" if close else ""
    return ("GET %s HTTP/1.1\r\nHost: t\r\n%s\r\n" % (path, c)).encode()


def post_cl(body, path="/echo"):
    return b"POST %s HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\n\r\n" % (path.encode(), len(body)) + body


def post_chunked(body, path="/echo", piece=7000):
    out = b"POST %s HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n" % path.encode()
    for i in range(0, len(body), piece):
        part = body[i:i + piece]
        out += b"%x\r\n" % len(part) + part + b"\r\n"
    return out + b"0\r\n\r\n"


def closed_without_http(port, payload, wait=3.0):
    """Raw TCP. True when the server closes without an HTTP status."""
    s = socket.create_connection((HOST, port), timeout=wait)
    try:
        s.sendall(payload)
        got = b""
        end = time.monotonic() + wait
        while time.monotonic() < end:
            try:
                b = s.recv(4096)
            except ConnectionResetError:
                break
            if not b:
                break
            got += b
        else:
            raise Fail("still open after %.1fs" % wait)
        if got.startswith(b"HTTP/"):
            raise Fail("answered HTTP %r" % got[:40])
        return got
    finally:
        s.close()


def s_client(port, *args):
    p = subprocess.run(
        ["openssl", "s_client", "-connect", "%s:%d" % (HOST, port), "-ign_eof"] + list(args),
        input=b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10,
    )
    return p.returncode, p.stdout.decode("latin1")


def run_startup(tls_bin, plain_bin, cert, key, ocert, okey):
    def refuses(args, needle, binary=tls_bin, code=2):
        p = subprocess.run([binary, "--port", "0"] + args, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=clean_env(), timeout=10)
        err = p.stderr.decode("latin1")
        if p.returncode != code:
            raise Fail("exit %d, want %d: %r" % (p.returncode, code, err))
        if needle not in err:
            raise Fail("stderr %r" % err)
        if b"listening" in p.stdout:
            raise Fail("listened")

    check("start-missing-cert", lambda: refuses(["--tls-cert", "/nonexistent.pem", "--tls-key", key],
                                                "cannot load certificate"))
    check("start-missing-key", lambda: refuses(["--tls-cert", cert, "--tls-key", "/nonexistent.key"],
                                               "cannot load key"))
    check("start-key-mismatch", lambda: refuses(["--tls-cert", cert, "--tls-key", okey],
                                                "mismatch"))
    check("start-cert-without-key", lambda: refuses(["--tls-cert", cert], "go together"))
    check("start-key-is-not-pem", lambda: refuses(["--tls-cert", cert, "--tls-key", cert],
                                                  "cannot load key"))
    if plain_bin:
        check("plain-build-refuses-tls", lambda: refuses(["--tls-cert", cert, "--tls-key", key],
                                                         "need a -tls build", binary=plain_bin, code=1))

    def via_env():
        srv = Srv(tls_bin, [], env={"MURO_HTTP_TLS_CERT": cert, "MURO_HTTP_TLS_KEY": key})
        try:
            s = tls_conn(srv.port)
            s.sendall(get())
            expect(s, 200, b"hello\n")
            s.close()
        finally:
            if srv.stop() != 0:
                raise Fail("exit %r" % srv.proc.returncode)

    check("start-from-env", via_env)


def run_wire(tls_bin, cert, key):
    srv = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key, "--idle-ms", "1500",
                        "--max-connections", "64"])
    port = srv.port
    try:
        def https_get():
            s = tls_conn(port)
            if s.version() not in ("TLSv1.2", "TLSv1.3"):
                raise Fail(s.version())
            s.sendall(get())
            st, h, b, _ = read_resp(s)
            if st != 200 or b != b"hello\n" or "date" not in h:
                raise Fail("%d %r %r" % (st, h, b))
            s.close()

        check("https-get", https_get)

        def echo(req, body):
            s = tls_conn(port)
            s.sendall(req)
            expect(s, 200, body)
            s.close()

        small = b"name=muro&x=1"
        big = os.urandom(60000)
        check("https-post-content-length", lambda: echo(post_cl(small), small))
        check("https-post-chunked", lambda: echo(post_chunked(small), small))
        check("https-post-streamed-content-length-60000", lambda: echo(post_cl(big), big))
        check("https-post-streamed-chunked-60000", lambda: echo(post_chunked(big), big))
        check("https-post-discard-1mib", lambda: echo(post_cl(os.urandom(1 << 20), "/"), b"hello\n"))

        def keepalive():
            s = tls_conn(port)
            for i in range(100):
                body = b"n=%d" % i
                s.sendall(get() if i % 2 else post_cl(body))
                expect(s, 200, b"hello\n" if i % 2 else body)
            s.close()

        check("https-keepalive-100-on-one-connection", keepalive)

        def pipeline():
            s = tls_conn(port)
            s.sendall(get() + post_cl(b"abc") + post_chunked(b"defgh") + get())
            rest = expect(s, 200, b"hello\n")
            rest = expect(s, 200, b"abc", rest)
            rest = expect(s, 200, b"defgh", rest)
            rest = expect(s, 200, b"hello\n", rest)
            if rest:
                raise Fail("extra %r" % rest[:40])
            s.close()

        check("https-pipeline-4", pipeline)

        def pipeline_many():
            s = tls_conn(port)
            s.sendall(get() * 300)
            rest = b""
            for _ in range(300):
                rest = expect(s, 200, b"hello\n", rest)
            s.close()

        check("https-pipeline-300-in-one-write", pipeline_many)

        def close_notify():
            s = tls_conn(port)
            s.sendall(get(close=True))
            st, h, b, rest = read_resp(s)
            if h.get("connection", "").lower() != "close":
                raise Fail("connection %r" % h.get("connection"))
            # suppress_ragged_eofs=False: a bare TCP close raises.
            b = s.recv(100)
            if rest or b:
                raise Fail("bytes after close %r" % (rest + b))
            s.close()

        check("https-close-sends-close-notify", close_notify)

        def alpn_h1(offer, want):
            s = tls_conn(port, client_ctx(alpn=offer))
            got = s.selected_alpn_protocol()
            if got != want:
                raise Fail("alpn %r, want %r" % (got, want))
            s.sendall(get())
            expect(s, 200, b"hello\n")
            s.close()

        def alpn_h2(offer):
            s = tls_conn(port, client_ctx(alpn=offer))
            got = s.selected_alpn_protocol()
            s.close()
            if got != "h2":
                raise Fail("alpn %r" % got)

        check("alpn-http/1.1", lambda: alpn_h1(("http/1.1",), "http/1.1"))
        check("alpn-h2-preferred", lambda: alpn_h2(("h2", "http/1.1")))
        check("alpn-none-still-http/1.1", lambda: alpn_h1(None, None))
        check("alpn-h2-only", lambda: alpn_h2(("h2",)))

        def sc_alpn():
            rc, out = s_client(port, "-alpn", "http/1.1")
            if "ALPN protocol: http/1.1" not in out or "hello" not in out:
                raise Fail("rc %d %r" % (rc, out[-400:]))

        check("openssl-s_client-alpn-http/1.1", sc_alpn)

        def sc_version(flag, ok):
            extra = ["-cipher", "DEFAULT:@SECLEVEL=0"] if not ok else []
            rc, out = s_client(port, flag, *extra)
            served = "hello" in out
            if served != ok:
                raise Fail("served=%s rc %d %r" % (served, rc, out[-300:]))

        check("tls1.2-accepted", lambda: sc_version("-tls1_2", True))
        check("tls1.3-accepted", lambda: sc_version("-tls1_3", True))
        check("tls1.1-refused", lambda: sc_version("-tls1_1", False))

        if shutil.which("curl"):
            def curl(args, want):
                p = subprocess.run(["curl", "-sk", "-w", "\n%{http_version} %{http_code}"] + args +
                                   ["https://%s:%d/" % (HOST, port)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
                if p.stdout != want:
                    raise Fail("%r %r" % (p.stdout, p.stderr))

            def curl_default():
                ver = subprocess.run(["curl", "-V"], stdout=subprocess.PIPE, timeout=10).stdout
                if b"HTTP2" in ver:
                    curl([], b"hello\n\n2 200")
                else:
                    curl([], b"hello\n\n1.1 200")

            check("curl-http1.1", lambda: curl(["--http1.1"], b"hello\n\n1.1 200"))
            check("curl-default-alpn", curl_default)

        def plain_http():
            closed_without_http(port, get())

        check("plain-http-on-tls-port-closed", plain_http)
        check("junk-on-tls-port-closed", lambda: closed_without_http(port, os.urandom(512)))

        def stalled():
            raw = socket.create_connection((HOST, port), timeout=5)
            raw.sendall(b"\x16\x03\x01\x02\x00\x01")  # a ClientHello that never ends
            t0 = time.monotonic()
            s = tls_conn(port)
            s.sendall(get())
            expect(s, 200, b"hello\n")
            s.close()
            if time.monotonic() - t0 > 0.5:
                raise Fail("slow while another handshake stalls")
            raw.settimeout(4)
            t0 = time.monotonic()
            if raw.recv(100):
                raise Fail("bytes on stalled handshake")
            waited = time.monotonic() - t0
            raw.close()
            if waited > 3.0:
                raise Fail("stalled handshake held %.1fs" % waited)

        check("stalled-handshake-isolated-and-expires", stalled)

        def concurrent():
            errs = []

            def worker(k):
                try:
                    s = tls_conn(port)
                    for i in range(20):
                        body = b"%d-%d" % (k, i)
                        s.sendall(post_cl(body))
                        expect(s, 200, body)
                    s.close()
                except Exception as e:
                    errs.append(repr(e))

            ts = [threading.Thread(target=worker, args=(k,)) for k in range(24)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            if errs:
                raise Fail("%d errors: %s" % (len(errs), errs[0]))

        check("https-24-connections-x-20-requests", concurrent)
        check("https-get-after-bad-clients", https_get)
    finally:
        rc = srv.stop()
    check("drain-exit-0", lambda: None if rc == 0 else (_ for _ in ()).throw(Fail("exit %r" % rc)))


def run_small_buffer(tls_bin, cert, key):
    """MURO_TEST_IN_CAP=256: a TLS record outruns the receive buffer,
    so decrypted bytes wait inside the transport after the socket has
    drained. The host must still read them."""
    srv = Srv(tls_bin, ["--tls-cert", cert, "--tls-key", key],
              env={"MURO_TEST_IN_CAP": "256"})
    try:
        def go():
            s = tls_conn(srv.port)
            s.sendall(get() * 120)
            rest = b""
            for _ in range(120):
                rest = expect(s, 200, b"hello\n", rest)
            body = os.urandom(20000)
            s.sendall(post_cl(body))
            expect(s, 200, body)
            s.close()

        check("pending-record-bytes-small-buffer", go)
    finally:
        srv.stop()


def run_workers(tls_bin, cert, key):
    s0 = socket.socket()
    s0.bind((HOST, 0))
    port = s0.getsockname()[1]
    s0.close()
    p = subprocess.Popen([tls_bin, "--bind", HOST, "--port", str(port), "--workers", "2",
                          "--drain-ms", "300", "--tls-cert", cert, "--tls-key", key],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=clean_env())
    try:
        def go():
            for _ in range(2):
                line = p.stdout.readline()
                if not line.startswith(b"listening"):
                    raise Fail("banner %r" % line)
            for _ in range(16):
                s = tls_conn(port)
                s.sendall(get(close=True))
                expect(s, 200, b"hello\n")
                s.close()

        check("https-workers-2", go)
    finally:
        p.send_signal(15)
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def write_log_counts_once(path):
    nwrite = 0
    total = 0
    try:
        with open(path, "r", encoding="ascii", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                nwrite += 1
                total += int(line)
    except FileNotFoundError:
        return 0, 0
    return nwrite, total


def write_log_counts(path):
    """The server appends a log line after its write returns, so a
    client that has read the whole reply can look before the last
    line is there (slow under sanitizers). Read until the log exists
    and has stopped growing for two reads 20 ms apart, matching
    read_log in c/test_pipebatch.c."""
    prev_n = -1
    prev_total = 0
    nwrite = total = 0
    for _ in range(100):
        nwrite, total = write_log_counts_once(path)
        if nwrite > 0 and nwrite == prev_n and total == prev_total:
            return nwrite, total
        prev_n, prev_total = nwrite, total
        time.sleep(0.02)
    return write_log_counts_once(path)


def run_pipebatch(tls_bin, cert, key):
    """Pipelined HTTPS: one burst is fewer SSL_write calls than responses.
    A write limit still delivers every body."""
    req = get()

    def burst():
        log = tempfile.NamedTemporaryFile(prefix="muro-tls-wlog-", delete=False)
        log.close()
        srv = Srv(
            tls_bin,
            ["--tls-cert", cert, "--tls-key", key, "--idle-ms", "5000"],
            env={"MURO_TEST_WRITE_LOG": log.name},
        )
        rc = 1
        try:
            s = tls_conn(srv.port)
            s.sendall(req * 16)
            rest = b""
            for _ in range(16):
                rest = expect(s, 200, b"hello\n", rest)
            if rest:
                raise Fail("extra %r" % rest[:40])
            s.close()
            nwrite, total = write_log_counts(log.name)
            if not (0 < nwrite < 16):
                raise Fail("writes %d" % nwrite)
            if total <= 0:
                raise Fail("write log empty")
        finally:
            rc = srv.stop()
            os.unlink(log.name)
        if rc != 0:
            raise Fail("server exit %s" % rc)

    def partial():
        srv = Srv(
            tls_bin,
            ["--tls-cert", cert, "--tls-key", key, "--idle-ms", "5000"],
            env={"MURO_TEST_WRITE_LIMIT": "7"},
        )
        rc = 1
        try:
            s = tls_conn(srv.port)
            s.sendall(req * 8)
            rest = b""
            for _ in range(8):
                rest = expect(s, 200, b"hello\n", rest)
            if rest:
                raise Fail("extra %r" % rest[:40])
            s.close()
        finally:
            rc = srv.stop()
        if rc != 0:
            raise Fail("server exit %s" % rc)

    count_bin = os.path.join(
        os.path.dirname(tls_bin), os.path.basename(tls_bin).replace("muro-hello", "muro-count")
    )

    def counted(env, total, rcvbuf=None, pause=0.0, big_all=False):
        """c/muro-count numbers each handler run in the body. Every
        response must carry the next number, once, in order, even when
        the socket takes the burst in pieces."""
        srv = Srv(count_bin, ["--tls-cert", cert, "--tls-key", key, "--idle-ms", "20000"], env=env)
        rc = 1
        try:
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if rcvbuf:
                raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            raw.settimeout(10)
            raw.connect((HOST, srv.port))
            s = client_ctx().wrap_socket(raw, suppress_ragged_eofs=False)
            s.sendall(b"".join(get("/big" if big_all or i % 3 == 1 else "/") for i in range(total)))
            time.sleep(pause)
            rest = b""
            for i in range(1, total + 1):
                st, _, body, rest = read_resp(s, rest)
                if st != 200 or not body.startswith(b"n=%d\n" % i):
                    raise Fail("response %d: %d %r" % (i, st, body[:12]))
            if rest:
                raise Fail("extra %r" % rest[:40])
            # One more request is n=total+1 only if no handler ran twice.
            s.sendall(get())
            st, _, body, rest = read_resp(s)
            if st != 200 or body != b"n=%d\n" % (total + 1):
                raise Fail("after burst: %d %r" % (st, body[:12]))
            s.close()
        finally:
            rc = srv.stop()
        if rc != 0:
            raise Fail("server exit %s" % rc)

    check("https-pipeline-batch-16", burst)
    check("https-pipeline-write-limit", partial)
    check("https-pipeline-count-write-limit", lambda: counted({"MURO_TEST_WRITE_LIMIT": "7"}, 12))
    check("https-pipeline-count-stalled-reader", lambda: counted({}, 1500, rcvbuf=2048, pause=0.5, big_all=True))


def run_conformance(tls_bin, cert, key):
    conf.results.clear()
    rc = conf.main(["--tls", cert, key, tls_bin])
    https = (sum(1 for r in conf.results if r[1] == "pass"), len(conf.results))
    conf.results.clear()
    conf.TLS = None
    rc2 = conf.main([tls_bin])
    plain = (sum(1 for r in conf.results if r[1] == "pass"), len(conf.results))
    print("conformance over HTTPS: %d/%d" % https)
    print("conformance over plain HTTP on the same binary: %d/%d" % plain)
    return rc or rc2


def main():
    args = sys.argv[1:]
    only = False
    if args and args[0] == "--conformance-only":
        only = True
        args = args[1:]
    if not args:
        print(__doc__)
        return 2
    tls_bin = args[0]
    plain_bin = args[1] if len(args) > 1 else None
    if not shutil.which("openssl"):
        print("FAIL openssl CLI not found; it makes the test certificate")
        return 1
    d = tempfile.mkdtemp(prefix="muro-tls-")
    try:
        (cert, key), (ocert, okey) = make_certs(d)
        rc = 0
        if not only:
            run_startup(tls_bin, plain_bin, cert, key, ocert, okey)
            run_wire(tls_bin, cert, key)
            run_pipebatch(tls_bin, cert, key)
            run_small_buffer(tls_bin, cert, key)
            run_workers(tls_bin, cert, key)
            passed = sum(1 for r in results if r[1])
            print("tls cases: %d passed, %d failed" % (passed, len(results) - passed))
            if passed != len(results):
                rc = 1
        if run_conformance(tls_bin, cert, key):
            rc = 1
        return rc
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
