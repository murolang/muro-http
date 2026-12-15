#!/usr/bin/env python3
"""Four HttpArena listeners in c/muro-arena.

usage: test_arena.py BIN DATASET

Starts one process on unprivileged ports with a throwaway certificate
and a temp static directory. Checks each port, using HTTP/2 on the
cleartext h2c port and the TLS h2 port when curl can speak it.
"""

import gzip
import json
import os
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HOST = "127.0.0.1"
PAIRS = ((1, 3), (5, 7), (10, 2), (15, 5), (25, 4), (40, 8), (50, 6))
GZIP_PAIRS = ((25, 4), (40, 8), (50, 6))

results = []


class Fail(Exception):
    pass


class Skip(Exception):
    pass


def check(name, fn):
    try:
        fn()
    except Skip as e:
        results.append((name, "skip"))
        print("SKIP %s: %s" % (name, e))
        return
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


def free_port():
    s = socket.socket()
    s.bind((HOST, 0))
    port = s.getsockname()[1]
    s.close()
    return port


def make_certs(d):
    cert = os.path.join(d, "server.crt")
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


def make_static(d):
    root = os.path.join(d, "static")
    os.mkdir(root)
    plain = b"hello static\n"
    with open(os.path.join(root, "hello.txt"), "wb") as f:
        f.write(plain)
    with open(os.path.join(root, "hello.txt.gz"), "wb") as f:
        f.write(gzip.compress(plain))
    return root, plain


def curl_h2_reason():
    if shutil.which("curl") is None:
        return "curl not found"
    try:
        ver = subprocess.check_output(["curl", "-V"], stderr=subprocess.STDOUT, text=True)
        help_all = subprocess.check_output(
            ["curl", "--help", "all"], stderr=subprocess.STDOUT, text=True
        )
    except (subprocess.CalledProcessError, OSError) as e:
        return "curl -V failed: %s" % e
    if "nghttp2" not in ver:
        return "curl is not built with nghttp2"
    if "--http2-prior-knowledge" not in help_all:
        return "curl has no --http2-prior-knowledge"
    if "--http2" not in help_all:
        return "curl has no --http2"
    return None


def run_fail(binary, args, timeout=3, env=None):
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


def affinity_count():
    try:
        n = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        n = os.cpu_count() or 1
    if n < 1:
        n = 1
    if n > 64:
        n = 64
    return n


def child_pids(pid):
    listed = subprocess.run(
        ["pgrep", "-P", str(pid)],
        stdout=subprocess.PIPE, text=True,
    )
    if listed.returncode not in (0, 1):
        raise Fail("pgrep -P %s exited %s" % (pid, listed.returncode))
    return [int(x) for x in listed.stdout.split()]


class Srv:
    def __init__(self, binary, ports, cert, key, dataset, static_dir, workers=1,
                 extra_args=None, env=None):
        self.ports = ports
        self.cert = cert
        self.err_path = os.path.join(os.path.dirname(cert), "srv-%s.err" % ports[0])
        self.err = open(self.err_path, "w")
        args = [binary, "--bind", HOST]
        if workers is not None:
            args.extend(["--workers", str(workers)])
        if extra_args:
            args.extend(extra_args)
        args.extend([
            "--drain-ms", "200",
            "--cert", cert, "--key", key, "--dataset", dataset,
            "--static-dir", static_dir,
            "--port-h1", str(ports[0]), "--port-tls", str(ports[1]),
            "--port-h2c", str(ports[2]), "--port-h2", str(ports[3]),
        ])
        self.proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=self.err, env=clean_env(env),
            start_new_session=True,
        )
        self._wait_ready()

    def _wait_ready(self):
        want = {str(p) for p in self.ports}
        seen = set()
        pending = b""
        fd = self.proc.stdout.fileno()
        flags = fcntl_nonblock(fd)
        deadline = time.time() + 8
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.err.flush()
                err = open(self.err_path, "r", errors="replace").read()
                raise Fail("exited %s stderr %s" % (self.proc.returncode, err[-500:]))
            ready, _, _ = select.select([self.proc.stdout], [], [], 0.2)
            if not ready:
                continue
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            if not chunk:
                break
            pending += chunk
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                text = line.decode("ascii", "replace").strip()
                if text.startswith("listening "):
                    seen.add(text.split()[-1])
            if want <= seen:
                fcntl_restore(fd, flags)
                return
        self.stop()
        raise Fail("banners %s want %s" % (sorted(seen), sorted(want)))

    def stop(self):
        rc = self.proc.poll()
        if rc is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                rc = self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                rc = self.proc.wait(timeout=2)
        self.err.close()
        return rc


def fcntl_nonblock(fd):
    import fcntl
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    return flags


def fcntl_restore(fd, flags):
    import fcntl
    fcntl.fcntl(fd, fcntl.F_SETFL, flags)


def client_ctx(alpn):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if alpn is not None:
        ctx.set_alpn_protocols(list(alpn))
    return ctx


def selected_alpn(port, protos):
    ctx = client_ctx(protos)
    raw = socket.create_connection((HOST, port), 3)
    raw.settimeout(3)
    try:
        ss = ctx.wrap_socket(raw, server_hostname=HOST)
        got = ss.selected_alpn_protocol()
        ss.close()
        return got
    except ssl.SSLError:
        try:
            raw.close()
        except OSError:
            pass
        return None


def read_http(sock, head):
    buf = b""
    while b"\r\n\r\n" not in buf:
        b = sock.recv(65536)
        if not b:
            raise Fail("eof before headers %r" % buf[:120])
        buf += b
    raw, buf = buf.split(b"\r\n\r\n", 1)
    lines = raw.split(b"\r\n")
    parts = lines[0].split()
    if len(parts) < 2:
        raise Fail("status %r" % lines[0])
    status = int(parts[1])
    hdrs = {}
    for ln in lines[1:]:
        if b":" not in ln:
            continue
        k, v = ln.split(b":", 1)
        hdrs[k.strip().lower().decode()] = v.strip().decode()
    if head:
        return status, hdrs, b""
    if "content-length" not in hdrs:
        raise Fail("no content-length in %r" % hdrs)
    n = int(hdrs["content-length"])
    while len(buf) < n:
        b = sock.recv(65536)
        if not b:
            raise Fail("short body")
        buf += b
    return status, hdrs, buf[:n]


def socket_req(port, method, path, body=None, headers=None, tls=False, chunked=False, head=False):
    lines = [b"%s %s HTTP/1.1" % (method.encode(), path.encode()), b"Host: " + HOST.encode()]
    if headers:
        for k, v in headers:
            lines.append(("%s: %s" % (k, v)).encode())
    payload = body if body is not None else b""
    if chunked:
        lines.append(b"Transfer-Encoding: chunked")
        lines.append(b"Connection: close")
        msg = b"\r\n".join(lines) + b"\r\n\r\n"
        msg += b"%x\r\n%s\r\n0\r\n\r\n" % (len(payload), payload)
    else:
        if method in ("POST", "PUT") or payload:
            lines.append(b"Content-Length: %d" % len(payload))
        lines.append(b"Connection: close")
        msg = b"\r\n".join(lines) + b"\r\n\r\n" + (b"" if head else payload)
    raw = socket.create_connection((HOST, port), 5)
    raw.settimeout(5)
    sock = client_ctx(None).wrap_socket(raw, server_hostname=HOST) if tls else raw
    try:
        sock.sendall(msg)
        return read_http(sock, head)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def curl_req(port, method, path, cert, http2, tls, body=None, headers=None, head=False):
    d = tempfile.mkdtemp(prefix="arena-curl-")
    try:
        hdr_path = os.path.join(d, "hdr")
        body_path = os.path.join(d, "body")
        cmd = ["curl", "-sS", "--max-time", "10", "-D", hdr_path, "-o", body_path]
        cmd.extend(["-H", "Accept-Encoding:", "-H", "Expect:"])
        if head:
            cmd.append("--head")
        elif method != "GET":
            cmd.extend(["-X", method])
        if body is not None and not head:
            data = os.path.join(d, "data")
            with open(data, "wb") as f:
                f.write(body)
            cmd.extend(["--data-binary", "@" + data])
        if headers:
            for k, v in headers:
                cmd.extend(["-H", "%s: %s" % (k, v)])
        if http2 and tls:
            cmd.extend(["--http2", "--cacert", cert])
            url = "https://%s:%d%s" % (HOST, port, path)
        elif http2:
            cmd.append("--http2-prior-knowledge")
            url = "http://%s:%d%s" % (HOST, port, path)
        elif tls:
            cmd.extend(["--http1.1", "--cacert", cert])
            url = "https://%s:%d%s" % (HOST, port, path)
        else:
            cmd.append("--http1.1")
            url = "http://%s:%d%s" % (HOST, port, path)
        cmd.append(url)
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            raise Fail("curl %s: %s" % (proc.returncode, proc.stderr.decode("utf-8", "replace")[:400]))
        data = open(hdr_path, "rb").read()
        chunks = [c for c in data.split(b"\r\n\r\n") if c.strip()]
        if not chunks:
            raise Fail("empty curl headers %r" % data[:200])
        lines = chunks[-1].split(b"\r\n")
        status = int(lines[0].split()[1])
        hdrs = {}
        for ln in lines[1:]:
            if b":" not in ln:
                continue
            k, v = ln.split(b":", 1)
            hdrs[k.strip().lower().decode()] = v.strip().decode()
        got = b"" if head else open(body_path, "rb").read()
        return status, hdrs, got
    finally:
        shutil.rmtree(d, ignore_errors=True)


class Port:
    def __init__(self, n, kind, cert, use_h2):
        self.n = n
        self.kind = kind
        self.cert = cert
        self.use_h2 = use_h2

    def req(self, method, path, body=None, headers=None, chunked=False, head=False):
        if chunked or not self.use_h2:
            tls = self.kind in ("tls", "h2")
            return socket_req(self.n, method, path, body, headers, tls=tls, chunked=chunked, head=head)
        return curl_req(
            self.n, method, path, self.cert, http2=True, tls=(self.kind == "h2"),
            body=body, headers=headers, head=head,
        )


def recv_until(sock, marker, cap=65536):
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > cap:
            break
    return buf


def options_star(port):
    """204 for OPTIONS *, then a second request on the same connection."""
    sock = socket.create_connection((HOST, port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(b"OPTIONS * HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n\r\n")
        first = recv_until(sock, b"\r\n\r\n")
        if b" 204 " not in first.split(b"\r\n", 1)[0]:
            raise Fail("OPTIONS * %r" % first[:180])
        if b"Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH\r\n" not in first:
            raise Fail("Allow %r" % first[:240])
        sock.sendall(
            b"GET /pipeline HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\nConnection: close\r\n\r\n"
        )
        second = recv_until(sock, b"ok")
        if b" 200 " not in second.split(b"\r\n", 1)[0] or not second.endswith(b"ok"):
            raise Fail("keep-alive %r" % second[:180])
    finally:
        sock.close()


def bad_star(port):
    sock = socket.create_connection((HOST, port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(b"GET * HTTP/1.1\r\nHost: " + HOST.encode() + b"\r\n\r\n")
        got = recv_until(sock, b"\r\n\r\n")
        if b" 400 " not in got.split(b"\r\n", 1)[0]:
            raise Fail("GET * %r" % got[:180])
    finally:
        sock.close()


def h2c_goaway(port):
    """Invalid preface on the h2c listener is GOAWAY PROTOCOL_ERROR."""
    sock = socket.create_connection((HOST, port), 5)
    sock.settimeout(5)
    try:
        sock.sendall(b"XXXXXXXX")
        buf = b""
        while len(buf) < 17:
            chunk = sock.recv(17 - len(buf))
            if not chunk:
                break
            buf += chunk
        if len(buf) < 17 or buf[0:3] != b"\x00\x00\x08" or buf[3] != 7 or buf[4] != 0:
            raise Fail("goaway %r" % buf[:17])
        if buf[13:17] != b"\x00\x00\x00\x01":
            raise Fail("error code %r" % buf[13:17])
    finally:
        sock.close()


def require(status, hdrs, body, want_status, want_body=None, encoding=None):
    if status != want_status:
        raise Fail("status %s body %r" % (status, body[:80]))
    got = hdrs.get("content-encoding")
    if encoding is None and got:
        raise Fail("unexpected content-encoding %s" % got)
    if encoding is not None and got != encoding:
        raise Fail("content-encoding %r want %r" % (got, encoding))
    if want_body is not None and body != want_body:
        raise Fail("body %r want %r" % (body[:80], want_body[:80]))


def check_delay(port):
    """GET /delay/{ms}: ms of text/plain after ms milliseconds.

    HTTP/2 does not defer a response, so over HTTP/2 only /delay/0 is
    sent. Everything else here is the same on every port."""
    for ms, want in (("0", b"0"), ("00", b"0")) if port.use_h2 else (("0", b"0"), ("007", b"7"), ("1", b"1")):
        status, hdrs, body = port.req("GET", "/delay/" + ms, headers=[("Accept-Encoding", "")])
        require(status, hdrs, body, 200, want)
        if "text/plain" not in hdrs.get("content-type", ""):
            raise Fail("delay type %r" % hdrs.get("content-type"))
    for bad in ("abc", "-1", "+5", "1x", "600001", "99999999999999999999", "1.5", "", "5/x", "0x10"):
        path = "/delay/" + bad if bad else "/delay/"
        status, hdrs, body = port.req("GET", path, headers=[("Accept-Encoding", "")])
        require(status, hdrs, body, 400, b"bad\n")
    status, hdrs, body = port.req("GET", "/delay", headers=[("Accept-Encoding", "")])
    require(status, hdrs, body, 400, b"bad\n")
    for method in ("POST", "HEAD"):
        if method == "HEAD" and port.use_h2:
            continue
        status, hdrs, body = port.req(
            method, "/delay/15", body=b"x" if method == "POST" else None, head=method == "HEAD"
        )
        if status != 405:
            raise Fail("%s /delay/15 status %s" % (method, status))
        if hdrs.get("allow") != "GET":
            raise Fail("%s /delay/15 allow %r" % (method, hdrs.get("allow")))
    if port.use_h2:
        return
    t0 = time.monotonic()
    status, hdrs, body = port.req("GET", "/delay/15", headers=[("Accept-Encoding", "")])
    took = time.monotonic() - t0
    require(status, hdrs, body, 200, b"15")
    if took < 0.015 or took > 2.0:
        raise Fail("/delay/15 took %.3fs" % took)
    # One worker holds many parked connections at once: eight 200 ms
    # waits overlap instead of adding up.
    out = [None] * 8

    def one(i):
        out[i] = port.req("GET", "/delay/%d" % (200 + i), headers=[("Accept-Encoding", "")])

    t0 = time.monotonic()
    threads = [threading.Thread(target=one, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    took = time.monotonic() - t0
    for i, r in enumerate(out):
        if r is None:
            raise Fail("/delay/%d no answer" % (200 + i))
        require(r[0], r[1], r[2], 200, b"%d" % (200 + i))
    if took < 0.207 or took > 1.2:
        raise Fail("eight overlapping delays took %.3fs" % took)


def check_absolute(port):
    """HTTP/1.1 absolute-form. socket_req puts the path on the request line."""
    if port.use_h2:
        return

    def one(name, path, status, body=None, host_line=None):
        got_status, hdrs, got = port.req("GET", path, headers=[("Accept-Encoding", "")])
        try:
            require(got_status, hdrs, got, status, body)
        except Fail as exc:
            raise Fail("%s: %s" % (name, exc))
        if host_line is not None and host_line not in got:
            raise Fail("%s host %r" % (name, got[:240]))

    one("abs-json", "http://other.example/json/1?m=1", 200)
    status, hdrs, body = port.req(
        "GET", "http://other.example/json/1?m=1", headers=[("Accept-Encoding", "")]
    )
    require(status, hdrs, body, 200)
    if "application/json" not in hdrs.get("content-type", ""):
        raise Fail("abs json type %r" % hdrs.get("content-type"))
    doc = json.loads(body)
    if doc.get("count") != 1 or len(doc.get("items", [])) != 1:
        raise Fail("abs json %r" % body[:120])
    one("abs-https", "https://other.example/json/1?m=1", 200)
    one("abs-upper", "HTTP://other.example/json/1?m=1", 200)
    one("abs-headers", "http://other.example/spec/headers", 200, host_line=b"Host: other.example\n")
    if b"Host: " + HOST.encode() in port.req(
        "GET", "http://other.example/spec/headers", headers=[("Accept-Encoding", "")]
    )[2]:
        raise Fail("absolute Host kept the header field")
    one("abs-empty", "http://other.example", 404, b"not found\n")
    one("abs-empty-q", "http://other.example?x=1", 404, b"not found\n")
    one("abs-user", "http://u@other.example/json/1?m=1", 400, b"malformed")
    one("abs-auth", "http:///json/1", 400, b"malformed")
    one("abs-port", "http://other.example:99999/json/1", 400, b"malformed")
    one("abs-hash", "http://other.example/json/1?m=1#f", 400, b"malformed")
    one("abs-ftp", "ftp://other.example/json/1?m=1", 400, b"bad request\n")


def check_port(port, dataset, plain, gz_bytes):
    tag = "%s:%d" % (port.kind, port.n)
    check_absolute(port)

    def baseline_one(path, a, b, extra, want):
        q = "%s?a=%s&b=%s" % (path, a, b)
        if extra is None:
            status, hdrs, body = port.req("GET", q, headers=[("Accept-Encoding", "")])
        else:
            status, hdrs, body = port.req("POST", q, body=extra.encode(), headers=[("Accept-Encoding", "")])
        require(status, hdrs, body, 200, want.encode())
        if "text/plain" not in hdrs.get("content-type", ""):
            raise Fail("type %r" % hdrs.get("content-type"))

    for path in ("/baseline11", "/baseline2"):
        baseline_one(path, "2", "3", None, "5")
        baseline_one(path, "2", "3", "4", "9")
    baseline_one("/baseline11", "foo", "4", None, "4")
    baseline_one("/baseline2", "01", "2", "  -3", "0")
    # Chunked and a Content-Length past the buffered body limit.
    # h2c is prior knowledge only, so those HTTP/1.1 bodies are not sent there.
    # HTTP/2 ports still post the large Content-Length body.
    if port.kind != "h2c":
        status, hdrs, body = port.req(
            "POST", "/baseline11?a=2&b=3", body=b"4", chunked=True, headers=[("Accept-Encoding", "")]
        )
        require(status, hdrs, body, 200, b"9")
        streamed = b"7" + (b" " * 20000)
        status, hdrs, body = port.req(
            "POST", "/baseline11?a=1&b=1", body=streamed, headers=[("Accept-Encoding", "")]
        )
        require(status, hdrs, body, 200, b"9")
        if not port.use_h2:
            chunk_stream = b"5" + (b"\n" + (b"x" * 20000))
            status, hdrs, body = port.req(
                "POST",
                "/baseline11?a=2&b=2",
                body=chunk_stream,
                chunked=True,
                headers=[("Accept-Encoding", "")],
            )
            require(status, hdrs, body, 200, b"9")

    status, hdrs, body = port.req("GET", "/pipeline")
    require(status, hdrs, body, 200, b"ok")
    status, hdrs, body = port.req("POST", "/pipeline", body=b"x")
    require(status, hdrs, body, 405, b"method\n")

    check_delay(port)

    status, hdrs, body = port.req("POST", "/echo", body=b"abc")
    require(status, hdrs, body, 200, b"abc")
    if "application/octet-stream" not in hdrs.get("content-type", ""):
        raise Fail("echo type %r" % hdrs.get("content-type"))
    big = b"Z" * 102400
    status, hdrs, body = port.req("POST", "/echo", body=big)
    require(status, hdrs, body, 200, big)
    # The h2c listener is HTTP/2 prior knowledge only, so a chunked
    # HTTP/1.1 request is a bad preface, not an echo.
    if port.kind != "h2c":
        status, hdrs, body = port.req("POST", "/echo", body=b"hello-chunk", chunked=True)
        require(status, hdrs, body, 200, b"hello-chunk")
        chunk_big = b"Q" * 20000
        status, hdrs, body = port.req("POST", "/echo", body=chunk_big, chunked=True)
        require(status, hdrs, body, 200, chunk_big)
    status, hdrs, body = port.req(
        "POST", "/spec/headers", body=b"zz", headers=[("X-Arena-Test", "yes"), ("Accept-Encoding", "")]
    )
    require(status, hdrs, body, 200)
    if b"x-arena-test: yes\n" not in body.lower():
        raise Fail("post headers %r" % body[:200])

    for count, m in PAIRS:
        path = "/json/%d?m=%d" % (count, m)
        status, hdrs, body = port.req("GET", path, headers=[("Accept-Encoding", "")])
        require(status, hdrs, body, 200)
        if "application/json" not in hdrs.get("content-type", ""):
            raise Fail("json type %r" % hdrs.get("content-type"))
        doc = json.loads(body)
        if doc["count"] != count or len(doc["items"]) != count:
            raise Fail("count %s" % doc.get("count"))
        for i, item in enumerate(doc["items"]):
            src = dataset[i]
            if item["total"] != src["price"] * src["quantity"] * m or item["id"] != src["id"]:
                raise Fail("item %s total %s" % (i, item.get("total")))
        if port.kind != "tls":
            continue
        status, hdrs, body2 = port.req("GET", path, headers=[("Accept-Encoding", "gzip")])
        require(status, hdrs, body2, 200, body)

    if port.kind != "tls":
        for count, m in GZIP_PAIRS:
            path = "/json/%d?m=%d" % (count, m)
            status, hdrs, ident = port.req("GET", path, headers=[("Accept-Encoding", "")])
            require(status, hdrs, ident, 200)
            if len(ident) < 256:
                raise Fail("pair %s,%s is %d bytes" % (count, m, len(ident)))
            status, hdrs, zbody = port.req("GET", path, headers=[("Accept-Encoding", "gzip")])
            require(status, hdrs, zbody, 200, encoding="gzip")
            if gzip.decompress(zbody) != ident:
                raise Fail("gzip mismatch %s %s" % (count, m))

    status, hdrs, body = port.req(
        "GET", "/static/hello.txt", headers=[("Accept-Encoding", "")]
    )
    require(status, hdrs, body, 200, plain)
    status, hdrs, body = port.req("HEAD", "/static/hello.txt", head=True, headers=[("Accept-Encoding", "")])
    require(status, hdrs, body, 200, b"")
    if int(hdrs.get("content-length", "-1")) != len(plain):
        raise Fail("head length %r" % hdrs.get("content-length"))
    status, hdrs, body = port.req(
        "GET", "/static/hello.txt", headers=[("Accept-Encoding", "gzip")]
    )
    require(status, hdrs, body, 200, gz_bytes, encoding="gzip")
    status, hdrs, body = port.req(
        "GET", "/static/hello.txt", headers=[("Range", "bytes=0-4"), ("Accept-Encoding", "gzip")]
    )
    require(status, hdrs, body, 206, plain[:5])

    status, hdrs, body = port.req("GET", "/missing")
    require(status, hdrs, body, 404, b"not found\n")
    if port.kind == "h1":
        options_star(port.n)
        bad_star(port.n)
    if port.kind == "h2c":
        h2c_goaway(port.n)
    status, hdrs, body = port.req("GET", "/spec/headers", headers=[("X-Arena-Test", "yes")])
    require(status, hdrs, body, 200)
    if b"x-arena-test: yes\n" not in body.lower():
        raise Fail("headers %r" % body[:200])
    return tag


def main():
    if len(sys.argv) != 3:
        print("usage: test_arena.py BIN DATASET", file=sys.stderr)
        return 2
    binary, dataset_path = sys.argv[1:]
    with open(dataset_path, "rb") as f:
        dataset = json.loads(f.read())
    if len(dataset) != 50:
        print("dataset has %d items" % len(dataset), file=sys.stderr)
        return 2
    h2_reason = curl_h2_reason()
    if h2_reason:
        print("skip: %s; the TLS h2 port uses HTTP/1.1, and the h2c port only checks GOAWAY" % h2_reason)
    else:
        print("curl HTTP/2 enabled")
    print("chunked echo uses HTTP/1.1 except on the h2-only cleartext port")

    def help_ok():
        code, out, err = run_fail(binary, ["--help"])
        text = out.decode("utf-8", "replace")
        if (
            code != 0
            or "muro-arena" not in text
            or "--port-h2" not in text
            or "--workers-h1" not in text
            or "MURO_HTTP_WORKERS_H1" not in text
            or "--dataset" not in text
        ):
            raise Fail("exit %s out %r err %r" % (code, text[:200], err[:200]))

    def bad_ports():
        code, out, err = run_fail(
            binary,
            ["--port-h1", "20000", "--port-tls", "20000", "--port-h2c", "20002", "--port-h2", "20003"],
        )
        if code != 2 or b"distinct" not in err:
            raise Fail("exit %s err %r" % (code, err[:300]))
        if b"listening" in out:
            raise Fail("listened %r" % out)

    def bad_workers():
        for name in (
            "MURO_HTTP_WORKERS_H1",
            "MURO_HTTP_WORKERS_TLS",
            "MURO_HTTP_WORKERS_H2C",
            "MURO_HTTP_WORKERS_H2",
        ):
            for val in ("0", "65", "-1", "abc", ""):
                code, out, err = run_fail(binary, [], env={name: val})
                if code != 2 or name.encode() not in err or b"listening" in out:
                    raise Fail("env %s=%r exit %s err %r" % (name, val, code, err[:200]))
        for flag in ("--workers-h1", "--workers-tls", "--workers-h2c", "--workers-h2"):
            for args in ([flag], [flag, "0"], [flag, "65"], [flag, "-1"], [flag, "abc"], [flag, ""]):
                code, out, err = run_fail(binary, args)
                if code != 2 or flag.encode() not in err or b"listening" in out:
                    raise Fail("flag %r exit %s err %r" % (args, code, err[:200]))

    check("help", help_ok)
    check("distinct ports", bad_ports)
    check("bad per-listener workers", bad_workers)

    parent = tempfile.mkdtemp(prefix="arena-")
    try:
        cert, key = make_certs(parent)
        static_dir, plain = make_static(parent)
        gz_bytes = open(os.path.join(static_dir, "hello.txt.gz"), "rb").read()
        ports = [free_port() for _ in range(4)]
        kinds = ("h1", "tls", "h2c", "h2")
        srv = Srv(binary, ports, cert, key, dataset_path, static_dir)
        try:
            def alpn_http11():
                if selected_alpn(ports[1], ["h2", "http/1.1"]) != "http/1.1":
                    raise Fail("offered h2 and http/1.1")
                if selected_alpn(ports[1], ["http/1.1"]) != "http/1.1":
                    raise Fail("offered http/1.1")
                if selected_alpn(ports[1], ["h2"]) == "h2":
                    raise Fail("http/1.1 listener negotiated h2")

            def alpn_h2():
                if h2_reason:
                    return
                got = selected_alpn(ports[3], ["h2", "http/1.1"])
                if got != "h2":
                    raise Fail("8443 selected %r" % got)

            check("tls alpn http/1.1", alpn_http11)
            check("tls alpn h2", alpn_h2)
            for i, kind in enumerate(kinds):
                if kind == "h2c" and h2_reason:
                    def goaway_only(port=ports[i]):
                        h2c_goaway(port)
                    check("h2c goaway", goaway_only)
                    continue
                use_h2 = kind in ("h2c", "h2") and not h2_reason
                port = Port(ports[i], kind, cert, use_h2)

                def run(port=port):
                    check_port(port, dataset, plain, gz_bytes)

                check(kind, run)
            rc = srv.stop()
            if rc != 0:
                raise Fail("SIGTERM exit %s" % rc)
            print("PASS sigterm")
            results.append(("sigterm", True))
        except Exception:
            srv.stop()
            raise

        def child_dies():
            ports2 = [free_port() for _ in range(4)]
            srv2 = Srv(binary, ports2, cert, key, dataset_path, static_dir)
            try:
                kids = child_pids(srv2.proc.pid)
                if len(kids) < 1:
                    raise Fail("no children")
                os.kill(kids[0], signal.SIGKILL)
                try:
                    rc = srv2.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    srv2.stop()
                    raise Fail("parent still running")
                srv2.err.close()
                if rc == 0:
                    raise Fail("parent exit 0")
            finally:
                if srv2.proc.poll() is None:
                    srv2.stop()

        check("listener death", child_dies)

        def workers_default():
            want = affinity_count()
            ports3 = [free_port() for _ in range(4)]
            srv3 = Srv(binary, ports3, cert, key, dataset_path, static_dir, workers=None)
            try:
                deadline = time.time() + 5
                counts = []
                listeners = []
                while time.time() < deadline:
                    listeners = child_pids(srv3.proc.pid)
                    counts = [len(child_pids(lid)) for lid in listeners]
                    if len(listeners) == 4:
                        if want == 1 and all(c == 0 for c in counts):
                            break
                        if want > 1 and all(c == want for c in counts):
                            break
                    time.sleep(0.05)
                else:
                    raise Fail(
                        "affinity %d listeners %s worker children %s"
                        % (want, listeners, counts)
                    )
                port = Port(ports3[0], "h1", cert, use_h2=False)
                status, hdrs, body = port.req("GET", "/pipeline")
                require(status, hdrs, body, 200, b"ok")
                rc = srv3.stop()
                if rc != 0:
                    raise Fail("default workers SIGTERM exit %s" % rc)
            except Exception:
                srv3.stop()
                raise

        check("default workers", workers_default)

        def workers_per_listener():
            cases = [
                (
                    "env",
                    None,
                    None,
                    {
                        "MURO_HTTP_WORKERS": "1",
                        "MURO_HTTP_WORKERS_H1": "2",
                        "MURO_HTTP_WORKERS_H2": "3",
                    },
                    [0, 0, 2, 3],
                ),
                (
                    "flags",
                    1,
                    ["--workers-tls", "2", "--workers-h2c", "3"],
                    None,
                    [0, 0, 2, 3],
                ),
                (
                    "cli overrides env",
                    1,
                    None,
                    {"MURO_HTTP_WORKERS_H1": "3"},
                    [0, 0, 0, 0],
                ),
            ]
            for label, w, extra, env, want_sorted in cases:
                ports_w = [free_port() for _ in range(4)]
                srv_w = Srv(
                    binary, ports_w, cert, key, dataset_path, static_dir,
                    workers=w, extra_args=extra, env=env,
                )
                try:
                    deadline = time.time() + 5
                    counts = []
                    listeners = []
                    while time.time() < deadline:
                        listeners = child_pids(srv_w.proc.pid)
                        counts = sorted(len(child_pids(lid)) for lid in listeners)
                        if len(listeners) == 4 and counts == want_sorted:
                            break
                        time.sleep(0.05)
                    else:
                        raise Fail(
                            "%s: listeners %s worker children %s want %s"
                            % (label, listeners, counts, want_sorted)
                        )
                    port = Port(ports_w[0], "h1", cert, use_h2=False)
                    status, hdrs, body = port.req("GET", "/pipeline")
                    require(status, hdrs, body, 200, b"ok")
                    rc = srv_w.stop()
                    if rc != 0:
                        raise Fail("%s: SIGTERM exit %s" % (label, rc))
                except Exception:
                    srv_w.stop()
                    raise

        check("per-listener workers", workers_per_listener)

        def pid1():
            unshare = shutil.which("unshare")
            if unshare is None:
                raise Skip("unshare is not installed")
            if not sys.platform.startswith("linux"):
                raise Skip("PID namespaces need Linux")
            probe = subprocess.run(
                [unshare, "--user", "--pid", "--fork", "true"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            if probe.returncode != 0:
                raise Skip("unshare --user --pid --fork failed: %s"
                           % probe.stderr.decode("utf-8", "replace").strip()[:200])
            ports4 = [free_port() for _ in range(4)]
            args = [
                unshare, "--user", "--pid", "--fork",
                os.path.abspath(binary), "--bind", HOST, "--workers", "1",
                "--drain-ms", "200", "--cert", cert, "--key", key,
                "--dataset", dataset_path, "--static-dir", static_dir,
                "--port-h1", str(ports4[0]), "--port-tls", str(ports4[1]),
                "--port-h2c", str(ports4[2]), "--port-h2", str(ports4[3]),
            ]
            proc = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=clean_env(), start_new_session=True,
            )
            sup = None
            try:
                # The forked child of unshare is PID 1 of the new PID namespace.
                deadline = time.time() + 8
                while time.time() < deadline and sup is None:
                    kids = child_pids(proc.pid)
                    if kids:
                        sup = kids[0]
                    elif proc.poll() is not None:
                        raise Fail("unshare exited %s" % proc.returncode)
                    else:
                        time.sleep(0.05)
                if sup is None:
                    raise Fail("no child of unshare")
                nspid = ""
                with open("/proc/%d/status" % sup) as f:
                    for line in f:
                        if line.startswith("NSpid:"):
                            nspid = line.split()[-1]
                if nspid != "1":
                    raise Fail("arena NSpid %r, want 1" % nspid)
                while time.time() < deadline:
                    listeners = child_pids(sup)
                    if len(listeners) >= 4:
                        break
                    if proc.poll() is not None:
                        raise Fail("arena exited %s as PID 1" % proc.returncode)
                    time.sleep(0.05)
                listeners = child_pids(sup)
                if len(listeners) < 4:
                    raise Fail("%d listener groups, want 4" % len(listeners))
                # Listener processes exist before they bind. Wait for one
                # "listening <addr> <port>" line per port, as Srv does.
                deadline = time.time() + 8
                want = {str(p) for p in ports4}
                seen = set()
                pending = b""
                out_fd = proc.stdout.fileno()
                out_flags = fcntl_nonblock(out_fd)
                while time.time() < deadline and not want <= seen:
                    if proc.poll() is not None:
                        raise Fail("arena exited %s as PID 1 before listening" % proc.returncode)
                    ready, _, _ = select.select([out_fd], [], [], 0.2)
                    if not ready:
                        continue
                    try:
                        chunk = os.read(out_fd, 4096)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        break
                    pending += chunk
                    while b"\n" in pending:
                        line, pending = pending.split(b"\n", 1)
                        text = line.decode("ascii", "replace").strip()
                        if text.startswith("listening "):
                            seen.add(text.split()[-1])
                fcntl_restore(out_fd, out_flags)
                if not want <= seen:
                    raise Fail("listening on %s, want %s" % (sorted(seen), sorted(want)))
                status, hdrs, body = socket_req(
                    ports4[0], "GET", "/baseline11?a=1&b=2")
                if status != 200 or body.strip() != b"3":
                    raise Fail("baseline11 status %s body %r" % (status, body[:80]))
                time.sleep(0.5)
                if proc.poll() is not None:
                    raise Fail("arena exited %s as PID 1 after answering" % proc.returncode)
                if len(child_pids(sup)) < 4:
                    raise Fail("listener groups gone while the supervisor lived")
                os.kill(sup, signal.SIGTERM)
                try:
                    rc = proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    raise Fail("still running 8 s after SIGTERM")
                if rc != 0:
                    raise Fail("SIGTERM exit %s" % rc)
                left = child_pids(sup) if os.path.exists("/proc/%d" % sup) else []
                if left:
                    raise Fail("listeners left after shutdown: %s" % left)
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

        check("pid 1", pid1)
    finally:
        shutil.rmtree(parent, ignore_errors=True)

    failed = [name for name, ok in results if ok is False]
    skipped = [name for name, ok in results if ok == "skip"]
    passed = len(results) - len(failed) - len(skipped)
    print("%d passed, %d failed, %d skipped" % (passed, len(failed), len(skipped)))
    # CI sets ARENA_REQUIRE_PID1=1 so the PID 1 regression test cannot
    # silently stop running: a skip then fails the run.
    if skipped and os.environ.get("ARENA_REQUIRE_PID1") == "1":
        print("FAIL required checks skipped: %s (ARENA_REQUIRE_PID1=1)" % ", ".join(skipped))
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Fail as e:
        print("FAIL setup: %s" % e)
        sys.exit(1)
