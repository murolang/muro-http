#!/usr/bin/env python3
"""HttpArena JSON endpoint against c/muro-json and c/muro-json-tls.

usage: test_json_arena.py PLAIN_BIN TLS_BIN DATASET

PLAIN_BIN is c/muro-json. TLS_BIN is c/muro-json-tls. DATASET is the
vendored 50-item dataset. The checks follow the json-tls validator:
several (count, m) pairs, the full item schema, identity with the
first count dataset rows, exact total arithmetic, and Content-Type
containing application/json. Error statuses, the dataset path, and
HTTP/1.1 over TLS are covered here too. The official harness is not
invoked.
"""

import json
import os
import select
import socket
import ssl
import subprocess
import sys
import tempfile

HOST = "127.0.0.1"
PAIRS = (
    (1, 3),
    (5, 7),
    (10, 2),
    (15, 5),
    (25, 4),
    (40, 8),
    (50, 6),
    (7, 11),
    (2, 89),
    (1, 1),
    (50, 0),
    (1, -2),
)
ITEM_KEYS = {"id", "name", "category", "price", "quantity", "active", "tags", "rating", "total"}
AEAD = {
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
}
OFFICIAL_FIRST = {
    "id": 1,
    "name": "Alpha Widget",
    "category": "electronics",
    "price": 328,
    "quantity": 15,
    "active": True,
    "tags": ["sale", "heavy-duty", "popular"],
    "rating": {"score": 48, "count": 53},
}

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


def expect_schema_fail(binary, args, env=None):
    code, out, err = run_fail(binary, args, env)
    text = err.decode("utf-8", "replace")
    if code != 2:
        raise Fail("exit %s stderr %r" % (code, text))
    if b"listening" in out:
        raise Fail("listened: %r" % out)
    if "expected schema" not in text and "cannot open" not in text and "larger than 8 MiB" not in text:
        raise Fail("stderr %r" % text)
    return text


def read_resp(sock, buf=b""):
    while b"\r\n\r\n" not in buf:
        b = sock.recv(65536)
        if not b:
            raise Fail("eof before headers")
        buf += b
    head, buf = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    parts = lines[0].split()
    if len(parts) < 2:
        raise Fail("status line %r" % lines[0])
    version = parts[0].decode()
    status = int(parts[1])
    hdrs = {}
    for ln in lines[1:]:
        k, v = ln.split(b":", 1)
        hdrs[k.strip().lower().decode()] = v.strip().decode()
    if "content-length" not in hdrs:
        raise Fail("no content-length in %r" % hdrs)
    n = int(hdrs["content-length"])
    while len(buf) < n:
        b = sock.recv(65536)
        if not b:
            raise Fail("short body")
        buf += b
    return version, status, hdrs, buf[:n], buf[n:]


def exchange(port, request, tls=None):
    raw = socket.create_connection((HOST, port), timeout=3)
    sock = raw
    try:
        if tls is not None:
            sock = tls.wrap_socket(raw, server_hostname=HOST)
        sock.sendall(request)
        return read_resp(sock)
    finally:
        sock.close()


def get(path):
    return ("GET %s HTTP/1.1\r\nHost: t\r\n\r\n" % path).encode()


def one(port, path, tls=None):
    return read_one(port, get(path), tls)


def read_one(port, payload, tls=None):
    version, status, hdrs, body, rest = exchange(port, payload, tls)
    if rest:
        raise Fail("trailing %r" % rest[:40])
    return version, status, hdrs, body


def assert_items(dataset, count, m, body):
    got = json.loads(body)
    if set(got.keys()) != {"items", "count"}:
        raise Fail("top keys %s" % sorted(got.keys()))
    if type(got["count"]) is not int or got["count"] != count:
        raise Fail("count %r" % (got["count"],))
    items = got["items"]
    if type(items) is not list or len(items) != count:
        raise Fail("items len %s" % (len(items) if type(items) is list else type(items)))
    for i, item in enumerate(items):
        src = dataset[i]
        if set(item.keys()) != ITEM_KEYS:
            raise Fail("item %d keys %s" % (i, sorted(item.keys())))
        if type(item["active"]) is not bool:
            raise Fail("item %d active %r" % (i, item["active"]))
        if type(item["tags"]) is not list or any(type(t) is not str for t in item["tags"]):
            raise Fail("item %d tags" % i)
        rating = item["rating"]
        if type(rating) is not dict or set(rating.keys()) != {"score", "count"}:
            raise Fail("item %d rating %r" % (i, rating))
        if type(rating["score"]) is not int or type(rating["count"]) is not int:
            raise Fail("item %d rating types" % i)
        for key in ("id", "name", "category", "price", "quantity", "active", "tags", "rating"):
            if item[key] != src[key]:
                raise Fail("item %d %s %r != %r" % (i, key, item[key], src[key]))
        for key in ("id", "price", "quantity"):
            if type(item[key]) is not int:
                raise Fail("item %d %s type" % (i, key))
        want = src["price"] * src["quantity"] * m
        if item["total"] != want or type(item["total"]) is not int:
            raise Fail("item %d total %r want %r" % (i, item["total"], want))
    return got


def assert_ok(dataset, version, status, hdrs, body, count, m):
    if version != "HTTP/1.1":
        raise Fail("version %s" % version)
    if status != 200:
        raise Fail("status %s body %r" % (status, body[:80]))
    ctype = hdrs.get("content-type", "")
    if "application/json" not in ctype:
        raise Fail("content-type %r" % ctype)
    if "content-encoding" in hdrs:
        raise Fail("content-encoding %r" % hdrs["content-encoding"])
    return assert_items(dataset, count, m, body)


def http_status(port, method, path):
    req = ("%s %s HTTP/1.1\r\nHost: t\r\n\r\n" % (method, path)).encode()
    version, status, hdrs, body, _rest = exchange(port, req)
    if version != "HTTP/1.1":
        raise Fail("version %s" % version)
    return status, hdrs, body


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


def client_ctx(alpn):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if alpn is not None:
        ctx.set_alpn_protocols(list(alpn))
    return ctx


def main():
    if len(sys.argv) != 4:
        print("usage: test_json_arena.py PLAIN_BIN TLS_BIN DATASET", file=sys.stderr)
        return 2
    plain, tls_bin, dataset_path = sys.argv[1:]
    with open(dataset_path, "rb") as f:
        dataset = json.loads(f.read())
    if len(dataset) != 50 or dataset[0] != OFFICIAL_FIRST:
        print("FAIL dataset: vendored file is not the official 50-item set", file=sys.stderr)
        return 1
    if dataset[0]["rating"]["count"] == 127 or dataset[0]["tags"] == ["fast", "new"]:
        print("FAIL dataset: abbreviated guide sample", file=sys.stderr)
        return 1

    srv = Srv(plain, ["--dataset", dataset_path])
    try:
        def pairs():
            for count, m in PAIRS:
                version, status, hdrs, body = one(srv.port, "/json/%d?m=%d" % (count, m))
                got = assert_ok(dataset, version, status, hdrs, body, count, m)
                if count == 1 and m == 3:
                    if got["items"][0]["total"] != 14760:
                        raise Fail("first total %s" % got["items"][0]["total"])
                    if got["items"][0]["tags"] != OFFICIAL_FIRST["tags"]:
                        raise Fail("tags %s" % got["items"][0]["tags"])
                    if got["items"][0]["rating"] != OFFICIAL_FIRST["rating"]:
                        raise Fail("rating %s" % got["items"][0]["rating"])

        def keepalive():
            raw = socket.create_connection((HOST, srv.port), timeout=3)
            try:
                raw.sendall(get("/json/1?m=3") + get("/json/5?m=7"))
                version, status, hdrs, body, rest = read_resp(raw)
                assert_ok(dataset, version, status, hdrs, body, 1, 3)
                version, status, hdrs, body, rest = read_resp(raw, rest)
                assert_ok(dataset, version, status, hdrs, body, 5, 7)
                if rest:
                    raise Fail("trailing %r" % rest[:40])
            finally:
                raw.close()

        def extra_query():
            version, status, hdrs, body = one(srv.port, "/json/5?x=1&m=3")
            assert_ok(dataset, version, status, hdrs, body, 5, 3)

        def baseline():
            def plain(path, status, body):
                version, st, hdrs, got = one(srv.port, path)
                if version != "HTTP/1.1" or st != status or got != body:
                    raise Fail("%s -> %s %s %r" % (path, version, st, got))
                if "text/plain" not in hdrs.get("content-type", ""):
                    raise Fail("%s type %r" % (path, hdrs.get("content-type")))
                if status == 400 and got != b"bad\n":
                    raise Fail("%s body %r" % (path, got))

            plain("/baseline2?a=1&b=1", 200, b"2")
            plain("/baseline2?b=3&a=-1", 200, b"2")
            plain("/baseline2?a=-0&b=1", 200, b"1")
            plain("/baseline2?a=0&b=0", 200, b"0")
            plain("/baseline2?a=-5&b=3", 200, b"-2")
            plain("/baseline2?a=9223372036854775807&b=0", 200, b"9223372036854775807")
            plain("/baseline2?a=-9223372036854775808&b=0", 200, b"-9223372036854775808")
            for path in (
                "/baseline2",
                "/baseline2?",
                "/baseline2?a=1",
                "/baseline2?b=1",
                "/baseline2?a=1&b=1&c=2",
                "/baseline2?a=1&b=1&a=2",
                "/baseline2?a=1&b=2&b=3",
                "/baseline2?a=01&b=1",
                "/baseline2?a=+1&b=1",
                "/baseline2?a=&b=1",
                "/baseline2?a=1&b=",
                "/baseline2?a=1&&b=2",
                "/baseline2?a=1&b=2&",
                "/baseline2?&a=1&b=2",
                "/baseline2?a=1&b=1&m=3",
                "/baseline2?a=9223372036854775807&b=1",
                "/baseline2?a=-9223372036854775808&b=-1",
                "/baseline2?a=1.5&b=1",
                "/baseline2?a=x&b=1",
            ):
                plain(path, 400, b"bad\n")
            for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
                status, _hdrs, body = http_status(srv.port, method, "/baseline2?a=1&b=1")
                if status != 405 or body != b"method\n":
                    raise Fail("%s /baseline2 -> %s %r" % (method, status, body))
            for path in ("/baseline2/", "/baseline2x", "/baseline2/1"):
                status, _hdrs, body = http_status(srv.port, "GET", path)
                if status != 404 or body != b"missing\n":
                    raise Fail("%s -> %s %r" % (path, status, body))
            raw = socket.create_connection((HOST, srv.port), timeout=3)
            try:
                raw.sendall(get("/baseline2?a=1&b=1") + get("/baseline2?a=10&b=-3"))
                version, status, _hdrs, body, rest = read_resp(raw)
                if version != "HTTP/1.1" or status != 200 or body != b"2":
                    raise Fail("pipe first %s %s %r" % (version, status, body))
                version, status, _hdrs, body, rest = read_resp(raw, rest)
                if version != "HTTP/1.1" or status != 200 or body != b"7":
                    raise Fail("pipe second %s %s %r" % (version, status, body))
                if rest:
                    raise Fail("pipe trailing %r" % rest[:40])
                raw.sendall(b"HEAD /baseline2?a=1&b=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
                buf = b""
                while b"\r\n\r\n" not in buf:
                    b = raw.recv(65536)
                    if not b:
                        raise Fail("HEAD eof")
                    buf += b
                head, rest = buf.split(b"\r\n\r\n", 1)
                status = int(head.split(b"\r\n", 1)[0].split()[1])
                if status != 405 or b"content-length: 7" not in head.lower() or rest:
                    raise Fail("HEAD %s %r rest %r" % (status, head, rest))
            finally:
                raw.close()

        def errors():
            cases = [
                ("GET", "/json", 400),
                ("GET", "/json/", 400),
                ("GET", "/json/0?m=1", 400),
                ("GET", "/json/51?m=1", 400),
                ("GET", "/json/05?m=1", 400),
                ("GET", "/json/5abc?m=1", 400),
                ("GET", "/json/5.0?m=1", 400),
                ("GET", "/json/+5?m=1", 400),
                ("GET", "/json/-1?m=1", 400),
                ("GET", "/json/5/extra?m=1", 400),
                ("GET", "/json/5", 400),
                ("GET", "/json/5?", 400),
                ("GET", "/json/5?m=", 400),
                ("GET", "/json/5?m=x", 400),
                ("GET", "/json/5?m=1.5", 400),
                ("GET", "/json/5?m=+3", 400),
                ("GET", "/json/5?m=01", 400),
                ("GET", "/json/5?m=1&m=2", 400),
                ("GET", "/json/5?m", 400),
                ("GET", "/json/9223372036854775808?m=1", 400),
                ("POST", "/json/5?m=1", 405),
                ("PUT", "/json/1?m=1", 405),
                ("DELETE", "/json/1?m=1", 405),
                ("PATCH", "/json/1?m=1", 405),
                ("OPTIONS", "/json/1?m=1", 405),
                ("GET", "/", 404),
                ("GET", "/jsonfoo", 404),
                ("POST", "/other", 404),
            ]
            for method, path, want in cases:
                try:
                    status, _hdrs, body = http_status(srv.port, method, path)
                except Fail as e:
                    raise Fail("%s %s: %s" % (method, path, e))
                if status != want:
                    raise Fail("%s %s -> %s body %r" % (method, path, status, body[:40]))
                if want == 400 and body != b"bad\n":
                    raise Fail("%s body %r" % (path, body))
                if want == 405 and body != b"method\n":
                    raise Fail("%s body %r" % (path, body))
                if want == 404 and body != b"missing\n":
                    raise Fail("%s body %r" % (path, body))
            raw = socket.create_connection((HOST, srv.port), timeout=3)
            try:
                raw.sendall(b"HEAD /json/1?m=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
                buf = b""
                while b"\r\n\r\n" not in buf:
                    b = raw.recv(65536)
                    if not b:
                        raise Fail("HEAD eof")
                    buf += b
                head, rest = buf.split(b"\r\n\r\n", 1)
                status = int(head.split(b"\r\n", 1)[0].split()[1])
                if status != 405:
                    raise Fail("HEAD %s" % status)
                if b"content-length: 7" not in head.lower():
                    raise Fail("HEAD headers %r" % head)
                if rest:
                    raise Fail("HEAD wrote a body %r" % rest)
            finally:
                raw.close()

        def overflow():
            mx = max(it["price"] * it["quantity"] for it in dataset)
            limit = (2**63 - 1) // mx
            version, status, hdrs, body = one(srv.port, "/json/50?m=%d" % limit)
            assert_ok(dataset, version, status, hdrs, body, 50, limit)
            status, _hdrs, body = http_status(srv.port, "GET", "/json/50?m=%d" % (limit + 1))
            if status != 400 or body != b"bad\n":
                raise Fail("overflow %s %r" % (status, body[:40]))
            status, _hdrs, body = http_status(
                srv.port, "GET", "/json/1?m=9223372036854775808"
            )
            if status != 400:
                raise Fail("huge m %s" % status)

        check("pairs", pairs)
        check("keepalive", keepalive)
        check("extra-query", extra_query)
        check("baseline", baseline)
        check("errors", errors)
        check("overflow", overflow)
    finally:
        rc = srv.stop()

        def shutdown():
            if rc != 0:
                raise Fail("exit %s" % rc)

        check("shutdown", shutdown)

    def gzip_headers():
        gz = Srv(plain, ["--dataset", dataset_path, "--gzip", "--gzip-min-bytes", "0"])
        try:
            path = "/json/25?m=4"
            req = ("GET %s HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n" % path).encode()
            version, status, hdrs, body = read_one(gz.port, req)
            if version != "HTTP/1.1" or status != 200:
                raise Fail("gzip status %s %s" % (version, status))
            if hdrs.get("content-encoding") != "gzip":
                raise Fail("wanted gzip, got %r" % hdrs.get("content-encoding"))
            version, status, hdrs, body = one(gz.port, path)
            assert_ok(dataset, version, status, hdrs, body, 25, 4)
            req = (
                "GET %s HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip;q=0\r\n\r\n" % path
            ).encode()
            version, status, hdrs, body = read_one(gz.port, req)
            assert_ok(dataset, version, status, hdrs, body, 25, 4)
        finally:
            if gz.stop() != 0:
                raise Fail("gzip server exit")

    def help_text():
        code, out, err = run_fail(plain, ["--help"])
        text = out.decode("utf-8", "replace")
        if code != 0:
            raise Fail("exit %s stderr %r" % (code, err))
        if "--dataset" not in text or "/data/dataset.json" not in text or "8081" not in text:
            raise Fail("help %r" % text[-400:])

    def missing_flag_value():
        code, _out, err = run_fail(plain, ["--dataset"])
        if code != 2 or b"needs a path" not in err:
            raise Fail("exit %s stderr %r" % (code, err))

    def empty_env():
        code, _out, err = run_fail(plain, ["--port", "0"], {"MURO_HTTP_DATASET": ""})
        if code != 2 or b"MURO_HTTP_DATASET" not in err:
            raise Fail("exit %s stderr %r" % (code, err))

    def missing_file():
        text = expect_schema_fail(plain, ["--port", "0", "--dataset", dataset_path + ".missing"])
        if "cannot open" not in text:
            raise Fail(text)

    def default_path():
        if os.path.exists("/data/dataset.json"):
            return
        code, out, err = run_fail(plain, ["--port", "0"])
        text = err.decode("utf-8", "replace")
        if code != 2 or b"listening" in out or "/data/dataset.json" not in text:
            raise Fail("exit %s stdout %r stderr %r" % (code, out, err))

    def bad_shapes():
        tmp = tempfile.mkdtemp(prefix="muro-json-")
        try:
            cases = {
                "empty": b"",
                "object": b"{}",
                "empty-array": b"[]",
                "one": json.dumps(dataset[:1]).encode(),
                "forty-nine": json.dumps(dataset[:49]).encode(),
                "fifty-one": json.dumps(dataset + [dataset[0]]).encode(),
            }
            bad_active = json.loads(json.dumps(dataset))
            bad_active[0]["active"] = 1
            cases["active-int"] = json.dumps(bad_active).encode()
            for name, blob in cases.items():
                path = os.path.join(tmp, name + ".json")
                with open(path, "wb") as f:
                    f.write(blob)
                text = expect_schema_fail(plain, ["--port", "0", "--dataset", path])
                if "expected schema" not in text:
                    raise Fail("%s stderr %r" % (name, text))
        finally:
            for fn in os.listdir(tmp):
                os.remove(os.path.join(tmp, fn))
            os.rmdir(tmp)

    def env_and_flag():
        alt = json.loads(json.dumps(dataset))
        alt[0]["name"] = 'Alpha "Widget'
        alt[0]["category"] = "caf\u00e9"
        alt[0]["tags"] = ['a\\b', 'quote"', ""]
        alt[0]["price"] = -2
        alt[0]["quantity"] = 4
        alt[0]["active"] = False
        alt[0]["rating"] = {"score": 0, "count": 1}
        alt[1]["name"] = "line\n\t"
        fd, path = tempfile.mkstemp(prefix="muro-json-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(alt, f)
            child = Srv(plain, ["--dataset", path], {"MURO_HTTP_DATASET": dataset_path + ".missing"})
            try:
                version, status, hdrs, body = one(child.port, "/json/2?m=5")
                assert_ok(alt, version, status, hdrs, body, 2, 5)
            finally:
                if child.stop() != 0:
                    raise Fail("alt server exit")
            child = Srv(plain, ["--port", "0"], {"MURO_HTTP_DATASET": dataset_path})
            try:
                version, status, hdrs, body = one(child.port, "/json/1?m=3")
                got = assert_ok(dataset, version, status, hdrs, body, 1, 3)
                if got["items"][0]["total"] != 14760:
                    raise Fail("env total")
            finally:
                if child.stop() != 0:
                    raise Fail("env server exit")
        finally:
            os.remove(path)

    def plain_on_tls_bin():
        child = Srv(tls_bin, ["--dataset", dataset_path])
        try:
            version, status, hdrs, body = one(child.port, "/json/1?m=3")
            got = assert_ok(dataset, version, status, hdrs, body, 1, 3)
            if got["items"][0]["total"] != 14760:
                raise Fail("total")
        finally:
            if child.stop() != 0:
                raise Fail("tls bin plain exit")

    def tls_http11():
        d = tempfile.mkdtemp(prefix="muro-json-tls-")
        try:
            cert, key = make_certs(d)
            child = Srv(
                tls_bin,
                ["--dataset", dataset_path, "--tls-cert", cert, "--tls-key", key],
            )
            try:
                ctx = client_ctx(["http/1.1"])
                raw = socket.create_connection((HOST, child.port), timeout=3)
                ssock = ctx.wrap_socket(raw, server_hostname=HOST)
                try:
                    if ssock.selected_alpn_protocol() != "http/1.1":
                        raise Fail("alpn %r" % (ssock.selected_alpn_protocol(),))
                    if ssock.version() != "TLSv1.3":
                        raise Fail("version %s" % ssock.version())
                    cipher = ssock.cipher()
                    if not cipher or cipher[0] not in AEAD:
                        raise Fail("cipher %r" % (cipher,))
                    ssock.sendall(get("/json/5?m=3") + get("/json/50?m=6"))
                    version, status, hdrs, body, rest = read_resp(ssock)
                    got = assert_ok(dataset, version, status, hdrs, body, 5, 3)
                    if got["items"][0]["total"] != 14760:
                        raise Fail("tls total")
                    version, status, hdrs, body, rest = read_resp(ssock, rest)
                    assert_ok(dataset, version, status, hdrs, body, 50, 6)
                    if rest:
                        raise Fail("trailing")
                finally:
                    ssock.close()
                ctx = client_ctx(None)
                version, status, hdrs, body = one(child.port, "/json/1?m=3", ctx)
                got = assert_ok(dataset, version, status, hdrs, body, 1, 3)
                if got["items"][0]["tags"] != OFFICIAL_FIRST["tags"]:
                    raise Fail("no-alpn tags")
                ctx = client_ctx(["h2"])
                raw = socket.create_connection((HOST, child.port), timeout=3)
                try:
                    try:
                        sock = ctx.wrap_socket(raw, server_hostname=HOST)
                    except (ssl.SSLError, OSError):
                        pass
                    else:
                        proto = sock.selected_alpn_protocol()
                        sock.close()
                        raise Fail("h2-only client was accepted (%r)" % (proto,))
                finally:
                    try:
                        raw.close()
                    except OSError:
                        pass
            finally:
                if child.stop() != 0:
                    raise Fail("tls server exit")
        finally:
            for fn in os.listdir(d):
                os.remove(os.path.join(d, fn))
            os.rmdir(d)

    check("gzip-headers", gzip_headers)
    check("help", help_text)
    check("dataset-flag-missing-value", missing_flag_value)
    check("dataset-env-empty", empty_env)
    check("dataset-missing", missing_file)
    check("dataset-default-path", default_path)
    check("dataset-bad-schema", bad_shapes)
    check("dataset-path", env_and_flag)
    check("tls-bin-plain", plain_on_tls_bin)
    check("tls-http11", tls_http11)

    failed = [name for name, ok in results if not ok]
    print("json-arena: %d passed, %d failed" % (len(results) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
