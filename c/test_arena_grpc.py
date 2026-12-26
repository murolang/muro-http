#!/usr/bin/env python3
"""Unary gRPC GetSum on c/muro-arena.

usage: test_arena_grpc.py BIN DATASET

The arena binary serves GetSum on the shared plaintext port (h2c),
the prior-knowledge port, and the TLS HTTP/2 port. HTTP/1.1 gets the
status and body and no trailer block. Other arena routes stay as
they are, including on a connection that already carried GetSum.
"""

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_arena
import test_grpc

HOST = test_arena.HOST
PATH = test_grpc.PATH
ARENA_REQ = test_grpc.ARENA_REQ
ARENA_REPLY = test_grpc.ARENA_REPLY

results = []


class Fail(Exception):
    pass


def check(name, fn):
    try:
        fn()
    except (Fail, test_grpc.Fail, test_arena.Fail) as e:
        results.append((name, False))
        print("FAIL %s: %s" % (name, e))
        return
    except Exception as e:
        results.append((name, False))
        print("FAIL %s: %s: %s" % (name, type(e).__name__, e))
        return
    results.append((name, True))
    print("PASS %s" % name)


def want_sum(a, b):
    return (a + b) & 0xFFFFFFFF


def h2_open(port, tls):
    sock = test_grpc.tls_sock(port) if tls else test_grpc.plain_sock(port)
    if tls and sock.selected_alpn_protocol() != "h2":
        sock.close()
        raise Fail("alpn %r" % sock.selected_alpn_protocol())
    try:
        return test_grpc.open_h2(sock)
    except Exception:
        sock.close()
        raise


def h2_req(sid, method, path, body=None, https=False, ctype=None, te=None):
    block = test_grpc.grpc_block(path, ctype=ctype, te=te, method=method, https=https)
    if body is None:
        return test_grpc.headers(sid, block, end_stream=True)
    return test_grpc.headers(sid, block, end_stream=False) + test_grpc.data_frame(
        sid, body, end_stream=True
    )


def expect_route(conn, sid, status, body):
    st = test_grpc.expect(conn, sid, status, body)
    if st["trailers"]:
        raise Fail("route trailers %r" % (st["trailers"],))
    return st


def ctype_of(st):
    return test_grpc.field(st["headers"], b"content-type")


def sample_pairs():
    rng = __import__("random").Random(137)
    fixed = [
        (1, 2),
        (-1, -2),
        (2147483647, 1),
        (-2147483648, -1),
        (-2147483648, -2147483648),
        (2147483647, 2147483647),
        (0, 0),
        (-5, 5),
        (-2147483648, 2147483647),
    ]
    extra = [
        (rng.randint(-2147483648, 2147483647), rng.randint(-2147483648, 2147483647))
        for _ in range(24)
    ]
    return fixed + extra


def test_sample(port, tls, https):
    conn = h2_open(port, tls)
    try:
        conn.send(test_grpc.call_bytes(1, ARENA_REQ, https=https))
        st = test_grpc.expect(conn, 1, 200, ARENA_REPLY, 0, order=["headers", "data", "trailers"])
        if ctype_of(st) != b"application/grpc":
            raise Fail("content-type %r" % ctype_of(st))
    finally:
        conn.s.close()


def test_plus(port, tls, https):
    conn = h2_open(port, tls)
    try:
        conn.send(test_grpc.call_bytes(1, ARENA_REQ, ctype=b"application/grpc+proto", https=https))
        test_grpc.expect(conn, 1, 200, ARENA_REPLY, 0)
    finally:
        conn.s.close()


def test_concurrent(port, tls, https):
    pairs = sample_pairs()
    conn = h2_open(port, tls)
    try:
        blob = b"".join(
            test_grpc.call_bytes(1 + 2 * i, test_grpc.sum_frame(a, b), https=https)
            for i, (a, b) in enumerate(pairs)
        )
        conn.send(blob)
        for i, (a, b) in enumerate(pairs):
            sid = 1 + 2 * i
            st = test_grpc.expect(conn, sid, 200, None, 0, timeout=8)
            got = test_grpc.reply_of(st["data"])
            want = want_sum(a, b)
            if got != want:
                raise Fail("stream %d %d+%d = %d want %d frame %r" % (sid, a, b, got, want, st["data"]))
            if (a, b) == (1, 2) and st["data"] != ARENA_REPLY:
                raise Fail("sample frame %r" % st["data"])
            if st["order"] != ["headers", "data", "trailers"]:
                raise Fail("stream %d order %s" % (sid, st["order"]))
        if conn.goaway:
            raise Fail("goaway %s" % (conn.goaway,))
    finally:
        conn.s.close()


def test_faults(port, tls, https):
    cases = [
        ("text", test_grpc.call_bytes(1, ARENA_REQ, ctype=b"text/plain", https=https), 415, b"unsupported\n", None, None),
        ("grpcx", test_grpc.call_bytes(1, ARENA_REQ, ctype=b"application/grpcx", https=https), 415, b"unsupported\n", None, None),
        ("get-sum", test_grpc.call_bytes(1, None, ctype=b"application/grpc", te=b"trailers", method=b"GET", https=https), 405, b"method\n", None, None),
        ("get-bare-sum", test_grpc.call_bytes(1, None, ctype=None, te=None, method=b"GET", https=https), 415, b"unsupported\n", None, None),
        ("te", test_grpc.call_bytes(1, ARENA_REQ, te=None, https=https), 400, b"bad\n", None, None),
        ("path", test_grpc.call_bytes(1, ARENA_REQ, path=b"/nope", https=https), 200, b"", 12, b"unimplemented"),
        ("path-trunc", test_grpc.call_bytes(1, bytes([0, 0, 0, 0, 4, 0x08, 0x01]), path=b"/nope", https=https), 200, b"", 12, b"unimplemented"),
        ("path-flag", test_grpc.call_bytes(1, bytes([0x02, 0, 0, 0, 0]), path=b"/other.Service/Method", https=https), 200, b"", 12, b"unimplemented"),
        ("compressed", test_grpc.call_bytes(1, bytes([0x01, 0, 0, 0, 0]), https=https), 200, b"", 12, b"compressed"),
        ("bad-flag", test_grpc.call_bytes(1, bytes([0x02, 0, 0, 0, 0]), https=https), 200, b"", 13, b"bad-flag"),
        ("trunc", test_grpc.call_bytes(1, bytes([0, 0, 0, 0, 4, 0x08, 0x01]), https=https), 200, b"", 13, b"truncated"),
        ("extra", test_grpc.call_bytes(1, bytes([0, 0, 0, 0, 2, 0x08, 0x01, 0xFF]), https=https), 200, b"", 13, b"truncated"),
        ("proto", test_grpc.call_bytes(1, bytes([0, 0, 0, 0, 3, 0x0A, 0x01, 0x00]), https=https), 200, b"", 3, b"bad-body"),
        ("oversize", test_grpc.call_bytes(1, bytes([0x00, 0x00, 0x40, 0x00, 0x01]), https=https), 200, b"", 8, b"oversize"),
    ]
    for name, blob, http, body, gst, msg in cases:
        conn = h2_open(port, tls)
        try:
            conn.send(blob)
            order = ["headers", "trailers"] if gst is not None else ["headers", "data"]
            test_grpc.expect(conn, 1, http, body, gst, msg, order)
        except Exception as e:
            raise Fail("%s: %s" % (name, e))
        finally:
            conn.s.close()


def test_te_rst(port, tls, https):
    """HTTP/2 rejects te other than trailers before the gRPC book runs."""
    conn = h2_open(port, tls)
    try:
        conn.send(test_grpc.call_bytes(1, ARENA_REQ, te=b"gzip", https=https))
        ok = conn.until(lambda: (conn.streams.get(1) or {}).get("rst") is not None or conn.goaway is not None, 3)
        st = conn.streams.get(1) or {}
        if not ok or st.get("rst") != 1:
            raise Fail("rst %s goaway %s" % (st.get("rst"), conn.goaway))
        conn.send(test_grpc.call_bytes(3, ARENA_REQ, https=https))
        test_grpc.expect(conn, 3, 200, ARENA_REPLY, 0)
    finally:
        conn.s.close()


def test_grpc_vs_routes(port, tls, https):
    """A gRPC type is the book. The same paths without it stay routes."""
    conn = h2_open(port, tls)
    try:
        conn.send(
            test_grpc.call_bytes(1, ARENA_REQ, path=b"/baseline11", https=https)
            + h2_req(3, b"GET", b"/baseline11?a=2&b=3", https=https)
            + h2_req(5, b"POST", b"/baseline11?a=2&b=3", body=b"4", https=https)
            + h2_req(7, b"GET", b"/", https=https)
            + test_grpc.call_bytes(9, ARENA_REQ, path=b"/echo", https=https)
            + h2_req(11, b"POST", b"/echo", body=b"abc", https=https)
        )
        test_grpc.expect(conn, 1, 200, b"", 12, b"unimplemented", ["headers", "trailers"])
        st = expect_route(conn, 3, 200, b"5")
        if ctype_of(st) != b"text/plain":
            raise Fail("baseline type %r" % ctype_of(st))
        expect_route(conn, 5, 200, b"9")
        expect_route(conn, 7, 404, b"not found\n")
        test_grpc.expect(conn, 9, 200, b"", 12, b"unimplemented", ["headers", "trailers"])
        st = expect_route(conn, 11, 200, b"abc")
        if ctype_of(st) != b"application/octet-stream":
            raise Fail("echo type %r" % ctype_of(st))
    finally:
        conn.s.close()


def test_routes_after(port, tls, https, dataset):
    conn = h2_open(port, tls)
    try:
        conn.send(test_grpc.call_bytes(1, ARENA_REQ, https=https))
        test_grpc.expect(conn, 1, 200, ARENA_REPLY, 0, order=["headers", "data", "trailers"])
        conn.send(
            h2_req(3, b"GET", b"/baseline11?a=2&b=3", https=https)
            + h2_req(5, b"GET", b"/baseline2?a=1&b=1", https=https)
            + h2_req(7, b"GET", b"/pipeline", https=https)
            + h2_req(9, b"POST", b"/pipeline", https=https)
            + h2_req(11, b"POST", b"/echo", body=b"xyz", https=https)
            + h2_req(13, b"GET", b"/missing", https=https)
            + h2_req(15, b"GET", b"/json/1?m=3", https=https)
            + h2_req(17, b"GET", b"/static/hello.txt", https=https)
            + h2_req(19, b"GET", b"/spec", https=https)
            + h2_req(21, b"POST", b"/spec/headers", body=b"zz", https=https)
            + h2_req(23, b"GET", b"/delay/0", https=https)
            + test_grpc.call_bytes(25, ARENA_REQ, path=b"/nope", https=https)
            + test_grpc.call_bytes(27, ARENA_REQ, https=https)
        )
        expect_route(conn, 3, 200, b"5")
        expect_route(conn, 5, 200, b"2")
        expect_route(conn, 7, 200, b"ok")
        expect_route(conn, 9, 405, b"method\n")
        expect_route(conn, 11, 200, b"xyz")
        expect_route(conn, 13, 404, b"not found\n")
        st = expect_route(conn, 15, 200, None)
        if ctype_of(st) != b"application/json":
            raise Fail("json type %r" % ctype_of(st))
        doc = json.loads(st["data"])
        if doc["count"] != 1 or len(doc["items"]) != 1:
            raise Fail("json count %s" % doc.get("count"))
        src = dataset[0]
        item = doc["items"][0]
        if item["total"] != src["price"] * src["quantity"] * 3 or item["id"] != src["id"]:
            raise Fail("json item %s" % item)
        expect_route(conn, 17, 200, b"hello static\n")
        expect_route(conn, 19, 200, b"spec ok")
        expect_route(conn, 21, 200, None)
        expect_route(conn, 23, 200, b"0")
        test_grpc.expect(conn, 25, 200, b"", 12, b"unimplemented", ["headers", "trailers"])
        test_grpc.expect(conn, 27, 200, ARENA_REPLY, 0, order=["headers", "data", "trailers"])
    finally:
        conn.s.close()


def test_spec_headers(port, tls, https):
    conn = h2_open(port, tls)
    try:
        block = test_grpc.grpc_block(b"/spec/headers", ctype=None, te=None, method=b"POST", https=https)
        block += test_grpc.enc_lit_name(b"x-arena-test", b"yes")
        conn.send(test_grpc.headers(21, block, end_stream=False) + test_grpc.data_frame(21, b"zz", end_stream=True))
        st = test_grpc.expect(conn, 21, 200, None)
        if b"x-arena-test: yes\n" not in st["data"].lower():
            raise Fail("headers %r" % st["data"][:200])
    finally:
        conn.s.close()


def h1_sock(port, tls):
    raw = socket.create_connection((HOST, port), 5)
    raw.settimeout(5)
    if not tls:
        return raw
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    try:
        return ctx.wrap_socket(raw, server_hostname=HOST)
    except Exception:
        raw.close()
        raise


def h1_round(sock, method, path, body=None, headers=None):
    lines = [("%s %s HTTP/1.1" % (method, path)).encode(), b"Host: " + HOST.encode()]
    if headers:
        for k, v in headers:
            lines.append(("%s: %s" % (k, v)).encode())
    payload = body if body is not None else b""
    if method in ("POST", "PUT", "PATCH") or payload:
        lines.append(("Content-Length: %d" % len(payload)).encode())
    sock.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + payload)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise Fail("eof before headers %r" % buf[:160])
        buf += chunk
    raw, rest = buf.split(b"\r\n\r\n", 1)
    lines = raw.split(b"\r\n")
    status = int(lines[0].split()[1])
    hdrs = {}
    for ln in lines[1:]:
        if b":" not in ln:
            continue
        k, v = ln.split(b":", 1)
        hdrs[k.strip().lower()] = v.strip()
    if b"content-length" not in hdrs:
        raise Fail("no content-length %r" % raw[:300])
    n = int(hdrs[b"content-length"])
    while len(rest) < n:
        chunk = sock.recv(65536)
        if not chunk:
            raise Fail("short body")
        rest += chunk
    return status, hdrs, rest[:n]


def test_h1(port, tls, label):
    sock = h1_sock(port, tls)
    try:
        status, hdrs, body = h1_round(
            sock,
            "POST",
            "/benchmark.BenchmarkService/GetSum",
            ARENA_REQ,
            [("content-type", "application/grpc"), ("te", "trailers")],
        )
        if status != 200 or body != ARENA_REPLY:
            raise Fail("%s sample %s %r" % (label, status, body))
        if b"application/grpc" not in hdrs.get(b"content-type", b""):
            raise Fail("%s type %r" % (label, hdrs.get(b"content-type")))
        if b"grpc-status" in hdrs:
            raise Fail("%s trailer header %r" % (label, hdrs.get(b"grpc-status")))
        status, hdrs, body = h1_round(sock, "GET", "/pipeline")
        if status != 200 or body != b"ok":
            raise Fail("%s pipeline after grpc %s %r" % (label, status, body))
        status, hdrs, body = h1_round(sock, "GET", "/baseline11?a=2&b=3")
        if status != 200 or body != b"5":
            raise Fail("%s baseline after grpc %s %r" % (label, status, body))
        status, hdrs, body = h1_round(
            sock,
            "POST",
            "/nope",
            ARENA_REQ,
            [("content-type", "application/grpc"), ("te", "trailers")],
        )
        if status != 200 or body != b"":
            raise Fail("%s unimplemented %s %r" % (label, status, body))
        if b"application/grpc" not in hdrs.get(b"content-type", b""):
            raise Fail("%s unimplemented type %r" % (label, hdrs.get(b"content-type")))
        if b"grpc-status" in hdrs:
            raise Fail("%s unimplemented leaked grpc-status" % label)
        status, hdrs, body = h1_round(sock, "GET", "/echo")
        if status != 405 or body != b"method\n":
            raise Fail("%s echo method %s %r" % (label, status, body))
    finally:
        sock.close()
    for name, headers in (
        ("missing te", [("content-type", "application/grpc")]),
        ("bad te", [("content-type", "application/grpc"), ("te", "gzip")]),
    ):
        sock = h1_sock(port, tls)
        try:
            status, hdrs, body = h1_round(
                sock,
                "POST",
                "/benchmark.BenchmarkService/GetSum",
                ARENA_REQ,
                headers,
            )
            if status != 400 or body != b"bad\n":
                raise Fail("%s %s %s %r" % (label, name, status, body))
        finally:
            sock.close()


def test_h1_routes(port, tls, dataset):
    sock = h1_sock(port, tls)
    try:
        status, hdrs, body = h1_round(sock, "GET", "/baseline2?a=4&b=5")
        if status != 200 or body != b"9":
            raise Fail("baseline2 %s %r" % (status, body))
        status, hdrs, body = h1_round(sock, "POST", "/echo", b"abc")
        if status != 200 or body != b"abc":
            raise Fail("echo %s %r" % (status, body))
        status, hdrs, body = h1_round(sock, "GET", "/json/1?m=3")
        if status != 200:
            raise Fail("json %s" % status)
        doc = json.loads(body)
        src = dataset[0]
        if doc["items"][0]["total"] != src["price"] * src["quantity"] * 3:
            raise Fail("json total %s" % doc["items"][0])
        status, hdrs, body = h1_round(sock, "GET", "/static/hello.txt")
        if status != 200 or body != b"hello static\n":
            raise Fail("static %s %r" % (status, body))
        status, hdrs, body = h1_round(sock, "GET", "/spec")
        if status != 200 or body != b"spec ok":
            raise Fail("spec %s %r" % (status, body))
        status, hdrs, body = h1_round(
            sock, "POST", "/spec/headers", b"zz", [("X-Arena-Test", "yes")]
        )
        if status != 200 or b"x-arena-test: yes\n" not in body.lower():
            raise Fail("spec headers %s %r" % (status, body[:200]))
        status, hdrs, body = h1_round(sock, "GET", "/delay/0")
        if status != 200 or body != b"0":
            raise Fail("delay %s %r" % (status, body))
        status, hdrs, body = h1_round(sock, "GET", "/missing")
        if status != 404 or body != b"not found\n":
            raise Fail("404 %s %r" % (status, body))
    finally:
        sock.close()
    sock = h1_sock(port, tls)
    try:
        status, hdrs, body = h1_round(sock, "POST", "/pipeline", b"x")
        if status != 405 or body != b"method\n":
            raise Fail("405 %s %r" % (status, body))
    finally:
        sock.close()


def test_help(binary):
    proc = subprocess.run([binary, "--help"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    text = proc.stdout.decode("utf-8", "replace")
    if proc.returncode != 0 or "GetSum" not in text or "grpc-status" not in text:
        raise Fail("help %s %r" % (proc.returncode, text[:240]))


def main():
    if len(sys.argv) != 3:
        print("usage: test_arena_grpc.py BIN DATASET", file=sys.stderr)
        return 2
    binary, dataset_path = sys.argv[1:]
    with open(dataset_path, "rb") as f:
        dataset = json.loads(f.read())
    tmp = tempfile.TemporaryDirectory()
    cert, key = test_arena.make_certs(tmp.name)
    static = os.path.join(tmp.name, "static")
    os.mkdir(static)
    with open(os.path.join(static, "hello.txt"), "wb") as f:
        f.write(b"hello static\n")
    ports = [test_arena.free_port() for _ in range(4)]
    srv = test_arena.Srv(binary, ports, cert, key, dataset_path, static, workers=1)
    h2_ports = (
        ("h1", ports[0], False, False),
        ("h2c", ports[2], False, False),
        ("h2", ports[3], True, True),
    )
    try:
        check("help", lambda: test_help(binary))
        for label, port, tls, https in h2_ports:
            check(label + "-sample", lambda port=port, tls=tls, https=https: test_sample(port, tls, https))
            check(label + "-plus", lambda port=port, tls=tls, https=https: test_plus(port, tls, https))
            check(label + "-concurrent", lambda port=port, tls=tls, https=https: test_concurrent(port, tls, https))
            check(label + "-faults", lambda port=port, tls=tls, https=https: test_faults(port, tls, https))
            check(label + "-te-rst", lambda port=port, tls=tls, https=https: test_te_rst(port, tls, https))
            check(label + "-vs-routes", lambda port=port, tls=tls, https=https: test_grpc_vs_routes(port, tls, https))
            check(
                label + "-after",
                lambda port=port, tls=tls, https=https: test_routes_after(port, tls, https, dataset),
            )
            check(label + "-spec-headers", lambda port=port, tls=tls, https=https: test_spec_headers(port, tls, https))
        check("h1-grpc", lambda: test_h1(ports[0], False, "h1"))
        check("tls-h1-grpc", lambda: test_h1(ports[1], True, "tls"))
        check("h1-routes", lambda: test_h1_routes(ports[0], False, dataset))
        check("tls-routes", lambda: test_h1_routes(ports[1], True, dataset))
    finally:
        rc = srv.stop()
        err = ""
        try:
            err = open(srv.err_path, "r", errors="replace").read()
        except OSError:
            pass
        tmp.cleanup()
        bad = ""
        if "Sanitizer" in err or "runtime error:" in err:
            bad = err[-500:]
        elif rc not in (0, None, -15):
            bad = "server exit %s\n%s" % (rc, err[-500:])
        if bad and all(ok for _n, ok in results):
            print("FAIL server: %s" % bad)
            results.append(("server", False))
    failed = [name for name, ok in results if not ok]
    print("%d passed, %d failed" % (len(results) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
