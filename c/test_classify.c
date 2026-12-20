/* Feed raw request bytes to the generated classifier.
   Pure views must allocate nothing and stay inside the buffer.
   classify allocates one Classified. Routes are not part of this book. */

#include "shim.h"
#include "request.h"

#include <stdio.h>
#include <string.h>

enum { ST_OK = 0, ST_BAD = 1, ST_NEED = 2, ST_UNIMPL = 3, K_YES = 0, K_NO = 1 };

static int failures;

static void bad(const char *name, const char *what) {
  fprintf(stderr, "FAIL %s: %s\n", name, what);
  failures += 1;
}

static muro__slice of(const char *lit) { return muro__slice_of((const uint8_t *)lit, strlen(lit)); }

static int same(muro__slice s, const char *lit) {
  size_t n = strlen(lit);
  if (s.n != n) return 0;
  if (n == 0) return 1;
  return memcmp(s.p, lit, n) == 0;
}

static int points_at(const uint8_t *p, muro__slice buf) {
  size_t i;
  for (i = 0; i <= buf.n; i++) {
    if (p == buf.p + i) return 1;
  }
  return 0;
}

static int inside(muro__slice v, muro__slice buf) {
  if (v.n > buf.n) return 0;
  if (!points_at(v.p, buf)) return 0;
  return (size_t)(v.p - buf.p) + v.n <= buf.n;
}

static void views_alloc0(const char *name, muro__slice s) {
  muro_http_reset();
  (void)methodView(s);
  (void)targetView(s);
  (void)pathView(s);
  (void)queryView(s);
  (void)versionView(s);
  (void)bodyView(s);
  if (muro_http_allocs() != 0) bad(name, "pure view allocated");
}

static unsigned long classify_of(const char *name, const char *raw, uint8_t st, int check_keep,
                                uint8_t keep) {
  muro__slice s = of(raw);
  Classified *c;
  unsigned long n;
  views_alloc0(name, s);
  muro_http_reset();
  c = classify(s);
  n = muro_http_allocs();
  if (!c || c->muro__field_tag != 0) {
    bad(name, "classified");
    return n;
  }
  if ((uint8_t)c->muro__as.classified.muro__f_0 != st) bad(name, "status");
  if (check_keep && (uint8_t)c->muro__as.classified.muro__f_1 != keep) bad(name, "keep");
  return n;
}

static int is_true(Bool b) { return b == muro__tag_Bool_true_k; }

static int hst_eq(HSt a, HSt b) {
  if (a.muro__field_tag != b.muro__field_tag) return 0;
  return a.muro__as.hst.muro__f_0 == b.muro__as.hst.muro__f_0 &&
         a.muro__as.hst.muro__f_1 == b.muro__as.hst.muro__f_1 &&
         a.muro__as.hst.muro__f_2 == b.muro__as.hst.muro__f_2 &&
         a.muro__as.hst.muro__f_3 == b.muro__as.hst.muro__f_3 &&
         a.muro__as.hst.muro__f_4 == b.muro__as.hst.muro__f_4 &&
         a.muro__as.hst.muro__f_5 == b.muro__as.hst.muro__f_5 &&
         a.muro__as.hst.muro__f_6 == b.muro__as.hst.muro__f_6 &&
         a.muro__as.hst.muro__f_7 == b.muro__as.hst.muro__f_7 &&
         a.muro__as.hst.muro__f_8 == b.muro__as.hst.muro__f_8;
}

static void expect_chunk(const char *name, const char *raw, int done, int bad_frame, uint64_t total) {
  Ck ck;
  muro_http_reset();
  ck = chunkScan(of(raw));
  if (done != is_true(ckDone(ck))) bad(name, "done");
  if (bad_frame != is_true(ckBad(ck))) bad(name, "bad");
  if (ckTotal(ck) != total) bad(name, "total");
  if (muro_http_allocs() != 0) bad(name, "alloc");
}

static void expect_view(const char *name, const char *raw, const char *method, const char *path,
                        const char *query, const char *version, const char *body, int body_empty) {
  muro__slice s = of(raw);
  muro__slice q;
  muro_http_reset();
  if (!same(methodView(s), method) || !inside(methodView(s), s)) bad(name, "method");
  muro_http_reset();
  if (!same(pathView(s), path) || !inside(pathView(s), s)) bad(name, "path");
  muro_http_reset();
  q = queryView(s);
  if (query[0] == 0) {
    if (q.n != 0) bad(name, "query");
  } else if (!same(q, query) || !inside(q, s)) {
    bad(name, "query");
  }
  muro_http_reset();
  if (!same(versionView(s), version) || !inside(versionView(s), s)) bad(name, "version");
  muro_http_reset();
  if (body_empty) {
    if (bodyView(s).n != 0) bad(name, "body");
  } else if (!same(bodyView(s), body) || !inside(bodyView(s), s)) {
    bad(name, "body");
  }
}

static void expect_header(const char *name, const char *raw) {
  muro__slice s = of(raw);
  muro__slice miss;
  muro__slice empty;
  muro__slice host;
  muro_http_reset();
  if (headerCount(s) != 3 || muro_http_allocs() != 0) bad(name, "count");
  muro_http_reset();
  if (!same(headerName(s, 0), "Host") || !inside(headerName(s, 0), s)) bad(name, "name");
  muro_http_reset();
  host = findHeader(s, of("host"));
  if (!same(host, "t") || !inside(host, s) || muro_http_allocs() != 0) bad(name, "find host");
  muro_http_reset();
  empty = findHeader(s, of("x-empty"));
  if (empty.n != 0 || !points_at(empty.p, s)) bad(name, "empty value");
  muro_http_reset();
  miss = findHeader(s, of("zzz"));
  if (miss.n != 0 || points_at(miss.p, s)) bad(name, "missing header");
}

static void expect_abs(const char *name, const char *raw, const char *path, const char *query,
                       const char *target, const char *host, int host_field) {
  muro__slice s = of(raw);
  muro__slice v;
  muro_http_reset();
  v = pathView(s);
  if (!same(v, path) || !inside(v, s) || muro_http_allocs() != 0) bad(name, "path");
  muro_http_reset();
  v = queryView(s);
  if (query[0] == 0) {
    if (v.n != 0) bad(name, "query");
  } else if (!same(v, query) || !inside(v, s)) {
    bad(name, "query");
  }
  muro_http_reset();
  v = targetView(s);
  if (!same(v, target) || !inside(v, s) || muro_http_allocs() != 0) bad(name, "target");
  muro_http_reset();
  v = findHeader(s, of("host"));
  if (!same(v, host) || !inside(v, s) || muro_http_allocs() != 0) bad(name, "find host");
  if (!host_field) return;
  muro_http_reset();
  v = headerValue(s, 0);
  if (!same(v, host) || !inside(v, s)) bad(name, "header value");
  muro_http_reset();
  if (!same(headerName(s, 0), "Host")) bad(name, "header name");
}

int main(void) {
  unsigned long health_allocs;
  unsigned long post_allocs;
  const char *health = "GET /health HTTP/1.1\r\nHost: t\r\n\r\n";
  const char *post = "POST /posts HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nab";
  const char *headers =
      "GET /health HTTP/1.1\r\nHost: t\r\nX-Empty:\r\nConnection: close\r\n\r\n";
  const char *glued = "GET/feed\r\n";
  muro__slice g;
  Classified *c;

  health_allocs = classify_of("health", health, ST_OK, 1, K_YES);
  if (health_allocs != 1) bad("health", "allocs");
  expect_view("health", health, "GET", "/health", "", "HTTP/1.1", "", 1);
  muro_http_reset();
  if (contentLength(of(health)) != 0) bad("health", "content-length");

  classify_of("host-missing", "GET /health HTTP/1.1\r\n\r\n", ST_BAD, 0, 0);
  classify_of("host-dup", "GET /health HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", ST_BAD, 0, 0);
  classify_of("host-userinfo", "GET / HTTP/1.1\r\nHost: user@t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("host-path", "GET / HTTP/1.1\r\nHost: t/x\r\n\r\n", ST_BAD, 0, 0);
  classify_of("host-empty", "GET / HTTP/1.1\r\nHost: \r\n\r\n", ST_BAD, 0, 0);
  classify_of("host-empty-10", "GET / HTTP/1.0\r\nHost: \r\n\r\n", ST_OK, 1, K_NO);
  classify_of("host-empty-abs", "GET http://t/ HTTP/1.1\r\nHost: \r\n\r\n", ST_OK, 1, K_YES);
  classify_of("host-empty-star", "OPTIONS * HTTP/1.1\r\nHost: \r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-https", "GET https://h/a?x=1 HTTP/1.1\r\nHost: other\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-upper", "GET HTTP://h/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-empty", "GET http://h HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-q", "GET http://h?x=1 HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-v6", "GET http://[::1]:80/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-port0", "GET http://h:0/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-port-max", "GET http://h:65535/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-port-lead", "GET http://h:00080/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-pct-at", "GET http://h%40x/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-at-path", "GET http://h/a@b HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-ftp", "GET ftp://h/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-httpx", "GET httpx://h/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-10", "GET http://h/a HTTP/1.0\r\n\r\n", ST_OK, 1, K_NO);
  classify_of("abs-10-disagree", "GET http://h/a HTTP/1.0\r\nHost: other\r\n\r\n", ST_OK, 1, K_NO);
  classify_of("abs-empty-port", "GET http://h:/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-empty-port-v6", "GET http://[::1]:/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1,
              K_YES);
  classify_of("abs-user", "GET http://u@h/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-empty-auth", "GET http:///a HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-noscheme-auth", "GET http:/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-opaque", "GET http:h HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-bare", "GET http:// HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-port-hi", "GET http://h:65536/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-port-wide", "GET http://h:99999/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-hash", "GET http://h/a#b HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-bad-byte", "GET http://h|x/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("abs-trace", "TRACE http://h/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("abs-trace-bad", "TRACE http://u@h/a HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("origin-hash", "GET /a#b HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("host-port-wide", "GET / HTTP/1.1\r\nHost: h:99999\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("connect-auth", "CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("connect-http", "CONNECT http:80 HTTP/1.1\r\nHost: http:80\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("connect-https", "CONNECT https:443 HTTP/1.1\r\nHost: https:443\r\n\r\n", ST_OK, 1,
              K_YES);
  classify_of("connect-HTTP", "CONNECT HTTP:80 HTTP/1.1\r\nHost: HTTP:80\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("connect-abs", "CONNECT http://h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n", ST_BAD, 0, 0);
  expect_abs("abs-views", "GET http://other:9/a?x=1 HTTP/1.1\r\nHost: t\r\n\r\n", "/a", "x=1",
             "/a?x=1", "other:9", 1);
  expect_abs("abs-empty-views", "GET HTTP://h HTTP/1.1\r\nHost: t\r\n\r\n", "/", "", "/", "h", 1);
  expect_abs("abs-q-views", "GET http://h?x=1 HTTP/1.1\r\nHost: t\r\n\r\n", "/", "x=1", "?x=1", "h",
             1);
  expect_abs("abs-trail-q", "GET http://h/a? HTTP/1.1\r\nHost: t\r\n\r\n", "/a", "", "/a?", "h", 1);
  expect_abs("abs-v6-views", "GET http://[::1]/a HTTP/1.1\r\nHost: t\r\n\r\n", "/a", "", "/a",
             "[::1]", 1);
  expect_abs("abs-10-views", "GET http://h/a HTTP/1.0\r\n\r\n", "/a", "", "/a", "h", 0);
  expect_abs("abs-10-disagree", "GET http://h/a HTTP/1.0\r\nHost: other\r\n\r\n", "/a", "", "/a",
             "h", 1);
  expect_abs("abs-empty-port", "GET http://h:/a HTTP/1.1\r\nHost: t\r\n\r\n", "/a", "", "/a", "h",
             1);
  expect_abs("abs-empty-port-v6", "GET http://[::1]:/a HTTP/1.1\r\nHost: t\r\n\r\n", "/a", "", "/a",
             "[::1]", 1);
  {
    const char *raws[] = {
        "CONNECT http:80 HTTP/1.1\r\nHost: http:80\r\n\r\n",
        "CONNECT https:443 HTTP/1.1\r\nHost: https:443\r\n\r\n",
        "CONNECT HTTP:80 HTTP/1.1\r\nHost: HTTP:80\r\n\r\n",
        "CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n",
    };
    const char *targets[] = {"http:80", "https:443", "HTTP:80", "h:443", "*"};
    const char *names[] = {"connect-http", "connect-https", "connect-HTTP", "connect-h",
                           "opt-star"};
    int i;
    for (i = 0; i < 5; i++) {
      muro__slice s = of(raws[i]);
      muro__slice v;
      muro_http_reset();
      v = targetView(s);
      if (!same(v, targets[i]) || !inside(v, s) || muro_http_allocs() != 0) bad(names[i], "target");
    }
  }
  {
    muro__slice ftp = of("GET ftp://t/a HTTP/1.1\r\nHost: t\r\n\r\n");
    muro_http_reset();
    if (!same(pathView(ftp), "ftp://t/a") || !inside(pathView(ftp), ftp)) bad("abs-ftp", "path");
    muro_http_reset();
    if (!same(findHeader(ftp, of("host")), "t")) bad("abs-ftp", "host");
  }
  classify_of("host-comma", "GET / HTTP/1.1\r\nHost: t, u\r\n\r\n", ST_BAD, 0, 0);
  classify_of("host-port", "GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("host-v6", "GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("host-pct", "GET / HTTP/1.1\r\nHost: a%2Cb\r\n\r\n", ST_OK, 1, K_YES);
  classify_of("http10", "GET /health HTTP/1.0\r\n\r\n", ST_OK, 1, K_NO);
  classify_of("http10-dup", "GET /health HTTP/1.0\r\nHost: a\r\nHost: b\r\n\r\n", ST_BAD, 0, 0);
  classify_of("close", "GET /health HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", ST_OK, 1,
              K_NO);
  classify_of("enclose", "GET /health HTTP/1.1\r\nHost: t\r\nConnection: enclose\r\n\r\n", ST_OK, 1,
              K_YES);
  classify_of("close-foo", "GET /health HTTP/1.1\r\nHost: t\r\nConnection: close, foo\r\n\r\n",
              ST_OK, 1, K_NO);
  classify_of("closeable", "GET /health HTTP/1.1\r\nHost: t\r\nConnection: closeable\r\n\r\n",
              ST_OK, 1, K_YES);
  classify_of("keep-alive-10", "GET /health HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n", ST_OK, 1,
              K_YES);
  classify_of("close-then-alive",
              "GET /health HTTP/1.1\r\nHost: t\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n",
              ST_OK, 1, K_NO);
  classify_of("alive-then-close",
              "GET /health HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
              ST_OK, 1, K_NO);
  classify_of("close-ws", "GET /health HTTP/1.1\r\nHost: t\r\nConnection:  close \r\n\r\n", ST_OK, 1,
              K_NO);
  classify_of("empty-target", "GET  HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
  classify_of("bare-lf", "GET /health HTTP/1.1\nHost: t\n\n", ST_BAD, 0, 0);
  classify_of("bare-lf-one", "GET /health HTTP/1.1\n", ST_BAD, 0, 0);
  classify_of("cl-plus", "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: +1\r\n\r\n", ST_BAD, 0, 0);
  classify_of("te", "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n", ST_NEED, 0,
              0);
  classify_of("glued-line", "GET/feed HTTP/1.1\r\n\r\n", ST_BAD, 0, 0);
  classify_of("partial", "GET /health HTTP/1.1\r\n", ST_NEED, 0, 0);
  classify_of("need-body", "POST /posts HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\n", ST_NEED,
              0, 0);
  post_allocs = classify_of("post", post, ST_OK, 1, K_YES);
  if (post_allocs != 1) bad("post", "allocs");
  expect_view("post", post, "POST", "/posts", "", "HTTP/1.1", "ab", 0);
  muro_http_reset();
  if (contentLength(of(post)) != 2) bad("post", "content-length");
  {
    const char *spaced = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length : 2\r\n\r\nab";
    const char *tabbed = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length\t: 2\r\n\r\nab";
    const char *lead = "POST /p HTTP/1.1\r\nHost: t\r\n Content-Length: 2\r\n\r\nab";
    const char *ows = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length:  2\r\n\r\nab";
    muro__slice sp = of(spaced);
    muro__slice cl;
    classify_of("cl-ws", spaced, ST_BAD, 0, 0);
    muro_http_reset();
    if (contentLength(sp) != 0) bad("cl-ws", "content-length");
    muro_http_reset();
    if (bodyView(sp).n != 0) bad("cl-ws", "body");
    muro_http_reset();
    cl = findHeader(sp, of("content-length"));
    if (cl.n != 0 || points_at(cl.p, sp)) bad("cl-ws", "find");
    classify_of("cl-tab", tabbed, ST_BAD, 0, 0);
    classify_of("cl-lead", lead, ST_BAD, 0, 0);
    classify_of("cl-ows", ows, ST_OK, 1, K_YES);
    muro_http_reset();
    if (contentLength(of(ows)) != 2) bad("cl-ows", "content-length");
    muro_http_reset();
    if (!same(bodyView(of(ows)), "ab")) bad("cl-ows", "body");
  }
  expect_view("query", "GET /feed?x=1 HTTP/1.1\r\nHost: t\r\n\r\n", "GET", "/feed", "x=1",
              "HTTP/1.1", "", 1);
  classify_of("query", "GET /feed?x=1 HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
  expect_header("headers", headers);

  g = of(glued);
  muro_http_reset();
  c = classify(g);
  if ((int)c->muro__as.classified.muro__f_0 != ST_NEED) bad("no-space", "status");
  if ((int)c->muro__as.classified.muro__f_1 != K_YES) bad("no-space", "keep");
  muro_http_reset();
  if (!same(methodView(g), "GET/feed\r") || !inside(methodView(g), g)) bad("no-space", "method");

  {
    const char *hi =
        "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
    const char *ext =
        "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=1\r\nhello\r\n0\r\n\r\n";
    const char *trail =
        "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-A: b\r\n\r\n";
    const char *pipe =
        "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /x HTTP/1.1\r\n";
    char big[160];
    char cap[160];
    muro_http_reset();
    if (methodCode(of("HEAD /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 0) bad("meth-head", "code");
    muro_http_reset();
    if (methodCode(of("PUT /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 0) bad("meth-put", "code");
    muro_http_reset();
    if (methodCode(of("DELETE /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 0) bad("meth", "delete");
    muro_http_reset();
    if (methodCode(of("OPTIONS /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 0) bad("meth", "options");
    muro_http_reset();
    if (methodCode(of("PATCH /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 0) bad("meth", "patch");
    muro_http_reset();
    if (methodCode(of("TRACE /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 1) bad("meth-trace", "code");
    muro_http_reset();
    if (methodCode(of("CONNECT x HTTP/1.1\r\nHost: t\r\n\r\n")) != 1) bad("meth", "connect");
    muro_http_reset();
    if (methodCode(of("get /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 1) bad("meth", "lower");
    muro_http_reset();
    if (methodCode(of("G(ET /x HTTP/1.1\r\nHost: t\r\n\r\n")) != 2) bad("meth-bad", "code");
    muro_http_reset();
    if (methodCode(of("OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n")) != 0) bad("meth-star", "code");
    muro_http_reset();
    if (methodCode(of("GET * HTTP/1.1\r\nHost: t\r\n\r\n")) != 2) bad("meth-get-star", "code");
    classify_of("opt-star", "OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
    classify_of("get-star", "GET * HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
    classify_of("meth-bad", "G(ET /x HTTP/1.1\r\nHost: t\r\n\r\n", ST_BAD, 0, 0);
    classify_of("trace-ok", "TRACE /x HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
    classify_of("put-ok", "PUT /x HTTP/1.1\r\nHost: t\r\n\r\n", ST_OK, 1, K_YES);
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n")) != 1)
      bad("te-chunk", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: Chunked\r\n\r\n")) != 1)
      bad("te", "case");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n")) != 2)
      bad("te-gzip", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, gzip\r\n\r\n")) != 3)
      bad("te-not-final", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked\r\n\r\n")) != 2)
      bad("te-gzip-code", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, chunked\r\n\r\n")) != 3)
      bad("te", "twice");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;q=1\r\n\r\n")) != 3)
      bad("te-chunk-param", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked ; q=1\r\n\r\n")) != 3)
      bad("te-chunk-ows", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip;q=1\r\n\r\n")) != 3)
      bad("te-gzip-param", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;q=1, gzip\r\n\r\n")) != 3)
      bad("te-param-not-final", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;\r\n\r\n")) != 3)
      bad("te-param-empty", "code");
    muro_http_reset();
    /* A quote is still a parameter. The book byte strings have no '"'. */
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;q=\"a,b\"\r\n\r\n")) != 3)
      bad("te-param-quote", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;q=\"\"\r\n\r\n")) != 3)
      bad("te-param-empty-q", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;@@@\r\n\r\n")) != 3)
      bad("te-param-junk", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;q=1, chunked\r\n\r\n")) !=
        3)
      bad("te-param-twice", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip;q=1, chunked\r\n\r\n")) != 3)
      bad("te-gzip-param-final", "code");
    muro_http_reset();
    /* ';' makes the coding bad, whether or not the tail has '='. */
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chu;nked\r\n\r\n")) != 3)
      bad("te-param-cut", "code");
    muro_http_reset();
    if (teCode(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chu;n=1\r\n\r\n")) != 3)
      bad("te-param-unknown", "code");
    classify_of("te-cl",
                "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
                ST_BAD, 0, 0);
    classify_of("cl-te",
                "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                ST_BAD, 0, 0);
    classify_of("te-10", "POST /p HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", ST_BAD, 0, 0);
    classify_of("te-two",
                "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: "
                "chunked\r\n\r\n",
                ST_BAD, 0, 0);
    /* Keep here is the Connection bit. No close token, so HTTP/1.1
       stays keep-yes. The image forces close for origin 2. That
       wire close is not this tag. */
    classify_of("te-gzip", "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n",
                ST_UNIMPL, 1, K_YES);
    classify_of("te-list", "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
                ST_BAD, 0, 0);
    classify_of("te-gzip-final",
                "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", ST_UNIMPL,
                1, K_YES);
    classify_of("te-hi", hi, ST_OK, 1, K_YES);
    muro_http_reset();
    if (bodyView(of(hi)).n != 0) bad("te-hi", "body view");
    muro_http_reset();
    if (expectCode(of("POST /p HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: "
                      "1\r\n\r\n")) != 1)
      bad("exp-100", "code");
    muro_http_reset();
    if (expectCode(of("POST /p HTTP/1.1\r\nHost: t\r\nExpect: 100-Continue\r\nContent-Length: "
                      "1\r\n\r\n")) != 1)
      bad("exp", "case");
    muro_http_reset();
    if (expectCode(of(
            "POST /p HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nExpect: 100-continue\r\n\r\n")) !=
        2)
      bad("exp-two", "code");
    muro_http_reset();
    if (expectCode(of("POST /p HTTP/1.1\r\nHost: t\r\nExpect:\r\n\r\n")) != 2) bad("exp", "empty");
    expect_chunk("ck-empty",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1, 0,
                 0);
    expect_chunk("ck-hi", hi, 1, 0, 2);
    expect_chunk("ck-ext", ext, 1, 0, 5);
    expect_chunk("ck-bws-sp",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                 "5 ;ext=value\r\nhello\r\n0\r\n\r\n",
                 1, 0, 5);
    expect_chunk("ck-bws-cr",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                 "5 \r\nhello\r\n0\r\n\r\n",
                 0, 1, 0);
    expect_chunk("ck-bws-digit",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                 "5 5;x\r\nhello\r\n0\r\n\r\n",
                 0, 1, 0);
    expect_chunk("ck-obs",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                 "5;a=\"\x80\"\r\nhello\r\n0\r\n\r\n",
                 1, 0, 5);
    expect_chunk("ck-qpair",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                 "5;a=\"x\\\"y\"\r\nhello\r\n0\r\n\r\n",
                 1, 0, 5);
    expect_chunk("ck-multi",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                 "5;a;b=c\r\nhello\r\n0\r\n\r\n",
                 1, 0, 5);
    expect_chunk("ck-trail", trail, 1, 0, 2);
    expect_chunk("ck-bad-size",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n", 0, 1, 0);
    expect_chunk("ck-overflow",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
                 "fffffffffffffffff\r\n",
                 0, 1, 0);
    expect_chunk("ck-nocolon",
                 "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nFoo\r\n\r\n",
                 0, 1, 0);
    classify_of("ck-bad-status",
                "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n", ST_BAD, 0,
                0);
    muro_http_reset();
    if (framedEnd(of(hi)) != strlen(hi)) bad("frame", "chunk");
    muro_http_reset();
    if (framedEnd(of(pipe)) >= strlen(pipe)) bad("frame", "pipe");
    muro_http_reset();
    if (framedEnd(of(post)) != strlen(post)) bad("frame", "post");
    /* Header only. stream-cl and cap-cl are C checks in this file,
       not book equations. The skipped refls are stream-take-hi and
       stream-take-edge. */
    snprintf(big, sizeof big, "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 16385\r\n\r\n");
    classify_of("stream-cl", big, ST_OK, 1, K_YES);
    muro_http_reset();
    if (contentLength(of(big)) != 16385) bad("stream-cl", "length");
    muro_http_reset();
    if (streamTake(of(big)) != 1) bad("stream-take-hi", "take");
    snprintf(cap, sizeof cap, "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 16384\r\n\r\n");
    classify_of("cap-cl", cap, ST_NEED, 0, 0);
    muro_http_reset();
    if (streamTake(of(cap)) != 0) bad("stream-take-edge", "take");
    muro_http_reset();
    if (streamTake(of("POST /posts HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\n")) != 0)
      bad("post-take-short", "take");
    muro_http_reset();
    if (streamTake(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n")) != 0)
      bad("ck-take-hdr", "take");
    muro_http_reset();
    if (headerEnd(of("GET /health HTTP/1.1\nHost: t\n\n")) !=
        strlen("GET /health HTTP/1.1\nHost: t\n\n") + 1)
      bad("bare-lf", "header-end");
    muro_http_reset();
    if (is_true(headersDone(of("GET /health HTTP/1.1\nHost: t\n\n")))) bad("bare-lf", "headers-done");
    muro_http_reset();
    if (streamTake(of("POST /p HTTP/1.1\nHost: t\nContent-Length: 16385\n\n")) != 0)
      bad("stream-take-lf", "take");
    /* Same inputs as the ExUnit-skipped U64 refls. ExUnit drops them
       because the normal form is a machine term. These compare the
       numbers the refls name. */
    muro_http_reset();
    if (crlfEnd(of("\r\n\r\n")) != 4) bad("crlf-end", "off");
    muro_http_reset();
    if (lfEnd(of("\n\n")) != 2) bad("lf-end", "off");
    muro_http_reset();
    if (headerEnd(of("GET /health HTTP/1.1\r\n\r\n")) != 24) bad("hdr-prefers-crlf", "off");
    muro_http_reset();
    if (headerCount(of("GET /health HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")) != 2)
      bad("header-count", "n");
    muro_http_reset();
    if (!same(headerName(of("GET /health HTTP/1.1\r\nHost: t\r\n\r\n"), 0), "Host"))
      bad("header-name-0", "name");
    muro_http_reset();
    if (framedEnd(of("POST /posts HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\nab")) != 54)
      bad("post-framed", "end");
    muro_http_reset();
    if (framedEnd(of("POST /posts HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\n\r\n")) != 52)
      bad("post-framed-short", "end");
    muro_http_reset();
    if (framedEnd(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")) !=
        62)
      bad("ck-framed", "end");
    muro_http_reset();
    if (framedEnd(of("POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n")) != 57)
      bad("ck-framed-hdr", "end");
    muro_http_reset();
    if (framedEnd(of(big)) != 52) bad("stream-end-hi", "end");
    muro_http_reset();
    if (framedEnd(of(cap)) != 52) bad("stream-end-edge", "end");
    classify_of("cl-overflow",
                "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 99999999999999999999\r\n\r\n",
                ST_BAD, 0, 0);
    classify_of("cl-max", "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 4294967295\r\n\r\n",
                ST_OK, 1, K_YES);
    muro_http_reset();
    if (contentLength(of("POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 4294967295\r\n\r\n")) !=
        4294967295ull)
      bad("cl-max", "value");
    classify_of("cl-bound", "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 4294967296\r\n\r\n",
                ST_BAD, 0, 0);
    classify_of("cl-wide", "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 8589934592\r\n\r\n",
                ST_BAD, 0, 0);
    classify_of("cl-long",
                "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: "
                "0000000000000000000000000000000000000000\r\n\r\n",
                ST_BAD, 0, 0);
    /* Single-pass header validation: headOk matches headSlow and
       cursor resume preserves the validation bit across every split. */
    {
#define SP_CASE(name, lit, ok, st) {name, lit, sizeof(lit) - 1, ok, st}
      static const struct {
        const char *name;
        const char *raw;
        size_t len;
        int want_head_ok;
        uint8_t want_status;
      } cases[] = {
          SP_CASE("sp-ok", "GET / HTTP/1.1\r\nHost: t:8080\r\nX-Tab:\tb\r\nX-Obs: \xff\r\n\r\n", 1,
                  ST_OK),
          SP_CASE("sp-bad-val-nul", "GET / HTTP/1.1\r\nX-A: b\0\r\nHost: t\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-val-cr", "GET / HTTP/1.1\r\nHost: t\r\nX-A: b\rc\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-name-sp", "GET / HTTP/1.1\r\nX A: b\r\nHost: t\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-name-empty", "GET / HTTP/1.1\r\n: v\r\nHost: t\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-nocolon", "GET / HTTP/1.1\r\nHost: t\r\nNoColon\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-req-nul", "GET /a\0 HTTP/1.1\r\nHost: t\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-req-utf", "GET /caf\xc3\xa9 HTTP/1.1\r\nHost: t\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-bare-lf", "GET / HTTP/1.1\nHost: t\r\n\r\n", 0, ST_BAD),
          SP_CASE("sp-bad-cl-syntax-ok", "GET / HTTP/1.1\r\nHost: t\r\nContent-Length: abc\r\n\r\n",
                  1, ST_BAD),
      };
#undef SP_CASE
      size_t ci;
      for (ci = 0; ci < sizeof cases / sizeof cases[0]; ci++) {
        muro__slice full = muro__slice_of((const uint8_t *)cases[ci].raw, cases[ci].len);
        size_t cut;
        muro_http_reset();
        if (is_true(headOk(full)) != cases[ci].want_head_ok) bad(cases[ci].name, "headOk");
        if (muro_http_allocs() != 0) bad(cases[ci].name, "headOk alloc");
        muro_http_reset();
        if (is_true(headOk(full)) != is_true(headSlow(full))) bad(cases[ci].name, "headSlow");
        muro_http_reset();
        if ((uint8_t)statusOf(full) != cases[ci].want_status) bad(cases[ci].name, "statusOf");
        if (muro_http_allocs() != 0) bad(cases[ci].name, "statusOf alloc");
        for (cut = 0; cut <= cases[ci].len; cut++) {
          muro__slice pre = muro__slice_of((const uint8_t *)cases[ci].raw, cut);
          HSt st_pre;
          HSt st_res;
          muro_http_reset();
          st_pre = scan(pre);
          st_res = scanAt(packCur(st_pre, (uint64_t)cut), packFl(st_pre), scanCL(st_pre), full);
          if (is_true(headOkSt(st_res)) != cases[ci].want_head_ok)
            bad(cases[ci].name, "resume headOkSt");
          if ((uint8_t)statusOfAt(0, st_res, full) != cases[ci].want_status)
            bad(cases[ci].name, "resume statusOfAt");
          if (muro_http_allocs() != 0) bad(cases[ci].name, "resume alloc");
        }
      }
    }
    /* Single-slice request line: parseReqLine allocates 0, its fields
       match the standalone view functions, and its predicates match
       independent checks computed from those standalone views. */
    {
      static const char *rl_cases[] = {
          "",
          "GET",
          "GET\r\n",
          "GET/feed\r\n",
          "GET /health\r\n",
          "GET / ",
          "GET  HTTP/1.1\r\nHost: t\r\n\r\n",
          "GET /health HTTP/1.1\r\nHost: t\r\n\r\n",
          "GET /health HTTP/1.0\r\n\r\n",
          "GET /health HTTP/1.1\nHost: t\n\n",
          "GET / HTTP/1.1",
          "GET / HTTP/1.1\r",
          "GET / HTTP/1.\r\n",
          "GET /health HTTP/1.1extra\r\nHost: t\r\n\r\n",
          "GET http://h:80/a?x=1 HTTP/1.1\r\nHost: t\r\n\r\n",
          "GET http:h HTTP/1.1\r\nHost: t\r\n\r\n",
          "OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n",
          "GET * HTTP/1.1\r\nHost: t\r\n\r\n",
          "CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
          "CONNECT http://h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
          "HEAD /x HTTP/1.1\r\nHost: t\r\n\r\n",
          "TRACE /x HTTP/1.1\r\nHost: t\r\n\r\n",
      };
      size_t ri;
      for (ri = 0; ri < sizeof rl_cases / sizeof rl_cases[0]; ri++) {
        muro__slice s = of(rl_cases[ri]);
        ReqLine rl;
        muro__slice m;
        muro__slice t;
        muro__slice v;
        muro__slice om;
        muro__slice ot;
        muro__slice ov;
        muro__slice ovv;
        const uint8_t *lf;
        size_t flen;
        size_t sp_count = 0;
        size_t k;
        int ref_miss;
        int ref_vok;
        int ref_lok;
        int ref_v11;
        int rl_v11;
        uint64_t ref_mcode;
        int ref_fbad;
        Keep ref_kdef;
        muro_http_reset();
        rl = parseReqLine(s);
        m = rlMeth(rl);
        t = rlTarget(rl);
        v = rlVer(rl);
        if (muro_http_allocs() != 0) bad("parseReqLine", "alloc");
        om = methodView(s);
        ot = rawTarget(s);
        ov = versionTok(s);
        ovv = versionView(s);
        if (m.n != om.n || (m.n != 0 && memcmp(m.p, om.p, m.n) != 0))
          bad("parseReqLine", "meth");
        if (t.n != ot.n || (t.n != 0 && memcmp(t.p, ot.p, t.n) != 0))
          bad("parseReqLine", "target");
        if (v.n != ov.n || (v.n != 0 && memcmp(v.p, ov.p, v.n) != 0))
          bad("parseReqLine", "ver");
        if (m.n != 0 && !inside(m, s)) bad("parseReqLine", "meth inside");
        if (t.n != 0 && !inside(t, s)) bad("parseReqLine", "target inside");
        if (v.n != 0 && !inside(v, s)) bad("parseReqLine", "ver inside");
        /* Independent reference checks built from s and standalone views. */
        lf = s.n != 0 ? (const uint8_t *)memchr(s.p, '\n', s.n) : NULL;
        flen = lf ? (size_t)(lf - s.p) : s.n;
        for (k = 0; k < flen; k++) {
          if (s.p[k] == ' ') sp_count++;
        }
        ref_miss = sp_count < 2;
        ref_vok = same(ov, "HTTP/1.1") || same(ov, "HTTP/1.0");
        ref_lok = ot.n != 0 && !ref_miss && ref_vok;
        ref_v11 = same(ovv, "HTTP/1.1");
        rl_v11 = v.n >= 8 && memcmp(v.p, "HTTP/1.1", 8) == 0;
        if (rl_v11 != ref_v11) bad("parseReqLine", "ver11");
        if (is_true(missingSpaceRl(rl)) != ref_miss) bad("parseReqLine", "missingSpace");
        if (is_true(versionOkRl(rl)) != ref_vok) bad("parseReqLine", "versionOk");
        if (is_true(lineOkRl(rl)) != ref_lok) bad("parseReqLine", "lineOk");
        if (methFold(om) == 2 || (same(ot, "*") && !same(om, "OPTIONS")))
          ref_mcode = 2;
        else if (is_true(knownMethod(om)))
          ref_mcode = 0;
        else
          ref_mcode = 1;
        if (methodCodeRl(rl) != ref_mcode) bad("parseReqLine", "methodCode");
        ref_fbad = same(om, "CONNECT") ? (absColon(ot) != 0)
                                       : (is_true(absBad(ot)) || is_true(absNoAuth(ot)));
        if (is_true(formBadRl(rl)) != ref_fbad) bad("parseReqLine", "formBad");
        ref_kdef = same(ov, "HTTP/1.0") ? muro__tag_Keep_keepzdno : muro__tag_Keep_keepzdyes;
        if (keepDefaultRl(rl) != ref_kdef) bad("parseReqLine", "keepDefault");
      }
    }
    /* Leading/trailing whitespace fast paths: leadCount, trailEnd, and
       trimmed allocate 0 and match both the slow folds and independent
       C reference loops. */
    {
#define TR_CASE(lit) {lit, sizeof(lit) - 1}
      static const struct {
        const char *raw;
        size_t len;
      } tr_cases[] = {
          TR_CASE(""),
          TR_CASE(" "),
          TR_CASE("\t"),
          TR_CASE("\r"),
          TR_CASE("a"),
          TR_CASE("  "),
          TR_CASE(" \t"),
          TR_CASE("\r "),
          TR_CASE(" a"),
          TR_CASE("\ta"),
          TR_CASE("\ra"),
          TR_CASE("a "),
          TR_CASE("a\t"),
          TR_CASE("a\r"),
          TR_CASE(" a "),
          TR_CASE("  a"),
          TR_CASE("   a"),
          TR_CASE("  \t a \t\r "),
          TR_CASE(" \t\r"),
          TR_CASE(" a b "),
          TR_CASE(" api.example.com"),
          TR_CASE(" \0 "),
          TR_CASE(" \xff "),
      };
#undef TR_CASE
      size_t ti;
      for (ti = 0; ti < sizeof tr_cases / sizeof tr_cases[0]; ti++) {
        muro__slice s = muro__slice_of((const uint8_t *)tr_cases[ti].raw, tr_cases[ti].len);
        uint64_t l;
        uint64_t te;
        muro__slice tr;
        size_t ref_l = 0;
        size_t ref_te = tr_cases[ti].len;
        size_t ref_tr_len;
        while (ref_l < tr_cases[ti].len &&
               (tr_cases[ti].raw[ref_l] == ' ' || tr_cases[ti].raw[ref_l] == '\t')) {
          ref_l++;
        }
        while (ref_te > 0 &&
               (tr_cases[ti].raw[ref_te - 1] == ' ' || tr_cases[ti].raw[ref_te - 1] == '\t' ||
                tr_cases[ti].raw[ref_te - 1] == '\r')) {
          ref_te--;
        }
        ref_tr_len = ref_te > ref_l ? ref_te - ref_l : 0;
        muro_http_reset();
        l = leadCount(s);
        te = trailEnd(s);
        tr = trimmed(s);
        if (muro_http_allocs() != 0) bad("trim", "alloc");
        if (l != (uint64_t)ref_l || l != leadCountSlow(s)) bad("trim", "leadCount");
        if (te != (uint64_t)ref_te || te != trailEndSlow(s)) bad("trim", "trailEnd");
        if (tr.n != ref_tr_len ||
            (ref_tr_len != 0 && memcmp(tr.p, tr_cases[ti].raw + ref_l, ref_tr_len) != 0))
          bad("trim", "trimmed");
        if (tr.n != 0 && !inside(tr, s)) bad("trim", "trimmed inside");
      }
      /* 256-byte sweep across positions 0, 1, 2, tail, and wrapped. */
      for (ti = 0; ti < 256; ti++) {
        uint8_t b = (uint8_t)ti;
        uint8_t bufs[6][4] = {
            {b, 0, 0, 0},       {b, 'x', 0, 0},   {' ', b, 'x', 0},
            {' ', ' ', b, 'x'}, {'x', b, 0, 0},   {' ', b, ' ', 0},
        };
        size_t lens[6] = {1, 2, 3, 4, 2, 3};
        size_t bi;
        for (bi = 0; bi < 6; bi++) {
          muro__slice s = muro__slice_of(bufs[bi], lens[bi]);
          uint64_t l;
          uint64_t te;
          muro__slice tr;
          size_t ref_l = 0;
          size_t ref_te = lens[bi];
          size_t ref_tr_len;
          while (ref_l < lens[bi] && (bufs[bi][ref_l] == ' ' || bufs[bi][ref_l] == '\t')) ref_l++;
          while (ref_te > 0 && (bufs[bi][ref_te - 1] == ' ' || bufs[bi][ref_te - 1] == '\t' ||
                                bufs[bi][ref_te - 1] == '\r'))
            ref_te--;
          ref_tr_len = ref_te > ref_l ? ref_te - ref_l : 0;
          muro_http_reset();
          l = leadCount(s);
          te = trailEnd(s);
          tr = trimmed(s);
          if (muro_http_allocs() != 0) bad("trim-256", "alloc");
          if (l != (uint64_t)ref_l || l != leadCountSlow(s)) bad("trim-256", "leadCount");
          if (te != (uint64_t)ref_te || te != trailEndSlow(s)) bad("trim-256", "trailEnd");
          if (tr.n != ref_tr_len ||
              (ref_tr_len != 0 && memcmp(tr.p, bufs[bi] + ref_l, ref_tr_len) != 0))
            bad("trim-256", "trimmed");
          if (tr.n != 0 && !inside(tr, s)) bad("trim-256", "trimmed inside");
        }
      }
    }
    /* Incremental scanAt / scanTail / headerEndFor: cross-split header
       interactions must match full scan word-for-word with 0 allocs. */
    {
      static const char *drip_cases[] = {
          "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
          "GET / HTTP/1.1\r\nHost:\r\n\r\n",
          "GET / HTTP/1.0\r\nHost:\r\n\r\n",
          "GET http://h/a HTTP/1.1\r\nHost:\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
          "GET / HTTP/1.1\r\nHost:\r\nHost: b\r\n\r\n",
          "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcd",
          "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\nContent-Length: 5\r\n\r\nabcd",
          "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nabcd",
          "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\nabcd",
          "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
          "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n",
          "POST / HTTP/1.1\r\nHost: h\r\nExpect: foo\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nabcd",
          "POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nExpect: foo\r\nContent-Length: 4\r\n\r\nabcd",
          "GET / HTTP/1.1\r\nHost: h:8080\r\nX-Multi: a:b:c\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: h\r\nNoColon\r\nX-A: b\r\n\r\n",
          "GET / HTTP/1.1\r\nHost: h\nX-A: b\r\n\r\n",
      };
      static const size_t chunk_sizes[] = {1, 3, 7, 17};
      size_t di;
      for (di = 0; di < sizeof drip_cases / sizeof drip_cases[0]; di++) {
        size_t len = strlen(drip_cases[di]);
        muro__slice full = muro__slice_of((const uint8_t *)drip_cases[di], len);
        HSt want;
        uint64_t want_he;
        size_t cut;
        size_t csi;
        muro_http_reset();
        want = scan(full);
        want_he = headerEnd(full);
        if (muro_http_allocs() != 0) bad("drip", "full alloc");
        if (want_he <= len && headerEndFor(want_he, 0, full) != want_he)
          bad("drip", "headerEndFor known");
        if (headerEndFor(0, 0, full) != want_he) bad("drip", "headerEndFor fresh");
        for (cut = 0; cut <= len; cut++) {
          muro__slice pre = muro__slice_of((const uint8_t *)drip_cases[di], cut);
          HSt st_pre;
          HSt st_res;
          uint64_t cur;
          muro_http_reset();
          st_pre = scan(pre);
          cur = packCur(st_pre, (uint64_t)cut);
          st_res = scanAt(cur, packFl(st_pre), scanCL(st_pre), full);
          if (muro_http_allocs() != 0) bad("drip", "split alloc");
          if (!hst_eq(st_res, want)) bad("drip", "split HSt");
          if (want_he <= len && cut < want_he) {
            if (headerEndFor(0, cur, pre) != (uint64_t)(cut + 1))
              bad("drip", "headerEndFor open");
            if (headerEndFor(0, cur, full) != want_he)
              bad("drip", "headerEndFor resume");
          }
        }
        for (csi = 0; csi < sizeof chunk_sizes / sizeof chunk_sizes[0]; csi++) {
          size_t cs = chunk_sizes[csi];
          size_t off = 0;
          uint64_t cur = 0;
          uint64_t flw = 0;
          uint64_t cl = 0;
          HSt st = blank();
          while (off < len) {
            off += cs;
            if (off > len) off = len;
            muro_http_reset();
            st = scanAt(cur, flw, cl, muro__slice_of((const uint8_t *)drip_cases[di], off));
            if (muro_http_allocs() != 0) bad("drip", "multi alloc");
            cur = packCur(st, (uint64_t)off);
            flw = packFl(st);
            cl = scanCL(st);
          }
          if (!hst_eq(st, want)) bad("drip", "multi HSt");
        }
      }
    }
  }

  if (failures != 0) {
    fprintf(stderr, "FAIL %d\n", failures);
    return 1;
  }
  printf("health-allocs %lu\n", health_allocs);
  printf("post-allocs %lu\n", post_allocs);
  printf("OK\n");
  return 0;
}
