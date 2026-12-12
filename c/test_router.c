/* Router, middleware, and request accessors. No socket in the unit
   tests. argv[1], when set, is a hello binary: OPTIONS * then a
   second request on the same connection. */

#include "muro_http.h"
#include "router.h"
#include "pipe.h"
#include "query.h"
#include "json.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned long checks;
static int failures;

#define CHECK(cond, ...)                                                         \
  do {                                                                           \
    checks++;                                                                    \
    if (!(cond)) {                                                               \
      failures++;                                                                \
      if (failures <= 40) {                                                      \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                     \
        fprintf(stderr, __VA_ARGS__);                                            \
        fputc('\n', stderr);                                                     \
      }                                                                          \
    }                                                                            \
  } while (0)

static const char *fake_ct;

int muro_http_header_find(const MuroHttpRequest *req, const char *name, MuroHttpSlice *value) {
  (void)req;
  if (!fake_ct || !name || strcmp(name, "content-type") != 0) return 0;
  if (value) {
    value->p = (const uint8_t *)fake_ct;
    value->n = strlen(fake_ct);
  }
  return 1;
}

typedef struct MemBody {
  const uint8_t *p;
  size_t n;
  size_t off;
} MemBody;

int muro_http_body_read(MuroHttpBody *body, uint8_t *dst, size_t cap) {
  MemBody *b = (MemBody *)body;
  size_t n;
  if (!b || !dst) return -1;
  if (b->off >= b->n) return 0;
  n = b->n - b->off;
  if (n > cap) n = cap;
  memcpy(dst, b->p + b->off, n);
  b->off += n;
  return (int)n;
}

static char order[16];
static int oi;
static int hits;

static void reset_order(void) {
  memset(order, 0, sizeof order);
  oi = 0;
  hits = 0;
}

static MuroHttpRequest req_of(const char *method, const char *path, const char *query) {
  MuroHttpRequest req;
  memset(&req, 0, sizeof req);
  req.method.p = (const uint8_t *)method;
  req.method.n = strlen(method);
  req.path.p = (const uint8_t *)path;
  req.path.n = strlen(path);
  req.target = req.path;
  if (query) {
    req.query.p = (const uint8_t *)query;
    req.query.n = strlen(query);
  }
  return req;
}

static int mark(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  hits++;
  order[oi++] = 'H';
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->body = (const uint8_t *)"ok";
  resp->body_len = 2;
  return 0;
}

static int b0(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)resp;
  (void)user;
  order[oi++] = 'A';
  return 0;
}

static int b1(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)resp;
  (void)user;
  order[oi++] = 'B';
  if (req->path.n == 5 && memcmp(req->path.p, "/stop", 5) == 0) return 1;
  if (req->path.n == 5 && memcmp(req->path.p, "/fail", 5) == 0) return -1;
  return 0;
}

static void a0(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  order[oi++] = 'a';
  resp->headers = "X-After: 1\r\n";
  resp->headers_len = 12;
}

static void a1(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)resp;
  (void)user;
  order[oi++] = 'b';
}

static int app_before(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)resp;
  (void)user;
  order[oi++] = 'P';
  CHECK(req->match == NULL, "app before sees no match");
  return 0;
}

static void app_after(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)resp;
  (void)user;
  order[oi++] = 'Q';
  if (req->path.n == 4 && memcmp(req->path.p, "/hit", 4) == 0)
    CHECK(req->match != NULL, "app after sees the match");
  else CHECK(req->match == NULL, "app after on a miss has no match");
}

static int route_before(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)resp;
  (void)user;
  order[oi++] = 'R';
  CHECK(req->match != NULL, "route before sees the match");
  return 0;
}

static void test_match(void) {
  MuroHttpRouter *r = muro_http_router_new();
  MuroHttpResponse resp;
  MuroHttpRequest req;
  MuroHttpSlice sp;
  CHECK(r != NULL, "router");
  CHECK(muro_http_route(r, 0, 0, "/x", mark, NULL, 0, NULL, NULL, NULL) < 0, "no method");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "noslash", mark, NULL, 0, NULL, NULL, NULL) < 0,
        "no slash");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/a/*/b", mark, NULL, 0, NULL, NULL, NULL) < 0,
        "star not last");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/:id/", mark, NULL, 0, NULL, NULL, NULL) < 0,
        "param trailing slash");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 1, "/only", mark, NULL, 0, NULL, NULL, NULL) == 0, "get");
  CHECK(muro_http_route(r, MURO_HTTP_POST, 0, "/echo", mark, NULL, 405, "Method Not Allowed",
                        "Content-Type: text/plain\r\nAllow: POST\r\n", "method\n") == 0,
        "post");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/json/:count", mark, NULL, 0, NULL, NULL, NULL) == 0,
        "param route");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/a/:b/c/:d", mark, NULL, 0, NULL, NULL, NULL) == 0,
        "two params");
  CHECK(muro_http_route(r, MURO_HTTP_ANY_METHOD, 0, "/static/*", mark, NULL, 0, NULL, NULL, NULL) ==
            0,
        "star");
  muro_http_router_not_found(r, 404, "Not Found", "Content-Type: text/plain\r\n", "not found\n");

  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/only", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "get serve");
  CHECK(resp.status == 200 && hits == 1, "get hit");

  memset(&resp, 0, sizeof resp);
  req = req_of("HEAD", "/only", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "head serve");
  CHECK(resp.status == 200, "imply head");

  memset(&resp, 0, sizeof resp);
  req = req_of("POST", "/only", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "405 serve");
  CHECK(resp.status == 405, "405");
  CHECK(resp.headers_len == 18 && memcmp(resp.headers, "Allow: GET, HEAD\r\n", 18) == 0, "allow");

  memset(&resp, 0, sizeof resp);
  req = req_of("Get", "/only", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "case serve");
  CHECK(resp.status == 405, "method case");

  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/only/", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "slash serve");
  CHECK(resp.status == 404 && resp.body_len == 10, "trailing slash");

  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/missing", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 404, "404");

  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/echo", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 405 && resp.body_len == 7 && memcmp(resp.body, "method\n", 7) == 0,
        "custom deny");
  CHECK(resp.headers_len == 39 &&
            memcmp(resp.headers, "Content-Type: text/plain\r\nAllow: POST\r\n", 39) == 0,
        "custom allow");

  memset(&resp, 0, sizeof resp);
  hits = 0;
  req = req_of("GET", "/json/15", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && hits == 1, "param hit");
  CHECK(muro_http_param(&req, "count", &sp) == 0, "param only during the call");

  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/json/15", NULL);
  {
    int saw = 0;
    /* The handler above does not record the param. Re-serve through a
       local check by reading match inside mark via order. Use param
       from a dedicated handler below. */
    (void)saw;
  }
  muro_http_router_free(r);
}

static int capture(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  MuroHttpSlice *slot = user;
  const char *name = "count";
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  if (req->path.n >= 7 && memcmp(req->path.p, "/static", 7) == 0) name = "*";
  if (req->path.n >= 3 && req->path.p[1] == 'a') name = "b";
  if (muro_http_param(req, name, slot) != 1) slot->p = NULL;
  if (name[0] == 'b') {
    MuroHttpSlice d;
    if (muro_http_param(req, "d", &d) != 1) slot->p = NULL;
    else {
      static uint8_t buf[64];
      if (slot->n + 1 + d.n < sizeof buf) {
        memcpy(buf, slot->p, slot->n);
        buf[slot->n] = '/';
        memcpy(buf + slot->n + 1, d.p, d.n);
        slot->p = buf;
        slot->n = slot->n + 1 + d.n;
      }
    }
  }
  return 0;
}

static void test_params(void) {
  MuroHttpRouter *r = muro_http_router_new();
  MuroHttpSlice got;
  MuroHttpResponse resp;
  MuroHttpRequest req;
  memset(&got, 0, sizeof got);
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/json/:count", capture, &got, 0, NULL, NULL, NULL) ==
            0,
        "count");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/a/:b/c/:d", capture, &got, 0, NULL, NULL, NULL) == 0,
        "bd");
  CHECK(muro_http_route(r, MURO_HTTP_ANY_METHOD, 0, "/static/*", capture, &got, 0, NULL, NULL,
                        NULL) == 0,
        "star");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/json/15", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(got.n == 2 && got.p && memcmp(got.p, "15", 2) == 0, "count span");
  memset(&got, 0, sizeof got);
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/json/", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 404, "empty param");
  memset(&got, 0, sizeof got);
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/a/xx/c/yy", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(got.n == 5 && got.p && memcmp(got.p, "xx/yy", 5) == 0, "two spans");
  memset(&got, 0, sizeof got);
  memset(&resp, 0, sizeof resp);
  req = req_of("POST", "/static/a/b", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && got.n == 4 && got.p && memcmp(got.p, "/a/b", 4) == 0, "star span");
  memset(&got, 0, sizeof got);
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/staticX", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 404, "star glue");
  muro_http_router_free(r);
}

static void test_pipe(void) {
  MuroHttpRouter *r = muro_http_router_new();
  MuroHttpResponse resp;
  MuroHttpRequest req;
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/hit", mark, NULL, 0, NULL, NULL, NULL) == 0, "hit");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/stop", mark, NULL, 0, NULL, NULL, NULL) == 0, "stop");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/fail", mark, NULL, 0, NULL, NULL, NULL) == 0, "fail");
  CHECK(muro_http_use(r, NULL, NULL, NULL, NULL) < 0, "empty hook");
  CHECK(muro_http_use(r, b0, NULL, a0, NULL) == 0, "mw0");
  CHECK(muro_http_use(r, b1, NULL, a1, NULL) == 0, "mw1");
  reset_order();
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/hit", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "pipe");
  CHECK(strcmp(order, "ABHba") == 0, "order %s", order);
  CHECK(resp.headers_len == 12 && memcmp(resp.headers, "X-After: 1\r\n", 12) == 0, "after header");
  reset_order();
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/stop", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "short");
  CHECK(strcmp(order, "ABba") == 0, "short order %s", order);
  CHECK(hits == 0, "handler skipped");
  reset_order();
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/fail", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) < 0, "fail rc");
  CHECK(strcmp(order, "AB") == 0, "fail order %s", order);
  muro_http_router_free(r);

  r = muro_http_router_new();
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/hit", mark, NULL, 0, NULL, NULL, NULL) == 0, "rhit");
  CHECK(muro_http_route_use(r, "/hit", route_before, NULL, NULL, NULL) == 0, "route mw");
  CHECK(muro_http_route_use(r, "/nope", route_before, NULL, NULL, NULL) < 0, "missing pattern");
  CHECK(muro_http_use(r, app_before, NULL, app_after, NULL) == 0, "app mw");
  reset_order();
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/hit", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0, "nested");
  CHECK(strcmp(order, "PRHQ") == 0, "nested order %s", order);
  reset_order();
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/miss", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 404, "wrapped 404");
  CHECK(strcmp(order, "PQ") == 0, "404 skips route mw %s", order);
  muro_http_router_free(r);
}

static void test_query(void) {
  MuroHttpRequest req;
  MuroHttpSlice out;
  uint8_t dst[32];
  int dup = 0;
  int rc;
  req = req_of("GET", "/q", "a=%31&a=2&b=x+y");
  rc = muro_http_query_get(&req, "a", dst, sizeof dst, &out, &dup);
  CHECK(rc == 1 && dup == 1 && out.n == 1 && out.p[0] == '1', "first wins");
  rc = muro_http_query_get(&req, "b", dst, sizeof dst, &out, &dup);
  CHECK(rc == 1 && out.n == 3 && memcmp(out.p, "x y", 3) == 0, "plus");
  rc = muro_http_query_get(&req, "c", dst, sizeof dst, &out, &dup);
  CHECK(rc == 0, "missing key");
  req = req_of("GET", "/q", "a=1");
  rc = muro_http_query_get(&req, "a", NULL, 0, &out, &dup);
  CHECK(rc == 1 && dup == 0 && out.n == 1 && out.p == req.query.p + 2, "raw span");
  req = req_of("GET", "/q", "a=%zz");
  rc = muro_http_query_get(&req, "a", dst, sizeof dst, &out, &dup);
  CHECK(rc == -1, "bad escape");
  req = req_of("GET", "/q", "a=%");
  CHECK(muro_http_query_get(&req, "a", dst, sizeof dst, &out, NULL) == -1, "cut escape");
  req = req_of("GET", "/q", NULL);
  CHECK(muro_http_query_get(&req, "a", dst, sizeof dst, &out, NULL) == 0, "empty query");
  req = req_of("GET", "/q", "a+b=1");
  rc = muro_http_query_get(&req, "a b", dst, sizeof dst, &out, &dup);
  CHECK(rc == 1 && out.n == 1 && out.p[0] == '1', "decoded key");
  req = req_of("GET", "/q", "%61=x");
  rc = muro_http_query_get(&req, "a", dst, sizeof dst, &out, &dup);
  CHECK(rc == 1 && out.n == 1 && out.p[0] == 'x', "pct key");
  CHECK(muro_http_pct_decode((const uint8_t *)"b+c", 3, dst, sizeof dst, &out.n) == 1, "pct");
  CHECK(out.n == 3 && memcmp(dst, "b c", 3) == 0, "pct bytes");
  CHECK(muro_http_pct_decode((const uint8_t *)"%zz", 3, dst, sizeof dst, &out.n) == -1, "pct bad");
  CHECK(muro_http_pct_decode((const uint8_t *)"%31", 3, dst, 0, &out.n) == -2, "pct small");
}

static void test_form_json(void) {
  MuroHttpRequest req;
  MuroHttpSlice out;
  MuroHttpSlice body;
  uint8_t dst[32];
  uint8_t copy[8];
  size_t n = 0;
  MemBody mem;
  int dup = 0;
  req = req_of("POST", "/f", NULL);
  req.body.p = (const uint8_t *)"a=1&b=c+d";
  req.body.n = 9;
  fake_ct = "application/json";
  CHECK(muro_http_form_get(&req, "a", dst, sizeof dst, &out, &dup) == 0, "not a form");
  fake_ct = "Application/X-WWW-Form-Urlencoded; charset=UTF-8";
  CHECK(muro_http_form_get(&req, "a", dst, sizeof dst, &out, &dup) == 1 && out.n == 1 &&
            out.p[0] == '1',
        "form a");
  CHECK(muro_http_form_get(&req, "b", dst, sizeof dst, &out, &dup) == 1 && out.n == 3 &&
            memcmp(out.p, "c d", 3) == 0,
        "form b");
  req.body.n = 0;
  req.body_in = (MuroHttpBody *)1;
  CHECK(muro_http_form_get(&req, "a", dst, sizeof dst, &out, &dup) == -3, "streamed form");
  fake_ct = NULL;
  body.p = (const uint8_t *)"{\"a\":1}";
  body.n = 7;
  CHECK(muro_http_json_ok(body) == 1, "json obj");
  body.p = (const uint8_t *)"[1,]";
  body.n = 4;
  CHECK(muro_http_json_ok(body) == 0, "json trail");
  body.p = (const uint8_t *)"\"\\uD800\"";
  body.n = 8;
  CHECK(muro_http_json_ok(body) == 0, "json surrogate");
  body.p = (const uint8_t *)"null";
  body.n = 4;
  CHECK(muro_http_json_ok(body) == 1, "json null");
  req = req_of("POST", "/b", NULL);
  req.body.p = (const uint8_t *)"xyz";
  req.body.n = 3;
  CHECK(muro_http_body_copy(&req, copy, sizeof copy, &n) == 1 && n == 3 && memcmp(copy, "xyz", 3) == 0,
        "body copy");
  mem.p = (const uint8_t *)"abcdef";
  mem.n = 6;
  mem.off = 0;
  req.body.p = NULL;
  req.body.n = 0;
  req.body_in = (MuroHttpBody *)&mem;
  n = 0;
  CHECK(muro_http_body_copy(&req, copy, 4, &n) == -2, "body cap");
  mem.off = 0;
  CHECK(muro_http_body_copy(&req, copy, sizeof copy, &n) == 1 && n == 6, "body stream");
  mem.off = 0;
  n = 99;
  CHECK(muro_http_body_copy(&req, copy, 6, &n) == 1 && n == 6 && memcmp(copy, "abcdef", 6) == 0,
        "body copy at cap");
  req.body_in = NULL;
  req.body.p = NULL;
  req.body.n = 0;
  n = 7;
  CHECK(muro_http_body_copy(&req, copy, sizeof copy, &n) == 1 && n == 0, "body copy empty");
}

static void test_body_own(void) {
  MuroHttpRequest req;
  MemBody mem;
  uint8_t *own = (uint8_t *)1;
  size_t n = 7;
  const char *abc = "abc";
  const char *four = "abcd";
  req = req_of("POST", "/b", NULL);
  req.body.p = (const uint8_t *)abc;
  req.body.n = 3;
  CHECK(muro_http_body_take(&req, &own, 8, &n) == 1 && n == 3 && own && memcmp(own, "abc", 3) == 0,
        "take buffered");
  free(own);
  own = (uint8_t *)1;
  n = 7;
  CHECK(muro_http_body_take(&req, &own, 3, &n) == 1 && n == 3 && own && memcmp(own, "abc", 3) == 0,
        "take buffered at cap");
  free(own);
  own = (uint8_t *)1;
  n = 7;
  CHECK(muro_http_body_take(&req, &own, 2, &n) == -2 && own == NULL, "take buffered over cap");
  req.body.p = NULL;
  req.body.n = 0;
  own = (uint8_t *)1;
  n = 7;
  CHECK(muro_http_body_take(&req, &own, 8, &n) == 1 && n == 0 && own == NULL, "take empty");
  CHECK(muro_http_body_discard(&req) == 1, "discard empty");
  mem.p = (const uint8_t *)four;
  mem.n = 4;
  mem.off = 0;
  req.body_in = (MuroHttpBody *)&mem;
  own = (uint8_t *)1;
  n = 7;
  CHECK(muro_http_body_take(&req, &own, 4, &n) == 1 && n == 4 && own && memcmp(own, "abcd", 4) == 0 &&
            mem.off == 4,
        "take stream at cap");
  free(own);
  mem.off = 0;
  own = (uint8_t *)1;
  n = 7;
  CHECK(muro_http_body_take(&req, &own, 8, &n) == 1 && n == 4 && own && memcmp(own, "abcd", 4) == 0,
        "take stream");
  free(own);
  mem.off = 0;
  own = (uint8_t *)1;
  n = 7;
  CHECK(muro_http_body_take(&req, &own, 3, &n) == -2 && own == NULL && mem.off == 4,
        "take stream over cap");
  /* body.n > 0 with no pointer is an error in every body accessor,
     even when body_in is set. */
  mem.off = 0;
  req.body.p = NULL;
  req.body.n = 3;
  own = (uint8_t *)1;
  n = 7;
  {
    uint8_t small[8];
    CHECK(muro_http_body_copy(&req, small, sizeof small, &n) == -1, "copy length without pointer");
  }
  CHECK(muro_http_body_take(&req, &own, 8, &n) == -1 && own == NULL, "take length without pointer");
  CHECK(muro_http_body_discard(&req) == -1 && mem.off == 0, "discard length without pointer");
  req.body.n = 0;
  mem.off = 0;
  req.body.p = (const uint8_t *)abc;
  req.body.n = 3;
  CHECK(muro_http_body_take(&req, &own, 8, &n) == 1 && n == 3 && mem.off == 0, "take skips body_in");
  free(own);
  CHECK(muro_http_body_discard(&req) == 1 && mem.off == 0, "discard leaves buffered");
  req.body.p = NULL;
  req.body.n = 0;
  mem.off = 0;
  CHECK(muro_http_body_discard(&req) == 1 && mem.off == 4, "discard stream");
  mem.n = 0;
  mem.off = 0;
  CHECK(muro_http_body_take(&req, &own, 0, &n) == 1 && n == 0 && own == NULL, "take cap 0 empty");
  mem.n = 1;
  mem.off = 0;
  own = (uint8_t *)1;
  CHECK(muro_http_body_take(&req, &own, 0, &n) == -2 && own == NULL, "take cap 0 over");
  CHECK(muro_http_body_take(NULL, &own, 4, &n) == -1, "take null");
  CHECK(muro_http_body_discard(NULL) == -1, "discard null");
}

static void test_books(void) {
  muro__slice foo = muro__slice_of((const uint8_t *)"/foo", 4);
  muro__slice p42 = muro__slice_of((const uint8_t *)"/p/42", 5);
  muro__slice st = muro__slice_of((const uint8_t *)"/static/a", 9);
  uint8_t tstatic[] = {1, 1, 1, 3, 'f', 'o', 'o'};
  uint8_t tparam[] = {1, 2, 1, 1, 'p', 2, 2, 'i', 'd'};
  uint8_t tstar[] = {1, 2, 1, 6, 's', 't', 'a', 't', 'i', 'c', 3, 0};
  rr_Hit h;
  pp_Step step;
  qy_Found f;
  h = rr_scan(foo, rr_bitGet(), muro__slice_of(tstatic, sizeof tstatic));
  CHECK(rr_staticEq(foo, foo) == 1 && rr_hitCode(h) == 0, "static agrees");
  h = rr_scan(p42, rr_bitGet(), muro__slice_of(tparam, sizeof tparam));
  CHECK(rr_hitP0(h) == rr_oneParam(p42, muro__slice_of((const uint8_t *)"/p", 2)), "param agrees");
  h = rr_scan(st, rr_bitGet(), muro__slice_of(tstar, sizeof tstar));
  CHECK(rr_hitP0(h) == rr_starHit(st, muro__slice_of((const uint8_t *)"/static", 7)), "star agrees");
  CHECK(rr_staticEq(muro__slice_of((const uint8_t *)"/foo/", 5), foo) == 0, "slash book");
  step = pp_enter(2);
  CHECK(pp_stepAct(step) == 0 && pp_stepIx(step) == 0, "pipe enter");
  step = pp_go(2, 0, 1, 1);
  CHECK(pp_stepAct(step) == 2 && pp_stepIx(step) == 1, "pipe cut");
  f = qy_find(muro__slice_of((const uint8_t *)"a=1&a=2", 7), muro__slice_of((const uint8_t *)"a", 1));
  CHECK(qy_qOk(f) == 1 && qy_qDup(f) == 1 && qy_qOff(f) == 2 && qy_qLen(f) == 1, "query book");
  CHECK(js_ok(muro__slice_of((const uint8_t *)"01", 2)) == 0, "json book");
  CHECK(rr_starCode(0) == 1 && rr_starStatus() == 204, "star book");
  CHECK(rr_starAsk(muro__slice_of((const uint8_t *)"OPTIONS", 7),
                   muro__slice_of((const uint8_t *)"*", 1)) == 1,
        "star ask");
  CHECK(rr_starAsk(muro__slice_of((const uint8_t *)"GET", 3), muro__slice_of((const uint8_t *)"*", 1)) ==
            0,
        "star ask get");
  CHECK(rr_starAsk(muro__slice_of((const uint8_t *)"OPTIONS", 7),
                   muro__slice_of((const uint8_t *)"/", 1)) == 0,
        "star ask slash");
  CHECK(rr_starAsk(muro__slice_of((const uint8_t *)"OPTIONS", 7),
                   muro__slice_of((const uint8_t *)"*x", 2)) == 0,
        "star ask starx");
  CHECK(rr_starAsk(muro__slice_of((const uint8_t *)"options", 7),
                   muro__slice_of((const uint8_t *)"*", 1)) == 0,
        "star ask case");
  {
    rr_Dec d = rr_note(rr_decBlank(), 1, rr_bitGet(), 3);
    rr_Dec p = rr_note(rr_note(rr_decBlank(), 2, rr_bitGet(), 0), 2, rr_bitPost(), 1);
    CHECK(rr_decStop(d) == 1 && rr_decWin(d) == 3, "note win");
    CHECK(rr_decStop(p) == 0 && rr_decPix(p) == 0 && rr_decAllow(p) == (rr_bitGet() | rr_bitPost()),
          "note or");
    CHECK(rr_starHit(muro__slice_of((const uint8_t *)"/", 1), muro__slice_of(NULL, 0)) == rr_pack(0, 1),
          "star root book");
  }
}

static int rec_ix;
static int rec_has;
static uint8_t rec_cap[64];
static size_t rec_cap_n;

static int rec_hit(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  int *ix = user;
  MuroHttpSlice sp;
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  rec_ix = ix ? *ix : -1;
  rec_has = 0;
  rec_cap_n = 0;
  sp.p = NULL;
  sp.n = 0;
  if (muro_http_param(req, "id", &sp) == 1 || muro_http_param(req, "*", &sp) == 1) {
    rec_has = 1;
    if (sp.n <= sizeof rec_cap) {
      if (sp.n && sp.p) memcpy(rec_cap, sp.p, sp.n);
      rec_cap_n = sp.n;
    }
  }
  return 0;
}

/* One route in the book's table: methods, nseg, then segments.
   The slash before a static or parameter segment is not stored.
   An empty segment (//) has no scan row; the host matches it with
   staticEq instead. */
static int emit_route(uint8_t *dst, size_t cap, size_t *o, uint64_t methods, const char *pattern) {
  const char *p;
  uint8_t tmp[256];
  size_t n = 0;
  int nseg = 0;
  if (!pattern || pattern[0] != '/' || methods > 255) return -1;
  if (pattern[1] == 0) {
    if (*o + 2 > cap) return -1;
    dst[(*o)++] = (uint8_t)methods;
    dst[(*o)++] = 0;
    return 0;
  }
  p = pattern + 1;
  while (*p) {
    const char *s = p;
    size_t len;
    int kind;
    while (*p && *p != '/') p++;
    len = (size_t)(p - s);
    if (len == 0 || len > 255) return -1;
    if (s[0] == ':') {
      kind = 2;
      s++;
      len--;
      if (len == 0) return -1;
    } else if (len == 1 && s[0] == '*') {
      kind = 3;
      len = 0;
    } else {
      kind = 1;
    }
    if (n + 2 + len > sizeof tmp) return -1;
    tmp[n++] = (uint8_t)kind;
    tmp[n++] = (uint8_t)len;
    if (len) {
      memcpy(tmp + n, s, len);
      n += len;
    }
    nseg++;
    if (*p == '/') {
      p++;
      if (*p == 0) return -1;
    }
  }
  if (nseg == 0 || nseg > 255 || *o + 2 + n > cap) return -1;
  dst[(*o)++] = (uint8_t)methods;
  dst[(*o)++] = (uint8_t)nseg;
  memcpy(dst + *o, tmp, n);
  *o += n;
  return 0;
}

static size_t allow_line(char *dst, size_t cap, uint64_t bits) {
  static const char *nm[] = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"};
  uint64_t bv[7];
  size_t o = 0;
  int first = 1;
  int i;
  bv[0] = rr_bitGet();
  bv[1] = rr_bitHead();
  bv[2] = rr_bitPost();
  bv[3] = rr_bitPut();
  bv[4] = rr_bitDelete();
  bv[5] = rr_bitOptions();
  bv[6] = rr_bitPatch();
  if (cap < 16) return 0;
  memcpy(dst, "Allow: ", 7);
  o = 7;
  for (i = 0; i < 7; i++) {
    size_t ln;
    size_t extra;
    if ((bits & bv[i]) == 0) continue;
    ln = strlen(nm[i]);
    extra = first ? 0 : 2;
    if (o + extra + ln + 2 >= cap) break;
    if (!first) {
      dst[o++] = ',';
      dst[o++] = ' ';
    }
    first = 0;
    memcpy(dst + o, nm[i], ln);
    o += ln;
  }
  dst[o++] = '\r';
  dst[o++] = '\n';
  dst[o] = 0;
  return o;
}

static void test_agree(void) {
  static const struct {
    unsigned methods;
    int imply;
    const char *pat;
  } spec[] = {
      {MURO_HTTP_GET, 0, "/x"},     {MURO_HTTP_POST, 0, "/x"}, {MURO_HTTP_GET, 0, "/s"},
      {MURO_HTTP_GET, 0, "/p/:id"}, {MURO_HTTP_GET, 0, "/t/*"}, {MURO_HTTP_GET, 0, "/"},
      {MURO_HTTP_GET, 0, "/a%2Fb"}, {MURO_HTTP_GET, 0, "/a/b"}, {MURO_HTTP_GET, 0, "/a/:id"},
      {MURO_HTTP_GET, 0, "/z"},     {MURO_HTTP_GET, 0, "/z"},   {MURO_HTTP_GET, 1, "/w"},
      {MURO_HTTP_POST, 0, "/w"},
  };
  static const char *pmeth[] = {"GET", "POST", "PUT", "HEAD", "FOO"};
  static const char *ppath[] = {"/x", "/y", "/s", "/p/42", "/p/", "/p/42/x", "/t", "/t/a", "/tX",
                                "/", "/a%2Fb", "/a/b", "/a/zz", "/a%2Fzz", "/z", "/w", "//"};
  enum { N = (int)(sizeof spec / sizeof spec[0]) };
  MuroHttpRouter *r = muro_http_router_new();
  int ids[N];
  uint64_t masked[N];
  uint8_t table[512];
  size_t table_n = 0;
  int i;
  int mi;
  int pi;
  CHECK(r != NULL, "agree router");
  CHECK((int)(sizeof ids / sizeof ids[0]) == N, "id room");
  for (i = 0; i < N; i++) {
    uint64_t bits = spec[i].methods;
    ids[i] = i;
    if (spec[i].imply) bits = rr_maskHead(bits);
    masked[i] = bits;
    CHECK(emit_route(table, sizeof table, &table_n, bits, spec[i].pat) == 0, "emit %s", spec[i].pat);
    CHECK(muro_http_route(r, spec[i].methods, spec[i].imply, spec[i].pat, rec_hit, &ids[i], 0, NULL,
                          NULL, NULL) == 0,
          "reg %s", spec[i].pat);
  }
  for (mi = 0; mi < (int)(sizeof pmeth / sizeof pmeth[0]); mi++) {
    for (pi = 0; pi < (int)(sizeof ppath / sizeof ppath[0]); pi++) {
      muro__slice path = muro__slice_of((const uint8_t *)ppath[pi], strlen(ppath[pi]));
      uint64_t bit = rr_methodBit(muro__slice_of((const uint8_t *)pmeth[mi], strlen(pmeth[mi])));
      rr_Hit all = rr_scan(path, bit, muro__slice_of(table, table_n));
      uint64_t code = rr_hitCode(all);
      rr_Dec full = rr_decBlank();
      rr_Dec stopped = rr_decBlank();
      int halted = 0;
      MuroHttpResponse resp;
      MuroHttpRequest req;
      char line[64];
      size_t ln;
      for (i = 0; i < N; i++) {
        uint8_t one[128];
        size_t one_n = 0;
        rr_Hit h;
        uint64_t c;
        int hit;
        CHECK(emit_route(one, sizeof one, &one_n, masked[i], spec[i].pat) == 0, "one %s",
              spec[i].pat);
        h = rr_scan(path, bit, muro__slice_of(one, one_n));
        c = rr_hitCode(h);
        hit = c == 1 ? 0 : c == 0 ? 1 : 2;
        full = rr_note(full, (uint64_t)hit, masked[i], (uint64_t)i);
        if (!halted) {
          stopped = rr_note(stopped, (uint64_t)hit, masked[i], (uint64_t)i);
          if (rr_decStop(stopped)) halted = 1;
        }
      }
      CHECK(rr_decAllow(full) == rr_hitAllow(all), "full allow %s %s", pmeth[mi], ppath[pi]);
      CHECK(rr_status(rr_decSawP(stopped), rr_decSawM(stopped)) == code, "stopped code %s %s",
            pmeth[mi], ppath[pi]);
      if (code == 0)
        CHECK(rr_decWin(stopped) == rr_hitIndex(all), "stopped win %s %s", pmeth[mi], ppath[pi]);
      if (code == 2) {
        CHECK(rr_decPix(stopped) == rr_hitIndex(all), "stopped pix %s %s", pmeth[mi], ppath[pi]);
        CHECK(rr_decAllow(stopped) == rr_hitAllow(all), "stopped allow %s %s", pmeth[mi], ppath[pi]);
      }
      memset(&resp, 0, sizeof resp);
      rec_ix = -1;
      rec_has = 0;
      rec_cap_n = 0;
      req = req_of(pmeth[mi], ppath[pi], NULL);
      CHECK(muro_http_router_serve(&req, &resp, r) == 0, "serve %s %s", pmeth[mi], ppath[pi]);
      if (code == 1) {
        CHECK(resp.status == 404, "404 %s %s", pmeth[mi], ppath[pi]);
      } else if (code == 2) {
        ln = allow_line(line, sizeof line, rr_hitAllow(all));
        CHECK(resp.status == 405, "405 %s %s", pmeth[mi], ppath[pi]);
        CHECK(resp.headers == resp.allow_buf, "405 storage %s %s", pmeth[mi], ppath[pi]);
        CHECK(ln > 0 && resp.headers_len == ln && memcmp(resp.headers, line, ln) == 0,
              "405 text %s %s", pmeth[mi], ppath[pi]);
      } else {
        uint64_t pk;
        size_t off;
        size_t plen;
        CHECK(resp.status == 200, "200 %s %s", pmeth[mi], ppath[pi]);
        CHECK(rec_ix == (int)rr_hitIndex(all), "winner %s %s got %d", pmeth[mi], ppath[pi], rec_ix);
        if (rr_hitN(all) == 0) {
          CHECK(!rec_has, "no capture %s %s", pmeth[mi], ppath[pi]);
        } else {
          pk = rr_hitP0(all);
          off = (size_t)(pk >> 32);
          plen = (size_t)(pk & 0xffffffffu);
          CHECK(rec_has && rec_cap_n == plen, "capture n %s %s", pmeth[mi], ppath[pi]);
          if (plen && off + plen <= strlen(ppath[pi]))
            CHECK(memcmp(rec_cap, ppath[pi] + off, plen) == 0, "capture bytes %s %s", pmeth[mi],
                  ppath[pi]);
        }
      }
    }
  }
  muro_http_router_free(r);
}

static void test_allow_hold(void) {
  MuroHttpRouter *r = muro_http_router_new();
  MuroHttpResponse a;
  MuroHttpResponse b;
  MuroHttpRequest req;
  CHECK(muro_http_route(r, MURO_HTTP_GET, 1, "/a", rec_hit, NULL, 0, NULL, NULL, NULL) == 0,
        "hold a");
  CHECK(muro_http_route(r, MURO_HTTP_POST, 0, "/b", rec_hit, NULL, 0, NULL, NULL, NULL) == 0,
        "hold b");
  memset(&a, 0, sizeof a);
  memset(&b, 0, sizeof b);
  req = req_of("POST", "/a", NULL);
  CHECK(muro_http_router_serve(&req, &a, r) == 0, "hold post");
  req = req_of("GET", "/b", NULL);
  CHECK(muro_http_router_serve(&req, &b, r) == 0, "hold get");
  CHECK(a.status == 405 && b.status == 405, "both 405");
  CHECK(a.headers == a.allow_buf && b.headers == b.allow_buf, "each response owns Allow");
  CHECK(a.headers_len == 18 && memcmp(a.headers, "Allow: GET, HEAD\r\n", 18) == 0, "hold GET HEAD");
  CHECK(b.headers_len == 13 && memcmp(b.headers, "Allow: POST\r\n", 13) == 0, "hold POST");
  CHECK(memcmp(a.allow_buf, "Allow: GET, HEAD\r\n", 18) == 0, "first Allow stayed");
  muro_http_router_free(r);
}

static void test_star_root(void) {
  MuroHttpRouter *r = muro_http_router_new();
  int id = 0;
  MuroHttpResponse resp;
  MuroHttpRequest req;
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/*", rec_hit, &id, 0, NULL, NULL, NULL) == 0,
        "star root reg");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0 && resp.status == 200, "star /");
  CHECK(rec_has && rec_cap_n == 1 && rec_cap[0] == '/', "capture /");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/a", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0 && resp.status == 200, "star /a");
  CHECK(rec_has && rec_cap_n == 2 && memcmp(rec_cap, "/a", 2) == 0, "capture /a");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "//", NULL);
  CHECK(muro_http_router_serve(&req, &resp, r) == 0 && resp.status == 200, "star //");
  CHECK(rec_has && rec_cap_n == 2 && memcmp(rec_cap, "//", 2) == 0, "capture //");
  muro_http_router_free(r);
}

static void test_path_policy(void) {
  MuroHttpRouter *r = muro_http_router_new();
  int ids[6];
  MuroHttpResponse resp;
  MuroHttpRequest req;
  int i;
  for (i = 0; i < 6; i++) ids[i] = i;
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/a%2Fb", rec_hit, &ids[0], 0, NULL, NULL, NULL) == 0,
        "pct reg");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/a/b", rec_hit, &ids[1], 0, NULL, NULL, NULL) == 0,
        "ab reg");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/a/:id", rec_hit, &ids[2], 0, NULL, NULL, NULL) == 0,
        "aid reg");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/", rec_hit, &ids[3], 0, NULL, NULL, NULL) == 0,
        "root reg");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "//", rec_hit, &ids[4], 0, NULL, NULL, NULL) == 0,
        "dbl reg");
  CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/:id", rec_hit, &ids[5], 0, NULL, NULL, NULL) == 0,
        "id reg");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/a%2Fb", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && rec_ix == 0 && !rec_has, "percent-2F is literal");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/a/b", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && rec_ix == 1 && !rec_has, "slash path is not percent-2F");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/a/zz", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && rec_ix == 2 && rec_has && rec_cap_n == 2 && memcmp(rec_cap, "zz", 2) == 0,
        "param segment");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && rec_ix == 3 && !rec_has, "root");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "//", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && rec_ix == 4 && !rec_has, "empty segment is not collapsed");
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/q", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && rec_ix == 5 && rec_has && rec_cap_n == 1 && rec_cap[0] == 'q',
        "one segment");
  {
    int extra = 6;
    CHECK(muro_http_route(r, MURO_HTTP_GET, 0, "/a//b", rec_hit, &extra, 0, NULL, NULL, NULL) == 0,
          "static empty middle");
    memset(&resp, 0, sizeof resp);
    req = req_of("GET", "/a//b", NULL);
    muro_http_router_serve(&req, &resp, r);
    CHECK(resp.status == 200 && rec_ix == 6, "exact // in the middle");
  }
  memset(&resp, 0, sizeof resp);
  req = req_of("GET", "/a/b", NULL);
  muro_http_router_serve(&req, &resp, r);
  CHECK(resp.status == 200 && rec_ix == 1, "/a/b still the static route");
  muro_http_router_free(r);
}

static void test_json_depth(void) {
  char buf[80];
  int i;
  MuroHttpSlice body;
  for (i = 0; i < 32; i++) buf[i] = '[';
  buf[32] = '0';
  for (i = 0; i < 32; i++) buf[33 + i] = ']';
  body.p = (const uint8_t *)buf;
  body.n = 65;
  CHECK(muro_http_json_ok(body) == 1, "json depth 32");
  CHECK(js_ok(muro__slice_of((const uint8_t *)buf, 65)) == 1, "js_ok depth 32");
  for (i = 0; i < 33; i++) buf[i] = '[';
  buf[33] = '0';
  for (i = 0; i < 33; i++) buf[34 + i] = ']';
  body.p = (const uint8_t *)buf;
  body.n = 67;
  CHECK(muro_http_json_ok(body) == 0, "json depth 33");
  CHECK(js_ok(muro__slice_of((const uint8_t *)buf, 67)) == 0, "js_ok depth 33");
}

static int read_until(int fd, char *buf, size_t cap, size_t *out) {
  size_t n = 0;
  int spins = 0;
  while (n + 1 < cap && spins < 50) {
    struct pollfd pfd;
    ssize_t r;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 200) <= 0) {
      spins++;
      continue;
    }
    r = read(fd, buf + n, cap - 1 - n);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) break;
    n += (size_t)r;
    buf[n] = 0;
    if (strstr(buf, "\r\n\r\n")) {
      *out = n;
      return 0;
    }
  }
  *out = n;
  return -1;
}

static int dial(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  if (fd < 0) return -1;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  addr.sin_addr.s_addr = htonl(0x7f000001);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void live_options(const char *bin) {
  int sp[2];
  pid_t pid;
  char line[128];
  size_t n = 0;
  int port = -1;
  int fd;
  char buf[2048];
  size_t got = 0;
  const char *opt = "OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *get = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
  const char *bad = "GET * HTTP/1.1\r\nHost: h\r\n\r\n";
  if (pipe(sp) < 0) {
    CHECK(0, "pipe");
    return;
  }
  pid = fork();
  if (pid < 0) {
    CHECK(0, "fork");
    return;
  }
  if (pid == 0) {
    char *av[] = {"muro-hello", "--bind", "127.0.0.1", "--port", "0", NULL};
    if (dup2(sp[1], STDOUT_FILENO) < 0) _exit(127);
    close(sp[0]);
    close(sp[1]);
    unsetenv("MURO_HTTP_PORT");
    unsetenv("MURO_HTTP_BIND");
    unsetenv("MURO_HTTP_H2_PRIOR_ONLY");
    execv(bin, av);
    _exit(127);
  }
  close(sp[1]);
  while (port < 0) {
    struct pollfd pfd;
    ssize_t r;
    pfd.fd = sp[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) break;
    r = read(sp[0], line + n, 1);
    if (r <= 0) break;
    if (line[n] == '\n') {
      const char *p;
      line[n] = 0;
      p = strstr(line, "listening 127.0.0.1 ");
      if (p) port = atoi(p + 20);
      break;
    }
    if (n + 1 >= sizeof line) break;
    n++;
  }
  close(sp[0]);
  CHECK(port > 0, "hello port");
  if (port > 0) {
    fd = dial(port);
    CHECK(fd >= 0, "dial");
    if (fd >= 0) {
      CHECK(write(fd, opt, strlen(opt)) == (ssize_t)strlen(opt), "write options");
      CHECK(read_until(fd, buf, sizeof buf, &got) == 0, "read options");
      CHECK(strstr(buf, " 204 ") != NULL, "204");
      CHECK(strstr(buf, "Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH\r\n") != NULL,
            "star allow");
      CHECK(write(fd, get, strlen(get)) == (ssize_t)strlen(get), "write get");
      got = 0;
      CHECK(read_until(fd, buf, sizeof buf, &got) == 0, "read get");
      CHECK(strstr(buf, " 200 ") != NULL, "keepalive");
      CHECK(strstr(buf, "hello\n") != NULL, "hello body");
      close(fd);
    }
    fd = dial(port);
    if (fd >= 0) {
      CHECK(write(fd, bad, strlen(bad)) == (ssize_t)strlen(bad), "write star get");
      got = 0;
      CHECK(read_until(fd, buf, sizeof buf, &got) == 0, "read star get");
      CHECK(strstr(buf, " 400 ") != NULL, "GET * malformed");
      close(fd);
    }
  }
  kill(pid, SIGTERM);
  waitpid(pid, NULL, 0);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  test_match();
  test_params();
  test_pipe();
  test_query();
  test_form_json();
  test_body_own();
  test_books();
  test_agree();
  test_allow_hold();
  test_star_root();
  test_path_policy();
  test_json_depth();
  if (argc > 1 && argv[1] && argv[1][0]) live_options(argv[1]);
  if (failures) {
    fprintf(stderr, "test_router: %d of %lu checks failed\n", failures, checks);
    return 1;
  }
  printf("OK (%lu checks)\n", checks);
  return 0;
}
