/* Accept-Encoding negotiation and gzip config. The wire cases live
   in c/test_gzip.py. This file checks the parser, the flags, and one
   in-process rewrite so a broken compressor fails without a socket. */

#include "host_gzip.h"
#include "json_arena.h"
#include "muro_http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

static int failures;
static int checks;

static void expect(int cond, const char *msg) {
  checks++;
  if (cond) return;
  fprintf(stderr, "FAIL %s\n", msg);
  failures++;
}

static int acc(const char *s) {
  if (!s) return host_gzip_accepts(NULL, 0);
  return host_gzip_accepts((const uint8_t *)s, strlen(s));
}

static int gunzip(const uint8_t *z, size_t zn, uint8_t *dst, size_t cap, size_t *out) {
  z_stream s;
  int rc;
  memset(&s, 0, sizeof s);
  if (inflateInit2(&s, 15 + 16) != Z_OK) return -1;
  s.next_in = (Bytef *)z;
  s.avail_in = (uInt)zn;
  s.next_out = dst;
  s.avail_out = (uInt)cap;
  rc = inflate(&s, Z_FINISH);
  *out = cap - (size_t)s.avail_out;
  inflateEnd(&s);
  return rc == Z_STREAM_END ? 0 : -1;
}

static int header_has(const MuroHttpResponse *resp, const char *line) {
  size_t n;
  size_t i;
  if (!resp->headers || !line) return 0;
  n = strlen(line);
  if (resp->headers_len < n) return 0;
  for (i = 0; i + n <= resp->headers_len; i++) {
    if (memcmp(resp->headers + i, line, n) == 0) return 1;
  }
  return 0;
}

static void check_table(void) {
  char junk[4096];
  expect(acc("gzip") == 1, "gzip");
  expect(acc("GZIP") == 1, "GZIP");
  expect(acc("x-gzip") == 1, "x-gzip");
  expect(acc("gzip, br") == 1, "gzip, br");
  expect(acc("br, gzip;q=0.5") == 1, "br, gzip;q=0.5");
  expect(acc("gzip;q=0") == 0, "gzip;q=0");
  expect(acc("gzip;q=0.000") == 0, "gzip;q=0.000");
  expect(acc("gzip;q=0.001") == 1, "gzip;q=0.001");
  expect(acc("gzip ; q = 0.8") == 1, "ows around equals");
  expect(acc("gzip ; q=0.8") == 1, "ows around semicolon");
  expect(acc("gzip;q=1.0") == 1, "q=1.0");
  expect(acc("gzip;q=1.") == 1, "q=1.");
  expect(acc("gzip;q=1.000") == 1, "q=1.000");
  expect(acc("gzip;q=1.001") == 0, "q=1.001");
  expect(acc("gzip;q=") == 0, "q empty");
  expect(acc("gzip;Q=0.8") == 1, "Q case");
  expect(acc("*") == 1, "star");
  expect(acc("*;q=0") == 0, "star q=0");
  expect(acc("gzip;q=0, *") == 0, "explicit zero beats star");
  expect(acc("*;q=0, gzip") == 1, "gzip after star zero");
  expect(acc("identity") == 0, "identity");
  expect(acc("identity;q=0") == 0, "identity q=0");
  expect(acc("br") == 0, "br");
  expect(acc("") == 0, "empty");
  expect(acc(NULL) == 0, "null");
  expect(acc("gzip;q=0.5;foo=bar") == 1, "extra param");
  expect(acc("gzip;q=0, gzip;q=0.5") == 1, "max q");
  expect(acc("x-gzip;q=0, *") == 0, "x-gzip zero beats star");
  expect(acc("gzip;q=1.001, *") == 1, "invalid q is not a listing");
  expect(acc("gzip;q=0.") == 0, "q=0.");
  expect(acc("gzip;q=0.5;q=0.8") == 0, "duplicate q is malformed");
  expect(acc("gzip;q=0.5;q=0") == 0, "duplicate q not last-wins");
  expect(acc("gzip;q=0.5;q=0.8, *") == 1, "duplicate q is not a listing");
  expect(acc("*;q=0, gzip;q=0.5;q=0.8") == 0, "duplicate q does not beat star zero");
  memset(junk, 'Z', sizeof junk);
  expect(host_gzip_accepts((const uint8_t *)junk, sizeof junk) == 0, "4KiB junk");
}

static int arg1(MuroHttpConfig *cfg, const char *flag, const char *val) {
  char *av[4];
  int idx = 1;
  int argc = val ? 3 : 2;
  av[0] = "t";
  av[1] = (char *)flag;
  av[2] = (char *)val;
  av[3] = NULL;
  return muro_http_config_arg(cfg, &idx, argc, av);
}

static void check_config(void) {
  MuroHttpConfig cfg;
  char *usage = NULL;
  size_t usage_n = 0;
  FILE *mem;
  char *av[8];
  unsetenv("MURO_HTTP_GZIP");
  unsetenv("MURO_HTTP_GZIP_MIN_BYTES");
  unsetenv("MURO_HTTP_GZIP_LEVEL");
  muro_http_config_init(&cfg);
  expect(cfg.gzip == 0, "default off");
  expect(cfg.gzip_min_bytes == 256, "default min");
  expect(cfg.gzip_level == 1, "default level");
  expect(arg1(&cfg, "--gzip", NULL) == 1 && cfg.gzip == 1, "flag gzip");
  {
    char *one[] = {"t", "--gzip", "--port", "9"};
    int idx = 1;
    muro_http_config_init(&cfg);
    expect(muro_http_config_arg(&cfg, &idx, 4, one) == 1 && idx == 1 && cfg.gzip == 1,
           "gzip does not consume the next argument");
  }
  muro_http_config_init(&cfg);
  expect(arg1(&cfg, "--gzip-min-bytes", "0") == 1 && cfg.gzip_min_bytes == 0, "min 0");
  expect(arg1(&cfg, "--gzip-min-bytes", "1000") == 1 && cfg.gzip_min_bytes == 1000, "min 1000");
  expect(arg1(&cfg, "--gzip-min-bytes", "-1") == -1, "min negative");
  expect(arg1(&cfg, "--gzip-level", "9") == 1 && cfg.gzip_level == 9, "level 9");
  expect(arg1(&cfg, "--gzip-level", "1") == 1 && cfg.gzip_level == 1, "level 1");
  expect(arg1(&cfg, "--gzip-level", "0") == -1, "level 0");
  expect(arg1(&cfg, "--gzip-level", "10") == -1, "level 10");
  expect(arg1(&cfg, "--gzip-level", "x") == -1, "level junk");
  expect(arg1(&cfg, "--gzip-level", NULL) == -1, "level missing");
  setenv("MURO_HTTP_GZIP", "1", 1);
  setenv("MURO_HTTP_GZIP_MIN_BYTES", "1000", 1);
  setenv("MURO_HTTP_GZIP_LEVEL", "6", 1);
  muro_http_config_init(&cfg);
  expect(muro_http_config_env(&cfg) == 0 && cfg.gzip == 1 && cfg.gzip_min_bytes == 1000 &&
             cfg.gzip_level == 6,
         "env values");
  setenv("MURO_HTTP_GZIP", "0", 1);
  muro_http_config_init(&cfg);
  expect(muro_http_config_env(&cfg) == 0 && cfg.gzip == 0, "env zero");
  setenv("MURO_HTTP_GZIP", "true", 1);
  muro_http_config_init(&cfg);
  expect(muro_http_config_env(&cfg) == -1, "env true");
  setenv("MURO_HTTP_GZIP", "", 1);
  muro_http_config_init(&cfg);
  expect(muro_http_config_env(&cfg) == -1, "env empty");
  setenv("MURO_HTTP_GZIP", "2", 1);
  muro_http_config_init(&cfg);
  expect(muro_http_config_env(&cfg) == -1, "env two");
  setenv("MURO_HTTP_GZIP", "on", 1);
  muro_http_config_init(&cfg);
  expect(muro_http_config_env(&cfg) == -1, "env on");
  setenv("MURO_HTTP_GZIP_LEVEL", "0", 1);
  setenv("MURO_HTTP_GZIP", "1", 1);
  muro_http_config_init(&cfg);
  expect(muro_http_config_env(&cfg) == -1, "env level 0");
  unsetenv("MURO_HTTP_GZIP");
  unsetenv("MURO_HTTP_GZIP_MIN_BYTES");
  unsetenv("MURO_HTTP_GZIP_LEVEL");
  setenv("MURO_HTTP_GZIP", "0", 1);
  av[0] = "t";
  av[1] = "--gzip";
  av[2] = "--gzip-min-bytes";
  av[3] = "50";
  av[4] = "--gzip-level";
  av[5] = "4";
  av[6] = NULL;
  muro_http_config_init(&cfg);
  expect(muro_http_config_parse(&cfg, 6, av) == 0 && cfg.gzip == 1 && cfg.gzip_min_bytes == 50 &&
             cfg.gzip_level == 4,
         "flag overrides env");
  unsetenv("MURO_HTTP_GZIP");
  muro_http_config_init(&cfg);
  mem = open_memstream(&usage, &usage_n);
  expect(mem != NULL, "usage stream");
  if (mem) {
    muro_http_config_usage(mem, &cfg);
    fclose(mem);
    expect(usage && strstr(usage, "  --gzip ") != NULL, "usage gzip");
    expect(usage && strstr(usage, "--gzip-min-bytes") != NULL, "usage min");
    expect(usage && strstr(usage, "--gzip-level") != NULL, "usage level");
    expect(usage && strstr(usage, "MURO_HTTP_GZIP") != NULL, "usage env");
    expect(usage && strstr(usage, "MURO_HTTP_GZIP_MIN_BYTES") != NULL, "usage env min");
    expect(usage && strstr(usage, "MURO_HTTP_GZIP_LEVEL") != NULL, "usage env level");
    free(usage);
  }
}

static void fill_req(MuroHttpRequest *req, const char *raw) {
  memset(req, 0, sizeof *req);
  req->buf = (const uint8_t *)raw;
  req->buf_n = strlen(raw);
}

static int pull_nop(uint8_t *dst, size_t cap, void *user) {
  (void)dst;
  (void)cap;
  (void)user;
  return 0;
}

static void check_apply(void) {
  MuroHttpConfig cfg;
  MuroHttpRequest req;
  MuroHttpResponse resp;
  static const char type[] = "Content-Type: application/json\r\n";
  static const char strong[] = "Content-Type: application/json\r\nETag: \"gz\"\r\n";
  static const char weak[] = "Content-Type: application/json\r\nETag: W/\"gz\"\r\n";
  static const char two[] =
      "GET /gz/256 HTTP/1.1\r\nHost: t\r\nAccept-Encoding: br\r\nAccept-Encoding: gzip\r\n\r\n";
  static const char none[] = "GET /gz/256 HTTP/1.1\r\nHost: t\r\n\r\n";
  static const char zero[] = "GET /gz/256 HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip;q=0\r\n\r\n";
  uint8_t body[256];
  uint8_t plain[256];
  size_t pn = 0;
  memset(body, 'a', sizeof body);
  muro_http_config_init(&cfg);
  cfg.gzip = 1;
  expect(host_gzip_install(&cfg) == 0, "install");
  fill_req(&req, two);
  memset(&resp, 0, sizeof resp);
  resp.status = 200;
  resp.reason = "OK";
  resp.reason_len = 2;
  resp.headers = type;
  resp.headers_len = sizeof type - 1;
  resp.body = body;
  resp.body_len = sizeof body;
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(header_has(&resp, "Content-Encoding: gzip\r\n"), "apply encoding");
  expect(header_has(&resp, "Vary: Accept-Encoding\r\n"), "apply vary");
  expect(header_has(&resp, "Content-Type: application/json\r\n"), "apply type");
  expect(resp.body_len > 0 && resp.body_len < sizeof body, "apply smaller");
  expect(gunzip(resp.body, resp.body_len, plain, sizeof plain, &pn) == 0 && pn == sizeof body &&
             memcmp(plain, body, sizeof body) == 0,
         "apply round trip");
  fill_req(&req, none);
  memset(&resp, 0, sizeof resp);
  resp.status = 200;
  resp.reason = "OK";
  resp.reason_len = 2;
  resp.headers = type;
  resp.headers_len = sizeof type - 1;
  resp.body = body;
  resp.body_len = sizeof body;
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(!header_has(&resp, "Content-Encoding:"), "absent encoding");
  expect(header_has(&resp, "Vary: Accept-Encoding\r\n"), "absent vary");
  expect(resp.body == body && resp.body_len == sizeof body, "absent body");
  fill_req(&req, zero);
  memset(&resp, 0, sizeof resp);
  resp.status = 200;
  resp.reason = "OK";
  resp.reason_len = 2;
  resp.headers = strong;
  resp.headers_len = sizeof strong - 1;
  resp.body = body;
  resp.body_len = sizeof body;
  host_gzip_apply(&req, &resp, 1, 69632);
  expect(!header_has(&resp, "Content-Encoding:"), "head encoding");
  expect(header_has(&resp, "Vary: Accept-Encoding\r\n"), "head vary");
  expect(header_has(&resp, "ETag: \"gz\"\r\n"), "head etag stays strong");
  expect(resp.body == body, "head body");
  fill_req(&req, two);
  memset(&resp, 0, sizeof resp);
  resp.status = 200;
  resp.reason = "OK";
  resp.reason_len = 2;
  resp.headers = strong;
  resp.headers_len = sizeof strong - 1;
  resp.body = body;
  resp.body_len = sizeof body;
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(header_has(&resp, "ETag: W/\"gz\"\r\n"), "strong becomes weak");
  expect(!header_has(&resp, "ETag: \"gz\"\r\n"), "strong form gone");
  memset(&resp, 0, sizeof resp);
  resp.status = 200;
  resp.reason = "OK";
  resp.reason_len = 2;
  resp.headers = weak;
  resp.headers_len = sizeof weak - 1;
  resp.body = body;
  resp.body_len = sizeof body;
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(header_has(&resp, "ETag: W/\"gz\"\r\n"), "weak stays");
  expect(!header_has(&resp, "ETag: W/W/"), "weak not doubled");
  {
    static const char emptyv[] = "Content-Type: application/json\r\nVary:\r\n";
    static const char blankv[] = "Content-Type: application/json\r\nVary: \r\n";
    static const char sse[] = "Content-Type: text/event-stream\r\n";
    static const char ssec[] = "Content-Type: text/event-stream; charset=utf-8\r\n";
    fill_req(&req, two);
    memset(&resp, 0, sizeof resp);
    resp.status = 200;
    resp.reason = "OK";
    resp.reason_len = 2;
    resp.headers = emptyv;
    resp.headers_len = sizeof emptyv - 1;
    resp.body = body;
    resp.body_len = sizeof body;
    host_gzip_apply(&req, &resp, 0, 69632);
    expect(header_has(&resp, "Vary: Accept-Encoding\r\n"), "empty vary rewritten");
    expect(!header_has(&resp, "Vary: ,"), "empty vary no leading comma");
    expect(!header_has(&resp, "Vary:\r\n"), "empty vary line gone");
    expect(header_has(&resp, "Content-Encoding: gzip\r\n"), "empty vary still gzip");
    fill_req(&req, two);
    memset(&resp, 0, sizeof resp);
    resp.status = 200;
    resp.reason = "OK";
    resp.reason_len = 2;
    resp.headers = blankv;
    resp.headers_len = sizeof blankv - 1;
    resp.body = body;
    resp.body_len = sizeof body;
    host_gzip_apply(&req, &resp, 0, 69632);
    expect(header_has(&resp, "Vary: Accept-Encoding\r\n"), "blank vary rewritten");
    expect(!header_has(&resp, "Vary: ,"), "blank vary no leading comma");
    fill_req(&req, two);
    memset(&resp, 0, sizeof resp);
    resp.status = 200;
    resp.reason = "OK";
    resp.reason_len = 2;
    resp.headers = sse;
    resp.headers_len = sizeof sse - 1;
    resp.body = body;
    resp.body_len = sizeof body;
    host_gzip_apply(&req, &resp, 0, 69632);
    expect(resp.body == body && resp.body_len == sizeof body, "sse body");
    expect(!header_has(&resp, "Content-Encoding:"), "sse encoding");
    expect(!header_has(&resp, "Vary:"), "sse vary");
    fill_req(&req, two);
    memset(&resp, 0, sizeof resp);
    resp.status = 200;
    resp.reason = "OK";
    resp.reason_len = 2;
    resp.headers = ssec;
    resp.headers_len = sizeof ssec - 1;
    resp.body = body;
    resp.body_len = sizeof body;
    host_gzip_apply(&req, &resp, 0, 69632);
    expect(resp.body == body, "sse charset body");
    expect(!header_has(&resp, "Content-Encoding:"), "sse charset encoding");
    expect(!header_has(&resp, "Vary:"), "sse charset vary");
  }
  {
    /* Tight out_cap: uncompressed still fits (so the response is
       eligible), uncompressed plus Vary does not, and a coarse
       hn+64 cushion on the compressed frame also does not. The
       exact header growth must still compress and add Vary.
       FRAME_FIXED 96 is the same constant as in c/host_gzip.c. */
    static const char typ[] = "Content-Type: application/json\r\n";
    enum { FRAME_FIXED = 96 };
    uint8_t tight[256];
    size_t typ_n = sizeof typ - 1;
    size_t r;
    int found = 0;
    for (r = 0; r <= sizeof tight && !found; r++) {
      size_t i, zn, cl, x, need_uncomp, need_vary, need_exact, need_cushion, cap;
      for (i = 0; i < sizeof tight; i++)
        tight[i] = (i < r) ? (uint8_t)'a' : (uint8_t)((i * 131u + 17u) & 255u);
      fill_req(&req, two);
      memset(&resp, 0, sizeof resp);
      resp.status = 200;
      resp.reason = "OK";
      resp.reason_len = 2;
      resp.headers = typ;
      resp.headers_len = typ_n;
      resp.body = tight;
      resp.body_len = sizeof tight;
      host_gzip_apply(&req, &resp, 0, 69632);
      if (resp.body_len == 0 || resp.body_len >= sizeof tight) continue;
      zn = resp.body_len;
      cl = 1;
      x = zn;
      while (x >= 10 && cl < 20) {
        x /= 10;
        cl++;
      }
      need_uncomp = (size_t)FRAME_FIXED + 2 + 3 + typ_n + sizeof tight;
      need_vary = need_uncomp + 23;
      need_exact = (size_t)FRAME_FIXED + 2 + cl + typ_n + 23 + 24 + zn;
      need_cushion = (size_t)FRAME_FIXED + 2 + cl + typ_n + 64 + zn;
      if (!(need_exact <= need_uncomp && need_uncomp < need_cushion && need_uncomp < need_vary))
        continue;
      cap = need_uncomp;
      fill_req(&req, two);
      memset(&resp, 0, sizeof resp);
      resp.status = 200;
      resp.reason = "OK";
      resp.reason_len = 2;
      resp.headers = typ;
      resp.headers_len = typ_n;
      resp.body = tight;
      resp.body_len = sizeof tight;
      host_gzip_apply(&req, &resp, 0, cap);
      expect(header_has(&resp, "Content-Encoding: gzip\r\n"), "tight cap gzip");
      expect(header_has(&resp, "Vary: Accept-Encoding\r\n"), "tight cap vary");
      expect(resp.body_len == zn, "tight cap size");
      found = 1;
    }
    expect(found, "tight cap window");
  }
  host_gzip_shutdown();
  muro_http_config_init(&cfg);
  cfg.gzip = 1;
  cfg.gzip_min_bytes = 0;
  expect(host_gzip_install(&cfg) == 0, "install min 0");
  {
    /* Two strong ETags: the frame budget must count +2 for each
       "ETag: \"one\"\r\n" -> "ETag: W/\"one\"\r\n" rewrite, not
       +3 once. A cap that a one-line budget would accept must
       keep the uncompressed body instead of failing to frame. */
    static const char twoetag[] =
        "Content-Type: application/json\r\nETag: \"one\"\r\nETag: \"two\"\r\n";
    enum { FRAME_FIXED = 96 };
    /* 256 identical bytes shrinks under zlib and libdeflate at level 1.
       40 bytes does not: the gzip wrapper can be larger than the body. */
    uint8_t small[256];
    size_t typ_n = sizeof twoetag - 1;
    size_t zn, cl, x, need_wrong, need_actual, cap;
    memset(small, 'a', sizeof small);
    fill_req(&req, two);
    memset(&resp, 0, sizeof resp);
    resp.status = 200;
    resp.reason = "OK";
    resp.reason_len = 2;
    resp.headers = twoetag;
    resp.headers_len = typ_n;
    resp.body = small;
    resp.body_len = sizeof small;
    host_gzip_apply(&req, &resp, 0, 69632);
    expect(header_has(&resp, "Content-Encoding: gzip\r\n"), "two etag gzip");
    expect(header_has(&resp, "ETag: W/\"one\"\r\n"), "two etag first weak");
    expect(header_has(&resp, "ETag: W/\"two\"\r\n"), "two etag second weak");
    expect(!header_has(&resp, "ETag: \"one\"\r\n"), "two etag first strong gone");
    expect(!header_has(&resp, "ETag: \"two\"\r\n"), "two etag second strong gone");
    expect(resp.body_len > 0 && resp.body_len < sizeof small, "two etag smaller");
    zn = resp.body_len;
    cl = 1;
    x = zn;
    while (x >= 10 && cl < 20) {
      x /= 10;
      cl++;
    }
    need_wrong = (size_t)FRAME_FIXED + 2 + cl + typ_n + 23 + 24 + 3 + zn;
    need_actual = (size_t)FRAME_FIXED + 2 + cl + typ_n + 23 + 24 + 4 + zn;
    expect(need_actual > need_wrong, "two etag budget gap");
    cap = need_wrong;
    fill_req(&req, two);
    memset(&resp, 0, sizeof resp);
    resp.status = 200;
    resp.reason = "OK";
    resp.reason_len = 2;
    resp.headers = twoetag;
    resp.headers_len = typ_n;
    resp.body = small;
    resp.body_len = sizeof small;
    host_gzip_apply(&req, &resp, 0, cap);
    expect(resp.body == small && resp.body_len == sizeof small, "two etag tight body");
    expect(!header_has(&resp, "Content-Encoding:"), "two etag tight encoding");
    expect(header_has(&resp, "ETag: \"one\"\r\n"), "two etag tight first strong");
    expect(header_has(&resp, "ETag: \"two\"\r\n"), "two etag tight second strong");
    expect(!header_has(&resp, "ETag: W/\"one\""), "two etag tight not weakened");
  }
  {
    static const char already[] = "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n";
    static const char already_br[] = "Content-Type: text/plain\r\nContent-Encoding: br\r\n";
    static const char already_low[] = "Content-Type: text/plain\r\ncontent-encoding: gzip\r\n";
    const char *hdrs[3];
    const char *names[3];
    int hi;
    hdrs[0] = already;
    hdrs[1] = already_br;
    hdrs[2] = already_low;
    names[0] = "skip existing gzip";
    names[1] = "skip existing br";
    names[2] = "skip lowercase content-encoding";
    for (hi = 0; hi < 3; hi++) {
      fill_req(&req, two);
      memset(&resp, 0, sizeof resp);
      resp.status = 200;
      resp.reason = "OK";
      resp.reason_len = 2;
      resp.headers = hdrs[hi];
      resp.headers_len = strlen(hdrs[hi]);
      resp.body = body;
      resp.body_len = sizeof body;
      host_gzip_apply(&req, &resp, 0, 69632);
      expect(resp.body == body && resp.body_len == sizeof body, names[hi]);
      expect(resp.headers == hdrs[hi] && resp.headers_len == strlen(hdrs[hi]), names[hi]);
    }
    fill_req(&req, two);
    memset(&resp, 0, sizeof resp);
    resp.status = 200;
    resp.reason = "OK";
    resp.reason_len = 2;
    resp.headers = type;
    resp.headers_len = sizeof type - 1;
    resp.body = body;
    resp.body_len = sizeof body;
    resp.pull = pull_nop;
    host_gzip_apply(&req, &resp, 0, 69632);
    expect(resp.body == body && resp.headers == type && resp.pull == pull_nop, "skip pull");
  }
  host_gzip_shutdown();
  muro_http_config_init(&cfg);
  expect(host_gzip_install(&cfg) == 0, "install off");
  fill_req(&req, two);
  memset(&resp, 0, sizeof resp);
  resp.status = 200;
  resp.reason = "OK";
  resp.reason_len = 2;
  resp.headers = type;
  resp.headers_len = sizeof type - 1;
  resp.body = body;
  resp.body_len = sizeof body;
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(resp.body == body && resp.headers == type, "off leaves the response");
  host_gzip_shutdown();
}

static void slice_set(MuroHttpSlice *s, const char *p) {
  s->p = (const uint8_t *)p;
  s->n = p ? strlen(p) : 0;
}

/* count 1..50 and several multipliers. A gzip body must inflate to the
   same bytes the handler produced. A body the compressor does not
   shrink stays those bytes, with no Content-Encoding. */
static void check_json_roundtrip(void) {
  static const char raw[] =
      "GET /json/1?m=1 HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip, br\r\n\r\n";
  static const int ms[] = {0, 1, -2, 4, 6, 8, 15};
  MuroHttpConfig cfg;
  MuroHttpRequest req;
  MuroHttpResponse resp;
  int level;
  int count;
  int mi;
  muro_http_config_init(&cfg);
  cfg.gzip = 1;
  cfg.gzip_min_bytes = 0;
  expect(json_arena_load("examples/json/dataset.json", "test-gzip") == 0, "json dataset");
  for (level = 1; level <= 9; level++) {
    cfg.gzip_level = level;
    expect(host_gzip_install(&cfg) == 0, "json install");
    for (count = 1; count <= 50; count++) {
      for (mi = 0; mi < (int)(sizeof ms / sizeof ms[0]); mi++) {
        char path[32];
        char query[32];
        char label[64];
        uint8_t *plain;
        uint8_t *got;
        size_t plain_n;
        size_t got_n = 0;
        int zipped;
        snprintf(path, sizeof path, "/json/%d", count);
        snprintf(query, sizeof query, "m=%d", ms[mi]);
        snprintf(label, sizeof label, "json c=%d m=%d L=%d", count, ms[mi], level);
        memset(&req, 0, sizeof req);
        slice_set(&req.method, "GET");
        slice_set(&req.path, path);
        slice_set(&req.query, query);
        req.buf = (const uint8_t *)raw;
        req.buf_n = sizeof raw - 1;
        memset(&resp, 0, sizeof resp);
        expect(json_arena_dispatch(&req, &resp) == 1, label);
        expect(resp.status == 200 && resp.body && resp.body_len > 0, label);
        if (resp.status != 200 || !resp.body) continue;
        plain_n = resp.body_len;
        plain = malloc(plain_n);
        got = malloc(plain_n + 64);
        expect(plain && got, "json buffers");
        if (!plain || !got) {
          free(plain);
          free(got);
          continue;
        }
        memcpy(plain, resp.body, plain_n);
        host_gzip_apply(&req, &resp, 0, 69632);
        zipped = header_has(&resp, "Content-Encoding: gzip\r\n");
        if (zipped) {
          expect(gunzip(resp.body, resp.body_len, got, plain_n + 64, &got_n) == 0 && got_n == plain_n &&
                     memcmp(got, plain, plain_n) == 0,
                 label);
        } else {
          expect(resp.body_len == plain_n && resp.body && memcmp(resp.body, plain, plain_n) == 0, label);
        }
        if (plain_n >= 256) expect(zipped, label);
        free(plain);
        free(got);
      }
    }
    host_gzip_shutdown();
  }
  json_arena_free();
}

/* A quote, a newline, and a backslash must be escaped the same way
   as before: \" \\u000a and \\. The flag is decided at load. */
static void check_json_escape(void) {
  static const char item0[] =
      "{\"id\":1,\"name\":\"Say \\\"hi\\\"\\n\\\\end\",\"category\":\"c\","
      "\"price\":2,\"quantity\":3,\"active\":true,\"tags\":[\"a\\\"b\"],"
      "\"rating\":{\"score\":4,\"count\":5}}";
  static const char expect_body[] =
      "{\"items\":[{\"id\":1,\"name\":\"Say \\\"hi\\\"\\u000a\\\\end\",\"category\":\"c\","
      "\"price\":2,\"quantity\":3,\"active\":true,\"tags\":[\"a\\\"b\"],"
      "\"rating\":{\"score\":4,\"count\":5},\"total\":6}],\"count\":1}";
  static const char raw[] =
      "GET /json/1?m=1 HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n";
  const char *td = getenv("TMPDIR");
  char tmpl[512];
  int fd;
  FILE *f;
  int i;
  MuroHttpConfig cfg;
  MuroHttpRequest req;
  MuroHttpResponse resp;
  uint8_t got[256];
  size_t got_n = 0;
  if (!td || !td[0]) td = "/tmp";
  snprintf(tmpl, sizeof tmpl, "%s/muro-json-esc-XXXXXX", td);
  fd = mkstemp(tmpl);
  expect(fd >= 0, "escape temp");
  if (fd < 0) return;
  f = fdopen(fd, "w");
  expect(f != NULL, "escape fdopen");
  if (!f) {
    close(fd);
    unlink(tmpl);
    return;
  }
  fputc('[', f);
  fputs(item0, f);
  for (i = 2; i <= 50; i++) {
    fprintf(f,
            ",{\"id\":%d,\"name\":\"n\",\"category\":\"c\",\"price\":1,\"quantity\":1,"
            "\"active\":false,\"tags\":[],\"rating\":{\"score\":1,\"count\":1}}",
            i);
  }
  fputc(']', f);
  fclose(f);
  expect(json_arena_load(tmpl, "test-gzip") == 0, "escape dataset");
  unlink(tmpl);
  memset(&req, 0, sizeof req);
  slice_set(&req.method, "GET");
  slice_set(&req.path, "/json/1");
  slice_set(&req.query, "m=1");
  req.buf = (const uint8_t *)raw;
  req.buf_n = sizeof raw - 1;
  memset(&resp, 0, sizeof resp);
  expect(json_arena_dispatch(&req, &resp) == 1 && resp.status == 200, "escape status");
  expect(resp.body && resp.body_len == sizeof expect_body - 1 &&
             memcmp(resp.body, expect_body, sizeof expect_body - 1) == 0,
         "escape bytes");
  muro_http_config_init(&cfg);
  cfg.gzip = 1;
  cfg.gzip_min_bytes = 0;
  cfg.gzip_level = 1;
  expect(host_gzip_install(&cfg) == 0, "escape install");
  {
    uint8_t *plain;
    size_t plain_n = resp.body_len;
    plain = malloc(plain_n);
    expect(plain != NULL, "escape plain");
    if (plain) {
      memcpy(plain, resp.body, plain_n);
      host_gzip_apply(&req, &resp, 0, 69632);
      expect(header_has(&resp, "Content-Encoding: gzip\r\n"), "escape gzip");
      expect(gunzip(resp.body, resp.body_len, got, sizeof got, &got_n) == 0 && got_n == plain_n &&
                 memcmp(got, plain, plain_n) == 0,
             "escape inflate");
      free(plain);
    }
  }
  host_gzip_shutdown();
  json_arena_free();
}

/* Other controls become \u00XX, valid non-ASCII UTF-8 is copied
   through, and INT64_MIN, INT64_MAX, and 19-digit values print in
   full. */
static void check_json_edges(void) {
  static const char item0[] =
      "{\"id\":-9223372036854775808,"
      "\"name\":\"\\u0000\\t\\r\\b\\f\","
      "\"category\":\"caf\xc3\xa9\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\","
      "\"price\":9223372036854775807,\"quantity\":1,\"active\":true,"
      "\"tags\":[\"\xc3\xb1\"],"
      "\"rating\":{\"score\":1000000000000000000,\"count\":-1000000000000000000}}";
  static const char expect_body[] =
      "{\"items\":[{\"id\":-9223372036854775808,"
      "\"name\":\"\\u0000\\u0009\\u000d\\u0008\\u000c\","
      "\"category\":\"caf\xc3\xa9\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\","
      "\"price\":9223372036854775807,\"quantity\":1,\"active\":true,"
      "\"tags\":[\"\xc3\xb1\"],"
      "\"rating\":{\"score\":1000000000000000000,\"count\":-1000000000000000000},"
      "\"total\":9223372036854775807}],\"count\":1}";
  static const char raw[] = "GET /json/1?m=1 HTTP/1.1\r\nHost: t\r\n\r\n";
  const char *td = getenv("TMPDIR");
  char tmpl[512];
  int fd;
  FILE *f;
  int i;
  MuroHttpRequest req;
  MuroHttpResponse resp;
  if (!td || !td[0]) td = "/tmp";
  snprintf(tmpl, sizeof tmpl, "%s/muro-json-edge-XXXXXX", td);
  fd = mkstemp(tmpl);
  expect(fd >= 0, "edges temp");
  if (fd < 0) return;
  f = fdopen(fd, "w");
  expect(f != NULL, "edges fdopen");
  if (!f) {
    close(fd);
    unlink(tmpl);
    return;
  }
  fputc('[', f);
  fputs(item0, f);
  for (i = 2; i <= 50; i++) {
    fprintf(f,
            ",{\"id\":%d,\"name\":\"n\",\"category\":\"c\",\"price\":1,\"quantity\":1,"
            "\"active\":false,\"tags\":[],\"rating\":{\"score\":1,\"count\":1}}",
            i);
  }
  fputc(']', f);
  fclose(f);
  expect(json_arena_load(tmpl, "test-gzip") == 0, "edges dataset");
  unlink(tmpl);
  memset(&req, 0, sizeof req);
  slice_set(&req.method, "GET");
  slice_set(&req.path, "/json/1");
  slice_set(&req.query, "m=1");
  req.buf = (const uint8_t *)raw;
  req.buf_n = sizeof raw - 1;
  memset(&resp, 0, sizeof resp);
  expect(json_arena_dispatch(&req, &resp) == 1 && resp.status == 200, "edges status");
  expect(resp.body && resp.body_len == sizeof expect_body - 1 &&
             memcmp(resp.body, expect_body, sizeof expect_body - 1) == 0,
         "edges bytes");
  json_arena_free();
}

/* With gzip on, /json stays uncompressed when Accept-Encoding is
   missing or names gzip;q=0. */
static void check_json_accept_encoding(void) {
  static const char none[] = "GET /json/25?m=4 HTTP/1.1\r\nHost: t\r\n\r\n";
  static const char zero[] =
      "GET /json/25?m=4 HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip;q=0\r\n\r\n";
  static const char yes[] =
      "GET /json/25?m=4 HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n";
  MuroHttpConfig cfg;
  MuroHttpRequest req;
  MuroHttpResponse resp;
  uint8_t *plain;
  size_t plain_n;
  muro_http_config_init(&cfg);
  cfg.gzip = 1;
  cfg.gzip_min_bytes = 0;
  cfg.gzip_level = 1;
  expect(json_arena_load("examples/json/dataset.json", "test-gzip") == 0, "ae dataset");
  expect(host_gzip_install(&cfg) == 0, "ae install");
  memset(&req, 0, sizeof req);
  slice_set(&req.method, "GET");
  slice_set(&req.path, "/json/25");
  slice_set(&req.query, "m=4");
  memset(&resp, 0, sizeof resp);
  expect(json_arena_dispatch(&req, &resp) == 1 && resp.status == 200, "ae dispatch");
  plain_n = resp.body_len;
  plain = malloc(plain_n);
  expect(plain != NULL && plain_n > 0, "ae plain");
  if (!plain) {
    host_gzip_shutdown();
    json_arena_free();
    return;
  }
  memcpy(plain, resp.body, plain_n);
  fill_req(&req, none);
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(!header_has(&resp, "Content-Encoding:"), "ae absent encoding");
  expect(resp.body_len == plain_n && resp.body && memcmp(resp.body, plain, plain_n) == 0,
         "ae absent body");
  memset(&req, 0, sizeof req);
  slice_set(&req.method, "GET");
  slice_set(&req.path, "/json/25");
  slice_set(&req.query, "m=4");
  memset(&resp, 0, sizeof resp);
  expect(json_arena_dispatch(&req, &resp) == 1 && resp.status == 200, "ae redisp");
  fill_req(&req, zero);
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(!header_has(&resp, "Content-Encoding:"), "ae q0 encoding");
  expect(resp.body_len == plain_n && resp.body && memcmp(resp.body, plain, plain_n) == 0,
         "ae q0 body");
  memset(&req, 0, sizeof req);
  slice_set(&req.method, "GET");
  slice_set(&req.path, "/json/25");
  slice_set(&req.query, "m=4");
  memset(&resp, 0, sizeof resp);
  expect(json_arena_dispatch(&req, &resp) == 1 && resp.status == 200, "ae yesdisp");
  fill_req(&req, yes);
  host_gzip_apply(&req, &resp, 0, 69632);
  expect(header_has(&resp, "Content-Encoding: gzip\r\n"), "ae gzip encoding");
  free(plain);
  host_gzip_shutdown();
  json_arena_free();
}

int main(void) {
  check_table();
  check_config();
  check_apply();
  check_json_roundtrip();
  check_json_escape();
  check_json_edges();
  check_json_accept_encoding();
  if (failures) {
    fprintf(stderr, "%d failures in %d checks\n", failures, checks);
    return 1;
  }
  printf("ok %d\n", checks);
  return 0;
}
