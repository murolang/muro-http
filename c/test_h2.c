/* Test the HTTP/2 framing and stream-state object emitted from
   priv/muro/http2/h2.muro (c/generated/h2.c).

   The book's own equations are closed cases. This file checks the same
   object against a second statement of RFC 9113 written here in plain
   C (ref_frame, ref_next, ref_fault), on hand-built vectors and on a
   large seeded random sweep, so a rule that the equations do not name
   still has to agree. Nothing here calls the book's own rule functions
   to make an expected value. */
#include "h2.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
static int failures;

#define CHECK(cond, ...)                                                  \
  do {                                                                    \
    checks++;                                                             \
    if (!(cond)) {                                                        \
      failures++;                                                         \
      if (failures <= 40) {                                               \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);              \
        fprintf(stderr, __VA_ARGS__);                                     \
        fputc('\n', stderr);                                              \
      }                                                                   \
    }                                                                     \
  } while (0)

/* Wire values from RFC 9113 §6 and §7. */
#define T_DATA 0
#define T_HEADERS 1
#define T_PRIORITY 2
#define T_RST 3
#define T_SETTINGS 4
#define T_PUSH 5
#define T_PING 6
#define T_GOAWAY 7
#define T_WINDOW 8
#define T_CONT 9
#define E_NONE 0
#define E_PROTO 1
#define E_INTERNAL 2
#define E_FLOW 3
#define E_SETTINGS_TIMEOUT 4
#define E_STREAM_CLOSED 5
#define E_FRAME_SIZE 6
#define E_REFUSED 7
#define E_CANCEL 8
#define E_COMPRESSION 9
#define E_CONNECT 10
#define E_CALM 11
#define E_SECURITY 12
#define E_HTTP11 13
#define C_OK 0
#define C_IGNORE 1
#define C_MORE 2
#define C_STREAM 3
#define C_CONN 4
#define F_ENDSTREAM 1
#define F_ACK 1
#define F_ENDHEADERS 4
#define F_PADDED 8
#define F_PRIORITY 32
#define SRV 0
#define CLI 1

static h2_Role role_of(int r) {
  return r == CLI ? h2_muro__tag_Role_roleClient : h2_muro__tag_Role_roleServer;
}

typedef struct { int cls, code; } Ver;

static h2_ConnPhase phase_of(int ready) {
  return ready ? h2_muro__tag_ConnPhase_cpReady : h2_muro__tag_ConnPhase_cpNeedSettings;
}

static Ver run_frame(const uint8_t *b, size_t n, uint64_t max, int role, uint64_t expect) {
  h2_Verdict v = h2_checkFrame(muro__slice_of(b, n), max, role_of(role), expect);
  Ver r = { (int)v.muro__as.verdict.muro__f_0, (int)v.muro__as.verdict.muro__f_1 };
  return r;
}

static Ver run_frame_phase(const uint8_t *b, size_t n, uint64_t max, int role, uint64_t expect, int ready) {
  h2_Verdict v = h2_checkFramePhase(muro__slice_of(b, n), max, role_of(role), expect, phase_of(ready));
  Ver r = { (int)v.muro__as.verdict.muro__f_0, (int)v.muro__as.verdict.muro__f_1 };
  return r;
}

/* ---- frame builder -------------------------------------------------- */

typedef struct { uint8_t b[16384 + 64]; size_t n; } Buf;

static void put_header(Buf *f, uint32_t len, uint8_t ty, uint8_t flags, uint32_t sid, int rbit) {
  f->b[0] = (uint8_t)(len >> 16); f->b[1] = (uint8_t)(len >> 8); f->b[2] = (uint8_t)len;
  f->b[3] = ty; f->b[4] = flags;
  f->b[5] = (uint8_t)(((sid >> 24) & 0x7f) | (rbit ? 0x80 : 0));
  f->b[6] = (uint8_t)(sid >> 16); f->b[7] = (uint8_t)(sid >> 8); f->b[8] = (uint8_t)sid;
  f->n = 9;
}

static void put_bytes(Buf *f, const void *p, size_t n) { memcpy(f->b + f->n, p, n); f->n += n; }
static void put_u8(Buf *f, uint8_t v) { f->b[f->n++] = v; }
static void put_u32(Buf *f, uint32_t v) {
  uint8_t t[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
  put_bytes(f, t, 4);
}
static void put_zero(Buf *f, size_t n) { memset(f->b + f->n, 0, n); f->n += n; }

/* A frame whose length field is the payload built after the header. */
static void fix_len(Buf *f) {
  size_t len = f->n - 9;
  f->b[0] = (uint8_t)(len >> 16); f->b[1] = (uint8_t)(len >> 8); f->b[2] = (uint8_t)len;
}

static void start(Buf *f, uint8_t ty, uint8_t flags, uint32_t sid) { put_header(f, 0, ty, flags, sid, 0); }

static void expect_frame(const Buf *f, int role, uint64_t expect, int cls, int code, const char *what) {
  Ver v = run_frame(f->b, f->n, 16384, role, expect);
  CHECK(v.cls == cls && v.code == code, "%s: got class %d code %d, want class %d code %d",
        what, v.cls, v.code, cls, code);
}

/* ---- reference: RFC 9113 §4 and §6 in plain C ------------------------ */

static uint32_t rd24(const uint8_t *p) { return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2]; }
static uint32_t rd32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
#define SID31(p) (rd32(p) & 0x7fffffffu)

static Ver mk(int cls, int code) { Ver v = { cls, code }; return v; }

static Ver ref_settings(const uint8_t *p, uint32_t len, int role) {
  uint32_t i;
  if (len % 6) return mk(C_CONN, E_FRAME_SIZE);
  for (i = 0; i < len; i += 6) {
    unsigned id = ((unsigned)p[i] << 8) | p[i + 1];
    uint32_t val = rd32(p + i + 2);
    if (id == 2) {
      if (val > 1) return mk(C_CONN, E_PROTO);
      if (val == 1 && role == CLI) return mk(C_CONN, E_PROTO);
    } else if (id == 4) {
      if (val > 0x7fffffffu) return mk(C_CONN, E_FLOW);
    } else if (id == 5) {
      if (val < 16384 || val > 16777215) return mk(C_CONN, E_PROTO);
    }
  }
  return mk(C_OK, E_NONE);
}

static Ver ref_frame(const uint8_t *b, size_t n, uint64_t max, int role, uint64_t expect) {
  uint32_t len, sid;
  unsigned ty, fl, padded, prio;
  long fixed;
  const uint8_t *p;
  if (n < 9) return mk(C_MORE, E_NONE);
  len = rd24(b); ty = b[3]; fl = b[4]; sid = SID31(b + 5);
  padded = (fl & F_PADDED) != 0; prio = (fl & F_PRIORITY) != 0;
  /* §6.2, §6.10: a field block in progress admits only its CONTINUATION. */
  if (expect != 0 ? !(ty == T_CONT && sid == expect) : ty == T_CONT) return mk(C_CONN, E_PROTO);
  /* §4.2 */
  if (len > max) {
    int conn = sid == 0 || ty == T_HEADERS || ty == T_SETTINGS || ty == T_PUSH || ty == T_CONT;
    return mk(conn ? C_CONN : C_STREAM, E_FRAME_SIZE);
  }
  if (n < 9 + (size_t)len) return mk(C_MORE, E_NONE);
  p = b + 9;
  switch (ty) {
  case T_DATA:
    if (sid == 0) return mk(C_CONN, E_PROTO);
    if (padded) {
      if (len < 1) return mk(C_CONN, E_FRAME_SIZE);
      if (p[0] >= len) return mk(C_CONN, E_PROTO);
    }
    return mk(C_OK, E_NONE);
  case T_HEADERS:
    if (sid == 0) return mk(C_CONN, E_PROTO);
    fixed = (padded ? 1 : 0) + (prio ? 5 : 0);
    if ((long)len < fixed) return mk(C_CONN, E_FRAME_SIZE);
    if (padded && (long)p[0] > (long)len - fixed) return mk(C_CONN, E_PROTO);
    if (prio && SID31(p + (padded ? 1 : 0)) == sid) return mk(C_STREAM, E_PROTO);
    return mk(C_OK, E_NONE);
  case T_PRIORITY:
    if (sid == 0) return mk(C_CONN, E_PROTO);
    if (len != 5) return mk(C_STREAM, E_FRAME_SIZE);
    if (SID31(p) == sid) return mk(C_STREAM, E_PROTO);
    return mk(C_OK, E_NONE);
  case T_RST:
    if (sid == 0) return mk(C_CONN, E_PROTO);
    if (len != 4) return mk(C_CONN, E_FRAME_SIZE);
    return mk(C_OK, E_NONE);
  case T_SETTINGS:
    if (sid != 0) return mk(C_CONN, E_PROTO);
    if (fl & F_ACK) return len == 0 ? mk(C_OK, E_NONE) : mk(C_CONN, E_FRAME_SIZE);
    return ref_settings(p, len, role);
  case T_PUSH:
    if (role == SRV) return mk(C_CONN, E_PROTO);
    if (sid == 0) return mk(C_CONN, E_PROTO);
    fixed = (padded ? 1 : 0) + 4;
    if ((long)len < fixed) return mk(C_CONN, E_FRAME_SIZE);
    if (padded && (long)p[0] > (long)len - fixed) return mk(C_CONN, E_PROTO);
    if (SID31(p + (padded ? 1 : 0)) == 0) return mk(C_CONN, E_PROTO);
    return mk(C_OK, E_NONE);
  case T_PING:
    if (sid != 0) return mk(C_CONN, E_PROTO);
    return len == 8 ? mk(C_OK, E_NONE) : mk(C_CONN, E_FRAME_SIZE);
  case T_GOAWAY:
    if (sid != 0) return mk(C_CONN, E_PROTO);
    return len >= 8 ? mk(C_OK, E_NONE) : mk(C_CONN, E_FRAME_SIZE);
  case T_WINDOW:
    if (len != 4) return mk(C_CONN, E_FRAME_SIZE);
    if (SID31(p) == 0) return sid == 0 ? mk(C_CONN, E_PROTO) : mk(C_STREAM, E_PROTO);
    return mk(C_OK, E_NONE);
  case T_CONT:
    return sid == 0 ? mk(C_CONN, E_PROTO) : mk(C_OK, E_NONE);
  default:
    return mk(C_IGNORE, E_NONE);
  }
}

static int ref_first_frame_ok(unsigned ty, unsigned fl) {
  return ty == T_SETTINGS && (fl & F_ACK) == 0;
}

static int ref_next_phase(int ready, unsigned ty, unsigned fl) {
  if (ready) return 1;
  return ref_first_frame_ok(ty, fl) ? 1 : 0;
}

static Ver ref_frame_phase(const uint8_t *b, size_t n, uint64_t max, int role, uint64_t expect, int ready) {
  if (n < 9) return mk(C_MORE, E_NONE);
  if (!ready && !ref_first_frame_ok(b[3], b[4])) return mk(C_CONN, E_PROTO);
  return ref_frame(b, n, max, role, expect);
}

static uint64_t ref_expect(unsigned ty, unsigned fl, uint32_t sid, uint64_t expect) {
  if (ty == T_HEADERS || ty == T_PUSH) return (fl & F_ENDHEADERS) ? 0 : sid;
  if (ty == T_CONT) return (fl & F_ENDHEADERS) ? 0 : expect;
  return expect;
}

/* ---- random --------------------------------------------------------- */

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) {
  uint64_t x = rng_state;
  x ^= x << 13; x ^= x >> 7; x ^= x << 17;
  return rng_state = x;
}
static unsigned rn(unsigned n) { return (unsigned)(rnd() % n); }

/* ---- 1. preface ------------------------------------------------------ */

static const char PREFACE[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

static int preface_of(const uint8_t *b, size_t n) {
  return (int)h2_checkPreface(muro__slice_of(b, n));
}

static void test_preface(void) {
  uint8_t b[64];
  size_t n, i;
  CHECK(sizeof PREFACE - 1 == 24, "preface is 24 octets");
  CHECK(h2_prefaceLen() == 24, "prefaceLen");
  for (n = 0; n <= 24; n++) {
    memcpy(b, PREFACE, 24);
    CHECK(preface_of(b, n) == (n == 24 ? h2_muro__tag_Preface_prefaceOk : h2_muro__tag_Preface_prefacePartial),
          "prefix of %zu octets", n);
  }
  /* Frames after the preface do not change the answer. */
  memcpy(b, PREFACE, 24);
  memset(b + 24, 0xff, 20);
  CHECK(preface_of(b, 44) == h2_muro__tag_Preface_prefaceOk, "preface then frame octets");
  /* A wrong octet at each position is bad as soon as it has arrived,
     and the shorter prefix before it is still partial. */
  for (i = 0; i < 24; i++) {
    unsigned delta;
    for (delta = 1; delta <= 255; delta += 127) {
      memcpy(b, PREFACE, 24);
      b[i] = (uint8_t)(b[i] ^ delta);
      for (n = 0; n <= 30; n++) {
        int want = n <= i ? h2_muro__tag_Preface_prefacePartial : h2_muro__tag_Preface_prefaceBad;
        if (n > 24) memset(b + 24, 0, 6);
        CHECK(preface_of(b, n) == want, "wrong octet %zu (xor %u), %zu octets", i, delta, n);
      }
    }
  }
  CHECK(preface_of((const uint8_t *)"GET / HTTP/1.1\r\n\r\n", 18) == h2_muro__tag_Preface_prefaceBad, "an HTTP/1.1 request");
}

/* ---- 1b. shared-port cleartext classifier (RFC 9113 §3.4) ----------- */

static int ref_is_digit(uint8_t c) { return c >= '0' && c <= '9'; }

static int ref_is_tchar(uint8_t c) {
  if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || ref_is_digit(c)) return 1;
  return c != 0 && strchr("!#$%&'*+-.^_`|~", (int)c) != NULL;
}

static int ref_is_vchar(uint8_t c) { return c >= 0x21 && c <= 0x7e; }

static int ref_is_ws(uint8_t c) { return c == ' ' || c == '\t'; }

static int ref_has_known_method_ws(const uint8_t *b, size_t n) {
  static const char *const methods[] = {
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"
  };
  size_t i;
  for (i = 0; i < sizeof methods / sizeof methods[0]; i++) {
    size_t mlen = strlen(methods[i]);
    if (n > mlen && memcmp(b, methods[i], mlen) == 0 && ref_is_ws(b[mlen])) return 1;
  }
  return 0;
}

/* Independent index-based parser for RFC 9112 §3.1 request-line or prefix. */
static int ref_is_h1_line_prefix(const uint8_t *b, size_t n) {
  static const char VER[] = "HTTP/1.";
  size_t line_len = 0, i = 0, m0, t0, v;
  int has_lf = 0;
  while (line_len < n && b[line_len] != '\n') line_len++;
  has_lf = line_len < n;
  /* 1*tchar method */
  m0 = i;
  while (i < line_len && ref_is_tchar(b[i])) i++;
  if (i == line_len) return !has_lf;
  if (i == m0 || b[i] != ' ') return 0;
  i++;
  if (i == line_len) return !has_lf;
  /* 1*VCHAR request-target */
  t0 = i;
  while (i < line_len && ref_is_vchar(b[i])) i++;
  if (i == line_len) return !has_lf;
  if (i == t0 || b[i] != ' ') return 0;
  i++;
  /* "HTTP/1." DIGIT */
  for (v = 0; v < 7; v++) {
    if (i == line_len) return !has_lf;
    if (b[i] != (uint8_t)VER[v]) return 0;
    i++;
  }
  if (i == line_len) return !has_lf;
  if (!ref_is_digit(b[i])) return 0;
  i++;
  if (i == line_len) return !has_lf;
  if (b[i] != '\r') return 0;
  i++;
  /* Must be immediately followed by LF (or end of buffer if no LF yet). */
  return i == line_len;
}

/* Matched a non-empty proper prefix of the preface, then differed. */
static int ref_preface_diverged(const uint8_t *b, size_t n) {
  size_t i = 0;
  while (i < n && i < 24 && b[i] == (uint8_t)PREFACE[i]) i++;
  return i > 0 && i < n && i < 24;
}

/* Independent naive scan. Order is the #92 stand-in: HTTP/1 line
   or prefix, then any diverged preface, then known method or HTTP/1
   on the first line, then an ended line. HTTP/2.0 alone is not an error. */
static h2_OpenAct ref_classify_preface(const uint8_t *b, size_t n) {
  size_t line_len = 0, i;
  int has_lf;
  if (n >= 24 && memcmp(b, PREFACE, 24) == 0) return h2_muro__tag_OpenAct_openHttp2;
  if (n < 24 && memcmp(b, PREFACE, n) == 0) return h2_muro__tag_OpenAct_openWait;
  if (ref_is_h1_line_prefix(b, n)) return h2_muro__tag_OpenAct_openHttp1;
  if (ref_preface_diverged(b, n)) return h2_muro__tag_OpenAct_openH2Err;
  if (ref_has_known_method_ws(b, n)) return h2_muro__tag_OpenAct_openHttp1;
  while (line_len < n && b[line_len] != '\n') line_len++;
  has_lf = line_len < n;
  for (i = 0; i < line_len; i++) {
    if (i + 6 <= line_len && memcmp(b + i, "HTTP/1", 6) == 0) return h2_muro__tag_OpenAct_openHttp1;
  }
  return has_lf ? h2_muro__tag_OpenAct_openH2Err : h2_muro__tag_OpenAct_openWait;
}

static void check_classify(const uint8_t *b, size_t n, h2_OpenAct want, const char *what) {
  muro__slice s = muro__slice_of(b, n);
  h2_OpenAct got = h2_classifyPreface(s);
  h2_OpenAct ref = ref_classify_preface(b, n);
  CHECK(ref == want, "%s: ref %d want %d", what, (int)ref, (int)want);
  CHECK(got == want, "%s: got %d want %d", what, (int)got, (int)want);
  CHECK(h2_isHttp1LinePrefix(s) == (uint8_t)ref_is_h1_line_prefix(b, n), "%s: isHttp1LinePrefix", what);
  CHECK(h2_hasKnownMethodWs(s) == (uint8_t)ref_has_known_method_ws(b, n), "%s: hasKnownMethodWs", what);
}

static uint64_t rng_next(uint64_t *st) {
  uint64_t x = *st;
  x ^= x << 13; x ^= x >> 7; x ^= x << 17;
  return *st = x;
}

static void test_classify_preface(void) {
  static const struct { const char *s; size_t n; h2_OpenAct want; } vecs[] = {
    { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24, h2_muro__tag_OpenAct_openHttp2 },
    { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00", 33, h2_muro__tag_OpenAct_openHttp2 },
    { "", 0, h2_muro__tag_OpenAct_openWait },
    { "P", 1, h2_muro__tag_OpenAct_openWait },
    { "PR", 2, h2_muro__tag_OpenAct_openWait },
    { "PRI", 3, h2_muro__tag_OpenAct_openWait },
    { "PRI ", 4, h2_muro__tag_OpenAct_openWait },
    { "PRI *", 5, h2_muro__tag_OpenAct_openWait },
    { "PRI * HTTP/", 11, h2_muro__tag_OpenAct_openWait },
    { "PRI * HTTP/2", 12, h2_muro__tag_OpenAct_openWait },
    { "PRI * HTTP/2.0\r\n", 16, h2_muro__tag_OpenAct_openWait },
    { "PRI * HTTP/2.0\r\n\r\n", 18, h2_muro__tag_OpenAct_openWait },
    { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r", 23, h2_muro__tag_OpenAct_openWait },
    { "G", 1, h2_muro__tag_OpenAct_openHttp1 },
    { "GET", 3, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/1.1\r\nHost: h\r\n\r\n", 27, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/1.0\r\n\r\n", 18, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/1.9\r\n", 16, h2_muro__tag_OpenAct_openHttp1 },
    { "PO", 2, h2_muro__tag_OpenAct_openHttp1 },
    { "PU", 2, h2_muro__tag_OpenAct_openHttp1 },
    { "PA", 2, h2_muro__tag_OpenAct_openHttp1 },
    { "PROPFIND / HTTP/1.1\r\n", 21, h2_muro__tag_OpenAct_openHttp1 },
    { "OPTIONS * HTTP/1.1\r\n", 20, h2_muro__tag_OpenAct_openHttp1 },
    { "PRI / HTTP/1.1\r\n", 16, h2_muro__tag_OpenAct_openHttp1 },
    { "PRI * HTTP/1", 12, h2_muro__tag_OpenAct_openHttp1 },
    { "PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n", 24, h2_muro__tag_OpenAct_openHttp1 },
    { "GET /HTTP/2.0 HTTP/1.1\r\n", 24, h2_muro__tag_OpenAct_openHttp1 },
    { "GET  HTTP/1.1\r\nHost: t\r\n\r\n", 26, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/2.0\r\nHost: t\r\n\r\n", 27, h2_muro__tag_OpenAct_openHttp1 },
    { "POST / HTTP/2.0\r\nHost: t\r\n\r\n", 28, h2_muro__tag_OpenAct_openH2Err },
    { "GET /\r\nHost: t\r\n\r\n", 18, h2_muro__tag_OpenAct_openHttp1 },
    { "GET\t/ HTTP/1.1\r\nHost: t\r\n\r\n", 27, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/1.1\nHost: t\n\n", 24, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/1.11\r\nHost: t\r\n\r\n", 28, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/1.1 \r\nHost: t\r\n\r\n", 28, h2_muro__tag_OpenAct_openHttp1 },
    { "GET / HTTP/1.1\rHost: t\r\n\r\n", 26, h2_muro__tag_OpenAct_openHttp1 },
    { "G(ET / HTTP/1.1\r\nHost: t\r\n\r\n", 28, h2_muro__tag_OpenAct_openHttp1 },
    { "GE\x00T / HTTP/1.1\r\nHost: t\r\n\r\n", 28, h2_muro__tag_OpenAct_openHttp1 },
    { "G(ET / HHTTP/1.1\r\n", 18, h2_muro__tag_OpenAct_openHttp1 },
    { "BAD HTTP/HTTP/1.1\r\n", 19, h2_muro__tag_OpenAct_openHttp1 },
    { "BAD HTTP/2.HTTP/1.1\r\n", 21, h2_muro__tag_OpenAct_openHttp1 },
    { "PUT\t/\r\n", 7, h2_muro__tag_OpenAct_openH2Err },
    { "HEAD / HTTP/2.0\r\n", 17, h2_muro__tag_OpenAct_openHttp1 },
    { "DELETE /\r\n", 10, h2_muro__tag_OpenAct_openHttp1 },
    { "CONNECT h:443\r\n", 15, h2_muro__tag_OpenAct_openHttp1 },
    { "OPTIONS\t*\r\n", 11, h2_muro__tag_OpenAct_openHttp1 },
    { "TRACE /\r\n", 9, h2_muro__tag_OpenAct_openHttp1 },
    { "PATCH /\r\n", 9, h2_muro__tag_OpenAct_openH2Err },
    { "HTTP/1.1 200 OK\r\n", 17, h2_muro__tag_OpenAct_openHttp1 },
    { "PRI * HTTP/2X", 13, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/2.1", 14, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/2.0\rX", 16, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/2.0\n", 15, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/2.0\r\nHost: h\r\n\r\n", 27, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/2.0\r\n\r\nINVALID\r\n\r\n", 29, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\r", 24, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/2.0\r\nX-Foo: HTTP/1.1\r\n\r\n", 35, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTX", 9, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTX HTTP/1.1\r\n", 20, h2_muro__tag_OpenAct_openH2Err },
    { "P\x00", 2, h2_muro__tag_OpenAct_openH2Err },
    { "FOO * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24, h2_muro__tag_OpenAct_openH2Err },
    { "FOO * HTTP/2.0 HTTP/1.1\r\n", 25, h2_muro__tag_OpenAct_openHttp1 },
    { "INVALID CONNECTION PREFACE\r\n\r\n", 30, h2_muro__tag_OpenAct_openH2Err },
    { "INVALID CONNECTION PREFACE\r\nHTTP/1.1\r\n", 38, h2_muro__tag_OpenAct_openH2Err },
    { "XXX\r\n", 5, h2_muro__tag_OpenAct_openH2Err },
    { "PRI\r\n", 5, h2_muro__tag_OpenAct_openH2Err },
    { "PRI * HTTP/3.0\r\n", 16, h2_muro__tag_OpenAct_openH2Err },
    { "GETX  /\r\n", 9, h2_muro__tag_OpenAct_openH2Err },
    { "\r\n", 2, h2_muro__tag_OpenAct_openH2Err },
    { "\n", 1, h2_muro__tag_OpenAct_openH2Err },
    { "\x00\x01\x02\r\n", 5, h2_muro__tag_OpenAct_openH2Err },
    { "G(ET / ", 7, h2_muro__tag_OpenAct_openWait },
    { "GE\x00T / ", 7, h2_muro__tag_OpenAct_openWait },
    { "P(OST / ", 8, h2_muro__tag_OpenAct_openH2Err },
    { "FOO * HTTP/2.0", 14, h2_muro__tag_OpenAct_openWait },
    { "FOO * HHTTP/2.0", 15, h2_muro__tag_OpenAct_openWait },
    { "FOO * HTTP/2.HTTP/2.0", 21, h2_muro__tag_OpenAct_openWait },
    { "BAD  ", 5, h2_muro__tag_OpenAct_openWait },
    { "\x00\x01\x02", 3, h2_muro__tag_OpenAct_openWait }
  };
  static const char *const tails[] = {
    " HTTP/1.1\r\n",
    "\r\nGET / HTTP/1.1\r\n",
    "SM\r\n\r\n",
    "\x00\xff\n"
  };
  static const char *const frags[] = {
    "PRI", " * ", "HTTP/2.0", "HTTP/1.1", "HTTP/1.0", "HTTP/1", "HTTP/2.",
    "HTTP/", "H", "HT", "HTT", "GET", "POST", "PUT", "HEAD", "DELETE",
    "OPTIONS", "CONNECT", "TRACE", "PATCH", "PROPFIND", "INVALID", "FOO",
    " ", "\t", "/", "*", "\r", "\n", "\r\n", "SM", "(", "\x00", "\x7f", "\xff"
  };
  unsigned c, i, j, k;
  uint64_t seed = 0x51a7c1a55f1e92ULL;

  /* Exhaustive 256-octet checks for character predicates. */
  for (c = 0; c < 256; c++) {
    CHECK(h2_isDigit(c) == (uint8_t)ref_is_digit((uint8_t)c), "isDigit(%u)", c);
    CHECK(h2_isTchar(c) == (uint8_t)ref_is_tchar((uint8_t)c), "isTchar(%u)", c);
    CHECK(h2_isVchar(c) == (uint8_t)ref_is_vchar((uint8_t)c), "isVchar(%u)", c);
    CHECK(h2_isWs(c) == (uint8_t)ref_is_ws((uint8_t)c), "isWs(%u)", c);
  }

  /* Every prefix of the real client preface. */
  for (i = 0; i <= 24; i++) {
    h2_OpenAct want = i == 24 ? h2_muro__tag_OpenAct_openHttp2 : h2_muro__tag_OpenAct_openWait;
    check_classify((const uint8_t *)PREFACE, i, want, "preface prefix");
  }

  /* Every single-byte corruption of the 24-byte preface across all 255 deltas. */
  for (i = 0; i < 24; i++) {
    unsigned delta;
    for (delta = 1; delta < 256; delta++) {
      uint8_t b[24];
      h2_OpenAct want;
      memcpy(b, PREFACE, 24);
      b[i] = (uint8_t)(PREFACE[i] ^ (uint8_t)delta);
      /* Only changing byte 11 ('2' -> '1') yields a valid HTTP/1.0 line ("PRI * HTTP/1.0\r\n"). */
      want = (i == 11 && b[11] == '1') ? h2_muro__tag_OpenAct_openHttp1 : h2_muro__tag_OpenAct_openH2Err;
      check_classify(b, 24, want, "preface 1-byte corruption");
      /* Check the diverging prefix itself against the independent reference. */
      CHECK(h2_classifyPreface(muro__slice_of(b, i + 1)) == ref_classify_preface(b, i + 1),
            "preface corrupt prefix i=%u d=%u", i, delta);
    }
  }

  /* Hand-built vectors, all prefixes, and monotonicity on openHttp2 / openH2Err. */
  for (i = 0; i < sizeof vecs / sizeof vecs[0]; i++) {
    check_classify((const uint8_t *)vecs[i].s, vecs[i].n, vecs[i].want, "vec");
    for (j = 0; j < vecs[i].n; j++) {
      muro__slice ps = muro__slice_of((const uint8_t *)vecs[i].s, j);
      CHECK(h2_classifyPreface(ps) == ref_classify_preface((const uint8_t *)vecs[i].s, j),
            "vec %u prefix %u", i, j);
    }
    if (vecs[i].want == h2_muro__tag_OpenAct_openHttp2 || vecs[i].want == h2_muro__tag_OpenAct_openH2Err) {
      for (k = 0; k < sizeof tails / sizeof tails[0]; k++) {
        uint8_t cat[96];
        size_t tn = strlen(tails[k]);
        if (k == 3) tn = 3;
        memcpy(cat, vecs[i].s, vecs[i].n);
        memcpy(cat + vecs[i].n, tails[k], tn);
        check_classify(cat, vecs[i].n + tn, vecs[i].want, "monotone tail");
      }
    }
  }

  /* Seeded random sweep mixing structured HTTP/1/HTTP/2 fragments and raw bytes. */
  for (i = 0; i < 50000; i++) {
    uint8_t buf[80];
    size_t len = 0;
    if ((i & 3u) == 0) {
      /* Completely random bytes. */
      size_t n = (size_t)(rng_next(&seed) % 48);
      for (j = 0; j < n; j++) buf[j] = (uint8_t)(rng_next(&seed) & 0xff);
      len = n;
    } else {
      /* Concatenated protocol fragments, optionally starting from a preface prefix. */
      unsigned pieces = (unsigned)(1 + (rng_next(&seed) % 6));
      if ((i & 7u) == 1) {
        size_t pn = (size_t)(rng_next(&seed) % 25);
        memcpy(buf, PREFACE, pn);
        len = pn;
      }
      for (j = 0; j < pieces && len < 64; j++) {
        const char *f = frags[rng_next(&seed) % (sizeof frags / sizeof frags[0])];
        size_t fl = (f[0] == '\0') ? 1 : strlen(f);
        if (len + fl > sizeof buf) break;
        memcpy(buf + len, f, fl);
        len += fl;
      }
    }
    {
      muro__slice s = muro__slice_of(buf, len);
      h2_OpenAct got = h2_classifyPreface(s);
      h2_OpenAct ref = ref_classify_preface(buf, len);
      CHECK(got == ref, "random classify %u len=%zu: got %d want %d", i, len, (int)got, (int)ref);
      CHECK(h2_isHttp1LinePrefix(s) == (uint8_t)ref_is_h1_line_prefix(buf, len), "random h1Line %u", i);
      CHECK(h2_hasKnownMethodWs(s) == (uint8_t)ref_has_known_method_ws(buf, len), "random knownMethod %u", i);
    }
  }
}

/* ---- 2. frame header codec ------------------------------------------ */

static void enc9(uint8_t out[9], uint64_t len, uint64_t ty, uint64_t fl, uint64_t sid) {
  int i;
  for (i = 0; i < 9; i++) out[i] = h2_encOctet(len, ty, fl, sid, (uint64_t)i);
}

static void check_parse(const uint8_t *b, size_t n, uint64_t len, uint64_t ty, uint64_t fl, uint64_t sid, uint64_t rbit,
                        const char *what) {
  h2_Hdr h = h2_parseHeader(muro__slice_of(b, n));
  CHECK(h.muro__as.hdr.muro__f_0 == 1, "%s: ok", what);
  CHECK(h.muro__as.hdr.muro__f_1 == len, "%s: len %llu vs %llu", what, (unsigned long long)h.muro__as.hdr.muro__f_1, (unsigned long long)len);
  CHECK(h.muro__as.hdr.muro__f_2 == ty, "%s: type", what);
  CHECK(h.muro__as.hdr.muro__f_3 == fl, "%s: flags", what);
  CHECK(h.muro__as.hdr.muro__f_4 == sid, "%s: sid %llu vs %llu", what, (unsigned long long)h.muro__as.hdr.muro__f_4, (unsigned long long)sid);
  CHECK(h.muro__as.hdr.muro__f_5 == rbit, "%s: R bit", what);
}

static void test_header(void) {
  static const uint64_t lens[] = { 0, 1, 255, 256, 16383, 16384, 16385, 65535, 65536, 16777214, 16777215 };
  static const uint64_t sids[] = { 0, 1, 2, 255, 256, 65535, 65536, 16777215, 16777216, 2147483646, 2147483647 };
  uint8_t b[9], big[9 + 5];
  unsigned i, j, k;
  /* A short slice has no header. */
  for (i = 0; i < 9; i++) {
    h2_Hdr h;
    memset(b, 0xff, sizeof b);
    h = h2_parseHeader(muro__slice_of(b, i));
    CHECK(h.muro__as.hdr.muro__f_0 == 0, "%u octets: no header", i);
  }
  /* Octets are big-endian and the R bit stays out of the stream id. */
  {
    static const uint8_t v[9] = { 0x01, 0x02, 0x03, 0x08, 0x05, 0x01, 0x02, 0x03, 0x04 };
    check_parse(v, 9, 0x010203, 8, 5, 0x01020304, 0, "big-endian");
  }
  {
    static const uint8_t v[9] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    check_parse(v, 9, 16777215, 255, 255, 0x7fffffff, 1, "all ones");
  }
  {
    static const uint8_t v[9] = { 0, 0x40, 0, 0, 0, 0x80, 0, 0, 0 };
    check_parse(v, 9, 16384, 0, 0, 0, 1, "R bit alone");
  }
  /* The tail after the header is not read. */
  memset(big, 0xee, sizeof big);
  big[0] = 0; big[1] = 0; big[2] = 5; big[3] = 0; big[4] = 1; big[5] = 0; big[6] = 0; big[7] = 0; big[8] = 1;
  check_parse(big, sizeof big, 5, 0, 1, 1, 0, "header with a payload after it");
  /* Boundaries: every length against every stream id, a type, flags. */
  for (i = 0; i < sizeof lens / sizeof *lens; i++)
    for (j = 0; j < sizeof sids / sizeof *sids; j++)
      for (k = 0; k < 3; k++) {
        uint64_t ty = k == 0 ? 0 : k == 1 ? 9 : 255, fl = k == 0 ? 0 : k == 1 ? 4 : 255;
        enc9(b, lens[i], ty, fl, sids[j]);
        check_parse(b, 9, lens[i], ty, fl, sids[j], 0, "boundary round trip");
        CHECK((b[5] & 0x80) == 0, "encoder clears the R bit");
        CHECK(h2_roundTrip(lens[i], ty, fl, sids[j]) == 1, "roundTrip boundary");
      }
  /* Wide inputs are cut to the field widths: 24, 8, 8, 31 bits. */
  enc9(b, 0x1000000, 0x100, 0x1ff, 0x80000001);
  check_parse(b, 9, 0, 0, 0xff, 1, 0, "width masks");
  enc9(b, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX);
  check_parse(b, 9, 16777215, 255, 255, 0x7fffffff, 0, "all-ones inputs");
  CHECK(h2_encOctet(1, 1, 1, 1, 9) == 0 && h2_encOctet(1, 1, 1, 1, 1000) == 0, "octet past the header is 0");
  /* A random sweep, three ways: decode what encode wrote; encode what
     decode read; the R bit of any input octet is dropped from the id. */
  for (i = 0; i < 200000; i++) {
    uint64_t len = rnd(), ty = rnd(), fl = rnd(), sid = rnd();
    uint8_t c[9];
    enc9(b, len, ty, fl, sid);
    check_parse(b, 9, len & 0xffffff, ty & 0xff, fl & 0xff, sid & 0x7fffffff, 0, "random round trip");
    CHECK(h2_roundTrip(len, ty, fl, sid) == 1, "roundTrip random");
    for (j = 0; j < 9; j++) c[j] = (uint8_t)rnd();
    {
      h2_Hdr h = h2_parseHeader(muro__slice_of(c, 9));
      uint64_t pl = h.muro__as.hdr.muro__f_1, pt = h.muro__as.hdr.muro__f_2, pf = h.muro__as.hdr.muro__f_3, ps = h.muro__as.hdr.muro__f_4;
      uint8_t d[9];
      CHECK(pl == rd24(c) && pt == c[3] && pf == c[4] && ps == SID31(c + 5) && h.muro__as.hdr.muro__f_5 == (uint64_t)(c[5] >> 7), "random parse");
      enc9(d, pl, pt, pf, ps);
      c[5] &= 0x7f;
      CHECK(memcmp(c, d, 9) == 0, "encode of a parse is the input without the R bit");
    }
  }
}

static void test_limits_and_codes(void) {
  uint64_t v;
  CHECK(h2_defaultMaxFrame() == 16384 && h2_maxFrameCeil() == 16777215, "frame size bounds");
  CHECK(h2_maxWindow() == 2147483647 && h2_sidMask() == 2147483647, "31-bit constants");
  for (v = 0; v < 40000; v++) CHECK(h2_maxFrameOk(v) == (v >= 16384), "maxFrameOk %llu", (unsigned long long)v);
  for (v = 16777210; v < 16777230; v++) CHECK(h2_maxFrameOk(v) == (v <= 16777215), "maxFrameOk %llu", (unsigned long long)v);
  CHECK(h2_maxFrameOk(UINT64_MAX) == 0, "maxFrameOk max word");
  /* Frame type codes (§6) and error codes (§7) are the enum values. */
  CHECK(h2_frameTypeOf(0) == h2_muro__tag_FrameType_ftData && h2_frameTypeOf(1) == h2_muro__tag_FrameType_ftHeaders &&
        h2_frameTypeOf(2) == h2_muro__tag_FrameType_ftPriority && h2_frameTypeOf(3) == h2_muro__tag_FrameType_ftRstStream &&
        h2_frameTypeOf(4) == h2_muro__tag_FrameType_ftSettings && h2_frameTypeOf(5) == h2_muro__tag_FrameType_ftPushPromise &&
        h2_frameTypeOf(6) == h2_muro__tag_FrameType_ftPing && h2_frameTypeOf(7) == h2_muro__tag_FrameType_ftGoaway &&
        h2_frameTypeOf(8) == h2_muro__tag_FrameType_ftWindowUpdate && h2_frameTypeOf(9) == h2_muro__tag_FrameType_ftContinuation,
        "frame type codes");
  for (v = 10; v < 300; v++) CHECK(h2_frameTypeOf(v) == h2_muro__tag_FrameType_ftUnknown, "type %llu is unknown", (unsigned long long)v);
  CHECK(h2_frameTypeOf(UINT64_MAX) == h2_muro__tag_FrameType_ftUnknown, "type max word");
  CHECK(h2_muro__tag_ErrCode_noError == E_NONE && h2_muro__tag_ErrCode_protocolError == E_PROTO &&
        h2_muro__tag_ErrCode_internalError == E_INTERNAL && h2_muro__tag_ErrCode_flowControlError == E_FLOW &&
        h2_muro__tag_ErrCode_settingsTimeout == E_SETTINGS_TIMEOUT && h2_muro__tag_ErrCode_streamClosed == E_STREAM_CLOSED &&
        h2_muro__tag_ErrCode_frameSizzeError == E_FRAME_SIZE && h2_muro__tag_ErrCode_refusedStream == E_REFUSED &&
        h2_muro__tag_ErrCode_cancel == E_CANCEL && h2_muro__tag_ErrCode_compressionError == E_COMPRESSION &&
        h2_muro__tag_ErrCode_connectError == E_CONNECT && h2_muro__tag_ErrCode_enhanceYourCalm == E_CALM &&
        h2_muro__tag_ErrCode_inadequateSecurity == E_SECURITY && h2_muro__tag_ErrCode_http11Required == E_HTTP11,
        "error code enum values are the wire codes");
  for (v = 0; v <= 13; v++) CHECK((uint64_t)h2_errOfWord(v) == v, "errOfWord %llu", (unsigned long long)v);
  CHECK(h2_errOfWord(14) == h2_muro__tag_ErrCode_internalError && h2_errOfWord(1000) == h2_muro__tag_ErrCode_internalError,
        "a code past 13 is INTERNAL_ERROR");
  CHECK(h2_muro__tag_Class_clsOk == C_OK && h2_muro__tag_Class_clsIgnore == C_IGNORE && h2_muro__tag_Class_clsMore == C_MORE &&
        h2_muro__tag_Class_clsStream == C_STREAM && h2_muro__tag_Class_clsConn == C_CONN, "class tags");
}

/* ---- 3. frame rules by hand ----------------------------------------- */

static void test_rules_by_hand(void) {
  Buf f;
  unsigned i;
  /* framing */
  start(&f, T_SETTINGS, 0, 0); f.n = 8; expect_frame(&f, SRV, 0, C_MORE, E_NONE, "short header");
  f.n = 0; expect_frame(&f, SRV, 0, C_MORE, E_NONE, "empty input");
  start(&f, T_PING, 0, 0); put_zero(&f, 4); f.b[2] = 8; expect_frame(&f, SRV, 0, C_MORE, E_NONE, "payload pending");
  start(&f, T_DATA, 0, 1); put_zero(&f, 16384); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "DATA at the limit");
  start(&f, T_DATA, 0, 1); put_zero(&f, 16385); fix_len(&f); expect_frame(&f, SRV, 0, C_STREAM, E_FRAME_SIZE, "DATA over the limit");
  put_header(&f, 16385, T_DATA, 0, 1, 0); expect_frame(&f, SRV, 0, C_STREAM, E_FRAME_SIZE, "oversize DATA is refused from its header");
  put_header(&f, 16385, T_HEADERS, 4, 1, 0); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "oversize HEADERS");
  put_header(&f, 16385, T_PUSH, 4, 1, 0); expect_frame(&f, CLI, 0, C_CONN, E_FRAME_SIZE, "oversize PUSH_PROMISE");
  put_header(&f, 16385, T_SETTINGS, 0, 0, 0); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "oversize SETTINGS");
  put_header(&f, 16385, T_PING, 0, 0, 0); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "oversize on stream 0");
  put_header(&f, 16385, T_CONT, 0, 1, 0); expect_frame(&f, SRV, 1, C_CONN, E_FRAME_SIZE, "oversize CONTINUATION");
  put_header(&f, 100, T_DATA, 0, 1, 0);
  CHECK(run_frame(f.b, f.n, 99, SRV, 0).cls == C_STREAM, "limit below the length");
  CHECK(run_frame(f.b, f.n, 100, SRV, 0).cls == C_MORE, "limit equal to the length");
  put_header(&f, 16777215, T_DATA, 0, 1, 0);
  CHECK(run_frame(f.b, f.n, 16777215, SRV, 0).cls == C_MORE, "24-bit maximum length, raised limit");
  CHECK(run_frame(f.b, f.n, 16777214, SRV, 0).cls == C_STREAM, "24-bit maximum length, limit one below");
  /* The reserved bit is ignored: not part of the stream, and not an error. */
  put_header(&f, 0, T_SETTINGS, 0, 0, 1); expect_frame(&f, SRV, 0, C_OK, E_NONE, "R bit on SETTINGS");
  put_header(&f, 0, T_DATA, 0, 0, 1); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "R bit does not make stream 0 a stream");
  put_header(&f, 0, T_DATA, 0, 1, 1); expect_frame(&f, SRV, 0, C_OK, E_NONE, "R bit with stream 1");
  /* Unknown types are ignored (§4.1), on any stream, whatever the flags. */
  for (i = 10; i < 256; i += 7) {
    start(&f, (uint8_t)i, 0xff, i & 1 ? 0 : 5); put_bytes(&f, "xyz", 3); fix_len(&f);
    expect_frame(&f, SRV, 0, C_IGNORE, E_NONE, "unknown type");
    expect_frame(&f, CLI, 0, C_IGNORE, E_NONE, "unknown type, client");
  }
  /* DATA */
  start(&f, T_DATA, F_ENDSTREAM, 1); put_bytes(&f, "hello", 5); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "DATA");
  start(&f, T_DATA, 0, 1); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "empty DATA");
  start(&f, T_DATA, 0, 0); put_bytes(&f, "x", 1); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "DATA on stream 0");
  start(&f, T_DATA, F_PADDED, 1); put_u8(&f, 3); put_bytes(&f, "ab", 2); put_zero(&f, 3); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "padded DATA");
  start(&f, T_DATA, F_PADDED, 1); put_u8(&f, 4); put_zero(&f, 4); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "padding fills the payload");
  start(&f, T_DATA, F_PADDED, 1); put_u8(&f, 5); put_zero(&f, 4); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "pad length equals the payload length");
  start(&f, T_DATA, F_PADDED, 1); put_u8(&f, 255); put_zero(&f, 4); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "pad length 255");
  start(&f, T_DATA, F_PADDED, 1); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "PADDED with no Pad Length octet");
  start(&f, T_DATA, F_PADDED, 1); put_u8(&f, 0); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "Pad Length 0, nothing else");
  /* HEADERS */
  start(&f, T_HEADERS, F_ENDHEADERS | F_ENDSTREAM, 1); put_u8(&f, 0x82); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "HEADERS");
  start(&f, T_HEADERS, F_ENDHEADERS, 0); put_u8(&f, 0x82); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "HEADERS on stream 0");
  start(&f, T_HEADERS, F_PADDED | F_ENDHEADERS, 3); put_u8(&f, 2); put_u8(&f, 0x82); put_zero(&f, 2); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "padded HEADERS");
  start(&f, T_HEADERS, F_PADDED | F_ENDHEADERS, 3); put_u8(&f, 3); put_zero(&f, 3); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "padding fills the field block");
  start(&f, T_HEADERS, F_PADDED | F_ENDHEADERS, 3); put_u8(&f, 4); put_u8(&f, 0x82); put_zero(&f, 2); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "HEADERS padding too long");
  start(&f, T_HEADERS, F_PRIORITY | F_ENDHEADERS, 3); put_u32(&f, 1); put_u8(&f, 16); put_u8(&f, 0x82); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "HEADERS with priority");
  start(&f, T_HEADERS, F_PRIORITY | F_ENDHEADERS, 3); put_u32(&f, 1); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "priority fields cut short");
  start(&f, T_HEADERS, F_PRIORITY | F_ENDHEADERS, 3); put_u32(&f, 3); put_u8(&f, 16); put_u8(&f, 0x82); fix_len(&f);
  expect_frame(&f, SRV, 0, C_STREAM, E_PROTO, "stream depends on itself");
  start(&f, T_HEADERS, F_PRIORITY | F_ENDHEADERS, 3); put_u32(&f, 0x80000003u); put_u8(&f, 16); put_u8(&f, 0x82); fix_len(&f);
  expect_frame(&f, SRV, 0, C_STREAM, E_PROTO, "exclusive self-dependency");
  start(&f, T_HEADERS, F_PRIORITY | F_PADDED | F_ENDHEADERS, 5); put_u8(&f, 1); put_u32(&f, 3); put_u8(&f, 16); put_u8(&f, 0x82); put_zero(&f, 1); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "padded HEADERS with priority");
  start(&f, T_HEADERS, F_PRIORITY | F_PADDED | F_ENDHEADERS, 5); put_u8(&f, 1); put_u32(&f, 5); put_u8(&f, 16); put_u8(&f, 0x82); put_zero(&f, 1); fix_len(&f);
  expect_frame(&f, SRV, 0, C_STREAM, E_PROTO, "padded, self-dependent");
  start(&f, T_HEADERS, F_PRIORITY | F_PADDED | F_ENDHEADERS, 5); put_u8(&f, 3); put_u32(&f, 3); put_u8(&f, 16); put_u8(&f, 0x82); put_zero(&f, 1); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "padded priority HEADERS, padding too long");
  start(&f, T_HEADERS, F_PRIORITY | F_PADDED | F_ENDHEADERS, 5); put_u8(&f, 0); put_u32(&f, 3); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "padded priority fields cut short");
  /* PRIORITY */
  start(&f, T_PRIORITY, 0, 3); put_u32(&f, 1); put_u8(&f, 10); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "PRIORITY");
  start(&f, T_PRIORITY, 0, 0); put_u32(&f, 1); put_u8(&f, 10); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "PRIORITY on stream 0");
  start(&f, T_PRIORITY, 0, 3); put_u32(&f, 1); fix_len(&f); expect_frame(&f, SRV, 0, C_STREAM, E_FRAME_SIZE, "PRIORITY too short");
  start(&f, T_PRIORITY, 0, 3); put_u32(&f, 1); put_zero(&f, 2); fix_len(&f); expect_frame(&f, SRV, 0, C_STREAM, E_FRAME_SIZE, "PRIORITY too long");
  start(&f, T_PRIORITY, 0, 3); put_u32(&f, 3); put_u8(&f, 10); fix_len(&f); expect_frame(&f, SRV, 0, C_STREAM, E_PROTO, "PRIORITY self-dependency");
  start(&f, T_PRIORITY, 0, 3); put_u32(&f, 0x80000003u); put_u8(&f, 10); fix_len(&f); expect_frame(&f, SRV, 0, C_STREAM, E_PROTO, "PRIORITY exclusive self-dependency");
  /* RST_STREAM */
  start(&f, T_RST, 0, 1); put_u32(&f, 8); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "RST_STREAM");
  start(&f, T_RST, 0, 0); put_u32(&f, 8); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "RST_STREAM on stream 0");
  start(&f, T_RST, 0, 1); put_zero(&f, 3); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "RST_STREAM too short");
  start(&f, T_RST, 0, 1); put_zero(&f, 5); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "RST_STREAM too long");
  /* PING, GOAWAY, WINDOW_UPDATE */
  start(&f, T_PING, 0, 0); put_bytes(&f, "12345678", 8); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "PING");
  f.b[4] = F_ACK; expect_frame(&f, SRV, 0, C_OK, E_NONE, "PING ack");
  f.b[8] = 1; expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "PING on a stream");
  start(&f, T_PING, 0, 0); put_zero(&f, 7); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "PING too short");
  start(&f, T_PING, 0, 0); put_zero(&f, 9); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "PING too long");
  start(&f, T_GOAWAY, 0, 0); put_u32(&f, 3); put_u32(&f, 0); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "GOAWAY");
  put_bytes(&f, "bye", 3); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "GOAWAY with debug data");
  start(&f, T_GOAWAY, 0, 1); put_zero(&f, 8); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "GOAWAY on a stream");
  start(&f, T_GOAWAY, 0, 0); put_zero(&f, 7); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "GOAWAY too short");
  start(&f, T_WINDOW, 0, 0); put_u32(&f, 1); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "WINDOW_UPDATE on the connection");
  start(&f, T_WINDOW, 0, 1); put_u32(&f, 0x7fffffffu); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "WINDOW_UPDATE maximum increment");
  start(&f, T_WINDOW, 0, 0); put_u32(&f, 0); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "zero increment on the connection");
  start(&f, T_WINDOW, 0, 1); put_u32(&f, 0); fix_len(&f); expect_frame(&f, SRV, 0, C_STREAM, E_PROTO, "zero increment on a stream");
  start(&f, T_WINDOW, 0, 1); put_u32(&f, 0x80000000u); fix_len(&f); expect_frame(&f, SRV, 0, C_STREAM, E_PROTO, "reserved bit is not an increment");
  start(&f, T_WINDOW, 0, 1); put_zero(&f, 3); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "WINDOW_UPDATE too short");
  start(&f, T_WINDOW, 0, 0); put_u32(&f, 1); put_u8(&f, 0); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "WINDOW_UPDATE too long");
  /* PUSH_PROMISE (§8.4: only a server sends it) */
  start(&f, T_PUSH, F_ENDHEADERS, 1); put_u32(&f, 2); put_u8(&f, 0x82); fix_len(&f);
  expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "a server refuses PUSH_PROMISE");
  expect_frame(&f, CLI, 0, C_OK, E_NONE, "a client takes PUSH_PROMISE");
  start(&f, T_PUSH, F_ENDHEADERS, 0); put_u32(&f, 2); put_u8(&f, 0x82); fix_len(&f); expect_frame(&f, CLI, 0, C_CONN, E_PROTO, "PUSH_PROMISE on stream 0");
  start(&f, T_PUSH, F_ENDHEADERS, 1); put_zero(&f, 3); fix_len(&f); expect_frame(&f, CLI, 0, C_CONN, E_FRAME_SIZE, "PUSH_PROMISE too short");
  start(&f, T_PUSH, F_ENDHEADERS, 1); put_u32(&f, 0); fix_len(&f); expect_frame(&f, CLI, 0, C_CONN, E_PROTO, "promised stream 0");
  start(&f, T_PUSH, F_ENDHEADERS | F_PADDED, 1); put_u8(&f, 1); put_u32(&f, 2); put_u8(&f, 0x82); put_zero(&f, 1); fix_len(&f);
  expect_frame(&f, CLI, 0, C_OK, E_NONE, "padded PUSH_PROMISE");
  start(&f, T_PUSH, F_ENDHEADERS | F_PADDED, 1); put_u8(&f, 3); put_u32(&f, 2); put_u8(&f, 0x82); put_zero(&f, 1); fix_len(&f);
  expect_frame(&f, CLI, 0, C_CONN, E_PROTO, "PUSH_PROMISE padding too long");
}

/* ---- 4. SETTINGS ---------------------------------------------------- */

static void settings_one(unsigned id, uint32_t val, int role, int cls, int code, const char *what) {
  Buf f;
  start(&f, T_SETTINGS, 0, 0);
  put_u8(&f, (uint8_t)(id >> 8)); put_u8(&f, (uint8_t)id); put_u32(&f, val);
  fix_len(&f);
  expect_frame(&f, role, 0, cls, code, what);
}

static void test_settings(void) {
  Buf f;
  unsigned id, i;
  uint32_t v;
  /* shape */
  start(&f, T_SETTINGS, 0, 0); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "empty SETTINGS");
  start(&f, T_SETTINGS, F_ACK, 0); fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "SETTINGS ack");
  start(&f, T_SETTINGS, F_ACK, 0); put_zero(&f, 6); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FRAME_SIZE, "SETTINGS ack with a body");
  start(&f, T_SETTINGS, 0, 1); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "SETTINGS on a stream");
  start(&f, T_SETTINGS, F_ACK, 3); fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "SETTINGS ack on a stream");
  for (i = 1; i < 30; i++) {
    start(&f, T_SETTINGS, 0, 0); put_zero(&f, i); fix_len(&f);
    expect_frame(&f, SRV, 0, i % 6 ? C_CONN : C_OK, i % 6 ? E_FRAME_SIZE : E_NONE, "SETTINGS length");
  }
  /* parameter bounds, each role */
  for (i = 0; i < 2; i++) {
    int role = i ? CLI : SRV;
    for (id = 0; id <= 8; id++) {
      static const uint32_t vals[] = { 0, 1, 2, 16383, 16384, 16385, 65535, 0x7ffffffe, 0x7fffffff, 0x80000000u, 16777215, 16777216, 0xffffffffu };
      unsigned k;
      for (k = 0; k < sizeof vals / sizeof *vals; k++) {
        Buf g;
        Ver want;
        start(&g, T_SETTINGS, 0, 0);
        put_u8(&g, 0); put_u8(&g, (uint8_t)id); put_u32(&g, vals[k]); fix_len(&g);
        want = ref_frame(g.b, g.n, 16384, role, 0);
        settings_one(id, vals[k], role, want.cls, want.code, "SETTINGS parameter");
      }
    }
  }
  /* the table the RFC gives, spelled out */
  settings_one(2, 0, SRV, C_OK, E_NONE, "ENABLE_PUSH 0");
  settings_one(2, 1, SRV, C_OK, E_NONE, "ENABLE_PUSH 1");
  settings_one(2, 2, SRV, C_CONN, E_PROTO, "ENABLE_PUSH 2");
  settings_one(2, 0, CLI, C_OK, E_NONE, "client, ENABLE_PUSH 0");
  settings_one(2, 1, CLI, C_CONN, E_PROTO, "client, ENABLE_PUSH 1");
  settings_one(4, 0x7fffffff, SRV, C_OK, E_NONE, "INITIAL_WINDOW_SIZE 2^31-1");
  settings_one(4, 0x80000000u, SRV, C_CONN, E_FLOW, "INITIAL_WINDOW_SIZE 2^31");
  settings_one(5, 16383, SRV, C_CONN, E_PROTO, "MAX_FRAME_SIZE 16383");
  settings_one(5, 16384, SRV, C_OK, E_NONE, "MAX_FRAME_SIZE 16384");
  settings_one(5, 16777215, SRV, C_OK, E_NONE, "MAX_FRAME_SIZE 2^24-1");
  settings_one(5, 16777216, SRV, C_CONN, E_PROTO, "MAX_FRAME_SIZE 2^24");
  settings_one(1, 0xffffffffu, SRV, C_OK, E_NONE, "HEADER_TABLE_SIZE is not bounded here");
  settings_one(3, 0xffffffffu, SRV, C_OK, E_NONE, "MAX_CONCURRENT_STREAMS is not bounded here");
  settings_one(6, 0xffffffffu, SRV, C_OK, E_NONE, "MAX_HEADER_LIST_SIZE is not bounded here");
  settings_one(0x99, 0xffffffffu, SRV, C_OK, E_NONE, "an unknown setting is ignored");
  settings_one(0x0202, 7, SRV, C_OK, E_NONE, "the id is 16 bits: 0x0202 is not ENABLE_PUSH");
  settings_one(0x0105, 1, SRV, C_OK, E_NONE, "the id is 16 bits: 0x0105 is not MAX_FRAME_SIZE");
  /* several entries: the first bad one names the code, wherever it is */
  start(&f, T_SETTINGS, 0, 0);
  for (id = 0; id < 5; id++) { put_u8(&f, 0); put_u8(&f, 3); put_u32(&f, id); }
  put_u8(&f, 0); put_u8(&f, 4); put_u32(&f, 0x80000000u);
  put_u8(&f, 0); put_u8(&f, 2); put_u32(&f, 9);
  fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_FLOW, "first bad parameter wins");
  start(&f, T_SETTINGS, 0, 0);
  put_u8(&f, 0); put_u8(&f, 2); put_u32(&f, 9);
  put_u8(&f, 0); put_u8(&f, 4); put_u32(&f, 0x80000000u);
  fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "the other order");
  start(&f, T_SETTINGS, 0, 0);
  for (id = 0; id < 40; id++) { put_u8(&f, 0); put_u8(&f, 1); put_u32(&f, id * 1000u); }
  put_u8(&f, 0); put_u8(&f, 5); put_u32(&f, 100);
  fix_len(&f); expect_frame(&f, SRV, 0, C_CONN, E_PROTO, "a bad parameter after many good ones");
  /* a value that is bad as bytes can never come from entry misalignment */
  start(&f, T_SETTINGS, 0, 0);
  put_u8(&f, 0); put_u8(&f, 3); put_u32(&f, 0x00020000u);
  put_u8(&f, 0); put_u8(&f, 3); put_u32(&f, 0x00000001u);
  fix_len(&f); expect_frame(&f, SRV, 0, C_OK, E_NONE, "entry boundaries do not shift");
  (void)v;
}

/* ---- 5. prefixes ---------------------------------------------------- */

static void test_prefixes(void) {
  Buf f;
  size_t n;
  unsigned ty;
  /* A good frame of each kind is `more` for every prefix and settles to
     its verdict when whole. Octets after the frame are not read. */
  for (ty = 0; ty <= 10; ty++) {
    unsigned role;
    for (role = 0; role < 2; role++) {
      Ver whole;
      start(&f, (uint8_t)ty, 0, ty == T_SETTINGS || ty == T_PING || ty == T_GOAWAY ? 0 : 1);
      switch (ty) {
      case T_DATA: put_bytes(&f, "payload", 7); break;
      case T_HEADERS: put_u8(&f, 0x82); put_u8(&f, 0x84); break;
      case T_PRIORITY: put_u32(&f, 1); put_u8(&f, 7); break;
      case T_RST: put_u32(&f, 8); break;
      case T_SETTINGS: put_u8(&f, 0); put_u8(&f, 3); put_u32(&f, 100); break;
      case T_PUSH: put_u32(&f, 2); put_u8(&f, 0x82); break;
      case T_PING: put_bytes(&f, "12345678", 8); break;
      case T_GOAWAY: put_u32(&f, 3); put_u32(&f, 0); break;
      case T_WINDOW: put_u32(&f, 5); break;
      case T_CONT: put_u8(&f, 0x82); break;
      default: put_bytes(&f, "ext", 3); break;
      }
      fix_len(&f);
      whole = ref_frame(f.b, f.n, 16384, (int)role, ty == T_CONT ? 1 : 0);
      for (n = 0; n < f.n; n++) {
        Ver v = run_frame(f.b, n, 16384, (int)role, ty == T_CONT ? 1 : 0);
        /* Until the payload is complete the answer is `more`, unless the
           header alone settles it (a bad CONTINUATION context). */
        CHECK(v.cls == C_MORE && v.code == E_NONE, "type %u role %u: %zu of %zu octets", ty, role, n, f.n);
      }
      {
        Ver v = run_frame(f.b, f.n, 16384, (int)role, ty == T_CONT ? 1 : 0);
        CHECK(v.cls == whole.cls && v.code == whole.code, "type %u role %u: whole frame", ty, role);
        memset(f.b + f.n, 0xff, 32);
        v = run_frame(f.b, f.n + 32, 16384, (int)role, ty == T_CONT ? 1 : 0);
        CHECK(v.cls == whole.cls && v.code == whole.code, "type %u role %u: octets after the frame", ty, role);
      }
    }
  }
  /* A length field that cannot be met is settled from the header. */
  put_header(&f, 20000, T_DATA, 0, 1, 0);
  for (n = 9; n <= 9; n++) CHECK(run_frame(f.b, n, 16384, SRV, 0).cls == C_STREAM, "oversize DATA with only its header");
  /* A bad frame is refused as soon as its payload is whole, not before. */
  start(&f, T_PING, 0, 0); put_zero(&f, 7); fix_len(&f);
  for (n = 0; n < f.n; n++) CHECK(run_frame(f.b, n, 16384, SRV, 0).cls == C_MORE, "short PING prefix");
  CHECK(run_frame(f.b, f.n, 16384, SRV, 0).cls == C_CONN, "short PING whole");
}

/* ---- 6. CONTINUATION ------------------------------------------------ */

static void test_continuation(void) {
  Buf f;
  unsigned ty;
  uint64_t expect;
  /* HEADERS without END_HEADERS opens a block on stream 3. */
  start(&f, T_HEADERS, F_ENDSTREAM, 3); put_u8(&f, 0x82); fix_len(&f);
  expect_frame(&f, SRV, 0, C_OK, E_NONE, "HEADERS, block open");
  expect = h2_nextExpect(T_HEADERS, F_ENDSTREAM, 3, 0);
  CHECK(expect == 3, "block opens on stream 3");
  start(&f, T_CONT, 0, 3); put_u8(&f, 0x84); fix_len(&f);
  expect_frame(&f, SRV, expect, C_OK, E_NONE, "CONTINUATION, block stays open");
  expect = h2_nextExpect(T_CONT, 0, 3, expect);
  CHECK(expect == 3, "block still open");
  start(&f, T_CONT, F_ENDHEADERS, 3); put_u8(&f, 0x86); fix_len(&f);
  expect_frame(&f, SRV, expect, C_OK, E_NONE, "last CONTINUATION");
  expect = h2_nextExpect(T_CONT, F_ENDHEADERS, 3, expect);
  CHECK(expect == 0, "block closed");
  expect_frame(&f, SRV, expect, C_CONN, E_PROTO, "CONTINUATION after END_HEADERS");
  /* Nothing but that stream's CONTINUATION is allowed while it is open. */
  for (ty = 0; ty < 256; ty++) {
    unsigned sid;
    if (ty > 12 && ty != 255 && ty != 100) continue;
    for (sid = 0; sid < 6; sid++) {
      int ok = ty == T_CONT && sid == 3;
      Ver v;
      start(&f, (uint8_t)ty, 0, sid);
      put_zero(&f, ty == T_PING || ty == T_GOAWAY ? 8 : 4);
      fix_len(&f);
      v = run_frame(f.b, f.n, 16384, CLI, 3);
      if (ok) CHECK(v.cls == C_OK, "type 9 on the open stream");
      else CHECK(v.cls == C_CONN && v.code == E_PROTO, "type %u stream %u inside a field block: class %d", ty, sid, v.cls);
    }
  }
  /* The same check comes before the size rule and the payload wait. */
  put_header(&f, 20000, T_DATA, 0, 1, 0);
  CHECK(run_frame(f.b, 9, 16384, SRV, 1).cls == C_CONN && run_frame(f.b, 9, 16384, SRV, 1).code == E_PROTO,
        "DATA inside a field block is PROTOCOL_ERROR, not a size error");
  put_header(&f, 2, T_CONT, 0, 7, 0);
  CHECK(run_frame(f.b, 9, 16384, SRV, 1).cls == C_CONN, "other stream's CONTINUATION, payload not yet here");
  /* PUSH_PROMISE opens a block too. */
  CHECK(h2_nextExpect(T_PUSH, 0, 1, 0) == 1, "PUSH_PROMISE without END_HEADERS opens a block");
  CHECK(h2_nextExpect(T_PUSH, F_ENDHEADERS, 1, 0) == 0, "PUSH_PROMISE with END_HEADERS does not");
  CHECK(h2_nextExpect(T_DATA, 0, 1, 0) == 0 && h2_nextExpect(T_PING, 0, 0, 0) == 0, "other frames leave it closed");
  CHECK(h2_nextExpect(T_HEADERS, F_ENDHEADERS | F_ENDSTREAM, 9, 0) == 0, "HEADERS with END_HEADERS");
  CHECK(h2_nextExpect(T_HEADERS, 0xfb, 9, 0) == 9, "every flag but END_HEADERS");
  CHECK(h2_nextExpect(T_HEADERS, 0x04, 9, 0) == 0, "END_HEADERS among other flags");
}

/* ---- 6b. connection phase (§3.4, §6.5) ------------------------------ */

static void test_phase(void) {
  Buf f;
  unsigned ty, fl, role;
  h2_ConnPhase p;
  /* Exhaustive check over every (type, flags) octet pair for
     firstFrameOk, phaseOk, and nextPhase. */
  CHECK(h2_muro__tag_ConnPhase_cpNeedSettings == 0 && h2_muro__tag_ConnPhase_cpReady == 1, "phase tags");
  CHECK(h2_phaseRank(h2_muro__tag_ConnPhase_cpNeedSettings) == 0 &&
        h2_phaseRank(h2_muro__tag_ConnPhase_cpReady) == 1, "phaseRank");
  for (ty = 0; ty < 256; ty++) {
    for (fl = 0; fl < 256; fl++) {
      int ok = ref_first_frame_ok(ty, fl);
      CHECK(h2_firstFrameOk(ty, fl) == (uint8_t)ok, "firstFrameOk(%u, 0x%02x)", ty, fl);
      CHECK(h2_phaseOk(h2_muro__tag_ConnPhase_cpNeedSettings, ty, fl) == (uint8_t)ok,
            "phaseOk(need, %u, 0x%02x)", ty, fl);
      CHECK(h2_phaseOk(h2_muro__tag_ConnPhase_cpReady, ty, fl) == 1,
            "phaseOk(ready, %u, 0x%02x)", ty, fl);
      CHECK(h2_nextPhase(h2_muro__tag_ConnPhase_cpNeedSettings, ty, fl) == phase_of(ok),
            "nextPhase(need, %u, 0x%02x)", ty, fl);
      CHECK(h2_nextPhase(h2_muro__tag_ConnPhase_cpReady, ty, fl) == h2_muro__tag_ConnPhase_cpReady,
            "nextPhase(ready, %u, 0x%02x)", ty, fl);
    }
  }
  /* Fewer than 9 octets stays clsMore even in cpNeedSettings. */
  for (ty = 0; ty < 9; ty++) {
    uint8_t junk[9] = { 0, 0, 1, T_DATA, 0, 0, 0, 0, 1 };
    Ver v = run_frame_phase(junk, ty, 16384, SRV, 0, 0);
    CHECK(v.cls == C_MORE && v.code == E_NONE, "cpNeedSettings with %u octets", ty);
  }
  /* Every frame type except non-ACK SETTINGS is refused as a connection
     PROTOCOL_ERROR in cpNeedSettings for both roles, before maxFrame
     and before the payload arrives. */
  for (role = 0; role < 2; role++) {
    for (ty = 0; ty < 256; ty++) {
      Ver v;
      if (ty > 12 && ty != 100 && ty != 255) continue;
      if (ty == T_SETTINGS) {
        /* ACK set: refused immediately even with non-zero length and missing payload. */
        put_header(&f, 6, T_SETTINGS, F_ACK, 0, 0);
        v = run_frame_phase(f.b, 9, 16384, (int)role, 0, 0);
        CHECK(v.cls == C_CONN && v.code == E_PROTO, "SETTINGS ACK first role %u", role);
        /* Undefined flag bits with ACK clear: accepted when valid. */
        start(&f, T_SETTINGS, 0xfe, 0); fix_len(&f);
        v = run_frame_phase(f.b, f.n, 16384, (int)role, 0, 0);
        CHECK(v.cls == C_OK && v.code == E_NONE, "SETTINGS undef flags first role %u", role);
        /* Non-ACK SETTINGS with missing payload stays clsMore. */
        put_header(&f, 6, T_SETTINGS, 0, 0, 0);
        v = run_frame_phase(f.b, 9, 16384, (int)role, 0, 0);
        CHECK(v.cls == C_MORE && v.code == E_NONE, "SETTINGS pending first role %u", role);
        /* Oversized non-ACK SETTINGS is still FRAME_SIZE_ERROR. */
        put_header(&f, 16385, T_SETTINGS, 0, 0, 0);
        v = run_frame_phase(f.b, 9, 16384, (int)role, 0, 0);
        CHECK(v.cls == C_CONN && v.code == E_FRAME_SIZE, "oversized SETTINGS first role %u", role);
        continue;
      }
      /* Header-only (missing payload) and oversized non-SETTINGS frames
         both report PROTOCOL_ERROR immediately. */
      put_header(&f, 20000, (uint8_t)ty, 0, 1, 0);
      v = run_frame_phase(f.b, 9, 16384, (int)role, 0, 0);
      CHECK(v.cls == C_CONN && v.code == E_PROTO, "non-SETTINGS type %u role %u oversized header", ty, role);
      put_header(&f, 4, (uint8_t)ty, 0, 1, 0);
      v = run_frame_phase(f.b, 9, 16384, (int)role, 0, 0);
      CHECK(v.cls == C_CONN && v.code == E_PROTO, "non-SETTINGS type %u role %u partial payload", ty, role);
    }
  }
  /* Full connection start sequence: SETTINGS -> cpReady -> SETTINGS ACK + HEADERS. */
  p = h2_muro__tag_ConnPhase_cpNeedSettings;
  start(&f, T_SETTINGS, 0, 0); fix_len(&f);
  CHECK(run_frame_phase(f.b, f.n, 16384, SRV, 0, p == h2_muro__tag_ConnPhase_cpReady).cls == C_OK,
        "initial SETTINGS accepted");
  p = h2_nextPhase(p, T_SETTINGS, 0);
  CHECK(p == h2_muro__tag_ConnPhase_cpReady, "phase advances to cpReady");
  start(&f, T_SETTINGS, F_ACK, 0); fix_len(&f);
  CHECK(run_frame_phase(f.b, f.n, 16384, SRV, 0, p == h2_muro__tag_ConnPhase_cpReady).cls == C_OK,
        "SETTINGS ACK accepted in cpReady");
  p = h2_nextPhase(p, T_SETTINGS, F_ACK);
  CHECK(p == h2_muro__tag_ConnPhase_cpReady, "phase stays cpReady after ACK");
  start(&f, T_HEADERS, F_ENDHEADERS | F_ENDSTREAM, 1); put_u8(&f, 0x82); fix_len(&f);
  CHECK(run_frame_phase(f.b, f.n, 16384, SRV, 0, p == h2_muro__tag_ConnPhase_cpReady).cls == C_OK,
        "HEADERS accepted in cpReady");
}

/* ---- 7. random sweep against the reference -------------------------- */

static uint32_t pick_sid(unsigned want_zero) {
  unsigned r = rn(100);
  if (want_zero) return 0;
  if (r < 25) return 0;
  if (r < 75) return 1 + rn(5);
  return (uint32_t)rnd() & 0x7fffffffu;
}

static uint8_t pick_byte(void) {
  static const uint8_t pool[] = { 0, 1, 2, 3, 4, 5, 8, 0x7f, 0x80, 0xff };
  return rn(3) ? pool[rn(sizeof pool)] : (uint8_t)rnd();
}

static uint32_t pick_u32(uint32_t sid) {
  static const uint32_t pool[] = { 0, 1, 2, 0x7fffffffu, 0x80000000u, 0x80000001u, 16383, 16384, 16385, 16777215, 16777216, 0xffffffffu };
  switch (rn(4)) {
  case 0: return sid;
  case 1: return sid | 0x80000000u;
  case 2: return pool[rn(sizeof pool / sizeof *pool)];
  default: return (uint32_t)rnd();
  }
}

static void test_random(void) {
  unsigned long it;
  unsigned long seen[5] = { 0, 0, 0, 0, 0 };
  for (it = 0; it < 1500000; it++) {
    Buf f;
    unsigned ty, fl, role, rbit;
    uint32_t sid;
    uint64_t max, expect;
    size_t cut, plen, i;
    Ver want, got;
    uint8_t flags;
    unsigned r = rn(100);
    ty = r < 80 ? rn(10) : r < 92 ? 10 + rn(3) : (unsigned)(rnd() & 0xff);
    flags = (uint8_t)(rn(4) == 0 ? rnd() : (rn(2) ? F_PADDED : 0) | (rn(2) ? F_PRIORITY : 0) | (rn(2) ? F_ACK : 0) | (rn(2) ? F_ENDHEADERS : 0));
    fl = flags;
    sid = pick_sid(ty == T_SETTINGS || ty == T_PING || ty == T_GOAWAY ? rn(5) != 0 : 0);
    role = rn(2);
    rbit = rn(4) == 0;
    put_header(&f, 0, (uint8_t)ty, (uint8_t)fl, sid, (int)rbit);
    switch (ty) {
    case T_PRIORITY: case T_PUSH: case T_HEADERS: case T_DATA: case T_RST: case T_WINDOW: case T_CONT: default: {
      /* a few leading fields, then bytes */
      size_t lead = rn(3) == 0 ? 0 : 1 + rn(8);
      for (i = 0; i < lead; i++) {
        if (i == 0 && (fl & F_PADDED)) put_u8(&f, (uint8_t)(rn(3) ? rn(8) : rnd()));
        else if (i + 4 <= lead && rn(3) == 0) { put_u32(&f, pick_u32(sid)); i += 3; }
        else put_u8(&f, pick_byte());
      }
      if (ty == T_PRIORITY && rn(4)) { f.n = 9; put_u32(&f, pick_u32(sid)); put_u8(&f, pick_byte()); if (rn(6) == 0) put_u8(&f, 0); }
      if (ty == T_RST && rn(3)) { f.n = 9; put_u32(&f, (uint32_t)rn(14)); if (rn(6) == 0) f.n--; }
      if (ty == T_WINDOW && rn(3)) { f.n = 9; put_u32(&f, rn(3) ? pick_u32(sid) : 1); if (rn(6) == 0) f.n--; }
      if ((ty == T_HEADERS || ty == T_PUSH) && rn(2)) {
        size_t off = 0;
        f.n = 9;
        if (fl & F_PADDED) { put_u8(&f, (uint8_t)rn(6)); off++; }
        if (ty == T_PUSH || (fl & F_PRIORITY)) { put_u32(&f, pick_u32(sid)); if (ty == T_HEADERS) put_u8(&f, pick_byte()); }
        for (i = rn(5); i > 0; i--) put_u8(&f, pick_byte());
        (void)off;
      }
      break;
    }
    case T_SETTINGS: {
      unsigned k = rn(4) == 0 ? 0 : 1 + rn(4);
      for (i = 0; i < k; i++) {
        static const unsigned ids[] = { 1, 2, 3, 4, 5, 6, 7, 0x99, 0x0202 };
        unsigned id = ids[rn(sizeof ids / sizeof *ids)];
        put_u8(&f, (uint8_t)(id >> 8)); put_u8(&f, (uint8_t)id); put_u32(&f, pick_u32(0));
      }
      if (rn(8) == 0) put_u8(&f, pick_byte());
      break;
    }
    case T_PING:
      for (i = 0; i < (rn(5) ? 8u : rn(12)); i++) put_u8(&f, pick_byte());
      break;
    case T_GOAWAY:
      put_u32(&f, pick_u32(0)); put_u32(&f, (uint32_t)rn(14));
      for (i = rn(3) == 0 ? rn(6) : 0; i > 0; i--) put_u8(&f, pick_byte());
      if (rn(8) == 0) f.n -= 1 + rn(8);
      break;
    }
    plen = f.n - 9;
    /* Length field: usually the real length, sometimes not. */
    {
      uint32_t lf = (uint32_t)plen;
      unsigned m = rn(20);
      if (m == 0) lf = (uint32_t)(plen + 1 + rn(3));
      else if (m == 1) lf = (uint32_t)(rnd() & 0xffffff);
      else if (m == 2 && plen > 0) lf = (uint32_t)(plen - 1);
      f.b[0] = (uint8_t)(lf >> 16); f.b[1] = (uint8_t)(lf >> 8); f.b[2] = (uint8_t)lf;
    }
    max = rn(6) == 0 ? (uint64_t)(rn(6) ? 16384 : (rn(2) ? 4 : 1 + rn(40))) : 16384;
    if (rn(40) == 0) max = 16777215;
    {
      unsigned e = rn(10);
      expect = e < 6 ? 0 : e < 8 ? sid : 1 + rn(5);
    }
    cut = f.n;
    if (rn(10) == 0) cut = rn((unsigned)f.n + 1);
    want = ref_frame(f.b, cut, max, (int)role, expect);
    got = run_frame(f.b, cut, max, (int)role, expect);
    seen[want.cls]++;
    CHECK(got.cls == want.cls && got.code == want.code,
          "random #%lu ty %u fl 0x%02x sid %u role %u max %llu expect %llu n %zu: got %d/%d want %d/%d",
          it, ty, fl, sid, role, (unsigned long long)max, (unsigned long long)expect, cut, got.cls, got.code, want.cls, want.code);
    {
      int ready = (int)rn(2);
      Ver wantp = ref_frame_phase(f.b, cut, max, (int)role, expect, ready);
      Ver gotp = run_frame_phase(f.b, cut, max, (int)role, expect, ready);
      CHECK(gotp.cls == wantp.cls && gotp.code == wantp.code,
            "random phase #%lu ready %d ty %u fl 0x%02x sid %u role %u max %llu expect %llu n %zu: got %d/%d want %d/%d",
            it, ready, ty, fl, sid, role, (unsigned long long)max, (unsigned long long)expect, cut, gotp.cls, gotp.code, wantp.cls, wantp.code);
      if (gotp.cls == wantp.cls && gotp.code == wantp.code && gotp.cls == C_OK) {
        CHECK(h2_nextPhase(phase_of(ready), ty, fl) == phase_of(ref_next_phase(ready, ty, fl)), "nextPhase random");
      }
    }
    if (got.cls == want.cls && got.code == want.code && got.cls == C_OK) {
      CHECK(h2_nextExpect(ty, fl, sid, expect) == ref_expect(ty, fl, sid, expect), "nextExpect random");
    }
  }
  /* The sweep must reach every verdict class. */
  for (it = 0; it < 5; it++) CHECK(seen[it] > 1000, "class %lu reached %lu times", it, seen[it]);
  printf("  random frames: ok %lu, ignore %lu, more %lu, stream error %lu, connection error %lu\n",
         seen[0], seen[1], seen[2], seen[3], seen[4]);
}

/* ---- 8. stream states ------------------------------------------------ */

#define S_IDLE 0
#define S_RL 1
#define S_RR 2
#define S_OPEN 3
#define S_HCL 4
#define S_HCR 5
#define S_CLOSED 6
#define V_HDR 0
#define V_HDR_END 1
#define V_DATA 2
#define V_DATA_END 3
#define V_RST 4
#define V_PRIO 5
#define V_WIN 6
#define V_PUSH 7
#define X_NONE 0
#define X_STREAM_CLOSED 1
#define X_CONN_PROTO 2
#define X_CONN_STREAM_CLOSED 3
#define X_SEND 4

/* RFC 9113 §5.1 and the frame sections, by state and event. kind is the
   frame, recv says who sent it. */
static void ref_stream(int s, int kind, int recv, int *next, int *fault) {
  int end = kind == V_HDR_END || kind == V_DATA_END;
  int hdr = kind == V_HDR || kind == V_HDR_END;
  int data = kind == V_DATA || kind == V_DATA_END;
  int bad = recv ? X_CONN_PROTO : X_SEND;
  *next = s; *fault = X_NONE;
  if (kind == V_PRIO) return;                     /* any state, either way */
  if (kind == V_PUSH) {                           /* names an idle stream */
    if (s != S_IDLE) { *fault = bad; return; }
    *next = recv ? S_RR : S_RL;
    return;
  }
  switch (s) {
  case S_IDLE:
    if (hdr) { *next = recv ? (end ? S_HCR : S_OPEN) : (end ? S_HCL : S_OPEN); return; }
    *fault = bad; return;
  case S_RL:                                      /* we promised */
    if (recv) {
      if (kind == V_RST) { *next = S_CLOSED; return; }
      if (kind == V_WIN) return;
      *fault = bad; return;
    }
    if (hdr) { *next = end ? S_CLOSED : S_HCR; return; }
    if (kind == V_RST) { *next = S_CLOSED; return; }
    *fault = bad; return;
  case S_RR:                                      /* the peer promised */
    if (recv) {
      if (hdr) { *next = end ? S_CLOSED : S_HCL; return; }
      if (kind == V_RST) { *next = S_CLOSED; return; }
      *fault = bad; return;
    }
    if (kind == V_RST) { *next = S_CLOSED; return; }
    if (kind == V_WIN) return;
    *fault = bad; return;
  case S_OPEN:
    if (kind == V_RST) { *next = S_CLOSED; return; }
    if (kind == V_WIN) return;
    if (end) *next = recv ? S_HCR : S_HCL;
    return;
  case S_HCL:                                     /* we have ended */
    if (kind == V_RST) { *next = S_CLOSED; return; }
    if (kind == V_WIN) return;
    if (!recv) { *fault = bad; return; }
    if (end) *next = S_CLOSED;
    return;
  case S_HCR:                                     /* the peer has ended */
    if (kind == V_RST) { *next = S_CLOSED; return; }
    if (kind == V_WIN) return;
    if (recv && (hdr || data)) { *fault = X_STREAM_CLOSED; return; }
    if (end) *next = S_CLOSED;
    return;
  default:                                        /* closed: only PRIORITY may be sent */
    if (recv) {
      if (kind == V_RST || kind == V_WIN) return;
      if (hdr) { *fault = X_CONN_STREAM_CLOSED; return; }
      if (data) { *fault = X_STREAM_CLOSED; return; }
      *fault = bad; return;
    }
    *fault = bad; return;
  }
}

static int ev_of(int kind, int recv) {
  /* The book's events: recv 0..7, send 8..15, in the order of `kind`. */
  return (recv ? 0 : 8) + kind;
}

static int fault_tag(int x) {
  switch (x) {
  case X_NONE: return h2_muro__tag_Fault_fNone;
  case X_STREAM_CLOSED: return h2_muro__tag_Fault_fStreamClosed;
  case X_CONN_PROTO: return h2_muro__tag_Fault_fConnProtocol;
  case X_CONN_STREAM_CLOSED: return h2_muro__tag_Fault_fConnStreamClosed;
  default: return h2_muro__tag_Fault_fSend;
  }
}

static int state_tag(int s) {
  static const int t[7] = { h2_muro__tag_StreamState_ssIdle, h2_muro__tag_StreamState_ssReservedLocal, h2_muro__tag_StreamState_ssReservedRemote,
                            h2_muro__tag_StreamState_ssOpen, h2_muro__tag_StreamState_ssHalfClosedLocal, h2_muro__tag_StreamState_ssHalfClosedRemote,
                            h2_muro__tag_StreamState_ssClosed };
  return t[s];
}

static int rank_of(int s) {
  static const int r[7] = { 0, 1, 1, 2, 3, 3, 4 };
  return r[s];
}

static void test_stream_table(void) {
  int s, k, recv, entries = 0;
  CHECK(h2_muro__tag_Event_evRecvHeaders == 0 && h2_muro__tag_Event_evRecvPush == 7 && h2_muro__tag_Event_evSendHeaders == 8 &&
        h2_muro__tag_Event_evSendPush == 15 && h2_muro__tag_Event_evRecvRst == 4 && h2_muro__tag_Event_evSendWindow == 14,
        "event numbering");
  for (s = 0; s < 7; s++)
    for (recv = 1; recv >= 0; recv--)
      for (k = 0; k < 8; k++) {
        int nx, fx;
        h2_StreamState got_next;
        h2_Fault got_fault;
        ref_stream(s, k, recv, &nx, &fx);
        got_next = h2_next((h2_StreamState)state_tag(s), (h2_Event)ev_of(k, recv));
        got_fault = h2_fault((h2_StreamState)state_tag(s), (h2_Event)ev_of(k, recv));
        entries++;
        CHECK((int)got_next == state_tag(nx), "next: state %d event %d: got %d want %d", s, ev_of(k, recv), (int)got_next, state_tag(nx));
        CHECK((int)got_fault == fault_tag(fx), "fault: state %d event %d: got %d want %d", s, ev_of(k, recv), (int)got_fault, fault_tag(fx));
        /* Properties over the table. */
        if (fx != X_NONE) CHECK((int)got_next == state_tag(s), "a refused event keeps the state");
        CHECK(rank_of(nx) >= rank_of(s), "states do not go back");
        CHECK(nx != S_IDLE || s == S_IDLE, "nothing returns to idle");
        if (recv) CHECK(fx != X_SEND, "a received frame is not a local send fault");
        else CHECK(fx == X_NONE || fx == X_SEND, "a send is refused only locally");
        if (s == S_CLOSED) CHECK(nx == S_CLOSED, "closed is final");
        if (k == V_RST && s != S_IDLE && fx == X_NONE) CHECK(nx == S_CLOSED, "RST_STREAM closes");
        if (k == V_PRIO) CHECK(fx == X_NONE && nx == s, "PRIORITY changes nothing and is never refused");
      }
  CHECK(entries == 112, "the table is 7 states by 16 events (%d)", entries);
  /* Fault classes and codes. */
  CHECK(h2_faultClass(h2_muro__tag_Fault_fNone) == h2_muro__tag_Class_clsOk && h2_faultCode(h2_muro__tag_Fault_fNone) == h2_muro__tag_ErrCode_noError, "fNone");
  CHECK(h2_faultClass(h2_muro__tag_Fault_fStreamClosed) == h2_muro__tag_Class_clsStream &&
        h2_faultCode(h2_muro__tag_Fault_fStreamClosed) == h2_muro__tag_ErrCode_streamClosed, "fStreamClosed");
  CHECK(h2_faultClass(h2_muro__tag_Fault_fConnProtocol) == h2_muro__tag_Class_clsConn &&
        h2_faultCode(h2_muro__tag_Fault_fConnProtocol) == h2_muro__tag_ErrCode_protocolError, "fConnProtocol");
  CHECK(h2_faultClass(h2_muro__tag_Fault_fConnStreamClosed) == h2_muro__tag_Class_clsConn &&
        h2_faultCode(h2_muro__tag_Fault_fConnStreamClosed) == h2_muro__tag_ErrCode_streamClosed, "fConnStreamClosed");
  CHECK(h2_faultClass(h2_muro__tag_Fault_fSend) == h2_muro__tag_Class_clsIgnore &&
        h2_faultCode(h2_muro__tag_Fault_fSend) == h2_muro__tag_ErrCode_noError, "fSend");
  CHECK(h2_faultClass(h2_muro__tag_Fault_fStreamRefused) == h2_muro__tag_Class_clsStream &&
        h2_faultCode(h2_muro__tag_Fault_fStreamRefused) == h2_muro__tag_ErrCode_refusedStream, "fStreamRefused");
  CHECK(h2_setMaxConcurrent() == 3, "setMaxConcurrent == 3");
}

/* Drive whole exchanges through next and fault. */
static h2_StreamState st;
static int step(h2_Event e, h2_Fault want) {
  h2_Fault f = h2_fault(st, e);
  CHECK(f == want, "event %d: fault %d want %d", (int)e, (int)f, (int)want);
  st = h2_next(st, e);
  return f == h2_muro__tag_Fault_fNone;
}

static void test_stream_scenarios(void) {
#define NONE h2_muro__tag_Fault_fNone
#define EV(x) h2_muro__tag_Event_##x
#define ST(x) h2_muro__tag_StreamState_##x
  /* GET: request HEADERS+END_STREAM, response HEADERS, DATA+END_STREAM. */
  st = ST(ssIdle);
  step(EV(evRecvHeadersEnd), NONE); CHECK(st == ST(ssHalfClosedRemote), "GET request");
  step(EV(evSendHeaders), NONE); step(EV(evSendData), NONE); step(EV(evSendDataEnd), NONE);
  CHECK(st == ST(ssClosed), "GET response ends the stream");
  /* After the peer ended, its DATA and HEADERS are STREAM_CLOSED. */
  st = ST(ssHalfClosedRemote);
  step(EV(evRecvData), h2_muro__tag_Fault_fStreamClosed);
  step(EV(evRecvHeaders), h2_muro__tag_Fault_fStreamClosed);
  step(EV(evRecvWindow), NONE); step(EV(evRecvPriority), NONE);
  CHECK(st == ST(ssHalfClosedRemote), "still half closed");
  /* POST with body and trailers. */
  st = ST(ssIdle);
  step(EV(evRecvHeaders), NONE); step(EV(evRecvData), NONE); step(EV(evRecvData), NONE);
  step(EV(evRecvHeadersEnd), NONE); CHECK(st == ST(ssHalfClosedRemote), "trailers end the request");
  step(EV(evSendHeadersEnd), NONE); CHECK(st == ST(ssClosed), "response without a body");
  /* Peer RST_STREAM in each live state. */
  { static const int live[] = { 1, 2, 3, 4, 5 };
    unsigned i;
    for (i = 0; i < 5; i++) {
      st = (h2_StreamState)state_tag(live[i]);
      step(EV(evRecvRst), NONE); CHECK(st == ST(ssClosed), "RST_STREAM closes state %d", live[i]);
    } }
  /* We reset an open stream; late frames from the peer are tolerated. */
  st = ST(ssIdle); step(EV(evRecvHeaders), NONE); step(EV(evSendRst), NONE);
  step(EV(evRecvData), h2_muro__tag_Fault_fStreamClosed);
  step(EV(evRecvWindow), NONE); step(EV(evRecvRst), NONE); step(EV(evRecvPriority), NONE);
  step(EV(evRecvHeaders), h2_muro__tag_Fault_fConnStreamClosed);
  step(EV(evSendData), h2_muro__tag_Fault_fSend); step(EV(evSendRst), h2_muro__tag_Fault_fSend);
  CHECK(st == ST(ssClosed), "closed stays closed");
  /* Data or reset on an idle stream is a connection error. */
  st = ST(ssIdle);
  step(EV(evRecvData), h2_muro__tag_Fault_fConnProtocol);
  step(EV(evRecvRst), h2_muro__tag_Fault_fConnProtocol);
  step(EV(evRecvWindow), h2_muro__tag_Fault_fConnProtocol);
  step(EV(evRecvPriority), NONE);
  CHECK(st == ST(ssIdle), "idle after refused frames and PRIORITY");
  /* Push, both ends. */
  st = ST(ssIdle); step(EV(evSendPush), NONE); CHECK(st == ST(ssReservedLocal), "reserved (local)");
  step(EV(evRecvData), h2_muro__tag_Fault_fConnProtocol);
  step(EV(evSendHeaders), NONE); CHECK(st == ST(ssHalfClosedRemote), "pushed response begins");
  step(EV(evSendDataEnd), NONE); CHECK(st == ST(ssClosed), "pushed response ends");
  st = ST(ssIdle); step(EV(evRecvPush), NONE); CHECK(st == ST(ssReservedRemote), "reserved (remote)");
  step(EV(evSendHeaders), h2_muro__tag_Fault_fSend);
  step(EV(evRecvPush), h2_muro__tag_Fault_fConnProtocol);
  step(EV(evRecvHeadersEnd), NONE); CHECK(st == ST(ssClosed), "pushed response read");
  st = ST(ssOpen); step(EV(evRecvPush), h2_muro__tag_Fault_fConnProtocol); step(EV(evSendPush), h2_muro__tag_Fault_fSend);
  /* Half closed (local): we may not send, the peer still may. */
  st = ST(ssOpen); step(EV(evSendHeadersEnd), NONE); CHECK(st == ST(ssHalfClosedLocal), "we ended");
  step(EV(evSendData), h2_muro__tag_Fault_fSend); step(EV(evSendHeaders), h2_muro__tag_Fault_fSend);
  step(EV(evSendWindow), NONE); step(EV(evRecvData), NONE); step(EV(evRecvDataEnd), NONE);
  CHECK(st == ST(ssClosed), "peer ends last");
#undef NONE
#undef EV
#undef ST
}

/* ---- 9b. stream identifier parity and role-aware table (§5.1.1, §8.4) -- */

static int ref_sid_kind(uint64_t sid) {
  if (sid == 0) return h2_muro__tag_SidKind_skNil;
  return (sid & 1u) ? h2_muro__tag_SidKind_skOdd : h2_muro__tag_SidKind_skEven;
}

static int ref_peer_sid_ok(int role, int sk) {
  if (sk == h2_muro__tag_SidKind_skNil) return 0;
  return role == SRV ? (sk == h2_muro__tag_SidKind_skOdd)
                     : (sk == h2_muro__tag_SidKind_skEven);
}

static int ref_local_sid_ok(int role, int sk) {
  if (sk == h2_muro__tag_SidKind_skNil) return 0;
  return role == SRV ? (sk == h2_muro__tag_SidKind_skEven)
                     : (sk == h2_muro__tag_SidKind_skOdd);
}

static void ref_stream_sid(int s, int kind, int recv, int role, int sk, int *next, int *fault) {
  int bad = recv ? X_CONN_PROTO : X_SEND;
  if (sk == h2_muro__tag_SidKind_skNil) {
    *next = s;
    *fault = bad;
    return;
  }
  ref_stream(s, kind, recv, next, fault);
  if (s != S_IDLE || *fault != X_NONE) return;
  if (kind == V_HDR || kind == V_HDR_END) {
    int ok = recv ? ref_peer_sid_ok(role, sk) : ref_local_sid_ok(role, sk);
    if (!ok) { *next = s; *fault = bad; }
  } else if (kind == V_PUSH) {
    int ok = recv ? (role == CLI && ref_peer_sid_ok(role, sk))
                  : (role == SRV && ref_local_sid_ok(role, sk));
    if (!ok) { *next = s; *fault = bad; }
  }
}

static int ref_implied_state(int role, uint64_t sid, uint64_t last_peer, uint64_t last_local) {
  int sk = ref_sid_kind(sid);
  if (ref_peer_sid_ok(role, sk))
    return sid > last_peer ? h2_muro__tag_StreamState_ssIdle : h2_muro__tag_StreamState_ssClosed;
  if (ref_local_sid_ok(role, sk))
    return sid > last_local ? h2_muro__tag_StreamState_ssIdle : h2_muro__tag_StreamState_ssClosed;
  return h2_muro__tag_StreamState_ssIdle;
}

static void test_stream_sid(void) {
  static const uint64_t sids[] = {
    0, 1, 2, 3, 4, 5, 6, 100, 101,
    0x7ffffffeu, 0x7fffffffu, 0x80000000u, 0xffffffffu, 0xfffffffffffffffeull, 0xffffffffffffffffull
  };
  static const int kinds[3] = {
    h2_muro__tag_SidKind_skNil,
    h2_muro__tag_SidKind_skOdd,
    h2_muro__tag_SidKind_skEven
  };
  static const uint64_t rep_sid[3] = { 0, 3, 2 };
  static const uint64_t lasts[] = { 0, 1, 2, 3, 4, 5, 0x7ffffffeu, 0x7fffffffu };
  unsigned i, j, l;
  int s, k, recv, role, sk_i, entries = 0;

  /* Parity helpers across small and boundary stream identifiers. */
  for (i = 0; i <= 64; i++) {
    int want_sk = ref_sid_kind(i);
    CHECK((int)h2_sidKind(i) == want_sk, "sidKind(%u)", i);
    CHECK(h2_peerSidOk(h2_muro__tag_Role_roleServer, i) == (uint8_t)ref_peer_sid_ok(SRV, want_sk), "peerSidOk srv %u", i);
    CHECK(h2_peerSidOk(h2_muro__tag_Role_roleClient, i) == (uint8_t)ref_peer_sid_ok(CLI, want_sk), "peerSidOk cli %u", i);
    CHECK(h2_localSidOk(h2_muro__tag_Role_roleServer, i) == (uint8_t)ref_local_sid_ok(SRV, want_sk), "localSidOk srv %u", i);
    CHECK(h2_localSidOk(h2_muro__tag_Role_roleClient, i) == (uint8_t)ref_local_sid_ok(CLI, want_sk), "localSidOk cli %u", i);
  }
  for (i = 0; i < sizeof sids / sizeof sids[0]; i++) {
    uint64_t sid = sids[i];
    int want_sk = ref_sid_kind(sid);
    CHECK((int)h2_sidKind(sid) == want_sk, "sidKind boundary %llu", (unsigned long long)sid);
    CHECK(h2_peerSidOk(h2_muro__tag_Role_roleServer, sid) == (uint8_t)ref_peer_sid_ok(SRV, want_sk), "peerSidOk srv boundary");
    CHECK(h2_peerSidOk(h2_muro__tag_Role_roleClient, sid) == (uint8_t)ref_peer_sid_ok(CLI, want_sk), "peerSidOk cli boundary");
    CHECK(h2_localSidOk(h2_muro__tag_Role_roleServer, sid) == (uint8_t)ref_local_sid_ok(SRV, want_sk), "localSidOk srv boundary");
    CHECK(h2_localSidOk(h2_muro__tag_Role_roleClient, sid) == (uint8_t)ref_local_sid_ok(CLI, want_sk), "localSidOk cli boundary");
  }

  /* Exhaustive 7 states x 16 events x 2 roles x 3 SidKinds = 672 combinations. */
  for (s = 0; s < 7; s++)
    for (recv = 1; recv >= 0; recv--)
      for (k = 0; k < 8; k++)
        for (role = 0; role < 2; role++) {
          h2_Role rtag = role == SRV ? h2_muro__tag_Role_roleServer : h2_muro__tag_Role_roleClient;
          for (sk_i = 0; sk_i < 3; sk_i++) {
            int nx, fx;
            h2_StreamState st_t = (h2_StreamState)state_tag(s);
            h2_Event ev_t = (h2_Event)ev_of(k, recv);
            h2_SidKind sk_t = (h2_SidKind)kinds[sk_i];
            h2_Fault got_fk = h2_faultKind(st_t, ev_t, rtag, sk_t);
            h2_StreamState got_nk = h2_nextKind(st_t, ev_t, rtag, sk_t);
            h2_Fault got_fs = h2_faultSid(st_t, ev_t, rtag, rep_sid[sk_i]);
            h2_StreamState got_ns = h2_nextSid(st_t, ev_t, rtag, rep_sid[sk_i]);
            ref_stream_sid(s, k, recv, role, kinds[sk_i], &nx, &fx);
            entries++;
            CHECK((int)got_fk == fault_tag(fx), "faultKind s=%d ev=%d r=%d sk=%d: got %d want %d",
                  s, ev_of(k, recv), role, sk_i, (int)got_fk, fault_tag(fx));
            CHECK((int)got_nk == state_tag(nx), "nextKind s=%d ev=%d r=%d sk=%d: got %d want %d",
                  s, ev_of(k, recv), role, sk_i, (int)got_nk, state_tag(nx));
            CHECK(got_fs == got_fk && got_ns == got_nk, "faultSid/nextSid match Kind");
            if (fx != X_NONE) CHECK((int)got_nk == state_tag(s), "refused keeps state (kind)");
            CHECK(rank_of(nx) >= rank_of(s), "monotone rank (kind)");
            if (recv) CHECK(fx != X_SEND, "recv never fSend (kind)");
            else CHECK(fx == X_NONE || fx == X_SEND, "send only fNone/fSend (kind)");
            if (s == S_CLOSED) CHECK(nx == S_CLOSED, "closed absorbs (kind)");
            if (sk_i == 0) CHECK(fx != X_NONE && nx == s, "sid 0 always refused");
            if (k == V_PRIO && sk_i != 0) CHECK(fx == X_NONE && nx == s, "PRIORITY ok on nonzero sid");
          }
        }
  CHECK(entries == 672, "672 role+sid table entries (%d)", entries);

  /* impliedState over both roles and boundary combinations. */
  for (role = 0; role < 2; role++) {
    h2_Role rtag = role == SRV ? h2_muro__tag_Role_roleServer : h2_muro__tag_Role_roleClient;
    for (i = 0; i < sizeof sids / sizeof sids[0]; i++)
      for (j = 0; j < sizeof lasts / sizeof lasts[0]; j++)
        for (l = 0; l < sizeof lasts / sizeof lasts[0]; l++) {
          h2_StreamState got = h2_impliedState(rtag, sids[i], lasts[j], lasts[l]);
          int want = ref_implied_state(role, sids[i], lasts[j], lasts[l]);
          CHECK((int)got == want, "impliedState r=%d sid=%llu lp=%llu ll=%llu",
                role, (unsigned long long)sids[i], (unsigned long long)lasts[j], (unsigned long long)lasts[l]);
        }
  }
}

/* ---- 9c. stream concurrency & SETTINGS_MAX_CONCURRENT_STREAMS (§5.1.2) */

static int ref_stream_counts(int s) {
  return s == S_OPEN || s == S_HCL || s == S_HCR;
}

static int ref_opens_concurrent(int s, int kind, int recv) {
  if (kind != V_HDR && kind != V_HDR_END) return 0;
  if (s == S_IDLE) return 1;
  if (s == S_RL && !recv) return 1;
  if (s == S_RR && recv) return 1;
  return 0;
}

static void test_stream_concurrency(void) {
  static const int kinds[3] = {
    h2_muro__tag_SidKind_skNil,
    h2_muro__tag_SidKind_skOdd,
    h2_muro__tag_SidKind_skEven
  };
  static const uint64_t rep_sid[3] = { 0, 3, 2 };
  static const uint64_t pairs[][2] = {
    { 0, 0 }, { 1, 0 }, { 0, 1 }, { 1, 1 }, { 2, 1 },
    { 99, 100 }, { 100, 100 }, { 101, 100 },
    { 255, 256 }, { 256, 256 },
    { 0xfffffffeu, 0xffffffffu }, { 0xffffffffu, 0xffffffffu },
    { 0xfffffffffffffffeull, 0xffffffffffffffffull },
    { 0xffffffffffffffffull, 0xffffffffffffffffull },
    { 0xffffffffffffffffull, 0 }
  };
  unsigned i;
  int s, k, recv, role, sk_i, cap_i, entries = 0;

  /* streamCounts for all 7 states (§5.1.2: open and half-closed only). */
  for (s = 0; s < 7; s++) {
    CHECK(h2_streamCounts((h2_StreamState)state_tag(s)) == (uint8_t)ref_stream_counts(s),
          "streamCounts s=%d", s);
  }

  /* opensConcurrent for all 112 (state, event) pairs. */
  for (s = 0; s < 7; s++)
    for (recv = 1; recv >= 0; recv--)
      for (k = 0; k < 8; k++) {
        CHECK(h2_opensConcurrent((h2_StreamState)state_tag(s), (h2_Event)ev_of(k, recv)) ==
              (uint8_t)ref_opens_concurrent(s, k, recv),
              "opensConcurrent s=%d k=%d recv=%d", s, k, recv);
      }

  /* streamCap and concurrentFault over boundary counts and limits. */
  for (i = 0; i < sizeof pairs / sizeof pairs[0]; i++) {
    uint64_t active = pairs[i][0];
    uint64_t limit = pairs[i][1];
    int room = active < limit;
    h2_StreamCap want_cap = room ? h2_muro__tag_StreamCap_capRoom : h2_muro__tag_StreamCap_capFull;
    h2_Fault want_cf = room ? h2_muro__tag_Fault_fNone : h2_muro__tag_Fault_fStreamRefused;
    CHECK(h2_streamCap(active, limit) == want_cap, "streamCap(%llu, %llu)",
          (unsigned long long)active, (unsigned long long)limit);
    CHECK(h2_concurrentFault(active, limit) == want_cf, "concurrentFault(%llu, %llu)",
          (unsigned long long)active, (unsigned long long)limit);
  }

  /* Exhaustive 7 states x 16 events x 2 roles x 3 SidKinds x 2 StreamCaps = 1344 entries. */
  for (s = 0; s < 7; s++)
    for (recv = 1; recv >= 0; recv--)
      for (k = 0; k < 8; k++)
        for (role = 0; role < 2; role++) {
          h2_Role rtag = role == SRV ? h2_muro__tag_Role_roleServer : h2_muro__tag_Role_roleClient;
          for (sk_i = 0; sk_i < 3; sk_i++)
            for (cap_i = 0; cap_i < 2; cap_i++) {
              int nx, fx;
              h2_StreamState st_t = (h2_StreamState)state_tag(s);
              h2_Event ev_t = (h2_Event)ev_of(k, recv);
              h2_SidKind sk_t = (h2_SidKind)kinds[sk_i];
              h2_StreamCap cap_t = cap_i == 0 ? h2_muro__tag_StreamCap_capRoom : h2_muro__tag_StreamCap_capFull;
              uint64_t active = cap_i == 0 ? 99 : 100;
              uint64_t limit = 100;
              h2_Fault got_fc = h2_faultCap(st_t, ev_t, rtag, sk_t, cap_t);
              h2_StreamState got_nc = h2_nextCap(st_t, ev_t, rtag, sk_t, cap_t);
              h2_Fault got_fo = h2_faultOpen(st_t, ev_t, rtag, rep_sid[sk_i], active, limit);
              h2_StreamState got_no = h2_nextOpen(st_t, ev_t, rtag, rep_sid[sk_i], active, limit);
              h2_Fault want_f;
              h2_StreamState want_n;
              ref_stream_sid(s, k, recv, role, kinds[sk_i], &nx, &fx);
              want_f = (h2_Fault)fault_tag(fx);
              want_n = (h2_StreamState)state_tag(nx);
              if (fx == X_NONE && ref_opens_concurrent(s, k, recv) && cap_i == 1) {
                want_f = recv ? h2_muro__tag_Fault_fStreamRefused : h2_muro__tag_Fault_fSend;
                want_n = st_t;
              }
              entries++;
              CHECK(got_fc == want_f, "faultCap s=%d ev=%d r=%d sk=%d cap=%d: got %d want %d",
                    s, ev_of(k, recv), role, sk_i, cap_i, (int)got_fc, (int)want_f);
              CHECK(got_nc == want_n, "nextCap s=%d ev=%d r=%d sk=%d cap=%d: got %d want %d",
                    s, ev_of(k, recv), role, sk_i, cap_i, (int)got_nc, (int)want_n);
              CHECK(got_fo == got_fc && got_no == got_nc, "faultOpen/nextOpen match Cap");
              if (cap_i == 1) {
                CHECK(h2_noNewActive(st_t, got_nc) == 1, "capFull never adds active");
                CHECK(h2_faultOpen(st_t, ev_t, rtag, rep_sid[sk_i], 0, 0) == got_fc,
                      "limit 0 matches capFull");
                CHECK(h2_nextOpen(st_t, ev_t, rtag, rep_sid[sk_i], 0, 0) == got_nc,
                      "limit 0 next matches capFull");
              }
              if (got_fc != h2_muro__tag_Fault_fNone) CHECK(got_nc == st_t, "refused keeps state (cap)");
              if (s == S_OPEN || s == S_HCL || s == S_HCR || s == S_CLOSED)
                CHECK(got_fc == h2_faultKind(st_t, ev_t, rtag, sk_t), "active/closed unaffected by cap");
            }
        }
  CHECK(entries == 1344, "1344 concurrency table entries (%d)", entries);
}

static void test_header_block_cap(void) {
  static const uint64_t vals[] = {
    0, 1, 2, 16383, 16384, 16385, 49152, 65535, 65536, 65537,
    UINT64_MAX - 65536, UINT64_MAX - 1, UINT64_MAX
  };
  size_t nv = sizeof(vals) / sizeof(vals[0]);
  CHECK(h2_defaultMaxHeaderBlock() == 65536, "defaultMaxHeaderBlock == 65536");
  CHECK(h2_setHeaderTable() == 1 && h2_setMaxHeaderList() == 6, "settings 1 and 6");
  CHECK(h2_codeEnhanceCalm() == E_CALM, "codeEnhanceCalm == 11");
  for (size_t i = 0; i < nv; i++) {
    for (size_t j = 0; j < nv; j++) {
      for (size_t k = 0; k < nv; k++) {
        uint64_t have = vals[i], frag = vals[j], limit = vals[k];
        int over = have > limit || frag > limit - have;
        h2_Verdict v = h2_checkHeaderBlock(have, frag, limit);
        h2_Class want_c = over ? h2_muro__tag_Class_clsConn : h2_muro__tag_Class_clsOk;
        h2_ErrCode want_e = over ? h2_muro__tag_ErrCode_enhanceYourCalm : h2_muro__tag_ErrCode_noError;
        CHECK(h2_classOf(v) == want_c && h2_codeOf(v) == want_e,
              "checkHeaderBlock(%llu,%llu,%llu): got %d/%d want %d/%d",
              (unsigned long long)have, (unsigned long long)frag, (unsigned long long)limit,
              (int)h2_classOf(v), (int)h2_codeOf(v), (int)want_c, (int)want_e);
      }
      h2_Verdict vd = h2_checkHeaderBlockDefault(vals[i], vals[j]);
      h2_Verdict vx = h2_checkHeaderBlock(vals[i], vals[j], 65536);
      CHECK(h2_classOf(vd) == h2_classOf(vx) && h2_codeOf(vd) == h2_codeOf(vx),
            "checkHeaderBlockDefault matches 65536");
    }
  }
  uint64_t s = 0x517cc1b727220a95ULL;
  for (int i = 0; i < 100000; i++) {
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    uint64_t have = (i & 3) == 0 ? s : s % 100000;
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    uint64_t frag = (i & 7) == 0 ? s : s % 100000;
    s ^= s << 13; s ^= s >> 7; s ^= s << 17;
    uint64_t limit = (i & 3) == 0 ? 65536 : ((i & 7) == 1 ? s : s % 100000);
    int over = have > limit || frag > limit - have;
    h2_Verdict v = h2_checkHeaderBlock(have, frag, limit);
    CHECK(h2_classOf(v) == (over ? h2_muro__tag_Class_clsConn : h2_muro__tag_Class_clsOk) &&
          h2_codeOf(v) == (over ? h2_muro__tag_ErrCode_enhanceYourCalm : h2_muro__tag_ErrCode_noError),
          "random checkHeaderBlock");
  }
}

static void test_dos_bounds(void) {
  static const uint64_t vals[] = {
    0, 1, 31, 32, 33, 64, 65, 128, 129, 256, 512, 1023, 1024, 65503, 65504,
    65535, 65536, 65537, UINT64_MAX - 64, UINT64_MAX - 32, UINT64_MAX - 1, UINT64_MAX
  };
  size_t nv = sizeof(vals) / sizeof(vals[0]);
  CHECK(h2_defaultMaxHeaderList() == 65536, "defaultMaxHeaderList == 65536");
  CHECK(h2_headerFieldOverhead() == 32, "headerFieldOverhead == 32");
  CHECK(h2_defaultMaxHeaderFields() == 128, "defaultMaxHeaderFields == 128");
  CHECK(h2_defaultMaxContinuations() == 32, "defaultMaxContinuations == 32");
  CHECK(h2_defaultMaxTableUpdates() == 8, "defaultMaxTableUpdates == 8");
  CHECK(h2_defaultMaxSettingsParams() == 64, "defaultMaxSettingsParams == 64");
  CHECK(h2_defaultMaxSettingsFrames() == 64, "defaultMaxSettingsFrames == 64");
  CHECK(h2_defaultMaxPingFrames() == 64, "defaultMaxPingFrames == 64");
  CHECK(h2_defaultMaxPeerResets() == 200, "defaultMaxPeerResets == 200");
  CHECK(h2_defaultMaxServerResets() == 100, "defaultMaxServerResets == 100");
  CHECK(h2_defaultMaxPriorityFrames() == 128, "defaultMaxPriorityFrames == 128");
  CHECK(h2_defaultMaxEmptyFrames() == 32, "defaultMaxEmptyFrames == 32");
  CHECK(h2_defaultMaxSmallWindowUpdates() == 256, "defaultMaxSmallWindowUpdates == 256");
  CHECK(h2_smallWindowThreshold() == 1024, "smallWindowThreshold == 1024");
  CHECK(h2_defaultMaxControlFrames() == 512, "defaultMaxControlFrames == 512");

  /* checkBound and every *Default wrapper at exact boundary (limit vs limit+1). */
  for (size_t i = 0; i < nv; i++) {
    for (size_t j = 0; j < nv; j++) {
      uint64_t count = vals[i], limit = vals[j];
      int over = count > limit;
      h2_Verdict v = h2_checkBound(count, limit);
      CHECK(h2_classOf(v) == (over ? h2_muro__tag_Class_clsConn : h2_muro__tag_Class_clsOk) &&
            h2_codeOf(v) == (over ? h2_muro__tag_ErrCode_enhanceYourCalm : h2_muro__tag_ErrCode_noError),
            "checkBound(%llu,%llu)", (unsigned long long)count, (unsigned long long)limit);
    }
  }
  CHECK(h2_classOf(h2_checkHeaderFieldsDefault(128)) == h2_muro__tag_Class_clsOk, "hdrFields 128");
  CHECK(h2_classOf(h2_checkHeaderFieldsDefault(129)) == h2_muro__tag_Class_clsConn, "hdrFields 129");
  CHECK(h2_classOf(h2_checkContinuationsDefault(32)) == h2_muro__tag_Class_clsOk, "cont 32");
  CHECK(h2_classOf(h2_checkContinuationsDefault(33)) == h2_muro__tag_Class_clsConn, "cont 33");
  CHECK(h2_codeOf(h2_checkContinuationsDefault(33)) == h2_muro__tag_ErrCode_enhanceYourCalm, "cont 33 code");
  CHECK(h2_classOf(h2_checkTableUpdatesDefault(8)) == h2_muro__tag_Class_clsOk, "tableUpd 8");
  CHECK(h2_classOf(h2_checkTableUpdatesDefault(9)) == h2_muro__tag_Class_clsConn, "tableUpd 9");
  CHECK(h2_classOf(h2_checkSettingsParamsDefault(384)) == h2_muro__tag_Class_clsOk, "setParams 384");
  CHECK(h2_classOf(h2_checkSettingsParamsDefault(390)) == h2_muro__tag_Class_clsConn, "setParams 390");
  CHECK(h2_classOf(h2_checkSettingsParams(UINT64_MAX, UINT64_MAX)) == h2_muro__tag_Class_clsOk,
        "setParams huge limit no overflow");
  CHECK(h2_classOf(h2_checkSettingsParams(UINT64_MAX, 3074457345618258602ULL)) == h2_muro__tag_Class_clsConn,
        "setParams max-safe limit boundary");
  CHECK(h2_classOf(h2_checkSettingsParams(UINT64_MAX, 3074457345618258603ULL)) == h2_muro__tag_Class_clsOk,
        "setParams past-max-safe limit");
  CHECK(h2_classOf(h2_checkSettingsFramesDefault(64)) == h2_muro__tag_Class_clsOk, "setFrames 64");
  CHECK(h2_classOf(h2_checkSettingsFramesDefault(65)) == h2_muro__tag_Class_clsConn, "setFrames 65");
  CHECK(h2_classOf(h2_checkPingFramesDefault(64)) == h2_muro__tag_Class_clsOk, "ping 64");
  CHECK(h2_classOf(h2_checkPingFramesDefault(65)) == h2_muro__tag_Class_clsConn, "ping 65");
  CHECK(h2_classOf(h2_checkPeerResetsDefault(200)) == h2_muro__tag_Class_clsOk, "peerRst 200");
  CHECK(h2_classOf(h2_checkPeerResetsDefault(201)) == h2_muro__tag_Class_clsConn, "peerRst 201");
  CHECK(h2_classOf(h2_checkServerResetsDefault(100)) == h2_muro__tag_Class_clsOk, "srvRst 100");
  CHECK(h2_classOf(h2_checkServerResetsDefault(101)) == h2_muro__tag_Class_clsConn, "srvRst 101");
  CHECK(h2_classOf(h2_checkPriorityFramesDefault(128)) == h2_muro__tag_Class_clsOk, "prio 128");
  CHECK(h2_classOf(h2_checkPriorityFramesDefault(129)) == h2_muro__tag_Class_clsConn, "prio 129");
  CHECK(h2_classOf(h2_checkEmptyFramesDefault(32)) == h2_muro__tag_Class_clsOk, "empty 32");
  CHECK(h2_classOf(h2_checkEmptyFramesDefault(33)) == h2_muro__tag_Class_clsConn, "empty 33");
  CHECK(h2_isSmallWindowUpdate(0) == 0, "smallWu 0 false");
  CHECK(h2_isSmallWindowUpdate(1) == 1, "smallWu 1 true");
  CHECK(h2_isSmallWindowUpdate(1023) == 1, "smallWu 1023 true");
  CHECK(h2_isSmallWindowUpdate(1024) == 0, "smallWu 1024 false");
  CHECK(h2_isSmallWindowUpdate(UINT64_MAX) == 0, "smallWu max false");
  CHECK(h2_classOf(h2_checkSmallWindowUpdatesDefault(256)) == h2_muro__tag_Class_clsOk, "smallWu 256");
  CHECK(h2_classOf(h2_checkSmallWindowUpdatesDefault(257)) == h2_muro__tag_Class_clsConn, "smallWu 257");
  CHECK(h2_classOf(h2_checkControlFramesDefault(512)) == h2_muro__tag_Class_clsOk, "ctrl 512");
  CHECK(h2_classOf(h2_checkControlFramesDefault(513)) == h2_muro__tag_Class_clsConn, "ctrl 513");

  /* checkHeaderList overflow-safe checks across boundary and extreme U64 values. */
  for (size_t i = 0; i < nv; i += 2) {
    for (size_t j = 0; j < nv; j += 2) {
      for (size_t k = 0; k < nv; k += 2) {
        for (size_t m = 0; m < nv; m += 3) {
          uint64_t have = vals[i], nl = vals[j], vl = vals[k], limit = vals[m];
          int over = 0;
          if (have > limit) over = 1;
          else if (limit - have < 32) over = 1;
          else if (limit - have - 32 < nl) over = 1;
          else if (limit - have - 32 - nl < vl) over = 1;
          h2_Verdict v = h2_checkHeaderList(have, nl, vl, limit);
          CHECK(h2_classOf(v) == (over ? h2_muro__tag_Class_clsConn : h2_muro__tag_Class_clsOk) &&
                h2_codeOf(v) == (over ? h2_muro__tag_ErrCode_enhanceYourCalm : h2_muro__tag_ErrCode_noError),
                "checkHeaderList(%llu,%llu,%llu,%llu)", (unsigned long long)have,
                (unsigned long long)nl, (unsigned long long)vl, (unsigned long long)limit);
          if (!over) {
            CHECK(h2_hdrListNext(have, nl, vl) == have + nl + vl + 32, "hdrListNext");
          }
        }
      }
    }
  }
  CHECK(h2_classOf(h2_checkHeaderListDefault(0, 1, 65503)) == h2_muro__tag_Class_clsOk, "hdrListDef 65536");
  CHECK(h2_classOf(h2_checkHeaderListDefault(0, 1, 65504)) == h2_muro__tag_Class_clsConn, "hdrListDef 65537");
}

int main(void) {
  muro_http_reset();
  test_preface();
  test_classify_preface();
  test_header();
  test_limits_and_codes();
  test_rules_by_hand();
  test_settings();
  test_prefixes();
  test_continuation();
  test_phase();
  test_header_block_cap();
  test_dos_bounds();
  test_stream_table();
  test_stream_sid();
  test_stream_concurrency();
  test_stream_scenarios();
  test_random();
  /* The book's functions take and return machine words and enums: no call allocates. */
  CHECK(muro_http_allocs() == 0, "the book allocated %lu times", muro_http_allocs());
  if (failures) {
    fprintf(stderr, "test_h2: %d of %lu checks failed\n", failures, checks);
    return 1;
  }
  printf("OK (%lu checks)\n", checks);
  return 0;
}
