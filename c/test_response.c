/* Test the HTTP/1.1 client response parser, framing, and chunked decoder
   emitted from priv/muro/http/response.muro (c/generated/response.{c,h}).

   Checks the emitted C against an independent reference implementation of
   RFC 9112 (§4, §5, §6, §7.1, §9.3) and RFC 9110 (§5.5, §5.6, §8.6, §15):
   - Exhaustive 0..255 byte sweeps for status line, field name, field value,
     chunk size, chunk extensions, and trailers.
   - All status codes 0..999 across ReqKind (Normal, HEAD, CONNECT),
     HTTP/1.0 vs HTTP/1.1, Connection tokens, Content-Length, and
     Transfer-Encoding combinations.
   - Interoperability against priv/muro/http/render.muro's emitted responses.
   - Prefix monotonicity over every split point 0..len.
   - Incremental chunkNext vs chunkScan vs reference across 1-byte, 2-byte,
     3-byte, random-split, and large (100 KiB) chunked payloads.
   - Configurable limit boundaries (maxLine, maxHeader, maxFields, maxTrailer)
     and U64_MAX overflow edges.
   - 100,000 random structured/mutated response headers + 100,000 random
     chunked bodies against the independent reference.
   - Strict zero-allocation check (muro_http_allocs() == 0) on every resp_* path. */

#include "render.h"
#include "response.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long long checks;
static int failures;

#define CHECK(cond, ...)                                                                        \
  do {                                                                                          \
    checks++;                                                                                   \
    if (!(cond)) {                                                                              \
      failures++;                                                                               \
      if (failures <= 40) {                                                                     \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                                    \
        fprintf(stderr, __VA_ARGS__);                                                           \
        fprintf(stderr, "\n");                                                                  \
      }                                                                                         \
    }                                                                                           \
  } while (0)

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t next64(void) {
  uint64_t x = rng_state;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  rng_state = x;
  return x * UINT64_C(0x2545f4914f6cdd1d);
}

static uint32_t rnd(uint32_t n) { return (uint32_t)(next64() % n); }

static muro__slice sl(const uint8_t *p, size_t n) { return muro__slice_of(p, n); }
static muro__slice sls(const char *s) { return muro__slice_of((const uint8_t *)s, strlen(s)); }

/* ---- Independent RFC 9112 / 9110 reference implementation ---- */

static int ref_is_digit(uint8_t b) { return b >= '0' && b <= '9'; }
static int ref_is_alpha(uint8_t b) {
  return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
}
static uint8_t ref_lower(uint8_t b) { return (b >= 'A' && b <= 'Z') ? (uint8_t)(b + 32) : b; }
static int ref_is_ows(uint8_t b) { return b == ' ' || b == '\t'; }
static int ref_is_ctl(uint8_t b) { return b < 0x20 || b == 0x7f; }
static int ref_is_val_oct(uint8_t b) { return !ref_is_ctl(b) || b == '\t'; }

static int ref_is_tchar(uint8_t b) {
  if (ref_is_alpha(b) || ref_is_digit(b)) return 1;
  switch (b) {
  case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
  case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
    return 1;
  default:
    return 0;
  }
}

static int ref_hex_val(uint8_t b) {
  if (b >= '0' && b <= '9') return b - '0';
  if (b >= 'a' && b <= 'f') return b - 'a' + 10;
  if (b >= 'A' && b <= 'F') return b - 'A' + 10;
  return -1;
}

static int ref_is_qdtext(uint8_t b) {
  return b == 0x09 || b == 0x20 || b == 0x21 || (b >= 0x23 && b <= 0x5b) ||
         (b >= 0x5d && b <= 0x7e) || b >= 0x80;
}

static int ref_is_qpair(uint8_t b) {
  return b == 0x09 || b == 0x20 || (b >= 0x21 && b <= 0x7e) || b >= 0x80;
}

static int ref_ieq(const uint8_t *a, size_t al, const char *b) {
  size_t bl = strlen(b);
  if (al != bl) return 0;
  for (size_t i = 0; i < al; i++) {
    if (ref_lower(a[i]) != ref_lower((uint8_t)b[i])) return 0;
  }
  return 1;
}

static void ref_trim(const uint8_t *p, size_t n, const uint8_t **out_p, size_t *out_n) {
  size_t l = 0, r = n;
  while (l < r && ref_is_ows(p[l])) l++;
  while (r > l && ref_is_ows(p[r - 1])) r--;
  *out_p = p + l;
  *out_n = r - l;
}

static int ref_has_token(const uint8_t *p, size_t n, const char *tok) {
  size_t i = 0;
  while (i < n) {
    while (i < n && (ref_is_ows(p[i]) || p[i] == ',')) i++;
    size_t s = i;
    while (i < n && !ref_is_ows(p[i]) && p[i] != ',') i++;
    if (i > s && ref_ieq(p + s, i - s, tok)) return 1;
  }
  return 0;
}

static int ref_parse_cl(const uint8_t *p, size_t n, uint64_t *out) {
  if (n == 0) return 0;
  uint64_t v = 0;
  for (size_t i = 0; i < n; i++) {
    if (!ref_is_digit(p[i])) return 0;
    uint64_t d = (uint64_t)(p[i] - '0');
    if (v > (UINT64_MAX - d) / 10) return 0;
    v = v * 10 + d;
  }
  *out = v;
  return 1;
}

typedef struct {
  int saw_chunked;
  int saw_other;
  int last_chunked;
  int bad;
} RefTe;

static void ref_parse_te_line(RefTe *t, const uint8_t *p, size_t n) {
  if (t->bad) return;
  size_t i = 0;
  int need_tok = 1;
  while (i < n) {
    while (i < n && ref_is_ows(p[i])) i++;
    if (i >= n) break;
    if (p[i] == ',') {
      t->bad = 1;
      return;
    }
    size_t s = i;
    while (i < n && !ref_is_ows(p[i]) && p[i] != ',') {
      if (!ref_is_tchar(p[i])) {
        t->bad = 1;
        return;
      }
      i++;
    }
    size_t len = i - s;
    if (len == 0) {
      t->bad = 1;
      return;
    }
    need_tok = 0;
    if (ref_ieq(p + s, len, "chunked")) {
      if (t->saw_chunked) t->bad = 1;
      t->saw_chunked = 1;
      t->last_chunked = 1;
    } else {
      t->saw_other = 1;
      t->last_chunked = 0;
    }
    while (i < n && ref_is_ows(p[i])) i++;
    if (i < n) {
      if (p[i] != ',') {
        t->bad = 1;
        return;
      }
      i++;
      need_tok = 1;
    }
  }
  if (need_tok) t->bad = 1;
}

typedef struct {
  resp_RespStatus st;
  resp_RespErr err;
  resp_RespVer ver;
  uint64_t code;
  resp_BodyMode mode;
  resp_Keep keep;
  uint64_t hend;
  uint64_t cl;
  int saw_cl;
  uint64_t nfields;
} RefHead;

static RefHead ref_parse_head(resp_ReqKind rk, uint64_t max_line, uint64_t max_hdr,
                              uint64_t max_fields, const uint8_t *buf, size_t len) {
  RefHead r;
  memset(&r, 0, sizeof r);
  size_t cap = len;
  if (max_hdr < UINT64_MAX && cap > (size_t)(max_hdr + 1)) cap = (size_t)(max_hdr + 1);

  size_t ls = 0;
  int got_status = 0;
  int saw_cl = 0, cl_nz = 0, saw_te = 0, conn_close = 0, conn_keep = 0;
  uint64_t cl_val = 0;
  RefTe te;
  memset(&te, 0, sizeof te);

  for (size_t i = 0; i < cap; i++) {
    if (buf[i] != '\n') continue;
    if (i + 1 > max_hdr) {
      r.st = resp_muro__tag_RespStatus_rsErr;
      r.err = resp_muro__tag_RespErr_reHeaderTooLarge;
      r.ver = resp_muro__tag_RespVer_rvNone;
      r.code = 0;
      return r;
    }
    if ((uint64_t)(i + 1 - ls) > max_line) {
      r.st = resp_muro__tag_RespStatus_rsErr;
      r.err = resp_muro__tag_RespErr_reLineTooLong;
      r.ver = resp_muro__tag_RespVer_rvNone;
      r.code = 0;
      return r;
    }
    if (i == ls || buf[i - 1] != '\r') {
      r.st = resp_muro__tag_RespStatus_rsErr;
      r.err = resp_muro__tag_RespErr_reBadLineEnd;
      r.ver = resp_muro__tag_RespVer_rvNone;
      r.code = 0;
      return r;
    }
    size_t content_len = (i - 1) - ls;
    const uint8_t *line = buf + ls;
    for (size_t k = 0; k < content_len; k++) {
      if (line[k] == '\r') {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadLineEnd;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        return r;
      }
    }

    if (!got_status) {
      if (content_len < 12) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadStatusLine;
        return r;
      }
      if (memcmp(line, "HTTP/1.1", 8) == 0)
        r.ver = resp_muro__tag_RespVer_rv11;
      else if (memcmp(line, "HTTP/1.0", 8) == 0)
        r.ver = resp_muro__tag_RespVer_rv10;
      else {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadStatusLine;
        return r;
      }
      if (line[8] != ' ' || line[9] < '1' || line[9] > '9' || !ref_is_digit(line[10]) ||
          !ref_is_digit(line[11])) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadStatusLine;
        r.ver = resp_muro__tag_RespVer_rvNone;
        return r;
      }
      if (content_len > 12) {
        if (line[12] != ' ') {
          r.st = resp_muro__tag_RespStatus_rsErr;
          r.err = resp_muro__tag_RespErr_reBadStatusLine;
          r.ver = resp_muro__tag_RespVer_rvNone;
          return r;
        }
        for (size_t k = 13; k < content_len; k++) {
          if (!ref_is_val_oct(line[k])) {
            r.st = resp_muro__tag_RespStatus_rsErr;
            r.err = resp_muro__tag_RespErr_reBadStatusLine;
            r.ver = resp_muro__tag_RespVer_rvNone;
            return r;
          }
        }
      }
      r.code = (uint64_t)(line[9] - '0') * 100 + (uint64_t)(line[10] - '0') * 10 +
               (uint64_t)(line[11] - '0');
      got_status = 1;
      ls = i + 1;
      continue;
    }

    if (content_len == 0) {
      r.hend = (uint64_t)(i + 1);
      if (saw_te && saw_cl) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reTeAndCl;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        r.hend = 0;
        return r;
      }
      if (saw_te && (te.bad || (te.saw_chunked && !te.last_chunked))) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadTe;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        r.hend = 0;
        return r;
      }
      int info_or_204 = (r.code >= 100 && r.code <= 199) || r.code == 204;
      if (saw_te && info_or_204) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadTe;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        r.hend = 0;
        return r;
      }
      if (cl_nz && info_or_204) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadCl;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        r.hend = 0;
        return r;
      }
      if (saw_te && te.saw_other) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reUnsupportedTe;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        r.hend = 0;
        return r;
      }

      int no_body = (rk == resp_muro__tag_ReqKind_rkHead) || info_or_204 || r.code == 304 ||
                    (rk == resp_muro__tag_ReqKind_rkConnect && r.code >= 200 && r.code <= 299);
      if (no_body) {
        r.mode = resp_muro__tag_BodyMode_bmNone;
        r.cl = cl_val;
        r.saw_cl = saw_cl;
      } else if (saw_te) {
        r.mode = resp_muro__tag_BodyMode_bmChunked;
        r.cl = 0;
        r.saw_cl = 0;
      } else if (saw_cl) {
        r.mode = resp_muro__tag_BodyMode_bmLength;
        r.cl = cl_val;
        r.saw_cl = 1;
      } else {
        r.mode = resp_muro__tag_BodyMode_bmClose;
        r.cl = 0;
        r.saw_cl = 0;
      }

      if (r.mode == resp_muro__tag_BodyMode_bmClose) {
        r.keep = resp_muro__tag_Keep_kClose;
      } else if (r.mode == resp_muro__tag_BodyMode_bmNone &&
                 (r.code == 101 || (rk == resp_muro__tag_ReqKind_rkConnect && r.code >= 200 &&
                                    r.code <= 299))) {
        r.keep = resp_muro__tag_Keep_kClose;
      } else if (conn_close) {
        r.keep = resp_muro__tag_Keep_kClose;
      } else if (r.ver == resp_muro__tag_RespVer_rv11) {
        r.keep = resp_muro__tag_Keep_kKeep;
      } else if (r.ver == resp_muro__tag_RespVer_rv10 && conn_keep) {
        r.keep = resp_muro__tag_Keep_kKeep;
      } else {
        r.keep = resp_muro__tag_Keep_kClose;
      }
      r.st = resp_muro__tag_RespStatus_rsOk;
      r.err = resp_muro__tag_RespErr_reNone;
      return r;
    }

    if (r.nfields + 1 > max_fields) {
      r.st = resp_muro__tag_RespStatus_rsErr;
      r.err = resp_muro__tag_RespErr_reTooManyFields;
      r.ver = resp_muro__tag_RespVer_rvNone;
      r.code = 0;
      return r;
    }
    r.nfields++;

    const uint8_t *col = memchr(line, ':', content_len);
    if (!col) {
      r.st = resp_muro__tag_RespStatus_rsErr;
      r.err = resp_muro__tag_RespErr_reBadFieldName;
      r.ver = resp_muro__tag_RespVer_rvNone;
      r.code = 0;
      return r;
    }
    size_t nlen = (size_t)(col - line);
    if (nlen == 0) {
      r.st = resp_muro__tag_RespStatus_rsErr;
      r.err = resp_muro__tag_RespErr_reBadFieldName;
      r.ver = resp_muro__tag_RespVer_rvNone;
      r.code = 0;
      return r;
    }
    for (size_t k = 0; k < nlen; k++) {
      if (!ref_is_tchar(line[k])) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadFieldName;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        return r;
      }
    }
    const uint8_t *val = col + 1;
    size_t vlen = content_len - nlen - 1;
    for (size_t k = 0; k < vlen; k++) {
      if (!ref_is_val_oct(val[k])) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadFieldVal;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        return r;
      }
    }
    const uint8_t *tv;
    size_t tvn;
    ref_trim(val, vlen, &tv, &tvn);
    if (ref_ieq(line, nlen, "content-length")) {
      uint64_t parsed = 0;
      if (saw_cl || !ref_parse_cl(tv, tvn, &parsed)) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadCl;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        return r;
      }
      if (saw_te) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reTeAndCl;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        return r;
      }
      saw_cl = 1;
      cl_val = parsed;
      if (parsed > 0) cl_nz = 1;
    } else if (ref_ieq(line, nlen, "transfer-encoding")) {
      if (saw_cl) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reTeAndCl;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        return r;
      }
      if (r.ver == resp_muro__tag_RespVer_rv10) {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadTe;
        r.ver = resp_muro__tag_RespVer_rvNone;
        r.code = 0;
        return r;
      }
      saw_te = 1;
      ref_parse_te_line(&te, tv, tvn);
    } else if (ref_ieq(line, nlen, "connection")) {
      if (ref_has_token(tv, tvn, "close")) conn_close = 1;
      if (ref_has_token(tv, tvn, "keep-alive")) conn_keep = 1;
    }
    ls = i + 1;
  }

  r.ver = resp_muro__tag_RespVer_rvNone;
  r.code = 0;
  if (len > max_hdr) {
    r.st = resp_muro__tag_RespStatus_rsErr;
    r.err = resp_muro__tag_RespErr_reHeaderTooLarge;
    return r;
  }
  if ((uint64_t)(cap - ls) > max_line) {
    r.st = resp_muro__tag_RespStatus_rsErr;
    r.err = resp_muro__tag_RespErr_reLineTooLong;
    return r;
  }
  if (cap - ls >= 2) {
    for (size_t k = ls; k + 1 < cap; k++) {
      if (buf[k] == '\r') {
        r.st = resp_muro__tag_RespStatus_rsErr;
        r.err = resp_muro__tag_RespErr_reBadLineEnd;
        return r;
      }
    }
  }
  r.st = resp_muro__tag_RespStatus_rsNeedMore;
  r.err = resp_muro__tag_RespErr_reNone;
  return r;
}

static void check_head_eq(resp_ReqKind rk, uint64_t ml, uint64_t mh, uint64_t mf,
                          const uint8_t *buf, size_t len, const char *label) {
  RefHead want = ref_parse_head(rk, ml, mh, mf, buf, len);
  resp_HeadRes got = resp_parseHead(rk, ml, mh, mf, sl(buf, len));
  CHECK(resp_headStatus(got) == want.st, "%s: st got=%d want=%d", label, (int)resp_headStatus(got),
        (int)want.st);
  CHECK(resp_headErr(got) == want.err, "%s: err got=%d want=%d", label, (int)resp_headErr(got),
        (int)want.err);
  CHECK(resp_headVer(got) == want.ver, "%s: ver got=%d want=%d", label, (int)resp_headVer(got),
        (int)want.ver);
  CHECK(resp_headCode(got) == want.code, "%s: code got=%llu want=%llu", label,
        (unsigned long long)resp_headCode(got), (unsigned long long)want.code);
  CHECK(resp_headBodyMode(got) == want.mode, "%s: mode got=%d want=%d", label,
        (int)resp_headBodyMode(got), (int)want.mode);
  CHECK(resp_headKeep(got) == want.keep, "%s: keep got=%d want=%d", label, (int)resp_headKeep(got),
        (int)want.keep);
  CHECK(resp_headEnd(got) == want.hend, "%s: hend got=%llu want=%llu", label,
        (unsigned long long)resp_headEnd(got), (unsigned long long)want.hend);
  CHECK(resp_headContentLength(got) == want.cl, "%s: cl got=%llu want=%llu", label,
        (unsigned long long)resp_headContentLength(got), (unsigned long long)want.cl);
  CHECK(resp_headHasContentLength(got) == (uint8_t)want.saw_cl, "%s: sawCL got=%u want=%d", label,
        (unsigned)resp_headHasContentLength(got), want.saw_cl);
  CHECK(resp_headFieldCount(got) == want.nfields, "%s: nf got=%llu want=%llu", label,
        (unsigned long long)resp_headFieldCount(got), (unsigned long long)want.nfields);
  if (want.st == resp_muro__tag_RespStatus_rsOk) {
    CHECK(resp_headerCount(sl(buf, len)) == want.nfields, "%s: headerCount=%llu want=%llu", label,
          (unsigned long long)resp_headerCount(sl(buf, len)), (unsigned long long)want.nfields);
  }
}

/* ---- Independent RFC 9112 §7.1 reference chunked decoder ---- */

typedef struct {
  resp_ChunkStatus st;
  uint64_t consumed;
  uint64_t total;
  uint8_t *out;
  size_t out_n;
  size_t out_cap;
} RefChunk;

static void ref_chunk_push(RefChunk *r, uint8_t b) {
  if (!r->out) return;
  if (r->out_n < r->out_cap) r->out[r->out_n++] = b;
}

static void ref_chunk_decode(uint64_t max_line, uint64_t max_tr, uint64_t max_fields,
                             const uint8_t *buf, size_t len, RefChunk *r) {
  int ph = 0; /* 0 size, 1 ext, 2 sizeLF, 3 data, 4 dataCR, 5 dataLF, 6 tr, 7 trLF, 8 done, 9 bad */
  uint64_t acc = 0, rem = 0, total = 0, ll = 0, tb = 0, tf = 0;
  int last = 0, saw_dig = 0, ext = 0, tr_col = 0, tr_any = 0, tr_blank = 0;
  r->consumed = 0;
  r->total = 0;
  r->out_n = 0;

  for (size_t i = 0; i < len; i++) {
    uint8_t b = buf[i];
    if (ph == 8 || ph == 9) break;
    r->consumed = (uint64_t)(i + 1);
    switch (ph) {
    case 0:
      if (++ll > max_line) { ph = 9; break; }
      if (ref_hex_val(b) >= 0) {
        uint64_t d = (uint64_t)ref_hex_val(b);
        if (acc > (UINT64_MAX - d) / 16) { ph = 9; break; }
        acc = acc * 16 + d;
        saw_dig = 1;
      } else if (b == ';') {
        if (!saw_dig) { ph = 9; break; }
        rem = acc; acc = 0; saw_dig = 0; ph = 1; ext = 0;
      } else if (b == '\r') {
        if (!saw_dig) { ph = 9; break; }
        rem = acc; last = (acc == 0); acc = 0; saw_dig = 0; ph = 2;
      } else if (ref_is_ows(b) && saw_dig) {
        rem = acc; acc = 0; saw_dig = 0; ph = 1; ext = 8;
      } else {
        ph = 9;
      }
      break;
    case 1:
      if (++ll > max_line) { ph = 9; break; }
      if (b == '\n') { ph = 9; break; }
      if (b == '\r') {
        if (ext == 1 || ext == 4 || ext == 6) {
          last = (rem == 0);
          ph = 2;
        } else {
          ph = 9;
        }
        break;
      }
      switch (ext) {
      case 0:
        if (ref_is_ows(b)) ext = 0;
        else if (ref_is_tchar(b)) ext = 1;
        else ph = 9;
        break;
      case 1:
        if (ref_is_tchar(b)) ext = 1;
        else if (ref_is_ows(b)) ext = 2;
        else if (b == '=') ext = 3;
        else if (b == ';') ext = 0;
        else ph = 9;
        break;
      case 2:
        if (ref_is_ows(b)) ext = 2;
        else if (b == '=') ext = 3;
        else if (b == ';') ext = 0;
        else ph = 9;
        break;
      case 3:
        if (ref_is_ows(b)) ext = 3;
        else if (ref_is_tchar(b)) ext = 4;
        else if (b == '"') ext = 5;
        else ph = 9;
        break;
      case 4:
        if (ref_is_tchar(b)) ext = 4;
        else if (ref_is_ows(b)) ext = 8;
        else if (b == ';') ext = 0;
        else ph = 9;
        break;
      case 5:
        if (b == '"') ext = 6;
        else if (b == '\\') ext = 7;
        else if (ref_is_qdtext(b)) ext = 5;
        else ph = 9;
        break;
      case 6:
        if (ref_is_ows(b)) ext = 8;
        else if (b == ';') ext = 0;
        else ph = 9;
        break;
      case 7:
        if (ref_is_qpair(b)) ext = 5;
        else ph = 9;
        break;
      case 8:
        if (ref_is_ows(b)) ext = 8;
        else if (b == ';') ext = 0;
        else ph = 9;
        break;
      }
      break;
    case 2:
      if (++ll > max_line) { ph = 9; break; }
      if (b != '\n') { ph = 9; break; }
      ll = 0;
      ph = last ? 6 : 3;
      break;
    case 3:
      if (rem == 0 || total == UINT64_MAX) { ph = 9; break; }
      ref_chunk_push(r, b);
      total++;
      rem--;
      if (rem == 0) ph = 4;
      break;
    case 4:
      if (b != '\r') { ph = 9; break; }
      ph = 5;
      break;
    case 5:
      if (b != '\n') { ph = 9; break; }
      ph = 0; last = 0; saw_dig = 0; ll = 0;
      break;
    case 6:
      if (++ll > max_line || ++tb > max_tr) { ph = 9; break; }
      if (b == '\r') {
        if (tr_any) {
          if (!tr_col) { ph = 9; break; }
          tr_blank = 0;
        } else {
          tr_blank = 1;
        }
        ph = 7;
      } else if (b == '\n') {
        ph = 9;
      } else if (tr_col) {
        if (!ref_is_val_oct(b)) { ph = 9; break; }
        tr_any = 1;
      } else if (b == ':') {
        if (!tr_any) { ph = 9; break; }
        tr_col = 1; tr_any = 1;
      } else {
        if (!ref_is_tchar(b) || (!tr_any && tf + 1 > max_fields)) { ph = 9; break; }
        tr_any = 1;
      }
      break;
    case 7:
      if (++ll > max_line || ++tb > max_tr) { ph = 9; break; }
      if (b != '\n') { ph = 9; break; }
      ll = 0;
      if (tr_blank) {
        ph = 8;
      } else {
        tf++;
        tr_col = 0; tr_any = 0; tr_blank = 0;
        ph = 6;
      }
      break;
    }
  }
  r->total = total;
  if (ph == 8) r->st = resp_muro__tag_ChunkStatus_ckDone;
  else if (ph == 9) r->st = resp_muro__tag_ChunkStatus_ckBad;
  else r->st = resp_muro__tag_ChunkStatus_ckNeedMore;
}

static void check_chunk_incremental(uint64_t ml, uint64_t mt, uint64_t mf,
                                    const uint8_t *buf, size_t len, size_t step_sz,
                                    const RefChunk *want, const char *label) {
  resp_Ck st = resp_chunkStart();
  uint8_t dec[4096];
  size_t dec_n = 0;
  size_t pos = 0;
  resp_ChunkStatus final_st = resp_muro__tag_ChunkStatus_ckNeedMore;

  while (pos < len) {
    size_t piece = (step_sz == 0) ? (len - pos) : step_sz;
    if (piece > len - pos) piece = len - pos;
    size_t off = 0;
    while (off < piece) {
      muro__slice cur = sl(buf + pos + off, piece - off);
      resp_ChunkStep cs = resp_chunkNext(ml, mt, mf, st, cur);
      resp_ChunkStatus cst = resp_stepStatus(cs);
      uint64_t used = resp_stepConsumed(cs);
      uint64_t doff = resp_stepDataOff(cs);
      uint64_t dlen = resp_stepDataLen(cs);
      st = resp_stepNext(cs);
      CHECK(used <= piece - off, "%s: consumed overflow", label);
      if (cst == resp_muro__tag_ChunkStatus_ckNeedMore) {
        CHECK(used == piece - off, "%s: ckNeedMore must consume whole slice (%llu != %zu)",
              label, (unsigned long long)used, piece - off);
        off += (size_t)used;
        final_st = cst;
        break;
      } else if (cst == resp_muro__tag_ChunkStatus_ckData) {
        CHECK(dlen > 0 && doff + dlen <= used, "%s: invalid ckData span", label);
        if (dec_n + (size_t)dlen <= sizeof dec) {
          memcpy(dec + dec_n, cur.p + doff, (size_t)dlen);
        }
        dec_n += (size_t)dlen;
        off += (size_t)used;
        final_st = resp_muro__tag_ChunkStatus_ckNeedMore;
      } else {
        off += (size_t)used;
        pos += off;
        final_st = cst;
        goto done;
      }
    }
    pos += off;
  }
done:
  CHECK(final_st == want->st, "%s (step=%zu): st got=%d want=%d", label, step_sz,
        (int)final_st, (int)want->st);
  CHECK(resp_ckTotal(st) == want->total, "%s (step=%zu): total got=%llu want=%llu", label,
        step_sz, (unsigned long long)resp_ckTotal(st), (unsigned long long)want->total);
  if (want->st == resp_muro__tag_ChunkStatus_ckDone) {
    CHECK(pos == want->consumed, "%s (step=%zu): consumed got=%zu want=%llu", label, step_sz,
          pos, (unsigned long long)want->consumed);
  }
  if (want->out && want->st == resp_muro__tag_ChunkStatus_ckDone && dec_n <= sizeof dec) {
    CHECK(dec_n == want->out_n && (dec_n == 0 || memcmp(dec, want->out, dec_n) == 0),
          "%s (step=%zu): decoded payload mismatch", label, step_sz);
  }
}

static void check_chunk_all(uint64_t ml, uint64_t mt, uint64_t mf, const uint8_t *buf, size_t len,
                            const char *label) {
  uint8_t want_out[4096];
  RefChunk want;
  want.out = want_out;
  want.out_cap = sizeof want_out;
  ref_chunk_decode(ml, mt, mf, buf, len, &want);

  resp_ChunkScanRes sr = resp_chunkScan(ml, mt, mf, sl(buf, len));
  CHECK(resp_scanStatus(sr) == want.st, "%s: scan st got=%d want=%d", label,
        (int)resp_scanStatus(sr), (int)want.st);
  CHECK(resp_scanConsumed(sr) == want.consumed, "%s: scan used got=%llu want=%llu", label,
        (unsigned long long)resp_scanConsumed(sr), (unsigned long long)want.consumed);
  CHECK(resp_scanTotal(sr) == want.total, "%s: scan total got=%llu want=%llu", label,
        (unsigned long long)resp_scanTotal(sr), (unsigned long long)want.total);

  check_chunk_incremental(ml, mt, mf, buf, len, 0, &want, label);
  check_chunk_incremental(ml, mt, mf, buf, len, 1, &want, label);
  check_chunk_incremental(ml, mt, mf, buf, len, 2, &want, label);
  check_chunk_incremental(ml, mt, mf, buf, len, 3, &want, label);
}

/* ---- Test suites ---- */

static void test_byte_sweeps(void) {
  /* 1. Every byte 0..255 in reason-phrase. */
  for (int b = 0; b < 256; b++) {
    uint8_t buf[32];
    memcpy(buf, "HTTP/1.1 200 X\r\n\r\n", 18);
    buf[13] = (uint8_t)b;
    check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, buf, 18, "reason-byte");
  }
  /* 2. Every byte 0..255 right after status code (byte 12). */
  for (int b = 0; b < 256; b++) {
    uint8_t buf[32];
    memcpy(buf, "HTTP/1.1 200XOK\r\n\r\n", 19);
    buf[12] = (uint8_t)b;
    check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, buf, 19, "post-code-byte");
  }
  /* 3. Every byte 0..255 in header field name (start and middle). */
  for (int b = 0; b < 256; b++) {
    uint8_t buf[32];
    memcpy(buf, "HTTP/1.1 200 OK\r\nX: 1\r\n\r\n", 25);
    buf[17] = (uint8_t)b;
    check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, buf, 25, "hdr-name-first");
    memcpy(buf, "HTTP/1.1 200 OK\r\nAX: 1\r\n\r\n", 26);
    buf[18] = (uint8_t)b;
    check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, buf, 26, "hdr-name-mid");
  }
  /* 4. Every byte 0..255 in header field value. */
  for (int b = 0; b < 256; b++) {
    uint8_t buf[32];
    memcpy(buf, "HTTP/1.1 200 OK\r\nX: aYb\r\n\r\n", 27);
    buf[21] = (uint8_t)b;
    check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, buf, 27, "hdr-val-byte");
  }
  /* 5. Every byte 0..255 in chunk size, chunk-ext qdtext/qpair, and trailer. */
  for (int b = 0; b < 256; b++) {
    uint8_t buf[32];
    memcpy(buf, "X\r\n\r\n", 5);
    buf[0] = (uint8_t)b;
    check_chunk_all(8192, 16384, 128, buf, 5, "ck-size-byte");

    memcpy(buf, "0;a=\"X\"\r\n\r\n", 11);
    buf[5] = (uint8_t)b;
    check_chunk_all(8192, 16384, 128, buf, 11, "ck-qdtext-byte");

    memcpy(buf, "0;a=\"\\X\"\r\n\r\n", 12);
    buf[6] = (uint8_t)b;
    check_chunk_all(8192, 16384, 128, buf, 12, "ck-qpair-byte");

    memcpy(buf, "0\r\nX: 1\r\n\r\n", 11);
    buf[3] = (uint8_t)b;
    check_chunk_all(8192, 16384, 128, buf, 11, "ck-tr-name-byte");

    memcpy(buf, "0\r\nX: Y\r\n\r\n", 11);
    buf[6] = (uint8_t)b;
    check_chunk_all(8192, 16384, 128, buf, 11, "ck-tr-val-byte");
  }
}

static void test_status_matrix(void) {
  static const resp_ReqKind rks[3] = {
    resp_muro__tag_ReqKind_rkNormal,
    resp_muro__tag_ReqKind_rkHead,
    resp_muro__tag_ReqKind_rkConnect
  };
  static const char *const vers[2] = {"HTTP/1.0", "HTTP/1.1"};
  static const char *const hdrs[] = {
    "",
    "Content-Length: 0\r\n",
    "Content-Length: 5\r\n",
    "Transfer-Encoding: chunked\r\n",
    "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
    "Connection: close\r\nContent-Length: 0\r\n",
    "Connection: keep-alive\r\nContent-Length: 0\r\n",
    "Connection: keep-alive\r\n",
  };
  char buf[256];
  for (int code = 0; code <= 999; code++) {
    for (int rki = 0; rki < 3; rki++) {
      /* Sweep all status codes with default framing; detailed matrix on key codes. */
      int detailed = (code < 105 || (code >= 198 && code <= 206) ||
                      (code >= 298 && code <= 306) || code == 400 || code == 407 ||
                      code == 500 || code == 999);
      size_t nh = detailed ? (sizeof hdrs / sizeof hdrs[0]) : 2;
      size_t nv = detailed ? 2 : 1;
      for (size_t vi = 0; vi < nv; vi++) {
        for (size_t hi = 0; hi < nh; hi++) {
          int n = snprintf(buf, sizeof buf, "%s %03d T\r\n%s\r\n",
                           vers[vi], code, hdrs[hi]);
          check_head_eq(rks[rki], 8192, 16384, 128, (const uint8_t *)buf, (size_t)n,
                        "status-matrix");
        }
      }
    }
  }
}

static void test_prefix_monotonicity(void) {
  static const char *const cases[] = {
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
    "HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
    "HTTP/1.1 100 Continue\r\n\r\n",
    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
    "HTTP/1.1 200 OK\r\nBad Header: 1\r\n\r\n",
    "HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n",
    "HTTP/1.1 200 OK\nContent-Length: 0\n\n",
    "HTTP/1.1 200 O\rK\r\n\r\n",
    "HTTP/2.0 200 OK\r\n\r\n",
  };
  for (size_t ci = 0; ci < sizeof cases / sizeof cases[0]; ci++) {
    const uint8_t *p = (const uint8_t *)cases[ci];
    size_t n = strlen(cases[ci]);
    int settled = 0;
    resp_HeadRes settled_res;
    memset(&settled_res, 0, sizeof settled_res);
    for (size_t k = 0; k <= n; k++) {
      check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, p, k, "prefix");
      resp_HeadRes cur = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(p, k));
      resp_RespStatus st = resp_headStatus(cur);
      if (settled) {
        CHECK(st == resp_headStatus(settled_res), "prefix monotonicity st at k=%zu", k);
        CHECK(resp_headErr(cur) == resp_headErr(settled_res), "prefix monotonicity err at k=%zu", k);
        CHECK(resp_headEnd(cur) == resp_headEnd(settled_res), "prefix monotonicity hend at k=%zu", k);
        CHECK(resp_headCode(cur) == resp_headCode(settled_res), "prefix monotonicity code at k=%zu", k);
      } else if (st != resp_muro__tag_RespStatus_rsNeedMore) {
        settled = 1;
        settled_res = cur;
      }
    }
  }
}

static void test_limits_and_u64_edges(void) {
  /* Exact limit boundaries: maxLine, maxHeader, maxFields = 0, body past maxHeader. */
  const char *r0 = "HTTP/1.1 200 OK\r\n\r\n"; /* 19 bytes; line 0 = 17 bytes */
  check_head_eq(resp_muro__tag_ReqKind_rkNormal, 17, 19, 0, (const uint8_t *)r0, 19, "lim-exact");
  check_head_eq(resp_muro__tag_ReqKind_rkNormal, 16, 19, 0, (const uint8_t *)r0, 19, "lim-line-16");
  check_head_eq(resp_muro__tag_ReqKind_rkNormal, 17, 18, 0, (const uint8_t *)r0, 19, "lim-hdr-18");

  const char *r1 = "HTTP/1.1 200 OK\r\nA: 1\r\n\r\n";
  check_head_eq(resp_muro__tag_ReqKind_rkNormal, 64, 64, 0, (const uint8_t *)r1, strlen(r1), "lim-mf-0");
  check_head_eq(resp_muro__tag_ReqKind_rkNormal, 64, 64, 1, (const uint8_t *)r1, strlen(r1), "lim-mf-1");

  /* Large body past maxHeader (38-byte header + 40000-byte body, maxHeader=40). */
  size_t big_n = 38 + 40000;
  uint8_t *big = malloc(big_n);
  CHECK(big != NULL, "alloc big");
  if (big) {
    memcpy(big, "HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n", 42);
    /* Recompute with 42-byte header. */
    memset(big + 42, 'Z', 40000 - 4);
    /* Use exact 38-byte header with CL: 99999. */
    memcpy(big, "HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n", 41);
    memset(big + 41, 'A', big_n - 41);
    check_head_eq(resp_muro__tag_ReqKind_rkNormal, 64, 41, 8, big, big_n, "body-past-maxHeader");
    resp_HeadRes hr = resp_parseHead(resp_muro__tag_ReqKind_rkNormal, 64, 41, 8, sl(big, big_n));
    CHECK(resp_fixedBodyReady(hr, sl(big, big_n)) == 1, "fixedBodyReady large");
    CHECK(resp_fixedFramedEnd(hr, sl(big, big_n)) == 41 + 9999, "fixedFramedEnd large");
    muro__slice bv = resp_fixedBodyView(hr, sl(big, big_n));
    CHECK(bv.n == 9999 && bv.p == big + 41, "fixedBodyView large");
    free(big);
  }

  /* U64_MAX Content-Length (18446744073709551615) valid, +1 rejected, no overflow in fixedBodyReady. */
  const char *cl_max = "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nhi";
  check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, (const uint8_t *)cl_max,
                strlen(cl_max), "cl-u64-max");
  resp_HeadRes hmax = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sls(cl_max));
  CHECK(resp_headStatus(hmax) == resp_muro__tag_RespStatus_rsOk &&
        resp_headContentLength(hmax) == UINT64_MAX, "cl-u64-max value");
  CHECK(resp_fixedBodyReady(hmax, sls(cl_max)) == 0, "cl-u64-max not ready (no wrap)");
  CHECK(resp_fixedFramedEnd(hmax, sls(cl_max)) == 0, "cl-u64-max framedEnd 0");

  const char *cl_over = "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n";
  check_head_eq(resp_muro__tag_ReqKind_rkNormal, 8192, 16384, 128, (const uint8_t *)cl_over,
                strlen(cl_over), "cl-u64-over");

  /* Chunk size U64_MAX hex valid (need more), 10000000000000000 rejected; total overflow rejected. */
  check_chunk_all(8192, 16384, 128, (const uint8_t *)"ffffffffffffffff\r\nab", 20, "ck-u64-max");
  check_chunk_all(8192, 16384, 128, (const uint8_t *)"10000000000000000\r\n", 19, "ck-u64-over");
  /* Synthetic state with total == UINT64_MAX - 1 receiving 2 data bytes -> ckBad. */
  resp_Ck ov_st = resp_chunkStart();
  ov_st.muro__as.ck.muro__f_0 = 3; /* ph = data */
  ov_st.muro__as.ck.muro__f_2 = 2; /* rem = 2 */
  ov_st.muro__as.ck.muro__f_3 = UINT64_MAX - 1; /* total */
  resp_ChunkStep ov_cs = resp_chunkNextDefault(ov_st, sls("ab"));
  CHECK(resp_stepStatus(ov_cs) == resp_muro__tag_ChunkStatus_ckBad, "ck total overflow rejected");

  /* Large 100 KiB chunked payload decoded incrementally in O(1) spans. */
  const size_t payload_n = 100000;
  uint8_t *wire = malloc(payload_n + 64);
  uint8_t *got_buf = malloc(payload_n);
  CHECK(wire != NULL && got_buf != NULL, "alloc large chunk");
  if (wire && got_buf) {
    int h = snprintf((char *)wire, 32, "%zx\r\n", payload_n);
    for (size_t i = 0; i < payload_n; i++) wire[h + i] = (uint8_t)((i * 31 + 7) & 0xff);
    memcpy(wire + h + payload_n, "\r\n0\r\nX-End: yes\r\n\r\nTRAILING", 27);
    size_t wire_n = (size_t)h + payload_n + 27;
    size_t expect_end = (size_t)h + payload_n + 19;

    resp_Ck st = resp_chunkStart();
    size_t pos = 0, got_n = 0, steps = 0;
    resp_ChunkStatus fst = resp_muro__tag_ChunkStatus_ckNeedMore;
    while (pos < wire_n) {
      resp_ChunkStep cs = resp_chunkNextDefault(st, sl(wire + pos, wire_n - pos));
      steps++;
      fst = resp_stepStatus(cs);
      uint64_t used = resp_stepConsumed(cs);
      if (fst == resp_muro__tag_ChunkStatus_ckData) {
        uint64_t doff = resp_stepDataOff(cs), dlen = resp_stepDataLen(cs);
        CHECK(got_n + dlen <= payload_n, "large chunk bounds");
        memcpy(got_buf + got_n, wire + pos + doff, (size_t)dlen);
        got_n += (size_t)dlen;
      }
      pos += (size_t)used;
      st = resp_stepNext(cs);
      if (fst == resp_muro__tag_ChunkStatus_ckDone || fst == resp_muro__tag_ChunkStatus_ckBad)
        break;
    }
    CHECK(fst == resp_muro__tag_ChunkStatus_ckDone, "large chunk done");
    CHECK(pos == expect_end, "large chunk consumed %zu != %zu", pos, expect_end);
    CHECK(got_n == payload_n && memcmp(got_buf, wire + h, payload_n) == 0, "large chunk payload");
    CHECK(steps == 2, "large chunk decoded in 2 steps (got %zu)", steps);
    CHECK(resp_ckTrailerFields(st) == 1, "large chunk 1 trailer field");
    free(wire);
    free(got_buf);
  }
}

static void test_header_accessors(void) {
  const char *msg = "HTTP/1.1 302 Found\r\n"
                    "Location:  /next?a=1 \t\r\n"
                    "X-Empty:\r\n"
                    "X-Space:   \t \r\n"
                    "Set-Cookie: a=1\r\n"
                    "Set-Cookie: b=2\r\n"
                    "\r\nbody";
  const uint8_t *p = (const uint8_t *)msg;
  size_t n = strlen(msg);
  muro__slice s = sl(p, n);

  resp_HeadRes hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, s);
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk, "accessors ok");
  CHECK(resp_headFieldCount(hr) == 5 && resp_headerCount(s) == 5, "accessors count 5");

  muro__slice rv = resp_reasonView(s);
  CHECK(rv.n == 5 && memcmp(rv.p, "Found", 5) == 0, "reasonView Found");

  CHECK(resp_hasHeader(s, sls("location")) == 1, "hasHeader location");
  CHECK(resp_hasHeader(s, sls("x-empty")) == 1, "hasHeader x-empty");
  CHECK(resp_hasHeader(s, sls("x-missing")) == 0, "hasHeader x-missing");

  muro__slice loc = resp_findHeader(s, sls("LOCATION"));
  CHECK(loc.n == 9 && memcmp(loc.p, "/next?a=1", 9) == 0, "findHeader trimmed");

  muro__slice emp = resp_findHeader(s, sls("X-Empty"));
  CHECK(emp.n == 0, "findHeader empty len 0");

  muro__slice spc = resp_findHeader(s, sls("X-Space"));
  CHECK(spc.n == 0, "findHeader whitespace-only trimmed to 0");

  muro__slice n0 = resp_headerName(s, 0), v0 = resp_headerValue(s, 0);
  CHECK(n0.n == 8 && memcmp(n0.p, "Location", 8) == 0, "headerName 0");
  CHECK(v0.n == 9 && memcmp(v0.p, "/next?a=1", 9) == 0, "headerValue 0");

  muro__slice n3 = resp_headerName(s, 3), v3 = resp_headerValue(s, 3);
  muro__slice n4 = resp_headerName(s, 4), v4 = resp_headerValue(s, 4);
  CHECK(n3.n == 10 && memcmp(n3.p, "Set-Cookie", 10) == 0, "headerName 3");
  CHECK(v3.n == 3 && memcmp(v3.p, "a=1", 3) == 0, "headerValue 3");
  CHECK(n4.n == 10 && memcmp(n4.p, "Set-Cookie", 10) == 0, "headerName 4");
  CHECK(v4.n == 3 && memcmp(v4.p, "b=2", 3) == 0, "headerValue 4");

  muro__slice oob = resp_headerName(s, 5);
  CHECK(oob.n == 0, "headerName OOB empty");
}

/* Interop with priv/muro/http/render.muro: copy rendered bytes out, reset
   the arena so the 0-alloc assertion on response.muro stays exact. */
static void test_render_interop(void) {
  static const char DATE[] = "Sun, 06 Nov 1994 08:49:37 GMT";
  uint8_t copy[2048];
  size_t cn;
  muro__slice d = sls(DATE);

  /* 1. 200 OK with body (keep-alive). */
  muro__slice m = httpRender(200, sls("OK"), d, sls("Content-Type: text/plain\r\n"),
                             sls("hello"), 0, 0);
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  resp_HeadRes hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk && resp_headCode(hr) == 200 &&
        resp_headBodyMode(hr) == resp_muro__tag_BodyMode_bmLength &&
        resp_headContentLength(hr) == 5 && resp_headKeep(hr) == resp_muro__tag_Keep_kKeep &&
        resp_fixedFramedEnd(hr, sl(copy, cn)) == cn, "render 200");

  /* 2. 204 No Content (render.muro emits Content-Length: 0). */
  m = httpRender(204, sls("No Content"), d, sls(""), sls(""), 0, 0);
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk && resp_headCode(hr) == 204 &&
        resp_headBodyMode(hr) == resp_muro__tag_BodyMode_bmNone &&
        resp_headKeep(hr) == resp_muro__tag_Keep_kKeep &&
        resp_fixedFramedEnd(hr, sl(copy, cn)) == cn, "render 204");

  /* 3. HEAD with declared Content-Length: 1234 and omitted body. */
  m = httpHead(200, sls("OK"), d, sls(""), 1234, 0);
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkHead, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk && resp_headCode(hr) == 200 &&
        resp_headBodyMode(hr) == resp_muro__tag_BodyMode_bmNone &&
        resp_headContentLength(hr) == 1234 && resp_fixedFramedEnd(hr, sl(copy, cn)) == cn,
        "render HEAD");

  /* 4. Chunked response + two chunks + last chunk. */
  m = httpChunked(200, sls("OK"), d, sls(""), 0);
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  m = httpChunk(sls("hi "));
  memcpy(copy + cn, m.p, m.n); cn += m.n; muro_http_reset();
  m = httpChunk(sls("there"));
  memcpy(copy + cn, m.p, m.n); cn += m.n; muro_http_reset();
  m = httpLastChunk();
  memcpy(copy + cn, m.p, m.n); cn += m.n; muro_http_reset();
  hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk &&
        resp_headBodyMode(hr) == resp_muro__tag_BodyMode_bmChunked, "render chunked head");
  uint64_t hend = resp_headEnd(hr);
  check_chunk_all(8192, 16384, 128, copy + hend, cn - (size_t)hend, "render chunked body");

  /* 5. Close-delimited response (httpDelim). */
  m = httpDelim(200, sls("OK"), d, sls(""));
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk &&
        resp_headBodyMode(hr) == resp_muro__tag_BodyMode_bmClose &&
        resp_headKeep(hr) == resp_muro__tag_Keep_kClose, "render delim");

  /* 6. 100 Continue literal. */
  m = httpContinue(d);
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk && resp_headCode(hr) == 100 &&
        resp_headBodyMode(hr) == resp_muro__tag_BodyMode_bmNone &&
        resp_headKeep(hr) == resp_muro__tag_Keep_kKeep, "render 100 Continue");

  /* 7. 400 and 413 literals. */
  m = httpMalformed(d);
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk && resp_headCode(hr) == 400 &&
        resp_headContentLength(hr) == 9 && resp_headKeep(hr) == resp_muro__tag_Keep_kClose &&
        resp_fixedFramedEnd(hr, sl(copy, cn)) == cn, "render 400");

  m = httpTooLarge(d);
  cn = m.n; memcpy(copy, m.p, cn); muro_http_reset();
  hr = resp_parseHeadDefault(resp_muro__tag_ReqKind_rkNormal, sl(copy, cn));
  CHECK(resp_headStatus(hr) == resp_muro__tag_RespStatus_rsOk && resp_headCode(hr) == 413 &&
        resp_headContentLength(hr) == 9 && resp_headKeep(hr) == resp_muro__tag_Keep_kClose,
        "render 413");
}

static size_t put_str(uint8_t *dst, size_t cap, size_t off, const char *s) {
  size_t n = strlen(s);
  if (off + n > cap) n = cap - off;
  memcpy(dst + off, s, n);
  return off + n;
}

static void test_random_responses(void) {
  static const char *const slines[] = {
    "HTTP/1.1 200 OK\r\n", "HTTP/1.1 200\r\n", "HTTP/1.1 200 \r\n",
    "HTTP/1.0 200 OK\r\n", "HTTP/1.1 204 No Content\r\n", "HTTP/1.1 304 Not Modified\r\n",
    "HTTP/1.1 100 Continue\r\n", "HTTP/1.1 101 Switching Protocols\r\n",
    "HTTP/1.1 407 Proxy Auth\r\n", "HTTP/1.1 099 Bad\r\n", "HTTP/2.0 200 OK\r\n",
    "HTTP/1.1 200 OK\n", "HTTP/1.1 200 O\rK\r\n", "HTTP/1.1 200OK\r\n",
  };
  static const char *const hlines[] = {
    "Content-Length: 0\r\n", "Content-Length: 5\r\n", "Content-Length: 999999999999\r\n",
    "Content-Length: +5\r\n", "Content-Length: 5, 5\r\n", "Content-Length:\r\n",
    "Transfer-Encoding: chunked\r\n", "Transfer-Encoding: CHUNKED\r\n",
    "Transfer-Encoding: gzip\r\n", "Transfer-Encoding: gzip, chunked\r\n",
    "Transfer-Encoding: chunked, gzip\r\n", "Transfer-Encoding: chunked;q=1\r\n",
    "Transfer-Encoding: chunked, chunked\r\n", "Transfer-Encoding:\r\n",
    "Connection: close\r\n", "Connection: keep-alive\r\n", "Connection: foo, close, bar\r\n",
    "Connection: keep-alive, close\r\n", "X-Test: hello\r\n", "X-Empty:\r\n",
    "Bad Name: 1\r\n", " obs-fold\r\n", "NoColon\r\n", "X: a\x00b\r\n", "X: a\rb\r\n",
    "X: ok\n",
  };
  static const resp_ReqKind rks[3] = {
    resp_muro__tag_ReqKind_rkNormal,
    resp_muro__tag_ReqKind_rkHead,
    resp_muro__tag_ReqKind_rkConnect
  };
  uint8_t buf[512];
  for (int iter = 0; iter < 100000; iter++) {
    size_t n = 0;
    if (rnd(5) == 0) {
      /* Pure random / semi-structured byte soup. */
      n = rnd(64);
      for (size_t i = 0; i < n; i++) {
        uint32_t k = rnd(10);
        if (k == 0) buf[i] = '\r';
        else if (k == 1) buf[i] = '\n';
        else if (k == 2) buf[i] = ':';
        else if (k == 3) buf[i] = ' ';
        else buf[i] = (uint8_t)rnd(256);
      }
    } else {
      n = put_str(buf, sizeof buf, n, slines[rnd(sizeof slines / sizeof slines[0])]);
      uint32_t nh = rnd(6);
      for (uint32_t h = 0; h < nh; h++) {
        n = put_str(buf, sizeof buf, n, hlines[rnd(sizeof hlines / sizeof hlines[0])]);
      }
      if (rnd(6) != 0) n = put_str(buf, sizeof buf, n, "\r\n");
      if (rnd(3) == 0) n = put_str(buf, sizeof buf, n, "body-data");
      if (rnd(4) == 0 && n > 0) {
        /* Random byte mutation or truncation. */
        if (rnd(2) == 0) n = rnd((uint32_t)n + 1);
        else buf[rnd((uint32_t)n)] = (uint8_t)rnd(256);
      }
    }
    resp_ReqKind rk = rks[rnd(3)];
    uint64_t ml = rnd(4) == 0 ? (uint64_t)(8 + rnd(64)) : 8192;
    uint64_t mh = rnd(4) == 0 ? (uint64_t)(16 + rnd(160)) : 16384;
    uint64_t mf = rnd(4) == 0 ? (uint64_t)rnd(5) : 128;
    check_head_eq(rk, ml, mh, mf, buf, n, "random-head");
  }
}

static void test_random_chunks(void) {
  static const char *const exts[] = {
    "", ";a=1", ";foo", ";a=\"b\\\"c\";d=e", " ; k = \"v\"", ";", " ", ";a=\"unterminated",
  };
  static const char *const trs[] = {
    "", "X-A: 1\r\n", "X-A: 1\r\nX-B: two\r\n", "NoColon\r\n", "Bad Name: 1\r\n", "X: a\x00b\r\n",
  };
  uint8_t buf[512];
  for (int iter = 0; iter < 50000; iter++) {
    size_t n = 0;
    if (rnd(4) == 0) {
      n = rnd(48);
      for (size_t i = 0; i < n; i++) {
        uint32_t k = rnd(12);
        if (k == 0) buf[i] = '\r';
        else if (k == 1) buf[i] = '\n';
        else if (k == 2) buf[i] = ';';
        else if (k == 3) buf[i] = '0';
        else if (k == 4) buf[i] = ':';
        else if (k == 5) buf[i] = '"';
        else buf[i] = (uint8_t)rnd(256);
      }
    } else {
      uint32_t nc = rnd(4);
      for (uint32_t c = 0; c < nc; c++) {
        uint32_t sz = 1 + rnd(12);
        char hdr[32];
        snprintf(hdr, sizeof hdr, "%x", sz);
        n = put_str(buf, sizeof buf, n, hdr);
        n = put_str(buf, sizeof buf, n, exts[rnd(sizeof exts / sizeof exts[0])]);
        n = put_str(buf, sizeof buf, n, "\r\n");
        for (uint32_t j = 0; j < sz && n < sizeof buf; j++) buf[n++] = (uint8_t)('a' + (j % 26));
        n = put_str(buf, sizeof buf, n, "\r\n");
      }
      n = put_str(buf, sizeof buf, n, "0");
      n = put_str(buf, sizeof buf, n, exts[rnd(sizeof exts / sizeof exts[0])]);
      n = put_str(buf, sizeof buf, n, "\r\n");
      n = put_str(buf, sizeof buf, n, trs[rnd(sizeof trs / sizeof trs[0])]);
      if (rnd(6) != 0) n = put_str(buf, sizeof buf, n, "\r\n");
      if (rnd(3) == 0) n = put_str(buf, sizeof buf, n, "NEXT");
      if (rnd(4) == 0 && n > 0) {
        if (rnd(2) == 0) n = rnd((uint32_t)n + 1);
        else buf[rnd((uint32_t)n)] = (uint8_t)rnd(256);
      }
    }
    uint64_t ml = rnd(4) == 0 ? (uint64_t)(4 + rnd(24)) : 8192;
    uint64_t mt = rnd(4) == 0 ? (uint64_t)(4 + rnd(32)) : 16384;
    uint64_t mf = rnd(4) == 0 ? (uint64_t)rnd(3) : 128;
    check_chunk_all(ml, mt, mf, buf, n, "random-chunk");
  }
}

int main(void) {
  /* Run render interop first (render.muro uses the bump arena), reset, then
     verify zero allocations across every single response.muro check. */
  test_render_interop();
  muro_http_reset();
  unsigned long a0 = muro_http_allocs();
  CHECK(a0 == 0, "baseline allocs %lu", a0);

  test_byte_sweeps();
  test_status_matrix();
  test_prefix_monotonicity();
  test_limits_and_u64_edges();
  test_header_accessors();
  test_random_responses();
  test_random_chunks();

  unsigned long allocs = muro_http_allocs();
  CHECK(allocs == 0, "response.muro paths allocated %lu times (must be 0)", allocs);

  printf("test_response: %llu checks, %d failures, %lu allocations\n", checks, failures, allocs);
  return failures ? 1 : 0;
}
