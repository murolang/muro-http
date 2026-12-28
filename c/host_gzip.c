/* Gzip content-coding. Negotiation is RFC 9110 section 12.5.3 and
   section 12.4.2, with OWS allowed around ';' and around '=' in a
   parameter. q is matched without regard to case. The weight
   production in the RFC writes "q=" as one token, so a strict
   reading leaves no space there. This parser still allows that
   space: gzip ; q = 0.8 is q=0.8. A member with more than one q
   parameter (gzip;q=0.5;q=0.8) is malformed. That member is
   skipped and is not an explicit gzip, the same as an invalid
   qvalue, so a later * can still match.

   One worker owns one compressor. There is no cache of compressed
   bodies. A result that is not smaller than the original is
   discarded.

   Built with MURO_HTTP_LIBDEFLATE: the compressor is libdeflate.
   Each body is one libdeflate_gzip_compress into a buffer of
   libdeflate_gzip_compress_bound bytes. gzip_level 1..9 is the
   libdeflate level.

   Built without it: the compressor is a z_stream. deflateReset runs
   before each request. deflateInit2 uses windowBits 15+16 (a gzip
   wrapper), memLevel 8, and Z_DEFAULT_STRATEGY. The output buffer
   is deflateBound plus 32 bytes. One deflate with Z_FINISH fills
   it. gzip_level 1..9 is the zlib level. */

#include "host_gzip.h"

#include <stdlib.h>
#include <string.h>
#ifdef MURO_HTTP_LIBDEFLATE
#include <libdeflate.h>
#else
#include <zlib.h>
#endif

enum { GZIP_ABS_MAX = 8 * 1024 * 1024 };

typedef struct HostGzip {
  int on;
  int min_bytes;
  int level;
#ifdef MURO_HTTP_LIBDEFLATE
  struct libdeflate_compressor *comp;
#else
  z_stream strm;
  int ready;
#endif
  uint8_t *body;
  size_t body_cap;
  uint8_t *hdr;
  size_t hdr_cap;
} HostGzip;

static HostGzip *live;

static int name_eq(const uint8_t *p, size_t n, const char *lit) {
  size_t i;
  size_t m = strlen(lit);
  if (n != m) return 0;
  for (i = 0; i < n; i++) {
    unsigned char c = p[i];
    if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
    if (c != (unsigned char)lit[i]) return 0;
  }
  return 1;
}

static int is_ows(unsigned char c) { return c == ' ' || c == '\t'; }

static int is_tchar(unsigned char c) {
  if (c >= 'a' && c <= 'z') return 1;
  if (c >= 'A' && c <= 'Z') return 1;
  if (c >= '0' && c <= '9') return 1;
  return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' ||
         c == '+' || c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' ||
         c == '~';
}

static const uint8_t *skip_ows(const uint8_t *p, const uint8_t *end) {
  while (p < end && is_ows(*p)) p++;
  return p;
}

/* qvalue is 0[.ddd] or 1[.000], at most three fraction digits.
   Returns the first byte after the qvalue, or NULL. *millis is
   0..1000. */
static const uint8_t *parse_qvalue(const uint8_t *p, const uint8_t *end, int *millis) {
  int frac;
  int nd;
  if (p >= end) return NULL;
  if (*p == '0') {
    p++;
    *millis = 0;
    if (p < end && *p == '.') {
      p++;
      frac = 0;
      nd = 0;
      while (nd < 3 && p < end && *p >= '0' && *p <= '9') {
        frac = frac * 10 + (*p - '0');
        p++;
        nd++;
      }
      if (p < end && *p >= '0' && *p <= '9') return NULL;
      while (nd < 3) {
        frac *= 10;
        nd++;
      }
      *millis = frac;
    }
    return p;
  }
  if (*p == '1') {
    int z = 0;
    p++;
    *millis = 1000;
    if (p < end && *p == '.') {
      p++;
      while (z < 3 && p < end && *p == '0') {
        p++;
        z++;
      }
      if (p < end && *p >= '0' && *p <= '9') return NULL;
    }
    return p;
  }
  return NULL;
}

static const uint8_t *parse_quoted(const uint8_t *p, const uint8_t *end) {
  if (p >= end || *p != '"') return NULL;
  p++;
  while (p < end) {
    if (*p == '"') return p + 1;
    if (*p == '\\') {
      p++;
      if (p >= end) return NULL;
    }
    if (*p == '\r' || *p == '\n') return NULL;
    p++;
  }
  return NULL;
}

typedef struct AeAcc {
  int gzip_set;
  int gzip_q;
  int star_set;
  int star_q;
} AeAcc;

static void ae_note(AeAcc *a, const uint8_t *tok, size_t n, int q) {
  int gzip = name_eq(tok, n, "gzip") || name_eq(tok, n, "x-gzip");
  int star = n == 1 && tok[0] == '*';
  if (gzip) {
    a->gzip_set = 1;
    if (q > a->gzip_q) a->gzip_q = q;
  } else if (star) {
    a->star_set = 1;
    if (q > a->star_q) a->star_q = q;
  }
}

static int ae_yes(const AeAcc *a) {
  if (a->gzip_set) return a->gzip_q > 0;
  if (a->star_set) return a->star_q > 0;
  return 0;
}

/* One field value. Members are comma-separated. A bad member,
   including one with two q parameters, is skipped and does not
   count as an explicit gzip. */
static void ae_feed(AeAcc *a, const uint8_t *v, size_t n) {
  const uint8_t *p = v;
  const uint8_t *end = v + n;
  if (!v) return;
  while (p < end) {
    const uint8_t *tok;
    size_t tok_n;
    int q = 1000;
    int bad = 0;
    int saw_q = 0;
    p = skip_ows(p, end);
    if (p >= end) break;
    if (*p == ',') {
      p++;
      continue;
    }
    tok = p;
    while (p < end && is_tchar(*p)) p++;
    tok_n = (size_t)(p - tok);
    if (tok_n == 0) {
      while (p < end && *p != ',') p++;
      if (p < end) p++;
      continue;
    }
    while (p < end && *p != ',') {
      const uint8_t *ns;
      size_t nn;
      int is_q;
      p = skip_ows(p, end);
      if (p >= end || *p == ',') break;
      if (*p != ';') {
        bad = 1;
        break;
      }
      p = skip_ows(p + 1, end);
      ns = p;
      while (p < end && is_tchar(*p)) p++;
      nn = (size_t)(p - ns);
      if (nn == 0) {
        bad = 1;
        break;
      }
      is_q = name_eq(ns, nn, "q");
      p = skip_ows(p, end);
      if (p >= end || *p != '=') {
        bad = 1;
        break;
      }
      p = skip_ows(p + 1, end);
      if (is_q) {
        int millis = 0;
        const uint8_t *np;
        if (saw_q) {
          bad = 1;
          break;
        }
        np = parse_qvalue(p, end, &millis);
        if (!np) {
          bad = 1;
          break;
        }
        saw_q = 1;
        q = millis;
        p = np;
      } else if (p < end && *p == '"') {
        const uint8_t *np = parse_quoted(p, end);
        if (!np) {
          bad = 1;
          break;
        }
        p = np;
      } else {
        const uint8_t *vs = p;
        while (p < end && is_tchar(*p)) p++;
        if (p == vs) {
          bad = 1;
          break;
        }
      }
    }
    if (bad) {
      while (p < end && *p != ',') p++;
    } else {
      ae_note(a, tok, tok_n, q);
    }
    if (p < end && *p == ',') p++;
  }
}

int host_gzip_accepts(const uint8_t *v, size_t n) {
  AeAcc a;
  memset(&a, 0, sizeof a);
  ae_feed(&a, v, n);
  return ae_yes(&a);
}

static void ae_from_request(AeAcc *a, const MuroHttpRequest *req) {
  const uint8_t *p;
  size_t n;
  size_t i = 0;
  if (!req || !req->buf) return;
  p = req->buf;
  n = req->buf_n;
  while (i + 1 < n && !(p[i] == '\r' && p[i + 1] == '\n')) i++;
  if (i + 1 >= n) return;
  i += 2;
  while (i + 1 < n) {
    size_t ls;
    size_t colon;
    size_t vs;
    if (p[i] == '\r' && p[i + 1] == '\n') break;
    ls = i;
    while (i + 1 < n && !(p[i] == '\r' && p[i + 1] == '\n')) {
      if (p[i] == '\n' || p[i] == '\r') return;
      i++;
    }
    if (i + 1 >= n) return;
    colon = ls;
    while (colon < i && p[colon] != ':') colon++;
    if (colon > ls && colon < i && name_eq(p + ls, colon - ls, "accept-encoding")) {
      vs = colon + 1;
      while (vs < i && is_ows(p[vs])) vs++;
      ae_feed(a, p + vs, i - vs);
    }
    i += 2;
  }
}

static int status_has_body(int status) {
  if (status < 200 || status > 599) return 0;
  if (status == 204 || status == 205 || status == 206 || status == 304 || status == 416) return 0;
  return 1;
}

/* 1 a full CRLF line, 0 no more bytes, -1 malformed. */
static int next_line(const uint8_t *h, size_t n, size_t i, size_t *ls, size_t *le, size_t *next) {
  size_t j;
  if (i >= n) return 0;
  for (j = i; j + 1 < n; j++) {
    if (h[j] == '\r' && h[j + 1] == '\n') {
      if (j == i) return -1;
      *ls = i;
      *le = j;
      *next = j + 2;
      return 1;
    }
    if (h[j] == '\n' || h[j] == '\r') return -1;
  }
  return -1;
}

static int line_name(const uint8_t *h, size_t ls, size_t le, const char *name, size_t *vs, size_t *ve) {
  size_t colon = ls;
  size_t v;
  while (colon < le && h[colon] != ':') {
    if (is_ows(h[colon])) return 0;
    colon++;
  }
  if (colon == ls || colon >= le) return 0;
  if (!name_eq(h + ls, colon - ls, name)) return 0;
  v = colon + 1;
  while (v < le && is_ows(h[v])) v++;
  *vs = v;
  *ve = le;
  return 1;
}

static int block_has(const uint8_t *h, size_t n, const char *name) {
  size_t i = 0;
  if (!h || n == 0) return 0;
  while (i < n) {
    size_t ls, le, next, vs, ve;
    int rc = next_line(h, n, i, &ls, &le, &next);
    if (rc <= 0) return rc < 0 ? -1 : 0;
    if (line_name(h, ls, le, name, &vs, &ve)) return 1;
    i = next;
  }
  return 0;
}

static int token_eq_span(const uint8_t *p, size_t n, const char *lit) {
  size_t a = 0;
  size_t b = n;
  while (a < b && is_ows(p[a])) a++;
  while (b > a && is_ows(p[b - 1])) b--;
  return name_eq(p + a, b - a, lit);
}

/* Comma-separated tokens. 1 if no-transform is one of them. -1 if
   the block is malformed. */
static int cache_no_transform(const uint8_t *h, size_t n) {
  size_t i = 0;
  int saw = 0;
  if (!h || n == 0) return 0;
  while (i < n) {
    size_t ls, le, next, vs, ve, k;
    int rc = next_line(h, n, i, &ls, &le, &next);
    if (rc <= 0) return rc < 0 ? -1 : saw;
    if (line_name(h, ls, le, "cache-control", &vs, &ve)) {
      k = vs;
      while (k < ve) {
        size_t ts = k;
        size_t te;
        while (k < ve && h[k] != ',') k++;
        te = k;
        while (ts < te && is_ows(h[ts])) ts++;
        while (te > ts && is_ows(h[te - 1])) te--;
        {
          size_t cut = ts;
          while (cut < te && h[cut] != '=' && !is_ows(h[cut])) cut++;
          if (name_eq(h + ts, cut - ts, "no-transform")) saw = 1;
        }
        if (k < ve && h[k] == ',') k++;
      }
    }
    i = next;
  }
  return saw;
}

static int compressible_type(const uint8_t *v, size_t n) {
  size_t i = 0;
  size_t end;
  size_t plus;
  while (i < n && is_ows(v[i])) i++;
  end = i;
  while (end < n && v[end] != ';') end++;
  while (end > i && is_ows(v[end - 1])) end--;
  if (end <= i) return 0;
  if (end - i >= 6 && name_eq(v + i, 5, "text/") && v[i + 5] != ';') {
    /* event-stream is a live byte stream. gzip would break it. */
    if (name_eq(v + i, end - i, "text/event-stream")) return 0;
    return 1;
  }
  if (name_eq(v + i, end - i, "application/json")) return 1;
  if (name_eq(v + i, end - i, "application/javascript")) return 1;
  if (name_eq(v + i, end - i, "application/xml")) return 1;
  if (name_eq(v + i, end - i, "application/xhtml+xml")) return 1;
  if (name_eq(v + i, end - i, "image/svg+xml")) return 1;
  plus = end;
  while (plus > i && v[plus - 1] != '+') plus--;
  if (plus > i && plus < end) {
    if (name_eq(v + plus, end - plus, "json") || name_eq(v + plus, end - plus, "xml")) return 1;
  }
  return 0;
}

/* 1 compressible, 0 not, -1 malformed block or no type. */
static int response_type_ok(const uint8_t *h, size_t n) {
  size_t i = 0;
  if (!h || n == 0) return 0;
  while (i < n) {
    size_t ls, le, next, vs, ve;
    int rc = next_line(h, n, i, &ls, &le, &next);
    if (rc <= 0) return rc < 0 ? -1 : 0;
    if (line_name(h, ls, le, "content-type", &vs, &ve)) return compressible_type(h + vs, ve - vs);
    i = next;
  }
  return 0;
}

/* 1 if some Vary token is * or accept-encoding. *has is 1 when a
   Vary line exists. -1 malformed. */
static int vary_covered(const uint8_t *h, size_t n, int *has) {
  size_t i = 0;
  *has = 0;
  if (!h || n == 0) return 0;
  while (i < n) {
    size_t ls, le, next, vs, ve, k;
    int rc = next_line(h, n, i, &ls, &le, &next);
    if (rc <= 0) return rc < 0 ? -1 : 0;
    if (line_name(h, ls, le, "vary", &vs, &ve)) {
      *has = 1;
      k = vs;
      while (k < ve) {
        size_t ts = k;
        size_t te;
        while (k < ve && h[k] != ',') k++;
        te = k;
        if (token_eq_span(h + ts, te - ts, "*") || token_eq_span(h + ts, te - ts, "accept-encoding"))
          return 1;
        if (k < ve && h[k] == ',') k++;
      }
    }
    i = next;
  }
  return 0;
}

/* A strong ETag value starts with a DQUOTE. Weak values start with W/. */
static int etag_value_strong(const uint8_t *h, size_t vs, size_t ve) {
  return ve > vs && h[vs] == '"';
}

/* rebuild_headers writes this prefix, the original value, and CRLF. */
enum { WEAK_ETAG_PREFIX_N = 8 };

static size_t weak_etag_line_n(size_t value_n) {
  return (size_t)WEAK_ETAG_PREFIX_N + value_n + 2;
}

/* Bytes added when every strong ETag line is rewritten the way
   rebuild_headers rewrites it. 0 when there is no strong ETag or
   every rewritten line is no longer than the original. */
static size_t etag_weaken_grow(const uint8_t *h, size_t n) {
  size_t i = 0;
  size_t grow = 0;
  if (!h || n == 0) return 0;
  while (i < n) {
    size_t ls, le, next, vs, ve;
    int rc = next_line(h, n, i, &ls, &le, &next);
    if (rc <= 0) return grow;
    if (line_name(h, ls, le, "etag", &vs, &ve) && etag_value_strong(h, vs, ve)) {
      size_t neu = weak_etag_line_n(ve - vs);
      size_t old = (le - ls) + 2;
      if (neu > old) {
        if (grow > SIZE_MAX - (neu - old)) return SIZE_MAX;
        grow += neu - old;
      }
    }
    i = next;
  }
  return grow;
}

static int hdr_add(HostGzip *g, size_t *used, const void *p, size_t n) {
  size_t need;
  uint8_t *nb;
  if (n > SIZE_MAX - *used) return -1;
  need = *used + n;
  if (need > g->hdr_cap) {
    size_t nc = g->hdr_cap ? g->hdr_cap : 256;
    while (nc < need) {
      if (nc > SIZE_MAX / 2) return -1;
      nc *= 2;
    }
    nb = realloc(g->hdr, nc);
    if (!nb) return -1;
    g->hdr = nb;
    g->hdr_cap = nc;
  }
  if (n) memcpy(g->hdr + *used, p, n);
  *used += n;
  return 0;
}

static int add_weak_etag(HostGzip *g, size_t *used, const uint8_t *val, size_t val_n) {
  if (hdr_add(g, used, "ETag: W/", (size_t)WEAK_ETAG_PREFIX_N) < 0) return -1;
  if (hdr_add(g, used, val, val_n) < 0) return -1;
  return hdr_add(g, used, "\r\n", 2);
}

/* Bytes added when a Vary line is inserted or rewritten so that it
   covers Accept-Encoding. 0 when the first Vary line is already
   longer than the replacement. */
static size_t vary_grow(const uint8_t *h, size_t n, int has_vary) {
  size_t i = 0;
  size_t old;
  size_t neu;
  size_t ts;
  size_t te;
  if (!has_vary) return 23;
  if (!h || n == 0) return 23;
  while (i < n) {
    size_t ls, le, next, vs, ve;
    int rc = next_line(h, n, i, &ls, &le, &next);
    if (rc <= 0) return 23;
    if (line_name(h, ls, le, "vary", &vs, &ve)) {
      ts = vs;
      te = ve;
      while (ts < te && is_ows(h[ts])) ts++;
      while (te > ts && is_ows(h[te - 1])) te--;
      old = (le - ls) + 2;
      neu = (ts >= te) ? 23 : (le - ls) + 19;
      if (neu <= old) return 0;
      return neu - old;
    }
    i = next;
  }
  return 23;
}

/* Build the replacement header block into g->hdr. 0 and *out set.
   -1 leaves the caller on the original headers. */
static int rebuild_headers(HostGzip *g, const uint8_t *h, size_t n, int add_vary, int add_ce,
                           const uint8_t **out, size_t *out_n) {
  size_t i = 0;
  size_t used = 0;
  int vary_done = 0;
  uint8_t *copy = NULL;
  if (h && n && g->hdr && (const uint8_t *)h >= g->hdr && (const uint8_t *)h < g->hdr + g->hdr_cap) {
    copy = malloc(n);
    if (!copy) return -1;
    memcpy(copy, h, n);
    h = copy;
  }
  while (h && i < n) {
    size_t ls, le, next, vs, ve;
    int rc = next_line(h, n, i, &ls, &le, &next);
    if (rc <= 0) {
      free(copy);
      return -1;
    }
    if (add_ce && line_name(h, ls, le, "etag", &vs, &ve) && etag_value_strong(h, vs, ve)) {
      if (add_weak_etag(g, &used, h + vs, ve - vs) < 0) {
        free(copy);
        return -1;
      }
    } else if (add_vary && !vary_done && line_name(h, ls, le, "vary", &vs, &ve)) {
      size_t ts = vs;
      size_t te = ve;
      while (ts < te && is_ows(h[ts])) ts++;
      while (te > ts && is_ows(h[te - 1])) te--;
      if (ts >= te) {
        /* Empty field value: do not emit "Vary: , Accept-Encoding". */
        if (hdr_add(g, &used, "Vary: Accept-Encoding\r\n", 23) < 0) {
          free(copy);
          return -1;
        }
      } else if (hdr_add(g, &used, h + ls, le - ls) < 0 ||
                 hdr_add(g, &used, ", Accept-Encoding\r\n", 19) < 0) {
        free(copy);
        return -1;
      }
      vary_done = 1;
    } else if (hdr_add(g, &used, h + ls, next - ls) < 0) {
      free(copy);
      return -1;
    }
    i = next;
  }
  if (add_vary && !vary_done) {
    if (hdr_add(g, &used, "Vary: Accept-Encoding\r\n", 23) < 0) {
      free(copy);
      return -1;
    }
  }
  if (add_ce) {
    if (hdr_add(g, &used, "Content-Encoding: gzip\r\n", 24) < 0) {
      free(copy);
      return -1;
    }
  }
  free(copy);
  *out = g->hdr;
  *out_n = used;
  return 0;
}

static size_t cl_digits(size_t n) {
  size_t d = 1;
  while (n >= 10 && d < 20) {
    n /= 10;
    d++;
  }
  return d;
}

/* Fixed framing outside the reason, the content-length digits, the
   extra block, and the body. See render_direct in c/host_render.c.
   Connection is the longer keep-alive form. */
enum { FRAME_FIXED = 96 };

/* omit_body is HEAD: Content-Length still counts the real body, and
   the body octets are not written. out_cap 0 is a caller that grows
   its buffer. That path still refuses a body above 8 MiB, except
   HEAD, which does not send those octets. */
static int frame_fits(size_t body_n, size_t extra_n, size_t reason_n, size_t out_cap, int omit_body) {
  size_t need;
  size_t payload = omit_body ? 0 : body_n;
  if (out_cap == 0) {
    if (omit_body) return 1;
    return body_n <= (size_t)GZIP_ABS_MAX;
  }
  if (reason_n > out_cap || extra_n > out_cap) return 0;
  need = (size_t)FRAME_FIXED + reason_n + cl_digits(body_n) + extra_n;
  if (need > out_cap) return 0;
  if (payload > out_cap - need) return 0;
  return 1;
}

static int ensure_body(HostGzip *g, size_t cap) {
  uint8_t *nb;
  if (cap <= g->body_cap) return 0;
  nb = realloc(g->body, cap);
  if (!nb) return -1;
  g->body = nb;
  g->body_cap = cap;
  return 0;
}

static int compress_body(HostGzip *g, const uint8_t *body, size_t body_n, size_t *out_n) {
  uint8_t *side = NULL;
#ifdef MURO_HTTP_LIBDEFLATE
  size_t bound;
  size_t n;
#else
  uLong bound;
  size_t cap;
  int zr;
#endif
#ifdef MURO_HTTP_LIBDEFLATE
  if (!g->comp || body_n == 0 || body_n > (size_t)GZIP_ABS_MAX || body_n > 0xffffffffu) return -1;
#else
  if (!g->ready || body_n == 0 || body_n > (size_t)GZIP_ABS_MAX || body_n > 0xffffffffu) return -1;
#endif
  /* The per-worker buffer is the output. A handler body that already
     sits in it is copied aside so the compressor can overwrite it. */
  if (body >= g->body && body < g->body + g->body_cap) {
    side = malloc(body_n);
    if (!side) return -1;
    memcpy(side, body, body_n);
    body = side;
  }
#ifdef MURO_HTTP_LIBDEFLATE
  bound = libdeflate_gzip_compress_bound(g->comp, body_n);
  if (bound == 0 || ensure_body(g, bound) < 0) {
    free(side);
    return -1;
  }
  n = libdeflate_gzip_compress(g->comp, body, body_n, g->body, g->body_cap);
  free(side);
  if (n == 0) return -1;
  *out_n = n;
  return 0;
#else
  if (deflateReset(&g->strm) != Z_OK) {
    deflateEnd(&g->strm);
    g->ready = 0;
    if (deflateInit2(&g->strm, g->level, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
      free(side);
      return -1;
    }
    g->ready = 1;
  }
  bound = deflateBound(&g->strm, (uLong)body_n);
  if (bound > SIZE_MAX - 32) {
    free(side);
    return -1;
  }
  cap = (size_t)bound + 32;
  if (ensure_body(g, cap) < 0) {
    free(side);
    return -1;
  }
  g->strm.next_in = (Bytef *)body;
  g->strm.avail_in = (uInt)body_n;
  g->strm.next_out = g->body;
  g->strm.avail_out = (uInt)cap;
  if (cap > 0xffffffffu) g->strm.avail_out = 0xffffffffu;
  zr = deflate(&g->strm, Z_FINISH);
  free(side);
  if (zr != Z_STREAM_END || g->strm.avail_in != 0) return -1;
  if (g->strm.total_out == 0 || g->strm.total_out > (uLong)cap) return -1;
  *out_n = (size_t)g->strm.total_out;
  return 0;
#endif
}

static size_t reason_len_of(const MuroHttpResponse *resp) {
  if (!resp->reason) return 0;
  return resp->reason_len;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void host_gzip_apply_slow(const MuroHttpRequest *req, MuroHttpResponse *resp, int is_head,
                                 size_t out_cap) {
  const uint8_t *h;
  size_t hn;
  const uint8_t *body;
  size_t body_n;
  size_t zn = 0;
  int ce;
  int cr;
  int nt;
  int typ;
  int covered;
  int has_vary = 0;
  int add_vary;
  int do_zip = 0;
  AeAcc ae;
  const uint8_t *nh = NULL;
  size_t nhn = 0;
  if (!status_has_body(resp->status)) return;
  h = resp->headers ? (const uint8_t *)resp->headers : NULL;
  hn = h ? resp->headers_len : 0;
  body = resp->body;
  body_n = body ? resp->body_len : 0;
  ce = block_has(h, hn, "content-encoding");
  cr = block_has(h, hn, "content-range");
  if (ce < 0 || cr < 0 || ce == 1 || cr == 1) return;
  nt = cache_no_transform(h, hn);
  if (nt != 0) return;
  typ = response_type_ok(h, hn);
  if (typ != 1) return;
  if (!is_head && !frame_fits(body_n, hn, reason_len_of(resp), out_cap, 0)) return;
  covered = vary_covered(h, hn, &has_vary);
  if (covered < 0) return;
  add_vary = covered ? 0 : 1;
  memset(&ae, 0, sizeof ae);
  ae_from_request(&ae, req);
  if (!is_head && body_n > 0 && ae_yes(&ae)) {
    if (compress_body(live, body, body_n, &zn) == 0 && zn < body_n) {
      size_t grow = add_vary ? vary_grow(h, hn, has_vary) : 0;
      size_t weaken = etag_weaken_grow(h, hn);
      size_t extra;
      if (weaken != SIZE_MAX && hn <= SIZE_MAX - grow && grow + 24 <= SIZE_MAX - weaken &&
          hn <= SIZE_MAX - (grow + 24 + weaken)) {
        extra = hn + grow + 24 + weaken;
        if (frame_fits(zn, extra, reason_len_of(resp), out_cap, 0)) do_zip = 1;
      }
    }
  }
  /* Vary alone must still frame. A miss leaves the handler bytes,
     which is the response the host would have sent with gzip off.
     The compressed path above uses the exact header growth, so a
     tight out_cap can still compress and add Vary when that fits,
     even if a coarse cushion would have refused. */
  if (!do_zip && add_vary) {
    size_t grow = vary_grow(h, hn, has_vary);
    if (hn > SIZE_MAX - grow ||
        !frame_fits(body_n, hn + grow, reason_len_of(resp), out_cap, is_head ? 1 : 0))
      add_vary = 0;
  }
  if (!add_vary && !do_zip) return;
  if (rebuild_headers(live, h, hn, add_vary, do_zip, &nh, &nhn) < 0)
    return;
  /* Recheck the rebuilt header block so a budget miss cannot
     hand host_copy_response a frame that does not fit. */
  if (!frame_fits(do_zip ? zn : body_n, nhn, reason_len_of(resp), out_cap,
                  (!do_zip && is_head) ? 1 : 0))
    return;
  resp->headers = (const char *)nh;
  resp->headers_len = nhn;
  if (do_zip) {
    resp->body = live->body;
    resp->body_len = zn;
  }
}

void host_gzip_apply(const MuroHttpRequest *req, MuroHttpResponse *resp, int is_head, size_t out_cap) {
  size_t body_n;
  if (!live || !live->on || !req || !resp || resp->pull) return;
  body_n = resp->body ? resp->body_len : 0;
  if (live->min_bytes > 0 && body_n < (size_t)live->min_bytes) return;
  host_gzip_apply_slow(req, resp, is_head, out_cap);
}

int host_gzip_install(const MuroHttpConfig *cfg) {
  HostGzip *g;
  int level;
  host_gzip_shutdown();
  if (!cfg || !cfg->gzip) return 0;
  g = calloc(1, sizeof *g);
  if (!g) return -1;
  level = cfg->gzip_level;
  if (level < 1 || level > 9) level = 1;
  g->on = 1;
  g->min_bytes = cfg->gzip_min_bytes < 0 ? 0 : cfg->gzip_min_bytes;
  g->level = level;
#ifdef MURO_HTTP_LIBDEFLATE
  g->comp = libdeflate_alloc_compressor(level);
  if (!g->comp) {
    free(g);
    return -1;
  }
#else
  if (deflateInit2(&g->strm, level, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
    free(g);
    return -1;
  }
  g->ready = 1;
#endif
  live = g;
  return 0;
}

void host_gzip_shutdown(void) {
  if (!live) return;
#ifdef MURO_HTTP_LIBDEFLATE
  libdeflate_free_compressor(live->comp);
#else
  if (live->ready) deflateEnd(&live->strm);
#endif
  free(live->body);
  free(live->hdr);
  free(live);
  live = NULL;
}
