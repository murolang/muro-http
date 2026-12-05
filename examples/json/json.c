/* HttpArena JSON server. GET /json/{count}?m={multiplier} returns the
   first count items of the dataset with total = price * quantity * m.
   GET /baseline2?a=&b= returns a+b as text/plain. GET /delay/{ms}
   answers ms milliseconds later with ms as text/plain: the handler
   sets delay_ms and the host parks the connection on its timer, so
   one worker carries many waiting requests at once. The dataset is
   loaded once at startup. Each JSON response is serialized from that
   table into g_body. The sum uses g_sum. One worker is one process,
   and the host copies those buffers before the next handler call on
   that worker. A pointer into this stack would dangle. There is no
   cache of (count, m) bodies.

   c/muro-json is plain HTTP. c/muro-json-tls is the same handler
   with ALPN http/1.1 only. The json-tls profile listens on 8081.
   GET /ws with Upgrade: websocket echoes each data message. A TLS
   listener does not serve that upgrade. */

#include "muro_http.h"
#ifdef MURO_HTTP_TLS
#include "host_tls.h"
#endif

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME "muro-json"
#define DATASET_DEFAULT "/data/dataset.json"
#define DATASET_MAX (8u * 1024u * 1024u)
#define ITEM_N 50

typedef struct {
  const char *p;
  size_t n;
} Str;

typedef struct {
  int64_t id;
  int64_t price;
  int64_t quantity;
  int64_t score;
  int64_t rcount;
  int active;
  Str name;
  Str category;
  Str *tags;
  int ntags;
} Item;

static Item g_items[ITEM_N];
static int g_nitems;
static char *g_arena;
static size_t g_arena_used;
static size_t g_arena_cap;
static Str *g_tags;
static size_t g_tags_used;
static size_t g_tags_cap;

static uint8_t *g_body;
static size_t g_body_len;
static size_t g_body_cap;

static void dataset_free(void) {
  free(g_arena);
  free(g_tags);
  g_arena = NULL;
  g_tags = NULL;
  g_arena_used = g_arena_cap = 0;
  g_tags_used = g_tags_cap = 0;
  g_nitems = 0;
}

static void body_free(void) {
  free(g_body);
  g_body = NULL;
  g_body_len = g_body_cap = 0;
}

static int parse_i64_span(const uint8_t *s, size_t n, int64_t *out) {
  size_t i = 0;
  int neg = 0;
  uint64_t v = 0;
  if (!s || n == 0) return -1;
  if (s[0] == '-') {
    neg = 1;
    i = 1;
    if (i == n) return -1;
  }
  if (s[i] == '0') {
    if (i + 1 != n) return -1;
    *out = 0;
    return 0;
  }
  if (s[i] < '1' || s[i] > '9') return -1;
  for (; i < n; i++) {
    unsigned d;
    if (s[i] < '0' || s[i] > '9') return -1;
    d = (unsigned)(s[i] - '0');
    if (v > (UINT64_MAX - d) / 10u) return -1;
    v = v * 10u + d;
  }
  if (!neg) {
    if (v > (uint64_t)INT64_MAX) return -1;
    *out = (int64_t)v;
    return 0;
  }
  if (v > (uint64_t)INT64_MAX + 1u) return -1;
  if (v == (uint64_t)INT64_MAX + 1u) *out = INT64_MIN;
  else *out = -(int64_t)v;
  return 0;
}

static int mul_i64(int64_t a, int64_t b, int64_t *out) {
  if (__builtin_mul_overflow(a, b, out)) return -1;
  return 0;
}

typedef struct {
  const uint8_t *p;
  size_t n;
  size_t i;
  const char *err;
  int item;
} P;

static int fail(P *p, const char *msg) {
  if (!p->err) p->err = msg;
  return -1;
}

static void skip_ws(P *p) {
  while (p->i < p->n) {
    uint8_t c = p->p[p->i];
    if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
    p->i++;
  }
}

static int peek(P *p) {
  skip_ws(p);
  if (p->i >= p->n) return -1;
  return (int)p->p[p->i];
}

static int take(P *p, char c) {
  if (peek(p) != (unsigned char)c) return -1;
  p->i++;
  return 0;
}

static int hexv(uint8_t c) {
  if (c >= '0' && c <= '9') return (int)(c - '0');
  if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
  if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
  return -1;
}

static int emit_byte(uint8_t c) {
  if (g_arena_used >= g_arena_cap) return -1;
  g_arena[g_arena_used++] = (char)c;
  return 0;
}

static int emit_cp(unsigned cp) {
  if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) return -1;
  if (cp < 0x80u) return emit_byte((uint8_t)cp);
  if (cp < 0x800u) {
    if (emit_byte((uint8_t)(0xC0u | (cp >> 6))) < 0) return -1;
    return emit_byte((uint8_t)(0x80u | (cp & 0x3Fu)));
  }
  if (cp < 0x10000u) {
    if (emit_byte((uint8_t)(0xE0u | (cp >> 12))) < 0) return -1;
    if (emit_byte((uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) < 0) return -1;
    return emit_byte((uint8_t)(0x80u | (cp & 0x3Fu)));
  }
  if (emit_byte((uint8_t)(0xF0u | (cp >> 18))) < 0) return -1;
  if (emit_byte((uint8_t)(0x80u | ((cp >> 12) & 0x3Fu))) < 0) return -1;
  if (emit_byte((uint8_t)(0x80u | ((cp >> 6) & 0x3Fu))) < 0) return -1;
  return emit_byte((uint8_t)(0x80u | (cp & 0x3Fu)));
}

static int utf8_ok(const char *s, size_t n) {
  size_t i = 0;
  while (i < n) {
    uint8_t c = (uint8_t)s[i];
    size_t need;
    size_t k;
    uint32_t cp;
    if (c <= 0x7Fu) {
      i += 1;
      continue;
    }
    if (c < 0xC2u || c > 0xF4u) return 0;
    if (c <= 0xDFu) {
      need = 2;
      cp = (uint32_t)c & 0x1Fu;
    } else if (c <= 0xEFu) {
      need = 3;
      cp = (uint32_t)c & 0x0Fu;
    } else {
      need = 4;
      cp = (uint32_t)c & 0x07u;
    }
    if (i + need > n) return 0;
    for (k = 1; k < need; k++) {
      uint8_t cont = (uint8_t)s[i + k];
      if ((cont & 0xC0u) != 0x80u) return 0;
      cp = (cp << 6) | (uint32_t)(cont & 0x3Fu);
    }
    if (need == 2 && cp < 0x80u) return 0;
    if (need == 3 && (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu))) return 0;
    if (need == 4 && (cp < 0x10000u || cp > 0x10FFFFu)) return 0;
    if (c == 0xE0u && ((uint8_t)s[i + 1] < 0xA0u)) return 0;
    if (c == 0xEDu && ((uint8_t)s[i + 1] > 0x9Fu)) return 0;
    if (c == 0xF0u && ((uint8_t)s[i + 1] < 0x90u)) return 0;
    if (c == 0xF4u && ((uint8_t)s[i + 1] > 0x8Fu)) return 0;
    i += need;
  }
  return 1;
}

static int parse_u4(P *p, unsigned *cp) {
  unsigned v = 0;
  int k;
  if (p->i + 4 > p->n) return -1;
  for (k = 0; k < 4; k++) {
    int h = hexv(p->p[p->i++]);
    if (h < 0) return -1;
    v = (v << 4) | (unsigned)h;
  }
  *cp = v;
  return 0;
}

static int parse_string(P *p, Str *out) {
  size_t start;
  skip_ws(p);
  if (p->i >= p->n || p->p[p->i] != '"') return fail(p, "bad string");
  p->i++;
  start = g_arena_used;
  while (p->i < p->n) {
    uint8_t c = p->p[p->i];
    if (c == '"') {
      if (emit_byte(0) < 0) return fail(p, "out of memory");
      out->p = g_arena + start;
      out->n = (g_arena_used - 1) - start;
      if (!utf8_ok(out->p, out->n)) return fail(p, "bad utf-8");
      p->i++;
      return 0;
    }
    if (c == '\\') {
      uint8_t e;
      if (p->i + 1 >= p->n) return fail(p, "bad string");
      e = p->p[p->i + 1];
      p->i += 2;
      if (e == '"' || e == '\\' || e == '/') {
        if (emit_byte(e) < 0) return fail(p, "out of memory");
      } else if (e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
        uint8_t v = (uint8_t)(e == 'b' ? 0x08 : e == 'f' ? 0x0c : e == 'n' ? '\n' : e == 'r' ? '\r' : '\t');
        if (emit_byte(v) < 0) return fail(p, "out of memory");
      } else if (e == 'u') {
        unsigned cp;
        if (parse_u4(p, &cp) < 0) return fail(p, "bad string");
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
          unsigned lo;
          if (p->i + 2 > p->n || p->p[p->i] != '\\' || p->p[p->i + 1] != 'u')
            return fail(p, "bad string");
          p->i += 2;
          if (parse_u4(p, &lo) < 0 || lo < 0xDC00u || lo > 0xDFFFu)
            return fail(p, "bad string");
          cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
          return fail(p, "bad string");
        }
        if (emit_cp(cp) < 0) return fail(p, "bad string");
      } else {
        return fail(p, "bad string");
      }
    } else {
      if (c < 0x20) return fail(p, "bad string");
      if (emit_byte(c) < 0) return fail(p, "out of memory");
      p->i++;
    }
  }
  return fail(p, "bad string");
}

static int parse_int(P *p, int64_t *out) {
  size_t start;
  skip_ws(p);
  if (p->i >= p->n) return fail(p, "bad number");
  start = p->i;
  if (p->p[p->i] == '-') {
    p->i++;
    if (p->i >= p->n) return fail(p, "bad number");
  }
  if (p->p[p->i] == '0') {
    p->i++;
  } else if (p->p[p->i] >= '1' && p->p[p->i] <= '9') {
    while (p->i < p->n && p->p[p->i] >= '0' && p->p[p->i] <= '9') p->i++;
  } else {
    return fail(p, "bad number");
  }
  if (parse_i64_span(p->p + start, p->i - start, out) < 0) return fail(p, "bad number");
  return 0;
}

static int parse_bool(P *p, int *out) {
  skip_ws(p);
  if (p->i + 4 <= p->n && memcmp(p->p + p->i, "true", 4) == 0) {
    p->i += 4;
    *out = 1;
    return 0;
  }
  if (p->i + 5 <= p->n && memcmp(p->p + p->i, "false", 5) == 0) {
    p->i += 5;
    *out = 0;
    return 0;
  }
  return fail(p, "bad boolean");
}

static int key_is(Str k, const char *lit) {
  size_t n = strlen(lit);
  return k.n == n && memcmp(k.p, lit, n) == 0;
}

static int parse_tags(P *p, Item *it) {
  int c;
  it->tags = g_tags + g_tags_used;
  it->ntags = 0;
  if (take(p, '[') < 0) return fail(p, "bad tags");
  c = peek(p);
  if (c == ']') {
    p->i++;
    return 0;
  }
  if (c < 0) return fail(p, "bad tags");
  for (;;) {
    Str s;
    if (g_tags_used >= g_tags_cap) return fail(p, "bad tags");
    if (parse_string(p, &s) < 0) return -1;
    g_tags[g_tags_used++] = s;
    it->ntags++;
    c = peek(p);
    if (c == ',') {
      p->i++;
      continue;
    }
    if (c == ']') {
      p->i++;
      return 0;
    }
    return fail(p, "bad tags");
  }
}

static int parse_rating(P *p, Item *it) {
  int seen = 0;
  int c;
  if (take(p, '{') < 0) return fail(p, "bad rating");
  c = peek(p);
  if (c == '}' || c < 0) return fail(p, "bad rating");
  for (;;) {
    Str key;
    if (parse_string(p, &key) < 0) return -1;
    if (take(p, ':') < 0) return fail(p, "bad rating");
    if (key_is(key, "score")) {
      if (seen & 1) return fail(p, "duplicate key");
      if (parse_int(p, &it->score) < 0) return -1;
      seen |= 1;
    } else if (key_is(key, "count")) {
      if (seen & 2) return fail(p, "duplicate key");
      if (parse_int(p, &it->rcount) < 0) return -1;
      seen |= 2;
    } else {
      return fail(p, "bad rating");
    }
    c = peek(p);
    if (c == ',') {
      p->i++;
      continue;
    }
    if (c == '}') {
      p->i++;
      break;
    }
    return fail(p, "bad rating");
  }
  if (seen != 3) return fail(p, "bad rating");
  return 0;
}

static int parse_item(P *p, Item *it) {
  int seen = 0;
  int c;
  memset(it, 0, sizeof *it);
  if (take(p, '{') < 0) return fail(p, "expected object");
  c = peek(p);
  if (c == '}' || c < 0) return fail(p, "missing field");
  for (;;) {
    Str key;
    if (parse_string(p, &key) < 0) return -1;
    if (take(p, ':') < 0) return fail(p, "expected colon");
    if (key_is(key, "id")) {
      if (seen & 1) return fail(p, "duplicate key");
      if (parse_int(p, &it->id) < 0) return -1;
      seen |= 1;
    } else if (key_is(key, "name")) {
      if (seen & 2) return fail(p, "duplicate key");
      if (parse_string(p, &it->name) < 0) return -1;
      seen |= 2;
    } else if (key_is(key, "category")) {
      if (seen & 4) return fail(p, "duplicate key");
      if (parse_string(p, &it->category) < 0) return -1;
      seen |= 4;
    } else if (key_is(key, "price")) {
      if (seen & 8) return fail(p, "duplicate key");
      if (parse_int(p, &it->price) < 0) return -1;
      seen |= 8;
    } else if (key_is(key, "quantity")) {
      if (seen & 16) return fail(p, "duplicate key");
      if (parse_int(p, &it->quantity) < 0) return -1;
      seen |= 16;
    } else if (key_is(key, "active")) {
      if (seen & 32) return fail(p, "duplicate key");
      if (parse_bool(p, &it->active) < 0) return -1;
      seen |= 32;
    } else if (key_is(key, "tags")) {
      if (seen & 64) return fail(p, "duplicate key");
      if (parse_tags(p, it) < 0) return -1;
      seen |= 64;
    } else if (key_is(key, "rating")) {
      if (seen & 128) return fail(p, "duplicate key");
      if (parse_rating(p, it) < 0) return -1;
      seen |= 128;
    } else {
      return fail(p, "unexpected field");
    }
    c = peek(p);
    if (c == ',') {
      p->i++;
      continue;
    }
    if (c == '}') {
      p->i++;
      break;
    }
    return fail(p, "expected comma or end");
  }
  if (seen != 255) return fail(p, "missing field");
  return 0;
}

static int parse_dataset(const uint8_t *buf, size_t n, const char **err, int *item) {
  P p;
  int count = 0;
  int c;
  int rc = 0;
  memset(&p, 0, sizeof p);
  p.p = buf;
  p.n = n;
  p.item = -1;
  if (take(&p, '[') < 0) rc = fail(&p, "expected a JSON array");
  if (rc == 0) {
    c = peek(&p);
    if (c == ']') rc = fail(&p, "expected 50 items");
    else if (c < 0) rc = fail(&p, "expected a JSON array");
  }
  while (rc == 0 && count < ITEM_N) {
    p.item = count;
    if (count > 0 && take(&p, ',') < 0) rc = fail(&p, "expected 50 items");
    if (rc == 0 && parse_item(&p, &g_items[count]) < 0) rc = -1;
    if (rc < 0) break;
    count++;
    c = peek(&p);
    if (c == ']') break;
  }
  if (rc == 0 && (count != ITEM_N || peek(&p) != ']')) rc = fail(&p, "expected 50 items");
  if (rc == 0) {
    p.i++;
    if (peek(&p) != -1) rc = fail(&p, "trailing data");
  }
  if (rc < 0) {
    if (err) *err = p.err ? p.err : "expected schema";
    if (item) *item = p.item;
    return -1;
  }
  g_nitems = ITEM_N;
  return 0;
}

static int read_file(const char *path, uint8_t **out, size_t *out_n) {
  FILE *f = fopen(path, "rb");
  uint8_t *buf;
  size_t n = 0;
  size_t cap = 4096;
  if (!f) {
    fprintf(stderr, "%s: dataset: cannot open %s: %s\n", NAME, path, strerror(errno));
    return -1;
  }
  buf = malloc(cap);
  if (!buf) {
    fprintf(stderr, "%s: dataset: out of memory\n", NAME);
    fclose(f);
    return -1;
  }
  for (;;) {
    size_t got;
    if (n == cap) {
      size_t nc = cap * 2;
      uint8_t *np;
      if (nc > DATASET_MAX) nc = DATASET_MAX;
      if (nc == cap) {
        int extra = fgetc(f);
        if (extra == EOF) {
          if (ferror(f)) {
            fprintf(stderr, "%s: dataset: cannot read %s: %s\n", NAME, path, strerror(errno));
            free(buf);
            fclose(f);
            return -1;
          }
          break;
        }
        fprintf(stderr, "%s: dataset: %s is larger than 8 MiB\n", NAME, path);
        free(buf);
        fclose(f);
        return -1;
      }
      np = realloc(buf, nc);
      if (!np) {
        fprintf(stderr, "%s: dataset: out of memory\n", NAME);
        free(buf);
        fclose(f);
        return -1;
      }
      buf = np;
      cap = nc;
    }
    got = fread(buf + n, 1, cap - n, f);
    n += got;
    if (got == 0) {
      if (ferror(f)) {
        fprintf(stderr, "%s: dataset: cannot read %s: %s\n", NAME, path, strerror(errno));
        free(buf);
        fclose(f);
        return -1;
      }
      break;
    }
  }
  fclose(f);
  *out = buf;
  *out_n = n;
  return 0;
}

static int dataset_load(const char *path) {
  uint8_t *buf = NULL;
  size_t n = 0;
  const char *err = NULL;
  int item = -1;
  if (read_file(path, &buf, &n) < 0) return -1;
  g_arena_cap = n * 2 + 1;
  if (g_arena_cap < 1) g_arena_cap = 1;
  g_arena = malloc(g_arena_cap);
  g_tags_cap = n + 1;
  g_tags = calloc(g_tags_cap, sizeof(Str));
  if (!g_arena || !g_tags) {
    fprintf(stderr, "%s: dataset: out of memory\n", NAME);
    free(buf);
    dataset_free();
    return -1;
  }
  if (parse_dataset(buf, n, &err, &item) < 0) {
    if (item >= 0) {
      fprintf(stderr, "%s: dataset: %s: not a 50-item array of the expected schema (%s, item %d)\n",
              NAME, path, err ? err : "expected schema", item);
    } else {
      fprintf(stderr, "%s: dataset: %s: not a 50-item array of the expected schema (%s)\n", NAME,
              path, err ? err : "expected schema");
    }
    free(buf);
    dataset_free();
    return -1;
  }
  free(buf);
  return 0;
}

static int app_raw(const char *s, size_t n) {
  if (g_body_len + n > g_body_cap) {
    size_t nc = g_body_cap ? g_body_cap : 256;
    uint8_t *np;
    while (g_body_len + n > nc) {
      if (nc > SIZE_MAX / 2) return -1;
      nc *= 2;
    }
    np = realloc(g_body, nc);
    if (!np) return -1;
    g_body = np;
    g_body_cap = nc;
  }
  if (n) memcpy(g_body + g_body_len, s, n);
  g_body_len += n;
  return 0;
}

static int app_lit(const char *s) { return app_raw(s, strlen(s)); }

static int app_i64(int64_t v) {
  char tmp[32];
  int n = snprintf(tmp, sizeof tmp, "%" PRId64, v);
  if (n < 0 || (size_t)n >= sizeof tmp) return -1;
  return app_raw(tmp, (size_t)n);
}

static int app_json_str(const char *s, size_t n) {
  size_t i;
  if (app_lit("\"") < 0) return -1;
  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '"' || c == '\\') {
      char e[2];
      e[0] = '\\';
      e[1] = (char)c;
      if (app_raw(e, 2) < 0) return -1;
    } else if (c < 0x20) {
      char hex[7];
      int k = snprintf(hex, sizeof hex, "\\u%04x", c);
      if (k < 0 || app_raw(hex, (size_t)k) < 0) return -1;
    } else {
      char b = (char)c;
      if (app_raw(&b, 1) < 0) return -1;
    }
  }
  return app_lit("\"");
}

static int json_path(const MuroHttpSlice *path) {
  if (!path->p || path->n < 5 || memcmp(path->p, "/json", 5) != 0) return 0;
  return path->n == 5 || path->p[5] == '/';
}

static int method_is(const MuroHttpSlice *m, const char *lit) {
  size_t n = strlen(lit);
  return m->p && m->n == n && memcmp(m->p, lit, n) == 0;
}

static int baseline_path(const MuroHttpSlice *path) {
  return path->p && path->n == 10 && memcmp(path->p, "/baseline2", 10) == 0;
}

/* 0 when the query is exactly one a and one b, each a strict integer.
   An empty pair, a missing value, a duplicate, or any other key is -1. */
static int query_ab(const MuroHttpSlice *q, int64_t *a, int64_t *b) {
  const uint8_t *p;
  size_t n;
  size_t i = 0;
  int got_a = 0;
  int got_b = 0;
  if (!q || !q->p || q->n == 0) return -1;
  p = q->p;
  n = q->n;
  /* A trailing separator is an empty pair. */
  if (p[n - 1] == '&') return -1;
  while (i < n) {
    size_t start = i;
    size_t eq;
    size_t end;
    int64_t v;
    while (i < n && p[i] != '&') i++;
    end = i;
    if (i < n && p[i] == '&') i++;
    if (end == start) return -1;
    eq = start;
    while (eq < end && p[eq] != '=') eq++;
    if (eq == end || eq != start + 1) return -1;
    if (parse_i64_span(p + eq + 1, end - (eq + 1), &v) < 0) return -1;
    if (p[start] == 'a') {
      if (got_a) return -1;
      *a = v;
      got_a = 1;
    } else if (p[start] == 'b') {
      if (got_b) return -1;
      *b = v;
      got_b = 1;
    } else {
      return -1;
    }
  }
  return (got_a && got_b) ? 0 : -1;
}

/* 0 ok, -1 missing or not an integer. Duplicate m is -1. */
static int query_m(const MuroHttpSlice *q, int64_t *m) {
  const uint8_t *p;
  size_t n;
  size_t i = 0;
  int found = 0;
  if (!q) return -1;
  p = q->p;
  n = q->n;
  if (n == 0) return -1;
  if (!p) return -1;
  while (i < n) {
    size_t start = i;
    size_t eq;
    size_t end;
    while (i < n && p[i] != '&') i++;
    end = i;
    if (i < n && p[i] == '&') i++;
    if (end == start) continue;
    eq = start;
    while (eq < end && p[eq] != '=') eq++;
    if (!(eq == start + 1 && p[start] == 'm')) continue;
    if (found || eq == end) return -1;
    if (parse_i64_span(p + eq + 1, end - (eq + 1), m) < 0) return -1;
    found = 1;
  }
  return found ? 0 : -1;
}

static int reply(MuroHttpResponse *resp, int status, const char *reason, const char *type,
                 const char *body) {
  resp->status = status;
  resp->reason = reason;
  resp->reason_len = strlen(reason);
  resp->headers = type;
  resp->headers_len = strlen(type);
  resp->body = (const uint8_t *)body;
  resp->body_len = strlen(body);
  return 0;
}

static int serialize(int count, int64_t m) {
  int64_t totals[ITEM_N];
  int i;
  g_body_len = 0;
  for (i = 0; i < count; i++) {
    int64_t pq;
    if (mul_i64(g_items[i].price, g_items[i].quantity, &pq) < 0) return -2;
    if (mul_i64(pq, m, &totals[i]) < 0) return -2;
  }
  if (app_lit("{\"items\":[") < 0) return -1;
  for (i = 0; i < count; i++) {
    const Item *it = &g_items[i];
    int t;
    if (i && app_lit(",") < 0) return -1;
    if (app_lit("{\"id\":") < 0) return -1;
    if (app_i64(it->id) < 0) return -1;
    if (app_lit(",\"name\":") < 0) return -1;
    if (app_json_str(it->name.p, it->name.n) < 0) return -1;
    if (app_lit(",\"category\":") < 0) return -1;
    if (app_json_str(it->category.p, it->category.n) < 0) return -1;
    if (app_lit(",\"price\":") < 0) return -1;
    if (app_i64(it->price) < 0) return -1;
    if (app_lit(",\"quantity\":") < 0) return -1;
    if (app_i64(it->quantity) < 0) return -1;
    if (app_lit(it->active ? ",\"active\":true,\"tags\":[" : ",\"active\":false,\"tags\":[") < 0)
      return -1;
    for (t = 0; t < it->ntags; t++) {
      if (t && app_lit(",") < 0) return -1;
      if (app_json_str(it->tags[t].p, it->tags[t].n) < 0) return -1;
    }
    if (app_lit("],\"rating\":{\"score\":") < 0) return -1;
    if (app_i64(it->score) < 0) return -1;
    if (app_lit(",\"count\":") < 0) return -1;
    if (app_i64(it->rcount) < 0) return -1;
    if (app_lit("},\"total\":") < 0) return -1;
    if (app_i64(totals[i]) < 0) return -1;
    if (app_lit("}") < 0) return -1;
  }
  if (app_lit("],\"count\":") < 0) return -1;
  if (app_i64(count) < 0) return -1;
  if (app_lit("}") < 0) return -1;
  return 0;
}

/* Decimal a+b, no newline. The host copies g_sum before the next call. */
static char g_sum[32];

static int baseline2(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  static const char text_type[] = "Content-Type: text/plain\r\n";
  int64_t a = 0;
  int64_t b = 0;
  int64_t total = 0;
  int n;
  if (!method_is(&req->method, "GET")) {
    return reply(resp, 405, "Method Not Allowed", text_type, "method\n");
  }
  if (query_ab(&req->query, &a, &b) < 0 || __builtin_add_overflow(a, b, &total)) {
    return reply(resp, 400, "Bad Request", text_type, "bad\n");
  }
  n = snprintf(g_sum, sizeof g_sum, "%" PRId64, total);
  if (n < 0 || (size_t)n >= sizeof g_sum) {
    return reply(resp, 500, "Internal Server Error", text_type, "error\n");
  }
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = text_type;
  resp->headers_len = sizeof text_type - 1;
  resp->body = (const uint8_t *)g_sum;
  resp->body_len = (size_t)n;
  return 0;
}

static int delay_path(const MuroHttpSlice *path) {
  return path->p && path->n > 7 && memcmp(path->p, "/delay/", 7) == 0;
}

/* Decimal ms, no newline. The host copies g_delay before the next call. */
static char g_delay[24];

/* GET /delay/{ms}: ms is a plain decimal 0..MURO_HTTP_DELAY_MAX_MS.
   The body is that number. 0 answers at once. */
static int delay(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  static const char text_type[] = "Content-Type: text/plain\r\n";
  const uint8_t *d = req->path.p + 7;
  size_t dn = req->path.n - 7;
  uint64_t ms = 0;
  size_t i;
  int n;
  if (!method_is(&req->method, "GET")) {
    return reply(resp, 405, "Method Not Allowed", text_type, "method\n");
  }
  if (dn == 0 || dn > 9) return reply(resp, 400, "Bad Request", text_type, "bad\n");
  for (i = 0; i < dn; i++) {
    if (d[i] < '0' || d[i] > '9') return reply(resp, 400, "Bad Request", text_type, "bad\n");
    ms = ms * 10u + (uint64_t)(d[i] - '0');
  }
  if (ms > MURO_HTTP_DELAY_MAX_MS) return reply(resp, 400, "Bad Request", text_type, "bad\n");
  n = snprintf(g_delay, sizeof g_delay, "%" PRIu64, ms);
  if (n < 0 || (size_t)n >= sizeof g_delay) {
    return reply(resp, 500, "Internal Server Error", text_type, "error\n");
  }
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = text_type;
  resp->headers_len = sizeof text_type - 1;
  resp->body = (const uint8_t *)g_delay;
  resp->body_len = (size_t)n;
  resp->delay_ms = (uint32_t)ms;
  return 0;
}

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  static const char json_type[] = "Content-Type: application/json\r\n";
  static const char text_type[] = "Content-Type: text/plain\r\n";
  int64_t count = 0;
  int64_t m = 0;
  int rc;
  (void)user;
  if (baseline_path(&req->path)) return baseline2(req, resp);
  if (delay_path(&req->path)) return delay(req, resp);
  if (!json_path(&req->path)) {
    return reply(resp, 404, "Not Found", text_type, "missing\n");
  }
  if (!method_is(&req->method, "GET")) {
    return reply(resp, 405, "Method Not Allowed", text_type, "method\n");
  }
  if (req->path.n == 5 || parse_i64_span(req->path.p + 6, req->path.n - 6, &count) < 0 ||
      count < 1 || count > ITEM_N || query_m(&req->query, &m) < 0) {
    return reply(resp, 400, "Bad Request", text_type, "bad\n");
  }
  rc = serialize((int)count, m);
  if (rc == -2) return reply(resp, 400, "Bad Request", text_type, "bad\n");
  if (rc < 0) return reply(resp, 500, "Internal Server Error", text_type, "error\n");
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = json_type;
  resp->headers_len = sizeof json_type - 1;
  resp->body = g_body;
  resp->body_len = g_body_len;
  return 0;
}

/* One data frame, same opcode, same bytes. Ping and Close stay in the host. */
static void json_ws_echo(int op, const uint8_t *p, size_t n, MuroHttpWsSend send, void *ws,
                         void *user) {
  (void)user;
  if (send) (void)send(ws, op, p, n);
}

static void dataset_usage(FILE *out) {
  fputs("  --dataset PATH         50-item JSON dataset. default /data/dataset.json\n"
        "\n"
        "MURO_HTTP_DATASET is used when --dataset is absent.\n"
        "GET /json/{count}?m={multiplier} returns the first count items\n"
        "(count is 1..50). Each item keeps the dataset fields and adds\n"
        "total = price * quantity * m. The body is {\"items\":[...],\"count\":N}\n"
        "with Content-Type: application/json, serialized for that request.\n"
        "A missing or unusable count or m is 400. Any other method on\n"
        "/json is 405. GET /baseline2?a=&b= returns a+b as text/plain\n"
        "with no newline. a and b use the same integer rules as m, the\n"
        "query has exactly those two keys, and a missing value, any\n"
        "other key, a duplicate, an empty pair, or a sum that does not\n"
        "fit in 64 bits is 400. Any other method on /baseline2 is 405.\n"
        "GET /delay/{ms} answers ms milliseconds later with ms as\n"
        "text/plain and no newline. ms is decimal digits, 0..600000;\n"
        "anything else is 400. Any other method on /delay is 405.\n"
        "Any other path is 404. GET /ws with Upgrade: websocket echoes\n"
        "each text or binary message as one frame of the same opcode.\n"
        "That path is /ws unless --ws-path or MURO_HTTP_WS_PATH sets\n"
        "another. The same request without the upgrade is 404. A TLS\n"
        "listener does not serve the upgrade. The json-tls profile uses\n"
        "the TLS build on port 8081 with --tls-cert and --tls-key. That\n"
        "build offers ALPN http/1.1 only.\n",
        out);
}

/* 0 ok, -1 error. Removes --dataset from the argv config_parse sees. */
static int filter_args(int argc, char **argv, const char **dataset, int *outc, char ***outv) {
  const char *env;
  char **nv;
  int i;
  int j = 0;
  *dataset = DATASET_DEFAULT;
  env = getenv("MURO_HTTP_DATASET");
  if (env) {
    if (!env[0]) {
      fprintf(stderr, "%s: bad MURO_HTTP_DATASET\n", NAME);
      return -1;
    }
    *dataset = env;
  }
  nv = calloc((size_t)argc + 1, sizeof(char *));
  if (!nv) {
    fprintf(stderr, "%s: out of memory\n", NAME);
    return -1;
  }
  for (i = 0; i < argc; i++) {
    if (i > 0 && strcmp(argv[i], "--dataset") == 0) {
      if (i + 1 >= argc || !argv[i + 1] || !argv[i + 1][0]) {
        fprintf(stderr, "%s: --dataset needs a path\n", NAME);
        free(nv);
        return -1;
      }
      *dataset = argv[++i];
      continue;
    }
    nv[j++] = argv[i];
  }
  nv[j] = NULL;
  *outc = j;
  *outv = nv;
  return 0;
}

int main(int argc, char **argv) {
  MuroHttpConfig cfg;
  const char *dataset = NULL;
  char **av = NULL;
  int ac = 0;
  int rc;
  if (filter_args(argc, argv, &dataset, &ac, &av) < 0) return 2;
  muro_http_config_init(&cfg);
  cfg.name = NAME;
  rc = muro_http_config_parse(&cfg, ac, av);
  free(av);
  if (rc > 0) {
    dataset_usage(stdout);
    return 0;
  }
  if (rc < 0) return 2;
  if (!cfg.ws_path) cfg.ws_path = "/ws";
  cfg.ws_on_message = json_ws_echo;
  if (dataset_load(dataset) < 0) return 2;
#ifdef MURO_HTTP_TLS
  if (muro_http_tls_attach_http11(&cfg) < 0) {
    dataset_free();
    return 2;
  }
#endif
  rc = muro_http_serve(&cfg, on_req, NULL);
  dataset_free();
  body_free();
  if (rc == -2) return 2;
  return rc == 0 ? 0 : 1;
}
