/* JSON dataset and GET /json/{count}?m= for c/muro-json and c/muro-arena.
   The dataset is loaded once. Each response is serialized into g_body.
   One worker is one process, and the host copies that buffer before the
   next handler call on that worker. */

#include "json_arena.h"

#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DATASET_MAX (8u * 1024u * 1024u)
#define ITEM_N 50

static const char *g_name = "muro-json";

typedef struct {
  const char *p;
  size_t n;
  /* 1 when a stored byte is '"', '\\', or a control character.
     Decided once at load. The JSON text is not cached. */
  int escape;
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

/* Upper bound on one item's JSON, filled at load. g_prefix[k] is the
   bound for the first k items, including the commas between them. */
static size_t g_item_bound[ITEM_N];
static size_t g_prefix[ITEM_N + 1];

static void compute_item_bounds(void);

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

static int str_needs_escape(const char *s, size_t n) {
  const unsigned char *p = (const unsigned char *)s;
  size_t i;
  for (i = 0; i < n; i++) {
    unsigned char c = p[i];
    if (c == '"' || c == '\\' || c < 0x20) return 1;
  }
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
      out->escape = str_needs_escape(out->p, out->n);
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
    fprintf(stderr, "%s: dataset: cannot open %s: %s\n", g_name, path, strerror(errno));
    return -1;
  }
  buf = malloc(cap);
  if (!buf) {
    fprintf(stderr, "%s: dataset: out of memory\n", g_name);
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
            fprintf(stderr, "%s: dataset: cannot read %s: %s\n", g_name, path, strerror(errno));
            free(buf);
            fclose(f);
            return -1;
          }
          break;
        }
        fprintf(stderr, "%s: dataset: %s is larger than 8 MiB\n", g_name, path);
        free(buf);
        fclose(f);
        return -1;
      }
      np = realloc(buf, nc);
      if (!np) {
        fprintf(stderr, "%s: dataset: out of memory\n", g_name);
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
        fprintf(stderr, "%s: dataset: cannot read %s: %s\n", g_name, path, strerror(errno));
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
    fprintf(stderr, "%s: dataset: out of memory\n", g_name);
    free(buf);
    dataset_free();
    return -1;
  }
  if (parse_dataset(buf, n, &err, &item) < 0) {
    if (item >= 0) {
      fprintf(stderr, "%s: dataset: %s: not a 50-item array of the expected schema (%s, item %d)\n",
              g_name, path, err ? err : "expected schema", item);
    } else {
      fprintf(stderr, "%s: dataset: %s: not a 50-item array of the expected schema (%s)\n", g_name,
              path, err ? err : "expected schema");
    }
    free(buf);
    dataset_free();
    return -1;
  }
  free(buf);
  compute_item_bounds();
  return 0;
}

/* Literals for one item, using "false" (one byte longer than "true").
   The sizes are sizeof so the bound cannot drift from the cursor writes.
   An int64 is at most 20 characters (a sign and 19 digits).
   A string is n+2 when it needs no escape, otherwise 6*n+2. */
enum {
  I64_CHARS = 20,
  ITEM_FIXED = (int)(sizeof("{\"id\":") - 1 + sizeof(",\"name\":") - 1 +
                     sizeof(",\"category\":") - 1 + sizeof(",\"price\":") - 1 +
                     sizeof(",\"quantity\":") - 1 + sizeof(",\"active\":false,\"tags\":[") - 1 +
                     sizeof("],\"rating\":{\"score\":") - 1 + sizeof(",\"count\":") - 1 +
                     sizeof("},\"total\":") - 1 + sizeof("}") - 1)
};

static size_t sat_add(size_t a, size_t b) {
  if (a > SIZE_MAX - b) return SIZE_MAX;
  return a + b;
}

static size_t str_bound(const Str *s) {
  if (!s->escape) {
    if (s->n > SIZE_MAX - 2) return SIZE_MAX;
    return s->n + 2;
  }
  if (s->n > (SIZE_MAX - 2) / 6) return SIZE_MAX;
  return s->n * 6 + 2;
}

static size_t item_bound(const Item *it) {
  size_t b = (size_t)ITEM_FIXED + 6u * (size_t)I64_CHARS;
  int t;
  b = sat_add(b, str_bound(&it->name));
  b = sat_add(b, str_bound(&it->category));
  for (t = 0; t < it->ntags; t++) {
    if (t) b = sat_add(b, 1);
    b = sat_add(b, str_bound(&it->tags[t]));
  }
  return b;
}

static void compute_item_bounds(void) {
  int i;
  g_prefix[0] = 0;
  for (i = 0; i < g_nitems; i++) {
    g_item_bound[i] = item_bound(&g_items[i]);
    g_prefix[i + 1] = sat_add(g_prefix[i], sat_add(g_item_bound[i], (i > 0 ? 1u : 0u)));
  }
}

/* {"items":[ + ],"count": + two count digits + } */
static size_t response_bound(int count) {
  return sat_add((size_t)23, g_prefix[count]);
}

static int body_reserve(size_t need) {
  size_t nc;
  uint8_t *np;
  if (need <= g_body_cap) return 0;
  nc = g_body_cap ? g_body_cap : 256;
  while (nc < need) {
    if (nc > SIZE_MAX / 2) return -1;
    nc *= 2;
  }
  np = realloc(g_body, nc);
  if (!np) return -1;
  g_body = np;
  g_body_cap = nc;
  return 0;
}

typedef struct {
  uint8_t *p;
} W;

static void w_mem(W *w, const void *s, size_t n) {
  if (n) memcpy(w->p, s, n);
  w->p += n;
}

#define WLIT(w, lit) w_mem((w), (lit), sizeof(lit) - 1)

static const char k_pairs[] =
    "0001020304050607080910111213141516171819"
    "2021222324252627282930313233343536373839"
    "4041424344454647484950515253545556575859"
    "6061626364656667686970717273747576777879"
    "8081828384858687888990919293949596979899";

static void w_u64(W *w, uint64_t u) {
  char tmp[20];
  char *e = tmp + 20;
  while (u >= 100) {
    uint64_t q = u / 100;
    unsigned r = (unsigned)(u - q * 100);
    e -= 2;
    e[0] = k_pairs[r * 2];
    e[1] = k_pairs[r * 2 + 1];
    u = q;
  }
  if (u < 10) {
    *--e = (char)('0' + (unsigned)u);
  } else {
    e -= 2;
    e[0] = k_pairs[(unsigned)u * 2];
    e[1] = k_pairs[(unsigned)u * 2 + 1];
  }
  w_mem(w, e, (size_t)(tmp + 20 - e));
}

static void w_i64(W *w, int64_t v) {
  uint64_t u = (uint64_t)v;
  if (v < 0) {
    *w->p++ = '-';
    u = -u;
  }
  w_u64(w, u);
}

static void w_json_str(W *w, const Str *s) {
  const unsigned char *p;
  size_t i;
  *w->p++ = '"';
  if (!s->escape) {
    if (s->n) memcpy(w->p, s->p, s->n);
    w->p += s->n;
  } else {
    static const char hex[] = "0123456789abcdef";
    p = (const unsigned char *)s->p;
    for (i = 0; i < s->n; i++) {
      unsigned char c = p[i];
      if (c == '"' || c == '\\') {
        w->p[0] = '\\';
        w->p[1] = (char)c;
        w->p += 2;
      } else if (c < 0x20) {
        w->p[0] = '\\';
        w->p[1] = 'u';
        w->p[2] = '0';
        w->p[3] = '0';
        w->p[4] = hex[c >> 4];
        w->p[5] = hex[c & 0x0f];
        w->p += 6;
      } else {
        *w->p++ = (char)c;
      }
    }
  }
  *w->p++ = '"';
}

static int json_path(const MuroHttpSlice *path) {
  if (!path->p || path->n < 5 || memcmp(path->p, "/json", 5) != 0) return 0;
  return path->n == 5 || path->p[5] == '/';
}

static int method_is(const MuroHttpSlice *m, const char *lit) {
  size_t n = strlen(lit);
  return m->p && m->n == n && memcmp(m->p, lit, n) == 0;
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

/* One capacity check, then a cursor with no per-byte checks.
   Overflow of price * quantity * m is -2 (the handler answers 400).
   A short buffer is -1 (the handler answers 500). */
static int serialize(int count, int64_t m) {
  int64_t totals[ITEM_N];
  int i;
  size_t need;
  W w;
  g_body_len = 0;
  for (i = 0; i < count; i++) {
    int64_t pq;
    if (mul_i64(g_items[i].price, g_items[i].quantity, &pq) < 0) return -2;
    if (mul_i64(pq, m, &totals[i]) < 0) return -2;
  }
  need = response_bound(count);
  if (body_reserve(need) < 0) return -1;
  w.p = g_body;
  WLIT(&w, "{\"items\":[");
  for (i = 0; i < count; i++) {
    const Item *it = &g_items[i];
    int t;
    if (i) WLIT(&w, ",");
    WLIT(&w, "{\"id\":");
    w_i64(&w, it->id);
    WLIT(&w, ",\"name\":");
    w_json_str(&w, &it->name);
    WLIT(&w, ",\"category\":");
    w_json_str(&w, &it->category);
    WLIT(&w, ",\"price\":");
    w_i64(&w, it->price);
    WLIT(&w, ",\"quantity\":");
    w_i64(&w, it->quantity);
    if (it->active) WLIT(&w, ",\"active\":true,\"tags\":[");
    else WLIT(&w, ",\"active\":false,\"tags\":[");
    for (t = 0; t < it->ntags; t++) {
      if (t) WLIT(&w, ",");
      w_json_str(&w, &it->tags[t]);
    }
    WLIT(&w, "],\"rating\":{\"score\":");
    w_i64(&w, it->score);
    WLIT(&w, ",\"count\":");
    w_i64(&w, it->rcount);
    WLIT(&w, "},\"total\":");
    w_i64(&w, totals[i]);
    WLIT(&w, "}");
  }
  WLIT(&w, "],\"count\":");
  w_i64(&w, (int64_t)count);
  WLIT(&w, "}");
  g_body_len = (size_t)(w.p - g_body);
  assert(g_body_len <= need);
  return 0;
}


int json_arena_i64(const uint8_t *s, size_t n, int64_t *out) {
  return parse_i64_span(s, n, out);
}

int json_arena_load(const char *path, const char *name) {
  if (name && name[0]) g_name = name;
  json_arena_free();
  if (!path || !path[0]) {
    fprintf(stderr, "%s: dataset: cannot open %s: %s\n", g_name, path ? path : "",
            strerror(ENOENT));
    return -1;
  }
  return dataset_load(path);
}

void json_arena_free(void) {
  dataset_free();
  body_free();
}

int json_arena_respond(int64_t count, int64_t m, MuroHttpResponse *resp) {
  static const char json_type[] = "Content-Type: application/json\r\n";
  static const char text_type[] = "Content-Type: text/plain\r\n";
  int rc;
  if (count < 1 || count > ITEM_N) return reply(resp, 400, "Bad Request", text_type, "bad\n");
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

int json_arena_dispatch(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  static const char json_type[] = "Content-Type: application/json\r\n";
  static const char text_type[] = "Content-Type: text/plain\r\n";
  int64_t count = 0;
  int64_t m = 0;
  int rc;
  if (!json_path(&req->path)) return 0;
  if (!method_is(&req->method, "GET")) {
    reply(resp, 405, "Method Not Allowed", text_type, "method\n");
    return 1;
  }
  if (req->path.n == 5 || parse_i64_span(req->path.p + 6, req->path.n - 6, &count) < 0 ||
      count < 1 || count > ITEM_N || query_m(&req->query, &m) < 0) {
    reply(resp, 400, "Bad Request", text_type, "bad\n");
    return 1;
  }
  rc = serialize((int)count, m);
  if (rc == -2) {
    reply(resp, 400, "Bad Request", text_type, "bad\n");
    return 1;
  }
  if (rc < 0) {
    reply(resp, 500, "Internal Server Error", text_type, "error\n");
    return 1;
  }
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = json_type;
  resp->headers_len = sizeof json_type - 1;
  resp->body = g_body;
  resp->body_len = g_body_len;
  return 1;
}
