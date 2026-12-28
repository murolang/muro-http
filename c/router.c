/* Route table, middleware pointers, and the request accessors.
   Matching, the pipeline order, query and form pairs, and JSON
   well-formedness are the books (rr_, pp_, qy_, js_). First match
   and the 405 Allow OR are rr_note. OPTIONS * is rr_starAsk, called
   from the host. This file holds patterns, names, and function
   pointers, and it calls those books. Routing does not allocate per
   request. muro_http_body_take allocates one buffer, which the caller
   frees. An empty middleware list does not enter the pipeline book. */

#include "muro_http.h"
#include "router.h"
#include "pipe.h"
#include "query.h"
#include "json.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { KIND_STATIC = 0, KIND_ONE = 1, KIND_STAR = 2, KIND_GENERAL = 3 };
enum { ROUTE_MAX = 256, MW_APP = 16, MW_ROUTE = 8, SEG_MAX = 32, PAT_MAX = 4096 };

typedef struct Mw {
  MuroHttpBefore before;
  void *before_user;
  MuroHttpAfter after;
  void *after_user;
} Mw;

typedef struct Route {
  char *pat;
  size_t prefix_n;
  uint64_t methods;
  int any;
  int kind;
  int npar;
  char *names[4];
  uint8_t *table;
  size_t table_n;
  MuroHttpHandler fn;
  void *user;
  int deny_status;
  const char *deny_reason;
  const char *deny_headers;
  const char *deny_body;
  Mw mw[MW_ROUTE];
  int nw;
} Route;

/* Per-router pure-function memo for route resolution: maps exact
   (method, path) bytes to the checked rr_* verdict (status, winning
   route, 405 pix/allow, and param packs). Cleared whenever routes are
   added. */
enum { RT_MEMO_SLOTS = 32, RT_MEMO_METH_MAX = 16, RT_MEMO_PATH_MAX = 128 };

typedef struct RtMemo {
  uint8_t used;
  uint8_t st;
  uint8_t mn;
  uint8_t pn;
  uint8_t npar;
  int16_t win;
  int16_t pix;
  uint64_t allow;
  uint64_t pack[4];
  uint8_t meth[RT_MEMO_METH_MAX];
  uint8_t path[RT_MEMO_PATH_MAX];
} RtMemo;

struct MuroHttpRouter {
  Route routes[ROUTE_MAX];
  int n;
  Mw app[MW_APP];
  int app_n;
  int nf_status;
  const char *nf_reason;
  const char *nf_headers;
  const char *nf_body;
  RtMemo memo[RT_MEMO_SLOTS];
};

typedef struct Ctx {
  MuroHttpRouter *r;
  MuroHttpRequest view;
  MuroHttpResponse *resp;
  MuroHttpMatch match;
  int win;
} Ctx;

static char *memdup_z(const void *s, size_t n) {
  char *p = malloc(n + 1);
  if (!p) return NULL;
  if (n) memcpy(p, s, n);
  p[n] = 0;
  return p;
}

static void route_clear(Route *rt) {
  int i;
  free(rt->pat);
  free(rt->table);
  for (i = 0; i < 4; i++) free(rt->names[i]);
  memset(rt, 0, sizeof *rt);
}

static int add_name(Route *rt, const char *s, size_t n) {
  if (rt->npar >= 4) return -1;
  rt->names[rt->npar] = memdup_z(s, n);
  if (!rt->names[rt->npar]) return -1;
  rt->npar++;
  return 0;
}

/* Classify a pattern that contains ':' or '*'. Static patterns,
   including a trailing slash, never reach here: a splitter would
   drop that empty segment and make /json/ look like /json. */
static int compile_special(Route *rt, const char *pattern, size_t n) {
  struct {
    int kind;
    const char *s;
    size_t n;
  } seg[SEG_MAX];
  int ns = 0;
  int npar = 0;
  int star_last;
  int prefix_static;
  int s;
  size_t i = 1;
  size_t bytes;
  size_t o;
  uint8_t methods_byte;

  while (i <= n) {
    size_t start;
    size_t len;
    int kind;
    if (i == n) return -1;
    start = i;
    while (i < n && pattern[i] != '/') i++;
    len = i - start;
    if (len == 0 || len > 255) return -1;
    if (ns >= SEG_MAX) return -1;
    if (pattern[start] == ':') {
      size_t k;
      if (len < 2) return -1;
      for (k = 1; k < len; k++) {
        if (pattern[start + k] == ':' || pattern[start + k] == '*') return -1;
      }
      kind = 2;
      npar++;
    } else if (len == 1 && pattern[start] == '*') {
      kind = 3;
      npar++;
    } else {
      size_t k;
      for (k = 0; k < len; k++) {
        if (pattern[start + k] == ':' || pattern[start + k] == '*') return -1;
      }
      kind = 1;
    }
    seg[ns].kind = kind;
    seg[ns].s = pattern + start;
    seg[ns].n = len;
    ns++;
    if (i < n && pattern[i] == '/') {
      i++;
      if (i == n) return -1;
    } else {
      break;
    }
  }
  if (npar > 4 || ns == 0) return -1;
  for (s = 0; s < ns; s++) {
    if (seg[s].kind == 3 && s != ns - 1) return -1;
  }
  star_last = seg[ns - 1].kind == 3;
  prefix_static = 1;
  for (s = 0; s < ns - 1; s++) {
    if (seg[s].kind != 1) prefix_static = 0;
  }
  if (!star_last && npar == 1 && seg[ns - 1].kind == 2 && prefix_static) {
    rt->kind = KIND_ONE;
    rt->prefix_n = (size_t)(seg[ns - 1].s - pattern) - 1;
    return add_name(rt, seg[ns - 1].s + 1, seg[ns - 1].n - 1);
  }
  if (star_last && prefix_static && npar == 1) {
    if (n < 2 || pattern[n - 2] != '/' || pattern[n - 1] != '*') return -1;
    rt->kind = KIND_STAR;
    rt->prefix_n = n - 2;
    return add_name(rt, "*", 1);
  }

  bytes = 2;
  for (s = 0; s < ns; s++) {
    if (seg[s].kind == 3) bytes += 2;
    else if (seg[s].kind == 2) bytes += 2 + (seg[s].n - 1);
    else bytes += 2 + seg[s].n;
  }
  rt->table = malloc(bytes);
  if (!rt->table) return -1;
  methods_byte = rt->any ? 0x7fu : (uint8_t)rt->methods;
  o = 0;
  rt->table[o++] = methods_byte;
  rt->table[o++] = (uint8_t)ns;
  for (s = 0; s < ns; s++) {
    rt->table[o++] = (uint8_t)seg[s].kind;
    if (seg[s].kind == 1) {
      rt->table[o++] = (uint8_t)seg[s].n;
      memcpy(rt->table + o, seg[s].s, seg[s].n);
      o += seg[s].n;
    } else if (seg[s].kind == 2) {
      rt->table[o++] = (uint8_t)(seg[s].n - 1);
      memcpy(rt->table + o, seg[s].s + 1, seg[s].n - 1);
      o += seg[s].n - 1;
      if (add_name(rt, seg[s].s + 1, seg[s].n - 1) < 0) return -1;
    } else {
      rt->table[o++] = 0;
      if (add_name(rt, "*", 1) < 0) return -1;
    }
  }
  rt->table_n = o;
  rt->kind = KIND_GENERAL;
  return 0;
}

static int compile_pattern(Route *rt, const char *pattern) {
  size_t n;
  size_t i;
  int special = 0;
  if (!pattern) return -1;
  n = strlen(pattern);
  if (n == 0 || n > PAT_MAX || pattern[0] != '/') return -1;
  for (i = 0; i < n; i++) {
    if (pattern[i] == ':' || pattern[i] == '*') special = 1;
  }
  rt->pat = memdup_z(pattern, n);
  if (!rt->pat) return -1;
  if (!special) {
    rt->kind = KIND_STATIC;
    rt->prefix_n = n;
    return 0;
  }
  return compile_special(rt, pattern, n);
}

static void set_text(MuroHttpResponse *resp, int status, const char *reason, const char *headers,
                     const char *body) {
  resp->status = status;
  resp->reason = reason ? reason : "";
  resp->reason_len = reason ? strlen(reason) : 0;
  resp->headers = headers ? headers : "";
  resp->headers_len = headers ? strlen(headers) : 0;
  resp->body = body ? (const uint8_t *)body : NULL;
  resp->body_len = body ? strlen(body) : 0;
}

/* Writes the Allow line into the response. The seven names are the
   only bits registration accepts, and 64 bytes holds all of them. */
static void format_allow(MuroHttpResponse *resp, uint64_t bits) {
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
  memcpy(resp->allow_buf, "Allow: ", 7);
  o = 7;
  for (i = 0; i < 7; i++) {
    size_t ln;
    size_t extra;
    if ((bits & bv[i]) == 0) continue;
    ln = strlen(nm[i]);
    extra = first ? 0 : 2;
    if (o + extra + ln + 2 >= sizeof resp->allow_buf) break;
    if (!first) {
      resp->allow_buf[o++] = ',';
      resp->allow_buf[o++] = ' ';
    }
    first = 0;
    memcpy(resp->allow_buf + o, nm[i], ln);
    o += ln;
  }
  resp->allow_buf[o++] = '\r';
  resp->allow_buf[o++] = '\n';
  resp->allow_buf[o] = 0;
  resp->headers = resp->allow_buf;
  resp->headers_len = o;
}

static int method_ok(const Route *rt, uint64_t bit) {
  if (rt->any) return 1;
  return rr_admit(rt->methods, bit) != 0;
}

static muro__slice pat_prefix(const Route *rt) {
  return muro__slice_of((const uint8_t *)rt->pat, rt->prefix_n);
}

/* 0 miss, 1 path and method, 2 path only. pack is filled on a 1. */
static int route_hit(const Route *rt, muro__slice path, uint64_t bit, uint64_t pack[4], int *npar) {
  *npar = 0;
  if (rt->kind == KIND_STATIC) {
    /* A different length is not equal. Skip the book call on that miss. */
    if (path.n != rt->prefix_n) return 0;
    if (!rr_staticEq(path, pat_prefix(rt))) return 0;
    return method_ok(rt, bit) ? 1 : 2;
  }
  if (rt->kind == KIND_ONE) {
    uint64_t pk = rr_oneParam(path, pat_prefix(rt));
    if (!pk) return 0;
    pack[0] = pk;
    *npar = 1;
    return method_ok(rt, bit) ? 1 : 2;
  }
  if (rt->kind == KIND_STAR) {
    uint64_t pk = rr_starHit(path, pat_prefix(rt));
    if (!pk) return 0;
    pack[0] = pk;
    *npar = 1;
    return method_ok(rt, bit) ? 1 : 2;
  }
  {
    uint64_t sb = rt->any ? rr_bitGet() : bit;
    rr_Hit h = rr_scan(path, sb, muro__slice_of(rt->table, rt->table_n));
    uint64_t code = rr_hitCode(h);
    int n;
    if (code == 1) return 0;
    if (!rt->any && code != 0) return 2;
    n = (int)rr_hitN(h);
    if (n > 4) n = 4;
    *npar = n;
    if (n > 0) pack[0] = rr_hitP0(h);
    if (n > 1) pack[1] = rr_hitP1(h);
    if (n > 2) pack[2] = rr_hitP2(h);
    if (n > 3) pack[3] = rr_hitP3(h);
    return 1;
  }
}

static void fill_match(Ctx *ctx, const Route *rt, const uint64_t pack[4], int npar) {
  int i;
  if (npar <= 0) {
    ctx->match.n = 0;
    ctx->view.match = &ctx->match;
    return;
  }
  if (npar > 4) npar = 4;
  ctx->match.n = npar;
  for (i = 0; i < npar; i++) {
    ctx->match.name[i] = rt->names[i];
    ctx->match.pack[i] = pack[i];
  }
  ctx->view.match = &ctx->match;
}

static int call_handler(Ctx *ctx) {
  Route *rt = &ctx->r->routes[ctx->win];
  if (!rt->fn) return -1;
  return rt->fn(&ctx->view, ctx->resp, rt->user);
}

static int run_list(Mw *mw, int n, int (*handler)(Ctx *), Ctx *ctx) {
  pp_Step st = pp_enter((uint64_t)n);
  int guard = n * 3 + 4;
  while (guard-- > 0) {
    uint64_t act = pp_stepAct(st);
    uint64_t ix = pp_stepIx(st);
    uint64_t stop = 0;
    if (act == 0) {
      int rc;
      if (ix >= (uint64_t)n) return -1;
      if (mw[ix].before) {
        rc = mw[ix].before(&ctx->view, ctx->resp, mw[ix].before_user);
        if (rc < 0) return rc;
        if (rc > 0) stop = 1;
      }
    } else if (act == 1) {
      int rc = handler(ctx);
      if (rc < 0) return rc;
    } else if (act == 2) {
      if (ix < (uint64_t)n && mw[ix].after)
        mw[ix].after(&ctx->view, ctx->resp, mw[ix].after_user);
    } else {
      return 0;
    }
    st = pp_go((uint64_t)n, act, ix, stop);
  }
  return -1;
}

static void write_404(Ctx *ctx) {
  MuroHttpRouter *r = ctx->r;
  if (r->nf_status) {
    set_text(ctx->resp, r->nf_status, r->nf_reason ? r->nf_reason : "Not Found", r->nf_headers,
             r->nf_body);
    return;
  }
  set_text(ctx->resp, 404, "Not Found", NULL, NULL);
}

static void write_405(Ctx *ctx, int pix, uint64_t allow) {
  Route *rt = &ctx->r->routes[pix];
  if (rt->deny_status) {
    set_text(ctx->resp, rt->deny_status, rt->deny_reason ? rt->deny_reason : "Method Not Allowed",
             rt->deny_headers, rt->deny_body);
    return;
  }
  set_text(ctx->resp, 405, rt->deny_reason ? rt->deny_reason : "Method Not Allowed", NULL, NULL);
  format_allow(ctx->resp, allow);
}

static inline int bytes_eq(const void *a, const void *b, size_t n) {
  const uint8_t *x = (const uint8_t *)a;
  const uint8_t *y = (const uint8_t *)b;
  while (n >= 8) {
    uint64_t u, v;
    memcpy(&u, x, 8);
    memcpy(&v, y, 8);
    if (u != v) return 0;
    x += 8;
    y += 8;
    n -= 8;
  }
  if (n >= 4) {
    uint32_t u, v;
    memcpy(&u, x, 4);
    memcpy(&v, y, 4);
    if (u != v) return 0;
    x += 4;
    y += 4;
    n -= 4;
  }
  while (n--) {
    if (*x++ != *y++) return 0;
  }
  return 1;
}

static unsigned rt_memo_idx(const uint8_t *m, size_t mn, const uint8_t *p, size_t pn) {
  uint32_t h = (uint32_t)mn * 2654435761u ^ (uint32_t)pn * 2246822519u;
  if (mn) h ^= (uint32_t)m[0] * 3266489917u ^ (uint32_t)m[mn - 1] * 668265263u;
  if (pn)
    h ^= (uint32_t)p[0] * 374761393u ^ (uint32_t)p[pn >> 1] * 16777619u ^
         (uint32_t)p[pn - 1] * 2654435761u;
  h ^= h >> 16;
  return h & (RT_MEMO_SLOTS - 1);
}

static int route_phase(Ctx *ctx) {
  MuroHttpRouter *r = ctx->r;
  const uint8_t *mp = ctx->view.method.p;
  size_t mn = ctx->view.method.n;
  const uint8_t *pp = ctx->view.path.p;
  size_t pn = ctx->view.path.n;
  RtMemo *rm = NULL;
  muro__slice path;
  uint64_t bit;
  rr_Dec d;
  uint64_t pack[4];
  int npar = 0;
  int i;
  uint64_t st;
  int win = 0;
  int pix = 0;
  uint64_t allow = 0;
  if (mn <= RT_MEMO_METH_MAX && pn <= RT_MEMO_PATH_MAX && (mn == 0 || mp) && (pn == 0 || pp)) {
    rm = &r->memo[rt_memo_idx(mp, mn, pp, pn)];
    if (rm->used && rm->mn == mn && rm->pn == pn &&
        (mn == 0 || bytes_eq(rm->meth, mp, mn)) &&
        (pn == 0 || bytes_eq(rm->path, pp, pn))) {
      if (rm->st == 1) {
        write_404(ctx);
        return 0;
      }
      if (rm->st == 2) {
        write_405(ctx, (int)rm->pix, rm->allow);
        return 0;
      }
      ctx->win = (int)rm->win;
      fill_match(ctx, &r->routes[ctx->win], rm->pack, (int)rm->npar);
      if (r->routes[ctx->win].nw == 0) return call_handler(ctx);
      return run_list(r->routes[ctx->win].mw, r->routes[ctx->win].nw, call_handler, ctx);
    }
  }
  path = muro__slice_of(pp, pn);
  bit = rr_methodBit(muro__slice_of(mp, mn));
  d = rr_decBlank();
  memset(pack, 0, sizeof pack);
  for (i = 0; i < r->n; i++) {
    uint64_t one[4];
    int np = 0;
    int hit = route_hit(&r->routes[i], path, bit, one, &np);
    uint64_t before_m;
    /* note on a miss is the identity. Skip that call. */
    if (!hit) continue;
    before_m = rr_decSawM(d);
    d = rr_note(d, (uint64_t)hit, r->routes[i].methods, (uint64_t)i);
    if (hit == 1 && before_m == 0) {
      npar = np;
      memcpy(pack, one, sizeof pack);
    }
    /* decStop is 1 after the first method match. Allow is only
       written on 405, and a method match means this is not a 405. */
    if (rr_decStop(d)) break;
  }
  st = rr_status(rr_decSawP(d), rr_decSawM(d));
  if (st == 2) {
    pix = (int)rr_decPix(d);
    allow = rr_decAllow(d);
  } else if (st == 0) {
    win = (int)rr_decWin(d);
  }
  if (rm) {
    rm->st = (uint8_t)st;
    rm->mn = (uint8_t)mn;
    rm->pn = (uint8_t)pn;
    rm->npar = (uint8_t)npar;
    rm->win = (int16_t)win;
    rm->pix = (int16_t)pix;
    rm->allow = allow;
    memcpy(rm->pack, pack, sizeof pack);
    if (mn) memcpy(rm->meth, mp, mn);
    if (pn) memcpy(rm->path, pp, pn);
    rm->used = 1;
  }
  if (st == 1) {
    write_404(ctx);
    return 0;
  }
  if (st == 2) {
    write_405(ctx, pix, allow);
    return 0;
  }
  ctx->win = win;
  fill_match(ctx, &r->routes[ctx->win], pack, npar);
  if (r->routes[ctx->win].nw == 0) return call_handler(ctx);
  return run_list(r->routes[ctx->win].mw, r->routes[ctx->win].nw, call_handler, ctx);
}

MuroHttpRouter *muro_http_router_new(void) {
  return calloc(1, sizeof(MuroHttpRouter));
}

void muro_http_router_free(MuroHttpRouter *r) {
  int i;
  if (!r) return;
  for (i = 0; i < r->n; i++) route_clear(&r->routes[i]);
  free(r);
}

int muro_http_route(MuroHttpRouter *r, unsigned methods, int imply_head, const char *pattern,
                    MuroHttpHandler fn, void *user, int deny_status, const char *deny_reason,
                    const char *deny_headers, const char *deny_body) {
  Route *rt;
  unsigned any;
  uint64_t bits;
  if (!r || !fn || r->n >= ROUTE_MAX) return -1;
  any = methods & MURO_HTTP_ANY_METHOD;
  bits = methods & ~MURO_HTTP_ANY_METHOD;
  if (bits & ~0x7fu) return -1;
  if (!bits && !any) return -1;
  if (imply_head) bits = rr_maskHead(bits);
  rt = &r->routes[r->n];
  memset(rt, 0, sizeof *rt);
  rt->methods = bits;
  rt->any = any ? 1 : 0;
  rt->fn = fn;
  rt->user = user;
  rt->deny_status = deny_status;
  rt->deny_reason = deny_reason;
  rt->deny_headers = deny_headers;
  rt->deny_body = deny_body;
  if (compile_pattern(rt, pattern) < 0) {
    route_clear(rt);
    return -1;
  }
  r->n++;
  memset(r->memo, 0, sizeof r->memo);
  return 0;
}

int muro_http_use(MuroHttpRouter *r, MuroHttpBefore before, void *before_user, MuroHttpAfter after,
                  void *after_user) {
  Mw *mw;
  if (!r || r->app_n >= MW_APP || (!before && !after)) return -1;
  mw = &r->app[r->app_n++];
  mw->before = before;
  mw->before_user = before_user;
  mw->after = after;
  mw->after_user = after_user;
  return 0;
}

int muro_http_route_use(MuroHttpRouter *r, const char *pattern, MuroHttpBefore before,
                        void *before_user, MuroHttpAfter after, void *after_user) {
  int i;
  int found = 0;
  if (!r || !pattern || (!before && !after)) return -1;
  for (i = 0; i < r->n; i++) {
    if (!r->routes[i].pat || strcmp(r->routes[i].pat, pattern) != 0) continue;
    found = 1;
    if (r->routes[i].nw >= MW_ROUTE) return -1;
  }
  if (!found) return -1;
  for (i = 0; i < r->n; i++) {
    Route *rt = &r->routes[i];
    Mw *mw;
    if (!rt->pat || strcmp(rt->pat, pattern) != 0) continue;
    mw = &rt->mw[rt->nw++];
    mw->before = before;
    mw->before_user = before_user;
    mw->after = after;
    mw->after_user = after_user;
  }
  return 0;
}

void muro_http_router_not_found(MuroHttpRouter *r, int status, const char *reason,
                                const char *headers, const char *body) {
  if (!r) return;
  r->nf_status = status;
  r->nf_reason = reason;
  r->nf_headers = headers;
  r->nf_body = body;
}

int muro_http_router_serve(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  Ctx ctx;
  MuroHttpRouter *r = user;
  if (!r || !req || !resp) return -1;
  ctx.r = r;
  ctx.view = *req;
  ctx.view.match = NULL;
  ctx.resp = resp;
  ctx.win = 0;
  if (r->app_n == 0) return route_phase(&ctx);
  return run_list(r->app, r->app_n, route_phase, &ctx);
}

int muro_http_param(const MuroHttpRequest *req, const char *name, MuroHttpSlice *out) {
  int i;
  if (!req || !req->match || !name || !out) return 0;
  for (i = 0; i < req->match->n && i < 4; i++) {
    uint64_t pk;
    size_t off;
    size_t len;
    if (!req->match->name[i] || strcmp(req->match->name[i], name) != 0) continue;
    pk = req->match->pack[i];
    off = (size_t)(pk >> 32);
    len = (size_t)(pk & 0xffffffffu);
    if (!req->path.p || off > req->path.n || len > req->path.n - off) return 0;
    out->p = req->path.p + off;
    out->n = len;
    return 1;
  }
  return 0;
}

static int decode_span(const uint8_t *src, size_t n, uint8_t *dst, size_t cap, size_t *out_n) {
  size_t i = 0;
  size_t o = 0;
  if (!src && n) return -1;
  while (i < n) {
    uint8_t b = src[i];
    uint64_t v;
    if (b == '%') {
      if (i + 2 >= n) return -1;
      v = qy_pctByte(src[i + 1], src[i + 2]);
      if (v > 255) return -1;
      i += 3;
    } else {
      v = qy_expand(b);
      i++;
    }
    if (o >= cap || !dst) return -2;
    dst[o++] = (uint8_t)v;
  }
  if (out_n) *out_n = o;
  return 1;
}

int muro_http_pct_decode(const uint8_t *src, size_t n, uint8_t *dst, size_t cap, size_t *out_n) {
  return decode_span(src, n, dst, cap, out_n);
}

/* Pure-function memo for qy_find(src, key) and its unpacked word
   verdict. An exact byte-for-byte match on (src, key) reuses the
   checked book's unpacked result directly without repeating the six
   accessor calls. One process serves with one thread. */
enum { QY_MEMO_SLOTS = 32, QY_MEMO_SRC_MAX = 256, QY_MEMO_KEY_MAX = 64 };

typedef struct QyMemo {
  uint8_t used;
  uint8_t ok;
  uint8_t dup;
  uint8_t bad;
  uint8_t enc;
  uint8_t kn;
  uint16_t sn;
  uint16_t off;
  uint16_t len;
  uint8_t src[QY_MEMO_SRC_MAX];
  uint8_t key[QY_MEMO_KEY_MAX];
} QyMemo;

static QyMemo g_qy_memo[QY_MEMO_SLOTS];

static unsigned qy_memo_hash(const uint8_t *s, size_t sn, const uint8_t *k, size_t kn) {
  uint32_t h = (uint32_t)sn * 2654435761u ^ (uint32_t)kn * 2246822519u;
  if (sn)
    h ^= (uint32_t)s[0] * 3266489917u ^ (uint32_t)s[sn >> 1] * 668265263u ^
         (uint32_t)s[sn - 1] * 374761393u;
  if (kn) h ^= (uint32_t)k[0] * 16777619u ^ (uint32_t)k[kn - 1] * 2654435761u;
  h ^= h >> 16;
  return h & (QY_MEMO_SLOTS - 1);
}

static int pair_get(muro__slice src, const char *key, uint8_t *dst, size_t cap, MuroHttpSlice *out,
                    int *dup) {
  qy_Found f;
  uint64_t off;
  uint64_t len;
  int ok, is_dup, is_bad, is_enc;
  size_t decoded = 0;
  size_t kn;
  int rc;
  if (dup) *dup = 0;
  if (!key || src.n == 0) return 0;
  kn = (key[0] && !key[1]) ? 1 : strlen(key);
  if (src.n <= QY_MEMO_SRC_MAX && kn <= QY_MEMO_KEY_MAX && src.p) {
    unsigned ix = qy_memo_hash(src.p, src.n, (const uint8_t *)key, kn);
    QyMemo *m = &g_qy_memo[ix];
    if (m->used && m->sn == src.n && m->kn == kn &&
        (kn == 1 ? m->key[0] == (uint8_t)key[0] : (kn == 0 || bytes_eq(m->key, key, kn))) &&
        bytes_eq(m->src, src.p, src.n)) {
      if (!m->ok) return 0;
      if (dup) *dup = m->dup;
      if (m->bad) return -1;
      off = m->off;
      len = m->len;
      if (!m->enc) {
        if (out) {
          out->p = src.p + (size_t)off;
          out->n = (size_t)len;
        }
        return 1;
      }
      rc = decode_span(src.p + (size_t)off, (size_t)len, dst, cap, &decoded);
      if (rc < 0) return rc;
      if (out) {
        out->p = dst;
        out->n = decoded;
      }
      return 1;
    }
    f = qy_find(src, muro__slice_of((const uint8_t *)key, kn));
    ok = qy_qOk(f) ? 1 : 0;
    is_dup = ok && qy_qDup(f) ? 1 : 0;
    is_bad = ok && qy_qBad(f) ? 1 : 0;
    off = (ok && !is_bad) ? qy_qOff(f) : 0;
    len = (ok && !is_bad) ? qy_qLen(f) : 0;
    is_enc = (ok && !is_bad && qy_qEnc(f)) ? 1 : 0;
    if (ok && !is_bad && (off > src.n || len > src.n - off)) {
      is_bad = 1;
      off = 0;
      len = 0;
    }
    m->ok = (uint8_t)ok;
    m->dup = (uint8_t)is_dup;
    m->bad = (uint8_t)is_bad;
    m->enc = (uint8_t)is_enc;
    m->kn = (uint8_t)kn;
    m->sn = (uint16_t)src.n;
    m->off = (uint16_t)off;
    m->len = (uint16_t)len;
    memcpy(m->src, src.p, src.n);
    if (kn) memcpy(m->key, key, kn);
    m->used = 1;
    if (!ok) return 0;
    if (dup) *dup = is_dup;
    if (is_bad) return -1;
    if (!is_enc) {
      if (out) {
        out->p = src.p + (size_t)off;
        out->n = (size_t)len;
      }
      return 1;
    }
    rc = decode_span(src.p + (size_t)off, (size_t)len, dst, cap, &decoded);
    if (rc < 0) return rc;
    if (out) {
      out->p = dst;
      out->n = decoded;
    }
    return 1;
  }
  f = qy_find(src, muro__slice_of((const uint8_t *)key, kn));
  if (!qy_qOk(f)) return 0;
  if (dup) *dup = qy_qDup(f) ? 1 : 0;
  if (qy_qBad(f)) return -1;
  off = qy_qOff(f);
  len = qy_qLen(f);
  if (off > src.n || len > src.n - off) return -1;
  if (!qy_qEnc(f)) {
    if (out) {
      out->p = src.p + (size_t)off;
      out->n = (size_t)len;
    }
    return 1;
  }
  rc = decode_span(src.p + (size_t)off, (size_t)len, dst, cap, &decoded);
  if (rc < 0) return rc;
  if (out) {
    out->p = dst;
    out->n = decoded;
  }
  return 1;
}

int muro_http_query_get(const MuroHttpRequest *req, const char *key, uint8_t *dst, size_t cap,
                        MuroHttpSlice *out, int *dup) {
  if (dup) *dup = 0;
  if (!req || !key) return 0;
  if (req->query.n == 0) return 0;
  return pair_get(muro__slice_of(req->query.p, req->query.n), key, dst, cap, out, dup);
}

int muro_http_form_get(const MuroHttpRequest *req, const char *key, uint8_t *dst, size_t cap,
                       MuroHttpSlice *out, int *dup) {
  MuroHttpSlice ct;
  if (dup) *dup = 0;
  if (!req || !key) return 0;
  if (!muro_http_header_find(req, "content-type", &ct)) return 0;
  if (!qy_formType(muro__slice_of(ct.p, ct.n))) return 0;
  if (req->body.n == 0 && req->body_in) return -3;
  if (req->body.n == 0) return 0;
  return pair_get(muro__slice_of(req->body.p, req->body.n), key, dst, cap, out, dup);
}

int muro_http_json_ok(MuroHttpSlice body) {
  return js_ok(muro__slice_of(body.p, body.n)) ? 1 : 0;
}

int muro_http_body_copy(const MuroHttpRequest *req, uint8_t *dst, size_t cap, size_t *out_n) {
  size_t o;
  if (!req) return -1;
  if (req->body.n > 0) {
    if (!req->body.p) return -1;
    if (req->body.n > cap) return -2;
    if (dst && req->body.n) memcpy(dst, req->body.p, req->body.n);
    if (out_n) *out_n = req->body.n;
    return 1;
  }
  if (!req->body_in) {
    if (out_n) *out_n = 0;
    return 1;
  }
  o = 0;
  for (;;) {
    uint8_t extra;
    uint8_t *dp;
    size_t room;
    int rd;
    if (o < cap && dst) {
      dp = dst + o;
      room = cap - o;
    } else {
      dp = &extra;
      room = 1;
    }
    rd = muro_http_body_read(req->body_in, dp, room);
    if (rd < 0) return -1;
    if (rd == 0) {
      if (out_n) *out_n = o;
      return 1;
    }
    if (o >= cap || !dst) return -2;
    o += (size_t)rd;
  }
}

int muro_http_body_take(const MuroHttpRequest *req, uint8_t **out, size_t cap, size_t *out_n) {
  uint8_t *buf = NULL;
  size_t n = 0;
  size_t have = 0;
  if (out) *out = NULL;
  if (out_n) *out_n = 0;
  if (!req || !out) return -1;
  if (req->body.n > 0) {
    if (!req->body.p) return -1;
    if (req->body.n > cap) return -2;
    buf = malloc(req->body.n);
    if (!buf) return -1;
    memcpy(buf, req->body.p, req->body.n);
    *out = buf;
    if (out_n) *out_n = req->body.n;
    return 1;
  }
  if (!req->body_in) return 1;
  for (;;) {
    uint8_t tmp[8192];
    size_t room;
    size_t got;
    int rd;
    /* One byte past cap tells a full buffer from a longer body.
       body_read rejects a zero length. */
    if (n == cap) {
      uint8_t extra;
      rd = muro_http_body_read(req->body_in, &extra, 1);
      if (rd < 0) {
        free(buf);
        return -1;
      }
      if (rd == 0) break;
      free(buf);
      return -2;
    }
    room = sizeof tmp;
    if (room > cap - n) room = cap - n;
    rd = muro_http_body_read(req->body_in, tmp, room);
    if (rd < 0) {
      free(buf);
      return -1;
    }
    if (rd == 0) break;
    got = (size_t)rd;
    if (got > cap - n || n > SIZE_MAX - got) {
      free(buf);
      return -1;
    }
    if (n + got > have) {
      size_t nc = have ? have : 8192;
      uint8_t *np;
      while (nc < n + got) {
        if (nc > SIZE_MAX / 2) {
          free(buf);
          return -1;
        }
        nc *= 2;
      }
      if (nc > cap) nc = cap;
      if (nc < n + got) {
        free(buf);
        return -2;
      }
      np = realloc(buf, nc);
      if (!np) {
        free(buf);
        return -1;
      }
      buf = np;
      have = nc;
    }
    memcpy(buf + n, tmp, got);
    n += got;
  }
  *out = buf;
  if (out_n) *out_n = n;
  return 1;
}

int muro_http_body_discard(const MuroHttpRequest *req) {
  if (!req) return -1;
  if (req->body.n > 0 && !req->body.p) return -1;
  if (req->body.n > 0 || !req->body_in) return 1;
  for (;;) {
    uint8_t tmp[8192];
    int rd = muro_http_body_read(req->body_in, tmp, sizeof tmp);
    if (rd < 0) return -1;
    if (rd == 0) return 1;
  }
}
