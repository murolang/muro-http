/* Test the HTTP/2 flow-control and field-semantics object emitted from
   priv/muro/http2/h2sem.muro (c/generated/h2sem.c).

   The book's own equations are closed cases. This file checks the same
   object against a second statement of RFC 9113 §5.2, §6.9, and §8
   written here in plain C (ref_update, ref_sendable, ref_send,
   ref_recv, ref_initial, ref_field, ref_end, ref_data, ref_finish), on
   hand vectors for every rule, boundary sweeps, and a seeded random
   sweep of more than a million cases. Nothing here calls the book's
   own rule functions to make an expected value. Results are read only
   through the book's getters (winClass, acctConn, hsFault, ...). The
   paths a host calls must leave muro_http_allocs() at zero. */
#include "h2sem.h"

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

/* RFC 9113 §6.9.1 and §7. */
#define MAXW 2147483647LL
#define MINW (-2147483647LL - 1)
#define E_NONE 0
#define E_PROTO 1
#define E_FLOW 3
/* Class words of the book. */
#define C_OK 0
#define C_BLOCKED 1
#define C_STREAM 2
#define C_CONN 3
/* Fault words of the book. */
enum {
  F_OK, F_NAME_EMPTY, F_NAME_CHAR, F_VALUE_CHAR, F_VALUE_SPACE, F_PSEUDO_LATE,
  F_PSEUDO_TRAILER, F_PSEUDO_UNKNOWN, F_PSEUDO_ROLE, F_PSEUDO_DUP, F_CONN_HEADER,
  F_TE, F_LENGTH_BAD, F_LENGTH_CONFLICT, F_PSEUDO_MISSING, F_STATUS_BAD,
  F_PATH_BAD, F_CONNECT_BAD, F_LENGTH_OVER, F_LENGTH_SHORT, F_TRAILER_NO_END
};
enum { REQ, RESP, TRAIL };

/* ---- seeded generator ------------------------------------------------ */

static uint64_t rng = 0x9e3779b97f4a7c15ULL;
static uint64_t next64(void) {
  rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
  return rng;
}
static uint64_t below(uint64_t n) { return n ? next64() % n : 0; }

/* ---- reference: flow control ------------------------------------------ */

typedef struct { int cls, code; int64_t val; } RWin;
typedef struct { int cls, code; int64_t conn, stream; } RAcct;

static RWin ref_update(uint64_t sid, int64_t w, uint64_t incr) {
  RWin r = { C_OK, E_NONE, w };
  int scope = sid == 0 ? C_CONN : C_STREAM;
  int64_t inc = (int64_t)(incr & 0x7fffffffu);
  if (inc == 0) { r.cls = scope; r.code = E_PROTO; return r; }
  if (w + inc > MAXW) { r.cls = scope; r.code = E_FLOW; return r; }
  r.val = w + inc;
  return r;
}

static uint64_t ref_sendable(int64_t c, int64_t s, uint64_t mf) {
  if (c <= 0 || s <= 0) return 0;
  uint64_t m = (uint64_t)(c < s ? c : s);
  return m < mf ? m : mf;
}

static RAcct ref_send(int64_t c, int64_t s, uint64_t mf, uint64_t len) {
  RAcct r = { C_OK, E_NONE, c, s };
  if (len == 0) return r;
  if (len > ref_sendable(c, s, mf)) { r.cls = C_BLOCKED; return r; }
  r.conn = c - (int64_t)len; r.stream = s - (int64_t)len;
  return r;
}

static int ref_exceeds(int64_t w, uint64_t len) {
  if (len == 0) return 0;
  if (w < 0) return 1;
  return len > (uint64_t)w;
}

static RAcct ref_recv(int64_t c, int64_t s, uint64_t len) {
  RAcct r = { C_OK, E_NONE, c, s };
  if (ref_exceeds(c, len)) { r.cls = C_CONN; r.code = E_FLOW; return r; }
  if (ref_exceeds(s, len)) { r.cls = C_STREAM; r.code = E_FLOW; r.conn = c - (int64_t)len; return r; }
  r.conn = c - (int64_t)len; r.stream = s - (int64_t)len;
  return r;
}

static RWin ref_initial(uint64_t old, uint64_t nw, int64_t w) {
  RWin r = { C_CONN, E_FLOW, w };
  if (nw > (uint64_t)MAXW) return r;
  int64_t moved = w + ((int64_t)nw - (int64_t)old);
  if (moved > MAXW || moved < MINW) return r;
  r.cls = C_OK; r.code = E_NONE; r.val = moved;
  return r;
}

/* ---- the book, through its getters ------------------------------------- */

static RWin book_update(uint64_t sid, int64_t w, uint64_t incr) {
  h2sem_Win v = h2sem_windowUpdate(sid, w, incr);
  RWin r = { (int)h2sem_winClass(v), (int)h2sem_winCode(v), h2sem_winValue(v) };
  return r;
}
static RWin book_initial(uint64_t old, uint64_t nw, int64_t w) {
  h2sem_Win v = h2sem_initialUpdate(old, nw, w);
  RWin r = { (int)h2sem_winClass(v), (int)h2sem_winCode(v), h2sem_winValue(v) };
  return r;
}
static RAcct book_acct(h2sem_Acct a) {
  RAcct r = { (int)h2sem_acctClass(a), (int)h2sem_acctCode(a), h2sem_acctConn(a), h2sem_acctStream(a) };
  return r;
}
static int win_eq(RWin a, RWin b) { return a.cls == b.cls && a.code == b.code && a.val == b.val; }
static int acct_eq(RAcct a, RAcct b) {
  return a.cls == b.cls && a.code == b.code && a.conn == b.conn && a.stream == b.stream;
}

static void check_update(uint64_t sid, int64_t w, uint64_t incr) {
  RWin b = book_update(sid, w, incr), r = ref_update(sid, w, incr);
  CHECK(win_eq(b, r), "windowUpdate(%llu, %lld, %llu): got %d/%d/%lld want %d/%d/%lld",
        (unsigned long long)sid, (long long)w, (unsigned long long)incr, b.cls, b.code,
        (long long)b.val, r.cls, r.code, (long long)r.val);
}
static void check_initial(uint64_t old, uint64_t nw, int64_t w) {
  RWin b = book_initial(old, nw, w), r = ref_initial(old, nw, w);
  CHECK(win_eq(b, r), "initialUpdate(%llu, %llu, %lld): got %d/%d/%lld want %d/%d/%lld",
        (unsigned long long)old, (unsigned long long)nw, (long long)w, b.cls, b.code,
        (long long)b.val, r.cls, r.code, (long long)r.val);
}
static void check_sendable(int64_t c, int64_t s, uint64_t mf) {
  uint64_t b = h2sem_sendable(c, s, mf), r = ref_sendable(c, s, mf);
  CHECK(b == r, "sendable(%lld, %lld, %llu) = %llu, want %llu", (long long)c, (long long)s,
        (unsigned long long)mf, (unsigned long long)b, (unsigned long long)r);
  /* The properties on their own: never above maxFrame, never above a
     positive window, and 0 at a window that is not positive. */
  CHECK(b <= mf, "sendable above maxFrame");
  if (c > 0) CHECK(b <= (uint64_t)c, "sendable above the connection window");
  if (s > 0) CHECK(b <= (uint64_t)s, "sendable above the stream window");
  if (c <= 0 || s <= 0) CHECK(b == 0, "sendable not 0 at a blocked window");
}
static void check_send(int64_t c, int64_t s, uint64_t mf, uint64_t len) {
  RAcct b = book_acct(h2sem_dataSend(c, s, mf, len)), r = ref_send(c, s, mf, len);
  CHECK(acct_eq(b, r), "dataSend(%lld, %lld, %llu, %llu): got %d/%lld/%lld want %d/%lld/%lld",
        (long long)c, (long long)s, (unsigned long long)mf, (unsigned long long)len, b.cls,
        (long long)b.conn, (long long)b.stream, r.cls, (long long)r.conn, (long long)r.stream);
}
static void check_recv(int64_t c, int64_t s, uint64_t len) {
  RAcct b = book_acct(h2sem_dataRecv(c, s, len)), r = ref_recv(c, s, len);
  CHECK(acct_eq(b, r), "dataRecv(%lld, %lld, %llu): got %d/%d/%lld/%lld want %d/%d/%lld/%lld",
        (long long)c, (long long)s, (unsigned long long)len, b.cls, b.code, (long long)b.conn,
        (long long)b.stream, r.cls, r.code, (long long)r.conn, (long long)r.stream);
}

static void expect_update(uint64_t sid, int64_t w, uint64_t incr, int cls, int code, int64_t val,
                          const char *what) {
  RWin b = book_update(sid, w, incr);
  CHECK(b.cls == cls && b.code == code && b.val == val, "%s: got %d/%d/%lld", what, b.cls, b.code,
        (long long)b.val);
}

static void test_flow_hand(void) {
  /* §6.9: increment 0 is PROTOCOL_ERROR, connection on 0, stream else. */
  expect_update(0, 65535, 0, C_CONN, E_PROTO, 65535, "zero increment on stream 0");
  expect_update(1, 65535, 0, C_STREAM, E_PROTO, 65535, "zero increment on stream 1");
  expect_update(0, 10, 0x80000000u, C_CONN, E_PROTO, 10, "reserved bit only");
  expect_update(9, -5, 0x80000000u, C_STREAM, E_PROTO, -5, "reserved bit only, negative window");
  /* §6.9.1: past 2^31-1 is FLOW_CONTROL_ERROR. */
  expect_update(0, MAXW, 1, C_CONN, E_FLOW, MAXW, "connection overflow");
  expect_update(3, MAXW, 1, C_STREAM, E_FLOW, MAXW, "stream overflow");
  expect_update(3, 1, 0x7fffffff, C_STREAM, E_FLOW, 1, "max increment on 1");
  expect_update(3, 0, 0x7fffffff, C_OK, E_NONE, MAXW, "max increment on 0");
  expect_update(0, MAXW - 1, 1, C_OK, E_NONE, MAXW, "up to the maximum");
  expect_update(1, 5, 0x80000001u, C_OK, E_NONE, 6, "reserved bit ignored");
  expect_update(1, -100, 50, C_OK, E_NONE, -50, "negative window rises");
  expect_update(1, MINW, 0x7fffffff, C_OK, E_NONE, -1, "minimum window");
  /* sendable. */
  CHECK(h2sem_sendable(100, 70000, 16384) == 100, "sendable connection least");
  CHECK(h2sem_sendable(70000, 200, 16384) == 200, "sendable stream least");
  CHECK(h2sem_sendable(65535, 65535, 16384) == 16384, "sendable frame least");
  CHECK(h2sem_sendable(0, 65535, 16384) == 0, "sendable connection 0");
  CHECK(h2sem_sendable(65535, -1, 16384) == 0, "sendable stream negative");
  /* DATA sent. */
  RAcct a = book_acct(h2sem_dataSend(-3, -4, 16384, 0));
  CHECK(a.cls == C_OK && a.conn == -3 && a.stream == -4, "empty DATA at negative windows");
  a = book_acct(h2sem_dataSend(65535, 1000, 16384, 1001));
  CHECK(a.cls == C_BLOCKED && a.conn == 65535 && a.stream == 1000, "send past the stream window");
  a = book_acct(h2sem_dataSend(65535, 1000, 16384, 1000));
  CHECK(a.cls == C_OK && a.conn == 64535 && a.stream == 0, "send the whole stream window");
  /* DATA received. */
  a = book_acct(h2sem_dataRecv(100, 1000, 101));
  CHECK(a.cls == C_CONN && a.code == E_FLOW && a.conn == 100 && a.stream == 1000, "recv over connection");
  a = book_acct(h2sem_dataRecv(1000, 100, 101));
  CHECK(a.cls == C_STREAM && a.code == E_FLOW && a.conn == 899 && a.stream == 100, "recv over stream");
  a = book_acct(h2sem_dataRecv(1000, -5, 1));
  CHECK(a.cls == C_STREAM && a.code == E_FLOW, "recv on a negative stream window");
  a = book_acct(h2sem_dataRecv(-1, -2, 0));
  CHECK(a.cls == C_OK && a.conn == -1 && a.stream == -2, "empty DATA received at negative windows");
  /* §6.9.2. */
  RWin w = book_initial(65535, 0, 100);
  CHECK(w.cls == C_OK && w.val == -65435, "initial window shrink goes negative");
  w = book_initial(65535, 2147483648u, 0);
  CHECK(w.cls == C_CONN && w.code == E_FLOW && w.val == 0, "initial window too big");
  w = book_initial(65535, MAXW, 65536);
  CHECK(w.cls == C_CONN && w.code == E_FLOW && w.val == 65536, "initial window pushes past max");
  w = book_initial(65535, MAXW, 65535);
  CHECK(w.cls == C_OK && w.val == MAXW, "initial window to max");
  CHECK(h2sem_winValue(h2sem_initialUpdate(65535, 65535, 7)) == 7, "unchanged setting");
  /* The result stays in [-2^31, 2^31-1]. initialUpdate(2, 0,
     -2147483647) would become -2147483649 without the lower bound. */
  w = book_initial(2, 0, -2147483647LL);
  CHECK(w.cls == C_CONN && w.code == E_FLOW && w.val == -2147483647LL,
        "initial window under min");
  w = book_initial(1, 0, -2147483647LL);
  CHECK(w.cls == C_OK && w.val == MINW, "initial window to min");
  w = book_initial(0, 0, -2147483647LL);
  CHECK(w.cls == C_OK && w.val == -2147483647LL, "initial window at -(2^31-1)");
  w = book_initial(1, 0, -2147483646LL);
  CHECK(w.cls == C_OK && w.val == -2147483647LL, "initial window to -(2^31-1)");
  w = book_initial(1, 0, MINW);
  CHECK(w.cls == C_CONN && w.code == E_FLOW && w.val == MINW, "initial window from min shrinks under");
  /* Constants. */
  CHECK(h2sem_maxWindow() == MAXW && h2sem_minWindow() == MINW && h2sem_defaultWindow() == 65535,
        "window constants");
}

static const int64_t edgesW[] = { MINW, MINW + 1, -65535, -2, -1, 0, 1, 2, 16383, 16384, 16385,
                                  65534, 65535, 65536, MAXW - 65535, MAXW - 2, MAXW - 1, MAXW };
static const uint64_t edgesI[] = { 0, 1, 2, 16384, 65535, 65536, 0x7ffffffeu, 0x7fffffffu,
                                   0x80000000u, 0x80000001u, 0xfffffffeu, 0xffffffffu };
static const uint64_t edgesL[] = { 0, 1, 2, 16383, 16384, 16385, 65535, 65536, 0x7fffffffu,
                                   0x80000000u, 0xffffffu, 0x1000000u };
static const uint64_t edgesF[] = { 16384, 16385, 65535, 1048576, 16777215 };
#define N(a) (sizeof(a) / sizeof((a)[0]))

static void test_flow_edges(void) {
  for (size_t i = 0; i < N(edgesW); i++)
    for (size_t j = 0; j < N(edgesI); j++) {
      check_update(0, edgesW[i], edgesI[j]);
      check_update(1, edgesW[i], edgesI[j]);
      check_update(0x7fffffff, edgesW[i], edgesI[j]);
    }
  for (size_t i = 0; i < N(edgesW); i++)
    for (size_t j = 0; j < N(edgesW); j++) {
      for (size_t k = 0; k < N(edgesF); k++) {
        check_sendable(edgesW[i], edgesW[j], edgesF[k]);
        for (size_t l = 0; l < N(edgesL); l++) check_send(edgesW[i], edgesW[j], edgesF[k], edgesL[l]);
      }
      for (size_t l = 0; l < N(edgesL); l++) check_recv(edgesW[i], edgesW[j], edgesL[l]);
    }
  for (size_t i = 0; i < N(edgesI); i++)
    for (size_t j = 0; j < N(edgesI); j++)
      for (size_t k = 0; k < N(edgesW); k++)
        if (edgesI[i] <= (uint64_t)MAXW) check_initial(edgesI[i], edgesI[j], edgesW[k]);
}

static int64_t rand_window(void) {
  switch (below(4)) {
    case 0: return edgesW[below(N(edgesW))];
    case 1: return (int64_t)below(70000) - 35000;
    default: return MINW + (int64_t)below(1ULL << 32);
  }
}
static uint64_t rand_len(void) {
  switch (below(3)) {
    case 0: return edgesL[below(N(edgesL))];
    case 1: return below(70000);
    default: return below(1ULL << 32);
  }
}

static void test_flow_random(void) {
  for (int i = 0; i < 300000; i++) {
    uint64_t sid = below(4) == 0 ? 0 : below(1ULL << 31);
    uint64_t incr = below(3) == 0 ? edgesI[below(N(edgesI))] : (uint64_t)(uint32_t)next64();
    check_update(sid, rand_window(), incr);
    int64_t c = rand_window();
    int64_t s = rand_window();
    uint64_t mf = below(2) ? edgesF[below(N(edgesF))] : 16384 + below(16777215 - 16384 + 1);
    check_sendable(c, s, mf);
    check_send(c, s, mf, rand_len());
    check_recv(c, s, rand_len());
    uint64_t old = below(1ULL << 31);
    uint64_t nw = below(3) ? below(1ULL << 31) : (uint64_t)(uint32_t)next64();
    int64_t w = rand_window();
    check_initial(old, nw, w);
  }
}

/* ---- reference: receive-window policy (§6.5.2, §6.9) ------------------ */

enum { HEADROOM = 16384 };

static uint64_t ref_recv_limit(uint64_t mb) {
  uint64_t target = mb > UINT64_MAX - (uint64_t)HEADROOM ? UINT64_MAX : mb + (uint64_t)HEADROOM;
  if (target < 65535u) return 65535u;
  if (target > (uint64_t)MAXW) return (uint64_t)MAXW;
  return target;
}

static uint64_t ref_recv_budget(uint64_t mb) {
  uint64_t limit = ref_recv_limit(mb);
  uint64_t full = limit - (uint64_t)HEADROOM;
  uint64_t cap = mb > (uint64_t)MAXW ? (uint64_t)MAXW : mb;
  /* Full 16384 headroom while max_body + 16384 <= 2^31-1. Above that the
     window cannot grow, so the reserved headroom shrinks and the budget
     is min(max_body, 2^31-1). */
  if (mb > UINT64_MAX - (uint64_t)HEADROOM || mb + (uint64_t)HEADROOM > (uint64_t)MAXW)
    return cap;
  return full;
}

static uint64_t ref_recv_raise(uint64_t mb) {
  return ref_recv_limit(mb) - 65535u;
}

static h2sem_BodyAdmit ref_body_header_admit(uint64_t has_len, uint64_t len, uint64_t mb,
                                             uint64_t es) {
  if (!has_len || es) return h2sem_muro__tag_BodyAdmit_baOk;
  return len > mb ? h2sem_muro__tag_BodyAdmit_baTooLarge : h2sem_muro__tag_BodyAdmit_baOk;
}

static h2sem_BodyAdmit ref_body_data_admit(uint64_t sh, uint64_t ch, uint64_t n, uint64_t mb) {
  uint64_t budget = ref_recv_budget(mb);
  if (n == 0) return h2sem_muro__tag_BodyAdmit_baOk;
  if (sh > mb || n > mb - sh) return h2sem_muro__tag_BodyAdmit_baTooLarge;
  if (ch > budget || n > budget - ch) return h2sem_muro__tag_BodyAdmit_baConnFull;
  return h2sem_muro__tag_BodyAdmit_baOk;
}

typedef struct {
  int cls, code;
  int64_t conn, stream;
  uint64_t conn_wu, stream_wu, held;
} RRecvAct;

static RRecvAct ref_recv_data(int64_t c, int64_t s, uint64_t held, uint64_t flen,
                              uint64_t data_len, uint64_t keep, uint64_t es) {
  RRecvAct r = { C_OK, E_NONE, c, s, 0, 0, held };
  if (flen == 0) return r;
  if (c < 0 || (uint64_t)c < flen) {
    r.cls = C_CONN; r.code = E_FLOW;
    return r;
  }
  if (s < 0 || (uint64_t)s < flen) {
    r.cls = C_STREAM; r.code = E_FLOW; r.conn_wu = flen;
    return r;
  }
  uint64_t kept = keep ? (data_len < flen ? data_len : flen) : 0;
  uint64_t unkept = flen - kept;
  uint64_t swu = (keep && !es) ? unkept : 0;
  r.conn = c - (int64_t)kept;
  r.stream = (s - (int64_t)flen) + (int64_t)swu;
  r.conn_wu = unkept;
  r.stream_wu = swu;
  r.held = held + kept < held ? UINT64_MAX : held + kept;
  return r;
}

typedef struct {
  int cls, code;
  int64_t conn;
  uint64_t wu, held;
} RRecvRel;

static RRecvRel ref_recv_release(int64_t c, uint64_t held) {
  RRecvRel r = { C_OK, E_NONE, c, 0, held };
  if (held == 0) { r.held = 0; return r; }
  if (held > (uint64_t)MAXW || c + (int64_t)held > MAXW) {
    r.cls = C_CONN; r.code = E_FLOW;
    return r;
  }
  r.conn = c + (int64_t)held;
  r.wu = held;
  r.held = 0;
  return r;
}

static void check_recv_limit(uint64_t mb) {
  uint64_t wl = ref_recv_limit(mb);
  uint64_t wb = ref_recv_budget(mb);
  uint64_t wr = ref_recv_raise(mb);
  uint64_t gl = h2sem_recvLimit(mb);
  uint64_t gb = h2sem_recvBodyBudget(mb);
  uint64_t gi = h2sem_recvInitialWindow(mb);
  uint64_t gr = h2sem_recvConnRaise(mb);
  CHECK(gl == wl && gb == wb && gi == wl && gr == wr && h2sem_recvHeadroom() == (uint64_t)HEADROOM,
        "recvLimit/Budget/Raise(%llu): got %llu/%llu/%llu/%llu want %llu/%llu/%llu",
        (unsigned long long)mb, (unsigned long long)gl, (unsigned long long)gb,
        (unsigned long long)gi, (unsigned long long)gr, (unsigned long long)wl,
        (unsigned long long)wb, (unsigned long long)wr);
  CHECK(gl >= 65535u && gl <= (uint64_t)MAXW, "recvLimit range");
  if (mb <= (uint64_t)MAXW - (uint64_t)HEADROOM) {
    CHECK(gb + (uint64_t)HEADROOM == gl, "recvBodyBudget + headroom == recvLimit");
  } else {
    uint64_t cap = mb > (uint64_t)MAXW ? (uint64_t)MAXW : mb;
    CHECK(gb == cap && gb <= gl, "ceiling budget %llu limit %llu cap %llu",
          (unsigned long long)gb, (unsigned long long)gl, (unsigned long long)cap);
  }
  if (gr > 0) {
    h2sem_Win w = h2sem_windowUpdate(0, h2sem_defaultWindow(), gr);
    CHECK(h2sem_winClass(w) == C_OK && h2sem_winValue(w) == (int64_t)gl,
          "recvConnRaise applies cleanly");
  }
}

static void check_body_admit(uint64_t sh, uint64_t ch, uint64_t n, uint64_t mb,
                             uint64_t has_len, uint64_t len, uint64_t es) {
  h2sem_BodyAdmit gh = h2sem_bodyHeaderAdmit(has_len, len, mb, es);
  h2sem_BodyAdmit wh = ref_body_header_admit(has_len, len, mb, es);
  CHECK(gh == wh, "bodyHeaderAdmit(%llu,%llu,%llu,%llu): got %d want %d",
        (unsigned long long)has_len, (unsigned long long)len,
        (unsigned long long)mb, (unsigned long long)es, (int)gh, (int)wh);
  h2sem_BodyAdmit gd = h2sem_bodyDataAdmit(sh, ch, n, mb);
  h2sem_BodyAdmit wd = ref_body_data_admit(sh, ch, n, mb);
  CHECK(gd == wd, "bodyDataAdmit(%llu,%llu,%llu,%llu): got %d want %d",
        (unsigned long long)sh, (unsigned long long)ch,
        (unsigned long long)n, (unsigned long long)mb, (int)gd, (int)wd);
}

static void check_recv_data(int64_t c, int64_t s, uint64_t held, uint64_t flen,
                            uint64_t data_len, uint64_t keep, uint64_t es) {
  h2sem_RecvAct g = h2sem_recvData(c, s, held, flen, data_len, keep, es);
  RRecvAct r = ref_recv_data(c, s, held, flen, data_len, keep, es);
  CHECK((int)h2sem_ractClass(g) == r.cls && (int)h2sem_ractCode(g) == r.code &&
        h2sem_ractConn(g) == r.conn && h2sem_ractStream(g) == r.stream &&
        h2sem_ractConnWu(g) == r.conn_wu && h2sem_ractStreamWu(g) == r.stream_wu &&
        h2sem_ractHeld(g) == r.held,
        "recvData(%lld,%lld,%llu,%llu,%llu,%llu,%llu)",
        (long long)c, (long long)s, (unsigned long long)held,
        (unsigned long long)flen, (unsigned long long)data_len,
        (unsigned long long)keep, (unsigned long long)es);
}

static void check_recv_release(int64_t c, uint64_t held) {
  h2sem_RecvRel g = h2sem_recvRelease(c, held);
  RRecvRel r = ref_recv_release(c, held);
  CHECK((int)h2sem_rrelClass(g) == r.cls && (int)h2sem_rrelCode(g) == r.code &&
        h2sem_rrelConn(g) == r.conn && h2sem_rrelWu(g) == r.wu &&
        h2sem_rrelHeld(g) == r.held,
        "recvRelease(%lld,%llu)", (long long)c, (unsigned long long)held);
}

/* max_body in [2147467264, 2147483647]: exact max_body on an empty
   connection is admitted, content-length == max_body is admitted, and
   content-length == max_body + 1 is too large. */
static void test_ceiling_single_stream(void) {
  static const uint64_t edges[] = { 2147467264ull, 2147483647ull };
  size_t i;
  for (i = 0; i < N(edges); i++) {
    uint64_t mb = edges[i];
    CHECK(h2sem_bodyDataAdmit(0, 0, mb, mb) == h2sem_muro__tag_BodyAdmit_baOk,
          "empty conn exact max_body %llu", (unsigned long long)mb);
    CHECK(h2sem_bodyHeaderAdmit(1, mb, mb, 0) == h2sem_muro__tag_BodyAdmit_baOk,
          "content-length == max_body %llu", (unsigned long long)mb);
    CHECK(h2sem_bodyHeaderAdmit(1, mb + 1, mb, 0) == h2sem_muro__tag_BodyAdmit_baTooLarge,
          "content-length == max_body + 1 (%llu)", (unsigned long long)mb);
    CHECK(h2sem_bodyDataAdmit(0, 0, mb + 1, mb) == h2sem_muro__tag_BodyAdmit_baTooLarge,
          "DATA max_body + 1 is 413 (%llu)", (unsigned long long)mb);
  }
  CHECK(h2sem_recvLimit(2147467263ull) - h2sem_recvBodyBudget(2147467263ull) == 16384ull,
        "full headroom at 2147467263");
  CHECK(h2sem_recvBodyBudget(2147467264ull) == 2147467264ull &&
            h2sem_recvLimit(2147467264ull) == 2147483647ull,
        "shrunk headroom at 2147467264");
  CHECK(h2sem_recvBodyBudget(2147483647ull) == 2147483647ull, "budget covers 2^31-1");
  CHECK(h2sem_recvBodyBudget(2147483648ull) == 2147483647ull, "budget caps above 2^31-1");
}

static void test_recv_policy(void) {
  static const uint64_t mbs[] = {
    0, 1, 8, 1024, 49151, 49152, 65534, 65535, 65536, 100000, 1048576, 8388608,
    0x7fffbfffu, 0x7fffc000u, 0x7ffffffeu, 0x7fffffffu, 0x80000000u, 0xffffffffu,
    UINT64_MAX - 16384u, UINT64_MAX - 1, UINT64_MAX
  };
  for (size_t i = 0; i < N(mbs); i++) check_recv_limit(mbs[i]);
  for (size_t i = 0; i < N(mbs); i++) {
    for (size_t j = 0; j < N(mbs); j++) {
      check_body_admit(mbs[i], mbs[j], 0, mbs[i], 0, mbs[j], 0);
      check_body_admit(mbs[i], mbs[j], 1, mbs[j], 1, mbs[i], 0);
      check_body_admit(mbs[i], mbs[j], 16384, mbs[j], 1, mbs[i], 1);
    }
  }
  for (size_t i = 0; i < N(edgesW); i++)
    for (size_t j = 0; j < N(edgesI); j++)
      check_recv_release(edgesW[i], edgesI[j]);
  for (int i = 0; i < 200000; i++) {
    uint64_t mb = below(3) ? mbs[below(N(mbs))] : next64();
    check_recv_limit(mb);
    int64_t c = rand_window();
    int64_t s = rand_window();
    uint64_t flen = rand_len();
    uint64_t dlen = below(3) ? flen : (below(2) ? (flen ? below(flen + 1) : 0) : rand_len());
    uint64_t held = below(3) ? edgesI[below(N(edgesI))] : below(1ULL << 31);
    uint64_t cheld = below(3) ? edgesI[below(N(edgesI))] : below(1ULL << 31);
    check_recv_data(c, s, held, flen, dlen, below(3), below(3));
    check_recv_release(c, held);
    check_body_admit(held, cheld, dlen, mb, below(3), below(3) ? mb + below(3) : next64(), below(3));
  }
  /* Multi-stream connection invariant simulation with bodyDataAdmit:
     conn + sum(held) == L, sum(held) <= B, conn >= 16384 (never stalls),
     and stream + held == L for every open stream regardless of padding. */
  for (int trial = 0; trial < 2000; trial++) {
    uint64_t mb = trial % 5 == 0 ? 65535 : (trial % 5 == 1 ? 100000 : (trial % 5 == 2 ? 0 : (trial % 5 == 3 ? 49152 : 8388608)));
    uint64_t L = h2sem_recvLimit(mb);
    uint64_t B = h2sem_recvBodyBudget(mb);
    uint64_t raise = h2sem_recvConnRaise(mb);
    int64_t cw = h2sem_defaultWindow();
    if (raise) {
      h2sem_Win rw = h2sem_windowUpdate(0, cw, raise);
      CHECK(h2sem_winClass(rw) == C_OK, "sim raise ok");
      cw = h2sem_winValue(rw);
    }
    CHECK(cw == (int64_t)L, "sim start window == L");
    int64_t sw[4];
    uint64_t hd[4];
    int open[4];
    for (int k = 0; k < 4; k++) { sw[k] = (int64_t)h2sem_recvInitialWindow(mb); hd[k] = 0; open[k] = 1; }
    for (int step = 0; step < 32; step++) {
      int k = (int)below(4);
      if (!open[k] || below(4) == 0) {
        h2sem_RecvRel rel = h2sem_recvRelease(cw, hd[k]);
        CHECK(h2sem_rrelClass(rel) == C_OK && h2sem_rrelHeld(rel) == 0, "sim release ok");
        cw = h2sem_rrelConn(rel);
        hd[k] = 0;
        sw[k] = (int64_t)h2sem_recvInitialWindow(mb);
        open[k] = 1;
      } else {
        uint64_t total_before = hd[0] + hd[1] + hd[2] + hd[3];
        uint64_t room = cw < sw[k] ? (uint64_t)cw : (uint64_t)sw[k];
        if (room > 16384) room = 16384;
        uint64_t flen = room ? below(room + 1) : 0;
        uint64_t pad = flen ? below(flen < 256 ? flen + 1 : 256) : 0;
        uint64_t dlen = flen - pad;
        h2sem_BodyAdmit adm = h2sem_bodyDataAdmit(hd[k], total_before, dlen, mb);
        uint64_t keep = (adm == h2sem_muro__tag_BodyAdmit_baOk) ? 1 : 0;
        uint64_t es = below(6) ? 0 : 1;
        h2sem_RecvAct ra = h2sem_recvData(cw, sw[k], hd[k], flen, dlen, keep, es);
        CHECK(h2sem_ractClass(ra) == C_OK, "sim data ok");
        cw = h2sem_ractConn(ra);
        sw[k] = h2sem_ractStream(ra);
        hd[k] = h2sem_ractHeld(ra);
        if (!keep) {
          /* Host releases rejected stream (413 or REFUSED_STREAM) right away. */
          h2sem_RecvRel rel = h2sem_recvRelease(cw, hd[k]);
          CHECK(h2sem_rrelClass(rel) == C_OK && h2sem_rrelHeld(rel) == 0, "sim reject release ok");
          cw = h2sem_rrelConn(rel);
          hd[k] = 0;
          open[k] = 0;
        } else if (es) {
          open[k] = 0;
        }
      }
      uint64_t total_held = hd[0] + hd[1] + hd[2] + hd[3];
      CHECK((uint64_t)cw + total_held == L, "sim conn invariant %lld + %llu != %llu",
            (long long)cw, (unsigned long long)total_held, (unsigned long long)L);
      CHECK(total_held <= B, "sim buffered bound %llu > %llu",
            (unsigned long long)total_held, (unsigned long long)B);
      CHECK(cw >= (int64_t)HEADROOM, "sim conn headroom %lld < %d", (long long)cw, HEADROOM);
      for (int j = 0; j < 4; j++)
        if (open[j]) {
          CHECK((uint64_t)sw[j] + hd[j] == L, "sim stream invariant");
          CHECK(hd[j] <= mb, "sim stream maxBody");
          CHECK(sw[j] >= (int64_t)HEADROOM, "sim stream headroom");
        }
    }
  }
}

/* ---- reference: field semantics (§8) ----------------------------------- */

typedef struct {
  int fault;
  int seen_method, seen_scheme, seen_authority, seen_path, seen_status, seen_regular;
  int connect, options, http_scheme, path_slash, path_star, authority_nonempty;
  int has_len;
  uint64_t len;
} Ref;

static int eqs(const uint8_t *p, size_t n, const char *lit) {
  return n == strlen(lit) && memcmp(p, lit, n) == 0;
}
static int tchar_lower(uint8_t c) {
  if (c >= 'a' && c <= 'z') return 1;
  if (c >= '0' && c <= '9') return 1;
  return c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static void ref_field(Ref *r, int mode, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl) {
  if (r->fault) return;
  if (nl == 0) { r->fault = F_NAME_EMPTY; return; }
  for (size_t i = 0; i < vl; i++)
    if (v[i] == 0 || v[i] == '\r' || v[i] == '\n') { r->fault = F_VALUE_CHAR; return; }
  if (vl > 0 && (v[0] == ' ' || v[0] == '\t' || v[vl - 1] == ' ' || v[vl - 1] == '\t')) {
    r->fault = F_VALUE_SPACE; return;
  }
  if (n[0] == ':') {
    if (mode == TRAIL) { r->fault = F_PSEUDO_TRAILER; return; }
    if (r->seen_regular) { r->fault = F_PSEUDO_LATE; return; }
    int *seen;
    int is_status = 0;
    if (eqs(n, nl, ":method")) seen = &r->seen_method;
    else if (eqs(n, nl, ":scheme")) seen = &r->seen_scheme;
    else if (eqs(n, nl, ":authority")) seen = &r->seen_authority;
    else if (eqs(n, nl, ":path")) seen = &r->seen_path;
    else if (eqs(n, nl, ":status")) { seen = &r->seen_status; is_status = 1; }
    else { r->fault = F_PSEUDO_UNKNOWN; return; }
    if ((mode == REQ) == is_status) { r->fault = F_PSEUDO_ROLE; return; }
    if (*seen) { r->fault = F_PSEUDO_DUP; return; }
    if (is_status) {
      if (vl != 3 || v[0] < '0' || v[0] > '9' || v[1] < '0' || v[1] > '9' || v[2] < '0' || v[2] > '9') {
        r->fault = F_STATUS_BAD; return;
      }
    }
    *seen = 1;
    if (seen == &r->seen_method) { r->connect = eqs(v, vl, "CONNECT"); r->options = eqs(v, vl, "OPTIONS"); }
    if (seen == &r->seen_scheme) r->http_scheme = eqs(v, vl, "http") || eqs(v, vl, "https");
    if (seen == &r->seen_authority) r->authority_nonempty = vl > 0;
    if (seen == &r->seen_path) { r->path_slash = vl > 0 && v[0] == '/'; r->path_star = eqs(v, vl, "*"); }
    return;
  }
  for (size_t i = 0; i < nl; i++)
    if (!tchar_lower(n[i])) { r->fault = F_NAME_CHAR; return; }
  r->seen_regular = 1;
  if (eqs(n, nl, "connection") || eqs(n, nl, "keep-alive") || eqs(n, nl, "proxy-connection") ||
      eqs(n, nl, "transfer-encoding") || eqs(n, nl, "upgrade")) {
    r->fault = F_CONN_HEADER; return;
  }
  if (eqs(n, nl, "te") && !eqs(v, vl, "trailers")) { r->fault = F_TE; return; }
  if (eqs(n, nl, "content-length")) {
    if (vl == 0) { r->fault = F_LENGTH_BAD; return; }
    uint64_t x = 0;
    for (size_t i = 0; i < vl; i++) {
      if (v[i] < '0' || v[i] > '9') { r->fault = F_LENGTH_BAD; return; }
      unsigned d = (unsigned)(v[i] - '0');
      if (x > (UINT64_MAX - d) / 10) { r->fault = F_LENGTH_BAD; return; }
      x = x * 10 + d;
    }
    if (r->has_len && r->len != x) { r->fault = F_LENGTH_CONFLICT; return; }
    r->has_len = 1; r->len = x;
  }
}

static void ref_end_with(Ref *r, int mode, uint64_t end_stream) {
  if (r->fault) return;
  if (mode == RESP) { if (!r->seen_status) r->fault = F_PSEUDO_MISSING; return; }
  if (mode == TRAIL) { if (end_stream == 0) r->fault = F_TRAILER_NO_END; return; }
  if (r->seen_method && r->connect) {
    if (r->seen_scheme || r->seen_path || !r->seen_authority || !r->authority_nonempty)
      r->fault = F_CONNECT_BAD;
    return;
  }
  if (!r->seen_method || !r->seen_scheme || !r->seen_path) { r->fault = F_PSEUDO_MISSING; return; }
  if (r->http_scheme && !r->path_slash && !(r->path_star && r->options)) r->fault = F_PATH_BAD;
}

static void ref_end(Ref *r, int mode) {
  ref_end_with(r, mode, 1);
}

typedef struct { int fault; uint64_t got; } RBody;
static RBody ref_data(int has, uint64_t len, uint64_t got, uint64_t n) {
  RBody b = { 0, got };
  if (!has) { b.got = got + n < got ? UINT64_MAX : got + n; return b; }
  if (got > len || n > len - got) { b.fault = F_LENGTH_OVER; return b; }
  b.got = got + n;
  return b;
}
static int ref_finish(int has, uint64_t len, uint64_t got) { return has && len != got ? F_LENGTH_SHORT : 0; }

/* ---- field blocks ------------------------------------------------------ */

typedef struct { const uint8_t *n; size_t nl; const uint8_t *v; size_t vl; } Fld;
#define MAXF 12

static h2sem_Mode mode_of(int m) {
  return m == REQ ? h2sem_muro__tag_Mode_mRequest
         : m == RESP ? h2sem_muro__tag_Mode_mResponse : h2sem_muro__tag_Mode_mTrailer;
}

/* Run a block through the book and the reference, field by field, and
   compare the fault after every field and at the end, and the
   content-length the block carries. Returns the book's final fault. */
static int run_block(int mode, const Fld *f, size_t nf, const char *what) {
  h2sem_Hs st = h2sem_hsInit();
  Ref r;
  memset(&r, 0, sizeof r);
  for (size_t i = 0; i < nf; i++) {
    st = h2sem_fieldStep(mode_of(mode), st, muro__slice_of(f[i].n, f[i].nl), muro__slice_of(f[i].v, f[i].vl));
    ref_field(&r, mode, f[i].n, f[i].nl, f[i].v, f[i].vl);
    CHECK((int)h2sem_hsFault(st) == r.fault, "%s: field %zu: fault %d, want %d", what, i,
          (int)h2sem_hsFault(st), r.fault);
  }
  {
    static const uint64_t flags[] = { 0, 1, 7 };
    for (size_t k = 0; k < sizeof(flags) / sizeof(flags[0]); k++) {
      h2sem_Hs sw = h2sem_blockEndWith(mode_of(mode), st, flags[k]);
      Ref rw = r;
      ref_end_with(&rw, mode, flags[k]);
      int gw = (int)h2sem_hsFault(sw);
      CHECK(gw == rw.fault, "%s: endWith(%llu): fault %d, want %d", what,
            (unsigned long long)flags[k], gw, rw.fault);
      CHECK(h2sem_hsCode(sw) == (uint64_t)(gw ? E_PROTO : E_NONE), "%s: endWith code", what);
      if (rw.fault == 0) {
        CHECK((int)h2sem_hsHasLength(sw) == rw.has_len &&
              (!rw.has_len || h2sem_hsLength(sw) == rw.len),
              "%s: endWith content-length", what);
      }
    }
  }
  st = h2sem_blockEnd(mode_of(mode), st);
  ref_end(&r, mode);
  int got = (int)h2sem_hsFault(st);
  CHECK(got == r.fault, "%s: end: fault %d, want %d", what, got, r.fault);
  CHECK(h2sem_hsCode(st) == (uint64_t)(got ? E_PROTO : E_NONE), "%s: code", what);
  if (r.fault == 0) {
    CHECK((int)h2sem_hsHasLength(st) == r.has_len && (!r.has_len || h2sem_hsLength(st) == r.len),
          "%s: content-length", what);
  }
  return got;
}

#define S(x) (const uint8_t *)(x), sizeof(x) - 1

static void expect_block(int mode, const Fld *f, size_t nf, int fault, const char *what) {
  int got = run_block(mode, f, nf, what);
  CHECK(got == fault, "%s: fault %d, want %d", what, got, fault);
}

#define BLOCK(mode, fault, what, ...)                                    \
  do {                                                                   \
    const Fld b_[] = { __VA_ARGS__ };                                    \
    expect_block(mode, b_, sizeof(b_) / sizeof(b_[0]), fault, what);     \
  } while (0)
#define F2(n, v) { S(n), S(v) }

static void test_fields_hand(void) {
  /* Well formed requests (§8.3.1, §8.5). */
  BLOCK(REQ, F_OK, "GET", F2(":method", "GET"), F2(":scheme", "https"), F2(":authority", "a"), F2(":path", "/"));
  BLOCK(REQ, F_OK, "OPTIONS *", F2(":method", "OPTIONS"), F2(":scheme", "http"), F2(":path", "*"));
  BLOCK(REQ, F_OK, "CONNECT", F2(":method", "CONNECT"), F2(":authority", "h:443"));
  BLOCK(REQ, F_OK, "other scheme, empty path", F2(":method", "GET"), F2(":scheme", "urn"), F2(":path", ""));
  BLOCK(REQ, F_OK, "te trailers", F2(":method", "GET"), F2(":scheme", "https"), F2(":path", "/"), F2("te", "trailers"));
  BLOCK(REQ, F_OK, "tchars", F2(":method", "GET"), F2(":scheme", "https"), F2(":path", "/"), F2("x-a!#$%&'*+-.^_`|~09", "v"));
  BLOCK(REQ, F_OK, "content-length repeat", F2(":method", "PUT"), F2(":scheme", "https"), F2(":path", "/"),
        F2("content-length", "42"), F2("content-length", "042"));
  /* Missing and wrong pseudo-headers. */
  BLOCK(REQ, F_PSEUDO_MISSING, "no method", F2(":scheme", "https"), F2(":path", "/"));
  BLOCK(REQ, F_PSEUDO_MISSING, "no scheme", F2(":method", "GET"), F2(":path", "/"));
  BLOCK(REQ, F_PSEUDO_MISSING, "no path", F2(":method", "GET"), F2(":scheme", "https"));
  BLOCK(REQ, F_PSEUDO_ROLE, ":status in request", F2(":status", "200"));
  BLOCK(REQ, F_PSEUDO_UNKNOWN, "unknown pseudo", F2(":protocol", "websocket"));
  BLOCK(REQ, F_PSEUDO_DUP, "dup path", F2(":path", "/"), F2(":path", "/"));
  BLOCK(REQ, F_PSEUDO_LATE, "late pseudo", F2(":method", "GET"), F2("accept", "*/*"), F2(":path", "/"));
  BLOCK(REQ, F_PATH_BAD, "empty https path", F2(":method", "GET"), F2(":scheme", "https"), F2(":path", ""));
  BLOCK(REQ, F_PATH_BAD, "relative path", F2(":method", "GET"), F2(":scheme", "http"), F2(":path", "a"));
  BLOCK(REQ, F_PATH_BAD, "* for GET", F2(":method", "GET"), F2(":scheme", "http"), F2(":path", "*"));
  BLOCK(REQ, F_CONNECT_BAD, "CONNECT with scheme", F2(":method", "CONNECT"), F2(":scheme", "https"), F2(":authority", "h"));
  BLOCK(REQ, F_CONNECT_BAD, "CONNECT with path", F2(":method", "CONNECT"), F2(":authority", "h"), F2(":path", "/"));
  BLOCK(REQ, F_CONNECT_BAD, "CONNECT without authority", F2(":method", "CONNECT"));
  BLOCK(REQ, F_CONNECT_BAD, "CONNECT empty authority", F2(":method", "CONNECT"), F2(":authority", ""));
  /* Names and values (§8.2.1). */
  BLOCK(REQ, F_NAME_EMPTY, "empty name", F2("", "v"));
  BLOCK(REQ, F_NAME_CHAR, "uppercase", F2("Host", "h"));
  BLOCK(REQ, F_NAME_CHAR, "space", F2("a b", "h"));
  BLOCK(REQ, F_VALUE_CHAR, "NUL", { S("x"), (const uint8_t *)"a\0b", 3 });
  BLOCK(REQ, F_VALUE_CHAR, "CR", F2("x", "a\rb"));
  BLOCK(REQ, F_VALUE_CHAR, "LF", F2("x", "a\nb"));
  BLOCK(REQ, F_VALUE_SPACE, "leading SP", F2("x", " a"));
  BLOCK(REQ, F_VALUE_SPACE, "trailing HTAB", F2("x", "a\t"));
  /* §8.2.2. */
  BLOCK(REQ, F_CONN_HEADER, "connection", F2("connection", "close"));
  BLOCK(REQ, F_CONN_HEADER, "keep-alive", F2("keep-alive", "1"));
  BLOCK(REQ, F_CONN_HEADER, "proxy-connection", F2("proxy-connection", "1"));
  BLOCK(REQ, F_CONN_HEADER, "transfer-encoding", F2("transfer-encoding", "chunked"));
  BLOCK(REQ, F_CONN_HEADER, "upgrade", F2("upgrade", "h2c"));
  BLOCK(REQ, F_TE, "te gzip", F2("te", "gzip"));
  /* content-length. */
  BLOCK(REQ, F_LENGTH_BAD, "length alpha", F2("content-length", "x"));
  BLOCK(REQ, F_LENGTH_BAD, "length empty", F2("content-length", ""));
  BLOCK(REQ, F_LENGTH_BAD, "length overflow", F2("content-length", "18446744073709551616"));
  BLOCK(REQ, F_LENGTH_CONFLICT, "length conflict", F2("content-length", "1"), F2("content-length", "2"));
  /* Responses (§8.3.2) and trailers (§8.1). */
  BLOCK(RESP, F_OK, "200", F2(":status", "200"), F2("content-length", "0"));
  BLOCK(RESP, F_PSEUDO_MISSING, "no status", F2("server", "x"));
  BLOCK(RESP, F_STATUS_BAD, "status 20", F2(":status", "20"));
  BLOCK(RESP, F_STATUS_BAD, "status 2x0", F2(":status", "2x0"));
  BLOCK(RESP, F_PSEUDO_ROLE, "path in response", F2(":status", "200"), F2(":path", "/"));
  BLOCK(RESP, F_PSEUDO_DUP, "dup status", F2(":status", "200"), F2(":status", "204"));
  BLOCK(TRAIL, F_OK, "trailers", F2("grpc-status", "0"));
  BLOCK(TRAIL, F_PSEUDO_TRAILER, "pseudo in trailers", F2(":status", "200"));
  BLOCK(TRAIL, F_PSEUDO_TRAILER, "unknown pseudo in trailers", F2(":x", "1"));
  /* Empty blocks across all three modes (exercises empty trailer with/without END_STREAM). */
  expect_block(REQ, NULL, 0, F_PSEUDO_MISSING, "empty request");
  expect_block(RESP, NULL, 0, F_PSEUDO_MISSING, "empty response");
  expect_block(TRAIL, NULL, 0, F_OK, "empty trailers");
  /* Direct trailerEnd checks across modes and END_STREAM words (§8.1). */
  {
    static const uint64_t es_vals[] = { 0, 1, 2, 0x05, UINT64_MAX };
    for (size_t i = 0; i < sizeof(es_vals) / sizeof(es_vals[0]); i++) {
      uint64_t es = es_vals[i];
      CHECK(h2sem_trailerEnd(mode_of(REQ), es) == F_OK, "trailerEnd req %llu", (unsigned long long)es);
      CHECK(h2sem_trailerEnd(mode_of(RESP), es) == F_OK, "trailerEnd resp %llu", (unsigned long long)es);
      uint64_t want = es == 0 ? F_TRAILER_NO_END : F_OK;
      uint64_t got = h2sem_trailerEnd(mode_of(TRAIL), es);
      CHECK(got == want, "trailerEnd trail %llu: got %llu want %llu",
            (unsigned long long)es, (unsigned long long)got, (unsigned long long)want);
      CHECK(h2sem_faultCode(got) == (uint64_t)(want ? E_PROTO : E_NONE), "trailerEnd code");
    }
  }

  /* Every single octet as a one-octet name and as a value. */
  for (int c = 0; c < 256; c++) {
    uint8_t o = (uint8_t)c;
    Fld f[5] = { F2(":method", "GET"), F2(":scheme", "https"), F2(":path", "/"), { &o, 1, S("v") }, { S("x"), &o, 1 } };
    run_block(REQ, f, 4, "one-octet name");
    Fld g[4] = { F2(":method", "GET"), F2(":scheme", "https"), F2(":path", "/"), { S("x"), &o, 1 } };
    run_block(REQ, g, 4, "one-octet value");
    (void)f[4];
  }
  /* content-length near 2^64. */
  char buf[32];
  for (int k = -3; k <= 3; k++) {
    unsigned long long x = 18446744073709551615ULL + (unsigned long long)k;
    snprintf(buf, sizeof buf, "%llu", x);
    Fld f[1] = { { S("content-length"), (const uint8_t *)buf, strlen(buf) } };
    run_block(TRAIL, f, 1, "length near 2^64");
  }
  Fld big[1] = { F2("content-length", "18446744073709551620") };
  run_block(TRAIL, big, 1, "length past 2^64");
}

/* Random blocks from a vocabulary that reaches every rule. */
static const char *const names[] = {
  ":method", ":scheme", ":authority", ":path", ":status", ":protocol", ":", ":Method",
  "content-length", "te", "connection", "keep-alive", "proxy-connection", "transfer-encoding",
  "upgrade", "accept", "host", "x-a", "Host", "a b", "", "cookie", "connections", "x_y.z~!",
};
static const char *const values[] = {
  "GET", "POST", "CONNECT", "OPTIONS", "connect", "http", "https", "urn", "", "/", "/a", "*", "a",
  "example.org", "h:443", "200", "20", "2000", "20a", "999", "trailers", "gzip", "Trailers", "0",
  "42", "042", "43", "18446744073709551615", "18446744073709551616", "-1", "4 2", " a", "a ",
  "\ta", "a\t", "a b",
};

static size_t rand_text(uint8_t *out, size_t cap, const char *const *voc, size_t nvoc) {
  if (below(6) == 0) {
    size_t n = below(cap < 8 ? cap : 8);
    for (size_t i = 0; i < n; i++) {
      uint64_t pick = below(4);
      out[i] = pick == 0 ? (uint8_t)below(256) : pick == 1 ? (uint8_t)('a' + below(26))
               : pick == 2 ? (uint8_t)("\0\r\n \t:A-~"[below(10)]) : (uint8_t)('0' + below(10));
    }
    return n;
  }
  const char *w = voc[below(nvoc)];
  size_t n = strlen(w);
  memcpy(out, w, n);
  return n;
}

static void test_fields_random(void) {
  static uint8_t store[MAXF][2][32];
  for (int i = 0; i < 400000; i++) {
    int mode = (int)below(3);
    size_t nf = below(MAXF + 1);
    Fld f[MAXF];
    for (size_t k = 0; k < nf; k++) {
      size_t nl = rand_text(store[k][0], 32, names, N(names));
      size_t vl = rand_text(store[k][1], 32, values, N(values));
      f[k].n = store[k][0]; f[k].nl = nl; f[k].v = store[k][1]; f[k].vl = vl;
    }
    run_block(mode, f, nf, "random block");
  }
  /* Well formed requests with random regular fields after them. */
  for (int i = 0; i < 300000; i++) {
    Fld f[MAXF];
    size_t nf = 0;
    static const char *const meth[] = { "GET", "POST", "OPTIONS", "CONNECT", "HEAD" };
    const char *m = meth[below(5)];
    f[nf++] = (Fld){ (const uint8_t *)":method", 7, (const uint8_t *)m, strlen(m) };
    if (below(4)) f[nf++] = (Fld){ S(":scheme"), S("https") };
    if (below(4)) f[nf++] = (Fld){ S(":authority"), S("example.org") };
    if (below(4)) f[nf++] = (Fld){ S(":path"), below(5) ? (const uint8_t *)"/x" : (const uint8_t *)"*", below(5) ? 2u : 1u };
    while (nf < MAXF && below(3)) {
      size_t k = nf;
      size_t nl = rand_text(store[k][0], 32, names + 8, N(names) - 8);
      size_t vl = rand_text(store[k][1], 32, values, N(values));
      f[nf++] = (Fld){ store[k][0], nl, store[k][1], vl };
    }
    run_block(REQ, f, nf, "random request");
  }
}

/* ---- content-length against DATA --------------------------------------- */

static void check_data(int has, uint64_t len, uint64_t got, uint64_t n) {
  h2sem_Body b = h2sem_dataStep((uint64_t)has, len, got, n);
  RBody r = ref_data(has, len, got, n);
  CHECK((int)h2sem_bodyFault(b) == r.fault && h2sem_bodyGot(b) == r.got,
        "dataStep(%d, %llu, %llu, %llu): got %d/%llu want %d/%llu", has, (unsigned long long)len,
        (unsigned long long)got, (unsigned long long)n, (int)h2sem_bodyFault(b),
        (unsigned long long)h2sem_bodyGot(b), r.fault, (unsigned long long)r.got);
}
static void check_finish(int has, uint64_t len, uint64_t got) {
  CHECK((int)h2sem_finishStream((uint64_t)has, len, got) == ref_finish(has, len, got),
        "finishStream(%d, %llu, %llu)", has, (unsigned long long)len, (unsigned long long)got);
}

static void test_body(void) {
  static const uint64_t e[] = { 0, 1, 2, 9, 10, 11, 16384, 65535, UINT64_MAX - 1, UINT64_MAX };
  for (size_t a = 0; a < N(e); a++)
    for (size_t b = 0; b < N(e); b++) {
      for (size_t c = 0; c < N(e); c++) { check_data(0, e[a], e[b], e[c]); check_data(1, e[a], e[b], e[c]); }
      check_finish(0, e[a], e[b]);
      check_finish(1, e[a], e[b]);
    }
  /* A stream of DATA frames: the count reaches the length exactly, or
     faults on the frame that passes it. */
  for (int i = 0; i < 100000; i++) {
    int has = (int)below(2);
    uint64_t len = below(100000), got = 0;
    int faulted = 0;
    for (int k = 0; k < 8 && !faulted; k++) {
      uint64_t n = below(30000);
      check_data(has, len, got, n);
      h2sem_Body b = h2sem_dataStep((uint64_t)has, len, got, n);
      if (h2sem_bodyFault(b)) faulted = 1; else got = h2sem_bodyGot(b);
    }
    check_finish(has, len, got);
    uint64_t l2 = below(2) ? len : next64();
    uint64_t g2 = next64();
    uint64_t n2 = next64();
    check_data(has, l2, g2, n2);
  }
  CHECK(h2sem_bodyFault(h2sem_bodyStart()) == 0 && h2sem_bodyGot(h2sem_bodyStart()) == 0, "bodyStart");
}

int main(void) {
  muro_http_reset();
  test_flow_hand();
  test_flow_edges();
  test_flow_random();
  test_ceiling_single_stream();
  test_recv_policy();
  test_fields_hand();
  test_fields_random();
  test_body();
  unsigned long allocs = muro_http_allocs();
  CHECK(allocs == 0, "the window, field, and DATA paths allocated %lu times", allocs);
  printf("test_h2sem: %lu checks, %d failures, %lu allocations\n", checks, failures, allocs);
  return failures ? 1 : 0;
}
