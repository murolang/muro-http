/* HTTP/2 on one connection. h2.muro checks the preface and each frame
   and steps the stream state. hpack.muro decodes and encodes header
   blocks. h2sem.muro checks windows and RFC 9113 section 8 fields.
   Bytes, the stream table, and the handler call stay here. */

#include "shim.h"
#include "h2.h"
#include "hpack.h"
#include "h2sem.h"
#include "host_h2.h"
#include "host_date.h"
#include "host_gzip.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  H2_MIN_SLOTS = 64,
  H2_FIELDS = 128,
  /* Output high water. A busy connection refills this every batch, and
     the allocator keeps the peak for the life of the socket. 64 KiB is
     one default connection window; a larger batch only adds RSS. */
  H2_OUT_PAUSE = 64 * 1024,
  H2_IN_MAX = 256 * 1024,
  /* Stream table bound: 2 * HOST_H2_MAX_STREAMS slots. */
  H2_MAX_SLOTS = 2 * HOST_H2_MAX_STREAMS,
  H2_SLOT_WORDS = H2_MAX_SLOTS / 64,
  /* Id index size, a power of two at least twice H2_MAX_SLOTS, and the
     mark of a deleted entry. */
  H2_IX = 4 * H2_MAX_SLOTS,
  H2_IX_DEAD = 0xffff,
  /* A stream buffer larger than this is freed with the stream rather
     than kept for the next stream on the slot. */
  H2_KEEP_MAX = 16384,
  /* Response memos. One slot holds one shape, so a rotation of files
     does not overwrite the only block. Power of two for the mask. */
  H2_RS_SLOTS = 64,
  /* Trailing header lines the handler may attach to one HTTP/2
     response. A longer block is a stream error, not a connection
     error: the response itself is what did not fit. */
  H2_TRAIL_MAX = 8192
};

_Static_assert(H2_MAX_SLOTS % 64 == 0 && H2_MIN_SLOTS <= H2_MAX_SLOTS, "slot bitmap words");
_Static_assert(H2_IX >= 2 * H2_MAX_SLOTS && (H2_IX & (H2_IX - 1)) == 0, "id index size");
_Static_assert(H2_RS_SLOTS >= 2 && (H2_RS_SLOTS & (H2_RS_SLOTS - 1)) == 0, "response memo slots");

/* One memoized response header block. Date and encoder generation are
   part of the match. A block that inserted into the table is not kept.
   raw is 1 when bump_dyn_indexes accepts blk. The no-roll hit trusts
   it and does not scan. */
typedef struct H2Rs {
  int ok;
  int raw;
  uint64_t gen;
  int status;
  int send_len;
  size_t clen;
  char len[32];
  char *extra;
  size_t extra_len, extra_cap;
  uint8_t *blk;
  size_t blk_len, blk_cap;
} H2Rs;

typedef struct H2Ent {
  uint8_t *name;
  uint8_t *value;
  size_t nl, vl;
  uint64_t size;
} H2Ent;

/* gen changes whenever an entry or the size cap changes, so equal gen
   means the same table. The block memos below key on it. ent grows on
   demand up to slots (at most 128) so idle or low-churn connections
   do not hold 10 KiB of unused ring entries. */
typedef struct H2Dyn {
  H2Ent *ent;
  size_t ent_cap;
  uint64_t slots, top, count, used, cap, limit;
  uint64_t gen;
} H2Dyn;

typedef struct H2Field {
  uint8_t *name;
  uint8_t *value;
  size_t nl, vl;
} H2Field;

/* A decoded field as offsets into the connection's string buffer. */
typedef struct H2Span {
  size_t no, nl, vo, vl;
} H2Span;

typedef struct H2Stream {
  uint64_t id;
  h2_StreamState st;
  int64_t send_win, recv_win;
  uint64_t recv_held;
  uint64_t has_len, length, got;
  uint8_t *req_body;
  size_t req_len, req_cap;
  size_t hdr_len;
  size_t h1_n;
  size_t method_off, method_n, target_off, target_n;
  size_t path_off, path_n, query_off, query_n, ver_off, ver_n;
  size_t resp_block_len, resp_block_off;
  size_t resp_body_len, resp_body_off;
  size_t resp_clen, resp_extra_len;
  size_t resp_trail_len;
  MuroHttpPull pull;
  void *pull_user;
  MuroHttpPullEnd pull_end;
  uint64_t pull_left;
  uint64_t rq_tag;
  int nfields;
  int resp_status;
  uint8_t used;
  uint8_t headers_done;
  uint8_t hdr_es;
  uint8_t end_recv;
  uint8_t responded;
  uint8_t discard;
  uint8_t rst_sent;
  /* 1 once this side has written RST_STREAM for the stream. rst_sent
     means the stream is reset by either side (a peer RST sets it and
     writes nothing). A stream error after a peer RST still needs one
     RST_STREAM from this side, so stream_rst decides on rst_out. */
  uint8_t rst_out;
  uint8_t block_drop;
  uint8_t len_fault;
  uint8_t hdr_open;
  uint8_t resp_ready;
  uint8_t resp_hdr_sent;
  uint8_t resp_no_body;
  uint8_t resp_send_len;
  uint8_t resp_enc;
  uint8_t resp_trail;
  uint8_t pull_live;
  uint8_t pull_known;
  uint8_t use_rq_h1;
  /* Kept when the slot is reused (up to H2_KEEP_MAX), freed with the
     connection. fstr holds the decoded names and values fields[]
     points into; hdr the open header block; h1 the request image;
     resp_block and resp_body the queued response. slot is this
     stream's index in streams[]. */
  uint8_t *fstr;
  size_t fstr_cap;
  uint8_t *hdr;
  size_t hdr_cap;
  uint8_t *h1;
  size_t h1_cap;
  uint8_t *resp_block;
  size_t resp_block_cap;
  uint8_t *resp_body;
  size_t resp_body_cap;
  uint8_t *resp_extra;
  size_t resp_extra_cap;
  uint8_t *resp_trail_raw;
  size_t resp_trail_raw_cap;
  /* fields[0..nfields) are the decoded request fields. */
  H2Field *fields;
  int fields_cap;
  int slot;
} H2Stream;

/* The part of H2Stream a new or released stream resets: everything
   before fstr. The buffers from fstr on are kept for the next stream
   on the slot. */
#define H2_STREAM_HEAD offsetof(H2Stream, fstr)

struct HostH2 {
  MuroHttpHandler handler;
  void *user;
  uint64_t max_body;
  int preface_ok;
  h2_ConnPhase phase;
  int goaway;
  int peer_goaway;
  int conn_wu_sent;
  uint64_t expect;
  uint64_t last_sid;
  uint64_t peer_max_frame;
  uint64_t our_max_frame;
  uint64_t peer_init_window;
  uint64_t recv_init_window;
  int64_t send_conn, recv_conn;
  uint64_t recv_held_total;
  H2Dyn dec, enc;
  /* Encoder size the peer last saw (enc_ack) and the smallest
     SETTINGS_HEADER_TABLE_SIZE since then (enc_min). enc_sync means
     the next header block must start with a Dynamic Table Size
     Update (RFC 7541 §4.2, RFC 9113 §6.5.2): the minimum if it
     dropped, then the current cap if that is different. */
  uint64_t enc_ack, enc_min;
  int enc_sync;
  /* Stream slots fill in order and stay allocated until the connection
     is freed: streams[0..nslots) are never NULL. cap is the table
     size, max_streams the advertised and enforced concurrent limit.
     streams_cap is the allocated pointer array capacity (grows on
     demand up to cap). Bit i of busy is streams[i]->used, nbusy the
     number of those. burst_closed counts streams opened and directly
     completed during the current input burst so max_streams caps still
     apply across the burst. ix is allocated lazily once nslots > 1. */
  H2Stream **streams;
  int nslots;
  int streams_cap;
  int cap;
  int max_streams;
  uint64_t busy[H2_SLOT_WORDS];
  int nbusy;
  int burst_closed;
  uint16_t *ix;
  int ix_dead;
  uint8_t *inb;
  /* in_off is the first byte not yet parsed. in_len is the end.
     The live span is inb[in_off, in_len). A frame consume advances
     in_off. The dead prefix is slid only when an append would pass
     the allocation. */
  size_t in_off, in_len, in_cap;
  uint8_t *outb;
  /* out_off is the first byte not yet written. out_len is the end.
     The live span is outb[out_off, out_len). A consume advances
     out_off and does not slide the tail. The next batch is produced
     only after this one has been written. */
  size_t out_off, out_len, out_cap;
  size_t skip;
  int in_partial;
  /* Decoded strings of the block being decoded. */
  uint8_t *scr;
  size_t scr_len, scr_cap;
  /* The handler's header lines, copied before its arena is reset.
     Trailer lines use xb the same way. queue_response then copies
     them onto the stream. The body is copied straight into resp_body. */
  uint8_t *xh;
  size_t xh_cap;
  uint8_t *xb;
  size_t xb_cap;
  /* Request block memo. The last request block that left the decoder
     table as it was: its octets, the table gen, what decode_block
     produced, and its built HTTP/1.1 request image. The same octets on
     the same table decode to the same fields and request image, so
     they are not parsed, checked, or rebuilt again. */
  int rq_ok;
  uint64_t rq_gen;
  uint64_t rq_seq;
  uint8_t *rq_blk;
  size_t rq_blk_len, rq_blk_cap;
  uint8_t *rq_str;
  size_t rq_str_len, rq_str_cap;
  H2Span rq_span[H2_FIELDS];
  int rq_n;
  uint64_t rq_has_len, rq_length;
  int rq_h1_ok;
  uint8_t *rq_h1;
  size_t rq_h1_n, rq_h1_cap;
  size_t rq_method_off, rq_method_n, rq_target_off, rq_target_n;
  size_t rq_path_off, rq_path_n, rq_query_off, rq_query_n, rq_ver_off, rq_ver_n;
  int rq_is_head;
  /* Response block memos. The block stored here is every field except
     date. Date is appended on send: one indexed octet while the second
     holds, or one insert when it rolls. A single date insert shifts
     dynamic indexes by one, and the stored blocks are patched instead
     of dropped. Allocated lazily (4 -> 16 -> 64) so single-shape
     connections keep a tiny footprint. */
  H2Rs *rs;
  int rs_cap;
  int rs_last;
  int rs_clock;
  char date_cur[30];
  time_t date_sec;
  int date_sec_ok;
  const char *batch_date;
  time_t batch_date_sec;
  uint8_t date_rep[8];
  size_t date_rep_len;
  uint64_t date_gen;
  /* Per-connection DoS and rate-window counters checked against the
     bounds defined in priv/muro/http2/h2.muro. */
  uint64_t rate_window_start;
  int rate_clock_set;
  uint64_t win_settings;
  uint64_t win_pings;
  uint64_t win_peer_resets;
  uint64_t win_server_resets;
  uint64_t win_priorities;
  uint64_t win_small_wu;
  uint64_t win_control;
  uint64_t consec_empty;
  uint64_t hdr_conts;
};

static muro__slice S(const uint8_t *p, size_t n) {
  return muro__slice_of(p, n);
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

static inline const char *conn_date(HostH2 *c, time_t *sec_out) {
  if (c->batch_date) {
    *sec_out = c->batch_date_sec;
    return c->batch_date;
  }
  c->batch_date = host_date_cached(&c->batch_date_sec);
  *sec_out = c->batch_date_sec;
  return c->batch_date;
}

#ifdef MURO_H2_TEST_HOOKS
static int h2_fail_dyn;
static int h2_fail_body;
static int h2_fail_copy;
static int h2_fail_h1;
static int h2_fail_resp;
static unsigned h2_rs_hits;

void host_h2_test_fail_dyn(int n) { h2_fail_dyn = n < 0 ? 0 : n; }
void host_h2_test_fail_body(int n) { h2_fail_body = n < 0 ? 0 : n; }
void host_h2_test_fail_copy(int n) { h2_fail_copy = n < 0 ? 0 : n; }
void host_h2_test_fail_h1(int n) { h2_fail_h1 = n < 0 ? 0 : n; }
void host_h2_test_fail_resp(int n) { h2_fail_resp = n < 0 ? 0 : n; }
int host_h2_test_fail_resp_left(void) { return h2_fail_resp; }
void host_h2_test_reset_hits(void) { h2_rs_hits = 0; }
unsigned host_h2_test_rs_hits(void) { return h2_rs_hits; }

/* 1 when this is the nth armed call, which must fail. Earlier calls
   decrement the counter and succeed. */
static int fail_nth(int *left) { return *left > 0 && --*left == 0; }
#endif

static uint8_t *dup_bytes(const uint8_t *p, size_t n) {
  uint8_t *d = malloc(n ? n : 1);
  if (!d) return NULL;
  if (n && p) memcpy(d, p, n);
  return d;
}

/* Copies for a dynamic-table insert. A test build can fail this before
   the ring moves. Production builds are plain dup_bytes. */
static uint8_t *dyn_dup(const uint8_t *p, size_t n) {
#ifdef MURO_H2_TEST_HOOKS
  if (fail_nth(&h2_fail_dyn)) return NULL;
#endif
  return dup_bytes(p, n);
}

static int grow(uint8_t **b, size_t *n, size_t *cap, const void *p, size_t k) {
  if (k > (size_t)-1 - *n) return -1;
  if (*n + k > *cap) {
    /* Small requests never touch more than a couple of hundred bytes.
       Starting at 256 kept that slack on every reused stream slot. */
    size_t nc = *cap ? *cap : 64;
    while (nc < *n + k) {
      if (nc > ((size_t)-1) / 2) return -1;
      nc *= 2;
    }
    uint8_t *np = realloc(*b, nc);
    if (!np) return -1;
    *b = np;
    *cap = nc;
  }
  if (k && p) memcpy(*b + *n, p, k);
  *n += k;
  return 0;
}

static void dyn_init(H2Dyn *d, uint64_t limit) {
  memset(d, 0, sizeof *d);
  d->limit = limit;
  d->cap = limit;
  d->slots = hpack_ringSlots(limit);
  if (d->slots > 128) d->slots = 128;
  d->top = d->slots ? d->slots - 1 : 0;
}

static void dyn_evict(H2Dyn *d) {
  uint64_t o;
  if (!d->count || !d->slots || !d->ent) return;
  o = hpack_ringOldest(d->top, d->count, d->slots);
  if (o >= d->ent_cap) return;
  d->used = hpack_evictOne(d->used, d->ent[o].size);
  free(d->ent[o].name);
  free(d->ent[o].value);
  memset(&d->ent[o], 0, sizeof d->ent[o]);
  d->count--;
  d->gen++;
}

static int dyn_ensure(H2Dyn *d, uint64_t slot) {
  size_t nc;
  H2Ent *np;
  if (slot < d->ent_cap) return 0;
  nc = d->ent_cap ? d->ent_cap : 16;
  while (nc <= (size_t)slot) nc *= 2;
  if (nc > (size_t)d->slots) nc = (size_t)d->slots;
  np = realloc(d->ent, nc * sizeof *np);
  if (!np) return -1;
  memset(np + d->ent_cap, 0, (nc - d->ent_cap) * sizeof *np);
  d->ent = np;
  d->ent_cap = nc;
  return 0;
}

/* 0: inserted, or the entry does not fit and the table was only evicted.
   -1: the copies could not be allocated. The ring, top, and count are
   unchanged on -1, so the decoder does not skip a slot. */
static int dyn_add(H2Dyn *d, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl) {
  uint64_t e = hpack_entryOctets((uint64_t)nl, (uint64_t)vl);
  uint64_t next_top;
  uint8_t *nn, *vv;
  H2Ent *x;
  d->gen++;
  if (!d->slots || !hpack_entryFits(e, d->cap)) {
    while (d->count > 0 && (hpack_mustEvict(d->used, e, d->cap) || !d->slots || d->count >= d->slots))
      dyn_evict(d);
    return 0;
  }
  nn = dyn_dup(n, nl);
  if (!nn) return -1;
  vv = dyn_dup(v, vl);
  if (!vv) {
    free(nn);
    return -1;
  }
  next_top = hpack_ringNext(d->top, d->slots);
  if (dyn_ensure(d, next_top) < 0) {
    free(nn);
    free(vv);
    return -1;
  }
  while (d->count > 0 && hpack_mustEvict(d->used, e, d->cap)) dyn_evict(d);
  while (d->count >= d->slots && d->count > 0) dyn_evict(d);
  if (!d->slots || d->count >= d->slots || !hpack_entryFits(e, d->cap)) {
    free(nn);
    free(vv);
    return 0;
  }
  d->top = next_top;
  x = &d->ent[d->top];
  free(x->name);
  free(x->value);
  x->name = nn;
  x->value = vv;
  x->nl = nl;
  x->vl = vl;
  x->size = e;
  d->count++;
  d->used += e;
  return 0;
}

static void dyn_set_cap(H2Dyn *d, uint64_t cap) {
  d->gen++;
  d->cap = cap;
  while (d->count > 0 && hpack_overCap(d->used, d->cap)) dyn_evict(d);
}

static void dyn_free(H2Dyn *d) {
  size_t i;
  for (i = 0; i < d->ent_cap; i++) {
    free(d->ent[i].name);
    free(d->ent[i].value);
  }
  free(d->ent);
  memset(d, 0, sizeof *d);
}

static const uint8_t *scr_at(const HostH2 *c, size_t off) {
  return c->scr ? c->scr + off : (const uint8_t *)"";
}

/* Append n octets to the block's string buffer at *off. 0 copied, -2
   the buffer could not grow (or a test hook failed this copy). */
static int scr_put(HostH2 *c, const uint8_t *p, size_t n, size_t *off) {
#ifdef MURO_H2_TEST_HOOKS
  if (fail_nth(&h2_fail_copy)) return -2;
#endif
  *off = c->scr_len;
  if (grow(&c->scr, &c->scr_len, &c->scr_cap, n ? p : NULL, n) < 0) return -2;
  return 0;
}

/* Huffman octets are already accepted by parseField. huffOctet yields
   the symbols; huffEnd is the padding check. 0 decoded, -1 a Huffman
   or length error, -2 allocation failure. */
static int dec_str(HostH2 *c, const uint8_t *b, uint64_t off, uint64_t len, uint64_t huff,
                   size_t *out, size_t *out_n) {
  size_t t = 0;
  size_t at;
  if (!huff) {
    *out_n = (size_t)len;
    return scr_put(c, b + off, (size_t)len, out);
  }
  if (len > h2_defaultMaxHeaderBlock() / 2) return -1;
#ifdef MURO_H2_TEST_HOOKS
  if (fail_nth(&h2_fail_copy)) return -2;
#endif
  at = c->scr_len;
  if (grow(&c->scr, &c->scr_len, &c->scr_cap, NULL, (size_t)len * 2 + 1) < 0) return -2;
  {
    uint8_t *p = c->scr + at;
    hpack_Hd st = hpack_hdStart();
    uint64_t i;
    for (i = 0; i < len; i++) {
      uint64_t k;
      st = hpack_huffOctet(st, b[off + i]);
      k = hpack_hdCount(st);
      if (k >= 1) p[t++] = (uint8_t)hpack_hdSym1(st);
      if (k >= 2) p[t++] = (uint8_t)hpack_hdSym2(st);
    }
    if (hpack_huffEnd(st) != 0) {
      c->scr_len = at;
      return -1;
    }
  }
  c->scr_len = at + t;
  *out = at;
  *out_n = t;
  return 0;
}

/* Lookup static or dynamic entry without copying into c->scr.
   0 ok, -1 invalid index. */
static int lookup_index(const HostH2 *c, uint64_t idx, const uint8_t **np, size_t *nl,
                        const uint8_t **vp, size_t *vl) {
  const H2Dyn *d = &c->dec;
  if (hpack_staticValid(idx)) {
    muro__slice sn = hpack_staticName(idx);
    muro__slice sv = hpack_staticValue(idx);
    *np = sn.p;
    *nl = sn.n;
    *vp = sv.p;
    *vl = sv.n;
    return 0;
  }
  {
    uint64_t pos, slot;
    if (idx < 62 || !d->slots || !d->ent) return -1;
    pos = hpack_dynPos(idx);
    if (pos >= d->count) return -1;
    slot = hpack_ringSlot(d->top, pos, d->slots);
    if (slot >= d->ent_cap) return -1;
    *np = d->ent[slot].name;
    *nl = d->ent[slot].nl;
    *vp = d->ent[slot].value;
    *vl = d->ent[slot].vl;
    return 0;
  }
}

static void keep_or_free(uint8_t **b, size_t *cap) {
  if (*cap > H2_KEEP_MAX) {
    free(*b);
    *b = NULL;
    *cap = 0;
  }
}

/* One pull_end for a pull this connection still holds. Idempotent. */
static void drop_src(H2Stream *s) {
  MuroHttpPullEnd end;
  void *user;
  if (!s || !s->pull_live) return;
  s->pull_live = 0;
  end = s->pull_end;
  user = s->pull_user;
  s->pull = NULL;
  s->pull_user = NULL;
  s->pull_end = NULL;
  s->pull_known = 0;
  s->pull_left = 0;
  if (end) end(user);
}

static void stream_release(H2Stream *s) {
  if (s->pull_live) drop_src(s);
  if (s->req_body) {
    free(s->req_body);
    s->req_body = NULL;
    s->req_len = 0;
    s->req_cap = 0;
  }
  keep_or_free(&s->fstr, &s->fstr_cap);
  keep_or_free(&s->hdr, &s->hdr_cap);
  keep_or_free(&s->h1, &s->h1_cap);
  keep_or_free(&s->resp_block, &s->resp_block_cap);
  keep_or_free(&s->resp_body, &s->resp_body_cap);
  keep_or_free(&s->resp_extra, &s->resp_extra_cap);
  keep_or_free(&s->resp_trail_raw, &s->resp_trail_raw_cap);
  s->used = 0;
}

static void stream_drop(H2Stream *s) {
  if (!s) return;
  drop_src(s);
  free(s->req_body);
  free(s->fstr);
  free(s->hdr);
  free(s->h1);
  free(s->resp_block);
  free(s->resp_body);
  free(s->resp_extra);
  free(s->resp_trail_raw);
  free(s->fields);
  free(s);
}

static void out_compact(HostH2 *c);
static int out_reserve(HostH2 *c, size_t n);

static void write_hdr(uint8_t *hdr, uint64_t len, uint64_t ty, uint64_t flags, uint64_t sid) {
  hdr[0] = h2_encOctet(len, ty, flags, sid, 0);
  hdr[1] = h2_encOctet(len, ty, flags, sid, 1);
  hdr[2] = h2_encOctet(len, ty, flags, sid, 2);
  hdr[3] = h2_encOctet(len, ty, flags, sid, 3);
  hdr[4] = h2_encOctet(len, ty, flags, sid, 4);
  hdr[5] = h2_encOctet(len, ty, flags, sid, 5);
  hdr[6] = h2_encOctet(len, ty, flags, sid, 6);
  hdr[7] = h2_encOctet(len, ty, flags, sid, 7);
  hdr[8] = h2_encOctet(len, ty, flags, sid, 8);
}

static int put_frame(HostH2 *c, uint64_t len, uint64_t ty, uint64_t flags, uint64_t sid,
                     const uint8_t *payload) {
  size_t need;
  if (len > (uint64_t)SIZE_MAX - 9) return -1;
  need = 9 + (size_t)len;
  if (out_reserve(c, need) < 0) return -1;
  write_hdr(c->outb + c->out_len, len, ty, flags, sid);
  if (len && payload) memcpy(c->outb + c->out_len + 9, payload, (size_t)len);
  c->out_len += need;
  return 0;
}

static void put_u32(uint8_t p[4], uint64_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void put_u31(uint8_t p[4], uint64_t v) {
  put_u32(p, v & 0x7fffffffu);
}

static void goaway(HostH2 *c, uint64_t code) {
  uint8_t p[8];
  if (c->goaway) return;
  c->goaway = 1;
  put_u31(p, c->last_sid);
  put_u32(p + 4, code);
  (void)put_frame(c, 8, (uint64_t)h2_muro__tag_FrameType_ftGoaway, 0, 0, p);
}

static int check_bound_verdict(HostH2 *c, h2_Verdict v) {
  if (h2_classOf(v) == h2_muro__tag_Class_clsConn) {
    goaway(c, (uint64_t)h2_codeOf(v));
    return -1;
  }
  return 0;
}

static int note_control_frame(HostH2 *c) {
  c->win_control += 1;
  return check_bound_verdict(c, h2_checkControlFramesDefault(c->win_control));
}

static void emit_rst(HostH2 *c, uint64_t sid, uint64_t code) {
  uint8_t p[4];
  if (c->goaway) return;
  /* MadeYouReset protection (CVE-2025-8671): cap server-emitted error
     RST_STREAM frames per window. NO_ERROR early-response resets (413)
     are not stream errors. */
  if (code != (uint64_t)h2_muro__tag_ErrCode_noError) {
    c->win_server_resets += 1;
    if (check_bound_verdict(c, h2_checkServerResetsDefault(c->win_server_resets)) < 0) return;
    if (note_control_frame(c) < 0) return;
  }
  put_u32(p, code);
  (void)put_frame(c, 4, (uint64_t)h2_muro__tag_FrameType_ftRstStream, 0, sid, p);
}

static int emit_wu(HostH2 *c, uint64_t sid, uint64_t incr) {
  uint8_t p[4];
  if (!incr) return 0;
  put_u31(p, incr);
  if (put_frame(c, 4, (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate, 0, sid, p) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  return 0;
}

/* Drop s->req_body and return its held receive-window credit to the
   connection window through h2sem_recvRelease. Idempotent. */
static void release_req_body(HostH2 *c, H2Stream *s) {
  h2sem_RecvRel rel;
  uint64_t old_held;
  if (!s) return;
  if (s->req_body) {
    free(s->req_body);
    s->req_body = NULL;
    s->req_len = 0;
    s->req_cap = 0;
  }
  old_held = s->recv_held;
  if (!old_held) return;
  if (c->goaway) {
    c->recv_held_total = c->recv_held_total >= old_held ? c->recv_held_total - old_held : 0;
    s->recv_held = 0;
    return;
  }
  rel = h2sem_recvRelease(c->recv_conn, old_held);
  if (h2sem_rrelClass(rel) == h2sem_clsConnW()) {
    goaway(c, h2sem_rrelCode(rel));
    c->recv_held_total = c->recv_held_total >= old_held ? c->recv_held_total - old_held : 0;
    s->recv_held = 0;
    return;
  }
  c->recv_conn = h2sem_rrelConn(rel);
  s->recv_held = h2sem_rrelHeld(rel);
  if (old_held >= s->recv_held) {
    uint64_t released = old_held - s->recv_held;
    c->recv_held_total = c->recv_held_total >= released ? c->recv_held_total - released : 0;
  }
  (void)emit_wu(c, 0, h2sem_rrelWu(rel));
}

/* fSend from idle or closed means the book will not take evSendRst.
   A stream error on a closed stream still needs RST_STREAM on the
   wire (RFC 9113 5.4.2), and the state stays where fault left it.
   A peer RST_STREAM sets rst_sent and writes nothing, so this side
   still sends one RST_STREAM for a stream error that follows it in
   the same input. It never sends a second one, and nothing here runs
   in reply to a bare peer RST_STREAM. */
static void stream_rst(HostH2 *c, H2Stream *s, uint64_t code) {
  h2_Fault f;
  if (!s) return;
  drop_src(s);
  release_req_body(c, s);
  if (s->rst_out || c->goaway) return;
  f = h2_faultSid(s->st, h2_muro__tag_Event_evSendRst, h2_muro__tag_Role_roleServer, s->id);
  if (f == h2_muro__tag_Fault_fNone)
    s->st = h2_next(s->st, h2_muro__tag_Event_evSendRst);
  else if (f == h2_muro__tag_Fault_fSend && s->st == h2_muro__tag_StreamState_ssIdle)
    s->st = h2_muro__tag_StreamState_ssClosed;
  s->rst_sent = 1;
  s->rst_out = 1;
  s->resp_ready = 0;
  emit_rst(c, s->id, code);
}

static int apply_event(H2Stream *s, h2_Event ev) {
  h2_Fault f = h2_faultSid(s->st, ev, h2_muro__tag_Role_roleServer, s->id);
  h2_Class cls;
  if (f == h2_muro__tag_Fault_fNone) {
    s->st = h2_next(s->st, ev);
    return 0;
  }
  cls = h2_faultClass(f);
  if (cls == h2_muro__tag_Class_clsConn) return -1;
  if (cls == h2_muro__tag_Class_clsStream) return 1;
  return 2;
}

static unsigned ix_home(uint64_t id) {
  return (unsigned)(id >> 1) & (H2_IX - 1);
}

static H2Stream *find_stream(HostH2 *c, uint64_t id) {
  if (c->nbusy == 0 || id > c->last_sid) return NULL;
  if (!c->ix) {
    int i;
    for (i = 0; i < c->nslots; i++) {
      H2Stream *s = c->streams[i];
      if (s->used && s->id == id) return s;
    }
    return NULL;
  }
  {
    unsigned k = ix_home(id);
    while (c->ix[k]) {
      if (c->ix[k] != H2_IX_DEAD) {
        H2Stream *s = c->streams[c->ix[k] - 1];
        if (s->id == id) return s;
      }
      k = (k + 1) & (H2_IX - 1);
    }
  }
  return NULL;
}

static void ix_rebuild(HostH2 *c);

/* Ids are unique among used streams, so the first empty or dead entry
   from the home takes the new one. */
static void ix_put(HostH2 *c, const H2Stream *s) {
  unsigned k;
  if (!c->ix) return;
  k = ix_home(s->id);
  while (c->ix[k] && c->ix[k] != H2_IX_DEAD) k = (k + 1) & (H2_IX - 1);
  if (c->ix[k] == H2_IX_DEAD) c->ix_dead--;
  c->ix[k] = (uint16_t)(s->slot + 1);
}

static void ix_del(HostH2 *c, const H2Stream *s) {
  unsigned k;
  if (!c->ix) return;
  k = ix_home(s->id);
  while (c->ix[k] && c->ix[k] != (uint16_t)(s->slot + 1)) k = (k + 1) & (H2_IX - 1);
  if (!c->ix[k]) return;
  if (!c->ix[(k + 1) & (H2_IX - 1)]) {
    /* Nothing probes past an entry followed by an empty one. */
    c->ix[k] = 0;
    while (c->ix[k = (k - 1) & (H2_IX - 1)] == H2_IX_DEAD) {
      c->ix[k] = 0;
      c->ix_dead--;
    }
    return;
  }
  c->ix[k] = H2_IX_DEAD;
  if (++c->ix_dead > H2_IX / 4) ix_rebuild(c);
}

static void ix_rebuild(HostH2 *c) {
  int w;
  if (!c->ix) return;
  memset(c->ix, 0, (size_t)H2_IX * sizeof *c->ix);
  c->ix_dead = 0;
  for (w = 0; w < H2_SLOT_WORDS; w++) {
    uint64_t m = c->busy[w];
    while (m) {
      ix_put(c, c->streams[w * 64 + __builtin_ctzll(m)]);
      m &= m - 1;
    }
  }
}

static void slot_busy(HostH2 *c, int i, int on) {
  uint64_t bit = (uint64_t)1 << (i & 63);
  if (on) {
    c->busy[i >> 6] |= bit;
    c->nbusy++;
  } else {
    c->busy[i >> 6] &= ~bit;
    c->nbusy--;
  }
}

/* Release a used stream and free its slot. */
static void slot_release(HostH2 *c, H2Stream *s) {
  release_req_body(c, s);
  slot_busy(c, s->slot, 0);
  ix_del(c, s);
  stream_release(s);
}

/* Lowest free slot below nslots, or -1. */
static int slot_free_low(const HostH2 *c) {
  int w;
  for (w = 0; w * 64 < c->nslots; w++) {
    uint64_t f = ~c->busy[w];
    int left = c->nslots - w * 64;
    if (left < 64) f &= ((uint64_t)1 << left) - 1;
    if (f) return w * 64 + __builtin_ctzll(f);
  }
  return -1;
}

static int count_active(const HostH2 *c) {
  int i, n = c->burst_closed;
  /* Only used streams can be active. */
  if (c->nbusy + c->burst_closed < c->max_streams) return c->nbusy + c->burst_closed;
  for (i = 0; i < c->nslots; i++) {
    const H2Stream *s = c->streams[i];
    if (!s->used) continue;
    if (h2_streamCounts(s->st)) n++;
  }
  return n;
}

static H2Stream *alloc_stream(HostH2 *c, uint64_t id) {
  int i = slot_free_low(c);
  H2Stream *s = NULL;
  if (i >= 0) s = c->streams[i];
  if (!s && c->nslots < c->cap) {
    if (c->nslots >= c->streams_cap) {
      int nc = c->streams_cap ? c->streams_cap * 4 : 4;
      H2Stream **ns;
      if (nc > c->cap) nc = c->cap;
      ns = realloc(c->streams, (size_t)nc * sizeof *ns);
      if (!ns) return NULL;
      memset(ns + c->streams_cap, 0, (size_t)(nc - c->streams_cap) * sizeof *ns);
      c->streams = ns;
      c->streams_cap = nc;
    }
    s = malloc(sizeof *s);
    if (!s) return NULL;
    s->fstr = NULL;
    s->fstr_cap = 0;
    s->hdr = NULL;
    s->hdr_cap = 0;
    s->h1 = NULL;
    s->h1_cap = 0;
    s->resp_block = NULL;
    s->resp_block_cap = 0;
    s->resp_body = NULL;
    s->resp_body_cap = 0;
    s->resp_extra = NULL;
    s->resp_extra_cap = 0;
    s->resp_trail_raw = NULL;
    s->resp_trail_raw_cap = 0;
    s->fields = NULL;
    s->fields_cap = 0;
    s->slot = c->nslots;
    c->streams[c->nslots++] = s;
    if (c->nslots > 1 && !c->ix) {
      c->ix = calloc(H2_IX, sizeof *c->ix);
      if (c->ix) ix_rebuild(c);
    }
  }
  if (!s) {
    for (i = 0; i < c->nslots; i++) {
      if (c->streams[i]->used && c->streams[i]->st == h2_muro__tag_StreamState_ssClosed &&
          !c->streams[i]->resp_ready) {
        s = c->streams[i];
        slot_release(c, s);
        break;
      }
    }
  }
  if (!s) return NULL;
  memset(s, 0, H2_STREAM_HEAD);
  s->used = 1;
  s->id = id;
  s->st = h2_muro__tag_StreamState_ssIdle;
  s->send_win = (int64_t)c->peer_init_window;
  s->recv_win = (int64_t)c->recv_init_window;
  s->recv_held = 0;
  slot_busy(c, s->slot, 1);
  ix_put(c, s);
  return s;
}

static int recv_event(uint64_t ty, uint64_t flags, uint64_t sid, h2_Event *ev) {
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftData) {
    *ev = (flags & h2_flagEndStream()) ? h2_muro__tag_Event_evRecvDataEnd
                                       : h2_muro__tag_Event_evRecvData;
    return 1;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftHeaders) {
    *ev = (flags & h2_flagEndStream()) ? h2_muro__tag_Event_evRecvHeadersEnd
                                       : h2_muro__tag_Event_evRecvHeaders;
    return 1;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftPriority) {
    *ev = h2_muro__tag_Event_evRecvPriority;
    return 1;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftRstStream) {
    *ev = h2_muro__tag_Event_evRecvRst;
    return 1;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate && sid != 0) {
    *ev = h2_muro__tag_Event_evRecvWindow;
    return 1;
  }
  return 0;
}

static h2_StreamState implied_state(HostH2 *c, uint64_t sid, H2Stream **out) {
  H2Stream *s = find_stream(c, sid);
  if (out) *out = s;
  if (s) return s->st;
  return h2_impliedState(h2_muro__tag_Role_roleServer, sid, c->last_sid, 0);
}

/* 0 ok, 1 stream error, -1 connection error. */
static int state_recv(HostH2 *c, uint64_t ty, uint64_t flags, uint64_t sid, H2Stream **out,
                      uint64_t *code) {
  h2_Event ev;
  h2_StreamState st;
  h2_Fault f;
  H2Stream *s = NULL;
  uint64_t active;
  if (!recv_event(ty, flags, sid, &ev)) {
    if (out) *out = find_stream(c, sid);
    return 0;
  }
  st = implied_state(c, sid, &s);
  if (out) *out = s;
  active = h2_opensConcurrent(st, ev) ? (uint64_t)count_active(c) : 0;
  f = h2_faultOpen(st, ev, h2_muro__tag_Role_roleServer, sid, active, (uint64_t)c->max_streams);
  if (f == h2_muro__tag_Fault_fNone) {
    if (s) s->st = h2_next(s->st, ev);
    return 0;
  }
  if (code) *code = (uint64_t)h2_faultCode(f);
  if (h2_faultClass(f) == h2_muro__tag_Class_clsConn) return -1;
  return 1;
}

static int wu_apply(uint64_t sid, int64_t *w, uint64_t incr, uint64_t *code) {
  h2sem_Win r = h2sem_windowUpdate(sid, *w, incr);
  uint64_t cls = h2sem_winClass(r);
  if (cls == h2sem_clsOkW()) {
    *w = h2sem_winValue(r);
    return 0;
  }
  if (code) *code = h2sem_winCode(r);
  return cls == h2sem_clsConnW() ? -1 : 1;
}

static int send_wu(HostH2 *c, uint64_t sid, int64_t *w, uint64_t incr) {
  uint64_t code = 0;
  int rc;
  if (!incr) return 0;
  rc = wu_apply(sid, w, incr, &code);
  if (rc != 0) {
    if (rc < 0) goaway(c, code);
    return rc;
  }
  return emit_wu(c, sid, incr);
}

static int enc_int(uint8_t *dst, size_t cap, size_t *u, uint64_t v, uint64_t nbits, uint64_t tag) {
  uint64_t len = hpack_intLen(v, nbits);
  uint64_t i;
  if (!len || len > 8 || *u + (size_t)len > cap) return -1;
  for (i = 0; i < len; i++) dst[*u + (size_t)i] = (uint8_t)hpack_intOctet(v, nbits, tag, i);
  *u += (size_t)len;
  return 0;
}

static int enc_raw(uint8_t *dst, size_t cap, size_t *u, const uint8_t *s, size_t n) {
  if (enc_int(dst, cap, u, (uint64_t)n, 7, 0) < 0) return -1;
  if (*u + n > cap) return -1;
  if (n) memcpy(dst + *u, s, n);
  *u += n;
  return 0;
}

static int enc_rep(uint8_t *dst, size_t cap, size_t *u, uint64_t rep, uint64_t idx) {
  hpack_Rep r = hpack_repOfCode(rep);
  return enc_int(dst, cap, u, idx, hpack_repPrefix(r), hpack_repTag(r));
}

static uint64_t enc_find(const H2Dyn *d, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl) {
  uint64_t k;
  if (!d->ent) return 0;
  for (k = 0; k < d->count; k++) {
    uint64_t slot = hpack_ringSlot(d->top, k, d->slots);
    const H2Ent *e;
    if (slot >= d->ent_cap) continue;
    e = &d->ent[slot];
    if (e->nl == nl && e->vl == vl && e->name && e->value &&
        memcmp(e->name, n, nl) == 0 && memcmp(e->value, v, vl) == 0)
      return 62 + k;
  }
  return 0;
}

/* k is steps from the newest entry. dropped is how many oldest
   entries earlier inserts in this block remove. Evicting the oldest
   does not renumber a survivor. */
static int dyn_alive(const H2Dyn *d, uint64_t k, uint64_t dropped) {
  if (!d->count || k >= d->count) return 0;
  return dropped <= d->count - 1 - k;
}

/* 0 encoded, 1 encoded and the caller inserts (n, v) after the whole
   block is accepted, -1 if the buffer cannot hold the field. A
   dynamic-table insert waits until h2sem_blockEnd accepts the block,
   so a rejected block does not move the encoder table. dropped is
   how many oldest entries the earlier inserts of this block evict.
   A match those inserts remove is sent again instead of indexed. */
static int enc_field(HostH2 *c, uint8_t *dst, size_t cap, size_t *u, const uint8_t *n, size_t nl,
                     const uint8_t *v, size_t vl, int add, int shift, uint64_t dropped) {
  muro__slice ns = S(n, nl);
  muro__slice vs = S(v, vl);
  uint64_t full = hpack_staticFull(ns, vs);
  uint64_t dyn, name_ix;
  if (full) return enc_rep(dst, cap, u, 0, full);
  /* Inserts earlier in this block are not in the table yet. The
     decoder has already applied them, so a real index moves up. */
  dyn = enc_find(&c->enc, n, nl, v, vl);
  if (dyn && dyn_alive(&c->enc, dyn - 62, dropped))
    return enc_rep(dst, cap, u, 0, dyn + (uint64_t)shift);
  name_ix = hpack_staticNameIx(ns);
  if (add) {
    if (enc_rep(dst, cap, u, 1, name_ix) < 0) return -1;
    if (!name_ix && enc_raw(dst, cap, u, n, nl) < 0) return -1;
    if (enc_raw(dst, cap, u, v, vl) < 0) return -1;
    return 1;
  }
  if (enc_rep(dst, cap, u, 4, name_ix) < 0) return -1;
  if (!name_ix && enc_raw(dst, cap, u, n, nl) < 0) return -1;
  return enc_raw(dst, cap, u, v, vl);
}

/* Write any pending Dynamic Table Size Update into the next header
   block. The table cap and evictions already happened when SETTINGS
   arrived, so the fields that follow use the new table. enc_ack is
   not advanced until the block is kept. */
static int enc_write_updates(const HostH2 *c, uint8_t *dst, size_t cap, size_t *u) {
  if (!c->enc_sync) return 0;
  if (c->enc_min != c->enc_ack && enc_int(dst, cap, u, c->enc_min, 5, 0x20) < 0) return -1;
  if (c->enc.cap != c->enc_min && enc_int(dst, cap, u, c->enc.cap, 5, 0x20) < 0) return -1;
  return 0;
}

static void enc_ack_updates(HostH2 *c) {
  if (!c->enc_sync) return;
  c->enc_ack = c->enc.cap;
  c->enc_min = c->enc.cap;
  c->enc_sync = 0;
}

static int name_is(const uint8_t *n, size_t nl, const char *s) {
  size_t i;
  size_t m = strlen(s);
  if (nl != m) return 0;
  for (i = 0; i < nl; i++) {
    uint8_t c = n[i];
    if (c >= 'A' && c <= 'Z') c = (uint8_t)(c - 'A' + 'a');
    if (c != (uint8_t)s[i]) return 0;
  }
  return 1;
}

/* Repeated response fields go into the dynamic table. Anything else,
   including set-cookie, cookie, and authorization, stays a literal
   without indexing. The table cap and size updates still evict. */
static int index_response_name(const uint8_t *n, size_t nl) {
  return name_is(n, nl, "content-type") || name_is(n, nl, "content-encoding") ||
         name_is(n, nl, "vary") || name_is(n, nl, "cache-control") || name_is(n, nl, "etag") ||
         name_is(n, nl, "last-modified") || name_is(n, nl, "server") ||
         name_is(n, nl, "accept-ranges") || name_is(n, nl, "x-content-type-options");
}

static int skip_extra(const uint8_t *n, size_t nl) {
  return name_is(n, nl, "connection") || name_is(n, nl, "content-length") ||
         name_is(n, nl, "transfer-encoding") || name_is(n, nl, "date") ||
         name_is(n, nl, "keep-alive") || name_is(n, nl, "proxy-connection") ||
         name_is(n, nl, "upgrade");
}

static int has_crlf(const uint8_t *p, size_t n) {
  size_t i;
  if (!p) return 0;
  for (i = 0; i < n; i++)
    if (p[i] == '\r' || p[i] == '\n' || p[i] == 0) return 1;
  return 0;
}

static int queue_response(HostH2 *c, H2Stream *s, int status, int no_body, int send_len,
                          size_t clen, const uint8_t *body, size_t body_len, const char *extra,
                          size_t extra_len, int stream_body, const char *trailers,
                          size_t trailers_len);

static int send_one(HostH2 *c, H2Stream *s);
static H2Rs *rs_hit_fast(HostH2 *c, int status, int send_len, size_t clen, const char *extra,
                         size_t extra_len);
static size_t out_live(const HostH2 *c);
static void maybe_respond(HostH2 *c, H2Stream *s);

/* -1 the buffer could not grow. */
static int append_hdr(H2Stream *s, const uint8_t *p, size_t n) {
  if (grow(&s->hdr, &s->hdr_len, &s->hdr_cap, p, n) < 0) return -1;
  s->hdr_open = 1;
  return 0;
}

static void clear_hdr(H2Stream *s) {
  s->hdr_open = 0;
  s->hdr_len = 0;
}

static int frag_range(uint64_t flags, const uint8_t *p, uint64_t len, size_t *off, size_t *n) {
  size_t o = 0;
  size_t pad = 0;
  if (flags & h2_flagPadded()) {
    if (len < 1) return -1;
    pad = p[0];
    o = 1;
  }
  if (flags & h2_flagPriority()) o += (size_t)h2_prioNeed(h2_flagPriority());
  if (o + pad > (size_t)len) return -1;
  *off = o;
  *n = (size_t)len - o - pad;
  return 0;
}

/* Point fields[0..nt) of s at a copy of the strings in str. 0 ok, -1
   the stream buffer could not grow. */
static int fields_set(H2Stream *s, const uint8_t *str, size_t str_len, const H2Span *sp, int nt) {
  int i;
  size_t used = 0;
  if (!s->fstr || s->fstr_cap < str_len) {
    if (grow(&s->fstr, &used, &s->fstr_cap, NULL, str_len ? str_len : 1) < 0) return -1;
  }
  if (s->fields_cap < nt || !s->fields) {
    int want = nt < 8 ? 8 : nt;
    H2Field *f = realloc(s->fields, (size_t)want * sizeof *f);
    if (!f) return -1;
    s->fields = f;
    s->fields_cap = want;
  }
  if (str_len) memcpy(s->fstr, str, str_len);
  for (i = 0; i < nt; i++) {
    s->fields[i].name = s->fstr + sp[i].no;
    s->fields[i].nl = sp[i].nl;
    s->fields[i].value = s->fstr + sp[i].vo;
    s->fields[i].vl = sp[i].vl;
  }
  s->nfields = nt;
  return 0;
}

/* Remember a request block that did not move the decoder table. A copy
   that cannot be made only drops the memo. */
static void rq_store(HostH2 *c, const uint8_t *blk, size_t n, const H2Span *sp, int nt,
                     uint64_t has_len, uint64_t length) {
  c->rq_ok = 0;
  c->rq_h1_ok = 0;
  c->rq_blk_len = 0;
  c->rq_str_len = 0;
  if (grow(&c->rq_blk, &c->rq_blk_len, &c->rq_blk_cap, blk, n) < 0) return;
  if (grow(&c->rq_str, &c->rq_str_len, &c->rq_str_cap, c->scr, c->scr_len) < 0) return;
  memcpy(c->rq_span, sp, (size_t)nt * sizeof sp[0]);
  c->rq_n = nt;
  c->rq_has_len = has_len;
  c->rq_length = length;
  c->rq_gen = c->dec.gen;
  c->rq_seq++;
  c->rq_ok = 1;
}

static int rq_hit(const HostH2 *c, const uint8_t *blk, size_t n) {
  return c->rq_ok && c->rq_gen == c->dec.gen && c->rq_blk_len == n &&
         (n == 0 || bytes_eq(c->rq_blk, blk, n));
}

/* keep is 0 when the block is discarded (reset, refused, or a stream
   error). The dynamic table still moves. A decode failure is a
   connection error. Semantic checks run only when keep is 1.

   A request block with the octets of the memo, on the same decoder
   table, takes the memo's fields: parseField, the copies, and
   fieldStep/blockEnd are functions of those octets and that table, so
   they give the same fields and the same verdict. */
static int decode_block(HostH2 *c, H2Stream *s, const uint8_t *blk, size_t n, int trailer,
                        int end_stream, int keep) {
  H2Span tmp[H2_FIELDS];
  int nt = 0;
  uint64_t nfields = 0;
  uint64_t uncomp = 0;
  uint64_t updates = 0;
  uint64_t off = 0;
  uint8_t seen = 0;
  int same_table = 1;
  int rc = 0;
  h2sem_Hs hs = h2sem_hsInit();
  h2sem_Mode mode =
      trailer ? h2sem_muro__tag_Mode_mTrailer : h2sem_muro__tag_Mode_mRequest;
  muro__slice sl = S(blk, n);
  if (keep && !trailer && rq_hit(c, blk, n)) {
    s->has_len = c->rq_has_len;
    s->length = c->rq_length;
    s->headers_done = 1;
    if (end_stream && c->rq_h1_ok) {
      s->use_rq_h1 = 1;
      s->rq_tag = c->rq_seq;
      return 0;
    }
    if (fields_set(s, c->rq_str, c->rq_str_len, c->rq_span, c->rq_n) < 0) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return -1;
    }
    s->rq_tag = c->rq_seq;
    return 0;
  }
  c->scr_len = 0;
  while (off < n) {
    hpack_Fld f = hpack_parseField(sl, off, c->dec.count, c->dec.limit, seen);
    uint64_t st = hpack_fldSt(f);
    uint64_t rep, idx, next;
    H2Span fs = {0, 0, 0, 0};
    if (st) {
      goaway(c, hpack_h2Code(st));
      rc = -1;
      goto out;
    }
    rep = hpack_fldRep(f);
    idx = hpack_fldIdx(f);
    if (rep == 2) {
      updates += 1;
      if (check_bound_verdict(c, h2_checkTableUpdatesDefault(updates)) < 0) {
        rc = -1;
        goto out;
      }
      same_table = 0;
      dyn_set_cap(&c->dec, idx);
    } else {
      const uint8_t *np = NULL;
      const uint8_t *vp = NULL;
      size_t nl = 0, vl = 0;
      size_t scr_mark = c->scr_len;
      nfields += 1;
      if (check_bound_verdict(c, h2_checkHeaderFieldsDefault(nfields)) < 0) {
        rc = -1;
        goto out;
      }
      if (rep == 0) {
        if (lookup_index(c, idx, &np, &nl, &vp, &vl) < 0) {
          goaway(c, (uint64_t)h2_muro__tag_ErrCode_compressionError);
          rc = -1;
          goto out;
        }
        if (check_bound_verdict(c, h2_checkHeaderListDefault(uncomp, (uint64_t)nl, (uint64_t)vl)) < 0) {
          rc = -1;
          goto out;
        }
        uncomp = h2_hdrListNext(uncomp, (uint64_t)nl, (uint64_t)vl);
        if (keep) {
          if (scr_put(c, np, nl, &fs.no) < 0 || scr_put(c, vp, vl, &fs.vo) < 0) {
            goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
            rc = -1;
            goto out;
          }
          fs.nl = nl;
          fs.vl = vl;
        }
      } else {
        if (idx != 0) {
          if (lookup_index(c, idx, &np, &nl, &vp, &vl) < 0) {
            goaway(c, (uint64_t)h2_muro__tag_ErrCode_compressionError);
            rc = -1;
            goto out;
          }
          fs.nl = nl;
          if (keep) {
            if (scr_put(c, np, nl, &fs.no) < 0) {
              goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
              rc = -1;
              goto out;
            }
          }
        } else {
          int nrc = dec_str(c, blk, hpack_fldNameOff(f), hpack_fldNameLen(f), hpack_fldNameHuff(f),
                            &fs.no, &fs.nl);
          if (nrc < 0) {
            goaway(c, (uint64_t)(nrc == -2 ? h2_muro__tag_ErrCode_internalError
                                           : h2_muro__tag_ErrCode_compressionError));
            rc = -1;
            goto out;
          }
        }
        {
          int vrc = dec_str(c, blk, hpack_fldValueOff(f), hpack_fldValueLen(f),
                            hpack_fldValueHuff(f), &fs.vo, &fs.vl);
          if (vrc < 0) {
            goaway(c, (uint64_t)(vrc == -2 ? h2_muro__tag_ErrCode_internalError
                                           : h2_muro__tag_ErrCode_compressionError));
            rc = -1;
            goto out;
          }
        }
        if (check_bound_verdict(c, h2_checkHeaderListDefault(uncomp, (uint64_t)fs.nl,
                                                             (uint64_t)fs.vl)) < 0) {
          rc = -1;
          goto out;
        }
        uncomp = h2_hdrListNext(uncomp, (uint64_t)fs.nl, (uint64_t)fs.vl);
        if (rep == 1) {
          const uint8_t *name_ptr = (idx != 0) ? np : scr_at(c, fs.no);
          same_table = 0;
          if (dyn_add(&c->dec, name_ptr, fs.nl, scr_at(c, fs.vo), fs.vl) < 0) {
            goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
            rc = -1;
            goto out;
          }
        }
      }
      if (keep) {
        if (nt >= H2_FIELDS) {
          goaway(c, (uint64_t)h2_muro__tag_ErrCode_enhanceYourCalm);
          rc = -1;
          goto out;
        }
        tmp[nt++] = fs;
        hs = h2sem_fieldStep(mode, hs, S(scr_at(c, fs.no), fs.nl), S(scr_at(c, fs.vo), fs.vl));
      } else {
        c->scr_len = scr_mark;
      }
    }
    seen = hpack_seenAfter(seen, f);
    next = hpack_fldNext(f);
    if (next <= off || next > n) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_compressionError);
      rc = -1;
      goto out;
    }
    off = next;
  }
  if (!keep) goto out;
  hs = h2sem_blockEndWith(mode, hs, (uint64_t)end_stream);
  if (h2sem_hsFault(hs)) {
    stream_rst(c, s, h2sem_hsCode(hs));
    goto out;
  }
  if (trailer) goto out;
  if (fields_set(s, c->scr, c->scr_len, tmp, nt) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    rc = -1;
    goto out;
  }
  s->has_len = h2sem_hsHasLength(hs);
  s->length = h2sem_hsLength(hs);
  s->headers_done = 1;
  if (same_table) {
    rq_store(c, blk, n, tmp, nt, s->has_len, s->length);
    if (c->rq_ok) s->rq_tag = c->rq_seq;
  }
out:
  c->scr_len = 0;
  keep_or_free(&c->scr, &c->scr_cap);
  return rc;
}

static int reject_too_large(HostH2 *c, H2Stream *s);

static int finish_block_raw(HostH2 *c, H2Stream *s, const uint8_t *blk, size_t n) {
  int drop;
  int trailer;
  int rc;
  if (!s) return 0;
  drop = s->block_drop || s->rst_sent;
  /* A second block is trailers. RFC 9113 §8.1 requires END_STREAM on
     that HEADERS frame; h2sem_blockEndWith enforces it. The flag is
     recorded from HEADERS only. */
  trailer = s->headers_done && !drop;
  rc = decode_block(c, s, n ? blk : (const uint8_t *)"", n, trailer, s->hdr_es, drop ? 0 : 1);
  clear_hdr(s);
  c->hdr_conts = 0;
  s->block_drop = 0;
  if (rc < 0 || c->goaway || s->rst_sent || drop) return rc < 0 ? rc : 0;
  c->consec_empty = 0;
  if (!trailer && !s->discard && !s->responded &&
      h2sem_bodyHeaderAdmit(s->has_len, s->length, c->max_body, (uint64_t)s->hdr_es) ==
          h2sem_muro__tag_BodyAdmit_baTooLarge) {
    return reject_too_large(c, s);
  }
  if (s->hdr_es) {
    uint64_t fin;
    s->end_recv = 1;
    fin = h2sem_finishStream(s->has_len, s->length, s->got);
    if (h2sem_faultCode(fin)) {
      stream_rst(c, s, h2sem_faultCode(fin));
      return 0;
    }
    maybe_respond(c, s);
    if (c->goaway) return -1;
  }
  return 0;
}

static int finish_block(HostH2 *c, H2Stream *s) {
  return finish_block_raw(c, s, s->hdr_len ? s->hdr : (const uint8_t *)"", s->hdr_len);
}

/* 0 ok, -1 the buffer could not grow (or a test hook failed this
   call). build_h1 remaps that -1 to -2. */
static int h1_grow(H2Stream *s, size_t *cap, const void *p, size_t k) {
#ifdef MURO_H2_TEST_HOOKS
  if (fail_nth(&h2_fail_h1)) return -1;
#endif
  return grow(&s->h1, &s->h1_n, cap, p, k);
}

/* 0 ok, -1 a request-image error, -2 the buffer could not grow. */
static int build_h1(H2Stream *s) {
  const uint8_t *method = NULL, *path = NULL, *auth = NULL;
  size_t method_n = 0, path_n = 0, auth_n = 0;
  int have_host = 0;
  int i;
  size_t *cap = &s->h1_cap;
  size_t q;
  s->h1_n = 0;
  for (i = 0; i < s->nfields; i++) {
    H2Field *f = &s->fields[i];
    if (f->nl && f->name[0] != ':') {
      if (name_is(f->name, f->nl, "host")) have_host = 1;
      continue;
    }
    if (name_is(f->name, f->nl, ":method")) {
      method = f->name ? f->value : NULL;
      method_n = f->vl;
    } else if (name_is(f->name, f->nl, ":path")) {
      path = f->value;
      path_n = f->vl;
    } else if (name_is(f->name, f->nl, ":authority")) {
      auth = f->value;
      auth_n = f->vl;
    }
  }
  if (!method || !path) return -1;
  if (has_crlf(method, method_n) || has_crlf(path, path_n) || has_crlf(auth, auth_n)) return -1;
  if (h1_grow(s, cap, method, method_n) < 0) return -2;
  s->method_off = 0;
  s->method_n = method_n;
  if (h1_grow(s, cap, " ", 1) < 0) return -2;
  s->target_off = s->h1_n;
  if (h1_grow(s, cap, path, path_n) < 0) return -2;
  s->target_n = path_n;
  q = path_n;
  for (i = 0; i < (int)path_n; i++) {
    if (path[i] == '?') {
      q = (size_t)i;
      break;
    }
  }
  s->path_off = s->target_off;
  s->path_n = q;
  if (q < path_n) {
    s->query_off = s->target_off + q + 1;
    s->query_n = path_n - q - 1;
  } else {
    s->query_off = s->target_off + q;
    s->query_n = 0;
  }
  if (h1_grow(s, cap, " HTTP/1.1\r\n", 11) < 0) return -2;
  s->ver_off = s->target_off + s->target_n + 1;
  s->ver_n = 8;
  if (!have_host && auth && auth_n) {
    if (h1_grow(s, cap, "Host: ", 6) < 0) return -2;
    if (h1_grow(s, cap, auth, auth_n) < 0) return -2;
    if (h1_grow(s, cap, "\r\n", 2) < 0) return -2;
  }
  for (i = 0; i < s->nfields; i++) {
    H2Field *f = &s->fields[i];
    if (!f->nl || f->name[0] == ':') continue;
    if (has_crlf(f->name, f->nl) || has_crlf(f->value, f->vl)) return -1;
    if (h1_grow(s, cap, f->name, f->nl) < 0) return -2;
    if (h1_grow(s, cap, ": ", 2) < 0) return -2;
    if (f->vl && h1_grow(s, cap, f->value, f->vl) < 0) return -2;
    if (h1_grow(s, cap, "\r\n", 2) < 0) return -2;
  }
  if (h1_grow(s, cap, "\r\n", 2) < 0) return -2;
  return 0;
}

static int method_is(const H2Stream *s, const char *m) {
  size_t n = strlen(m);
  return s->method_n == n && s->h1_n && memcmp(s->h1 + s->method_off, m, n) == 0;
}

/* Copy n octets and a NUL into a buffer the connection keeps. NULL if
   it could not grow. */
static uint8_t *keep_copy(uint8_t **b, size_t *cap, const void *p, size_t n) {
  size_t used = 0;
  if (n == (size_t)-1 || grow(b, &used, cap, NULL, n + 1) < 0) return NULL;
  memcpy(*b, p, n);
  (*b)[n] = 0;
  return *b;
}

static void maybe_respond(HostH2 *c, H2Stream *s) {
  MuroHttpRequest req;
  MuroHttpResponse resp;
  int rc;
  int head;
  int no_body;
  int send_len = 1;
  size_t clen;
  uint8_t *body = NULL;
  size_t body_n = 0;
  char *extra = NULL;
  size_t extra_n = 0;
  int owe = 0;
  int status;
  int ended = 0;
  MuroHttpPull pull;
  MuroHttpPullEnd pull_end;
  void *pull_user;
  char *trail = NULL;
  size_t trail_n = 0;
  if (!s || s->responded || s->rst_sent || !s->headers_done || !s->end_recv || c->goaway) return;
  if (!c->handler) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return;
  }
  if (s->use_rq_h1 && c->rq_h1_ok && s->rq_tag == c->rq_seq) {
    req.method = (MuroHttpSlice){c->rq_h1 + c->rq_method_off, c->rq_method_n};
    req.target = (MuroHttpSlice){c->rq_h1 + c->rq_target_off, c->rq_target_n};
    req.path = (MuroHttpSlice){c->rq_h1 + c->rq_path_off, c->rq_path_n};
    req.query = (MuroHttpSlice){c->rq_h1 + c->rq_query_off, c->rq_query_n};
    req.version = (MuroHttpSlice){c->rq_h1 + c->rq_ver_off, c->rq_ver_n};
    req.body = (MuroHttpSlice){s->req_body, s->req_len};
    req.buf = c->rq_h1;
    req.buf_n = c->rq_h1_n;
    req.body_in = NULL;
    req.match = NULL;
    head = c->rq_is_head;
  } else {
    int brc = build_h1(s);
    if (brc == -2) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return;
    }
    if (brc < 0) {
      stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_protocolError);
      return;
    }
    head = method_is(s, "HEAD");
    if (c->rq_ok && !c->rq_h1_ok && s->rq_tag == c->rq_seq) {
      size_t placed = 0;
      if (grow(&c->rq_h1, &placed, &c->rq_h1_cap, s->h1, s->h1_n) == 0) {
        c->rq_h1_n = s->h1_n;
        c->rq_method_off = s->method_off;
        c->rq_method_n = s->method_n;
        c->rq_target_off = s->target_off;
        c->rq_target_n = s->target_n;
        c->rq_path_off = s->path_off;
        c->rq_path_n = s->path_n;
        c->rq_query_off = s->query_off;
        c->rq_query_n = s->query_n;
        c->rq_ver_off = s->ver_off;
        c->rq_ver_n = s->ver_n;
        c->rq_is_head = head;
        c->rq_h1_ok = 1;
      }
    }
    req.method = (MuroHttpSlice){s->h1 + s->method_off, s->method_n};
    req.target = (MuroHttpSlice){s->h1 + s->target_off, s->target_n};
    req.path = (MuroHttpSlice){s->h1 + s->path_off, s->path_n};
    req.query = (MuroHttpSlice){s->h1 + s->query_off, s->query_n};
    req.version = (MuroHttpSlice){s->h1 + s->ver_off, s->ver_n};
    req.body = (MuroHttpSlice){s->req_body, s->req_len};
    req.buf = s->h1;
    req.buf_n = s->h1_n;
    req.body_in = NULL;
    req.match = NULL;
  }
  _Static_assert(offsetof(MuroHttpResponse, trailers) >=
                     offsetof(MuroHttpResponse, allow_buf) +
                         sizeof(((MuroHttpResponse *)0)->allow_buf) &&
                     offsetof(MuroHttpResponse, trailers) -
                         (offsetof(MuroHttpResponse, allow_buf) +
                          sizeof(((MuroHttpResponse *)0)->allow_buf)) <
                         sizeof(void *) &&
                     offsetof(MuroHttpResponse, trailers_len) ==
                         offsetof(MuroHttpResponse, trailers) +
                             sizeof(((MuroHttpResponse *)0)->trailers) &&
                     offsetof(MuroHttpResponse, trailers_len) +
                         sizeof(((MuroHttpResponse *)0)->trailers_len) ==
                         sizeof(MuroHttpResponse),
                 "update resp zeroing in maybe_respond when changing MuroHttpResponse");
  memset(&resp, 0, offsetof(MuroHttpResponse, allow_buf));
  resp.trailers = NULL;
  resp.trailers_len = 0;
  rc = c->handler(&req, &resp, c->user);
  owe = resp.owe_status;
  status = resp.status;
  pull = resp.pull;
  pull_user = resp.pull_user;
  pull_end = resp.pull_end;
  /* A gRPC body must not be content-coded. Trailers also mean the
     handler chose the bytes on the wire. */
  if (rc >= 0 && resp.trailers && resp.trailers_len > H2_TRAIL_MAX) {
    if (pull_end) pull_end(pull_user);
    muro_http_reset();
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return;
  }
  if (rc >= 0 && !(resp.trailers && resp.trailers_len)) host_gzip_apply(&req, &resp, head, 0);
  /* Direct emit fast path: when this stream is the only busy stream,
     output is compact and below pause water, no trailers/pull/size
     update are pending, and the response memo hits with the current
     second's date, write HEADERS + DATA straight to c->outb without
     staging copies and release the slot immediately. Every stream
     state and flow-control transition still passes through h2.muro
     and h2sem.muro. */
  if (rc >= 0 && !c->goaway && !pull && !(resp.trailers && resp.trailers_len) &&
      c->nbusy == 1 && !c->out_off && out_live(c) < H2_OUT_PAUSE && !c->enc_sync && !c->expect
#ifdef MURO_H2_TEST_HOOKS
      && !h2_fail_resp
#endif
  ) {
    int d_status = (status < 100 || status > 999) ? 500 : status;
    int d_no_body = head || d_status == 204 || d_status == 304 || !resp.body || !resp.body_len;
    int d_send_len = (d_status == 204 || d_status == 304) ? 0 : 1;
    size_t d_clen = (resp.body && resp.body_len) ? resp.body_len : 0;
    size_t d_blen = d_no_body ? 0 : d_clen;
    time_t d_sec = 0;
    const char *d_date = conn_date(c, &d_sec);
    H2Rs *hit = NULL;
    if (c->date_rep_len && c->date_gen == c->enc.gen &&
        ((c->date_sec_ok && c->date_sec == d_sec) || bytes_eq(c->date_cur, d_date, 29))) {
      hit = rs_hit_fast(c, d_status, d_send_len, d_clen, resp.headers, resp.headers_len);
    }
    if (hit && hit->raw) {
      size_t hlen = hit->blk_len + c->date_rep_len;
      if (hlen <= (size_t)c->peer_max_frame) {
        int can_direct = 1;
        h2sem_Acct da;
        h2_Event hev = d_no_body ? h2_muro__tag_Event_evSendHeadersEnd
                                 : h2_muro__tag_Event_evSendHeaders;
        h2_StreamState st1 = s->st;
        if (h2_faultSid(s->st, hev, h2_muro__tag_Role_roleServer, s->id) !=
            h2_muro__tag_Fault_fNone)
          can_direct = 0;
        if (can_direct) {
          st1 = h2_next(s->st, hev);
          if (!d_no_body) {
            uint64_t room = h2sem_sendable(c->send_conn, s->send_win, c->peer_max_frame);
            if ((uint64_t)d_blen > room) can_direct = 0;
            else {
              da = h2sem_dataSend(c->send_conn, s->send_win, c->peer_max_frame, (uint64_t)d_blen);
              if (h2sem_acctClass(da) != h2sem_clsOkW() ||
                  h2_faultSid(st1, h2_muro__tag_Event_evSendDataEnd,
                              h2_muro__tag_Role_roleServer, s->id) != h2_muro__tag_Fault_fNone)
                can_direct = 0;
            }
          }
        }
        if (can_direct) {
          size_t need = 9 + hlen + (d_no_body ? 0 : 9 + d_blen);
          if (out_reserve(c, need) == 0) {
            uint8_t *w = c->outb + c->out_len;
            uint64_t hflags = h2_flagEndHeaders() | (d_no_body ? h2_flagEndStream() : 0);
#ifdef MURO_H2_TEST_HOOKS
            h2_rs_hits++;
#endif
            write_hdr(w, (uint64_t)hlen, (uint64_t)h2_muro__tag_FrameType_ftHeaders, hflags, s->id);
            w += 9;
            memcpy(w, hit->blk, hit->blk_len);
            w += hit->blk_len;
            memcpy(w, c->date_rep, c->date_rep_len);
            w += c->date_rep_len;
            if (!d_no_body) {
              write_hdr(w, (uint64_t)d_blen, (uint64_t)h2_muro__tag_FrameType_ftData,
                        h2_flagEndStream(), s->id);
              w += 9;
              memcpy(w, resp.body, d_blen);
              c->send_conn = h2sem_acctConn(da);
              s->send_win = h2sem_acctStream(da);
              s->st = h2_next(st1, h2_muro__tag_Event_evSendDataEnd);
            } else {
              s->st = st1;
            }
            c->out_len += need;
            s->responded = 1;
            if (pull_end) pull_end(pull_user);
            muro_http_reset();
            if (s->st == h2_muro__tag_StreamState_ssClosed && !s->block_drop && !s->hdr_open) {
              slot_release(c, s);
              c->burst_closed++;
            } else {
              release_req_body(c, s);
            }
            return;
          }
        }
      }
    }
  }
  if (rc >= 0 && resp.headers && resp.headers_len) {
#ifdef MURO_H2_TEST_HOOKS
    if (fail_nth(&h2_fail_resp))
      extra = NULL;
    else
#endif
    extra = (char *)keep_copy(&c->xh, &c->xh_cap, resp.headers, resp.headers_len);
    if (!extra) {
      muro_http_reset();
      if (!ended) {
        ended = 1;
        if (pull_end) pull_end(pull_user);
      }
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return;
    }
    extra_n = resp.headers_len;
  }
  if (rc >= 0 && resp.trailers && resp.trailers_len) {
#ifdef MURO_H2_TEST_HOOKS
    if (fail_nth(&h2_fail_resp))
      trail = NULL;
    else
#endif
    trail = (char *)keep_copy(&c->xb, &c->xb_cap, resp.trailers, resp.trailers_len);
    if (!trail) {
      muro_http_reset();
      if (!ended) {
        ended = 1;
        if (pull_end) pull_end(pull_user);
      }
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return;
    }
    trail_n = resp.trailers_len;
  }
  if (rc >= 0 && !pull && resp.body && resp.body_len) {
#ifdef MURO_H2_TEST_HOOKS
    if (fail_nth(&h2_fail_resp))
      body = NULL;
    else
#endif
    {
      size_t placed = 0;
      if (grow(&s->resp_body, &placed, &s->resp_body_cap, resp.body, resp.body_len) < 0) body = NULL;
      else {
        body = s->resp_body;
        body_n = resp.body_len;
      }
    }
    if (!body) {
      muro_http_reset();
      if (!ended) {
        ended = 1;
        if (pull_end) pull_end(pull_user);
      }
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return;
    }
  }
  muro_http_reset();
  release_req_body(c, s);
  if (c->goaway) {
    if (!ended) {
      ended = 1;
      if (pull_end) pull_end(pull_user);
    }
    keep_or_free(&c->xh, &c->xh_cap);
    keep_or_free(&c->xb, &c->xb_cap);
    return;
  }
  if (rc < 0) {
    if (!ended) {
      ended = 1;
      if (pull_end) pull_end(pull_user);
    }
    if (owe) {
      if (queue_response(c, s, 500, 1, 1, 0, NULL, 0, NULL, 0, 0, NULL, 0) < 0 && !c->goaway)
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    } else
      stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return;
  }
  no_body = head || status == 204 || status == 304;
  /* HEAD, 204, and 304 do not call pull. A HEAD with has_length sends
     that content-length. A HEAD with an unknown length omits it.
     max_body is not consulted: it limits the request body only. */
  if (pull && no_body) {
    if (!ended) {
      ended = 1;
      if (pull_end) pull_end(pull_user);
    }
    send_len = 0;
    clen = 0;
    if (head && resp.has_length) {
      if (resp.content_length > (uint64_t)SIZE_MAX) {
        if (owe) {
          if (queue_response(c, s, 500, 1, 1, 0, NULL, 0, NULL, 0, 0, NULL, 0) < 0 && !c->goaway)
            goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
        } else
          stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
        keep_or_free(&c->xh, &c->xh_cap);
        keep_or_free(&c->xb, &c->xb_cap);
        return;
      }
      send_len = 1;
      clen = (size_t)resp.content_length;
    }
    if (queue_response(c, s, status, 1, send_len, clen, NULL, 0, extra, extra_n, 0, trail, trail_n) < 0 &&
        !c->goaway)
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    keep_or_free(&c->xh, &c->xh_cap);
    keep_or_free(&c->xb, &c->xb_cap);
    return;
  }
  if (pull) {
    int known = resp.has_length ? 1 : 0;
    uint64_t left = known ? resp.content_length : 0;
    if (known && left > (uint64_t)SIZE_MAX) {
      if (!ended) {
        ended = 1;
        if (pull_end) pull_end(pull_user);
      }
      if (owe) {
        if (queue_response(c, s, 500, 1, 1, 0, NULL, 0, NULL, 0, 0, NULL, 0) < 0 && !c->goaway)
          goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      } else
        stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
      keep_or_free(&c->xh, &c->xh_cap);
      keep_or_free(&c->xb, &c->xb_cap);
      return;
    }
    if (known && left == 0) {
      if (!ended) {
        ended = 1;
        if (pull_end) pull_end(pull_user);
      }
      if (queue_response(c, s, status, 1, 1, 0, NULL, 0, extra, extra_n, 0, trail, trail_n) < 0 &&
          !c->goaway)
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      keep_or_free(&c->xh, &c->xh_cap);
      keep_or_free(&c->xb, &c->xb_cap);
      return;
    }
    s->pull = pull;
    s->pull_user = pull_user;
    s->pull_end = pull_end;
    s->pull_known = known;
    s->pull_left = left;
    s->pull_live = 1;
    ended = 1;
    clen = known ? (size_t)left : 0;
    send_len = known ? 1 : 0;
    if (queue_response(c, s, status, 0, send_len, clen, NULL, 0, extra, extra_n, 1, trail, trail_n) < 0 &&
        !c->goaway)
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    if (c->goaway || !s->resp_ready) drop_src(s);
    keep_or_free(&c->xh, &c->xh_cap);
    keep_or_free(&c->xb, &c->xb_cap);
    return;
  }
  if (!ended) {
    ended = 1;
    if (pull_end) pull_end(pull_user);
  }
  clen = body_n;
  if (status == 204 || status == 304) send_len = 0;
  if (no_body) {
    body = NULL;
    body_n = 0;
  }
  if (queue_response(c, s, status, no_body, send_len, clen, body, body_n, extra, extra_n, 0, trail,
                     trail_n) < 0 &&
      !c->goaway)
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
  keep_or_free(&c->xh, &c->xh_cap);
  keep_or_free(&c->xb, &c->xb_cap);
  /* On a cold memo miss when this is the sole active stream, still
     emit and release the slot immediately so an opening burst of
     multiplexed requests reuses slot 0 instead of allocating one
     H2Stream per stream in the burst. */
  if (!c->goaway && s->resp_ready && c->nbusy == 1 && !c->out_off &&
      out_live(c) < H2_OUT_PAUSE && !c->expect) {
    while (!c->goaway && s->resp_ready && out_live(c) < H2_OUT_PAUSE) {
      if (!send_one(c, s)) break;
    }
    if (!c->goaway && s->st == h2_muro__tag_StreamState_ssClosed &&
        !s->resp_ready && !s->block_drop && !s->hdr_open) {
      slot_release(c, s);
      c->burst_closed++;
    }
  }
}

struct H2OutField {
  uint8_t name[64];
  const uint8_t *np;
  const uint8_t *vp;
  size_t nl, vl;
  int add;
};

static const uint8_t *out_name(const struct H2OutField *f) {
  return f->np ? f->np : f->name;
}

/* Index of a value this block will insert before field upto.
   62 is the newest. 0 if it is not among those inserts. The real
   table does not contain them yet. */
static int pending_ix(const struct H2OutField *fs, const int *will, int upto, const uint8_t *n,
                      size_t nl, const uint8_t *v, size_t vl) {
  int i, after = 0;
  for (i = upto - 1; i >= 0; i--) {
    if (!will[i]) continue;
    if (fs[i].nl == nl && fs[i].vl == vl && memcmp(out_name(&fs[i]), n, nl) == 0 &&
        memcmp(fs[i].vp, v, vl) == 0)
      return 62 + after;
    after++;
  }
  return 0;
}

/* How many entries that were already in the table the inserts before
   upto will evict. The queue is oldest-first and gains each new
   insert, matching dyn_add: an entry larger than the cap empties the
   table and is not added. */
static uint64_t pending_dropped(const H2Dyn *d, const struct H2OutField *fs, const int *will, int upto) {
  uint64_t sizes[192];
  uint64_t head = 0, n = 0, used, orig, dropped = 0;
  int i;
  if (!d->slots || !d->count || !d->ent) return 0;
  if (d->count > 128) return d->count;
  for (n = 0; n < d->count; n++) {
    uint64_t k = d->count - 1 - n;
    uint64_t slot = hpack_ringSlot(d->top, k, d->slots);
    sizes[n] = slot < d->ent_cap ? d->ent[slot].size : 0;
  }
  used = d->used;
  orig = d->count;
  for (i = 0; i < upto; i++) {
    uint64_t e;
    if (!will[i]) continue;
    e = hpack_entryOctets(fs[i].nl, fs[i].vl);
    if (!hpack_entryFits(e, d->cap)) {
      while (n > 0 && (hpack_mustEvict(used, e, d->cap) || n >= d->slots)) {
        used = hpack_evictOne(used, sizes[head]);
        head++;
        n--;
        if (dropped < orig) dropped++;
      }
      continue;
    }
    while (n > 0 && hpack_mustEvict(used, e, d->cap)) {
      used = hpack_evictOne(used, sizes[head]);
      head++;
      n--;
      if (dropped < orig) dropped++;
    }
    while (n >= d->slots && n > 0) {
      used = hpack_evictOne(used, sizes[head]);
      head++;
      n--;
      if (dropped < orig) dropped++;
    }
    if (n >= d->slots || !hpack_entryFits(e, d->cap)) continue;
    if (head + n >= 192) return orig;
    sizes[head + n] = e;
    n++;
    used += e;
  }
  return dropped;
}

/* HPACK integer. bits is the prefix width. */
static int read_prefix_int(const uint8_t *b, size_t n, size_t *i, int bits, uint64_t *v) {
  uint64_t mask = ((uint64_t)1 << bits) - 1;
  uint64_t m = 1;
  if (*i >= n) return -1;
  *v = b[(*i)++] & mask;
  if (*v < mask) return 0;
  while (*i < n && m < ((uint64_t)1 << 40)) {
    uint8_t x = b[(*i)++];
    *v += (uint64_t)(x & 0x7f) * m;
    if ((x & 0x80) == 0) return 0;
    m <<= 7;
  }
  return -1;
}

/* The high bit of a string's first octet is the Huffman flag
   (RFC 7541 §5.2), not an integer continuation. A Huffman literal is
   not rewritten. The caller drops the memo instead of parsing the
   coded bytes as header fields. */
static int copy_hpack_str(const uint8_t *b, size_t n, size_t *i, uint8_t *out, size_t cap, size_t *o) {
  size_t start = *i;
  uint64_t len;
  if (*i >= n || (b[*i] & 0x80)) return -1;
  if (read_prefix_int(b, n, i, 7, &len) < 0 || *i + (size_t)len > n) return -1;
  *i += (size_t)len;
  if (*o + (*i - start) > cap) return -1;
  memcpy(out + *o, b + start, *i - start);
  *o += *i - start;
  return 0;
}

/* Rewrite a stored block for one new dynamic entry inserted at the
   front, with nothing evicted. Static indexes stay. A stored block
   has no inserts and no size update. */
static int bump_dyn_indexes(const uint8_t *b, size_t n, uint8_t *out, size_t cap, size_t *out_n) {
  size_t i = 0;
  *out_n = 0;
  while (i < n) {
    uint8_t m = b[i];
    uint64_t ix, tag;
    int name_lit;
    if (m & 0x80) {
      if (read_prefix_int(b, n, &i, 7, &ix) < 0) return -1;
      if (ix >= 62) ix++;
      if (enc_int(out, cap, out_n, ix, 7, 0x80) < 0) return -1;
      continue;
    }
    if ((m & 0xe0) == 0x20 || (m & 0xc0) == 0x40) return -1;
    tag = ((m & 0xf0) == 0x10) ? 0x10 : 0x00;
    if (read_prefix_int(b, n, &i, 4, &ix) < 0) return -1;
    name_lit = ix == 0;
    if (ix >= 62) ix++;
    if (enc_int(out, cap, out_n, ix, 4, tag) < 0) return -1;
    if (name_lit && copy_hpack_str(b, n, &i, out, cap, out_n) < 0) return -1;
    if (copy_hpack_str(b, n, &i, out, cap, out_n) < 0) return -1;
  }
  return 0;
}

/* 1 when patch_memos can rewrite blk for one new dynamic entry.
   A Huffman string, an insert, a size update, or a block that does
   not fit the patch scratch cannot. The scratch is the same 512
   bytes patch_memos uses. */
static int memo_rewritable(const uint8_t *b, size_t n) {
  uint8_t tmp[512];
  size_t out_n = 0;
  if (n > sizeof tmp || (n && !b)) return 0;
  return bump_dyn_indexes(b ? b : (const uint8_t *)"", n, tmp, sizeof tmp, &out_n) == 0;
}

static void fmt_status(char dst[8], int status) {
  if (status < 0) status = 0;
  if (status > 999) status = 999;
  dst[0] = (char)('0' + (status / 100));
  dst[1] = (char)('0' + ((status / 10) % 10));
  dst[2] = (char)('0' + (status % 10));
  dst[3] = 0;
}

static int fmt_u64(char dst[32], size_t v) {
  char tmp[24];
  int n = 0, i;
  do {
    tmp[n++] = (char)('0' + (v % 10));
    v /= 10;
  } while (v);
  for (i = 0; i < n; i++) dst[i] = tmp[n - 1 - i];
  dst[n] = 0;
  return n;
}

/* The stored block is every field except date. Slots are probed from
   a hash of the shape, with an MRU slot checked first so single-shape
   connections skip hashing. Date is not part of the key: it is
   appended from date_rep while date_gen matches. */
static unsigned rs_hash_fast(int status, int send_len, size_t clen, const char *extra,
                             size_t extra_len) {
  unsigned h = 2166136261u;
  const unsigned char *p = (const unsigned char *)extra;
  size_t i;
  h ^= (unsigned)status;
  h *= 16777619u;
  h ^= (unsigned)send_len;
  h *= 16777619u;
  if (send_len) {
    h ^= (unsigned)clen;
    h *= 16777619u;
    h ^= (unsigned)((uint64_t)clen >> 32);
    h *= 16777619u;
  }
  h ^= (unsigned)extra_len;
  h *= 16777619u;
  for (i = 0; i < extra_len; i++) {
    h ^= p[i];
    h *= 16777619u;
  }
  return h;
}

static int rs_shape_fast(const H2Rs *s, int status, int send_len, size_t clen, const char *extra,
                         size_t extra_len) {
  return s->ok && s->status == status && s->send_len == send_len &&
         (!send_len || s->clen == clen) && s->extra_len == extra_len &&
         (extra_len == 0 || bytes_eq(s->extra, extra, extra_len));
}

static H2Rs *rs_hit_fast(HostH2 *c, int status, int send_len, size_t clen, const char *extra,
                         size_t extra_len) {
  unsigned mask, h;
  int i;
  if (!c->rs || c->rs_cap == 0) return NULL;
  if (!extra) extra_len = 0;
  if (c->rs_last >= 0 && c->rs_last < c->rs_cap) {
    H2Rs *m = &c->rs[c->rs_last];
    if (m->ok && m->gen == c->enc.gen && rs_shape_fast(m, status, send_len, clen, extra, extra_len))
      return m;
  }
  mask = (unsigned)(c->rs_cap - 1);
  h = rs_hash_fast(status, send_len, clen, extra, extra_len) & mask;
  for (i = 0; i < c->rs_cap; i++) {
    int ix = (int)((h + (unsigned)i) & mask);
    H2Rs *s = &c->rs[ix];
    if (s->ok && s->gen == c->enc.gen && rs_shape_fast(s, status, send_len, clen, extra, extra_len)) {
      c->rs_last = ix;
      return s;
    }
  }
  return NULL;
}

static int rs_grow(HostH2 *c) {
  int nc = c->rs_cap == 0 ? 4 : (c->rs_cap == 4 ? 16 : H2_RS_SLOTS);
  H2Rs *nr;
  int i;
  if (c->rs_cap >= H2_RS_SLOTS) return 0;
  nr = calloc((size_t)nc, sizeof *nr);
  if (!nr) return -1;
  for (i = 0; i < c->rs_cap; i++) {
    H2Rs *old = &c->rs[i];
    unsigned mask, h;
    int j;
    if (!old->ok) {
      free(old->extra);
      free(old->blk);
      continue;
    }
    mask = (unsigned)(nc - 1);
    h = rs_hash_fast(old->status, old->send_len, old->clen, old->extra, old->extra_len) & mask;
    for (j = 0; j < nc; j++) {
      int ix = (int)((h + (unsigned)j) & mask);
      if (!nr[ix].ok) {
        nr[ix] = *old;
        break;
      }
    }
  }
  free(c->rs);
  c->rs = nr;
  c->rs_cap = nc;
  c->rs_last = -1;
  c->rs_clock = 0;
  return 0;
}

static void rs_invalidate(HostH2 *c) {
  int i;
  for (i = 0; i < c->rs_cap; i++) c->rs[i].ok = 0;
  c->rs_last = -1;
  c->date_rep_len = 0;
  c->date_gen = 0;
  c->date_sec_ok = 0;
}

#ifdef MURO_H2_TEST_HOOKS
int host_h2_test_replace_rs(HostH2 *c, int status, const char *len, const char *extra,
                            size_t extra_len, const uint8_t *blk, size_t n) {
  int i;
  if (!c || !len || (n && !blk)) return -1;
  if (!extra) extra_len = 0;
  for (i = 0; i < c->rs_cap; i++) {
    H2Rs *s = &c->rs[i];
    if (!s->ok || s->status != status || strcmp(s->len, len) != 0 || s->extra_len != extra_len)
      continue;
    if (extra_len && memcmp(s->extra, extra, extra_len) != 0) continue;
    s->ok = 0;
    s->raw = 0;
    s->blk_len = 0;
    if (n && grow(&s->blk, &s->blk_len, &s->blk_cap, blk, n) < 0) return -1;
    s->raw = memo_rewritable(s->blk, s->blk_len);
    s->ok = 1;
    return 0;
  }
  return -1;
}
#endif

/* 0: every stored block now matches enc.gen. -1: one block could not
   be rewritten (a Huffman string, an insert, or a size update). Every
   memo is dropped. None of the rewritten bytes are sent. */
static int patch_memos(HostH2 *c) {
  int i;
  for (i = 0; i < c->rs_cap; i++) {
    H2Rs *s = &c->rs[i];
    uint8_t tmp[512];
    size_t n = 0;
    if (!s->ok) continue;
    if (s->blk_len > sizeof tmp || bump_dyn_indexes(s->blk, s->blk_len, tmp, sizeof tmp, &n) < 0) {
      rs_invalidate(c);
      return -1;
    }
    s->blk_len = 0;
    if (grow(&s->blk, &s->blk_len, &s->blk_cap, tmp, n) < 0) {
      rs_invalidate(c);
      return -1;
    }
  }
  for (i = 0; i < c->rs_cap; i++) {
    if (!c->rs[i].ok) continue;
    c->rs[i].gen = c->enc.gen;
    c->rs[i].raw = 1;
  }
  return 0;
}

static void remember_date_rep(HostH2 *c, const char *date, time_t date_sec, const uint8_t *rep,
                              size_t n) {
  if (n == 0 || n > sizeof c->date_rep) return;
  memcpy(c->date_rep, rep, n);
  c->date_rep_len = n;
  memcpy(c->date_cur, date, 29);
  c->date_sec = date_sec;
  c->date_sec_ok = 1;
  c->date_gen = c->enc.gen;
}

static void remember_new_date(HostH2 *c, const char *date, time_t date_sec) {
  c->date_rep[0] = (uint8_t)(0x80 | 62);
  c->date_rep_len = 1;
  memcpy(c->date_cur, date, 29);
  c->date_sec = date_sec;
  c->date_sec_ok = 1;
  c->date_gen = c->enc.gen;
}

static void rs_store(HostH2 *c, int status, int send_len, size_t clen, const char *len_txt,
                     const char *extra, size_t extra_len, const uint8_t *blk, size_t n) {
  int i, reuse = -1, empty = -1, ix;
  size_t ln = strlen(len_txt);
  unsigned mask, h;
  H2Rs *s;
  if (!extra) extra_len = 0;
  if (ln >= 32) return;
  /* Checked once, on a small block. The no-roll hit copies blk and
     does not scan, so a Huffman literal must never be stored. */
  if (!memo_rewritable(blk, n)) return;
  if (c->rs_cap == 0 && rs_grow(c) < 0) return;
  for (;;) {
    reuse = -1;
    empty = -1;
    mask = (unsigned)(c->rs_cap - 1);
    h = rs_hash_fast(status, send_len, clen, extra, extra_len) & mask;
    for (i = 0; i < c->rs_cap; i++) {
      ix = (int)((h + (unsigned)i) & mask);
      s = &c->rs[ix];
      if (!s->ok) {
        if (empty < 0) empty = ix;
        continue;
      }
      if (rs_shape_fast(s, status, send_len, clen, extra, extra_len)) {
        reuse = ix;
        break;
      }
    }
    if (reuse >= 0 || empty >= 0 || c->rs_cap >= H2_RS_SLOTS) break;
    if (rs_grow(c) < 0) return;
  }
  if (reuse >= 0) ix = reuse;
  else if (empty >= 0) ix = empty;
  else {
    ix = c->rs_clock & (c->rs_cap - 1);
    c->rs_clock = (c->rs_clock + 1) & (c->rs_cap - 1);
  }
  s = &c->rs[ix];
  s->ok = 0;
  s->raw = 0;
  s->extra_len = 0;
  s->blk_len = 0;
  if (grow((uint8_t **)&s->extra, &s->extra_len, &s->extra_cap, extra, extra_len) < 0) return;
  if (grow(&s->blk, &s->blk_len, &s->blk_cap, blk, n) < 0) return;
  memcpy(s->len, len_txt, ln + 1);
  s->status = status;
  s->send_len = send_len;
  s->clen = clen;
  s->gen = c->enc.gen;
  s->raw = 1;
  s->ok = 1;
  c->rs_last = ix;
}

/* Encodes the queued response into resp_block, in the same call that
   writes it. HPACK is stateful: the peer applies blocks in the order
   they arrive, so the encoder's table inserts, size updates and memo
   hits must be made in that same order. A stream that is reset or
   faults before this point never touches the table. */
static int encode_response(HostH2 *c, H2Stream *s) {
  struct H2OutField fs[48];
  int nf = 0;
  int insert[48];
  uint8_t final[8192];
  size_t fu = 0;
  h2sem_Hs hs = h2sem_hsInit();
  char status_txt[8];
  char len_txt[32];
  time_t date_sec = 0;
  const char *date = conn_date(c, &date_sec);
  int len_n = 0;
  int status = s->resp_status;
  int send_len = s->resp_send_len;
  size_t clen = s->resp_clen;
  size_t extra_len = s->resp_extra_len;
  const char *extra = extra_len ? (const char *)s->resp_extra : NULL;
  size_t i = 0;
  int failed = 0;
  int k;
  int date_k = -1;
  int date_ins = 0;
  int nondate = 0;
  int fast = 0;
  int adds = 0;
  size_t block_n = 0;
  size_t prefix = 0;
  size_t date_at = 0;
  uint64_t count_before = 0;
  fmt_status(status_txt, status);
  if (send_len) len_n = fmt_u64(len_txt, clen);
  /* A pending size update is not part of the memo: the memo is the
     field encoding on the current table. enc.gen already changed
     when the cap changed, so this is a miss when an update is due. */
  memset(insert, 0, sizeof insert);
  {
    H2Rs *hit = NULL;
    int fresh = 1;
    if (!c->enc_sync) hit = rs_hit_fast(c, status, send_len, clen, extra, extra_len);
    /* Choice: rs_store keeps a block only when memo_rewritable
       accepts it, and sets raw. The no-roll hit below trusts raw
       and does not scan. A block planted after the store can still
       hold a Huffman literal, so the date-roll path dry-runs
       bump_dyn_indexes before the copy. That path runs about once
       a second. A block it cannot patch is never copied: every memo
       is dropped and this response is encoded fresh. */
    if (hit && hit->raw && c->date_rep_len && c->date_gen == c->enc.gen &&
        ((c->date_sec_ok && c->date_sec == date_sec) || memcmp(c->date_cur, date, 29) == 0) &&
        hit->blk_len + c->date_rep_len <= sizeof final) {
#ifdef MURO_H2_TEST_HOOKS
      h2_rs_hits++;
#endif
      memcpy(final, hit->blk, hit->blk_len);
      memcpy(final + hit->blk_len, c->date_rep, c->date_rep_len);
      fu = hit->blk_len + c->date_rep_len;
      fast = 1;
      fresh = 0;
    } else if (hit && hit->blk_len <= sizeof final && memo_rewritable(hit->blk, hit->blk_len)) {
      /* The stored fields still match the table. Only the date
         changed, so append it and keep the other shapes. */
      int er;
      size_t base = hit->blk_len;
      memcpy(final, hit->blk, hit->blk_len);
      fu = base;
      er = enc_field(c, final, sizeof final, &fu, (const uint8_t *)"date", 4, (const uint8_t *)date, 29,
                     1, 0, 0);
      if (er < 0) failed = 1;
      else if (er == 1) date_ins = 1;
      else remember_date_rep(c, date, date_sec, final + base, fu - base);
      fresh = 0;
    } else if (hit && hit->blk_len <= sizeof final) {
      rs_invalidate(c);
    }
    if (fresh) {
    fs[nf].np = (const uint8_t *)":status";
    fs[nf].nl = 7;
    fs[nf].vp = (const uint8_t *)status_txt;
    fs[nf].vl = 3;
    fs[nf].add = 0;
    nf++;
    while (extra && i < extra_len && !failed) {
      size_t eol = i, colon = 0, ns, ne, vs, ve, nl;
      int saw = 0;
      while (eol + 1 < extra_len && !(extra[eol] == '\r' && extra[eol + 1] == '\n')) eol++;
      for (colon = i; colon < eol; colon++) {
        if (extra[colon] == ':') {
          saw = 1;
          break;
        }
      }
      if (saw) {
        ns = i;
        ne = colon;
        vs = colon + 1;
        while (vs < eol && (extra[vs] == ' ' || extra[vs] == '\t')) vs++;
        ve = eol;
        nl = ne - ns;
        if (nl > 0 && nl < sizeof fs[0].name && nf < 48) {
          for (k = 0; k < (int)nl; k++) {
            uint8_t ch = (uint8_t)extra[ns + (size_t)k];
            if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch - 'A' + 'a');
            fs[nf].name[k] = ch;
          }
          if (!skip_extra(fs[nf].name, nl) && !has_crlf((const uint8_t *)extra + vs, ve - vs)) {
            fs[nf].np = NULL;
            fs[nf].nl = nl;
            fs[nf].vp = (const uint8_t *)extra + vs;
            fs[nf].vl = ve - vs;
            fs[nf].add = index_response_name(fs[nf].name, nl);
            nf++;
          }
        }
      }
      if (eol + 1 >= extra_len) break;
      i = eol + 2;
    }
    if (send_len && len_n > 0 && nf < 48) {
      fs[nf].np = (const uint8_t *)"content-length";
      fs[nf].nl = 14;
      fs[nf].vp = (const uint8_t *)len_txt;
      fs[nf].vl = (size_t)len_n;
      fs[nf].add = 1;
      nf++;
    }
    if (nf < 48) {
      date_k = nf;
      fs[nf].np = (const uint8_t *)"date";
      fs[nf].nl = 4;
      fs[nf].vp = (const uint8_t *)date;
      fs[nf].vl = 29;
      /* Indexed: the value changes once a second, so every later
         response in that second sends one indexed reference for it,
         typically one octet. */
      fs[nf].add = 1;
      nf++;
    } else {
      failed = 1;
    }
    if (!failed) {
      for (k = 0; k < nf; k++) {
        hs = h2sem_fieldStep(h2sem_muro__tag_Mode_mResponse, hs, S(out_name(&fs[k]), fs[k].nl),
                             S(fs[k].vp, fs[k].vl));
      }
      hs = h2sem_blockEnd(h2sem_muro__tag_Mode_mResponse, hs);
      if (h2sem_hsFault(hs)) failed = 1;
    }
    if (!failed) {
      if (enc_write_updates(c, final, sizeof final, &fu) < 0) failed = 1;
      else prefix = fu;
    }
    if (!failed) {
      int shift = 0;
      for (k = 0; k < nf; k++) {
        int er;
        int pix;
        if (k == date_k) date_at = fu;
        pix = pending_ix(fs, insert, k, out_name(&fs[k]), fs[k].nl, fs[k].vp, fs[k].vl);
        if (pix) {
          if (enc_rep(final, sizeof final, &fu, 0, (uint64_t)pix) < 0) {
            failed = 1;
            break;
          }
          insert[k] = 0;
          continue;
        }
        er = enc_field(c, final, sizeof final, &fu, out_name(&fs[k]), fs[k].nl, fs[k].vp, fs[k].vl,
                       fs[k].add, shift, pending_dropped(&c->enc, fs, insert, k));
        if (er < 0) {
          failed = 1;
          break;
        }
        insert[k] = er == 1;
        if (er == 1) shift++;
      }
    }
    }
  }
  if (!fast && !failed && date_k >= 0) {
    for (k = 0; k < nf; k++) {
      if (k == date_k) date_ins = insert[k];
      else if (insert[k]) nondate = 1;
    }
    if (!nondate && date_at >= prefix)
      rs_store(c, status, send_len, clen, send_len ? len_txt : "", extra, extra_len,
               final + prefix, date_at - prefix);
    if (!date_ins && !nondate && fu > date_at && fu - date_at <= sizeof c->date_rep)
      remember_date_rep(c, date, date_sec, final + date_at, fu - date_at);
  }
  if (failed) {
    fu = 0;
    nf = 0;
    if (enc_write_updates(c, final, sizeof final, &fu) < 0 ||
        enc_field(c, final, sizeof final, &fu, (const uint8_t *)":status", 7, (const uint8_t *)"500", 3,
                  0, 0, 0) < 0) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return -1;
    }
    s->resp_no_body = 1;
    s->resp_body_len = 0;
    /* The 500 ends the stream. A trailer block after it would be a
       second HEADERS on a closed stream. */
    s->resp_trail = 0;
    s->resp_trail_len = 0;
  }
  /* The stream has not sent its block, so resp_block is free. */
  if (grow(&s->resp_block, &block_n, &s->resp_block_cap, final, fu) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  enc_ack_updates(c);
  count_before = c->enc.count;
  if (!failed) {
    for (k = 0; k < nf; k++) {
      if (insert[k] && dyn_add(&c->enc, out_name(&fs[k]), fs[k].nl, fs[k].vp, fs[k].vl) < 0) {
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
        return -1;
      }
      if (insert[k]) adds++;
    }
    if (date_ins && date_k < 0 &&
        dyn_add(&c->enc, (const uint8_t *)"date", 4, (const uint8_t *)date, 29) < 0) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return -1;
    }
    if (date_ins && date_k < 0) adds++;
  }
  /* A lone date insert is the new front entry. Other shapes stay
     usable once their dynamic indexes move up by one. An eviction
     would drop an entry those shapes still name, so drop the memos. */
  if (!failed && date_ins && !nondate && c->enc.count == count_before + (uint64_t)adds) {
    if (patch_memos(c) == 0) remember_new_date(c, date, date_sec);
    else rs_invalidate(c);
  }
  s->resp_block_len = block_n;
  s->resp_block_off = 0;
  s->resp_enc = 1;
  return 0;
}

static int queue_response(HostH2 *c, H2Stream *s, int status, int no_body, int send_len, size_t clen,
                          const uint8_t *body, size_t body_len, const char *extra, size_t extra_len,
                          int stream_body, const char *trailers, size_t trailers_len) {
  size_t body_n = 0;
  size_t extra_n = 0;
  size_t raw_n = 0;
  if (!s || s->responded || s->rst_sent || c->goaway) return 0;
  if (status < 100 || status > 999) status = 500;
  /* The handler's header lines are only valid for this call. */
  if (extra && extra_len && grow(&s->resp_extra, &extra_n, &s->resp_extra_cap, extra, extra_len) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  if (trailers && trailers_len &&
      grow(&s->resp_trail_raw, &raw_n, &s->resp_trail_raw_cap, trailers, trailers_len) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  if (!no_body && body_len && body) {
    /* maybe_respond copies the body straight into this buffer so the
       arena can be reset. A second copy would double the bytes. */
    if (body == s->resp_body) body_n = body_len;
    else if (grow(&s->resp_body, &body_n, &s->resp_body_cap, body, body_len) < 0) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return -1;
    }
  } else if (!no_body && stream_body) {
    /* Bytes arrive later from the stream pull, one window at a time. */
    body_n = 0;
  } else {
    no_body = 1;
  }
  s->resp_status = status;
  s->resp_send_len = send_len;
  s->resp_clen = clen;
  s->resp_extra_len = extra_n;
  s->resp_enc = 0;
  s->resp_block_len = 0;
  s->resp_block_off = 0;
  s->resp_hdr_sent = 0;
  s->resp_no_body = no_body;
  s->resp_body_len = body_n;
  s->resp_body_off = 0;
  s->resp_trail = raw_n ? 1 : 0;
  s->resp_trail_len = raw_n;
  s->resp_ready = 1;
  s->responded = 1;
  return 0;
}

static size_t out_live(const HostH2 *c) { return c->out_len - c->out_off; }

/* Slide the live tail to the start when an append would pass the
   allocation. A flush does not call this: it advances out_off. */
static void out_compact(HostH2 *c) {
  size_t live;
  if (!c->out_off) return;
  live = c->out_len - c->out_off;
  if (live) memmove(c->outb, c->outb + c->out_off, live);
  c->out_len = live;
  c->out_off = 0;
}

/* Room for n more output bytes. A dead prefix is compacted first when
   the physical tail has no room. out_len then stays put, so the
   caller can fill the tail itself. */
static int out_reserve(HostH2 *c, size_t n) {
  size_t fake;
  size_t cap;
  uint8_t *b;
  if (c->out_off && (n > (size_t)-1 - c->out_len || c->out_cap < c->out_len + n)) out_compact(c);
  if (n > (size_t)-1 - c->out_len) return -1;
  if (c->out_cap >= c->out_len + n) return 0;
  fake = c->out_len;
  cap = c->out_cap;
  b = c->outb;
  if (grow(&b, &fake, &cap, NULL, n) < 0) return -1;
  c->outb = b;
  c->out_cap = cap;
  return 0;
}

/* Empty DATA with END_STREAM. The pull is already finished. */
static int end_pull_frame(HostH2 *c, H2Stream *s) {
  h2sem_Acct a;
  drop_src(s);
  a = h2sem_dataSend(c->send_conn, s->send_win, c->peer_max_frame, 0);
  if (h2sem_acctClass(a) != h2sem_clsOkW() || apply_event(s, h2_muro__tag_Event_evSendDataEnd) != 0) {
    s->resp_ready = 0;
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  if (put_frame(c, 0, (uint64_t)h2_muro__tag_FrameType_ftData, h2_flagEndStream(), s->id, NULL) < 0) {
    s->resp_ready = 0;
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  s->resp_ready = 0;
  return 1;
}

/* One DATA frame from the stream pull. The size is h2sem_sendable,
   also capped by the unwritten output budget. A known length that
   ends short, or a pull that returns -1, resets the stream. An
   unknown length ends when pull returns 0. */
static int send_pull(HostH2 *c, H2Stream *s) {
  uint64_t room;
  size_t space;
  int r;
  int last;
  int evr;
  h2sem_Acct a;
  h2_Event ev;
  uint64_t flags;
  if (!s->pull_live || !s->pull) {
    drop_src(s);
    if (!s->resp_trail) s->resp_ready = 0;
    return 0;
  }
  if (s->pull_known && s->pull_left == 0) {
    if (s->resp_trail) {
      drop_src(s);
      return 0;
    }
    return end_pull_frame(c, s);
  }
  room = h2sem_sendable(c->send_conn, s->send_win, c->peer_max_frame);
  if (room == 0 || out_live(c) + 9 >= H2_OUT_PAUSE) return 0;
  space = H2_OUT_PAUSE - out_live(c) - 9;
  if (room > space) room = space;
  if (s->pull_known && s->pull_left < room) room = s->pull_left;
  if (room > (uint64_t)INT_MAX) room = (uint64_t)INT_MAX;
  if (room == 0) return 0;
  if (out_reserve(c, 9 + (size_t)room) < 0) {
    drop_src(s);
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  r = s->pull(c->outb + c->out_len + 9, (size_t)room, s->pull_user);
  if (r < 0 || (uint64_t)r > room) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  if (r == 0) {
    if (s->pull_known && s->pull_left != 0) {
      stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return 0;
    }
    if (s->resp_trail) {
      drop_src(s);
      return 0;
    }
    return end_pull_frame(c, s);
  }
  last = s->pull_known && (uint64_t)r == s->pull_left;
  /* Trailers still have to follow, so this DATA does not end the stream. */
  if (s->resp_trail) last = 0;
  a = h2sem_dataSend(c->send_conn, s->send_win, c->peer_max_frame, (uint64_t)r);
  if (h2sem_acctClass(a) != h2sem_clsOkW()) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  ev = last ? h2_muro__tag_Event_evSendDataEnd : h2_muro__tag_Event_evSendData;
  evr = apply_event(s, ev);
  if (evr != 0) {
    if (evr < 0) {
      drop_src(s);
      s->resp_ready = 0;
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    } else
      stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  c->send_conn = h2sem_acctConn(a);
  s->send_win = h2sem_acctStream(a);
  if (s->pull_known) s->pull_left -= (uint64_t)r;
  flags = last ? h2_flagEndStream() : 0;
  write_hdr(c->outb + c->out_len, (uint64_t)r, (uint64_t)h2_muro__tag_FrameType_ftData, flags, s->id);
  c->out_len += 9 + (size_t)r;
  if (s->pull_known && s->pull_left == 0) {
    drop_src(s);
    if (!s->resp_trail) s->resp_ready = 0;
  }
  return 1;
}

/* Trailer HEADERS with END_STREAM. Encoded here, after the response
   header block has already updated the dynamic table, and not indexed:
   a memo of the response headers stays valid. A block h2sem rejects
   resets the stream and does not ack a table-size update. */
static int send_trailers(HostH2 *c, H2Stream *s) {
  uint8_t final[16384];
  size_t fu = 0;
  struct H2OutField fs[32];
  int nf = 0;
  h2sem_Hs hs;
  const char *extra;
  size_t extra_len;
  size_t i = 0;
  int k;
  if (!s->resp_trail || !s->resp_trail_len || !s->resp_trail_raw) {
    s->resp_trail = 0;
    s->resp_ready = 0;
    return 0;
  }
  if (h2_faultSid(s->st, h2_muro__tag_Event_evSendHeadersEnd, h2_muro__tag_Role_roleServer, s->id) !=
      h2_muro__tag_Fault_fNone) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  extra = (const char *)s->resp_trail_raw;
  extra_len = s->resp_trail_len;
  while (i < extra_len) {
    size_t eol = i, colon = 0, ns, ne, vs, ve, nl;
    int saw = 0;
    while (eol + 1 < extra_len && !(extra[eol] == '\r' && extra[eol + 1] == '\n')) eol++;
    for (colon = i; colon < eol; colon++) {
      if (extra[colon] == ':') {
        saw = 1;
        break;
      }
    }
    if (saw) {
      ns = i;
      ne = colon;
      vs = colon + 1;
      while (vs < eol && (extra[vs] == ' ' || extra[vs] == '\t')) vs++;
      ve = eol;
      nl = ne - ns;
      if (nl == 0 || nl >= sizeof fs[0].name || nf >= 32 || has_crlf((const uint8_t *)extra + vs, ve - vs)) {
        stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
        return 0;
      }
      for (k = 0; k < (int)nl; k++) {
        uint8_t ch = (uint8_t)extra[ns + (size_t)k];
        if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch - 'A' + 'a');
        fs[nf].name[k] = ch;
      }
      if (!skip_extra(fs[nf].name, nl)) {
        fs[nf].np = NULL;
        fs[nf].nl = nl;
        fs[nf].vp = (const uint8_t *)extra + vs;
        fs[nf].vl = ve - vs;
        fs[nf].add = 0;
        nf++;
      }
    }
    if (eol + 1 >= extra_len) break;
    i = eol + 2;
  }
  hs = h2sem_hsInit();
  for (k = 0; k < nf; k++) {
    hs = h2sem_fieldStep(h2sem_muro__tag_Mode_mTrailer, hs, S(out_name(&fs[k]), fs[k].nl),
                         S(fs[k].vp, fs[k].vl));
  }
  hs = h2sem_blockEnd(h2sem_muro__tag_Mode_mTrailer, hs);
  if (h2sem_hsFault(hs)) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  if (enc_write_updates(c, final, sizeof final, &fu) < 0) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  for (k = 0; k < nf; k++) {
    if (enc_field(c, final, sizeof final, &fu, out_name(&fs[k]), fs[k].nl, fs[k].vp, fs[k].vl, 0, 0, 0) <
        0) {
      stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return 0;
    }
  }
  enc_ack_updates(c);
  if (apply_event(s, h2_muro__tag_Event_evSendHeadersEnd) != 0) {
    s->resp_ready = 0;
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return 0;
  }
  if (fu == 0) {
    if (put_frame(c, 0, (uint64_t)h2_muro__tag_FrameType_ftHeaders,
                  h2_flagEndStream() | h2_flagEndHeaders(), s->id, NULL) < 0) {
      s->resp_ready = 0;
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return 0;
    }
  } else {
    size_t off = 0;
    int first = 1;
    while (off < fu) {
      size_t n = fu - off;
      uint64_t flags = 0;
      uint64_t ty;
      if ((uint64_t)n > c->peer_max_frame) n = (size_t)c->peer_max_frame;
      if (n == 0) {
        stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_internalError);
        return 0;
      }
      if (off + n == fu) flags |= h2_flagEndHeaders();
      if (first) flags |= h2_flagEndStream();
      ty = first ? (uint64_t)h2_muro__tag_FrameType_ftHeaders
                 : (uint64_t)h2_muro__tag_FrameType_ftContinuation;
      if (put_frame(c, n, ty, flags, s->id, final + off) < 0) {
        s->resp_ready = 0;
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
        return 0;
      }
      off += n;
      first = 0;
    }
  }
  s->resp_trail = 0;
  s->resp_trail_len = 0;
  s->resp_ready = 0;
  return 1;
}

static int send_one(HostH2 *c, H2Stream *s) {
  if (!s->used || !s->resp_ready || s->rst_sent || c->goaway) return 0;
  if (!s->resp_hdr_sent || s->resp_block_off < s->resp_block_len) {
    /* The whole field block goes out at once: HEADERS, then any
       CONTINUATION frames, with no other frame between them (RFC 9113
       4.3). END_STREAM is set on HEADERS only; CONTINUATION defines
       END_HEADERS alone (6.10). */
    int es;
    h2_Event ev;
    if (!s->resp_enc) {
      /* Encode only a block that will be written: the check covers
         both events, since a failed encoding falls back to a bodiless
         500 that ends the stream. */
      if (h2_faultSid(s->st, h2_muro__tag_Event_evSendHeaders, h2_muro__tag_Role_roleServer, s->id) != h2_muro__tag_Fault_fNone ||
          h2_faultSid(s->st, h2_muro__tag_Event_evSendHeadersEnd, h2_muro__tag_Role_roleServer, s->id) != h2_muro__tag_Fault_fNone) {
        drop_src(s);
        s->resp_ready = 0;
        return 0;
      }
      if (encode_response(c, s) < 0) {
        drop_src(s);
        s->resp_ready = 0;
        return 0;
      }
      if (s->resp_no_body) drop_src(s);
    }
    /* Trailers need a later HEADERS with END_STREAM, so this block
       does not end the stream even when the body is empty. */
    es = s->resp_no_body && !s->resp_trail;
    ev = es ? h2_muro__tag_Event_evSendHeadersEnd : h2_muro__tag_Event_evSendHeaders;
    if (apply_event(s, ev) != 0) {
      /* Checked above; the block is already in the table. */
      drop_src(s);
      s->resp_ready = 0;
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return 0;
    }
    do {
      size_t n = s->resp_block_len - s->resp_block_off;
      int first = !s->resp_hdr_sent;
      uint64_t flags = 0;
      uint64_t ty;
      if (n > c->peer_max_frame) n = (size_t)c->peer_max_frame;
      if (s->resp_block_off + n == s->resp_block_len) flags |= h2_flagEndHeaders();
      if (first && es) flags |= h2_flagEndStream();
      ty = first ? (uint64_t)h2_muro__tag_FrameType_ftHeaders
                 : (uint64_t)h2_muro__tag_FrameType_ftContinuation;
      if (put_frame(c, n, ty, flags, s->id, s->resp_block + s->resp_block_off) < 0) {
        drop_src(s);
        s->resp_ready = 0;
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
        return 0;
      }
      s->resp_block_off += n;
      s->resp_hdr_sent = 1;
    } while (s->resp_block_off < s->resp_block_len);
    if (es) s->resp_ready = 0;
    return 1;
  }
  if (s->pull_live) {
    int wrote = send_pull(c, s);
    if (wrote || s->pull_live) return wrote;
  }
  if (s->resp_body && s->resp_body_off < s->resp_body_len) {
    uint64_t room = h2sem_sendable(c->send_conn, s->send_win, c->peer_max_frame);
    size_t left = s->resp_body_len - s->resp_body_off;
    h2sem_Acct a;
    int last;
    h2_Event ev;
    uint64_t flags;
    if (room == 0 || left == 0) return 0;
    if ((uint64_t)left < room) room = (uint64_t)left;
    a = h2sem_dataSend(c->send_conn, s->send_win, c->peer_max_frame, room);
    if (h2sem_acctClass(a) != h2sem_clsOkW()) return 0;
    last = s->resp_body_off + (size_t)room == s->resp_body_len;
    if (s->resp_trail) last = 0;
    ev = last ? h2_muro__tag_Event_evSendDataEnd : h2_muro__tag_Event_evSendData;
    if (apply_event(s, ev) != 0) return 0;
    c->send_conn = h2sem_acctConn(a);
    s->send_win = h2sem_acctStream(a);
    flags = last ? h2_flagEndStream() : 0;
    if (put_frame(c, room, (uint64_t)h2_muro__tag_FrameType_ftData, flags, s->id,
                  s->resp_body + s->resp_body_off) < 0) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return 0;
    }
    s->resp_body_off += (size_t)room;
    if (s->resp_body_off == s->resp_body_len && s->resp_trail) return send_trailers(c, s);
    if (last) s->resp_ready = 0;
    return 1;
  }
  if (s->resp_trail) return send_trailers(c, s);
  s->resp_ready = 0;
  return 0;
}

/* Drop a closed stream once its response is fully queued and no header
   block is open. last_sid stays, so the id remains closed (RFC 9113
   5.1.1) and a later HEADERS on it is a connection error. An open
   CONTINUATION (expect != 0) keeps every slot: the block may still
   arrive and must update the HPACK table. */
static void release_done(HostH2 *c) {
  int w;
  if (c->expect) return;
  for (w = 0; w < H2_SLOT_WORDS; w++) {
    uint64_t m = c->busy[w];
    while (m) {
      H2Stream *s = c->streams[w * 64 + __builtin_ctzll(m)];
      m &= m - 1;
      if (s->st != h2_muro__tag_StreamState_ssClosed) continue;
      if (s->resp_ready || s->block_drop || s->hdr_open) continue;
      slot_release(c, s);
    }
  }
}

/* One frame per used stream per pass, in slot order. A dead prefix
   means a flush has not finished this buffer. Body frames wait so
   the allocation does not grow by one record per partial write. */
static void pump(HostH2 *c) {
  int guard = 0;
  int progress = 1;
  if (c->out_off || c->nbusy == 0) return;
  while (progress && !c->goaway && out_live(c) < H2_OUT_PAUSE && guard++ < 100000) {
    int w;
    int stop = 0;
    progress = 0;
    for (w = 0; w < H2_SLOT_WORDS && !stop; w++) {
      uint64_t m = c->busy[w];
      while (m) {
        int i = w * 64 + __builtin_ctzll(m);
        m &= m - 1;
        if (out_live(c) >= H2_OUT_PAUSE || c->goaway) {
          stop = 1;
          break;
        }
        if (send_one(c, c->streams[i])) progress = 1;
      }
    }
  }
  if (!c->goaway) release_done(c);
}

static int on_settings(HostH2 *c, const uint8_t *p, uint64_t len, uint64_t flags) {
  muro__slice sl = S(p, (size_t)len);
  uint64_t err = h2_settingsCode(h2_muro__tag_Role_roleServer, sl);
  size_t i;
  if (err) {
    goaway(c, err);
    return -1;
  }
  if (flags & h2_flagAck()) return note_control_frame(c);
  if (check_bound_verdict(c, h2_checkSettingsParamsDefault(len)) < 0) return -1;
  c->win_settings += 1;
  if (check_bound_verdict(c, h2_checkSettingsFramesDefault(c->win_settings)) < 0) return -1;
  if (note_control_frame(c) < 0) return -1;
  for (i = 0; i + 6 <= (size_t)len; i += 6) {
    uint64_t id = (h2_oct(sl, i) << 8) | h2_oct(sl, i + 1);
    uint64_t val = h2_be32(h2_oct(sl, i + 2), h2_oct(sl, i + 3), h2_oct(sl, i + 4), h2_oct(sl, i + 5));
    if (id == h2_setHeaderTable()) {
      uint64_t cap = hpack_encoderTableCap(val);
      /* Evict now so the next block does not emit indexes the
         decoder will drop when it sees the size update. The update
         itself is written at the start of that block. */
      if (cap != c->enc.cap) {
        if (!c->enc_sync)
          c->enc_min = c->enc.cap < cap ? c->enc.cap : cap;
        else if (cap < c->enc_min)
          c->enc_min = cap;
        dyn_set_cap(&c->enc, cap);
        c->enc_sync = 1;
      }
    } else if (id == h2_setInitialWindow()) {
      int si;
      for (si = 0; si < c->nslots; si++) {
        H2Stream *s = c->streams[si];
        h2sem_Win w;
        if (!s->used) continue;
        w = h2sem_initialUpdate(c->peer_init_window, val, s->send_win);
        if (h2sem_winClass(w) == h2sem_clsConnW()) {
          goaway(c, h2sem_winCode(w));
          return -1;
        }
        if (h2sem_winClass(w) == h2sem_clsOkW()) s->send_win = h2sem_winValue(w);
      }
      c->peer_init_window = val;
    } else if (id == h2_setMaxFrame()) {
      if (h2_maxFrameOk(val)) c->peer_max_frame = val;
    }
  }
  if (put_frame(c, 0, (uint64_t)h2_muro__tag_FrameType_ftSettings, h2_flagAck(), 0, NULL) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  return 0;
}

static int append_body(HostH2 *c, H2Stream *s, const uint8_t *p, size_t n) {
  if (!n || s->discard || s->rst_sent || s->responded) return 0;
#ifdef MURO_H2_TEST_HOOKS
  if (fail_nth(&h2_fail_body)) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
#endif
  if (grow(&s->req_body, &s->req_len, &s->req_cap, p, n) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  return 0;
}

/* Reject an oversized request body with 413, drop any held body bytes,
   emit the 413 response now, and if the client half is still open send
   RST_STREAM(NO_ERROR) (RFC 9113 §8.1) so the stream closes and its
   slot is freed immediately. */
static int reject_too_large(HostH2 *c, H2Stream *s) {
  s->discard = 1;
  release_req_body(c, s);
  if (c->goaway) return -1;
  if (queue_response(c, s, 413, 1, 1, 0, NULL, 0, NULL, 0, 0, NULL, 0) < 0 && !c->goaway) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  if (c->goaway) return -1;
  (void)send_one(c, s);
  if (c->goaway) return -1;
  if (s->st != h2_muro__tag_StreamState_ssClosed) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_noError);
  }
  return c->goaway ? -1 : 0;
}

static int on_data(HostH2 *c, H2Stream *s, uint64_t sid, uint64_t flags, const uint8_t *p,
                   uint64_t flen, int drop) {
  size_t pad = 0, skip = 0, data_n;
  const uint8_t *data;
  int64_t sw;
  uint64_t held;
  int es = (flags & h2_flagEndStream()) ? 1 : 0;
  int alive;
  int len_over = 0;
  h2sem_BodyAdmit admit = h2sem_muro__tag_BodyAdmit_baOk;
  int keep;
  h2sem_Body b = h2sem_bodyStart();
  h2sem_RecvAct ra;
  uint64_t cls;
  if (flags & h2_flagPadded()) {
    pad = p[0];
    skip = 1;
  }
  if (skip + pad > (size_t)flen) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_protocolError);
    return -1;
  }
  data = p + skip;
  data_n = (size_t)flen - skip - pad;
  if (data_n == 0 && !es) {
    c->consec_empty += 1;
    if (check_bound_verdict(c, h2_checkEmptyFramesDefault(c->consec_empty)) < 0) return -1;
    /* When drop is 1 and the caller will emit RST_STREAM, emit_rst
       already counts this frame toward win_control. Count here when
       no RST_STREAM will be emitted (normal open stream or already reset). */
    if ((!drop || (s && s->rst_out)) && note_control_frame(c) < 0) return -1;
  } else {
    c->consec_empty = 0;
  }
  sw = s ? s->recv_win : (int64_t)c->recv_init_window;
  held = s ? s->recv_held : 0;
  alive = s && !drop && !s->rst_sent && !s->discard && !s->responded;
  if (alive && !s->len_fault) {
    b = h2sem_dataStep(s->has_len, s->length, s->got, (uint64_t)data_n);
    if (h2sem_bodyFault(b)) len_over = 1;
  }
  if (alive && !len_over) {
    admit = h2sem_bodyDataAdmit(held, c->recv_held_total, (uint64_t)data_n, c->max_body);
  }
  keep = alive && !len_over && admit == h2sem_muro__tag_BodyAdmit_baOk;
  ra = h2sem_recvData(c->recv_conn, sw, held, flen, (uint64_t)data_n, (uint64_t)keep, (uint64_t)es);
  cls = h2sem_ractClass(ra);
  if (cls == h2sem_clsConnW()) {
    goaway(c, h2sem_ractCode(ra));
    return -1;
  }
  if (cls == h2sem_clsStreamW()) {
    c->recv_conn = h2sem_ractConn(ra);
    if (emit_wu(c, 0, h2sem_ractConnWu(ra)) < 0) return -1;
    if (s) stream_rst(c, s, h2sem_ractCode(ra));
    else emit_rst(c, sid, h2sem_ractCode(ra));
    return 0;
  }
  c->recv_conn = h2sem_ractConn(ra);
  if (s) {
    uint64_t new_held = h2sem_ractHeld(ra);
    s->recv_win = h2sem_ractStream(ra);
    if (new_held >= s->recv_held) c->recv_held_total += new_held - s->recv_held;
    else c->recv_held_total -= s->recv_held - new_held;
    s->recv_held = new_held;
  }
  if (emit_wu(c, 0, h2sem_ractConnWu(ra)) < 0) return -1;
  if (s && emit_wu(c, sid, h2sem_ractStreamWu(ra)) < 0) return -1;
  if (!alive) return 0;
  if (len_over) {
    s->got = h2sem_bodyGot(b);
    s->len_fault = 1;
    stream_rst(c, s, h2sem_faultCode(h2sem_bodyFault(b)));
    return 0;
  }
  if (!s->len_fault) s->got = h2sem_bodyGot(b);
  if (admit == h2sem_muro__tag_BodyAdmit_baTooLarge) {
    return reject_too_large(c, s);
  }
  if (admit == h2sem_muro__tag_BodyAdmit_baConnFull) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_refusedStream);
    return c->goaway ? -1 : 0;
  }
  if (append_body(c, s, data, data_n) < 0) return -1;
  if (es) s->end_recv = 1;
  if (s->end_recv && s->headers_done && !s->rst_sent && !s->discard && !s->responded) {
    uint64_t fin = h2sem_finishStream(s->has_len, s->length, s->got);
    if (h2sem_faultCode(fin)) {
      stream_rst(c, s, h2sem_faultCode(fin));
      return 0;
    }
    maybe_respond(c, s);
    if (c->goaway) return -1;
  }
  return 0;
}

/* headers_frame is 1 for HEADERS (padding and priority are real) and 0
   for CONTINUATION. RFC 9113 §6.10 defines only END_HEADERS there; the
   whole payload is the fragment, and END_STREAM is not read. */
static int take_hdr_frag(HostH2 *c, H2Stream *s, uint64_t flags, const uint8_t *p, uint64_t len,
                         int headers_frame) {
  size_t off = 0, n = 0;
  const uint8_t *frag;
  size_t fn;
  int rc;
  if (!s) return 0;
  if (headers_frame) {
    if (frag_range(flags, p, len, &off, &n) < 0) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_protocolError);
      return -1;
    }
    c->hdr_conts = 0;
    frag = p + off;
    fn = n;
    s->hdr_es = (flags & h2_flagEndStream()) ? 1 : 0;
  } else {
    c->hdr_conts += 1;
    if (check_bound_verdict(c, h2_checkContinuationsDefault(c->hdr_conts)) < 0) return -1;
    frag = p;
    fn = (size_t)len;
  }
  {
    h2_Verdict bv = h2_checkHeaderBlockDefault((uint64_t)s->hdr_len, (uint64_t)fn);
    if (h2_classOf(bv) == h2_muro__tag_Class_clsConn) {
      goaway(c, (uint64_t)h2_codeOf(bv));
      return -1;
    }
  }
  /* Single-frame HEADERS: decode directly from the frame payload
     without copying into s->hdr. */
  if (headers_frame && (flags & h2_flagEndHeaders()) && !s->hdr_open && s->hdr_len == 0) {
    return finish_block_raw(c, s, frag, fn);
  }
  rc = append_hdr(s, frag, fn);
  if (rc < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  if (flags & h2_flagEndHeaders()) return finish_block(c, s);
  return 0;
}

static int on_headers_ok(HostH2 *c, uint64_t flags, uint64_t sid, const uint8_t *p, uint64_t len) {
  H2Stream *s = find_stream(c, sid);
  uint64_t code = 0;
  int st;
  if (!s) {
    h2_Event ev = (flags & h2_flagEndStream()) ? h2_muro__tag_Event_evRecvHeadersEnd
                                               : h2_muro__tag_Event_evRecvHeaders;
    h2_StreamState ist = h2_impliedState(h2_muro__tag_Role_roleServer, sid, c->last_sid, 0);
    uint64_t active = h2_opensConcurrent(ist, ev) ? (uint64_t)count_active(c) : 0;
    h2_Fault f =
        h2_faultOpen(ist, ev, h2_muro__tag_Role_roleServer, sid, active, (uint64_t)c->max_streams);
    if (f != h2_muro__tag_Fault_fNone) {
      if (h2_faultClass(f) == h2_muro__tag_Class_clsConn) {
        goaway(c, (uint64_t)h2_faultCode(f));
        return -1;
      }
      if (f == h2_muro__tag_Fault_fStreamRefused) {
        if (sid > c->last_sid) c->last_sid = sid;
        emit_rst(c, sid, (uint64_t)h2_faultCode(f));
        if (c->goaway) return -1;
        if (flags & h2_flagEndHeaders()) {
          size_t off = 0, fn = 0;
          h2_Verdict bv;
          if (frag_range(flags, p, len, &off, &fn) < 0) {
            goaway(c, (uint64_t)h2_muro__tag_ErrCode_protocolError);
            return -1;
          }
          bv = h2_checkHeaderBlockDefault(0, (uint64_t)fn);
          if (h2_classOf(bv) == h2_muro__tag_Class_clsConn) {
            goaway(c, (uint64_t)h2_codeOf(bv));
            return -1;
          }
          c->hdr_conts = 0;
          return decode_block(c, NULL, fn ? p + off : (const uint8_t *)"", fn, 0,
                              (flags & h2_flagEndStream()) ? 1 : 0, 0);
        }
        s = alloc_stream(c, sid);
        if (!s) {
          goaway(c, (uint64_t)h2_muro__tag_ErrCode_enhanceYourCalm);
          return -1;
        }
        s->st = h2_muro__tag_StreamState_ssClosed;
        s->rst_sent = 1;
        s->rst_out = 1;
        s->block_drop = 1;
        return take_hdr_frag(c, s, flags, p, len, 1);
      }
      emit_rst(c, sid, (uint64_t)h2_faultCode(f));
      return c->goaway ? -1 : 1;
    }
    s = alloc_stream(c, sid);
    if (!s) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_enhanceYourCalm);
      return -1;
    }
    if (sid > c->last_sid) c->last_sid = sid;
    s->st = h2_next(ist, ev);
    if (c->peer_goaway) {
      stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_refusedStream);
      if (c->goaway) return -1;
      s->block_drop = 1;
    }
    return take_hdr_frag(c, s, flags, p, len, 1);
  }
  st = state_recv(c, (uint64_t)h2_muro__tag_FrameType_ftHeaders, flags, sid, NULL, &code);
  if (st < 0) {
    goaway(c, code);
    return -1;
  }
  if (st > 0) {
    stream_rst(c, s, code);
    if (c->goaway) return -1;
    s->block_drop = 1;
    return take_hdr_frag(c, s, flags, p, len, 1);
  }
  if (s->rst_sent) {
    stream_rst(c, s, (uint64_t)h2_muro__tag_ErrCode_refusedStream);
    if (c->goaway) return -1;
    s->block_drop = 1;
    return take_hdr_frag(c, s, flags, p, len, 1);
  }
  return take_hdr_frag(c, s, flags, p, len, 1);
}

static int on_cont(HostH2 *c, uint64_t flags, uint64_t sid, const uint8_t *p, uint64_t len) {
  H2Stream *s = find_stream(c, sid);
  if (!s) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_protocolError);
    return -1;
  }
  return take_hdr_frag(c, s, flags, p, len, 0);
}

static int handle_frame(HostH2 *c, const uint8_t *f, uint64_t len, uint64_t ty, uint64_t flags,
                        uint64_t sid, h2_Class cls, h2_ErrCode ecode) {
  const uint8_t *p = f + 9;
  uint64_t code = 0;
  H2Stream *s = NULL;
  int st;
  if (cls == h2_muro__tag_Class_clsConn) {
    goaway(c, (uint64_t)ecode);
    return -1;
  }
  if (cls == h2_muro__tag_Class_clsIgnore) {
    c->consec_empty += 1;
    if (check_bound_verdict(c, h2_checkEmptyFramesDefault(c->consec_empty)) < 0) return -1;
    return note_control_frame(c);
  }
  if (cls == h2_muro__tag_Class_clsStream) {
    int headers = ty == (uint64_t)h2_muro__tag_FrameType_ftHeaders;
    st = state_recv(c, ty, flags, sid, &s, &code);
    if (st < 0) {
      goaway(c, code);
      return -1;
    }
    if (headers && !s && sid > c->last_sid) {
      s = alloc_stream(c, sid);
      if (!s) {
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_enhanceYourCalm);
        return -1;
      }
      if (sid > c->last_sid) c->last_sid = sid;
      (void)state_recv(c, ty, flags, sid, NULL, NULL);
    }
    if (s) stream_rst(c, s, (uint64_t)ecode);
    else if (sid) emit_rst(c, sid, (uint64_t)ecode);
    if (c->goaway) return -1;
    /* The field block is still part of the HPACK context. */
    if (headers && s) {
      s->block_drop = 1;
      return take_hdr_frag(c, s, flags, p, len, 1);
    }
    return 0;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftSettings) return on_settings(c, p, len, flags);
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftPing) {
    if (flags & h2_flagAck()) return note_control_frame(c);
    c->win_pings += 1;
    if (check_bound_verdict(c, h2_checkPingFramesDefault(c->win_pings)) < 0) return -1;
    if (note_control_frame(c) < 0) return -1;
    if (put_frame(c, 8, (uint64_t)h2_muro__tag_FrameType_ftPing, h2_flagAck(), 0, p) < 0) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
      return -1;
    }
    return 0;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftGoaway) {
    c->peer_goaway = 1;
    return note_control_frame(c);
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate) {
    uint64_t incr = h2_wordAt(S(p, (size_t)len), 0);
    int counted = 0;
    if (h2_isSmallWindowUpdate(incr)) {
      c->win_small_wu += 1;
      if (check_bound_verdict(c, h2_checkSmallWindowUpdatesDefault(c->win_small_wu)) < 0) return -1;
      if (note_control_frame(c) < 0) return -1;
      counted = 1;
    }
    if (sid == 0) {
      if (wu_apply(0, &c->send_conn, incr, &code) < 0) {
        goaway(c, code);
        return -1;
      }
      return 0;
    }
    st = state_recv(c, ty, flags, sid, &s, &code);
    if (st < 0) {
      goaway(c, code);
      return -1;
    }
    if (st > 0) {
      if (s) stream_rst(c, s, code);
      else emit_rst(c, sid, code);
      return c->goaway ? -1 : 0;
    }
    if (!s) return counted ? 0 : note_control_frame(c);
    st = wu_apply(sid, &s->send_win, incr, &code);
    if (st < 0) {
      goaway(c, code);
      return -1;
    }
    if (st > 0) stream_rst(c, s, code);
    return c->goaway ? -1 : 0;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftHeaders) return on_headers_ok(c, flags, sid, p, len);
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftContinuation) return on_cont(c, flags, sid, p, len);
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftData) {
    st = state_recv(c, ty, flags, sid, &s, &code);
    if (st < 0) {
      goaway(c, code);
      return -1;
    }
    if (st > 0) {
      /* Count the frame against the connection window (without buffering),
         then RST. evSendRst from closed is fSend; stream_rst still sends it. */
      int rc = on_data(c, s, sid, flags, p, len, 1);
      if (c->goaway) return -1;
      if (s) stream_rst(c, s, code);
      else emit_rst(c, sid, code);
      return c->goaway ? -1 : rc;
    }
    return on_data(c, s, sid, flags, p, len, 0);
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftRstStream) {
    c->win_peer_resets += 1;
    if (check_bound_verdict(c, h2_checkPeerResetsDefault(c->win_peer_resets)) < 0) return -1;
    if (note_control_frame(c) < 0) return -1;
    st = state_recv(c, ty, flags, sid, &s, &code);
    if (st < 0) {
      goaway(c, code);
      return -1;
    }
    if (s) {
      drop_src(s);
      s->rst_sent = 1;
      s->resp_ready = 0;
      release_req_body(c, s);
    }
    return 0;
  }
  if (ty == (uint64_t)h2_muro__tag_FrameType_ftPriority) {
    c->win_priorities += 1;
    if (check_bound_verdict(c, h2_checkPriorityFramesDefault(c->win_priorities)) < 0) return -1;
    if (note_control_frame(c) < 0) return -1;
    st = state_recv(c, ty, flags, sid, &s, &code);
    if (st < 0) {
      goaway(c, code);
      return -1;
    }
    if (st > 0) {
      if (s) stream_rst(c, s, code);
      else emit_rst(c, sid, code);
    }
    return 0;
  }
  return 0;
}

static size_t in_have(const HostH2 *c) { return c->in_len - c->in_off; }

static const uint8_t *in_at(const HostH2 *c) { return c->inb ? c->inb + c->in_off : (const uint8_t *)""; }

static void in_compact(HostH2 *c) {
  size_t have;
  if (!c->in_off) return;
  have = c->in_len - c->in_off;
  if (have && c->inb) memmove(c->inb, c->inb + c->in_off, have);
  c->in_len = have;
  c->in_off = 0;
}

static void consume_in(HostH2 *c, size_t n) {
  size_t have = in_have(c);
  if (n > have) n = have;
  c->in_off += n;
  if (c->in_off == c->in_len) {
    c->in_off = 0;
    c->in_len = 0;
  }
}

static int process_buf(HostH2 *c, const uint8_t *buf, size_t n, size_t *consumed) {
  int guard = 0;
  size_t off = 0;
  c->in_partial = 0;
  while (!c->goaway && out_live(c) < H2_OUT_PAUSE && guard++ < 100000) {
    h2_Preface pre;
    h2_Hdr hdr;
    h2_Verdict v;
    h2_Class cls;
    uint64_t len, ty, flags, sid;
    size_t have = n - off;
    const uint8_t *at = buf + off;
    muro__slice fsl;
    if (!c->preface_ok) {
      pre = h2_checkPreface(S(at, have));
      if (pre == h2_muro__tag_Preface_prefacePartial) {
        c->in_partial = 1;
        break;
      }
      if (pre == h2_muro__tag_Preface_prefaceBad) {
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_protocolError);
        *consumed = off;
        return -1;
      }
      off += (size_t)h2_prefaceLen();
      c->preface_ok = 1;
      if (!c->conn_wu_sent) {
        uint64_t raise = h2sem_recvConnRaise(c->max_body);
        c->conn_wu_sent = 1;
        if (raise && send_wu(c, 0, &c->recv_conn, raise) < 0) {
          *consumed = off;
          return -1;
        }
      }
      continue;
    }
    if (have == 0) break;
    if (have < 9) {
      c->in_partial = 1;
      break;
    }
    fsl = S(at, have);
    hdr = h2_parseHeader(fsl);
    len = hdr.muro__as.hdr.muro__f_1;
    ty = hdr.muro__as.hdr.muro__f_2;
    flags = hdr.muro__as.hdr.muro__f_3;
    sid = hdr.muro__as.hdr.muro__f_4;
    v = h2_checkHeadPhase(fsl, len, ty, flags, sid, c->our_max_frame, h2_muro__tag_Role_roleServer,
                          c->expect, c->phase);
    cls = h2_classOf(v);
    if (cls == h2_muro__tag_Class_clsMore) {
      c->in_partial = 1;
      break;
    }
    if (len > (uint64_t)SIZE_MAX - 9) {
      goaway(c, (uint64_t)h2_muro__tag_ErrCode_frameSizzeError);
      *consumed = off;
      return -1;
    }
    if (have < 9 + (size_t)len) {
      if (cls == h2_muro__tag_Class_clsConn) {
        goaway(c, (uint64_t)h2_codeOf(v));
        *consumed = off;
        return -1;
      }
      /* HEADERS and CONTINUATION carry an HPACK block. Wait for every
         octet so a stream error still updates the dynamic table. */
      if (cls == h2_muro__tag_Class_clsStream &&
          ty != (uint64_t)h2_muro__tag_FrameType_ftHeaders &&
          ty != (uint64_t)h2_muro__tag_FrameType_ftContinuation) {
        uint64_t code = 0;
        H2Stream *s = NULL;
        int st = state_recv(c, ty, flags, sid, &s, &code);
        if (st < 0) {
          goaway(c, code);
          *consumed = off;
          return -1;
        }
        if (s) stream_rst(c, s, (uint64_t)h2_codeOf(v));
        else if (sid) emit_rst(c, sid, (uint64_t)h2_codeOf(v));
        if (c->goaway) {
          *consumed = off;
          return -1;
        }
        c->skip = (9 + (size_t)len) - have;
        off += have;
        c->in_partial = 1;
        break;
      }
      c->in_partial = 1;
      break;
    }
    if (handle_frame(c, at, len, ty, flags, sid, cls, h2_codeOf(v)) < 0) {
      *consumed = off;
      return -1;
    }
    if (!c->goaway) {
      c->phase = h2_nextPhase(c->phase, ty, flags);
      c->expect = h2_nextExpect(ty, flags, sid, c->expect);
    }
    off += 9 + (size_t)len;
  }
  *consumed = off;
  return c->goaway ? -1 : 0;
}

static int process_in(HostH2 *c) {
  size_t used = 0;
  int rc;
  c->in_partial = 0;
  if (c->skip) {
    size_t have = in_have(c);
    size_t n = c->skip < have ? c->skip : have;
    consume_in(c, n);
    c->skip -= n;
    if (c->skip) {
      c->in_partial = 1;
      return 0;
    }
    if (!in_have(c)) return 0;
  }
  rc = process_buf(c, in_at(c), in_have(c), &used);
  if (used) consume_in(c, used);
  return rc;
}

static int drive(HostH2 *c) {
  int rc;
  c->batch_date = host_date_cached(&c->batch_date_sec);
  rc = process_in(c);
  if (rc < 0 && !c->goaway) goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
  if (!c->goaway) pump(c);
  if (!c->goaway && in_have(c) == 0) c->burst_closed = 0;
  c->batch_date = NULL;
  return c->goaway ? -1 : rc;
}

static int queue_preface_settings(HostH2 *c) {
  uint8_t p[36];
  uint8_t *w = p;
  uint16_t ids[6] = {
    (uint16_t)h2_setHeaderTable(),
    (uint16_t)h2_setEnablePush(),
    (uint16_t)h2_setMaxConcurrent(),
    (uint16_t)h2_setInitialWindow(),
    (uint16_t)h2_setMaxFrame(),
    (uint16_t)h2_setMaxHeaderList()
  };
  uint32_t vals[6] = {
    (uint32_t)hpack_advertisedHeaderTable(),
    0,
    (uint32_t)c->max_streams,
    (uint32_t)c->recv_init_window,
    16384,
    (uint32_t)h2_defaultMaxHeaderList()
  };
  int i;
  for (i = 0; i < 6; i++) {
    w[0] = (uint8_t)(ids[i] >> 8);
    w[1] = (uint8_t)ids[i];
    w[2] = (uint8_t)(vals[i] >> 24);
    w[3] = (uint8_t)(vals[i] >> 16);
    w[4] = (uint8_t)(vals[i] >> 8);
    w[5] = (uint8_t)vals[i];
    w += 6;
  }
  return put_frame(c, 36, (uint64_t)h2_muro__tag_FrameType_ftSettings, 0, 0, p);
}

HostH2 *host_h2_new(MuroHttpHandler handler, void *user, uint64_t max_body, int max_streams) {
  HostH2 *c;
  if (max_streams == 0) max_streams = HOST_H2_DEFAULT_STREAMS;
  if (max_streams < 1 || max_streams > HOST_H2_MAX_STREAMS) return NULL;
  c = calloc(1, sizeof *c);
  if (!c) return NULL;
  c->max_streams = max_streams;
  c->cap = 2 * max_streams > H2_MIN_SLOTS ? 2 * max_streams : H2_MIN_SLOTS;
  c->streams_cap = c->cap < 4 ? c->cap : 4;
  c->streams = calloc((size_t)c->streams_cap, sizeof *c->streams);
  if (!c->streams) {
    free(c);
    return NULL;
  }
  c->rs_last = -1;
  c->handler = handler;
  c->user = user;
  c->max_body = max_body;
  c->phase = h2_muro__tag_ConnPhase_cpNeedSettings;
  c->peer_max_frame = h2_defaultMaxFrame();
  c->our_max_frame = h2_defaultMaxFrame();
  c->peer_init_window = (uint64_t)h2sem_defaultWindow();
  c->recv_init_window = h2sem_recvInitialWindow(max_body);
  c->send_conn = h2sem_defaultWindow();
  c->recv_conn = h2sem_defaultWindow();
  {
    uint64_t tbl = hpack_advertisedHeaderTable();
    dyn_init(&c->dec, tbl);
    dyn_init(&c->enc, tbl);
    c->enc_ack = tbl;
    c->enc_min = tbl;
  }
  if (queue_preface_settings(c) < 0) {
    host_h2_free(c);
    return NULL;
  }
  return c;
}

void host_h2_free(HostH2 *c) {
  int i;
  if (!c) return;
  for (i = 0; i < c->nslots; i++) {
    stream_drop(c->streams[i]);
  }
  free(c->streams);
  free(c->ix);
  dyn_free(&c->dec);
  dyn_free(&c->enc);
  free(c->inb);
  free(c->outb);
  free(c->scr);
  free(c->xh);
  free(c->xb);
  free(c->rq_blk);
  free(c->rq_str);
  free(c->rq_h1);
  for (i = 0; i < c->rs_cap; i++) {
    free(c->rs[i].extra);
    free(c->rs[i].blk);
  }
  free(c->rs);
  free(c);
}

int host_h2_input(HostH2 *c, const uint8_t *p, size_t n) {
  if (!c) return -1;
  if (c->goaway) return -1;
  if (in_have(c) == 0 && !c->skip && n <= H2_IN_MAX) {
    size_t used = 0;
    int rc;
    c->batch_date = host_date_cached(&c->batch_date_sec);
    rc = process_buf(c, p ? p : (const uint8_t *)"", n, &used);
    if (rc < 0 && !c->goaway) goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    if (!c->goaway && used < n) {
      if (grow(&c->inb, &c->in_len, &c->in_cap, p + used, n - used) < 0) {
        goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
        c->batch_date = NULL;
        return -1;
      }
    }
    if (!c->goaway) pump(c);
    if (!c->goaway && in_have(c) == 0) c->burst_closed = 0;
    c->batch_date = NULL;
    return c->goaway ? -1 : rc;
  }
  if (n && c->in_off && c->in_cap >= c->in_len && n > c->in_cap - c->in_len) in_compact(c);
  if (n && grow(&c->inb, &c->in_len, &c->in_cap, p, n) < 0) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_internalError);
    return -1;
  }
  if (in_have(c) > H2_IN_MAX) {
    goaway(c, (uint64_t)h2_muro__tag_ErrCode_enhanceYourCalm);
    return -1;
  }
  return drive(c);
}

void host_h2_peer_closed(HostH2 *c) {
  if (!c) return;
  if (!c->goaway) goaway(c, (uint64_t)h2_muro__tag_ErrCode_noError);
}

void host_h2_idle(HostH2 *c) {
  host_h2_peer_closed(c);
}

const uint8_t *host_h2_pending(const HostH2 *c, size_t *n) {
  size_t live;
  if (!c) {
    if (n) *n = 0;
    return NULL;
  }
  live = c->out_len - c->out_off;
  if (!live) {
    if (n) *n = 0;
    return NULL;
  }
  if (n) *n = live;
  return c->outb + c->out_off;
}

void host_h2_consume(HostH2 *c, size_t n) {
  size_t live;
  if (!c) return;
  live = c->out_len - c->out_off;
  if (n > live) n = live;
  c->out_off += n;
  if (c->out_off != c->out_len) return;
  c->out_off = 0;
  c->out_len = 0;
  c->burst_closed = 0;
  if (!c->goaway) (void)drive(c);
}

int host_h2_want_read(const HostH2 *c) {
  if (!c || c->goaway) return 0;
  if (out_live(c) >= H2_OUT_PAUSE) return 0;
  return 1;
}

void host_h2_set_now(HostH2 *c, uint64_t now_ms) {
  if (!c) return;
  if (!c->rate_clock_set) {
    c->rate_clock_set = 1;
    c->rate_window_start = now_ms;
    return;
  }
  if (now_ms >= c->rate_window_start &&
      now_ms - c->rate_window_start >= (uint64_t)HOST_H2_RATE_WINDOW_MS) {
    c->rate_window_start = now_ms;
    c->win_settings = 0;
    c->win_pings = 0;
    c->win_peer_resets = 0;
    c->win_server_resets = 0;
    c->win_priorities = 0;
    c->win_small_wu = 0;
    c->win_control = 0;
  }
}

int host_h2_in_partial(const HostH2 *c) {
  if (!c || c->goaway) return 0;
  if (c->in_partial) return 1;
  if (out_live(c) >= H2_OUT_PAUSE && in_have(c) > 0) return 0;
  return !c->preface_ok || c->skip > 0 || c->expect != 0;
}

int host_h2_closing(const HostH2 *c) {
  return c && c->goaway;
}
