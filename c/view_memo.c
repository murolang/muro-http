/* Remember pure reads of one request frame.

   classify, the method and transfer-encoding codes, the frame end,
   the stream flag, and the body view are functions of the request
   frame. The key is frameEnd from request.muro. That is the request's
   own bytes when the request is finished and bytes remain after it.
   A short body, an open header, a streaming body, and a request that
   fills the buffer are keyed on the whole slice. A later buffer that
   begins with a stored frame reuses the integers. The hit compares
   those bytes and does not walk the tail.

   The body view is stored as an offset into that frame, so it still
   points into the caller's buffer. classify's status and keep words
   are the book's static values, copied into a slot that outlives the
   arena.

   The connection step still records whether bytes follow the frame.
   This memory does not. One process serves with one thread. A buffer
   bigger than the receive window skips the memory. */

#include "conn.h"
#include "memo_fill.h"

#include <stdint.h>
#include <string.h>

enum { VIEW_SLOTS = 8, VIEW_MAX = 65536 };

Classified *classify_uncached(muro__slice s);
uint64_t methodCode_uncached(muro__slice s);
uint64_t teCode_uncached(muro__slice s);
uint64_t framedEnd_uncached(muro__slice s);
uint64_t streamTake_uncached(muro__slice s);
muro__slice bodyView_uncached(muro__slice s);

struct view_slot {
  int used;
  int stable;
  size_t n;
  uint8_t bytes[VIEW_MAX];
  int has_cls;
  Classified cls;
  int has_method;
  uint64_t method;
  int has_te;
  uint64_t te;
  int has_frame;
  uint64_t frame;
  int has_take;
  uint64_t take;
  int has_body;
  int body_in_buf;
  size_t body_off;
  size_t body_n;
};

static struct view_slot slots[VIEW_SLOTS];
static unsigned hand;
static unsigned view_misses;

unsigned view_memo_misses(void) { return view_misses; }

void view_memo_reset(void) {
  unsigned i;
  for (i = 0; i < VIEW_SLOTS; i++) slots[i].used = 0;
  hand = 0;
  view_misses = 0;
}

static int skip_buf(muro__slice s) { return s.n > VIEW_MAX || (s.n > 0 && !s.p); }

static struct view_slot *find(muro__slice s) {
  unsigned i;
  for (i = 0; i < VIEW_SLOTS; i++) {
    struct view_slot *sl = &slots[i];
    if (!sl->used) continue;
    if (sl->stable) {
      if (sl->n == 0 || s.n < sl->n || !s.p) continue;
      if (memcmp(sl->bytes, s.p, sl->n) != 0) continue;
      return sl;
    }
    if (sl->n != s.n) continue;
    if (s.n == 0 || (s.p && memcmp(sl->bytes, s.p, s.n) == 0)) return sl;
  }
  return 0;
}

static struct view_slot *create(muro__slice s, uint64_t end) {
  struct view_slot *sl = &slots[hand % VIEW_SLOTS];
  size_t n = s.n;
  int stable = 0;
  hand += 1;
  if (end > 0 && end < s.n) {
    n = (size_t)end;
    stable = 1;
  }
  sl->used = 1;
  sl->stable = stable;
  sl->n = n;
  sl->has_cls = 0;
  sl->has_method = 0;
  sl->has_te = 0;
  sl->has_frame = 0;
  sl->has_take = 0;
  sl->has_body = 0;
  sl->body_in_buf = 0;
  if (n) memcpy(sl->bytes, s.p, n);
  return sl;
}

/* The pointer addresses a ring slot, not a heap object that lives
   for the process. A later classify can overwrite that slot after
   VIEW_SLOTS newer entries. A buffer that skips the ring returns
   the book's pointer instead. */
Classified *classify(muro__slice s) {
  struct view_slot *sl;
  Classified *c;
  uint64_t end = 0;
  if (skip_buf(s) || muro_memo_filling()) return classify_uncached(s);
  sl = find(s);
  if (sl && sl->has_cls) return &sl->cls;
  muro_memo_fill_begin();
  c = classify_uncached(s);
  if (!sl) end = frameEnd(s);
  muro_memo_fill_end();
  view_misses += 1;
  if (!c) return c;
  if (!sl) sl = create(s, end);
  sl->cls.muro__field_tag = c->muro__field_tag;
  sl->cls.muro__as.classified.muro__f_0 = c->muro__as.classified.muro__f_0;
  sl->cls.muro__as.classified.muro__f_1 = c->muro__as.classified.muro__f_1;
  sl->has_cls = 1;
  return &sl->cls;
}

uint64_t methodCode(muro__slice s) {
  struct view_slot *sl;
  uint64_t end = 0;
  uint64_t v;
  if (skip_buf(s) || muro_memo_filling()) return methodCode_uncached(s);
  sl = find(s);
  if (sl && sl->has_method) return sl->method;
  muro_memo_fill_begin();
  v = methodCode_uncached(s);
  if (!sl) end = frameEnd(s);
  muro_memo_fill_end();
  if (!sl) sl = create(s, end);
  sl->method = v;
  sl->has_method = 1;
  return v;
}

uint64_t teCode(muro__slice s) {
  struct view_slot *sl;
  uint64_t end = 0;
  uint64_t v;
  if (skip_buf(s) || muro_memo_filling()) return teCode_uncached(s);
  sl = find(s);
  if (sl && sl->has_te) return sl->te;
  muro_memo_fill_begin();
  v = teCode_uncached(s);
  if (!sl) end = frameEnd(s);
  muro_memo_fill_end();
  if (!sl) sl = create(s, end);
  sl->te = v;
  sl->has_te = 1;
  return v;
}

uint64_t framedEnd(muro__slice s) {
  struct view_slot *sl;
  uint64_t end = 0;
  uint64_t v;
  if (skip_buf(s) || muro_memo_filling()) return framedEnd_uncached(s);
  sl = find(s);
  if (sl && sl->has_frame) return sl->frame;
  muro_memo_fill_begin();
  v = framedEnd_uncached(s);
  if (!sl) end = frameEnd(s);
  muro_memo_fill_end();
  if (!sl) sl = create(s, end);
  sl->frame = v;
  sl->has_frame = 1;
  return v;
}

uint64_t streamTake(muro__slice s) {
  struct view_slot *sl;
  uint64_t end = 0;
  uint64_t v;
  if (skip_buf(s) || muro_memo_filling()) return streamTake_uncached(s);
  sl = find(s);
  if (sl && sl->has_take) return sl->take;
  muro_memo_fill_begin();
  v = streamTake_uncached(s);
  if (!sl) end = frameEnd(s);
  muro_memo_fill_end();
  if (!sl) sl = create(s, end);
  sl->take = v;
  sl->has_take = 1;
  return v;
}

/* r sits inside s, including a zero-length view at s.p + s.n.
   Integer addresses only: r.p + r.n is undefined if that sum leaves
   the object r.p points at. */
static int body_in_slice(muro__slice s, muro__slice r, size_t *off) {
  uintptr_t base;
  uintptr_t start;
  uintptr_t lim;
  if (!s.p || !r.p || r.n > s.n) return 0;
  base = (uintptr_t)s.p;
  start = (uintptr_t)r.p;
  lim = base + s.n;
  if (start < base || start > lim) return 0;
  if (start - base > s.n - r.n) return 0;
  *off = (size_t)(start - base);
  return 1;
}

muro__slice bodyView(muro__slice s) {
  struct view_slot *sl;
  muro__slice r;
  size_t off;
  uint64_t end = 0;
  if (skip_buf(s) || muro_memo_filling()) return bodyView_uncached(s);
  sl = find(s);
  if (sl && sl->has_body) {
    /* muro__slice_of(..., 0) collapses to the TU-local empty
       sentinel. An in-buffer empty view must keep its offset in s. */
    if (sl->body_in_buf && s.p) return (muro__slice){s.p + sl->body_off, sl->body_n};
    return muro__slice_empty();
  }
  muro_memo_fill_begin();
  r = bodyView_uncached(s);
  if (!sl) end = frameEnd(s);
  muro_memo_fill_end();
  if (!sl) sl = create(s, end);
  if (body_in_slice(s, r, &off) && off <= sl->n && r.n <= sl->n - off) {
    sl->body_in_buf = 1;
    sl->body_off = off;
    sl->body_n = r.n;
    sl->has_body = 1;
    return r;
  }
  if (r.n == 0) {
    sl->body_in_buf = 0;
    sl->body_off = 0;
    sl->body_n = 0;
    sl->has_body = 1;
    return r;
  }
  return r;
}
