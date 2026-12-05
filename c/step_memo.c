/* Remember the last results of the connection step.

   step is a pure function of the connection fields, the event, and
   the request frame. The frame key is frameEnd from request.muro:
   the request's own bytes when that request is finished and bytes
   remain after it. The stored result was computed on a longer
   buffer, so it records that more bytes follow. A later buffer hits
   only when it is strictly longer than that frame and begins with
   it. A request that fills its buffer, a short body, an open header,
   and a streaming body match the whole slice only. The result is
   thirteen integers. It does not hold a pointer into the request.

   The generated definition is renamed to step_uncached. Calls stay
   spelled step. One process serves with one thread. A buffer bigger
   than the receive window skips the memory. */

#include "conn.h"
#include "memo_fill.h"

#include <string.h>

enum { STEP_SLOTS = 8, STEP_MAX = 65536 };

Conn step_uncached(Conn st, Ev ev);

struct step_slot {
  int used;
  int stable;
  uint64_t kind;
  uint64_t f[13];
  uint64_t n0, n1, n2, n3, n4;
  size_t bn;
  uint8_t bytes[STEP_MAX];
  Conn out;
};

static struct step_slot slots[STEP_SLOTS];
static unsigned hand;
static unsigned step_misses;

unsigned step_memo_misses(void) { return step_misses; }

/* Tests count classify allocations on the first step of a scenario.
   The server never calls this. */
void step_memo_reset(void) {
  unsigned i;
  for (i = 0; i < STEP_SLOTS; i++) slots[i].used = 0;
  hand = 0;
  step_misses = 0;
}

static void pack(uint64_t f[13], Conn st) {
  f[0] = st.muro__as.conn.muro__f_0;
  f[1] = st.muro__as.conn.muro__f_1;
  f[2] = st.muro__as.conn.muro__f_2;
  f[3] = st.muro__as.conn.muro__f_3;
  f[4] = st.muro__as.conn.muro__f_4;
  f[5] = st.muro__as.conn.muro__f_5;
  f[6] = st.muro__as.conn.muro__f_6;
  f[7] = st.muro__as.conn.muro__f_7;
  f[8] = st.muro__as.conn.muro__f_8;
  f[9] = st.muro__as.conn.muro__f_9;
  f[10] = st.muro__as.conn.muro__f_10;
  f[11] = st.muro__as.conn.muro__f_11;
  f[12] = st.muro__as.conn.muro__f_12;
}

static int bytes_hit(const struct step_slot *s, muro__slice b) {
  if (s->stable) {
    if (s->bn == 0 || b.n <= s->bn || !b.p) return 0;
    return memcmp(s->bytes, b.p, s->bn) == 0;
  }
  if (s->bn != b.n) return 0;
  if (b.n == 0) return 1;
  if (!b.p) return 0;
  return memcmp(s->bytes, b.p, b.n) == 0;
}

static int same(const struct step_slot *s, uint64_t kind, const uint64_t f[13], Ev ev) {
  if (!s->used || s->kind != kind) return 0;
  if (memcmp(s->f, f, sizeof s->f) != 0) return 0;
  if (s->n0 != ev.muro__as.ev.muro__f_2 || s->n1 != ev.muro__as.ev.muro__f_3 ||
      s->n2 != ev.muro__as.ev.muro__f_4 || s->n3 != ev.muro__as.ev.muro__f_5 ||
      s->n4 != ev.muro__as.ev.muro__f_6)
    return 0;
  return bytes_hit(s, ev.muro__as.ev.muro__f_1);
}

static void store(uint64_t kind, const uint64_t f[13], Ev ev, Conn out, uint64_t end) {
  struct step_slot *s = &slots[hand % STEP_SLOTS];
  muro__slice b = ev.muro__as.ev.muro__f_1;
  size_t n = b.n;
  int stable = 0;
  hand += 1;
  if (end > 0 && end < b.n) {
    n = (size_t)end;
    stable = 1;
  }
  s->used = 1;
  s->stable = stable;
  s->kind = kind;
  memcpy(s->f, f, sizeof s->f);
  s->n0 = ev.muro__as.ev.muro__f_2;
  s->n1 = ev.muro__as.ev.muro__f_3;
  s->n2 = ev.muro__as.ev.muro__f_4;
  s->n3 = ev.muro__as.ev.muro__f_5;
  s->n4 = ev.muro__as.ev.muro__f_6;
  s->bn = n;
  if (n) memcpy(s->bytes, b.p, n);
  s->out = out;
}

Conn step(Conn st, Ev ev) {
  uint64_t f[13];
  muro__slice b;
  uint64_t kind;
  uint64_t end;
  unsigned i;
  Conn out;
  if (st.muro__field_tag != 0 || ev.muro__field_tag != 0) return step_uncached(st, ev);
  b = ev.muro__as.ev.muro__f_1;
  if (b.n > STEP_MAX || (b.n > 0 && !b.p) || muro_memo_filling()) return step_uncached(st, ev);
  kind = ev.muro__as.ev.muro__f_0;
  pack(f, st);
  for (i = 0; i < STEP_SLOTS; i++) {
    if (same(&slots[i], kind, f, ev)) return slots[i].out;
  }
  muro_memo_fill_begin();
  out = step_uncached(st, ev);
  end = frameEnd(b);
  muro_memo_fill_end();
  step_misses += 1;
  store(kind, f, ev, out, end);
  return out;
}
