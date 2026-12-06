/* Remember the last read verdicts of one request frame.

   http_step_onBufV is the read half of the book step. It is a pure
   function of the request frame, fin, sent, max, and the four stored
   framing words. The frame is http_step_frameEndAt. All four words
   zero, which is a fresh read and the tail after a finished write,
   uses the same cut as frameEnd. A known end that reproduces the
   fresh scan is that same frame. Any other stored words key the
   whole slice. A finished request with bytes after it is keyed on
   the request's own bytes. A short body, an open header, a streaming
   body, and a request that fills the buffer are keyed on the whole
   slice. The hit compares that prefix and the seven integers. It
   does not walk the tail.

   The result is fifteen integers and holds no pointer into the
   buffer. It does not record whether more bytes follow: the host
   reads that from the frame end. onBufV never reads the clock. The
   book runs it on a mark clock and http_step_onBuf stamps the
   adapter clock afterwards.

   The Makefile renames the generated definition to
   http_step_onBufV_uncached in c/step_slice.patched.c. Calls inside
   that file stay spelled http_step_onBufV and resolve here.

   One process serves with one thread. A buffer bigger than
   MEMO_MAX skips the memory, so a large body is not copied in. */

#include "step_slice.h"

#include <string.h>

enum { MEMO_SLOTS = 4, MEMO_MAX = 4096 };

http_step_Out http_step_onBufV_uncached(uint64_t fin, uint64_t sent, muro__slice s, uint64_t max,
                                        uint64_t hend, uint64_t te, uint64_t sawCL, uint64_t cl);

struct memo_slot {
  int used;
  int stable;
  uint64_t key[7];
  size_t n;
  http_step_Out out;
  uint8_t bytes[MEMO_MAX];
};

static struct memo_slot slots[MEMO_SLOTS];
static unsigned hand;
static unsigned slice_misses;

unsigned step_slice_memo_misses(void) { return slice_misses; }

void step_slice_memo_reset(void) {
  unsigned i;
  for (i = 0; i < MEMO_SLOTS; i++) slots[i].used = 0;
  hand = 0;
  slice_misses = 0;
}

static int key_hit(const struct memo_slot *sl, const uint64_t key[7], muro__slice s) {
  if (!sl->used || memcmp(sl->key, key, sizeof sl->key) != 0) return 0;
  if (sl->stable) {
    if (sl->n == 0 || s.n < sl->n || !s.p) return 0;
    return memcmp(sl->bytes, s.p, sl->n) == 0;
  }
  if (sl->n != s.n) return 0;
  if (s.n == 0) return 1;
  if (!s.p) return 0;
  return memcmp(sl->bytes, s.p, s.n) == 0;
}

http_step_Out http_step_onBufV(uint64_t fin, uint64_t sent, muro__slice s, uint64_t max, uint64_t hend,
                               uint64_t te, uint64_t sawCL, uint64_t cl) {
  const uint64_t key[7] = {fin, sent, max, hend, te, sawCL, cl};
  struct memo_slot *sl;
  uint64_t end;
  size_t n;
  unsigned i;
  if (s.n > MEMO_MAX || (s.n > 0 && !s.p))
    return http_step_onBufV_uncached(fin, sent, s, max, hend, te, sawCL, cl);
  for (i = 0; i < MEMO_SLOTS; i++) {
    if (key_hit(&slots[i], key, s)) return slots[i].out;
  }
  sl = &slots[hand % MEMO_SLOTS];
  hand += 1;
  sl->out = http_step_onBufV_uncached(fin, sent, s, max, hend, te, sawCL, cl);
  end = http_step_frameEndAt(hend, te, sawCL, cl, s);
  n = s.n;
  sl->stable = 0;
  if (end > 0 && end < s.n) {
    n = (size_t)end;
    sl->stable = 1;
  }
  memcpy(sl->key, key, sizeof key);
  sl->n = n;
  if (n) memcpy(sl->bytes, s.p, n);
  sl->used = 1;
  slice_misses += 1;
  return sl->out;
}
