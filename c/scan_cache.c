/* Remember the last scan of a request frame.

   The key is frameEnd from request.muro, not the whole buffer.
   frameEnd is the request's own bytes when that request is finished
   and bytes remain after it. A short body, an open header, a
   streaming body, and a request that fills the buffer are keyed on
   the whole slice. A later buffer that begins with a stored frame
   reuses the scan. The hit compares those bytes and does not walk
   the tail. The generated book is what the Makefile renames to
   scan_uncached and crlfEnd_uncached. Calls inside that file stay
   spelled scan and crlfEnd, which resolve here.

   One process serves with one thread. A buffer bigger than the
   window skips the memory and calls the book. */

#include "conn.h"
#include "memo_fill.h"

#include <string.h>

/* The receive window is 65536. A larger slice is a test buffer. */
enum { SCAN_MAX = 65536 };

HSt scan_uncached(muro__slice s);
uint64_t crlfEnd_uncached(muro__slice s);

static int scan_ok;
static int scan_stable;
static size_t scan_n;
static HSt scan_st;
static uint8_t scan_bytes[SCAN_MAX];
static unsigned scan_misses;

static int crlf_ok;
static int crlf_stable;
static size_t crlf_n;
static uint64_t crlf_at;
static uint8_t crlf_bytes[SCAN_MAX];

unsigned scan_cache_misses(void) { return scan_misses; }

void scan_cache_reset(void) {
  scan_ok = 0;
  crlf_ok = 0;
  scan_misses = 0;
}

static int skip_buf(muro__slice s) { return s.n > SCAN_MAX || (s.n > 0 && !s.p); }

/* A stable slot is one finished request. Any buffer that begins with
   those bytes has that same frame. Anything else matches only the
   whole slice. */
static int prefix_hit(int ok, int stable, size_t have, const uint8_t *saved, muro__slice s) {
  if (!ok) return 0;
  if (stable) {
    if (have == 0 || s.n < have || !s.p) return 0;
    return memcmp(saved, s.p, have) == 0;
  }
  if (have != s.n) return 0;
  if (s.n == 0) return 1;
  if (!s.p) return 0;
  return memcmp(saved, s.p, s.n) == 0;
}

static void keep(int *stable, size_t *n, uint64_t end, muro__slice s, uint8_t *saved) {
  size_t use = s.n;
  int st = 0;
  if (end > 0 && end < s.n) {
    use = (size_t)end;
    st = 1;
  }
  if (use) memcpy(saved, s.p, use);
  *n = use;
  *stable = st;
}

HSt scan(muro__slice s) {
  HSt st;
  uint64_t end;
  if (skip_buf(s) || muro_memo_filling()) return scan_uncached(s);
  if (prefix_hit(scan_ok, scan_stable, scan_n, scan_bytes, s)) return scan_st;
  muro_memo_fill_begin();
  st = scan_uncached(s);
  end = frameEndSt(st, s);
  muro_memo_fill_end();
  scan_misses += 1;
  keep(&scan_stable, &scan_n, end, s, scan_bytes);
  scan_st = st;
  scan_ok = 1;
  return scan_st;
}

uint64_t crlfEnd(muro__slice s) {
  uint64_t at;
  uint64_t end;
  if (skip_buf(s) || muro_memo_filling()) return crlfEnd_uncached(s);
  if (prefix_hit(crlf_ok, crlf_stable, crlf_n, crlf_bytes, s)) return crlf_at;
  muro_memo_fill_begin();
  at = crlfEnd_uncached(s);
  end = frameEnd(s);
  muro_memo_fill_end();
  keep(&crlf_stable, &crlf_n, end, s, crlf_bytes);
  crlf_at = at;
  crlf_ok = 1;
  return crlf_at;
}
