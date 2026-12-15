/* c/host_timer: earliest-first order with id tie-break, move,
   drop, the fixed capacity bound, pop_due against now, and a
   randomized run against a plain array. */

#include "host_timer.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int failures;

static void fail(const char *name, const char *what) {
  fprintf(stderr, "FAIL %s: %s\n", name, what);
  failures += 1;
}

static void check_order(void) {
  HostTimers *t = host_timers_open(8);
  static const uint64_t at[8] = {50, 10, 30, 10, 70, 20, 60, 40};
  static const int want[8] = {1, 3, 5, 2, 7, 0, 6, 4};
  int i;
  if (!t) {
    fail("order", "open");
    return;
  }
  for (i = 0; i < 8; i++) {
    if (host_timers_push(t, i, at[i]) < 0) fail("order", "push");
  }
  if (host_timers_count(t) != 8) fail("order", "count");
  if (host_timers_min(t) != 10) fail("order", "min");
  if (host_timers_pop_due(t, 9) != -1) fail("order", "popped before due");
  for (i = 0; i < 8; i++) {
    int id = host_timers_pop_due(t, 1000);
    if (id != want[i]) fail("order", "wrong id");
  }
  if (host_timers_pop_due(t, 1000) != -1) fail("order", "pop on empty");
  if (host_timers_min(t) != 0) fail("order", "min on empty");
  host_timers_close(t);
}

static void check_move_drop(void) {
  HostTimers *t = host_timers_open(4);
  uint64_t at = 0;
  if (!t) {
    fail("move", "open");
    return;
  }
  host_timers_push(t, 0, 100);
  host_timers_push(t, 1, 200);
  host_timers_push(t, 2, 300);
  /* Moving an id keeps one entry for it. */
  host_timers_push(t, 2, 50);
  if (host_timers_count(t) != 3) fail("move", "count after move");
  if (!host_timers_has(t, 2, &at) || at != 50) fail("move", "moved deadline");
  host_timers_drop(t, 2);
  host_timers_drop(t, 2);
  host_timers_drop(t, 3);
  if (host_timers_has(t, 2, NULL)) fail("drop", "still held");
  if (host_timers_count(t) != 2) fail("drop", "count");
  if (host_timers_pop_due(t, 150) != 0) fail("drop", "next");
  if (host_timers_pop_due(t, 150) != -1) fail("drop", "early");
  if (host_timers_pop_due(t, 200) != 1) fail("drop", "last");
  host_timers_close(t);
}

/* The heap never holds more than cap deadlines: one per id, and an
   id outside 0..cap-1 is refused. */
static void check_bound(void) {
  HostTimers *t = host_timers_open(3);
  int i;
  if (!t) {
    fail("bound", "open");
    return;
  }
  if (host_timers_cap(t) != 3) fail("bound", "cap");
  for (i = 0; i < 3; i++) {
    if (host_timers_push(t, i, 10 + (uint64_t)i) < 0) fail("bound", "push");
  }
  if (host_timers_push(t, 3, 5) == 0) fail("bound", "id past cap accepted");
  if (host_timers_push(t, -1, 5) == 0) fail("bound", "negative id accepted");
  if (host_timers_push(t, 0, 0) == 0) fail("bound", "zero deadline accepted");
  for (i = 0; i < 100; i++) host_timers_push(t, i % 3, 1000 + (uint64_t)i);
  if (host_timers_count(t) != 3) fail("bound", "count grew");
  if (host_timers_open(0)) fail("bound", "zero cap opened");
  host_timers_close(t);
}

static uint64_t rng = 0x9e3779b97f4a7c15ull;

static uint64_t next_rand(void) {
  rng ^= rng << 13;
  rng ^= rng >> 7;
  rng ^= rng << 17;
  return rng;
}

/* Many timers with random pushes, moves, drops, and clock steps,
   checked against an array of deadlines. */
static void check_random(void) {
  enum { CAP = 4096, OPS = 200000 };
  HostTimers *t = host_timers_open(CAP);
  uint64_t *ref = calloc(CAP, sizeof *ref);
  uint64_t now = 1;
  int n = 0;
  int k;
  if (!t || !ref) {
    fail("random", "open");
    host_timers_close(t);
    free(ref);
    return;
  }
  for (k = 0; k < OPS && !failures; k++) {
    uint64_t r = next_rand();
    int id = (int)(r % CAP);
    switch ((r >> 20) % 4) {
      case 0:
      case 1: {
        uint64_t at = now + 1 + ((r >> 32) % 500);
        if (!ref[id]) n += 1;
        ref[id] = at;
        if (host_timers_push(t, id, at) < 0) fail("random", "push");
        break;
      }
      case 2:
        if (ref[id]) n -= 1;
        ref[id] = 0;
        host_timers_drop(t, id);
        break;
      default: {
        int got;
        now += (r >> 40) % 8;
        while ((got = host_timers_pop_due(t, now)) >= 0) {
          int j;
          int best = -1;
          for (j = 0; j < CAP; j++) {
            if (ref[j] && ref[j] <= now && (best < 0 || ref[j] < ref[best])) best = j;
          }
          if (got != best) {
            fail("random", "pop order");
            break;
          }
          ref[got] = 0;
          n -= 1;
        }
        break;
      }
    }
    if (host_timers_count(t) != n) fail("random", "count");
  }
  host_timers_close(t);
  free(ref);
}

/* Empty-heap operations before any allocation, then growth across
   several doublings and sparse high ids up to cap. */
static void check_grow(void) {
  HostTimers *t = host_timers_open(1024);
  uint64_t at = 0;
  int i;
  if (!t) {
    fail("grow", "open");
    return;
  }
  if (host_timers_cap(t) != 1024 || host_timers_count(t) != 0) fail("grow", "empty meta");
  if (host_timers_min(t) != 0 || host_timers_pop_due(t, 100) != -1) fail("grow", "empty pop");
  if (host_timers_has(t, 0, NULL) || host_timers_has(t, 500, NULL)) fail("grow", "empty has");
  host_timers_drop(t, 0);
  host_timers_drop(t, 500);
  /* Push id 0 (first alloc), then jump across several doublings, then cap - 1. */
  if (host_timers_push(t, 0, 500) < 0) fail("grow", "push 0");
  if (host_timers_has(t, 50, NULL)) fail("grow", "unalloc has");
  host_timers_drop(t, 50);
  if (host_timers_push(t, 50, 200) < 0) fail("grow", "push 50");
  if (host_timers_push(t, 300, 100) < 0) fail("grow", "push 300");
  if (host_timers_push(t, 1023, 300) < 0) fail("grow", "push 1023");
  if (host_timers_push(t, 1024, 50) == 0) fail("grow", "past cap");
  if (host_timers_count(t) != 4) fail("grow", "count");
  if (!host_timers_has(t, 1023, &at) || at != 300) fail("grow", "has 1023");
  if (host_timers_pop_due(t, 1000) != 300) fail("grow", "pop 1");
  if (host_timers_pop_due(t, 1000) != 50) fail("grow", "pop 2");
  if (host_timers_pop_due(t, 1000) != 1023) fail("grow", "pop 3");
  if (host_timers_pop_due(t, 1000) != 0) fail("grow", "pop 4");
  if (host_timers_pop_due(t, 1000) != -1) fail("grow", "pop empty");
  /* Sequential growth from 0 to cap - 1. */
  host_timers_close(t);
  t = host_timers_open(300);
  if (!t) {
    fail("grow", "open 300");
    return;
  }
  for (i = 0; i < 300; i++) {
    if (host_timers_push(t, i, (uint64_t)(300 - i)) < 0) fail("grow", "seq push");
  }
  if (host_timers_count(t) != 300) fail("grow", "seq count");
  for (i = 299; i >= 0; i--) {
    if (host_timers_pop_due(t, 1000) != i) {
      fail("grow", "seq pop");
      break;
    }
  }
  host_timers_close(t);
}

int main(void) {
  check_order();
  check_move_drop();
  check_bound();
  check_grow();
  check_random();
  if (failures) {
    fprintf(stderr, "%d failures\n", failures);
    return 1;
  }
  printf("OK\n");
  return 0;
}
