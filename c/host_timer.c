/* Min-heap of deferred-response deadlines. See c/host_timer.h. */

#include "host_timer.h"

#include <stdlib.h>

typedef struct Ent {
  uint64_t at;
  int id;
} Ent;

struct HostTimers {
  Ent *h;
  int *pos; /* heap index of each id, or -1 */
  int n;
  int cap;
};

static int before(const Ent *a, const Ent *b) {
  if (a->at != b->at) return a->at < b->at;
  return a->id < b->id;
}

static void put(HostTimers *t, int i, Ent e) {
  t->h[i] = e;
  t->pos[e.id] = i;
}

static void sift_up(HostTimers *t, int i) {
  Ent e = t->h[i];
  while (i > 0) {
    int p = (i - 1) / 2;
    if (!before(&e, &t->h[p])) break;
    put(t, i, t->h[p]);
    i = p;
  }
  put(t, i, e);
}

static void sift_down(HostTimers *t, int i) {
  Ent e = t->h[i];
  for (;;) {
    int l = 2 * i + 1;
    int r = l + 1;
    int m = l;
    if (l >= t->n) break;
    if (r < t->n && before(&t->h[r], &t->h[l])) m = r;
    if (!before(&t->h[m], &e)) break;
    put(t, i, t->h[m]);
    i = m;
  }
  put(t, i, e);
}

HostTimers *host_timers_open(int cap) {
  HostTimers *t;
  int i;
  if (cap < 1) return NULL;
  t = calloc(1, sizeof *t);
  if (!t) return NULL;
  t->h = calloc((size_t)cap, sizeof *t->h);
  t->pos = calloc((size_t)cap, sizeof *t->pos);
  if (!t->h || !t->pos) {
    host_timers_close(t);
    return NULL;
  }
  for (i = 0; i < cap; i++) t->pos[i] = -1;
  t->cap = cap;
  return t;
}

void host_timers_close(HostTimers *t) {
  if (!t) return;
  free(t->h);
  free(t->pos);
  free(t);
}

int host_timers_cap(const HostTimers *t) { return t ? t->cap : 0; }

int host_timers_count(const HostTimers *t) { return t ? t->n : 0; }

static void remove_at(HostTimers *t, int i) {
  int id = t->h[i].id;
  int moved;
  t->pos[id] = -1;
  t->n -= 1;
  if (i == t->n) return;
  moved = t->h[t->n].id;
  put(t, i, t->h[t->n]);
  /* The last entry fills the hole. It can belong above or below. */
  sift_down(t, i);
  sift_up(t, t->pos[moved]);
}

int host_timers_push(HostTimers *t, int id, uint64_t at) {
  Ent e;
  if (!t || id < 0 || id >= t->cap || at == 0) return -1;
  if (t->pos[id] >= 0) remove_at(t, t->pos[id]);
  e.at = at;
  e.id = id;
  put(t, t->n, e);
  t->n += 1;
  sift_up(t, t->n - 1);
  return 0;
}

void host_timers_drop(HostTimers *t, int id) {
  if (!t || id < 0 || id >= t->cap || t->pos[id] < 0) return;
  remove_at(t, t->pos[id]);
}

int host_timers_has(const HostTimers *t, int id, uint64_t *at) {
  if (!t || id < 0 || id >= t->cap || t->pos[id] < 0) return 0;
  if (at) *at = t->h[t->pos[id]].at;
  return 1;
}

uint64_t host_timers_min(const HostTimers *t) {
  if (!t || t->n == 0) return 0;
  return t->h[0].at;
}

int host_timers_pop_due(HostTimers *t, uint64_t now) {
  int id;
  if (!t || t->n == 0 || t->h[0].at > now) return -1;
  id = t->h[0].id;
  remove_at(t, 0);
  return id;
}
