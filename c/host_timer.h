#ifndef MURO_HTTP_HOST_TIMER_H
#define MURO_HTTP_HOST_TIMER_H

#include <stdint.h>

/* Deferred-response deadlines for one worker. A binary min-heap of
   (at, id) with a hard capacity chosen at open. An id is a
   connection slot index in 0..cap-1, and each id holds at most one
   deadline, so a worker never has more timers than connections.
   The backing arrays grow on demand up to cap on push, so a worker
   with no deferred responses does not allocate them. Nothing here
   reads the clock.

   push adds or moves the deadline of id. drop removes it, and is a
   no-op for an id with no deadline. pop_due takes the id with the
   earliest deadline at or before now, ties broken by the lower id,
   and returns -1 when none is due. min is that earliest deadline,
   or 0 when the heap is empty. Every operation is O(log n) except
   open, close, count, min, and backing growth. */

typedef struct HostTimers HostTimers;

HostTimers *host_timers_open(int cap);
void host_timers_close(HostTimers *t);
int host_timers_cap(const HostTimers *t);
int host_timers_count(const HostTimers *t);
/* 0 ok. -1 when id is outside 0..cap-1, at is 0, or growth fails. */
int host_timers_push(HostTimers *t, int id, uint64_t at);
void host_timers_drop(HostTimers *t, int id);
/* 1 when id has a deadline, with *at set when at is not NULL. */
int host_timers_has(const HostTimers *t, int id, uint64_t *at);
uint64_t host_timers_min(const HostTimers *t);
int host_timers_pop_due(HostTimers *t, uint64_t now);

#endif
