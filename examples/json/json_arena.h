#ifndef JSON_ARENA_H
#define JSON_ARENA_H

#include "muro_http.h"

#include <stdint.h>

/* Load the 50-item dataset. name is the log prefix. 0 ok, -1 and a
   line on stderr on failure. */
int json_arena_load(const char *path, const char *name);
void json_arena_free(void);

/* Strict signed decimal, the same rules as the JSON example's m.
   0 ok, -1 when the span is not that integer. */
int json_arena_i64(const uint8_t *s, size_t n, int64_t *out);

/* GET /json and /json/{count}. 1 when the path is that route and resp
   is filled, including 400 and 405. 0 when the path is not /json. */
int json_arena_dispatch(const MuroHttpRequest *req, MuroHttpResponse *resp);

/* Fill resp for a count and m the caller already parsed. 400 when
   count is outside 1..50 or the totals overflow. 500 when the body
   buffer cannot be grown. 0 always: the status is in resp. */
int json_arena_respond(int64_t count, int64_t m, MuroHttpResponse *resp);

#endif
