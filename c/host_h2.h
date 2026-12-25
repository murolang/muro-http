#ifndef MURO_HTTP_HOST_H2_H
#define MURO_HTTP_HOST_H2_H

/* HTTP/2 connection on one accepted socket. Framing, HPACK, stream
   states, flow-control windows, and header semantics come from the
   emitted h2, hpack, and h2sem books. This file is I/O, buffers, and
   the stream table. It does not link OpenSSL. */

#include "muro_http.h"

#include <stddef.h>
#include <stdint.h>

typedef struct HostH2 HostH2;

/* SETTINGS_MAX_CONCURRENT_STREAMS the server advertises and enforces
   when the caller passes 0, and the largest value it accepts. */
#define HOST_H2_DEFAULT_STREAMS 100
#define HOST_H2_MAX_STREAMS 256

/* Rate-limiting window (milliseconds) for per-connection HTTP/2 flood
   counters checked against the bounds in priv/muro/http2/h2.muro. */
#define HOST_H2_RATE_WINDOW_MS 10000u

/* Queues the server preface SETTINGS. max_streams is the concurrent
   stream limit, 1 through HOST_H2_MAX_STREAMS; 0 is the default. A
   stream past it is refused with REFUSED_STREAM. NULL on allocation
   failure or a max_streams outside that range. */
HostH2 *host_h2_new(MuroHttpHandler handler, void *user, uint64_t max_body, int max_streams);
void host_h2_free(HostH2 *c);

/* Append plaintext bytes (already decrypted). 0: keep the connection.
   -1: a connection error is queued; write what is pending, then close. */
int host_h2_input(HostH2 *c, const uint8_t *p, size_t n);

/* Update monotonic clock (milliseconds) so per-window flood counters
   roll over after HOST_H2_RATE_WINDOW_MS. Optional for unit tests. */
void host_h2_set_now(HostH2 *c, uint64_t now_ms);

/* 1 while the connection has an incomplete preface, skipped oversized
   frame awaiting payload octets, incomplete buffered frame, or an open
   CONTINUATION header block (expect != 0). Returns 0 when complete
   frames are paused behind output backpressure. */
int host_h2_in_partial(const HostH2 *c);

/* Peer TCP close, or the idle deadline. Queues GOAWAY NO_ERROR when
   no connection error is already queued. */
void host_h2_peer_closed(HostH2 *c);
void host_h2_idle(HostH2 *c);

const uint8_t *host_h2_pending(const HostH2 *c, size_t *n);
void host_h2_consume(HostH2 *c, size_t n);

/* 1 when the connection can take more bytes. 0 after GOAWAY, or while
   a megabyte of response bytes is still unwritten. */
int host_h2_want_read(const HostH2 *c);
/* 1 once the peer should see no further frames after the pending bytes. */
int host_h2_closing(const HostH2 *c);

/* Test builds only. Each host_h2_test_fail_* arms a failure on the
   nth later allocation of that kind: _dyn a dynamic-table insert
   copy, _body the request-body buffer, _copy a decoded-field or
   Huffman buffer, _h1 the HTTP/1.1 request image, and _resp a
   handler response header or body copy. _resp_left is the remaining
   count after those copies. Production objects do not define
   MURO_H2_TEST_HOOKS. */
#ifdef MURO_H2_TEST_HOOKS
void host_h2_test_fail_dyn(int n);
void host_h2_test_fail_body(int n);
void host_h2_test_fail_copy(int n);
void host_h2_test_fail_h1(int n);
void host_h2_test_fail_resp(int n);
int host_h2_test_fail_resp_left(void);
void host_h2_test_reset_hits(void);
unsigned host_h2_test_rs_hits(void);
/* Replace the stored block of one response shape. 0 if a live memo
   matched, -1 if none did. The generation is left alone. */
int host_h2_test_replace_rs(HostH2 *c, int status, const char *len, const char *extra,
                            size_t extra_len, const uint8_t *blk, size_t n);
#endif

#endif
