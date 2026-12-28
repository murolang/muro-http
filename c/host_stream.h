#ifndef MURO_HTTP_HOST_STREAM_H
#define MURO_HTTP_HOST_STREAM_H

/* Request-body side of one connection. The image decides when the
   request is complete enough to handle. This file decodes a finished
   chunked body, reads a body declared longer than bodyLimit bytes,
   and remembers bytes that arrived after a streamed chunked message.
   The receive buffer is 65536. Streaming starts above bodyLimit
   (16384 by default, set in priv/muro/http/limits.muro).
   A socket read waits in the server poll, so other connections
   still run. host_in_policy names 413 and 417, and 501 for method
   code 1. An unknown transfer coding is the image's origin 2.
   This function does not return 501 for it. The read path does not
   invent the handler's status. */

#include "muro_http.h"
#include "conn.h"

#define HOST_IN_MAX_CHUNK_LINE 4096u
#define HOST_IN_MAX_TRAILERS 16384u
#define HOST_IN_SCRATCH_CAP 2048u

struct HostIn;

struct MuroHttpBody {
  struct HostIn *in;
};

struct HostIn {
  int fd;
  const MuroHttpTransport *xt; /* NULL is plain read(2) on fd */
  void *xc;
  uint64_t max_body;
  uint8_t *hold;
  size_t hold_len;
  size_t hold_off;
  uint8_t *decoded;
  const uint8_t *mem;
  size_t mem_len;
  size_t mem_off;
  uint8_t *nextq;
  size_t nextq_len;
  /* "/?query" when an absolute-form URI had an empty path and a query.
     Freed by host_in_reset. Other request slices stay in the recv buffer. */
  uint8_t *abs_buf;
  /* Lazily allocated (HOST_IN_SCRATCH_CAP) only when a streamed chunked
     body reads past the initial capture buffer. Freed by host_in_reset. */
  uint8_t *scratch;
  size_t scratch_len;
  size_t scratch_off;
  Ck ck;
  size_t ck_line_len;
  size_t ck_trailer_len;
  int kind;
  int captured;
  int open;
  int err;
  int pull_owns;
  uint64_t need;
  uint64_t got;
  struct MuroHttpBody pub;
};

void host_in_init(struct HostIn *in, int fd, uint64_t max_body);
/* Body reads go through xt and xc. host_in_reset keeps them. */
void host_in_set_transport(struct HostIn *in, const MuroHttpTransport *xt, void *xc);
void host_in_reset(struct HostIn *in);
void host_in_close(struct HostIn *in);

/* Before step, when streamTake is 1. Copies the bytes after the
   header block so a later consume can drop that prefix.
   headerEnd is the CRLF block end. A bare LF is not a boundary,
   streamTake stays 0, and this function does not copy a prefix. */
void host_in_capture(struct HostIn *in, const uint8_t *buf, size_t n);

/* 0 to continue. 413 or 417 to send that status and stop. 501 only
   for method code 1. An unknown transfer coding returns 0 so the
   image writes origin 2. *send_100 is 1 when the host should write
   100 Continue before reading the rest of an acceptable HTTP/1.1 body. */
int host_in_policy(const uint8_t *buf, size_t n, uint64_t max_body, int *send_100);

/* Fills req. A finished chunked body is decoded into a side buffer.
   A streamed body sets req->body_in and leaves req->body empty.
   Returns 0, or 400 or 413. */
int host_in_bind(struct HostIn *in, const uint8_t *buf, size_t n, MuroHttpRequest *req);

/* pull_owns 1 means the response pull will read body_in. */
void host_in_after(struct HostIn *in, int pull_owns, int *force_close, int *override);

/* Moves pipelined bytes out. The caller frees *p. Returns 1 if any. */
int host_in_take_next(struct HostIn *in, uint8_t **p, size_t *n);

/* 1 when a drain deadline has passed. The host loop defines it. */
int host_io_should_stop(void);

/* One turn of the server poll. 0 when the caller should try its
   read again. -1 when the drain deadline has passed, the idle
   deadline passed with no body byte, or poll failed.
   Outside the server this waits on watch_fd alone. */
int host_io_once(int watch_fd);

/* A body byte arrived on fd. The next wait starts a new idle window. */
void host_io_progress(int fd);

#endif
