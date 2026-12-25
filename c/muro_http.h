#ifndef MURO_HTTP_H
#define MURO_HTTP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

/* A reusable HTTP/1.1 server. The books choose framing, admission,
   keep-alive, and close. The handler chooses the status, the extra
   headers, and the body for a request the book accepted. This
   worker process owns its sockets, its buffers, its connection
   table, its clock, and its wait. The wait is kqueue on macOS,
   epoll on Linux, and poll otherwise. MURO_HTTP_WAIT=poll forces
   poll. It writes 100 Continue, 413, and 417, and it writes 501
   for a method the book marks with method code 1.
   host_in_policy does not answer an unknown transfer coding. The
   host copies the book's 400 and the book's unimplemented transfer
   coding, which is origin 2. It does not invent a status the book
   did not name. */

typedef struct MuroHttpSlice {
  const uint8_t *p;
  size_t n;
} MuroHttpSlice;

/* Path parameters filled by the router. Absent (the request's match
   pointer is NULL) when this request did not come through the router.
   Valid only until the handler returns. Each pack is offset * 2^32
   plus length into path. The bytes are not copied and are not
   percent-decoded. n is 0..4. A catch-all capture is named "*". */
typedef struct MuroHttpMatch {
  int n;
  const char *name[4];
  uint64_t pack[4];
} MuroHttpMatch;

/* Request slices point at the connection receive buffer, except a
   decoded chunked body and one absolute-form target. The chunked
   body is a side buffer, freed when the connection finishes the
   response. An absolute-form URI with an empty path and a query is
   not one contiguous slice: the host joins '/' and that query into
   abs_buf, freed on the next reset. Other slices stay in the
   receive buffer. The receive buffer stays live while the host
   frames the response, which is after the handler returns. A slice
   into the handler's own stack does not. buf is the request span
   the image accepted. A streamed body leaves body.n at 0 and sets
   body_in. match is appended so a handler that does not use the
   router still sees NULL after a zeroed request. */
typedef struct MuroHttpBody MuroHttpBody;

typedef struct MuroHttpRequest {
  MuroHttpSlice method;
  MuroHttpSlice target;
  MuroHttpSlice path;
  MuroHttpSlice query;
  MuroHttpSlice version;
  MuroHttpSlice body;
  const uint8_t *buf;
  size_t buf_n;
  MuroHttpBody *body_in;
  const MuroHttpMatch *match;
} MuroHttpRequest;

/* >0 bytes copied, 0 at the end, -1 on a framing error or a body
   past the configured maximum. A buffered body can be read here as
   well as through body. A streamed body must be read here, or passed
   to the response pull, or the host closes after the response. The
   read waits in the server wait (kqueue, epoll, or poll). Other
   connections are accepted and served on that wait. A nested read
   does not watch the socket already inside a read. Past eight
   nested reads, the wait is poll(2) on this socket alone. */
int muro_http_body_read(MuroHttpBody *body, uint8_t *dst, size_t cap);

/* header_at and header_find return 1 when the header is present.
   An empty value is present and has n == 0. A missing header returns
   0. Names are compared without regard to ASCII case. On absolute-form,
   the value of a Host field, and header_find of Host, are the URI
   authority. header_find of Host returns that authority even when the
   field is absent. header_at does not invent a Host row. A malformed
   absolute-form request does not replace Host. */
size_t muro_http_header_count(const MuroHttpRequest *req);
int muro_http_header_at(const MuroHttpRequest *req, size_t index, MuroHttpSlice *name,
                        MuroHttpSlice *value);
int muro_http_header_find(const MuroHttpRequest *req, const char *name, MuroHttpSlice *value);

/* reason, headers, and body must stay valid until the host has framed
   the response, which is after the handler returns. A pointer into
   the handler's stack is then dangling. A string literal, a static
   buffer, or a slice of the request buffer is safe. headers is a
   block of extra header lines. A CR or LF in the reason, or a line
   break that is not CRLF, is rejected and the response is not sent.
   Connection, Content-Length, Transfer-Encoding, and Date in that
   block are dropped. The book writes Date, Connection, and
   Content-Length or Transfer-Encoding. close_after 1 forces
   Connection: close. A status from 400 through 599 also closes.
   owe_status 1 means a side effect has committed and a status must
   still leave the socket. pull is NULL for a buffered body. When
   pull is set and has_length is 1, content_length is the body size
   and the bytes come from pull. HEAD still sends that length and
   does not call pull. When pull is set and has_length is 0, an
   HTTP/1.1 response is chunked and an HTTP/1.0 response is
   close-delimited. HEAD with an unknown length sends no
   Content-Length and no Transfer-Encoding, closes, and does not
   call pull. pull returns >0, 0 at the end, or -1. The host calls
   it only after the previous window has been written.
   pull_end runs once when the host drops that pull: the body
   finished, pull returned -1, the connection closed with the pull
   still stored, or the host did not keep the pull (HEAD, a handler
   that returned -1, a response that did not fit). NULL means there
   is nothing to release. The argument is pull_user. The callback
   must not call back into the host.
   delay_ms above 0 defers the response: the host frames it now and
   writes no byte of it until delay_ms milliseconds have passed. The
   connection is parked meanwhile, with no busy wait, and serves
   nothing else, so pipelined responses keep their order. A peer
   FIN or reset while the response waits closes the connection and
   drops the response. A worker holds at most one deferred response
   per connection, so at most max_conn. delay_ms above
   MURO_HTTP_DELAY_MAX_MS counts as a handler failure. HTTP/1.1
   defers; an HTTP/2 stream refuses a deferred response and takes
   the handler-failure path instead of answering early. delay_ms is
   appended after pull_end so existing initializers keep their order.
   allow_buf follows it. A 405 with no custom deny header writes its
   Allow line there, so two responses can hold different Allow sets
   at the same time. 64 bytes covers the seven method names. */
#define MURO_HTTP_DELAY_MAX_MS 600000u

/* Per-worker connection cap. --max-connections and
   MURO_HTTP_MAX_CONNECTIONS set it. The default is 128.
   65536 lets one worker hold HttpArena's 32,000-connection
   async profile. muro_http_serve returns -1 outside 1..this. */
#define MURO_HTTP_MAX_CONN 65536

typedef int (*MuroHttpPull)(uint8_t *dst, size_t cap, void *user);
typedef void (*MuroHttpPullEnd)(void *user);

typedef struct MuroHttpResponse {
  int status;
  const char *reason;
  size_t reason_len;
  const char *headers;
  size_t headers_len;
  const uint8_t *body;
  size_t body_len;
  int close_after;
  int owe_status;
  MuroHttpPull pull;
  void *pull_user;
  int has_length;
  uint64_t content_length;
  MuroHttpPullEnd pull_end;
  uint32_t delay_ms;
  char allow_buf[64];
  /* HTTP/2 trailing header lines, CRLF separated, same shape as
     headers. NULL or trailers_len 0 sends none. With trailers set,
     the response HEADERS and any DATA omit END_STREAM, and a following
     HEADERS block carries END_STREAM. An empty body sends no DATA
     between those two HEADERS blocks. HTTP/1.1 does not send this
     block. The host copies the bytes before the handler returns.
     Appended at the end so existing initializers keep their order. */
  const char *trailers;
  size_t trailers_len;
} MuroHttpResponse;

/* Return 0 to send resp. Return -1 to close without that resp.
   If owe_status is set and no status byte has been written, the
   close still sends the book's 500. If owe_status is clear, return
   -1 sends nothing. */
typedef int (*MuroHttpHandler)(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user);

/* The byte stream under HTTP/1.1. A NULL transport is plain TCP:
   read(2) and write(2) on the socket, and nothing else. c/host_tls.c
   supplies TLS. open runs once per accepted socket and NULL refuses
   it. read and write return >0, or -1 with errno; EAGAIN means wait.
   read returns 0 at a clean end of stream. read_wants_write is 1
   when the last EAGAIN from read waits on a writable socket.
   write_wants_read is 1 when the last EAGAIN from write waits on a
   readable socket; TLS can need peer bytes before it can go on.
   pending is 1 when bytes already arrived that the next read returns
   without the socket becoming readable. close sends what a clean
   end needs, best effort, then frees conn. The host closes the fd.
   handshake and alpn_h2 are the last two fields. List them (NULL
   keeps HTTP/1.1). -Wmissing-field-initializers rejects a shorter
   positional initializer. handshake is 1 when the
   connection can carry application data, 0 when it must wait
   (read_wants_write and write_wants_read say which), and -1 on
   failure. NULL handshake means the bytes are already application
   data. alpn_h2 is 1 only when the finished handshake selected
   "h2". NULL is not HTTP/2. */
typedef struct MuroHttpTransport MuroHttpTransport;
struct MuroHttpTransport {
  void *(*open)(const MuroHttpTransport *t, int fd);
  ssize_t (*read)(void *conn, uint8_t *dst, size_t cap);
  ssize_t (*write)(void *conn, const uint8_t *src, size_t n);
  int (*pending)(void *conn);
  int (*read_wants_write)(void *conn);
  int (*write_wants_read)(void *conn);
  void (*close)(void *conn);
  void *ctx;
  int (*handshake)(void *conn);
  int (*alpn_h2)(void *conn);
};

/* Data opcodes for ws_on_message and MuroHttpWsSend. */
#define MURO_HTTP_WS_TEXT 1
#define MURO_HTTP_WS_BINARY 2

/* Queue one unfragmented data frame on this WebSocket. 0 queued,
   -1 when the connection is not open or the frame cannot be stored.
   Valid only during the ws_on_message call. data is copied. */
typedef int (*MuroHttpWsSend)(void *ws, int op, const uint8_t *data, size_t n);

/* One complete text or binary message. data is valid only until
   this call returns. send queues a reply and is valid only during
   this call. The host answers Ping, Pong, and Close itself. */
typedef void (*MuroHttpWsHandler)(int op, const uint8_t *data, size_t n, MuroHttpWsSend send,
                                  void *ws, void *user);

typedef struct MuroHttpConfig {
  const char *bind_host; /* NULL is 127.0.0.1. IPv4 only. */
  int port;
  int idle_ms;
  int max_conn; /* 1..MURO_HTTP_MAX_CONN per worker. serve returns -1 outside that. */
  const char *name; /* log prefix. NULL is muro-http. */
  int max_body; /* default 8388608. 0 rejects every positive length. */
  int drain_ms; /* default 1000. SIGINT and SIGTERM wait this long. */
  int workers;  /* 1..64 processes. Default 1. max_conn is per worker. */
  const char *tls_cert; /* PEM chain. --tls-cert or MURO_HTTP_TLS_CERT. */
  const char *tls_key;  /* PEM key. --tls-key or MURO_HTTP_TLS_KEY. */
  /* HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS, advertised and enforced
     per connection. 1..256. 0 is 100, the config_init default.
     --h2-max-streams or MURO_HTTP_H2_MAX_STREAMS. Only a -tls build
     serves HTTP/2. serve returns -1 outside 0..256. */
  int h2_max_streams;
  /* NULL is plain TCP. muro_http_tls_attach (c/host_tls.h) sets TLS.
     serve returns -1 when tls_cert or tls_key is set and this is
     NULL: the binary was built without TLS. */
  const MuroHttpTransport *transport;
  /* Gzip content-coding for a buffered handler response. Off unless
     --gzip or MURO_HTTP_GZIP=1. gzip_min_bytes is the smallest body
     (default 256). gzip_level is 1..9 (default 1). It is a libdeflate
     level when the host is built with libdeflate, and a zlib level
     otherwise.
     Appended at the end so existing initializers keep their order. */
  int gzip;
  int gzip_min_bytes;
  int gzip_level;
  /* Plain-TCP WebSocket path. NULL is off. --ws-path or
     MURO_HTTP_WS_PATH. A request whose path equals this and that
     carries Upgrade: websocket is handed to the WebSocket engine
     after any earlier HTTP/1.1 response has been written. A TLS
     listener ignores the field. ws_on_message runs for each
     complete text or binary message. NULL accepts and does not
     reply. ws_user is the last argument of that callback.
     Appended at the end so existing initializers keep their order. */
  const char *ws_path;
  MuroHttpWsHandler ws_on_message;
  void *ws_user;
  /* Largest WebSocket message and frame, in bytes. 0 is the default
     67108864. Negative makes serve return -1. --ws-max-message or
     MURO_HTTP_WS_MAX_MESSAGE accepts 1..2147483647. A message over
     the cap is refused with Close 1009 before the payload is stored.
     Appended at the end so existing initializers keep their order. */
  int ws_max_message;
  /* 0: a cleartext listener speaks HTTP/1.1 and also accepts the
     HTTP/2 connection preface (prior knowledge). 1: cleartext is
     HTTP/2 prior knowledge only. An invalid preface is then a
     connection error of type PROTOCOL_ERROR (GOAWAY, then close).
     --h2-prior-only or MURO_HTTP_H2_PRIOR_ONLY, which is 0 or 1.
     serve returns -1 for any other value.
     Appended at the end so existing initializers keep their order. */
  int h2_prior_only;
  /* Server-wide OPTIONS * . NULL: the host answers 204 with Allow
     listing the seven known methods, and keeps the connection.
     Non-NULL: this handler answers instead, before any route.
     GET * and every other method with target * stay malformed.
     Appended at the end so existing initializers keep their order. */
  MuroHttpHandler options_star;
  void *options_star_user;
} MuroHttpConfig;

void muro_http_config_init(MuroHttpConfig *cfg);
/* 0 ok, -1 a bad environment value. */
int muro_http_config_env(MuroHttpConfig *cfg);
/* 1 consumed a flag, 0 not one of ours, -1 bad value, 2 help. */
int muro_http_config_arg(MuroHttpConfig *cfg, int *index, int argc, char **argv);
/* Environment, then arguments. 0 ok, -1 error, >0 help. */
int muro_http_config_parse(MuroHttpConfig *cfg, int argc, char **argv);
void muro_http_config_usage(FILE *out, const MuroHttpConfig *cfg);

/* 0 after SIGINT or SIGTERM, once in-flight requests have finished
   or drain_ms has passed. -1 if listen or setup fails, if max_conn
   is outside 1..MURO_HTTP_MAX_CONN, if workers is outside 1..64, if h2_max_streams
   is outside 0..256, if workers is above 1 and the port is 0, or if
   max_body, drain_ms, or ws_max_message is negative, or h2_prior_only
   is not 0 or 1, or gzip is on and compressor setup fails, or
   ws_path is set and is not a request path.
   -2 if the bind host is empty or not an IPv4 address. Every
   successful listen prints "listening <host> <port>", including
   port 0. workers above 1 prints one line per listening socket.
   Default is one process and does not fork. Above that, each
   worker is its own process, event loop, and connection table.
   On Linux each worker binds with SO_REUSEPORT. Elsewhere the
   parent binds once and passes accepted sockets. The backlog is
   SOMAXCONN. The parent does not close an accepted socket because
   workers are busy; it waits until one can take it, and it keeps
   its own copy until the worker acks that receipt. A drop is
   logged as "handoff drop N: reason" and summarized as
   "handoff drops N". A worker that dies from a signal or a
   non-zero status stops the pool. */
int muro_http_serve(const MuroHttpConfig *cfg, MuroHttpHandler handler, void *user);

/* Watch fd on this worker's poll. fn runs when the fd is readable,
   and also when a full event batch could have hidden it, before
   sockets in that batch are served. The host does not close fd.
   1 if this call armed it, 0 if this serve already watches the same
   fd and callback, -1 outside muro_http_serve or if the poll rejects
   the fd. A repeat in the same serve does not call epoll. */
int muro_http_watch_fd(int fd, void (*fn)(void *), void *user);

/* Method bits. Same values as the router book. OR them to register
   more than one method. MURO_HTTP_ANY_METHOD matches every method,
   including one the book does not name, and does not by itself add
   an Allow token. */
#define MURO_HTTP_GET 1u
#define MURO_HTTP_HEAD 2u
#define MURO_HTTP_POST 4u
#define MURO_HTTP_PUT 8u
#define MURO_HTTP_DELETE 16u
#define MURO_HTTP_OPTIONS 32u
#define MURO_HTTP_PATCH 64u
#define MURO_HTTP_ANY_METHOD 0x80000000u

/* Router. The book matches method and path. This object holds the
   patterns, the handlers, and the middleware pointers. Built once.
   No per-request heap allocation.
   A pattern starts with /. A trailing slash is its own path: /foo
   does not match /foo/. Segments are case-sensitive. :name is one
   segment (at most four per pattern). A final * is a catch-all:
   /static/ plus a star matches /static, /static/, and /static/a,
   and does not match /staticX. The capture's name is "*".
   A star pattern on / captures the whole path, including the leading slash,
   so / captures the one byte /. No percent-decoding on the match:
   %2F is three bytes, not a slash, and // is not collapsed.
   A pattern with : or * and an empty segment, or a
   star that is not the last segment, is rejected. A static //
   is exact and is accepted.
   imply_head non-zero adds HEAD when GET is set, at registration.
   The scan itself does not.
   deny_status 0: a 405 carries a generated Allow line (HEAD included
   when it was registered) and the reason "Method Not Allowed" when
   deny_reason is NULL. That line is the OR of every path-matching
   route's methods, stored on the response. deny_status non-zero:
   that status, reason, header block, and body are sent as given,
   with no generated Allow. The first registered route whose path
   matches supplies a custom 405. The first whose method also
   matches runs. Strings passed here are
   not copied. They must outlive the router.
   404 uses muro_http_router_not_found, or 404 "Not Found" with no
   body when that was not set. */
typedef struct MuroHttpRouter MuroHttpRouter;

/* 0 continue, 1 short-circuit (skip later befores and the handler;
   afters of hooks that already ran still run), negative fail (skip
   every later hook, including afters, and fail the request). */
typedef int (*MuroHttpBefore)(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user);
/* Runs after the handler, in reverse registration order. */
typedef void (*MuroHttpAfter)(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user);

MuroHttpRouter *muro_http_router_new(void);
void muro_http_router_free(MuroHttpRouter *r);

/* 0 registered, -1 rejected (full table, bad pattern, no method, a
   method bit outside the seven, or a NULL handler). At most 256
   routes. */
int muro_http_route(MuroHttpRouter *r, unsigned methods, int imply_head, const char *pattern,
                    MuroHttpHandler fn, void *user, int deny_status, const char *deny_reason,
                    const char *deny_headers, const char *deny_body);

/* App-wide middleware, around routing. Before hooks run in
   registration order, then the matched route's own middleware and
   handler, then after hooks in reverse. A before that short-circuits
   skips routing. At most 16. Both callbacks NULL is rejected, so an
   empty pipeline stays a direct call. 0 ok, -1 full or rejected. */
int muro_http_use(MuroHttpRouter *r, MuroHttpBefore before, void *before_user, MuroHttpAfter after,
                  void *after_user);

/* Same, attached to every route already registered with this exact
   pattern. A later route with the same pattern does not inherit it.
   At most 8 per route. 0 ok, -1 if the pattern is missing or a route
   is full. */
int muro_http_route_use(MuroHttpRouter *r, const char *pattern, MuroHttpBefore before,
                        void *before_user, MuroHttpAfter after, void *after_user);

/* status 0 restores the default 404. Strings are not copied. */
void muro_http_router_not_found(MuroHttpRouter *r, int status, const char *reason,
                                const char *headers, const char *body);

/* MuroHttpHandler. user is the router. With no app middleware and no
   middleware on the matched route, the route handler is called
   directly and the pipeline book is not entered. */
int muro_http_router_serve(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user);

/* 1 and *out is a span of path. 0 missing. Raw bytes, no decoding. */
int muro_http_param(const MuroHttpRequest *req, const char *name, MuroHttpSlice *out);

/* First pair whose key matches after '+' and %HH decoding. A later
   pair with the same key sets *dup and does not replace the value.
   '+' is a space. When the value has no '+' and no '%', *out points
   into the request and dst may be NULL. Otherwise the decoded value
   is written to dst. 1 found, 0 missing, -1 bad escape in the value,
   -2 dst is too small. An empty query does not call the book. */
int muro_http_query_get(const MuroHttpRequest *req, const char *key, uint8_t *dst, size_t cap,
                        MuroHttpSlice *out, int *dup);

/* application/x-www-form-urlencoded body, same pair rules. 0 when
   the Content-Type is not that media type (or is absent). -3 when
   the body is streamed and the buffered body is empty: copy it
   first, then parse the bytes. Other codes match query_get. */
int muro_http_form_get(const MuroHttpRequest *req, const char *key, uint8_t *dst, size_t cap,
                       MuroHttpSlice *out, int *dup);

/* Percent-decode and '+' to space. 1 ok, -1 bad escape, -2 too small.
   *out_n is the decoded length. */
int muro_http_pct_decode(const uint8_t *src, size_t n, uint8_t *dst, size_t cap, size_t *out_n);

/* 1 when body is one JSON value, 0 otherwise. No DOM. Depth cap 32.
   Raw controls and lone surrogates are rejected. Bytes at or above
   0x80 are not checked as UTF-8. */
int muro_http_json_ok(MuroHttpSlice body);

/* Copy the buffered body, or read a streamed body, into dst.
   1 ok (*out_n may be 0), -1 read error, -2 cap too small. A body
   with a length and no pointer (body.n > 0, body.p NULL) is -1.
   After a streamed -1 or -2, bytes of the body have already been
   read and dropped or partly copied. The body cannot be read again
   from the start, so retrying the accessor is not safe. Fail the
   request or close the connection. */
int muro_http_body_copy(const MuroHttpRequest *req, uint8_t *dst, size_t cap, size_t *out_n);

/* Copy a buffered body, or read a streamed body, into a heap buffer
   the caller frees with free. Grows to the body length and never past
   cap. 1 ok. *out is NULL when *out_n is 0. -1 on a read or allocation
   error. -2 when the body is larger than cap. On -1 and -2, *out is
   NULL. A body with a length and no pointer (body.n > 0, body.p
   NULL) is -1. After a streamed -1 (a read or allocation failure)
   or -2, bytes of the body have already been read and the buffer
   is freed. The body cannot be read again from the start, so
   retrying the accessor is not safe. Fail the request or close the
   connection. A buffered body is copied from req->body and body_in
   is not read. Does not change the host body limit. */
int muro_http_body_take(const MuroHttpRequest *req, uint8_t **out, size_t cap, size_t *out_n);

/* Read a streamed body and drop the bytes. A buffered body (req->body
   non-empty) is left in place and body_in is not read. 1 ok, -1 read
   error. An empty body is ok. A body with a length and no pointer
   (body.n > 0, body.p NULL) is -1. After a streamed -1, bytes of
   the body have already been read and dropped. Retrying the
   accessor is not safe. Fail the request or close the connection. */
int muro_http_body_discard(const MuroHttpRequest *req);

#endif
