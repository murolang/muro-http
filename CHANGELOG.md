# Changelog

## Unreleased

- HTTP/3 frame header book. `priv/muro/http3/h3.muro`
  (`h3_`, `MuroHttp.H3`) decodes a QUIC variable-length integer
  (RFC 9000 section 16) and one HTTP/3 frame header (RFC 9114
  section 7.1). A prefix that selects more bytes than the slice
  holds is rejected. The book does not read a socket, speak TLS,
  decode QPACK, or interpret a request. It is not an HTTP/3
  endpoint, and the host is unchanged.

- General unary gRPC book. `priv/muro/grpc/grpc.muro` checks
  `POST`, `application/grpc` and `application/grpc+`, `te: trailers`,
  and the length-prefixed frame, and it frames a reply payload.
  It does not name a service. `examples/grpc/getsum.c` matches
  `POST /benchmark.BenchmarkService/GetSum` and codes `SumRequest`
  and `SumReply`. `c/muro-grpc` and `c/muro-arena` call that codec.
  Wire status codes are unchanged.

- Reverse-proxy policy book. `priv/muro/http/rproxy.muro`
  (`rpx_`, `MuroHttp.Rproxy`) decides which accepted inbound
  request may be forwarded (`GET` and `HEAD`, origin-form or
  absolute-form `http` or `https`, and no body), which hop-by-hop
  and `Connection`-nominated header names to drop, and which
  status an upstream failure becomes (504, 503, 502, or 500). A
  received HTTP status, including a 3xx, is not an input of that
  map. The book does not dial, listen, or write bytes, and the
  host is unchanged.

- Arena unary gRPC. `c/muro-arena` serves
  `POST /benchmark.BenchmarkService/GetSum` with the same book as
  `c/muro-grpc`. Cleartext prior-knowledge HTTP/2 and TLS HTTP/2
  answer with the `SumReply` frame and a `grpc-status` trailer
  block. A gRPC content type on any other path uses that book.
  GetSum with a non-gRPC type is HTTP 415. HTTP/1.1 sends the
  status and body and does not send the trailer block (#143).

- HTTP/1.1 client keep-alive. The C and Elixir hosts no longer send
  `Connection: close`. A response framed by `Content-Length` or
  chunked encoding returns to a pool of at most 8 idle connections
  when the response book says to keep the socket. The pool key is
  scheme, host, and port, and a proxied request includes the proxy,
  so plain and TLS sockets stay apart and a redirect to another
  origin does not reuse the previous socket. The CA file and CA
  directory are part of the key, so a different trust store does not
  reuse a socket. In C, a missing CA and an empty CA string are
  different keys, and each field is length-prefixed so a separator
  inside a host or a path cannot alias another endpoint. An idle
  socket the peer has closed is dropped and the request opens a new
  one. A close-delimited body, `Connection: close`, a protocol error,
  or a failed read is not reused. HTTP/2 connections are not pooled
  (#142).

- Elixir client host. `MuroHttp.Client` speaks HTTP/1.1 and HTTP/2
  on `:gen_tcp` and `:ssl`, driven by the emitted client books.
  `exchange/2` returns the RFC 9113 section 8.7 disposition and the
  retry tag. `retry_allowed?/2` applies the caller idempotent flag.
  Redirects, header bounds, proxy selection, and TLS name checks
  stay in the books. Loopback tests cover `GOAWAY` and
  `REFUSED_STREAM` classification, and cross-origin redirect
  credential stripping (#133).

- HTTP client. `c/client.c` serializes HTTP/1.1 requests and reads
  responses through `response.muro`, and speaks HTTP/2 with the
  existing `h2`, `hpack`, and `h2sem` books. New books decide request
  validity (`creq`), URLs (`url`), redirects (`redir`), `Alt-Svc`
  (`altsvc`), proxy and `NO_PROXY` (`proxy`), TLS name checks
  (`tlsauth`), and the HTTP/2 client preface, odd stream ids, and
  RFC 9113 section 8.7 retry disposition (`h2client`). The C API
  returns that disposition and the retry decision. OpenSSL
  verification is on by default (#110, #132).

- HTTP/2 flow control and truncated bodies. The client tracks send
  and receive windows through `h2sem`, sends a connection and a
  stream `WINDOW_UPDATE` up to the 8 MiB body budget, and waits for
  the peer window instead of stopping at 65535 octets. A window that
  would pass 2^31-1 is a flow-control error. `RST_STREAM` before the
  body ends, or `END_STREAM` whose `DATA` count does not match
  `content-length`, is an error. A socket error on a close-delimited
  HTTP/1.1 body is an error. A clean close is still the end of the
  body. HEAD, 204, and 304 carry no HTTP/2 payload. A `Location`
  value that does not fit the URL buffer is not followed (#110, #132).

- Unary gRPC over HTTP/2. `priv/muro/grpc/grpc.muro` checks the
  length-prefixed frame, `application/grpc` and `application/grpc+`
  content types, `te: trailers`, and the status map, and
  `examples/grpc/getsum.c` codes the int32 `SumRequest` and
  `SumReply`. `MuroHttpResponse.trailers`
  is a second HTTP/2 `HEADERS` block with `END_STREAM` after `DATA`.
  `examples/grpc` serves `POST /benchmark.BenchmarkService/GetSum`
  on cleartext prior-knowledge HTTP/2 and on TLS with ALPN `h2`
  (#137).

## 0.3.6 - 2026-12-20

No host API changes. The entry points that `c/host.c`
and the step callers use (`classify`, `stepFact`, `capCode`,
`statusHe`, `step0`, `onBufV`), and their signatures are unchanged.
The generated header scan helpers `hdScan`, `hdStep`, `hdLine`,
`hdMark`, `hdOnColon`, `hdOnLf`, `hdPack`, `hdSpan`, `finishKnown`,
`nameBare`, and `valueSlice` in `request.muro`, and `headOkHe` in
`step.muro`, are gone from the emitted C and Elixir modules. Their
work moved into the single header pass below.

- One header pass. The framing scan in `request.muro` now also
  checks header bytes (request line, field names, field values, and a
  missing colon) as it visits each line, instead of a second
  validation pass. A fault sets bit 8 of the scan state, which is kept
  across dripped header resumes. Responses are unchanged (#111).
- The request line is split once per request into `ReqLine` (method,
  target, version, missing-space flag), and every request-line check
  reads that value instead of slicing from byte 0 again (#112).
- Header value trimming checks the first two bytes and the last byte
  before folding, so values without extra whitespace are trimmed in
  constant time, and `Content-Length`, `Connection`, and `Expect`
  values are trimmed once (#113).
- The incremental (dripped) header path is linear in the header size.
  The header end search resumes from the previous buffer end, partial
  chunks skip the request line checks until the headers finish, and
  `scanTail` jumps between line ends instead of folding byte by byte
  (#114).
- The WebSocket book accepts close codes 1012, 1013, and 1014.
  `validCode` accepts 1000-1003, 1007-1014, and 3000-4999. 1015 and
  1016-2999 are still refused (#115).
- `stepFactHl` and `capCodeHl` take the header limit as a `U64`.
  `stepFact`, `capCode`, `statusHe`, and `step0` keep their
  signatures and pass `headerLimit` (16384). A host can raise the
  cap above 16384 without replacing `limits.muro`. The same rules
  apply: 431, 414, 400, and 501 over the first `hl` bytes, and a
  block of `hl` bytes is still legal. `hl` equal to `headerLimit`
  matches the constant step (#116).
- The default step uses the read memo again. Since #116, the read
  arms of `stepFact` reach the verdict through `onBufHl`, which
  called `onBufVHl` directly and skipped the memoized `onBufV` in
  `c/step_slice_memo.c`. `onBuf` calls `stamp (onBufV ...)` again,
  and `onBufHl` calls `onBufV` when `hl` is `headerLimit` (16384).
  A runtime `hl` other than 16384 still calls `onBufVHl`. Results
  are unchanged.

## 0.3.5 - 2026-12-15

No breaking changes.

- Move to muro 0.28.9 or later (`{:muro, "~> 0.28.9"}` in `mix.exs`,
  `muro: "0.28.9"` in `muro.exs`; `mix.lock` names Hex `0.28.9`)
  and regenerate every book target. The header stamp is 0.28.9.
- `priv/muro/http2/hpack.muro` drops its own `le-plus-left`, whose
  name muro 0.27.14 added to `std:le.muro` with a different
  statement. `entry-overhead` now uses the standard `le-plus-right`,
  which proves the same `Le k (plus n k)`.
- In the C output, muro folds `headerLimit` and `bodyLimit` from
  `limits.muro` into their callers, so the default 16384 appears as a
  literal instead of a call. A host that replaces `limits.muro`
  before emit still gets its own values.

## 0.3.4 - 2026-12-15

No breaking changes.

- Connection slots in `c/host.c` are allocated on demand in
  fixed-address chunks of 32 slots instead of upfront to `max_conn`,
  so a worker's idle memory no longer scales with `max_conn`. Slots
  are allocated from the lowest free index, `max_conn` remains the
  hard limit, and chunks are freed at shutdown. The deferred-response
  timer heap (`c/host_timer.c`) also allocates and grows its backing
  arrays on demand up to `max_conn` on push.
- HTTP/2 connections (TLS ALPN `h2` and cleartext prior-knowledge
  `h2c`) free the HTTP/1.1 step session and its 64 KiB receive and
  68 KiB send buffers once the connection switches to HTTP/2.
- The arena example (`examples/arena/arena.c`) adds per-listener
  worker count overrides: `MURO_HTTP_WORKERS_H1`,
  `MURO_HTTP_WORKERS_TLS`, `MURO_HTTP_WORKERS_H2C`, and
  `MURO_HTTP_WORKERS_H2`, and matching flags `--workers-h1`,
  `--workers-tls`, `--workers-h2c`, and `--workers-h2` (range 1..64).
  The default stays one worker per CPU in the affinity mask,
  overridden for all listeners by `MURO_HTTP_WORKERS` or `--workers`.

## 0.3.3 - 2026-12-14

No breaking changes.

- HTTP/1.0 and HTTP/1.1 accept an absolute-form request-target whose
  scheme is `http` or `https`, written as `http://` or `https://`.
  Handlers, the router, and `req->target`, `req->path`, and
  `req->query` see that URI's path and query. An empty path is `/`.
  The URI authority is the effective host: `muro_http_header_find`
  of `Host`, and the value `muro_http_header_at` returns for a `Host`
  field, are that authority. An empty port is omitted, so
  `http://h:/a` and `http://[::1]:/a` yield `h` and `[::1]`. A `Host`
  field that fails the host grammar is still 400. Userinfo, an empty
  authority, a port above 65535, a fragment, and an `http` or `https`
  target that is not `scheme://authority` are 400, except an
  authority-form `CONNECT` whose host is named `http` or `https`
  (`CONNECT http:80`, `CONNECT https:443`, `CONNECT HTTP:80`). That
  target stays raw. `CONNECT` with an absolute-form target is 400.
  Other schemes stay raw request-targets. Origin-form, asterisk-form,
  and HTTP/2 are unchanged.

## 0.3.2 - 2026-12-12

No breaking changes.

- The arena example serves `GET /delay/{ms}`, which HttpArena's
  `async` profile uses. It answers 200 as `text/plain` with `ms` as
  the body after `ms` milliseconds, using `delay_ms`, so the host
  parks the connection on its timer and serves nothing else on it
  meanwhile. `/delay/0` answers at once. `ms` is decimal digits up
  to `MURO_HTTP_DELAY_MAX_MS` (600000). Anything else, including
  `/delay` and `/delay/` with no value, is 400, and any other method
  is 405 with `Allow: GET`. HTTP/2 does not defer a response, so over
  HTTP/2 only `/delay/0` is answered.

## 0.3.1 - 2026-12-09

No breaking changes.

- `muro_http_body_take` reads a buffered or streamed body into a
  heap buffer the caller frees. The read stops at the caller's cap.
  A longer body returns -2. `muro_http_body_discard` reads a
  streamed body and drops it. A buffered body stays in `req->body`.
  Body limits and framing are unchanged.
- The arena example reads POST bodies through the request accessors.
  `/baseline11` uses `muro_http_body_copy` for a short body and
  `muro_http_body_take` when the body is streamed or does not fit
  that buffer. `/echo` uses `muro_http_body_take`. `/spec/headers`
  uses `muro_http_body_discard`.
- A plaintext HTTP/1.1 short read no longer does a second read to
  look for a half-close. The wait reports a half-close it has
  already seen, and one it has not seen yet arrives as its own
  event. Responses are unchanged. TLS still reads while a later
  record is pending.

## 0.3.0 - 2026-12-09

**Breaking:** `OPTIONS *` is now decided by the router book, and the
host sends that response before the
application handler, with 204 and `Allow: GET, HEAD, POST, PUT,
DELETE, OPTIONS, PATCH`, and the connection stays open. Previously
the request reached the application handler, and the response
depended on the application. The arena example rejected a target
that does not start with `/`, so the status was 400 and the host
closed the connection. The hello example answered 405 with body
`method\n`, and the host closed. The stream example answered 200
with `Allow` of the seven methods and kept the connection. A caller
that wants that handler path sets `MuroHttpConfig.options_star` to
its own handler. The new `MuroHttpConfig` and `MuroHttpRequest`
fields are appended.

- A router (`priv/muro/http/router.muro`, `c/router.c`) matches
  method and path: static segments, `:name` parameters, and a final
  `*` catch-all. The book returns the route, parameter spans into
  the path, and the methods registered for that path. 404 when no
  path matches. 405 carries `Allow` from those methods, or the
  header block the route registered. `HEAD` is added at
  registration when the caller asks, not inside the match.
  Patterns are not percent-decoded. See `docs/routing.md`.
- Middleware (`priv/muro/http/pipe.muro`) is an ordered pipeline
  around the router or one route. Befores run in registration
  order, afters in reverse. A before can short-circuit. An empty
  list does not enter the book.
- Request accessors: `muro_http_param`, `muro_http_query_get`
  (first pair wins, `+` is a space, `%HH` decoded into caller
  storage only when an escape is present), `muro_http_form_get`,
  `muro_http_json_ok`, and `muro_http_body_copy`. Query and form
  decisions are `priv/muro/http/query.muro`. JSON well-formedness
  is `priv/muro/http/json.muro`.
- `OPTIONS *` is 204 with `Allow` of the seven known methods,
  from the router book, before the application handler. The
  connection stays open. `options_star` replaces that response.
  `GET *` stays malformed.
- `--h2-prior-only` and `MURO_HTTP_H2_PRIOR_ONLY` (0 or 1, default
  0) make a cleartext listener HTTP/2 prior knowledge only. The
  decision is `clearOpen` in `priv/muro/http2/h2.muro`. On that
  listener an invalid preface, or a preface prefix ended by EOF or
  the idle timeout, is `GOAWAY` with `PROTOCOL_ERROR`. A shared
  listener still treats those bytes as HTTP/1.1. The arena h2c
  port (8082) uses the flag. 8080 stays shared.
- The arena binary registers its routes on the router and reads
  `a`, `b`, `m`, and the JSON count through the request API.

## 0.2.2 - 2026-12-07

No breaking changes. Everything below is additive or internal, so a
caller needs no change.

- HTTP/2 response header fields are indexed in the HPACK dynamic
  table. This is visible on the wire: a client now receives repeated
  `content-type`, `content-encoding`, `vary`, `cache-control`,
  `etag`, `last-modified`, `server`, `accept-ranges`,
  `x-content-type-options`, `content-length` and `date` fields as
  dynamic table references, typically one octet each (an index above
  127 takes more), after the first response on a connection. Before,
  `content-type` and `date` were already indexed this way, and the
  other fields listed here were literals. `set-cookie`,
  `cookie` and `authorization` stay literals that are never
  indexed. A conforming decoder needs no change. On the static
  HTTP/2 profile h2load reports header space savings of 96.16%,
  where the previous encoding gave about 40.7%.
- The HTTP/2 host keeps one response header block per header shape
  (status, content length text and extra fields), 64 shapes per
  connection, and stores the block without `date`. A response whose
  shape is stored copies the block and appends the date as one
  indexed octet. When a new date is the only new dynamic table entry
  and nothing is evicted, the stored blocks have their dynamic
  indexes moved up by one, so the other shapes stay valid. Otherwise
  the stored blocks are dropped. A changed
  `SETTINGS_HEADER_TABLE_SIZE`, a pending dynamic table size update
  or a stored block that cannot be rewritten (a Huffman-coded string
  literal) also drops them, and a stored block is never reused after
  that. On the static profile 91.6% of encodes hit a stored block.
- `tls_write` calls `SSL_write_ex` until the span is accepted or a
  call fails, and returns the accepted prefix when a later call
  fails, so a partial TLS record no longer ends a write early.
- The HTTP/2 host advances a cursor over its output buffer after a
  partial write and over its input buffer after parsing, instead of
  moving the remaining bytes with `memmove` each time. A buffer is
  compacted only when the next append would pass its allocation.
  The pump does not start another frame while earlier output is
  still unwritten.
- New public function `muro_http_watch_fd(fd, fn, user)` in
  `muro_http.h` adds one extra file descriptor to a worker's poll.
  `fn` runs when the fd is readable, and also when a full event
  batch could have hidden it, before sockets in that batch are
  served. The host does not close the fd. It returns 1 when the call
  armed the fd, 0 when this serve already watches that fd and
  callback, and -1 outside `muro_http_serve` or when the poll
  rejects the fd. The static cache uses it to drain its inotify
  fd from the event loop instead of reading it on every request.

- `c/muro-arena` stays up when it is PID 1 of a container. Each
  listener group recorded its parent's death with
  `prctl(PR_SET_PDEATHSIG, SIGTERM)` and then exited when
  `getppid() == 1`. With the arena binary as the container's
  entrypoint, the supervisor is PID 1, so every listener exited at
  once and the container stopped with status 1 and no output. The
  supervisor now saves its own PID before it forks, and a listener
  exits only when `getppid()` differs from that saved PID.
- TLS 1.3 prefers `TLS_AES_128_GCM_SHA256`, then
  `TLS_AES_256_GCM_SHA384`, then `TLS_CHACHA20_POLY1305_SHA256`.
  The server suite order is used. TLS 1.2 keeps the OpenSSL default
  cipher list.

- Static files keep a process-local cache of each file up to 1 MiB
  and of its `.br` and `.gz` siblings, bounded to 32 MiB in that
  process. A hit serves the cached bytes and does not open the file.
  A lookup revalidates the resolved identity (device, inode, mtime,
  size), so a symlink retarget or a hard-link replace is a miss.
  A hit is up to three `fstatat` calls; a sibling is skipped when the
  request did not accept that encoding. When the directory watch
  covers the entry (regular files, one link, not symlinks) the
  server trusts the watch and skips those calls until one second
  has passed since the last check. At the end of that interval the
  entry is checked again by comparing the device, inode, mtime (to
  the nanosecond the filesystem keeps) and size of the file and of
  each encoding in use. A change that alters one of those fields,
  such as a replace made through a filesystem that sends no inotify
  event, is therefore served fresh within one second. A rewrite that
  keeps all four fields is not caught by the interval: the same size
  with an mtime set back to its old value, or a rewrite inside one
  mtime tick on a filesystem with coarse timestamps. A local
  watched file still drops from the cache on its inotify event. An
  interval of 0 trusts the watch until it is drained and does not
  check on a timer. The inotify fd is
  drained when the worker poll reports it readable, and when an
  event batch is full, before sockets in that batch are served.
  A symlink, a link
  count above 1, and an entry whose watch could not be armed still
  use `fstatat` on every lookup. When no inotify fd can be opened,
  every lookup uses `fstatat`. An inotify queue overflow
  drops every entry and every watch, then re-arms the root watch.
  A nameless directory event is ignored and does not read the event
  name.
  Linux also drops an entry when a directory watch sees the file, a
  sibling, or the directory itself change, and frees a watch the
  kernel has dropped so a later store can add it again. A larger
  file is still streamed with `pread`. HTTP/2 pulls
  a response body into the next DATA frame, sized by the peer max
  frame and the connection and stream windows. It does not buffer
  the whole pull, and `max_body` does not limit it. `HEAD` carries
  `content_length` on its own pull state. The host does not call
  `pull` for `HEAD`. A pull allocation failure is 500. The cache
  and handler live in `static_serve.c` and are used by `c/muro-static`
  and `c/muro-arena`.

## 0.2.1 - 2026-12-06

- Pin muro `0.26.11` (`{:muro, "~> 0.26.11"}` in `mix.exs`,
  `muro: "0.26.11"` in `muro.exs`; `mix.lock` names Hex `0.26.11`)
  and regenerate every book. The header stamp is 0.26.11.

- The header block limit and the buffered body limit are `headerLimit`
  and `bodyLimit` in `priv/muro/http/limits.muro`. Both default to
  16384. A host that wants other values replaces that file before
  check and emit. `gt16384` stays the body predicate: true when the
  length is past `bodyLimit`. A header block past `headerLimit` is
  still malformed, and the 431, 414, 400, 501 split is the same scan
  of the first `headerLimit` bytes. A body of `bodyLimit` bytes stays
  buffered. A declared body one byte past `bodyLimit` is streamed by
  the host when that length is within `--max-body`. Above
  `--max-body` (8 MiB by default) the host answers 413 at the
  headers and does not read the body, whatever `bodyLimit` is.
  Exactly at either limit is legal. Stock evidence pins the default
  thresholds when its expected result depends on `headerLimit` or
  `bodyLimit` still being 16384. A host with other limits strips
  every evidence declaration from `request.muro` and `step.muro`
  before `muro.check`, the way `test/limit_edges_test.exs` does, and
  then checks its own edges at the chosen limits. For reference, the
  stock declarations that write the default thresholds as 16384,
  16385, or a slice of 16385 bytes are, in `request.muro`,
  `stream-take-hi`, `stream-end-hi`, `stream-take-edge`,
  `stream-end-edge`, `stream-take-lf`, `framed-end-at-stream`,
  `framed-end-hs-stream`, and the `streamOpen` and `streamByte`
  fixtures with `frame-stream-stable`, `frame-stream-end`,
  `frame-stream-byte-stable`, and `frame-stream-byte-end`; and in
  `step.muro`, `streamBuf` with `stream-open`, `stream-413`,
  `stream-peer-reply`, `stream-peer-done`, `cl-of-stream`,
  `read-stream-stable`, `read-stream-end`, `status-he-stream`, and
  `status-he-stream-at`, and `capLine`, `capHdr`, and `capHdrDone`
  with `cap-line-501`, `cap-hdr-431`, `cap-line-short`,
  `cap-line-done`, `cap-hdr-done`, `headers-end-431`,
  `cap-hdr-done-431`, `read-cap-stable`, `read-cap-end`,
  `read-cap-done-stable`, and `read-cap-done-end`.

- The JSON handler serializes each response with one capacity check,
  digit-pair integers, and a per-string escape flag recorded when the
  dataset is loaded. The JSON text is not cached. A product that does
  not fit in 64 bits is still 400. Gzip uses libdeflate when
  `pkg-config --exists libdeflate` succeeds. `LIBDEFLATE_CFLAGS` and
  `LIBDEFLATE_LIBS` override that result. `LIBDEFLATE=0` keeps the
  zlib path. `gzip_level` 1..9 is the libdeflate level, or the zlib
  level on the fallback. The default stays 1. Item and string size
  bounds add saturating at SIZE_MAX. After a serialize, a debug
  assert checks that the write cursor stayed inside the reserved
  bound. On one sitting of the
  json-comp mix (512 connections, 4 load threads, 4 workers, 5 seconds,
  25 requests per connection) libdeflate level 1 had the highest
  requests/s divided by bytes per response squared. Higher levels
  wrote a smaller body and a lower score.

  | compressor | level | requests/s | bytes/response | score |
  | --- | --- | --- | --- | --- |
  | zlib, previous serializer | 1 | 24599 | 1682 | 8.69e-3 |
  | libdeflate | 1 | 61094 | 1561 | 2.51e-2 |
  | libdeflate | 2 | 42629 | 1546 | 1.78e-2 |
  | libdeflate | 3 | 41738 | 1508 | 1.84e-2 |
  | libdeflate | 4 | 43662 | 1486 | 1.98e-2 |
  | libdeflate | 5 | 38853 | 1418 | 1.93e-2 |
  | libdeflate | 6 | 36728 | 1409 | 1.85e-2 |
  | libdeflate | 7 | 36107 | 1402 | 1.84e-2 |
  | libdeflate | 8 | 33328 | 1395 | 1.71e-2 |
  | libdeflate | 9 | 32828 | 1395 | 1.69e-2 |

  A later sitting of the same mix, three runs back to back at level 1:
  muro-json median 29048 requests/s at 1682 bytes/response before this
  change, and 70367 requests/s at 1561 bytes/response after.
  muro-arena median 29053 requests/s at 1682 bytes/response before,
  and 68218 requests/s at 1561 after. Serializer time was 24326 ns
  per call before and 2862 ns per call after.

- `c/muro-arena` (`examples/arena/arena.c`) is the one binary an
  HttpArena entry builds. It listens on 8080 and 8082 (plaintext
  HTTP/1.1 and HTTP/2 prior knowledge, gzip), 8081 (TLS, ALPN
  `http/1.1` only, gzip off), and 8443 (TLS, ALPN `h2` then
  `http/1.1`, gzip). Each port is its
  own `muro_http_serve` process group. Routes are lenient
  `/baseline11` and `/baseline2`, `/pipeline`, `/echo`, `/json`,
  `/static`, and `/spec`. Ports, the certificate, the key, the
  dataset, and the static directory are flags or `MURO_HTTP_*`
  variables. A response that already carries `Content-Encoding`,
  including a precompressed static file, is not gzipped again.

- Deferred responses. `MuroHttpResponse.delay_ms` (appended at the end
  of the struct) above 0 makes the host frame the response as usual
  and hold every byte of it until that many milliseconds have passed.
  The step sees an outstanding write, so the books are unchanged. The
  connection is parked with no busy wait: the earliest deadline of a
  per-worker min-heap (`c/host_timer.c`) is the wait timeout, and the
  heap holds at most one deadline per connection, so at most
  `max_conn` per worker. Pipelined responses behind a held one keep
  their order. A peer FIN or reset while held closes the connection
  and drops the response. epoll arms `EPOLLRDHUP` alone, kqueue arms
  `EVFILT_READ` with `NOTE_LOWAT` past any receive buffer and
  `EV_CLEAR`, and Linux poll arms `POLLRDHUP` alone, so peer bytes
  do not wake the wait. poll without `POLLRDHUP` arms `POLLIN` and
  uses `MSG_PEEK`: a FIN on an empty receive buffer cancels the hold,
  and pending bytes drop `POLLIN` until the hold is released. A
  half-close FIN behind unread bytes is then visible only after
  that. A held response never leaves early,
  including on close or drain. `delay_ms` above
  `MURO_HTTP_DELAY_MAX_MS` (600000) is a handler failure. HTTP/2
  streams refuse a deferred response instead of answering early.
  `examples/json` serves `GET /delay/{ms}` for the HttpArena async
  profile. `c/test_timer`, `c/test_delay_host` (book and reference
  steps, poll and native wait), and `c/test_delay.py` run in
  `make c-check`. The per-worker `--max-connections` and
  `MURO_HTTP_MAX_CONNECTIONS` cap is 65536 (was 1024; the default
  stays 128), so one worker can hold the profile's 32,000
  connections. The wait backend's watch table grows to that plus a
  few reserved fds.

- WebSocket on the plain TCP host. `ws_path`, `--ws-path`, or
  `MURO_HTTP_WS_PATH` names one path. After prior knowledge chooses
  HTTP/1.1, a request on that path with `Upgrade: websocket` is
  handed to the existing engine in `c/host_ws.c`. The application
  callback receives each complete text or binary message.
  `examples/json` echoes at `/ws`. A TLS listener ignores `ws_path`.
  Ingress scanning is linear in the frame count, and messages are
  delivered between reads. An upgrade that arrives while an earlier
  response is still flushing is taken once the connection is quiet.
  An idle open socket sends Close 1001 with reason `idle timeout`
  and waits two seconds for the peer Close. `--ws-max-message` and
  `MURO_HTTP_WS_MAX_MESSAGE` cap the largest message and the largest
  frame (default 64 MiB). `c/test_ws` and `c/test_ws_host.py` run in
  `make c-check`. `make c-ws-autobahn-main` runs the Autobahn
  fuzzingclient against that `/ws`.

- An HTTP/1.1 read is memoized on the request frame. The frame is
  the request's own bytes when the request is finished and bytes
  remain after it. A short body, an open header, a streaming body,
  and a request that fills the buffer stay keyed on the whole slice.
  A pipelined request therefore hits the same memo entry as that
  request sent alone. `frameEnd` in `request.muro` is that cut. The
  connection step still records whether bytes follow the frame, so
  a lone request is not replayed as a pipelined one.

- A peer half-close that arrives with a read of complete pipelined
  HTTP/1.1 requests no longer drops the requests behind the first.
  The host steps those bytes first and delivers the close after
  the responses are written.

- A cleartext listener serves HTTP/2 when the first bytes of the
  connection are the 24-octet connection preface (prior knowledge).
  A strict prefix waits for more bytes, including a preface split
  one byte at a time. The first octet that breaks the preface
  prefix makes the connection HTTP/1.1, and the buffered bytes are
  parsed unchanged. The connection uses the same `c/host_h2.c`
  engine, handler, body limit, stream limit, and idle timeout as
  TLS HTTP/2. A partial preface that ends or sits idle is not
  HTTP/2. Only prior knowledge is supported. RFC 9113 deprecated
  the HTTP/1.1 Upgrade to `h2c` because that mechanism was not
  widely deployed, and an `Upgrade: h2c` request is ordinary
  HTTP/1.1. There is no flag to turn this off. TLS listeners are
  unchanged. A stream error that follows a peer `RST_STREAM`
  in the same read (`DATA`, a bad `WINDOW_UPDATE`, a frame size
  error) still sends one `RST_STREAM`, never a second, and nothing
  is sent in reply to the peer's `RST_STREAM` alone. `make c-h2spec`
  also runs the default and `--strict` suites against
  `c/muro-hello` and `c/muro-hello-ref`. Both pass 145 of 146
  default cases and 146 of 147 strict cases. The remaining case is
  h2spec 3.5.2, which expects `GOAWAY` for a preface that does not
  match. Those bytes are HTTP/1.1.

- `examples/json` also serves `GET /baseline2?a=&b=`. The body is the
  decimal sum of `a` and `b` as `text/plain`, with no trailing
  newline. `a` and `b` use the same integer rules as `m`. The query
  must contain exactly one of each. A missing or malformed parameter,
  any other key, a duplicate, an empty pair, or a sum that does not
  fit in 64 bits is 400 `bad\n`. Any other method is 405 `method\n`.

- `examples/static/static.c` serves `GET` and `HEAD /static/<name>`
  as `c/muro-static` (plain HTTP/1.1) and `c/muro-static-tls`
  (HTTP/1.1 and HTTP/2 over TLS). The directory is `--static-dir`,
  then `MURO_HTTP_STATIC_DIR`, then `/data/static`. A `.br` or `.gz`
  sibling is chosen from `Accept-Encoding` and sent with the
  original `Content-Type`. A `Range` is always the original file.
  The body is `pread` through `pull`. `MuroHttpResponse.pull_end`
  runs once when the host drops a pull, which is how the file
  descriptor is closed if the client goes away mid-body. There is
  no `sendfile` and no on-the-fly compression. `Accept-Encoding`
  chooses among br, gzip, and identity by q-value, including an
  implicit q=1 for unlisted identity. Linux `openat2` also sets
  `RESOLVE_NO_XDEV`.
- Optional gzip for a buffered handler response. `--gzip` and
  `MURO_HTTP_GZIP` (default off; the environment value is `0` or
  `1`), `--gzip-min-bytes` and `MURO_HTTP_GZIP_MIN_BYTES` (default
  256), `--gzip-level` and `MURO_HTTP_GZIP_LEVEL` (1 through 9,
  default 1). The host compresses after the handler returns, once
  per request, with no cache of compressed bodies. A match sets
  `Content-Encoding: gzip`, leaves `Content-Type` unchanged, and
  lets `Content-Length` follow the compressed size. A strong `ETag`
  becomes weak. `Vary: Accept-Encoding` is sent for an eligible
  response even when the client did not ask for gzip. `HEAD` is not
  compressed. `br` is not implemented. HTTP/2 uses the same rewrite
  on a buffered response. The host links zlib (`pkg-config zlib`,
  otherwise `-lz`).

- `examples/json` serves `GET /json/{count}?m={multiplier}` as
  `c/muro-json` and `c/muro-json-tls`. The 50-item dataset is loaded
  at startup from `/data/dataset.json`, or from `--dataset` /
  `MURO_HTTP_DATASET`. Each response is serialized from that table:
  the first `count` items (`count` is 1..50), each unchanged except
  for `total` = `price * quantity * m`, as
  `{"items":[...],"count":N}` with `Content-Type: application/json`.
  A missing or unusable count or multiplier is 400. Any other method
  on `/json` is 405. Any other path is 404. `c/muro-json-tls` offers
  ALPN `http/1.1` only. The json-tls profile listens on port 8081.
  `c/test_json_arena.py` checks the body, the dataset path, and
  HTTP/1.1 over TLS.

- The C host writes several HTTP/1.1 responses in one `write(2)`,
  or one `SSL_write` under TLS, when those responses were already
  produced from bytes in hand. `StepOut.more` is 1 when the receive
  buffer holds another request past this response and the span is a
  finished buffered response. The batch is at most 16384 bytes and
  32 spans. A single keep-alive response is still written from the
  step's pointer, with no extra copy. Spans larger than the cap,
  `100 Continue`, pulled or streamed bodies, and HTTP/2 are not
  batched. Each request's handler runs once. A short write,
  `EAGAIN`, or a TLS `WANT_*` keeps the unwritten bytes in a
  per-connection tail that is written first and in order, and the
  connection is not read or stepped until it is out. A peer that
  takes nothing for an idle window is closed. `bench/loadgen
  --pipeline N` sends N copies of the request back to back, then
  reads N responses. `c/muro-count` (with `-ref` and `-tls`
  builds) is a test server whose responses number each handler
  run; `c/test_pipebatch` and `c/test_tls.py` use it.

- HTTP/1.1 request validation rejects a `Host` value with userinfo, a
  path, a raw comma, or any other byte outside the host grammar, and
  rejects an empty `Host` on an HTTP/1.1 origin-form request (RFC 9112
  section 3.2). An empty `Host` on asterisk-form, absolute-form, or
  HTTP/1.0 stays legal. A chunk extension is checked against the
  `chunk-ext` grammar and then ignored (RFC 9112 section 7.1.1): a
  bare semicolon, a token that is not `tchar`, or a control character
  is 400. BWS (SP or HTAB) before the first `;` is legal. BWS that
  is not followed by `;` stays 400, including a size line that ends
  after that BWS and a digit after that BWS. Bytes at or above 128
  on the request line are 400. A percent-encoded octet in the target
  stays, including `%C0%AF`.
  `OPTIONS *` stays accepted (RFC 9112 section 3.2.4). A request line
  with no LF in the first `headerLimit` bytes is 414 when that window contains
  a SP, 501 when every byte is `tchar`, and 400 otherwise (RFC 9112
  section 3, RFC 9110 section 9.1). 414 stays reserved for the
  request-target. `capCode` in `priv/muro/http/step.muro` walks that
  window once, and `limit_which` in `c/step.c` shares the split. The
  reference step computes it in C because that is where it already
  chooses 414 and 431.

- The default C HTTP/1.1 step is now the checked book path:
  `c/step_book.c` over the generated slice from
  `priv/muro/http/step.muro`. Every server (`c/muro-hello`,
  `c/muro-httpd`, `c/muro-stream`, and the `-tls` builds) links
  that step. The handwritten step in `c/step.c` remains as
  `c/muro-hello-ref` and `c/muro-hello-ref-tls`, and as the oracle
  `c/test_step_slice` compares the default against. There is no
  runtime switch. `make c-conformance` runs the HTTP/1.1 suite
  against both `c/muro-hello` and `c/muro-hello-ref`.
  `make c-conformance-ref`, `c/test_step_ref`, and
  `make fuzz-smoke-ref` cover the reference step alone.
  `c/check_step_pure.sh` takes `book` or `ref`, and allows the fortified `memcpy_chk` family (used on Darwin) of the libc functions the step may already call. Notes 6 and 7
  (`MURO_STEP_NOTE_COVER`, `MURO_STEP_NOTE_STUCK`) are in
  `c/step.h`, and the host logs them. After a WROTE of a parked
  response, `c/step_book.c` clears `owe` once any status byte has
  left, matching `c/step.c`, so `muro_http_step_close_status` does
  not send a second copy of a committed 500 (or any other owed
  status) that was already written as a span. A status_now close
  (413, 417, 501) also sets `out_off` to 1, matching `hand_status`
  in `c/step.c`. A finished write that then closes clears the send
  cursor, matching `c/step.c`. The `c/test_step_slice` differential
  compares `owe` and `out_off` on every fact, and covers a handler
  that returns 0 with `owe_status` and `close_after` (500 and 200),
  including a short write.
- The reference HTTP/1.1 step (`c/step.c`) now clears the send
  cursor on `MURO_STEP_ACCEPTED`. A later accept after a short write
  used to leave a stale `out_off`, so the send offset of a previous
  connection could leak into the next one.
- An incomplete WebSocket upgrade that reaches the request cap is
  refused with 431. Idle progress is consumed input, written output,
  or a finished TLS handshake: discarded bytes and raw readiness do
  not reset the timer, so a request stuck at the cap or a trickled
  TLS handshake closes in bounded time.
- The C WebSocket echo server advertises only `http/1.1` in ALPN, so
  it never selects `h2` and then drops the connection. An oversized
  frame or message is refused with 1009 as soon as the header is
  parsed, without buffering the payload. Idle is no read and no write
  progress for `--idle-ms`, so a slow echo under backpressure stays
  up and a stalled handshake is closed.
- C WebSocket host. The three WebSocket books are emitted to C
  (`c/generated/ws_utf8.c`, `ws_frame.c`, `ws_upgrade.c`).
  `c/host_ws.c` runs them over held bytes with `request.muro` framing
  the upgrade request: handshake, frame headers, masking rule,
  fragmentation, control frames, UTF-8, and the closing handshake are
  book calls; the C keeps buffers, unmasks, and computes
  `Sec-WebSocket-Accept` with OpenSSL. `c/muro-ws-echo`
  (`examples/ws/echo.c`) is a poll(2) echo server with the same flags
  as the Rust `ws_echo` (`--bind`, `--port`, `--max-message`, TLS),
  plus `--idle-ms` and `--max-connections` and the `MURO_HTTP_*` and
  `MURO_WS_MAX_MESSAGE` environment. `make c-ws-check` (in
  `make c-check`) runs `c/test_ws` and `c/test_ws.py`;
  `make c-ws-sanitize` runs them under ASan and UBSan;
  `make c-ws-autobahn` runs the Autobahn fuzzingclient (docker or
  `WSTEST`).
- C tests `c/test_store` and `c/test_e2e` place their temporary
  files in `TMPDIR` when it is set, and in `/tmp` otherwise.
- WebSocket books (RFC 6455): `priv/muro/ws/utf8.muro` (strict
  RFC 3629 UTF-8, one octet at a time, across fragments),
  `priv/muro/ws/frame.muro` (frame header, masking, control frames,
  fragmentation, Close payload and status codes), and
  `priv/muro/ws/upgrade.muro` (the server side of the opening
  handshake). Emitted to `MuroHttp.WsUtf8`, `MuroHttp.WsFrame`, and
  `MuroHttp.WsUpgrade`, with generated ExUnit suites and
  `test/ws_book_test.exs`. See [docs/websocket.md](docs/websocket.md).

## 0.2.0 — 2026-12-03

- The HTTP/2 concurrent stream limit is configurable and defaults to
  100 (it was a fixed 32). `--h2-max-streams N` and
  `MURO_HTTP_H2_MAX_STREAMS` take 1 through 256, and
  `MuroHttpConfig.h2_max_streams` carries it (`muro_http_config_init`
  sets 100; 0 also means 100; a value outside 0..256 makes
  `muro_http_serve` return -1). Both `-tls` hello servers advertise it in
  `SETTINGS_MAX_CONCURRENT_STREAMS` and refuse the stream past it with
  `RST_STREAM` `REFUSED_STREAM`, because both share `c/host_h2.c`. The
  stream table is now a pointer table of twice the limit (at least 64
  slots) filled on first use, so an idle HTTP/2 connection no longer
  carries room for 64 streams. `host_h2_new` takes the limit as a
  fourth argument. The books are unchanged.
  `c/test_h2_host.c` checks the advertised value (default, 1, 4, 100,
  256), the range, and the refused stream at the cap for 1, 4, 32, 100,
  and 256, then that a later stream is served. `c/test_workers.c` and
  `c/test_serve.c` check the flag, the environment variable, and the
  refused values. `c/test_h2_tls.py` runs the default (101 streams, the
  101st refused), `--h2-max-streams` 1, 4, 32, and 256,
  `MURO_HTTP_H2_MAX_STREAMS`, and the bad flag and environment values.

- Release `0.2.0`. The library version is `0.2.0`.

- Opt-in HTTPS on the C host with OpenSSL. `c/host_tls.c` is a
  non-blocking `SSL` transport inside the existing epoll, kqueue,
  or poll loop: `--tls-cert` and `--tls-key` (or
  `MURO_HTTP_TLS_CERT` and `MURO_HTTP_TLS_KEY`), TLS 1.2 minimum,
  ALPN prefers `h2` and also offers `http/1.1` (a client that offers
  only `http/1.1`, or no ALPN extension, is served HTTP/1.1; a
  client that offers ALPN and shares neither id gets
  `no_application_protocol`), and an exit 2 for a certificate or
  key that does not load or match. `MuroHttpConfig.transport` is NULL on plain
  TCP, so the plain path keeps `read(2)` and `write(2)`. New targets
  `c/muro-hello-tls`, `c/muro-hello-book-tls`, `c-tls`,
  `c-tls-check`, `c-conformance-tls`, and `c-sanitize-tls`.
  Plain binaries do not link OpenSSL. `make c-check` builds the
  `-tls` servers and does not link OpenSSL into the plain binaries.
  A TLS read can wait on a writable socket and a TLS write on a
  readable one; the host arms the matching readiness for both
  (`read_wants_write` and `write_wants_read` on the transport),
  including in streamed body reads. `c/test_transport.c` drives the
  host against a mock transport for those cases and runs in
  `make c-check`.
  `c/test_tls.py` adds 35 HTTPS and ALPN cases per server and runs
  `c/test_conformance.py` over HTTPS (`--tls CERT KEY`, 71/71) and
  plain HTTP (71/71) on both `-tls` builds.

- Add the first slice of a checked HTTP/2 book, `priv/muro/http2/h2.muro`
  (RFC 9113): the connection preface, the frame header decode and
  encode with the reserved bit and the 24-bit and 31-bit limits, the
  frame size limit, the structural rules of every frame type in
  section 6 (padding, priority self-dependency, `SETTINGS` parameter
  bounds, `PUSH_PROMISE`, zero `WINDOW_UPDATE`), the `CONTINUATION`
  field-block rule, the error codes, and the section 5.1 stream state
  machine. Emitted to `c/generated/h2.{c,h}`, `lib/muro_http/h2.ex`,
  and `test/h2_test.exs`. The book proves properties of the stream
  table for every state and event, and `c/test_h2.c` (`make
  c-h2-check`, part of `make c-check` and `make c-sanitize`) compares
  the emitted C with an independent statement of the rules on hand
  vectors and a seeded random sweep.

- Add a checked HPACK book, `priv/muro/http2/hpack.muro` (RFC 7541): the
  prefixed integer with a value limit of 2^32-1 and a cap of five
  continuation octets, the 61-entry static table, the Huffman code with
  the strict section 5.2 padding and EOS rules, the five header field
  representations with index 0, out-of-range index, and size update
  ordering and limit errors, string literal framing, and the dynamic
  table accounting and ring helpers of sections 4.1 and 4.4. Emitted to
  `c/generated/hpack.{c,h}`, `lib/muro_http/hpack.ex`, and
  `test/hpack_test.exs`. The book proves the representation tag
  partition, the size-update and field rules, and the entry overhead and
  eviction lemmas, and `c/test_hpack.c` (`make c-hpack-check`, part of
  `make c-check` and `make c-sanitize`) decodes every RFC 7541 Appendix C
  header block, raw and Huffman, with a ring table and compares
  integers and Huffman against an independent reference on exhaustive
  and seeded random sweeps, with no allocation on the decode and encode
  paths.

- Add `priv/muro/http2/h2sem.muro`, a checked book for HTTP/2
  flow control and field semantics (RFC 9113 sections 5.2, 6.9, and
  8): signed 31-bit windows for `WINDOW_UPDATE` (zero increment and
  overflow, scoped to the connection or the stream), the DATA octets
  that may be sent, DATA received against both windows, and changes
  of `SETTINGS_INITIAL_WINDOW_SIZE` (results stay in [-2^31, 2^31-1], including a lower-bound guard); and a field-block validator for
  requests, responses, and trailers (name and value octets,
  pseudo-header order, role, duplicates and required fields,
  `CONNECT`, `:status`, connection-specific fields, `te`, and
  `content-length` counted against DATA). Emitted to
  `c/generated/h2sem.{c,h}`, `lib/muro_http/h2sem.ex`, and
  `test/h2sem_test.exs`. The host functions do not allocate. The book
  proves the window and field rules for all arguments and holds 199
  closed equations, and `c/test_h2sem.c` (`make c-h2sem-check`, part
  of `make c-check` and `make c-sanitize`) compares the emitted C with
  an independent C reference on hand vectors, boundary sweeps, and
  over a million seeded random cases. See `docs/h2sem.md`.

- Serve HTTP/2 on the C host when TLS ALPN selects `h2`.
  `c/host_tls.c` advertises `h2` and then `http/1.1`. The handshake
  finishes with `SSL_accept` before application data is read.
  `http/1.1`, no ALPN, and plaintext stay on the HTTP/1.1 path.
  `c/host_h2.c` calls the emitted `h2`, `hpack`, and `h2sem` books
  for the preface, frame checks, stream states, HPACK (including
  the dynamic table), flow-control windows, and RFC 9113 section 8
  header checks. The same `MuroHttpHandler` builds the response.
  The connection covers SETTINGS and its ack, PING and its ack,
  WINDOW_UPDATE in both directions, HEADERS plus CONTINUATION,
  DATA limited by the peer frame size and by both send windows,
  RST_STREAM, GOAWAY with the last accepted stream id, and 32
  concurrent streams. A connection error is GOAWAY and then close.
  A stream error is RST_STREAM and the connection stays up. Plain
  binaries still do not link OpenSSL. `make c-check` builds the
  `-tls` servers and runs `c/test_h2_tls.py` (24 cases on each of
  `c/muro-hello-tls` and `c/muro-hello-book-tls`).

- Correct HTTP/2 connection accounting on the C host. A discarded
  field block still updates the HPACK dynamic table. `CONTINUATION`
  honors only `END_HEADERS`. Trailers require `END_STREAM`.
  `HEADERS` on an even stream id is a connection error; `PRIORITY`
  on an even idle stream is ignored. A closed stream id stays
  closed after its slot is dropped. An allocation failure while
  copying a decoded field, building the HTTP/1.1 request image,
  updating the dynamic table, buffering the body, copying the
  handler response, or queueing the response sends `GOAWAY`
  `INTERNAL_ERROR` and the connection stops reading. A body past
  `max_body` is `413` and the connection stays up.

- Add `make c-h2spec` and `c/h2spec.sh`. They run h2spec 2.6.0
  over TLS against `c/muro-hello-tls` and `c/muro-hello-book-tls`,
  the default suite and then `--strict`, with a throwaway
  certificate and an ephemeral port, and fail unless every case
  passes. Both servers pass all 146 default cases and all 147
  strict cases, including under ASan and UBSan. The target needs
  h2spec on `PATH` (or `H2SPEC`) and the openssl CLI, and is not
  part of `make c-check`.

## 0.1.0 — 2026-12-01

- Release `0.1.0`. The library version is `0.1.0`.
- Pin muro `0.22.72` (`{:muro, "~> 0.22.72"}` in `mix.exs`,
  `muro: "0.22.72"` in `muro.exs`; `mix.lock` names Hex `0.22.72`)
  and regenerate every book. That release makes C emit independent
  of the BEAM scheduler count, so the temporary `+S 8:8` pin on the
  CI check job and in `scripts/check-books.sh` is dropped. The
  header stamp is 0.22.72. Emission under `+S 1:1` and `+S 8:8`
  produces the same C. `mix test` passes (207), `make c-check`
  passes, and `c/test_conformance.py` passes 71/71 on `muro-hello`
  and `muro-hello-book`.
- Close the keep-alive `step_book` gap to handwritten C. `step.muro`
  binds header end, method, and version once per buffer, and
  `onBufV` is the clock-free read verdict. `c/step_slice_memo.c`
  remembers that verdict the way `step_memo.c` remembers the
  handwritten step. `c/step_book.c` skips a second capture when
  `prepare_in` already ran, drops the full `BookStep` memset, and
  marks cold paths `noinline`. On omarzo, keep-alive GET `/`,
  c=128, workers 4, epoll, `OPT=-O2`, `taskset` 0–3 / 4–7,
  governor `powersave`, warmup discarded, three 5 s runs per
  sitting, three rotated sittings (27 runs, errors and non2xx 0):
  handwritten C 229371 rps, book with the memo 229671 rps
  (book/C 1.001), book without the memo 208601 rps (0.909). See
  `bench/NOTES.md`.
- Add `.gitattributes` so GitHub Linguist stops counting the
  Python test, bench, and book-check helpers in the Languages bar.

- Refactor the README around a quick start and the published
  23 November 2026 comparison on omarzo. The long core, host,
  example, emit, and check sections move to `docs/`.
- Pin muro `0.22.63` (`{:muro, "~> 0.22.63"}` in `mix.exs`,
  `muro: "0.22.63"` in `muro.exs`) and regenerate. That release is
  on Hex. CI `mix deps.get` resolves it. The committed image is
  generated by that compiler. `mix.lock` names Hex `0.22.63`.
  The C and Elixir bodies of the HTTP books keep the same body
  sha256 as the 0.22.54 image. The header stamp is 0.22.63.
  `MuroHttp.FamilyFsm.Conns` gains `snapshot/1`, which 0.22.55
  adds to a keyed-family dispatcher. The library version stays
  `0.1.0-dev`. On omarzo, keep-alive GET `/`, c=128, workers 4,
  epoll, `OPT=-O2`, `taskset` 0–3 / 4–7, governor `powersave`,
  two sittings (warmup 2 s discarded, three 5 s runs, median).
  Book first: book 208877.85 rps (208826.03 / 208877.85 /
  210409.44), C 229539.89 rps (229601.36 / 229539.89 /
  227993.20). C first: C 235108.56 rps (235240.50 / 235108.56 /
  234069.37), book 204883.62 rps (207107.98 / 204883.62 /
  189695.84). Errors and non2xx were 0. 1-minute load started
  at 2.57 and 2.78 and climbed while the bench ran. The
  pre-#33 published pair was book 164018 rps and handwritten
  C about 211k rps, under a heavier load. The C image body is
  unchanged, so this is the rps A/B the class-scan book did
  not have. No EmitC special case.
- Resume a header scan while the end is unknown. While `hend` is 0,
  `te` and `sawCL` hold a cursor (bit 63 on both words) and `cl`
  holds the content-length accumulator. Each new chunk folds only
  the bytes after the cursor. The blank-line search starts three
  bytes earlier, so a `CRLFCRLF` split across chunks is still found.
  The cursor agrees with a scan from byte 0. A framing fact of 0 or
  1 is not a cursor. When the header block completes, the real
  framing facts replace it. A peer close on a partial header is
  still 400 with those facts cleared.
- `headOk` is no longer a closure call per header byte. It searches
  for LF and colon. The spans between those bytes are class scans:
  `:binary.match` on Elixir and a 256-entry table on C. `hdFold`
  stays the unchecked oracle, and `headOk` agrees with it. Chunk
  trailers use the same tchar and CTL checks as header fields.
- Pin muro `0.22.54` (`{:muro, "~> 0.22.54"}` in `mix.exs`,
  `muro: "0.22.54"` in `muro.exs`) and regenerate. That release is
  on Hex. CI `mix deps.get` resolves it. The committed image is
  generated by that compiler. `mix.lock` names Hex `0.22.54`. On
  the C book host, keep-alive GET,
  mean of 3 reps of 200k, `-O2 -g -fno-omit-frame-pointer`,
  powersave, loadavg 0.86 to 1.60: 8,915 instructions per request
  (8,899 / 8,927 / 8,920). The pre-headOk image was 7,996 and the
  per-byte `headOk` image was 9,284. The 8,000 gate is missed.
- Reject a header block the field grammar forbids, at the same
  `status-malformed` arm as a bad request line (400, close). A field
  name must be a non-empty tchar token, with no whitespace before the
  colon (RFC 9110 5.6.2, RFC 9112 5.1). A field value must not contain
  NUL or any other CTL except HTAB (RFC 9110 5.5), and a bare CR in a
  value is rejected rather than replaced (RFC 9112 2.2). A CTL octet
  on the request line, including NUL in the target, is 400. HTAB and
  obs-text in a value stay legal. The extra walk is the header bytes
  only, after the blank line, so it does not read a Content-Length
  body. An empty field name (`: v`) is now 400 here; Bandit and Cowboy
  still answer 200 to that request. On the C book host, emitted by
  muro 0.22.53 (the C emitter is the 0.22.50 one; that image was
  committed while the pin was 0.22.34, and this repo now pins
  0.22.54), a keep-alive GET moved from 7,996 to 9,284 instructions
  per request (mean of 3 reps of 200k,
  `-O2 -g -fno-omit-frame-pointer`). The 8,000 gate is the cost of
  walking the header once after the blank line. `c/test_step_slice`
  still agrees with the handwritten step (book-cmp 10974).
- Pin muro `0.22.34` from Hex (`{:muro, "~> 0.22.34"}` in
  `mix.exs`, `muro: "0.22.34"` in `muro.exs`), the unboxed C enums
  from [murolang/muro#296](https://github.com/murolang/muro/pull/296),
  and regenerate the books. An all-nullary type such as `Bool`,
  `Status`, `Keep`, `Verb`, `PathShape`, or the decide `StatusCode`,
  `ErrKind`, and `ActKind` is now a by-value C `enum` of its
  constructor tag instead of a pointer to a boxed object. Tags are unchanged: `true` and
  `status-ok` are tag `0`. The C host and drivers read those fields
  directly: `step.c`, `step_book.c`, `host_stream.c`, `view_memo.c`,
  `tag_pin.c`, `examples/challenge/app.c`, and the `test_classify`,
  `test_conn`, `test_scan_cache`, and `test_step_slice` drivers drop
  the `->muro__field_tag` load and the null checks on enum fields.
  The `.muro` books are unchanged. Allocation counts are unchanged:
  `classify` still allocates the one `Classified` result. Measured
  on omarzo against #30 (4 workers, epoll, server on cores 0–3,
  loadgen on 4–7, 200k counted requests, userspace
  `perf_event_open`), the book host went from 20,688 to 14,952
  instructions per request on a one-read GET, 22,554 to 18,906 on
  split headers, and 26,439 to 18,812 on a late POST body; the C
  host stayed within noise (5,860 to 5,989, 12,896 to 11,465, 7,221
  to 7,321). Errors and non2xx were 0 on every counted run. The
  library version stays `0.1.0-dev`. The pin is muro `0.22.34`.
- Persist the first-scan framing facts next to `hend` and skip the
  `framedEndAt` rescan on a later finish. After classify, `St` and
  `Out` carry `te` (1 when Transfer-Encoding is chunked), `sawCL` (1
  when Content-Length was seen), and `cl` (that length, or 0). Those
  facts are recorded only when `endKnown` (`hend` in `(0, sliceLen]`);
  otherwise they stay 0. When `endKnown`, `framedEndAt` trusts those
  stored facts and uses `framedEndHs` without a new `scan`. An
  unknown or past-slice end falls back to one `scan` and ignores the
  stored facts. `finishWrite` still binds that end once. A keep-alive
  tail starts the next request with `hend` and the facts reset to 0.
  Adapter `BookStep` stores `bte`, `bsawcl`, and `bcl`;
  `http_step_still` / `http_step_hand` / `http_step_overStatus` /
  `http_step_framedEndAt` take them; `out_field` 12–14 are the new
  facts (fields 0–11 unchanged). The production book host persists
  them on `HttpStep.{te,sawcl,cl}` through `load_http` / `store_http`.
  Evidence is honest `refl`: GET / short POST / chunked / stream facts
  on classify (`te-of-*`, `sawCL-of-*`, `cl-of-*`), `facts-idle`
  (`te` of the idle constructor), and `facts-pipe-done` /
  `facts-pipe-done-cl` (`te` and `cl` of a GET-then-GET pipelined
  idle; `pipe-done` is `pipeTail ≡ idle`), plus `framedEndHs` of
  those same requests, and `framedEndAt` falling back on an unknown
  or past-slice end even when the stored facts are wrong. No specs
  were weakened. `book_is` compares fields 12–14. Book keep-alive
  and pipeline cases in `c/test_step_slice.c` are GET then GET, so
  they check idle facts stay 0 and that a pipelined GET then GET /x
  rebinds `hend` after the buffer slides; they do not by themselves
  catch a leaked non-zero `te`, `sawCL`, or `cl`.
  `carry_header_end_book` checks a short POST carries `sawCL`/`cl`
  on the book's `Out` and `BookStep`. A C test ignores wrong facts
  when the end is unknown or past the slice. `./c/test_book_host`
  checks the production host: a short POST carries `sawCL`/`cl` into
  the body step, a chunked request carries `te=1`, a Content-Length
  POST then GET keep-alive clears the non-zero facts on idle and
  rebinds them on the next GET, and a pipelined chunked POST then
  GET /x clears `te` and rebinds after `consume()`.
  `mix muro.check --fuel 5000000` on `request.muro` and
  `step.muro` reports `All terms check`. `./c/test_step_slice` is
  scripted 535, book-cmp 10971, book-skip 0, quiet-read-shut 74.
  `c/muro-hello` and `c/muro-hello-book` each pass 71 conformance
  cases. Versus `origin/main` the book adds 18 evidence theorems on
  `step.muro` (204 total) and 8 on `request.muro` (114 total). On
  omarzo, instructions/request (user-space `perf_event_open`, 200k
  keepalive, workers 4) went from 41757 to 20721 on a one-read GET,
  41943 to 21999 when headers were split over three reads
  (`--split-headers=200`), and 55025 to 26282 on a late POST body
  (`--split-body=200`). The C server stayed at 5879 / 12147 / 6881
  (main binary). Median of five interleaved sittings (each sitting is
  the median of three 5 s keepalive runs, `c=128`, workers 4,
  `taskset` 0–3 / 4–7, governor `powersave`): book 125030 rps to
  164018 rps on GET (1.312×), 79846 rps to 89171 rps on split headers
  (1.117×), and 87048 rps to 113048 rps on the late POST body
  (1.299×). Load was high during the rps sittings (1-minute load
  often 14–29); the instruction counts are the tighter comparison.

- Pin muro `0.22.33` from Hex (`{:muro, "~> 0.22.33"}` in
  `mix.exs`, `muro: "0.22.33"` in `muro.exs`), the work-saved
  inliner and known-dead-arm specialization from
  [murolang/muro#295](https://github.com/murolang/muro/pull/295),
  and carry the end-of-headers offset in `step.muro` state. `St` and `Out` gain
  `hend`. `0` means unknown; a complete header block is never at
  offset `0`. `rememberEnd` records `headerEnd` once headers are
  done. `onBuf` binds one `scan` and that stored end, then uses
  `statusOfAt`, `policyHs`, `wantContHs`, `headerEndAt`,
  `chunkScanAt`, and `framedEndAt` so later steps do not walk the
  header block again. `finishWrite` of a keep-alive uses the old
  request's `hend` to split the tail, then resets `hend` to `0` for
  the next request. Adapter `BookStep` stores `bhend`,
  `http_step_still` / `http_step_hand` / `http_step_overStatus`
  take it, and `out_field` 11 is `hend` (fields 0–10 unchanged).
  The production book host (`muro_http_step` in `c/step_book.c`,
  used by `c/muro-hello-book`) persists that end: `HttpStep` has
  `hend`, and `load_http` / `store_http` copy it to and from
  `BookStep.bhend`, so a later step on the same request reuses
  the stored end. `headerEndAt`, `headersDoneAt`, and
  `rememberEnd` take a stored end only when it is in `(0, sliceLen]`
  (`endKnown`); a value past the slice falls back to a fresh fold.
  The adapter clears `hend` (via `finishWrite`, then `remember`)
  before `consume()` slides the buffer. `book_is` in
  `c/test_step_slice.c` compares field 11 (`Out.hend`). Keep-alive
  and pipeline cases assert idle `hend == 0` and that a pipelined
  GET then GET /x rebinds after the buffer slides (a stale first
  end would still fall inside GET /x). A C test mirrors
  `header-end-at-past`: a stored end past the slice is ignored.
  `carry_header_end_book` covers the book's `Out.hend` and
  `BookStep.bhend` (this file's handwritten host does not write
  `HttpStep.hend`). `./c/test_book_host` checks the production
  host: a short POST carries `hend` into the body step, keep-alive
  idle clears it and the next GET rebinds it, the same pipelined
  pair rebinds after `consume()`, a past-slice stored end folds
  again, and a `Connection: close` finish skips consume (`keepHand`
  forces keep 1, so `finishWrite` takes quiet and does not classify
  an unconsumed tail). `mix muro.check --fuel 5000000` on `request.muro` and `step.muro`
  reports `All terms check`. `./c/test_step_slice` is scripted 535,
  book-cmp 10971, book-skip 0, quiet-read-shut 74. `c/muro-hello`
  and `c/muro-hello-book` each pass 71 conformance cases. Versus
  `origin/main` the book adds 4 evidence theorems on `step.muro`
  and 9 on `request.muro`, 186 and 106 total. On omarzo, median of
  five interleaved sittings (each sitting is the median of three
  5 s keepalive GET runs, `c=128`, workers 4, `taskset` 0–3 / 4–7,
  governor `powersave`), comparing the 0.22.32 pin-only book
  against the first header-end book plus the C server: book
  108758.10 rps to 95873.98 rps (0.882×, paired 0.831–0.894), C
  184889.64 rps to 189921.83 rps (1.027×, within load noise). The
  C/book gap went from 1.700× to 1.981×. Profile (user-space
  `perf_event_open`, 200k keepalive GET, workers 4): the
  header-end book did 59645 instructions/request vs 44105 for the
  pin (1.35×). A tight `stepFact` loop showed the same two `scan`
  calls but 5 `crlfFold` walks per request vs the pin's 2. Root
  cause: `onBuf` passed the incoming `hend` (0 on a keep-alive
  GET) into `statusOfAt` and only then called `rememberEnd`, so
  every `headersDoneAt` / `headerEndAt` took the unknown-end arm
  and the emitter did not hoist `headerEnd`. `reqCompleteHs` also
  used `bodyShortSt` (always `headerEnd`). `finishWrite` called
  `framedEndAt` twice in the pipelined arm. The follow-up binds
  `headerEnd` once (`storedEnd`), calls `rememberEnd` before
  `statusOfAt`, uses `bodyShortAt` in `reqCompleteHs`, and binds
  `framedEndAt` once in `finishWriteAt`. After that, the
  microbench is 1 `crlfFold` per request (and 22397 inst vs the
  pin's 23824). Server-level inst/request fell to 54786 (1.24×
  the pin). A second five-sitting A/B of that fix (10:11–10:17 AM
  CST, load 2 rising into the 20s–40s): book 122214.11 rps to
  110691.92 rps (0.906×, sittings 0.833–0.910), C 208177.53 rps
  to 223312.48 rps (1.073×, load noise). The remaining gap is the
  still-larger generated C (`onBuf` / `onBufScan` each ~14k, a
  25k `readFact` that inlines `onBuf`, book text +13%): the `*At`
  helpers still compile the unknown-end arms into the keep-alive
  path, and the emitter inlines those large terms. A muro emitter
  change that did not inline above a size, or that specialized
  `headerEndAt` when `hend` is already bound nonzero, would
  shrink that path. Errors and non2xx were 0 on every run.
  `c/step.c` and `c/host.c` are unchanged. The library version
  stays `0.1.0-dev`. The pin is muro `0.22.34`.
- Chunked request bodies, `Expect: 100-continue`, an open streamed
  body, accept during a write or while idle, and a body-reader
  override of 400 or 413 are decided in `priv/muro/http/step.muro`.
  The book scans chunk framing (`chunkScan`): a bad size is 400, a
  size or total past max is 413, a finished body is a handler span,
  and a peer close before the last chunk is 400. A chunked TRACE is
  501 before that check. Book phase 6 owes the 100 interim (span 6)
  while the body is short. Phase 8 is that interim after the peer
  has closed. Phase 7 is the read after it was sent. A body already
  buffered, HTTP/1.0, HEAD, and a policy status do not owe it. An
  open streamed body is the handler reply at the request keep
  (`stream-open`); the adapter sets `hclose` when that body stays
  open and the response does not pull it. Accept during a write or
  while idle is a fresh read and drops the carried deadline.
  `overStatus` owes 400 and 413. Any other override is `cover` 1
  and the adapter shuts with note 7. The harness compares the
  adapter with `muro_http_step` on these paths, and the sweep
  reaches chunked bodies, a streamed body at a large max, and
  `ACCEPTED`. Every `cover` 1 in the sweep fails it. A quiet
  close must leave the image `CLOSED`, except a later fact after
  `status_now`, which the host answers from `PEND_SHUT` with its
  image still `READ`: the harness accepts `READ` only there, with
  `PEND_SHUT`, `close_conn` 1, no interest, no `status_now`, and no
  bytes, and counts those steps (`quiet-read-shut`). `book-skip` is 0. `c/muro-hello` and
  `c/muro-hello-book` each pass 71 conformance cases.
  `make c-conformance-book` runs the book server and is not part of
  `c-check`. Versus `origin/main` the book adds 44 evidence
  theorems and removes 5, a net of +39, 182 total. Not claimed
  here: fuel, the host's deadline decision, the follow-up write
  after accept during a pending interim, a completing read that
  arrives while that interim is still outstanding and the buffer
  was not empty, and a response pull that leaves the request body
  open. `c/step.c` and `c/host.c` are unchanged. The library
  version stays `0.1.0-dev`. The pin stays muro `0.22.24`.
- `hand` decides the handler paths the book left open: `close_after`,
  a 4xx or 5xx, a handler 500 (`owe_status`, book phase 5, the image
  stays in handle), and a pulled body (span 3 content-length, 4
  chunked, 5 close-delimited). `cover` stays 0 on those paths. A
  buffered body that does not fit shuts in handle, or parks a 500
  with `keep` 1 when `owe_status` is set. The opt-in adapter admits
  each fact through `proto_admit`, with the same phase, status, and
  reply `c/step.c` passes, and note 1 on a refusal. The slice harness
  compares that session with the host. `c/muro-hello-book` passes 65
  conformance cases and fails the six `cover=1` ones. Versus
  `origin/main` the book adds 17 evidence theorems and removes none,
  143 total. Not claimed here: fuel, the 100 Continue span, and the
  host's deadline decision (`on_tick` compares the clocks). The
  adapter checks a refused handler before `host_in_after`, as
  `c/step.c` does. The harness compares a plain refusal
  (`hand-refuse`) and asserts the invariant note 7 apart from the
  cover note 6. `c/step.c` and `c/host.c` are unchanged. The library version stays
  `0.1.0-dev`. The pin stays muro `0.22.24`.
- A second `ACCEPTED` on a live slot frees the previous `Proto`
  before `proto_begin`. `c/step_book.c` owns the recv buffer and
  the consume, calls the handler and `host_copy_response`, and
  feeds `http_step_stepFact`. `cover=1` fails closed with note 6
  and does not call `c/step.c`. The production host still calls
  `c/step.c`. `c/muro-hello-book` is the opt-in link
  (`-DMURO_STEP_BOOK`). Bytes during a write park the same span.
  A wrote or a failure while reading or idle stays on that phase.
  A within-max streamed body on a peer close is the handler span
  with `keep` 1 (`stream-peer-reply`, `stream-peer-done`). The
  slice harness requires `Connection: close` on a fresh keep-1
  reply, and it keeps the parked keep-alive bytes when the peer
  drops during that write. Versus `origin/main` the book adds 7
  evidence theorems and removes 5, a net of +2, 126 total. The
  library version stays `0.1.0-dev`. The pin stays muro `0.22.24`.
- `priv/muro/http/step.muro` decides the write side of one HTTP/1.1
  connection as well as the read. 414 and 431 are owed spans. A
  full `WROTE` and a short `WROTE` share one rule: `left` stores
  the remainder, and a later stale `owed` does not move it.
  `WRITE_FAILED` closes. Keep-alive (`keep` 0) returns to idle, and
  bytes past the request are classified in that same step, including
  one partial leftover. `Connection: close`, HTTP/1.0, and a peer
  close during the write close instead, and that peer close drops
  a pipelined tail. Accept arms `now+idle` and ignores a carried
  deadline. A write parks with wake 0. `NOW` from read or idle
  closes without comparing the clocks. `c/test_step_slice` compares
  the book with `c/step.c` on those paths and sweeps small fact
  sequences, including a `Connection: close` GET, two pipelined
  GETs, and a streamed body. The completing write is given only the
  unconsumed slice. Passing the original two-GET buffer again is
  outside that contract. `c/step.c` and `c/host.c` are unchanged.
  The generated step is not the function the host calls: it does not
  render, run the handler, or own the buffers. A finished buffered
  request on a peer close is a handler span with `keep` 1, and the
  completing write closes (`fin-get-reply`, `fin-body-reply`,
  `idle-peer-get`). `cover` 1 is outside this slice: chunked, 100
  Continue, a streamed body whose Content-Length is within max
  while the peer is still open (the host pulls it), a wrote or a
  failure while the connection is reading or idle (book phase 0 or
  book phase 4), bytes or accept during a write, and accept while
  idle. Not claimed here: a pulled body, fuel, a handler 500, and
  the 100 Continue span. Versus `origin/main`, the book adds 17
  evidence theorems and removes 2, a net of +15, 124 total. The
  comparison harness names each `cover=1` reason, checks the host
  on that path, and compares status text, `keep`, span, phase, and
  the first-park length on covered steps. The library version stays
  `0.1.0-dev`. The pin stays muro `0.22.24`.
- Pin muro `0.22.24` from Hex (`{:muro, "~> 0.22.24"}` in
  `mix.exs`, `muro: "0.22.24"` in `muro.exs`), after merging `#20`.
  `priv/muro/http/step.muro` marks a header block past 16384, and a
  short `WROTE` (`n` below the outstanding span), as outside the
  slice rather than 400 or quiet. Those paths, and a finished
  request on a peer close, are proved `cover=1`. `c/test_step_slice`
  also checks the host: a 414 / 431 write (or `status_now`), never
  a 400, on an oversize header cap, a short write that stays in
  write, `n` above `owed`, `owed` 0, and a zero-length short
  write. After a `status_now` close the handwritten step already
  stays quiet; the stale comment is gone.
  `priv/muro/http/neg/step_span.muro` is refused by
  `mix muro.check --fuel 5000000`, and `test/conn_test.exs` gates
  that refusal with a 120s timeout. `mix muro.gen` refreshes the
  committed C and Elixir headers for 0.22.24. The family FSM
  emitter records departed instances and `skip_below` in
  `lib/muro_http/family_fsm.ex`; `family.muro` is unchanged.
  `test/family_test.exs` uses a fresh creation index after a
  resolved accept, asserts
  `{:error, {:departed, key, index}}` on a repeat, and covers
  `skip`, `skip_below`, and `drop_key`. The other generated files
  only change the 0.22.24 banner. The library version stays
  `0.1.0-dev`.
- `bodyView` keeps the in-buffer offset of an empty body, including
  `Content-Length: 0`, on a memo hit. A later call with the same
  bytes in a new buffer points into that buffer, not at the
  process-wide empty sentinel. The library version stays
  `0.1.0-dev`.
- `render_direct` refuses a response whose piece lengths do not fit
  in `size_t`, instead of wrapping the total and writing past the
  caller buffer. `sess_key_of` asserts that the session state has
  one slot, which is the only slot it keys. The fuzzer links the
  patched connection book and the scan, step, and view memos, the
  same objects the server runs. The library version stays
  `0.1.0-dev`.
- `priv/muro/http/step.muro` checks a read slice of one HTTP/1.1
  connection: the request line, the headers, a Content-Length body,
  and the 400 / 413 / 417 / 501 close while that read is still open.
  `mix muro.gen` emits `c/generated/step_slice.c`. `c/step.c` stays
  the function `c/host.c` calls. `c/test_step_slice` compares the
  two on that slice. After the book closes, a later fact returns
  no span. `priv/muro/http/neg/step_span.muro` claims a span after
  the 413 close. `mix muro.check --fuel 5000000` on that file
  refuses it. `mix test` does not load it. After a handwritten
  `status_now` close, `c/step.c` now also returns close with no
  new span, and the driver requires both sides to stay quiet.
  414 and 431, 100 Continue, chunked bodies, pipelining, pulled
  bodies, idle `MURO_STEP_NOW`, short writes, keep-alive consume,
  fuel, and a handler 500 are not in the slice. The library
  version stays `0.1.0-dev`.
- Pin muro `0.22.19` from Hex (`{:muro, "~> 0.22.19"}` in
  `mix.exs`, `muro: "0.22.19"` in `muro.exs`). The library version
  stays `0.1.0-dev`. There is no path dependency. `mix muro.gen`
  rewrites the committed C and Elixir headers for that pin. The
  books are unchanged. 0.22.15 through 0.22.19 do not change the C
  emitter this tree uses.
- Closing an epoll connection always drops the cached interest for
  that fd, even when `EPOLL_CTL_DEL` fails. A reused fd with the
  same interest then gets a real `ADD` instead of a silent stall.
  The library version stays `0.1.0-dev`.

- CI type-checks the unique books as a matrix of GitHub-hosted
  jobs, then `mix muro.gen --check --skip-check` compares the
  committed files. A cache keyed on `mix.lock`, `muro.exs`, and
  `priv/muro/` skips the matrix when those inputs have not
  changed. The `check` job also runs `make c-conformance`. The
  `asan` job, already epoll under ASan and UBSan, runs
  `make c-conformance` on the sanitized `c/muro-hello`. A `fuzz`
  job runs `make fuzz-smoke` (45 seconds). `make books-check` is
  the local form of the typecheck plus the byte comparison.
  The library version stays `0.1.0-dev`. The pin stays muro
  `0.22.14`.
- After the step has closed the connection, a later fact returns
  close with no new span. 413, 417, and 501 used to classify the
  same buffer again and write a second response.
  `examples/adapter/mem.c` checks those paths. The library version
  stays `0.1.0-dev`. The pin stays muro `0.22.14`.
- `make fuzz` builds `fuzz/step_fuzz` with clang, ASan, UBSan,
  and libFuzzer. It drives `muro_http_step` with fact scripts
  seeded from the adapter and protocol tests. It does not change
  `CC` or `c-check`. The library version stays `0.1.0-dev`. The
  pin stays muro `0.22.14`.
- SIGINT and SIGTERM write a self-pipe. A wait that already
  passed the stop-flag check still wakes, and the parent reaps
  on that pipe plus SIGCHLD instead of a blocking `waitpid`
  that can miss the signal. The library version stays
  `0.1.0-dev`. The pin stays muro `0.22.14`.
- `make c-conformance` runs `c/test_conformance.py` against
  `c/muro-hello` on epoll. The library version stays
  `0.1.0-dev`. The pin stays muro `0.22.14`.
- A header block past 16384 bytes is 414 when the request line
  itself passes that cap, and 431 otherwise. A shorter malformed
  request stays 400. `examples/adapter/mem.c` checks the two
  statuses. The library version stays `0.1.0-dev`. The pin stays
  muro `0.22.14`.
- A short write of `100 Continue` keeps a flag for the rest of
  that span. A later hard error closes the connection and does
  not report `MURO_STEP_WRITE_FAILED`. An idle tick while that
  span is still outstanding closes and drops it. `muro_http_step`
  resets its pump budget on every call, so a one-byte write
  window on a large body does not trip the fuse. A short response
  write does not keep the previous idle deadline.
  `MURO_TEST_100_STALL` still clears when the socket already has
  bytes queued. `c/check_step_pure.sh` allows whitespace before
  `(`, rejects a wider set of calls and headers, and checks
  undefined symbols in `c/step.o`. `examples/adapter/mem.c`
  covers those paths. `c/test_http11` waits up to 10 seconds for
  the server to exit, and `c/test_workers` waits up to 10 seconds
  for SIGTERM. A process that has already exited is reaped on
  the next poll. The library version stays `0.1.0-dev`. The pin
  stays muro `0.22.14`.
- HTTP/1.1 for one connection lives in `c/step.c`
  (`muro_http_step`). The socket loop in `c/host.c` is an adapter:
  it reports accepted, bytes already read, a write of `n` bytes, a
  hard write failure, peer close, and the clock, then writes the
  span the step returns. That span points at the connection's send
  buffer, the 100 Continue area, or the close area. The keep-alive
  path does not copy the response a second time. `c/step.c` does
  not call `read`, `write`, `accept`, `poll`, `kqueue`, `epoll`,
  `fork`, or the clock. `make c-check` runs `c/check_step_pure.sh`
  and `c/test_step` (`examples/adapter/mem.c`). The books, the
  admit wall, and `c/host_render.c` stay. Workers, `--wait poll`,
  and the listen backlog stay in the adapter.
  `docs/protocol-backend.md` is the contract. The library version
  stays `0.1.0-dev`. The pin stays muro `0.22.14`.
- The listen backlog is `SOMAXCONN`. On macOS the parent still
  passes accepted sockets with `SCM_RIGHTS`. It retries `EINTR`,
  and a full worker channel blocks the parent until some worker
  can take the fd. The parent scans every live channel again
  after that wait. It does not close an accepted socket because
  the workers are busy, and it keeps its copy until the worker
  acks the receipt. A channel error removes that worker from
  rotation. The parent reaps children with `waitpid(WNOHANG)`. A
  signalled or non-zero worker exit stops the pool, as on Linux.
  A real drop is logged (`handoff drop N: reason`) and the parent
  prints `handoff drops N` when it exits. `MSG_CTRUNC` on the
  worker's `recvmsg` is an error: the fd is not adopted, and a
  complete fd in that buffer is closed.
- kqueue applies one filter per `kevent` and retries `EINTR`. A
  failed second filter is rolled back. If that undo also fails,
  both filters are deleted and the watch row is dropped, so a
  leftover knote cannot outlive the row. A failed delete still
  drops the watch row, so a reused fd number gets `EV_ADD`.
  `poll`, kqueue, and epoll reserve a slot for a due idle tick
  instead of overwriting an fd event. `c/test_poll` checks that
  slot, fd reuse, an injected `EINTR`, a partial kevent change,
  and a failed rollback. `c/test_workers` runs on `poll` and on the native wait.
  It includes a close-mode flood with `workers > 1` and a
  `SIGKILL` of one worker.
- `bench/loadgen` includes `sys/time.h`, defines `_DEFAULT_SOURCE`,
  and sleeps with `nanosleep`, so `make bench/loadgen` builds with
  `-std=c11 -Werror` on Linux. `errors` is the sum of
  `err_connect`, `err_write`, `err_read`, and `err_parse`.
  `make c-check` compiles the tool and does not run it.
- The wait is kqueue on macOS and epoll on Linux. `poll(2)` stays
  compiled and is selected with `--wait poll` or `MURO_HTTP_WAIT=poll`.
  The default is the native backend. The contract stays
  level-triggered: a one-shot deadline, `ms == 0` disarms, a ready
  socket does not move the deadline, and a wait returns at most 64
  events. `poll(2)` still scans from a rotating cursor. kqueue and
  epoll return kernel order and do not invent that cursor.
  `c/test_poll` runs the timer, empty-set, hangup, and scan checks
  on the default backend and on `poll`. Linux `check` and `asan`
  exercise epoll. The macOS job exercises kqueue. Past eight nested
  `muro_http_body_read` calls the wait on that socket is still
  `poll(2)`.
- `MuroHttpConfig.workers` is 1 through 64. The default is 1.
  `--workers` and `MURO_HTTP_WORKERS` set it. `max_conn` stays per
  worker. One worker is the single process and does not set
  `SO_REUSEPORT`. Above that, Linux workers each bind with
  `SO_REUSEPORT`. Other systems bind once in the parent and pass
  accepted sockets with `SCM_RIGHTS`. macOS `SO_REUSEPORT` does not
  load-balance TCP. SIGINT and SIGTERM stop the workers. Each
  worker drains itself. `c/test_workers` checks one worker, two
  workers, the poll fallback, a refused count, and SIGTERM. The
  pin stays 0.22.14. The library version stays `0.1.0-dev`.
- HTTP/1.1 methods. `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`,
  and `PATCH` reach the handler. `OPTIONS *` is in that set. Any other
  method with target `*` is 400. A well-formed method outside the set
  (`TRACE`, `CONNECT`) is 501 and does not reach the handler. A token
  that is not a method is 400. `HEAD` keeps the headers the handler
  built, including `Content-Length`, and the host writes no body.
- Every response carries `Date` in IMF-fixdate. The host caches one
  rendering per second. A handler `Date` is dropped. The library still
  owns `Connection`, `Content-Length`, and `Transfer-Encoding`.
- `Transfer-Encoding: chunked` is a request body. Extensions on a
  chunk size are ignored. Trailers need a colon and are dropped. A
  transfer-coding with a parameter is 400. RFC 9112 7.1 says
  chunked defines no parameters and their presence SHOULD be an
  error. RFC 9112 7.2 says the same SHOULD for compression codings.
  `chunked;q=1`, `chunked ; q=1`, `gzip;q=1`, `chu;nked`, and
  `chu;n=1` are all 400. Accepting the parameter, or stripping it,
  would let a proxy disagree about where the body ends. A bare
  `chunked;` (`te-param-empty`) or `chunked;@@@` (`te-param-junk`)
  is the same 400. `chunked;q=1, chunked` (`te-param-twice`) and
  `gzip;q=1, chunked` (`te-gzip-param-final`) are
  `status-malformed` as well. The parameter is bad framing, so a
  later `chunked` does not make the coding unimplemented. `mix test`
  reduces those `statusOf` equations. `c/test_classify` checks
  `teCode` 3 for the same buffers. `c/test_http11` checks the 400.
  `te-param-quote` (`chunked;q="a,b"`) and `te-param-empty-q`
  (`chunked;q=""`) stay C checks in `c/test_classify` and
  `c/test_http11`. They need a `"` inside the header, and the book
  byte strings have none.
  A chunk size that
  does not fit in a `U64` is 400. `Transfer-Encoding`
  together with `Content-Length` is 400 (RFC 9112 6.3). `chunked`
  has to be the final coding: `chunked, gzip` is 400 (RFC 9112 6.1).
  `chunked;q=1, gzip` is 400 because of the parameter.
  Any other coding, including `gzip` and `gzip, chunked`, is
  `status-unimplemented` in `classify`. `gzip;q=1` is malformed,
  not unimplemented. The image stores origin 2
  and the host copies `httpNotImplemented`. `host_in_policy` does
  not return 501 for that coding. It returns 501 only for method
  code 1.
  Chunked on HTTP/1.0 is 400. A handler that does not
  know the length sends chunked to an HTTP/1.1 client and
  close-delimited bytes to an HTTP/1.0 client. `HEAD` of an unknown
  length does not call the pull and does not send
  `Transfer-Encoding`.
- A request line or header line that ends in a bare LF is 400
  (RFC 9112 2.2), including a buffer that has not reached a blank
  line. `headerEnd` is the CRLF block end only, so `streamTake`
  stays 0 and the host does not copy a prefix of that buffer.
  An empty request-target is 400. `OPTIONS *` stays a target.
  `Content-Length` is `1*DIGIT` and must be below 4294967296.
  `4294967295` is legal. A leading `+`, `4294967296`, `8589934592`,
  and a trimmed digit string of 32 bytes or more are 400.
  `Connection` matches whole comma-separated tokens, without regard
  to ASCII case. `close` in any field closes the connection, in
  either order with `keep-alive` (RFC 9110). `enclose` and
  `closeable` are not `close`.
- A `Content-Length` above 16384 that has not all arrived, and a
  chunked body that does not finish inside 16384 bytes, is streamed.
  `MuroHttpResponse.pull` writes a response the same way.
  `muro_http_body_read` is the request side. The default max body is
  8 MiB (`--max-body`, `MURO_HTTP_MAX_BODY`). Above that is 413 at
  the headers, including `Content-Length: 4294967295`, and the host
  does not read that body to the end. `0` rejects every positive
  length. A length equal to the max is accepted. The receive buffer
  stays 65536. A header block past 16384 is still 400.
  A buffer that fills while the image still needs bytes closes with
  no status. A chunk size that shows up only after the 200 has been
  written cannot be a 413. The host closes, and the chunked response
  has no last-chunk.
- `Expect: 100-continue` on HTTP/1.1 writes `100 Continue` before the
  body is read, when the request is otherwise acceptable and the body
  is not already in the buffer. A short write or `EAGAIN` leaves the
  interim unsent. `poll` retries it and does not watch that socket
  for read until the last byte is written, so a pipelined request
  stays in the kernel instead of being held in `HANDLE`. `sent_100`
  is set only after the last byte. Any other Expect value is 417.
  HTTP/1.0 does not send 100 and does not send 417.
- SIGINT and SIGTERM stop accepting, finish the request that is
  already in the handler, close idle keep-alive connections, and exit
  0 when the table is empty or `--drain-ms` has passed (default 1000,
  `MURO_HTTP_DRAIN_MS`). The same flag arms that drain inside
  `muro_http_body_read`: the listen socket closes immediately, idle
  connections close on that same turn, and the body read continues
  until the body ends, the drain deadline passes, or the idle
  deadline passes with no further body byte. A stalled streamed
  body closes after the idle timeout. That deadline is armed while
  the image is in decide or write, where a book tick would hold.
  A tick for a socket already inside that read does not step the
  image. In read and idle, as in decide and write, it sets
  `body_idle` and clears the deadline, so the next wait cannot arm
  a fresh window. The echo pull reads during write, after the 200
  headers are out. `c/test_http11` `check_body_idle` sends headers
  with `Content-Length: 20000`, then silence, and sees 200 and a
  close. A handler that reads during decide has not sent a status
  yet. `examples/hello` returns 400 with body `bad\n` when
  `muro_http_body_read` fails. `host_in_after` sees that read error
  and copies `httpMalformed` instead of the handler body, then
  closes. `c/test_hello` `check_decide_idle` uses the same stalled
  `Content-Length: 20000` and sees 400, body `malformed`, and a
  close. These servers do not read a body while the image is in
  read or idle. `c/test_serve` still runs that skipped tick.
  `host_test_skipped_tick` marks the fd skipped, sets the phase
  to read and to idle, and calls `on_tick`. It checks that
  `body_idle` is set, the deadline is cleared, and the slot stays
  open. That call is not a wire exchange.
  While that read waits, the server poll accepts and serves other
  connections. A nested read does not watch a socket already inside
  a read. Past eight nested reads, the wait is that socket alone.
- `examples/stream` serves a known-length pull, a chunked pull, and
  an echo of the request body. `c/test_http11` drives it.
- `mix test` reduces these `statusOf` equations in `request.muro`.
  `opt-star` (`OPTIONS *`) is `status-ok`. `c/test_http11` `options`
  sees 200. `meth-star` is the skipped `methodCode` equation (0),
  and `c/test_classify` checks that code. `get-star` (`GET *`) is
  `status-malformed`. `c/test_http11` `get-star` sees 400.
  `meth-get-star` is the skipped `methodCode` equation (2), checked
  by `c/test_classify`. `te-ok` (an empty chunked body, `0\r\n\r\n`)
  is `status-ok`. `ck-empty` is the skipped `ckDone` equation for
  that body. `mix test` does not reduce it. `c/test_classify`
  checks `ck-empty`. `te-cl-bad` (`Transfer-Encoding` with
  `Content-Length`) is `status-malformed`. `c/test_http11` `te-cl`
  and `cl-te` see 400. `te-http10` (chunked on HTTP/1.0) is
  `status-malformed`. `c/test_http11` `te-http10` sees 400.
  `te-param-st` (`chunked;q=1`), `te-gzip-param-st` (`gzip;q=1`),
  `te-param-empty` (a bare `chunked;`), `te-cut-st` (`chu;nked`),
  `te-unknown-st` (`chu;n=1`), `te-param-junk` (`chunked;@@@`),
  `te-param-twice` (`chunked;q=1, chunked`), and
  `te-gzip-param-final` (`gzip;q=1, chunked`) are
  `status-malformed`. `c/test_http11` sees 400 for those buffers
  (`te-param`, `te-param-gzip`, `te-param-empty`, `te-param-cut`,
  `te-param-unknown`, `te-param-junk`, `te-param-twice`,
  `te-gzip-param-final`). The `teCode` equations `te-chunk-param`,
  `te-chunk-ows`, `te-gzip-param`, and `te-param-not-final` are
  skipped. `c/test_classify` checks those codes. ExUnit skips a
  closed equation whose result or argument normal form is a machine
  term. `test/request_test.exs` skips these 34: `crlf-end`,
  `lf-end`, `hdr-prefers-crlf`, `meth-head`, `meth-put`,
  `meth-trace`, `meth-bad`, `meth-star`, `meth-get-star`,
  `te-chunk`, `te-gzip`, `exp-100`, `exp-two`, `ck-empty`, `ck-hi`,
  `header-count`, `header-name-0`, `te-not-final`, `te-gzip-code`,
  `te-chunk-param`, `te-chunk-ows`, `te-gzip-param`,
  `te-param-not-final`,
  `post-framed`, `post-framed-short`, `post-take-short`,
  `ck-framed`, `ck-framed-hdr`, `ck-take-hdr`, `stream-take-hi`,
  `stream-end-hi`, `stream-take-edge`, `stream-end-edge`, and
  `stream-take-lf`. `test/route_test.exs` skips sixteen
  `route.muro` equations: `route-verb-get`, `route-verb-post`,
  `route-verb-other`, `route-health`, `route-feed`, `route-posts`,
  `route-id`, `route-like`, `route-tail`, `route-id-42`,
  `route-idn-42`, `route-id-zero`, `route-id-abc`, `route-id-lead`,
  `route-like-id`, and `route-health-id`. `c/test_route` checks
  those results. Its names drop the `route-` prefix (`verb-get`
  through `health-id`). `c/test_classify` checks the 34 skipped
  `request.muro` results, and the failure name is the equation
  name. `stream-take-hi` and
  `stream-take-edge` are header-only buffers. `stream-cl` and
  `cap-cl` are C checks in `c/test_classify`, not book equations.
  They name the classify status of those buffers, not a body of
  that size. A body past 16384 bytes is `c/test_http11` and
  `c/test_hello`. The checks also include `streamTake` of a short
  `Content-Length`, a chunked header with no chunk bytes, and a
  bare LF. `test/conn_eq_test.exs` skips `unimpl-code`,
  `after-close`, and `after-close-tick`. `unimpl-origin` is the
  flag ExUnit runs for origin 2. `c/test_conn` wants that field to
  be 2. ExUnit runs the wrappers `sawAfterDo` (`after-close-do`),
  `sawAfterTick` (`after-close-tick-do`), and `sawAfterMode`
  (`after-close-mode`).
  `render.muro` is emitted as C only, same as before. Its `refl`s
  typecheck under `mix muro.gen`, which reduces each `refl`
  under the fuel bound: `HEAD` of an empty body, the
  100/400/413/417/500/501 literals, the chunked and close-delimited
  header blocks, a declared length of 0, and the last-chunk bytes
  `0\r\n\r\n` from `httpChunk` of an empty body (`chunk-last`).
  The fixed date `Sun, 06 Nov 1994 08:49:37 GMT` is an argument of
  those refls. There is no separate Date equation.
  `last-chunk` reduces `httpLastChunk` to that `httpChunk`. The host
  calls `httpLastChunk`. The reduction is the evidence term. It is not a
  separate program, and it is not the poll loop. ExUnit does not run
  that book. A positive `Content-Length` or chunk size walks
  `rdShow` or `hxShow` and is not an equation. `c/test_render`
  calls `httpRender`, `httpHead`, `httpChunked`, `httpDelim`,
  `httpChunk`, `httpLastChunk`, and the six literals. It checks
  those bytes, including `HEAD` of `ok` and one chunk of `hi`.
  The clock, the poll loop, the drain, and a body past the window
  are hand-written. `c/test_http11` and `make c-sanitize` check
  those. `c/test_hello` checks a body past the window: it sends
  the headers, waits until `muro_http_body_read` is entered, then
  sends the rest.

- Pin muro 0.22.14. The library version stays `0.1.0-dev`.
  `mix muro.gen` rewrites the committed C and Elixir. The C prelude
  is under `MURO__PRELUDE`. `c/admit_glue.c` includes `session.h` and
  `admit.h` together and asserts the flat constructor words
  (`piece-chunk` through `reply-bad` are 0 through 4).
- `priv/muro/http/family.muro` is a hold rule over a fixed script,
  not the poll loop. One key is one connection. `accept` is never
  held. `reply` is held while an earlier instance of that key is
  unresolved. Another key does not wait. The rule does not order
  replies across different connections. `--backend fsm` emits
  `MuroHttp.FamilyFsm`. `--backend c` omits the family, so `c/host.c`
  never calls the dispatcher. `mix muro.check` reports `drained` in 3
  states and 3 transitions, and `reply-order`, `accept-free`, and
  `reply-opens` each in 3721 states and 10521 transitions. Those
  three share one graph. The counts are a regression pin of the
  script. `test/family_test.exs` runs `Muro.CLI.Check.run` on
  `family.muro` and asserts those four lines. `mix test` runs that
  file, and the `check` job runs `mix test`, so the counts are a CI
  result. The jobs do not print the counts as their own step. The
  pin proves the hold rule for any number of keys and instances.
  This repository does not contain that proof.
  `test/family_test.exs` also checks the emitted dispatcher on two keys,
  accepting before it replies. Not proved: `nconn` at most
  `max_conn`, an accepted connection eventually closing, and a closed
  connection never arriving another reply. An older reply that
  arrives late can run beside a newer one. The host does not read
  the next request while a response is in progress.
- HTTP/1.1 with the headers finished and not exactly one `Host` is
  400. The previous challenge server accepted a request that omitted
  `Host`. HTTP/1.0 may still omit it. A second `Host` is malformed
  on both.
- A field name with whitespace before the colon is 400. `classify`
  and `findHeader` both reject it, so `Content-Length : 2` is not a
  body length on one path and a header on the other. Space after the
  colon is still legal.
- A handler status from 400 through 599 is `reply-bad` and closes
  the connection. A 2xx or 3xx stays `reply-ok` and can keep it.
- The host rejects a reason or an extra header block that would
  break CRLF framing, and drops handler `Connection`,
  `Content-Length`, and `Transfer-Encoding`. The book still writes
  `Connection` and `Content-Length`. Response pointers must stay
  valid until that copy, which is after the handler returns.
- `muro_http_serve` refuses `max_conn` outside 1..1024. Every
  successful listen prints `listening <host> <port>`, including
  port 0.
- The HTTP/1.1 core is the books under `priv/muro/http/` and the C
  host behind `c/muro_http.h`. `classify` returns status and
  keep-alive. Method, target, path, query, version, headers, and body
  are zero-copy slices. HTTP/1.1 with the headers finished requires
  exactly one `Host`. The image calls a handler (`Request -> Response`)
  instead of `decide`. The host owns sockets, buffers, the connection
  table, the clock, and `poll`. It writes `100 Continue`, 413, and
  417, and it copies the book's 400 and unimplemented 501. It does
  not invent a status the book did not name. `httpRender` takes a
  status, a reason, extra headers, a body, and keep. `--bind` and
  `MURO_HTTP_BIND` select the IPv4 listen address. The default
  remains `127.0.0.1`.
- The challenge server is `examples/challenge/` (`decide.muro`,
  `route.muro`, `body.muro`, SQLite, JWT, JSON). `c/muro-httpd` is
  still that binary and still serves `/health`, `/feed`, `/posts`, and
  `/posts/:id/like`. `examples/hello/hello.c` is a second server on
  the same header: GET answers `hello\n`, POST echoes the buffered
  or streamed body, and a body read that fails is 400 `bad\n`.
  There is no SQLite. `c/test_hello`, `c/test_route`, and `c/test_tags`
  run from `make c-check` and `make c-sanitize`. The pin is
  0.22.14. The library version stays `0.1.0-dev`.
- A write-only `POLLHUP` without `POLLOUT` closes that slot instead
  of spinning the poll loop (the macOS case when a peer aborts
  mid-response). A peer FIN while the host is still reading is still
  `evEof`, so a request that already arrived can be answered.
  `host_poll_wait` scans ready fds from a rotating cursor so a full
  event cap does not starve high-index sockets. `write_status`
  stays best-effort and non-blocking: `EAGAIN` returns immediately.
  `c/test_poll` checks the absolute timer, an empty wait, hangup
  and error flags (including write-only interest), and scan fairness.
  `c/test_e2e` aborts a client mid-response and still serves the next
  socket, and it finishes the paused POST in the interleaved case.
- `c/host_poll.c` waits with `poll(2)` on macOS and on Linux. The idle
  tick is that poll timeout, armed for the soonest connection
  deadline. One socket that has sent only part of a header, or only
  part of a body, does not stall the others. A close that still owes
  a status writes it without waiting on that socket. `c/test_e2e`
  keeps the earlier cases and adds the interleaved clients (`/health`,
  authenticated `/feed`, `/posts`, `/posts/:id/like`, a malformed
  request) plus SIGINT and SIGTERM while a partial header is open.
  The macOS CI job runs the same `make c-check`. The pin is
  0.22.14. The library version stays `0.1.0-dev`.
- A 500 sent because a connection closes after a committed create or
  like, before any status byte, says `Connection: close`.
- `priv/muro/http/body.muro` is `bodyClass`, `textOff`, and
  `textLen`. `--backend c` emits them. Four equations reduce: the
  empty body, and a body past 1024 bytes, all of which return before
  the scan. A refl that walks the scanner does not finish.
  `c/test_body` checks the scanner, and checks that those calls
  allocate 0. The host unescapes a `body-ok` value and rejects
  ill-formed UTF-8 before `decide`.
- `priv/muro/http/render.muro` is the HTTP/1.1 response bytes.
  `--backend c` emits `httpRender`, now with the row bytes. The host
  copies that slice and writes it. The handler supplies the status
  and the body for a request the book accepted. The host also writes
  the book's 100, 400, 413, 417, and 501 literals. The current
  `refl`s are listed at the top of this unreleased section. A positive
  length walks the decimal printer, and that reduction does not
  finish. `c/test_render` calls `httpRender`, `httpHead`,
  `httpChunked`, `httpDelim`, `httpChunk`, `httpLastChunk`, and the
  six literals. It checks a ten-byte body, `HEAD` omit of a non-empty
  body, one chunk of `hi`, the last-chunk bytes `0\r\n\r\n`, and the
  fixed date `Sun, 06 Nov 1994 08:49:37 GMT`. It does not sweep tag
  combinations and it does not call the decide `*From` helpers.
  `c/test_tags` checks those helpers against `decision_tags.h`.
  Classify allocation counts are in `c/test_classify`: one for
  `GET /health` and one for a two-byte POST. The book does not
  import `decide.muro` (see `GAPS.md`, gap 6).
- `c/muro-httpd` is a hand-written loop. It binds `127.0.0.1`, waits
  with `poll(2)`, and feeds bytes, peer eof, write progress,
  write done, write error, an idle tick, and db facts through
  `proto_admit` and `step`. A refusal closes the socket. Facts are
  SQLite rows, an HS256 check of the `Authorization` value (key from
  `--jwt-key` or `MURO_HTTP_JWT_KEY`, constant-time MAC compare), and
  the emitted body class. Feed, create, and like rows come from the
  store. The host builds read JSON only. `c/test_e2e`
  checks health, a malformed request, keep-alive, a pipeline,
  `Connection: close`, the idle timeout, a peer FIN mid-request, a
  split body, a short write, the connection cap, a full receive
  buffer, and every challenge route against a live database,
  including a path that cannot be opened. `c/test_jwt`, `c/test_json`,
  and `c/test_store` check the hand-written pieces. Those are tests.
  A failed connection watch closes that socket. A failed listen watch
  stops the process. muro 0.21.15 and 0.21.16 are not useful here.
  The pin is 0.22.14. The library version stays `0.1.0-dev`.
- `priv/muro/http/admit.muro` is the event-to-move map. `--backend c`
  emits it as `admitChoice`. `c/proto.c` applies that offer and calls
  the stepper. It does not choose the moves. `c/admit_glue.c` unpacks
  the offer. muro checks the map by reduction. It does not check that
  an offer is a legal prefix of `conn` from `st.at`.
  `test/sess_agree_test.exs` does that check by conformance: frozen
  scenario traces and `Conn.check_trace`.
- Pin muro 0.22.14. `--backend c` emits `priv/muro/http/session.muro`
  as a stepper. Each move is one `muro__sess_conn_step` call. The HTTP image in
  `conn.muro` stays:
  classify, decide, write ranges, keep-alive, the idle timer, the
  half-close flag, and a pipelined offset. That image does not name
  the session. A FIN while a reply is already in progress is the
  image's half flag. The session chooses half-close before the piece.
  The later keep-or-close choice is a move on the stepper.
- The stepper's actions are the ones the state machine takes. muro
  checks the emitter by a walk of at most 14 states and depth at most
  6, including events the protocol does not allow. That walk is not a
  proof. `test/sess_agree_test.exs` checks the emitted C stepper
  against `MuroHttp.SessionFsm`, including legal traces and refused
  off-protocol events. A two-request keep-alive is deeper than that
  walk. There is no `down` step. This session's init takes no nat. A
  wrong key, a bad position, or an unknown session name is
  `MURO_SESS_UNEXPECTED` on the step. Init of an unknown name is
  `MURO_SESS_INIT`. Classifier counts stay at views 0, `GET /health`
  1, and a two-byte `POST /posts` 1. The library version stays
  `0.1.0-dev`. There is no Hex publish.
- Pin muro 0.21.6. The classifier counts stay where 0.20.42 left them:
  views 0, `GET /health` 1, a two-byte `POST /posts` 1.
- One finite step of an HTTP/1 connection. `Conn` and `Ev` are unboxed.
  `step` classifies, asks the shim to call `decide`, writes a fixed
  range, and then keeps the connection, closes it, or arms the idle
  timer. Half-close is a flag. Pipelined bytes are an offset the shim
  re-steps. On that pin, C emitted no session stepper, so `session.muro`
  was evidence: conforms, meets, an fsm trace beside `step`, and three
  negative books that `mix muro.check` refuses. A control step
  allocates 0. Classify allocates the one `Classified`. Decide
  allocates the one `Decision`.
- Pin muro 0.20.42. The header scan is an unboxed product of machine
  words, passed by value. `GET /health` is 1 allocation and a two-byte
  `POST /posts` is 1, down from 4 and 6. The leftover is `Classified`.
  Views stay at 0.
- Pin muro 0.20.40. The classifier matches `WBool` and `Opt`, and
  `dropCR`, `authValue`, and `bodyView` return a `Slice` from the match.
- `mix muro.gen --check` again. It type-checks each book once and
  compares the committed C, Elixir, and ExUnit files. The one-shot
  check script is gone.
- Generated C compiles with `-Wall -Wextra -Werror -std=c11` and
  without the three `-Wno` suppressions.
- On muro 0.20.40 the header scan allocated a record only when a colon
  or a line end changed state, and `classify` read that one scan.
  `GET /health` was 4 allocations and a two-byte `POST /posts` was 6,
  down from 201 and 685. Views stayed at 0.
- First-order request classifier over a `Slice` of the receive buffer.
  Method, path shape, id token, keepalive, Content-Length, and a raw
  Authorization view. Malformed and need-more are constructors.
- The challenge `decide` book, unchanged, with its 46 evidence equations.
- C emit of both books and a small driver. Slice views allocate nothing.
  `classify` itself allocates; see `GAPS.md`.
- No Hex publish.
