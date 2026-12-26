# Examples

The hello, stream, JSON, challenge, static, arena, and gRPC servers on `c/muro_http.h`.
These sections used to live in the root README.

## The challenge example

`c/muro-httpd` is that server with the challenge handler. `make`
builds it from `examples/challenge/`. The same four routes answer
the same way: `GET /health`, `GET /feed`, `POST /posts`, and
`POST /posts/:id/like`. `examples/challenge/httpd.c` parses the core
flags and then `--db` and `--jwt-key`. SQLite, the JWT key, and the
JSON helpers are not in `c/muro_http.h`.

The handler classifies the route, the bearer, and the body, then
calls `decide`. An `act-observe` runs one SQLite statement and
`decide` runs again. A second observe closes the socket. That loop
stays inside the handler. It does not touch the stepper. `decide`
chooses the status, the error token, and the act. The handler turns
those tags into the response. The core frames them.

`GET /health` and `GET /feed` query when `decide` returns
`act-observe`. `POST /posts` queries only after auth is `auth-ok` and
the body class is `body-ok`. `GET /posts/:id` and
`POST /posts/:id/like` query when the id is still `id-unknown`. One
query sets the terminal db, id, and like facts together. A later ask
closes the socket. `id-present` is that completed lookup. The host
does not pair it with `db-down`. If the write fails after the lookup
was going to report `id-present`, the host sends `db-down` and leaves
the id unknown. `POST /posts` reaches the query only for `body-ok`,
which has already stored the text. A missing text closes the socket.
That path is a host bug, not a `500`.

The store is the swap boundary. `decide` never sees SQLite. The
handler asks for rows and fills the response. `store_open` runs
`PRAGMA journal_mode=WAL` and `PRAGMA synchronous=NORMAL`, then reads
both back, and sets `sqlite3_busy_timeout` to 5000 ms. `NORMAL` is 1.
The challenge names that mode as the durability floor for WAL. With
WAL and `synchronous=NORMAL`, a commit survives a process crash and
may be lost on power loss. The commit finishes before create returns
0 or like returns 1 or 2. The reopen tests check a clean close and
reopen, not crash or power-loss durability.
A file database whose journal mode is not `wal`, or whose synchronous
value is below `NORMAL`, is not opened. `:memory:` cannot be WAL.
It remains the test-only default, journal mode `memory`, and it is
not a durable database. The path is `--db`, then `MURO_HTTP_DB`,
then `SQLITE_PATH`, then `:memory:`. An empty `--db`, `MURO_HTTP_DB`,
or `SQLITE_PATH` exits 2. Tables are
`posts(id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL)` and
`likes(post_id INTEGER NOT NULL, sub TEXT NOT NULL, PRIMARY KEY(post_id, sub))`.
One connection, `SQLITE_OPEN_NOMUTEX`. Each worker process opens
its own connection. `:memory:` is not shared across workers. A WAL
file is. Create and like render the row
inside the write transaction and commit only when that row fits. If
it does not fit, the store rolls back and the host passes `db-down`,
so `decide` answers 500. A path that cannot be opened leaves the
process listening. Every db fact is then `db-down`, and stderr says
`muro-httpd: database is unavailable`. After a committed create or
like, `MURO_TEST_FAIL_DB_ADMIT` makes the handler answer 500
`internal` with `Connection: close` and `owe_status` set. The row
stays. The handler returns 0. The core does not refuse the reply.

The JWT key is `--jwt-key` or `MURO_HTTP_JWT_KEY`. The flag wins.
The bytes are the HMAC key, at most 256. A longer key exits 2. An
empty key checks no bearer: a presented token is `auth-bad-token`,
and a missing header stays `auth-absent`. The value must be `Bearer `
plus three base64url segments. A final partial quartet with non-zero
leftover bits is rejected. `alg` must be `HS256`. `none` and any
other alg are `auth-bad-token`. `typ` may be absent. When present it
must be `JWT` in any ASCII case. Any other `typ` is `auth-bad-token`.
The MAC compare always runs over 32 bytes. A decoded signature of
any other length is compared with a dummy and then rejected. The
signature is checked before the payload. `sub` is a non-empty string
of at most 128 bytes. `exp` and `nbf` are optional. The challenge
SPEC says to verify `exp`. It does not say a missing `exp` is an
error, and the upstream tests always send one. When present, each
must be a JSON integer with no fraction, no exponent, and no leading
zero, so a float `exp` or `nbf`, or an `exp` of `01`, is
`auth-bad-payload`. They are compared with
`time(NULL)`. A token is rejected when `exp <= now` and when
`nbf > now`. `nbf == now` is valid. When both claims are present the
valid window is `nbf <= now < exp`. A bad `sub`, `exp`, or `nbf` is
`auth-bad-payload`. The test key `muro-http-test-key` lives in the
test sources. It is not a server default.

`BodyClass` for `POST /posts` is the emitted `bodyClass`. Other
routes pass `body-none`. A class of `body-ok` is unescaped and
checked as UTF-8 before the first `decide`. A bad escape or
ill-formed UTF-8 becomes `body-malformed`. That change is a fact.

Feed, create, and like bytes come from the store. Read bytes are
built in the handler from the stored text. The handler passes that
body to the core, which prints `Content-Length`. Feed is a JSON
array ordered by id. Read and create are `{"id":N,"text":"..."}`.
Like is `{"id":N,"likes":M}`. The same subject twice is `like-new`
(201) and then `like-again` (200), and the count stays 1. Health is
the body `ok`. An error act is the plain token.

Flags `--bind`, `--port`, `--idle-ms`, `--max-connections`,
`--max-body`, `--drain-ms`, `--workers`, `--wait`, and `--jwt-key`
override `MURO_HTTP_BIND`, `MURO_HTTP_PORT`, `MURO_HTTP_IDLE_MS`,
`MURO_HTTP_MAX_CONNECTIONS`, `MURO_HTTP_MAX_BODY`,
`MURO_HTTP_DRAIN_MS`, `MURO_HTTP_WORKERS`, `MURO_HTTP_WAIT`, and
`MURO_HTTP_JWT_KEY`. The database path is `--db`, then `MURO_HTTP_DB`,
then `SQLITE_PATH`, then `:memory:`. The defaults are `127.0.0.1`,
port 8080, 5000 ms, 128 connections, one worker, `:memory:`, and no
key. Every successful listen prints `listening <host> <port>`,
including port 0. SIGINT and SIGTERM drain and exit 0.

## The hello example

`examples/hello/hello.c` is a second server on `c/muro_http.h`.
`make` builds `c/muro-hello`. It does not link SQLite. GET answers
`hello\n`. `POST /` answers that same static `hello\n`, so a bench
can compare that body with other servers. Any other POST still
echoes the body. A buffered body is the bytes already in
`req->body`. A streamed body is read with
`muro_http_body_read` into a buffer that outlives the handler, and
that echo is the response. The connection can stay up.
PUT, DELETE, OPTIONS, PATCH, and HEAD are 405 `method\n`. HEAD
carries that `Content-Length` and no body. `GET`, `HEAD`, and
`POST /gz/<n>` are the exception: they return an n-byte
`application/json` body (n up to 262144) for the gzip tests. The
query string is an allowlist for status, content type, and a few
headers. `HEAD` of any other path is still 405. A method the library
does not know is 501 and does not reach this handler.
`GET /health` is that same hello. It is not the challenge route.
`c/test_hello` checks those responses, a missing `Host` (the book's
400 `malformed`), keep-alive, `--bind 127.0.0.1` winning over
`MURO_HTTP_BIND=nope`, a 20000-byte POST echo that sends the
headers and waits until `muro_http_body_read` is entered before
the rest of the body, and SIGTERM while a 20000-byte body has
only partly arrived (the listen socket closes and the process
exits 0). A bind host that is not IPv4 exits 2 and does not listen.

## The JSON example

`examples/json/json.c` is the HttpArena `/json` server. `make`
builds `c/muro-json`. `make c-check` also builds `c/muro-json-tls`.
`GET /json/{count}?m={multiplier}` returns the first `count` items
of the dataset (`count` is 1..50). Each item keeps its dataset
fields and adds `total` = `price * quantity * m`, using 64-bit
integers. The body is `{"items":[...],"count":N}` with
`Content-Type: application/json`, serialized for that request.
There is no stored map from `(count, m)` to a body.

The dataset path is `--dataset`, then `MURO_HTTP_DATASET`, then
`/data/dataset.json`. The file must be a JSON array of 50 objects.
Each object has `id`, `name`, `category`, `price`, `quantity`,
`active` (a JSON boolean), `tags` (an array of strings), and
`rating` (`score` and `count`). A missing file or any other shape
exits 2 and does not listen. `examples/json/dataset.json` is the
50-item set the tests use.

A missing `count`, a non-integer, a count outside 1..50, or extra
path bytes after the count is 400 `bad\n`. A missing `m`, a
non-integer `m`, a duplicate `m`, or an `m` whose totals do not fit
in 64 bits is the same 400. `GET` is the only method on `/json`;
any other is 405 `method\n`. `HEAD` still carries
`Content-Length` and no body bytes. Any other path is 404
`missing\n`. `GET /ws` with `Upgrade: websocket` echoes each text or
binary message as one frame of the same opcode. The path is `/ws`
unless `--ws-path` or `MURO_HTTP_WS_PATH` sets another, and a TLS
listener does not serve the upgrade. The same path without the
upgrade is still 404. This 400 is this server's choice for bad input. The
json-tls profile sends only valid pairs.

`GET /baseline2?a=&b=` returns the decimal sum of `a` and `b` as
`text/plain` with no trailing newline. `a` and `b` use the same
integer rules as `m`. The query must contain exactly one `a` and one
`b`. A missing or malformed parameter, any other key, a duplicate, an
empty pair, or a sum that does not fit in 64 bits is 400 `bad\n`.
Any other method is 405 `method\n`.

`GET /delay/{ms}` is the HttpArena async profile. It answers `ms`
milliseconds later with `ms` in decimal as `text/plain` and no
trailing newline. `/delay/0` answers at once with `0`. `ms` is
decimal digits, 0 through 600000; anything else, including a sign or
extra bytes, is 400 `bad\n`. Any other method is 405 `method\n`. The
handler sets `MuroHttpResponse.delay_ms`, and the host parks the
connection on its timer heap (see [host.md](host.md)), so one worker
carries up to `--max-connections` waiting requests at once with no
busy wait. The profile holds 32,000 connections. `--max-connections`
and `MURO_HTTP_MAX_CONNECTIONS` go up to 65536 per worker (default
128), so one worker can hold that run: `--max-connections 32768`.
`c/test_delay.py` follows the HttpArena async validator and
adds ordering, cancellation, drain, and many-timer checks.

`c/muro-json-tls` is the same handler. It calls
`muro_http_tls_attach_http11`, so ALPN offers only `http/1.1`.
A client that offers only `h2` gets `no_application_protocol`.
Clients may see that as any handshake failure, depending on their
TLS library. A client that offers no ALPN is still served. The
json-tls profile listens on port 8081 with `--tls-cert` and
`--tls-key` (or `MURO_HTTP_TLS_CERT` and `MURO_HTTP_TLS_KEY`).
Without those flags the binary is plain HTTP.
`c/test_json_arena.py` checks the pairs
`(1,3)`, `(5,7)`, `(10,2)`, `(15,5)`, `(25,4)`, `(40,8)`, `(50,6)`,
and others, against `examples/json/dataset.json`, plus the error
statuses, the dataset path, and HTTP/1.1 over TLS.

## The arena server

`c/muro-arena` is the one binary an HttpArena entry builds with
`make c/muro-arena` and runs. The 24 December 2026 conformance
scores and composite ranks for that entry are in
[HTTP Arena, 24 December 2026](../README.md#http-arena-24-december-2026). Each
port is its own `muro_http_serve` process group.

- 8080: plaintext HTTP/1.1 and HTTP/2 prior knowledge, gzip on
- 8082: plaintext HTTP/2 prior knowledge only, gzip on
- 8081: TLS, ALPN `http/1.1` only, gzip off
- 8443: TLS, ALPN `h2` then `http/1.1`, gzip on

Every port registers the same routes and serves them through
`muro_http_router_serve`. No middleware is installed. The routes are
`GET`, `HEAD`, and `POST /baseline11` and `/baseline2` (a missing or
non-numeric `a` or `b` counts as 0, read through the query accessor,
and a `POST` adds an integer body), `GET /pipeline`, `POST /echo`,
`GET /json/:count?m=` (the count is a path parameter), `GET` and
`HEAD /static/<name>` through the library static handler on
`/static/*`, `/spec`, and `/spec/headers`. The JSON example's
`/baseline2` stays strict. 8080 stays a shared listener, so an
HTTP/1.1 client on that port is unchanged.

`POST /benchmark.BenchmarkService/GetSum` is unary gRPC, the same
book, codec, and reply mapping as [the gRPC example](#the-grpc-example).
`application/grpc` or `application/grpc+` with a subtype, `te:
trailers`, and one `SumRequest` frame answer 200, a `SumReply` of
`a+b` (32-bit wrap), and on HTTP/2 a trailer block `grpc-status:
0`. A gRPC content type on any other path uses that example, so an
unknown path is `grpc-status: 12`. GetSum with a non-gRPC type is
HTTP 415. A gRPC type with a method other than POST is 405. A
missing `te` is 400. On HTTP/2 a `te` other than `trailers` is
`RST_STREAM` `PROTOCOL_ERROR` before the book runs. On HTTP/1.1
that value is 400. HTTP/1.1 sends the status and body and does
not send the trailer block. The call is served over h2c on 8080
and 8082, and over TLS HTTP/2 on 8443.

Flags are `--base-port` (N through N+3), `--port-h1`, `--port-tls`,
`--port-h2c`, `--port-h2`, `--workers-h1`, `--workers-tls`,
`--workers-h2c`, `--workers-h2`, `--cert`, `--key`, `--dataset`, and
`--static-dir`, plus the usual host flags. Defaults are those ports,
`/certs/server.crt`, `/certs/server.key`, `/data/dataset.json`,
`/data/static`, and bind `0.0.0.0`. The same values are
`MURO_HTTP_BASE_PORT`, `MURO_HTTP_PORT_H1`, `MURO_HTTP_PORT_TLS`,
`MURO_HTTP_PORT_H2C`, `MURO_HTTP_PORT_H2`, `MURO_HTTP_WORKERS_H1`,
`MURO_HTTP_WORKERS_TLS`, `MURO_HTTP_WORKERS_H2C`,
`MURO_HTTP_WORKERS_H2`, `MURO_HTTP_TLS_CERT`, `MURO_HTTP_TLS_KEY`,
`MURO_HTTP_DATASET`, and `MURO_HTTP_STATIC_DIR`.
Workers default to one per CPU in the affinity mask, capped at 64,
overridden for all listeners by `MURO_HTTP_WORKERS` or `--workers`,
and per listener by `MURO_HTTP_WORKERS_{H1,TLS,H2C,H2}` or
`--workers-{h1,tls,h2c,h2}` (range 1..64).
`max-connections` defaults to 1024 per worker. `--gzip` does not
turn gzip on for the HTTP/1.1 TLS port. Gzip encodes a buffered
`/json` body when the client sends `Accept-Encoding: gzip`. A
response that already has `Content-Encoding` is left as it is.
`--gzip-level` defaults to 1. That number is a libdeflate level
when the binary is built with libdeflate, and a zlib level
otherwise. A container image can install the libdeflate development
package before `make c/muro-arena`. Without it, gzip still runs
through zlib.

## The stream example

`examples/stream/stream.c` is a third server, `c/muro-stream`. GET
and HEAD `/` answer `ok\n`. GET and HEAD `/blob` pull 1 MiB + 1 of
`x` with a known length. GET `/live` pulls `abc` with no length, so
HTTP/1.1 is chunked and HTTP/1.0 is close-delimited. HEAD `/live`
closes and writes no body. POST, PUT, and PATCH `/echo` pull the
request body back out. DELETE `/echo` is 204. OPTIONS `/` answers
`Allow`. `OPTIONS *` is the host response (204, `Allow` of the seven
known methods) and does not reach this handler. One pull is in
progress at a time.
`c/test_http11` drives this server: methods, `Date`, HEAD, chunked
requests and responses, a body over 1 MiB in each direction, 413,
100-continue, and SIGTERM while a 20000-byte body is still arriving.

`c/test_e2e` starts `c/muro-httpd` on an ephemeral port. It checks
`GET /health`, a malformed request, two requests on one connection, a
pipelined pair, `Connection: close`, an idle timeout, a peer FIN
mid-request, a body that arrives after the headers, a response the
socket takes in more than one write, the connection cap, and a
receive buffer that fills before the image consumes it. One client
writes a header a byte at a time and stops before the blank line.
Another stops in the middle of a body. While those sockets stay
open, other clients complete `GET /health`, an authenticated
`GET /feed`, `POST /posts`, and `POST /posts/:id/like`. A malformed
request on a further socket is answered and closed. The partial
header is then finished on its own socket. SIGINT and SIGTERM each
stop the process with status 0 while a partial header is still open.
It also
checks each challenge route: a good JWT, a bad signature, `alg`
`none`, a missing bearer, a bad payload, a missing and a present id,
a like and the same like again, valid and invalid JSON, and a
database path that cannot be opened, `exp == now`, `nbf == now`,
a float `exp`, a leading-zero `exp`, a float ignored claim, `typ`
absent or `jwt` or `JWS`, a temp file whose create is still there
after a clean close and reopen (not a crash or power-loss test), an
empty `--db`, `MURO_HTTP_DB`, or `SQLITE_PATH` (exit 2), a committed
create and like whose db admit then fails (500 `internal`, and the
rows remain), and the path order `--db`, then `MURO_HTTP_DB`, then
`SQLITE_PATH`.
A `:memory:` server is still checked. The child drops
`MURO_HTTP_DB`, `SQLITE_PATH`, `MURO_HTTP_JWT_KEY`, `MURO_HTTP_BIND`,
and `MURO_TEST_FAIL_DB_ADMIT`, and passes `--db` and `--jwt-key`,
except in the path-order cases, the bind case, and the admit-fail
case, so a developer environment does not change the result. The
bind case sets `MURO_HTTP_BIND=nope` and `--bind 127.0.0.1`, then
checks `GET /health`. Those are tests.

The reduction equations in `render.muro` are the `refl`s for the
strings they name: an empty keep response, an empty close response,
204, `HEAD` of an empty body, `httpMalformed`, `httpInternal`,
`httpNotImplemented`, `httpTooLarge`, `httpExpect`, `httpContinue`,
the last-chunk bytes `0\r\n\r\n` from `httpChunk` of an empty body
(`chunk-last`), the chunked header block, the
close-delimited header block, and a declared length of 0.
`last-chunk` reduces `httpLastChunk` to `httpChunk` of an empty body.
The host calls `httpLastChunk`.
`mix muro.gen` typechecks them and reduces each `refl` under the
fuel bound. That reduction is the evidence term. It is not a
separate program, and it is not the poll loop. ExUnit does not run
this book. ExUnit also skips thirty-four `request.muro` equations and
three `conn.muro` equations because a result or an argument normal
form is a machine term. The request names are `crlf-end`, `lf-end`,
`hdr-prefers-crlf`, `meth-head`, `meth-put`, `meth-trace`,
`meth-bad`, `meth-star`, `meth-get-star`, `te-chunk`, `te-gzip`,
`exp-100`, `exp-two`, `ck-empty`, `ck-hi`, `header-count`,
`header-name-0`, `te-not-final`, `te-gzip-code`, `te-chunk-param`,
`te-chunk-ows`, `te-gzip-param`, `te-param-not-final`, `post-framed`,
`post-framed-short`, `post-take-short`, `ck-framed`,
`ck-framed-hdr`, `ck-take-hdr`, `stream-take-hi`, `stream-end-hi`,
`stream-take-edge`, `stream-end-edge`, and `stream-take-lf`.
`te-param-quote` (`chunked;q="a,b"`) and `te-param-empty-q`
(`chunked;q=""`) are C checks in `c/test_classify` and
`c/test_http11`, not book equations. They need a `"` inside the
header, and the book byte strings have none. `c/test_http11`
expects 400 and body `malformed` for both.
`te-param-junk`, `te-param-twice`, and `te-gzip-param-final` are
`statusOf` equations. Each reduces to `status-malformed`, and
`mix test` runs them. `c/test_classify` also checks `teCode` of
those three buffers (code 3). `c/test_http11` checks the 400.
`te-cut-st`
and `te-unknown-st` are `statusOf` equations for `chu;nked` and
`chu;n=1`. Both are `status-malformed`. `c/test_classify` also
checks `teCode` of those two buffers (`te-param-cut`,
`te-param-unknown`), and `c/test_http11` checks the 400 on the
wire. `c/test_classify` checks each skipped request result, and the
failure name is the equation name. `test/route_test.exs` skips
sixteen `route.muro` equations because the result normal form is a
machine term: `route-verb-get`, `route-verb-post`,
`route-verb-other`, `route-health`, `route-feed`, `route-posts`,
`route-id`, `route-like`, `route-tail`, `route-id-42`,
`route-idn-42`, `route-id-zero`, `route-id-abc`, `route-id-lead`,
`route-like-id`, and `route-health-id`. `c/test_route` checks
those results. Its names drop the `route-` prefix. `stream-take-hi` and `stream-take-edge`
are the header-only buffers. `stream-cl` and `cap-cl` are C checks
in `c/test_classify`, not book equations. They name the
classify status of those same buffers, not a body of that size.
The connection names are `unimpl-code` (ExUnit runs `unimpl-origin` instead, and
`c/test_conn` wants origin 2), `after-close`, and
`after-close-tick`. A positive `Content-Length` walks `rdShow`, and that
reduction does not finish, so it is not an equation. `c/test_render`
calls `httpRender`, `httpHead`, `httpChunked`, `httpDelim`,
`httpChunk`, `httpLastChunk`, and the six literals. It checks the
emitted bytes, plus the challenge health bytes, a JSON array, a 405,
a ten-byte body, `HEAD` omit of a non-empty body, one chunk of `hi`,
and the fixed date. That is a test. It does not sweep tag
combinations. `c/test_tags` checks the decide `*From` helpers.

muro 0.21.15 and 0.21.16 add a temporal check and a synthesis cover.
They do not change response bytes or this loop. The pin is 0.28.9.
The per-key reply-order check is `priv/muro/http/family.muro`. It is
a hold rule over a fixed script, not this loop.

The server end is `conn`. The client end `peer` is `dual conn`.

```
session conn :=
  rec Loop.
    choose
      (branch
        (recv (p : Piece) (case p
          | piece-chunk => Loop
          | piece-req => send Reply (choose Loop end)
          | piece-bad => send Reply end))
        (branch
          (recv (p : Piece) (case p
            | piece-chunk => send Reply end
            | piece-req => send Reply end
            | piece-bad => send Reply end))
          end))
      end
```

The outer choice is talk, or an idle timeout that ends. The peer
then chooses an open connection or a half-close. An open piece is a
chunk, a full request, or a bad request. A request is answered, and
this end chooses keep or close. A bad request is answered and the
connection ends. On a half-close the peer chooses a piece or a bare
FIN. A piece is answered and the connection ends, so this end does
not read again. Conforms and meets in the book check keep, close,
timeout, a bad request, half-close, bare FIN, and a chunk.

## The static example

`examples/static/static_serve.c` serves files for `GET` and `HEAD /static/<name>`.
`c/muro-static`, `c/muro-static-tls`, and `c/muro-arena` all link it, so they share the cache and the HTTP/2 streaming pull.
`make` builds `c/muro-static` and `c/muro-static-tls`. The directory is
`--static-dir`, then `MURO_HTTP_STATIC_DIR`, then `/data/static`. The
process opens that directory once at startup and exits 2 if the open
fails. `--http1-only` on the TLS binary advertises ALPN `http/1.1`
only. On the plain binary the flag does nothing. The other flags are
the usual host flags (`--bind`, `--port`, `--tls-cert`, `--tls-key`,
and the rest of `--help`).

The plain server is HTTP/1.1. HTTP/2 is only the TLS server, and only
when ALPN selects `h2`. A cleartext connection preface is not HTTP/2.

HttpArena `static-tls` (HTTP/1.1, port 8081, ALPN `http/1.1`):

```sh
./c/muro-static-tls --port 8081 --http1-only \
  --tls-cert /certs/server.crt --tls-key /certs/server.key \
  --static-dir /data/static
```

HttpArena `static-h2` (HTTP/2 over TLS, port 8443) is the same binary
without `--http1-only`.

| Status | When |
| --- | --- |
| 200 | GET or HEAD of a regular file, or a range the server ignores |
| 204 | OPTIONS for a well-formed `/static/<name>`, including a missing name |
| 206 | one satisfiable `bytes` range |
| 304 | `If-None-Match` or `If-Modified-Since` matches |
| 400 | bad percent-encoding, a NUL, or a path that does not fit |
| 404 | missing, unsafe, a directory, not a regular file, unreadable, a dotfile segment, or a direct `.br` or `.gz` name |
| 405 | any other method on a well-formed name. Body `method\n`. `Allow: GET, HEAD, OPTIONS` |
| 406 | identity is forbidden and no acceptable precompressed sibling exists |
| 412 | `If-Match` or `If-Unmodified-Since` fails |
| 416 | a well-formed range that is not satisfiable. Body `range not satisfiable\n` |

Path checks run before the method table, so `POST /static/../x` is 404
and `POST /static/%` is 400. A 4xx or 5xx response closes the
connection. `OPTIONS` does not open the file, so a 204 does not reveal
whether the name exists. `/static` and `/static/` are 404 for every
method, including OPTIONS. Nothing lists a directory.

On HTTP/1.1 a 204 and a 304 carry `Content-Length: 0` and no body,
because the response book always writes `Content-Length`. HTTP/2 sends
no content-length and no DATA for those two statuses. Error bodies are
`bad request\n`, `not found\n`, `method\n`, `not acceptable\n`,
`precondition failed\n`, `range not satisfiable\n`, and `busy\n`, with
`Content-Type: text/plain; charset=utf-8`. A rare header-build failure
is 500 with body `busy\n`. A failed pull allocation is the same 500.

`Content-Type` comes from the extension of the requested name, not
from a symlink target. The comparison is case-insensitive. `js` is
`text/javascript`. HttpArena's HTTP/2 note shows
`application/javascript`; that profile accepts either. Every response
also sends `X-Content-Type-Options: nosniff`.

| Extension | Content-Type |
| --- | --- |
| css | text/css |
| js | text/javascript |
| html, htm | text/html; charset=utf-8 |
| json, map | application/json |
| svg | image/svg+xml |
| webp | image/webp |
| woff2 | font/woff2 |
| png | image/png |
| jpg, jpeg | image/jpeg |
| gif | image/gif |
| ico | image/x-icon |
| txt | text/plain; charset=utf-8 |
| xml | application/xml |
| woff | font/woff |
| wasm | application/wasm |
| pdf | application/pdf |
| other | application/octet-stream |

`Content-Length` is the size of the file that is actually sent. A
precompressed response uses the sibling's size and adds
`Content-Encoding: br` or `Content-Encoding: gzip`. `Vary:
Accept-Encoding` is sent whenever a `.br` or `.gz` sibling of the
original exists, including when the bytes are the original.
`Last-Modified` is an IMF-fixdate from the served file's mtime, in
whole seconds (the sibling's mtime when a sibling is sent). The
strong ETag is `"<16 hex>-<hex size>-<16 hex>"`, and a variant adds
`-br` or `-gz` before the closing quote. The first field is a fixed
splitmix64 mix of the device and inode, so the raw inode is not on
the wire. The other two fields are the size and the mtime in
nanoseconds. Identity, br, and gzip tags differ. `Accept-Ranges:
bytes` is sent on 200, 206, and an identity 304. It is not sent for
an encoded body.

`Accept-Encoding` is one field, parsed as a token list with q-values
(RFC 9110 section 12.5.3). `q=0` is not acceptable. `*` and `identity`
are handled. Tokens are case-insensitive. An explicit coding beats
`*`. The highest q wins, and a tie prefers br, then gzip, then the
original. Unlisted identity has implicit q=1 unless `*` supplies a
q, so `br;q=0.8, gzip;q=0.8` is the original. A malformed field is
ignored and the original is served.
With no `Accept-Encoding` header the original is served even if a
sibling exists. If identity is forbidden (`identity;q=0` or `*;q=0`)
and no acceptable sibling exists, the status is 406. The bytes are
the sibling file on disk. This server does not compress.

A `.br` or `.gz` file is only a variant of the name without that
suffix. `GET /static/app.js.br` and `GET /static/app.js.gz` are 404,
so a client cannot fetch the sibling under a mismatched type or
encode it twice. The five font and webp names in the HttpArena set
have no siblings. They are always the original, and they have no
`Vary` and no `Content-Encoding`.

The path is split on `/`, and each segment is percent-decoded once
(RFC 3986). `%`, `%4`, and `%zz` are 400. `%00` and a raw NUL are
400. After decoding, a segment that is empty, `.`, or `..`, that
starts with `.`, or that contains `/`, `\`, or NUL is 404. This is
decided before any filesystem call. `%252e%252e` decodes to the
literal name `%2e%2e` and is not `..`. A raw path longer than 8192
bytes, a decoded path that does not fit in 4096 bytes, or a segment
longer than 255 bytes is 400 and is not truncated into a different
name. The host still answers 414 or 431 when the request line passes
its own cap (`headerLimit`, 16384 by default). The query string is not part of the lookup.

On Linux the file is opened with `openat2` and `RESOLVE_BENEATH |
RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`, relative to the startup
directory fd. A symlink whose target stays inside the tree and on
the same filesystem is followed. A symlink that leaves the tree, or
a path that crosses a mount point, is rejected, so a bind mount
planted under the directory is not served. Files must live on the
same filesystem as the static directory itself. If `openat2` returns
`ENOSYS` or `ENOTSUP`, or `MURO_HTTP_STATIC_OPENAT2` is `0`, each
component is opened with `openat` and `O_NOFOLLOW`, which rejects
every symlink. The fd is `fstat`ed. Only a regular
file is served. A directory, a FIFO, a device, or any other node is
404. The open uses `O_RDONLY`, `O_CLOEXEC`, `O_NONBLOCK`, and
`O_NOCTTY`, so a FIFO cannot stall the worker. `EACCES` is 404, the
same as a missing file, so the status does not say that the name
exists. The size and the body come from that fd, not from a path
stat.

A request that carries a `Range` header is always the original file,
including a range that is malformed or that `If-Range` rejects.
`Accept-Encoding` does not choose a sibling for that request, and a
forbidden identity does not become 406, because the offsets name the
original representation. `Vary` is still sent when a sibling exists.
One range is `bytes=a-b`, `bytes=a-`, or `bytes=-n`. A last byte past
the end is clamped. `bytes=5-3` is ignored. Several ranges
(`bytes=0-1,5-6`) are ignored and the whole file is 200. There is no
multipart body. A unit other than `bytes` is ignored. An
unsatisfiable range is 416 with `Content-Range: bytes */<len>`. A
zero-length file is 200 with an empty body. Any well-formed range on
it is 416, including `bytes=0-` and a suffix, because a 206 of zero
bytes has no valid byte span. `HEAD` with a range sends the same
206 or 416 headers and no body.

`If-None-Match` uses weak comparison for GET and HEAD, so `W/"tag"`
matches `"tag"`. It is checked before `If-Modified-Since`, and a
field that is present and does not match still suppresses
`If-Modified-Since`. A match is 304 with the validators, `Vary` when
a sibling exists, and no body. That 304 is chosen before the range
is parsed, so it is not turned into 416. `If-Match` and `If-Range`
use strong comparison, so a weak tag does not match. `*` matches
only when it is the only list member. A malformed list is ignored
(`If-None-Match` does not 304, `If-Match` does not 412).
`If-Modified-Since` ignores a malformed date and a date later than
the current time. The comparison is in whole seconds, and a file
mtime at or before that second is 304. `If-Match` failure is 412.
`If-Unmodified-Since` applies only when `If-Match` is absent. A
malformed date is ignored. A future date is not special for
`If-Unmodified-Since`: a file mtime after that date is 412.
`If-Range` must be the strong ETag or the `Last-Modified` second, or
the range is ignored and the whole original is sent.

A file and its `.br` and `.gz` siblings are cached in the worker
when each of them is at most 1 MiB and the process total stays
within 32 MiB. A hit points the response pull at those bytes, so
the request does not open or read the file. A lookup revalidates the
resolved identity (device, inode, mtime, size), following the same
in-tree symlinks the server would open, and drops the entry when
that identity differs, so a symlink retarget or a hard-link replace
is a miss. That is up to three `fstatat` calls; a sibling is skipped
when the request did not accept that encoding. On Linux, when the
directory watch is armed and the identity and each present sibling
are regular files with one link and are not symlinks, the server
trusts the watch and skips those calls until one second has passed
since the last check. At the end of that interval the entry is
checked again by comparing the device, inode, mtime (to the
nanosecond the filesystem keeps) and size of the file and of each
encoding in use. A change that alters one of those fields, such as
a replace made through a filesystem that sends no inotify event, is
served fresh within one second. A rewrite that keeps all four
fields is not caught by the interval: the same size with an mtime
set back to its old value, or a rewrite inside one mtime tick on a
filesystem with coarse timestamps. A local watched file still
drops from the cache on its inotify event. An interval of 0 trusts
the watch until it is drained and does not check on a timer. The
inotify fd is drained
when the worker poll reports it readable, and also when an event
batch is full, before sockets in that batch are served. A symlink, a link count
above 1, a watch that could not be armed, and an inotify overflow
still use `fstatat`. Overflow drops every entry, and the next store
decides coverage again. A second hard link created after the entry
was stored is outside that decision. When the process cannot open
an inotify fd, every lookup uses `fstatat`, so a replace is visible
on the next request.
Linux also watches each directory on the request path and drops an
entry when the file, a sibling, or the directory itself changes,
including a sibling that appears. When the kernel drops a watch
(`IN_DELETE_SELF`, `IN_MOVE_SELF`, or `IN_IGNORED`), the slot is
freed so a later store can watch the path that now lives at that
name. If the 64-watch cap is reached, the store is skipped unless
this identity check is on, and a counter (and a stderr line) records
the skip. A file above 1 MiB, or a set that does not fit because
live responses still hold the budget, is not cached. That request
opens the file and streams it with `pread`. `pull_end` releases
the cache entry or closes the fd, including when the client goes
away mid-body. Replacing or deleting a file is visible on the next
request, including on a keep-alive connection, when a directory
watch reports the change. A covered entry whose watch does not
report the change is visible within one second, as long as the
replace changes the device, inode, mtime or size (a rewrite that
keeps all four is not detected by the timer). Where there is no
watch (no inotify), every request checks the file. Replacing a
directory (`mv sub sub.old; mv sub.new sub`) is visible the same
way. A `pread` that
returns no bytes while some of the announced length is still
unread returns -1, and the host closes instead of padding. Each
response, including `HEAD`, has its own pull state. `HEAD` sets
`has_length` and `content_length` and the host does not call
`pull`.

HTTP/1.1 writes each pull window as the socket accepts it. HTTP/2
pulls only what the peer window and the peer max frame allow into
the next DATA frame. `max_body` limits the request body and does
not limit a static response, so a file larger than `--max-body`
is sent whole on both protocols. A shrink while a known length is
still unread resets the HTTP/2 stream, because the handler does
not set `owe_status`. On HTTP/1.1 the headers are already written,
so a shrink closes the connection after a short body. TLS writes
go through OpenSSL, including a partial `WANT_WRITE`. There is no
kernel `sendfile` and no kTLS.

The host write buffer is 69632 bytes. The receive buffer is 65536.
The request-line cap is `headerLimit` (16384 by default). One worker is the default. The
directory fd is inherited across workers and is not closed. The
cache is opened in the worker on the first request, so it is not
shared across processes.

This server does not compress on the fly, does not emit a multipart
range, does not list directories, does not use kTLS, and does not
use `sendfile`. `c/test_static.c` checks percent-decoding, path
checks, `Accept-Encoding`, ranges, HTTP-date, and ETag matching.
`c/test_static_cache.c` checks the cache. `c/test_static.py`
drives both binaries.

## The gRPC example

`examples/grpc/grpc.c` is the unary GetSum server (`c/muro-grpc`).
`examples/grpc/getsum.c` matches the path and codes `SumRequest`
and `SumReply`. `examples/grpc/grpc_reply.c` asks the gRPC book to
unwrap the frame, calls that codec, and frames the reply.
`c/muro-arena` calls that same function.
`POST /benchmark.BenchmarkService/GetSum` with `content-type:
application/grpc` (or `application/grpc+` and a subtype) and
`te: trailers` answers HTTP 200, one length-prefixed `SumReply`,
and trailers `grpc-status: 0`. The sum is `getsum_add32` of the
two int32 fields. An unknown path is gRPC status 12. A bad
content type is HTTP 415, a non-POST on a gRPC type is 405, and a
missing `te` is 400. The book and the wire tests are in
[grpc.md](grpc.md).

```sh
make c/muro-grpc
./c/muro-grpc --port 8080
make c/muro-grpc-tls
./c/muro-grpc-tls --port 8443 --tls-cert cert.pem --tls-key key.pem
```

The cleartext listener is prior-knowledge HTTP/2. The TLS build
selects HTTP/2 when ALPN is `h2`.

