# What is emitted, and what is host code

This section used to live in the root README.

`--backend c` emits the core books `request.muro` (classify, the
views, `findHeader`), `router.muro` (`rr_`: the match, the method
bitmask, the 405 Allow aggregation, the `OPTIONS *` predicate and
its 204 response, and which route wins), `pipe.muro` (`pp_`, middleware step),
`query.muro` (`qy_`, query and form pairs), `json.muro` (`js_ok`),
`conn.muro`, `session.muro`, `admit.muro`, and
`render.muro` (`httpRender`, `httpHead`, `httpChunked`, `httpDelim`,
`httpChunk`, `httpLastChunk`, `httpMalformed`, `httpInternal`,
`httpNotImplemented`, `httpTooLarge`, `httpExpect`, `httpContinue`).
`request.muro` also emits `streamTake` and `framedEnd`.
`step.muro` emits `c/generated/step_slice.c`, the read, write,
and idle slice. The default host steps through it (`c/step_book.c`),
and `c/test_step_slice` compares that step with the handwritten
reference step `c/step.c`. The same
backend emits the challenge books `decide.muro`, `route.muro`, and
`body.muro` (`bodyClass`, `textOff`, `textLen`). `--backend fsm`
emits `family.muro` as `MuroHttp.FamilyFsm`. That backend is the one
that emits a keyed family. The C backend omits it, and `c/host.c`
does not call the dispatcher.

`grpc.muro` emits `c/generated/grpc.c` with prefix `grpc_`. It
decides unary gRPC framing, the content-type and `te` checks, and
the status map. It does not name a service. The host does not link
that object. `examples/grpc/getsum.c` matches
`benchmark.BenchmarkService/GetSum` and codes `SumRequest` and
`SumReply`. `examples/grpc/grpc_reply.c` calls the book and that
codec, and sets `MuroHttpResponse.trailers`. `c/muro-grpc` and
`c/muro-arena` both use that reply. `c/host_h2.c` writes the
trailer `HEADERS` block. See [grpc.md](grpc.md).

`h2.muro` also emits `clearOpen`: what a cleartext listener does
with a preface class, a peer close, an idle timeout, and the
shared or HTTP/2-only policy. `c/h2c.c` calls that and does not
decide on its own.

Hand-written core: `c/muro_http.h`, `c/router.c` (the route table,
the handler and middleware pointers, the hot per-route predicates
`staticEq`, `oneParam`, and `starHit`, and the Allow line written
into storage on the response), `c/step.h`, `c/step_book.c`,
`c/step.c` (the reference step), `c/host.c`, `c/host_h2.c`, `c/host_poll.c`, `c/host_render.c`,
`c/host_date.c`, `c/host_stream.c`, `c/proto.c`, `c/admit_glue.c`,
`c/shim.c`. `c/host_tls.c` is the OpenSSL transport, linked only
into the `-tls` binaries. `c/host_h2.c` is the HTTP/2 connection
engine. It calls the emitted `h2`, `hpack`, and `h2sem` books and
does not link OpenSSL.
`c/client.c` and `c/client_hpack.c` are the C HTTP client host. They
call the emitted `response`, `creq`, `url`, `redir`, `altsvc`,
`proxy`, `tlsauth`, and `h2client` books, and the same `h2`, `hpack`,
and `h2sem` books as the server. `c/client.c` links OpenSSL.
`MuroHttp.Client` (`lib/muro_http/client.ex`) is the Elixir host for
those books. It performs `:gen_tcp` and `:ssl` and speaks HTTP/1.1
and HTTP/2. See [client.md](client.md).
`rproxy.muro` emits `c/generated/rproxy.c` with prefix `rpx_`.
It is the server reverse-proxy policy: which accepted request may
be forwarded, which header names to drop, and which status an
upstream failure becomes. The host does not link that object.
`c/test_rproxy` links it with `c/shim.o` only. See
[reverse-proxy.md](reverse-proxy.md).
`h3.muro` emits `c/generated/h3.c` with prefix `h3_`.
It decodes a QUIC variable-length integer and one HTTP/3 frame
header. It is not an HTTP/3 endpoint. The host does not link that
object. `c/test_h3` links it with `c/shim.o` only. See
[http3.md](http3.md).
`examples/adapter/mem.c` is the socket-free backend. The step
calls the books. It does not replace them.
`priv/muro/http/step.muro` is a checked slice of that step, emitted
as `c/generated/step_slice.c` (`http_step_stepFact`). The default
host calls it through `c/step_book.c`; the `-ref` servers call
`c/step.c` instead. `c/test_step_slice` feeds the same bytes to both on
the read, the protocol write, the handler write, keep-alive, one
pipelined leftover, and the idle tick. After a close the book and
the handwritten step both ignore a later fact.
`priv/muro/http/neg/step_span.muro` claims a span
after the 413 close; `mix muro.check` refuses it, and `mix test`
gates that refusal. `docs/protocol-backend.md` lists what
the slice leaves out. The adapter stays.
Hand-written challenge, under `examples/challenge/`: `httpd.c` (main),
`app.c` (the handler), `route_glue.c`, `store.c` (SQLite), `jwt.c`
(SHA-256, HMAC-SHA256, base64url, the HS256 check), `json_text.c`
(string unescape, the UTF-8 check, and the row JSON), and
`host_body.c` (the call into `bodyClass`). `examples/hello/hello.c`
is the second server. `examples/stream/stream.c` is the third.
`examples/json/json.c` is the HttpArena JSON server (`c/muro-json`). The
prelude is under `MURO__PRELUDE`.
`c/admit_glue.c` includes `admit.h` and `session.h` together.
`conn.o` already
contains `request.muro`. Do not also link `request.o`. `conn.o`
emits `not`, `and`, and `or` because it imports `std:bool.muro`. A
book linked beside it must not import that book. `decide.muro` and
`route.muro` do not.
