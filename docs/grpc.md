# gRPC over HTTP/2

Unary gRPC on the HTTP/2 host. The book is `priv/muro/grpc/grpc.muro`.
It is emitted as `c/generated/grpc.c` with the prefix `grpc_`, and as
`MuroHttp.Grpc`. The host does not link that object. The example
calls the book, and `c/host_h2.c` writes the frames the book asks for.

The book is a general unary protocol. It does not name a service or
a protobuf message. `examples/grpc/getsum.c` is the benchmark
service: the path, the `SumRequest` and `SumReply` codec, and the
32-bit sum. This repo has no Elixir gRPC server, so that codec is
C only. `MuroHttp.Grpc` is the same protocol book.

## Entry points

A handler calls the book, then its own service, then the book again.

`headerFault(method, ctype, te)` checks the headers. The order is
content-type, then method, then `te`. A content type other than
`application/grpc` or `application/grpc+` plus a token subtype is
`callType`, HTTP 415. Parameters after `;` are accepted.
`application/grpcx` and an empty subtype are 415. The type and `te`
are compared without regard to ASCII case. `te` must be `trailers`.
On the wire the HTTP/2 header check accepts that value only in
lowercase, before this book runs. A gRPC type with a method other
than `POST` is `callMethod`, HTTP 405. A missing or wrong `te` is
`callTe`, HTTP 400. Those three are plain HTTP, with no
`grpc-status`. A bare `GET` with no gRPC type is 415.

`unwrap(body)` and `unwrapAt(body, max)` parse one 5-byte frame: a
compressed flag and a 4-byte big-endian length, then that many
message bytes. The default cap is 4 MiB (`defaultMaxMsg`). On
`callOk`, `verdictOff` is 5 and `verdictLen` is the message length.
The payload is that slice of the body. A set compressed flag is
`callCompressed`, gRPC status 12. A flag above 1 is `callBadFlag`,
status 13. A short frame or bytes after the one message are
`callTrunc`, status 13. A length above the cap is `callOversize`,
status 8, checked from the prefix before the payload has to be
present. Those answers are HTTP 200, `content-type: application/grpc`,
and a trailer block. An empty body with that block is the error form.

`admit(method, ctype, te, body)` and `admitAt(..., max)` run
`headerFault` and then `unwrap`. The book does not read the path.
A handler that must reject an unknown method before it looks at a
bad frame calls `headerFault`, decides the path, and only then
calls `unwrap`. `admit` is the one-shot check once the method is
already chosen.

The handler decodes the payload slice. It returns `callOk` and a
reply payload, `unimplemented` (`callPath`, status 12, note
`unimplemented`), or `invalidArgument` (`callProto`, status 3, note
`bad-body`). `verdictOf` builds that verdict. `formOf`, `httpOf`,
`grpcOf`, and `noteOf` choose the HTTP status, the reply form
(`formMessage`, `formTrailers`, or `formHttp`), the grpc-status,
and the grpc-message token.

`frameHeadLen` is 5. `frameHeadByte(n, i)` is byte `i` of the reply
header for a payload of length `n`: flag 0 and a 4-byte big-endian
length, the low 32 bits of `n`. The handler writes those bytes,
then its payload. The book does not encode the payload.

The book does not check that a path has the shape
`/<service>/<method>`. A frame check inside that test would report
status 13 or 8 for a path this process does not serve, and today
that path is grpc-status 12. The example keeps that status,
including for a path that is not `/<service>/<method>`.

## What the host sends

`MuroHttpResponse.trailers` is CRLF header lines, the same shape as
`headers`. The host copies them before the handler returns. When the
block is non-empty, response `HEADERS` and any `DATA` omit
`END_STREAM`, and a following `HEADERS` block carries `END_STREAM`.
An empty body sends no `DATA` between those two blocks.
`content-length` counts `DATA` octets only. The block is not
gzip-compressed. HTTP/1.1 leaves the field unsent. A block `h2sem`
rejects is `RST_STREAM` `INTERNAL_ERROR`. The connection stays up.

## Example

`examples/grpc/grpc.c` answers
`POST /benchmark.BenchmarkService/GetSum`.
`examples/grpc/getsum.c` matches that path and codes the two int32
fields. The sum wraps in the low 32 bits. A negative int32 is the
10-byte sign-extended varint. At most 8 protobuf fields are
accepted. Unknown fields of wire types 0, 1, 2, and 5 are skipped.
A duplicate field keeps the last value. A body that is not one
`SumRequest` is gRPC status 3. An unknown path is gRPC status 12
with `grpc-message: unimplemented`, and the frame is not inspected,
so a bad frame on that path stays status 12.
`examples/grpc/grpc_reply.c` maps those answers onto the response.
Both `c/muro-grpc` and `c/muro-arena` call it.

```sh
make c/muro-grpc
./c/muro-grpc --port 8080
make c/muro-grpc-tls
./c/muro-grpc-tls --port 8443 --tls-cert cert.pem --tls-key key.pem
```

The cleartext listener is prior-knowledge HTTP/2 (`h2_prior_only`).
The TLS binary offers ALPN `h2` when a certificate is set. The
default connection cap is 4096. `--max-connections` overrides it.
`make c-grpc-check` runs the book driver, the codec driver, and the
wire tests, and `make c-check` runs them too.

## Arena entry

`c/muro-arena` answers the same GetSum call. The reply mapping
lives in `examples/grpc/grpc_reply.c`, and the codec lives in
`examples/grpc/getsum.c`. Both binaries call them.
A request is a gRPC call when the path is
`/benchmark.BenchmarkService/GetSum`, or when the content type is
one this book accepts. Every other request stays on the arena
router, so `/baseline11`, `/echo`, and the other routes are
unchanged.

GetSum is always that example. A non-gRPC content type on that path
is HTTP 415 with body `unsupported\n`, not the router's 404. A
gRPC content type on any other path is the example as well: with
`POST` and `te: trailers`, an unknown path is HTTP 200 and
`grpc-status: 12`. A gRPC type with a method other than `POST` is
405. A missing `te` is 400. On HTTP/2 a `te` value other than
`trailers` is rejected by the HTTP/2 field check before this book
runs, as `RST_STREAM` `PROTOCOL_ERROR`. On HTTP/1.1 that value
reaches the book and is 400.

The unary profiles use HTTP/2. The shared plaintext port and the
prior-knowledge port answer over h2c. The TLS port answers when
ALPN selects `h2`. HTTP/1.1 does not send
`MuroHttpResponse.trailers`. On that protocol the status,
`content-type`, and body are still written, and `grpc-status` is
not on the wire. A successful body is the `SumReply` frame. A
gRPC fault body is empty.

The reply frame and the trailer bytes are a 256-slot ring in the
arena process, one slot per call. The host copies those bytes
into the stream before it runs the next handler, so one slot
would do for that copy. A streamed body can re-enter the poll
loop and run another call before the outer copy, and HTTP/2 can
have that many streams in flight. Workers are processes, so the
ring is not shared. The standalone example keeps one static
buffer per process: its handler does not re-enter, and the host
copies before the next call.
