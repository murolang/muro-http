# gRPC over HTTP/2

Unary gRPC on the HTTP/2 host. The book is `priv/muro/grpc/grpc.muro`.
It is emitted as `c/generated/grpc.c` with the prefix `grpc_`, and as
`MuroHttp.Grpc`. The host does not link that object. The example
calls the book, and `c/host_h2.c` writes the frames the book asks for.

## What the book decides

A unary body is one 5-byte frame: a compressed flag and a 4-byte
big-endian length, then that many message bytes. The default cap is
4 MiB. A set compressed flag is gRPC status 12. A flag above 1, a
short frame, or bytes after the one message are status 13. A length
above the cap is status 8, checked from the prefix before the payload
has to be present. A protobuf body that is not one `SumRequest` is
status 3. An unknown path is status 12. Those answers are HTTP 200,
`content-type: application/grpc`, and a trailer block. An empty body
with that block is the error form.

A content type other than `application/grpc` or
`application/grpc+` plus a token subtype is HTTP 415. Parameters
after `;` are accepted. `application/grpcx` and an empty subtype are
415. The type and `te` are compared without regard to ASCII case.
`te` must be `trailers`. On the wire the HTTP/2 header check accepts
that value only in lowercase, before this book runs. A gRPC type
with a method other than `POST` is HTTP 405. A missing or wrong `te` is HTTP 400. Those three are
plain HTTP, with no `grpc-status`. The checks run in that order, so
a bare `GET` with no gRPC type is 415.

`SumRequest` is field 1 (`a`) and field 2 (`b`), both int32 varints.
`SumReply` is field 1 (`result`). A negative int32 is the 10-byte
sign-extended varint. `add32` wraps in the low 32 bits. At most 8
protobuf fields are accepted. Unknown fields of wire types 0, 1, 2,
and 5 are skipped. A duplicate field keeps the last value.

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
`POST /benchmark.BenchmarkService/GetSum`. The sum is `add32` of the
two decoded fields. It is not a fixed reply. An unknown path is
gRPC status 12 with `grpc-message: unimplemented`.

```sh
make c/muro-grpc
./c/muro-grpc --port 8080
make c/muro-grpc-tls
./c/muro-grpc-tls --port 8443 --tls-cert cert.pem --tls-key key.pem
```

The cleartext listener is prior-knowledge HTTP/2 (`h2_prior_only`).
The TLS binary offers ALPN `h2` when a certificate is set. The
default connection cap is 4096. `--max-connections` overrides it.
`make c-grpc-check` runs the book driver and the wire tests, and
`make c-check` runs them too.
