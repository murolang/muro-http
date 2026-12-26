# Check

How to type-check the books, compare the committed emit, and run the C drivers.
These sections used to live in the root README.

```sh
mise exec -- mix deps.get
mise exec -- mix muro.gen --check
mise exec -- mix test
make c-check
make c-conformance
make fuzz-smoke
```

`mix muro.gen --check` type-checks each unique book once, then checks
that the committed C, Elixir, and ExUnit files still match a fresh
emit from that copy. It writes nothing. `make books-check` is the same
pair of steps, with one typecheck process per book.

`muro.exs` sets fuel to 5000000. The closed evidence walks the header
scanner, and the default fuel of 2000 is not enough. `conn.muro`
imports `request.muro`, so a serial `mix muro.gen --check` reduces
that evidence twice.

On GitHub-hosted runners, the `check` job type-checks those books as
a matrix, or restores a cache keyed on `mix.lock`, `muro.exs`, and
`priv/muro/` when those inputs have not changed, then compares the
committed files, runs `mix test`, `make c-check`, and
`make c-conformance`. The `asan` job runs `make c-sanitize` (epoll
under ASan and UBSan) and `make c-conformance` on that sanitized
binary. The `fuzz` job runs `make fuzz-smoke`, which builds
`fuzz/step_fuzz`, `fuzz/response_fuzz`, and `fuzz/hpack_client_fuzz`
with clang, ASan, UBSan, and libFuzzer, replays the seed corpora,
and fuzzes for 45, 15, and 10 seconds. The macOS job runs
`make c-check` with kqueue. It does not run the conformance suite,
which starts the hello server with `--wait epoll`.

`make c-h2spec` runs h2spec 2.6.0 (the default suite, then
`--strict`) against both `-tls` servers and, with `--cleartext`,
against both plain hello servers, through `c/h2spec.sh`. It
needs h2spec on `PATH`, or `H2SPEC` naming the binary. The TLS
runs also need the openssl CLI. It is not part of `make c-check`. See
[host.md](host.md).

`make c-h2-check` builds and runs `c/test_h2` on `c/generated/h2.c`,
the emit of `priv/muro/http2/h2.muro`. It needs no host, socket, or
OpenSSL, and it is part of `make c-check` and `make c-sanitize`. See
[http2.md](http2.md).

`make c-hpack-check` builds and runs `c/test_hpack` on
`c/generated/hpack.c`, the emit of `priv/muro/http2/hpack.muro`. It
needs no host, socket, or OpenSSL, and it is part of `make c-check` and
`make c-sanitize`. See [hpack.md](hpack.md).

`make c-grpc-check` builds `c/test_grpc`, `c/test_getsum`,
`c/muro-grpc`, and `c/muro-grpc-tls`. `c/test_grpc` checks framing,
status codes, content type, and `te`. `c/test_getsum` checks the
GetSum int32 codec, including a negative value. `c/test_grpc.py`
sends the same calls over cleartext prior-knowledge HTTP/2 and
over TLS with ALPN `h2`. It is part of `make c-check` and
`make c-sanitize`. See [grpc.md](grpc.md). `c/test_arena_grpc.py`
drives the same call on `c/muro-arena` (h2c on the shared and
prior-knowledge ports, TLS HTTP/2, HTTP/1.1 without trailers, and
the other arena routes on the same connections). `make c-check`
runs it after `c/test_arena.py`.

`make c-h2sem-check` builds and runs `c/test_h2sem` on
`c/generated/h2sem.c`, the emit of `priv/muro/http2/h2sem.muro`. It
compares the flow-control windows and the field rules with an
independent C statement of them on hand vectors, boundary sweeps, and
over a million seeded random cases, and fails if the book allocated.
It needs no host, socket, or OpenSSL, and it is part of `make c-check`
and `make c-sanitize`. See [h2sem.md](h2sem.md).

## C driver

`make c-check` compiles the drivers, `c/muro-httpd`, `c/muro-hello`,
`c/muro-hello-ref`, `c/muro-stream`, `c/muro-json`, and the `-tls`
hello and JSON servers with `-Wall -Wextra -Werror -std=c11 -O2`
and runs them. It also builds `c/test_client` and runs it against
`c/muro-hello` and `c/muro-hello-tls` (`make c-client-check`). See
[client.md](client.md).
It builds `c/test_rproxy` from `c/rproxy.o` and `c/shim.o` only,
rejects an OS or allocator call in `c/generated/rproxy.c`, and
checks the reverse-proxy tags with `muro_http_allocs() == 0`. See
[reverse-proxy.md](reverse-proxy.md).
It builds `c/test_h3` from `c/h3.o` and `c/shim.o` only,
rejects an OS or allocator call in `c/generated/h3.c`, and
checks the frame-header values with `muro_http_allocs() == 0`. See
[http3.md](http3.md).
Every server except the `-ref` ones links the default HTTP/1.1
step: `c/step_book.c` over the generated slice. The `-ref` servers
(`c/muro-hello-ref`, `c/muro-hello-ref-tls`) link the handwritten
reference step in `c/step.c`, which stays as the oracle for
`c/test_step_slice`. The `-tls` link needs OpenSSL. Plain binaries
do not link it. The target also runs `c/test_h2_tls.py` against
both TLS servers (and the matching plain server, where a cleartext
preface is prior-knowledge HTTP/2), `c/test_json_arena.py` against `c/muro-json` and
`c/muro-json-tls` (the HttpArena `/json` body, error statuses, the
dataset path, and HTTP/1.1 over TLS), and `make c-ws-check`
(`c/test_ws` and `c/test_ws.py`).
It does not run the HTTP/1.1 conformance suite, which starts the
hello server with `--wait epoll`. `make c-conformance` runs
`c/test_conformance.py` against `c/muro-hello` and
`c/muro-hello-ref`; `make c-conformance-ref` runs the reference
server alone. It also
runs `sh c/check_step_pure.sh book`, `sh c/check_step_pure.sh ref`,
`c/test_step`, and `c/test_step_ref`.
The script rejects an OS call or an OS header in the step's C file
(`c/step_book.c` for `book`, `c/step.c` for `ref`) and `c/step.h`,
and in the headers they include, and an undefined symbol in the
compiled step object that the books, the admit wall, and the render
and stream helpers do not define. `c/test_step` drives
`examples/adapter/mem.c` on the default step, and `c/test_step_ref`
drives the same program on the reference step: two
keep-alive responses whose bytes point into the caller-owned send
buffer, then a peer close of a partial request (400, body
`malformed`). `c/test_hello` runs the hello server. `c/test_http11`
runs the stream server. `c/test_route` and `c/test_tags` check the
challenge route book and the decide constructor tags. `c/test_admit`
is not
in that target. It reads a trace on stdin. It is not a pass/fail
driver.

`c/test_transport` (in `make c-check`, no OpenSSL) runs the host against a mock transport whose reads wait for a writable socket and whose writes wait for a readable one: a streamed body past the default `bodyLimit` of 16384 bytes (Content-Length and chunked), twelve streamed bodies at once so the body wait nests past eight, and a response write that must resume on input without spinning.

`make c-tls-check` builds `c/muro-hello-tls` and
`c/muro-hello-ref-tls` (OpenSSL) and runs `c/test_tls.py` against
each with a throwaway P-256 certificate from the `openssl` CLI. It
checks startup refusals (missing or mismatched certificate and key,
a plain binary given the TLS flags), HTTPS GET, POST with
Content-Length and chunked bodies (including streamed bodies past the default `bodyLimit`
of 16384 bytes), keep-alive reuse, pipelining, decrypted bytes left in
the transport under `MURO_TEST_IN_CAP=256`, ALPN `http/1.1` from
Python, `openssl s_client`, and `curl --http1.1`, an `h2` selection
when the client offers `h2`, TLS 1.2 and 1.3 accepted and 1.1 refused,
plain HTTP and junk on the TLS port closed, a stalled handshake that
neither blocks other connections nor outlives the idle deadline,
`close_notify`, two workers, and drain. Then it runs
`c/test_conformance.py --tls CERT KEY` and the plain suite on the
same binary. `make c-sanitize-tls` is the same under ASan and UBSan.

`c/shim.c` defines `muro__ALLOC` as a bump arena. The classifier
driver links `c/generated/request.c` and the shim. It does not link
`decide.c`. `request.muro` does not import that book. Do not link
`request.o` with `conn.o`: `conn.muro` already imports the request
book, so the symbols would be duplicated.

```sh
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -I c/generated -include c/shim.h \
  -c -o c/test_classify.o c/test_classify.c
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -c -o c/shim.o c/shim.c
cc -Wall -Wextra -Werror -std=c11 -O2 \
  -I c -I c/generated -include c/shim.h \
  -c -o c/request.o c/generated/request.c
cc -o c/test_classify c/test_classify.o c/request.o c/shim.o
./c/test_classify
```

The shim, the driver, and the generated file are compiled with
`-Wall -Wextra -Werror`. The generated file does not need
`-Wno-missing-field-initializers`, `-Wno-unused-variable`, or
`-Wno-unused-function`.

The driver prints `OK` and allocation counts. `methodView`,
`targetView`, `pathView`, `queryView`, `versionView`, and `bodyView`
allocate 0. On muro 0.22.34, as on 0.22.33, 0.22.32, 0.22.24, 0.22.19, 0.22.14, and 0.20.42, `classify` of
`GET /health` allocates 1 and `classify` of `POST /posts` with a
two-byte body allocates 1. That object is the `Classified` result.
See `GAPS.md`. `bodyClass`, `textOff`, and `textLen` allocate 0,
including on a 1024-byte body. Those counts are the bump arena on
this pin. The host copies the rendered slice and resets the arena.
Method, path, query, and body views still point at the original
buffer, including the path and query of an absolute-form target.
The host, not the book, allocates the one target that joins `/`
with `?query` when that URI has an empty path. A missing header is
the out-of-range empty. An empty header value points inside the
buffer and has length 0.

`c/test_conn` drives the HTTP image. Protocol moves go through
`c/proto.c`, which applies `admitChoice` from `c/generated/admit.c`
and calls the stepper in `c/generated/session.c`. The link does not
include `request.o`: `conn.muro` already imports that book. It does
not include `decide.o`: the image does not call `decide`. `session.c` and `admit.c` are separate translation units.
Their headers share `MURO__PRELUDE`. `c/admit_glue.c` includes both
and unpacks the offer.

```sh
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -I c/generated -include c/shim.h \
  -c -o c/test_conn.o c/test_conn.c
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -c -o c/shim.o c/shim.c
cc -Wall -Wextra -Werror -std=c11 -O2 \
  -I c -I c/generated -include c/shim.h \
  -c -o c/conn.o c/generated/conn.c
cc -Wall -Wextra -Werror -std=c11 -O2 \
  -I c -I c/generated -include c/shim.h \
  -c -o c/session.o c/generated/session.c
cc -Wall -Wextra -Werror -std=c11 -O2 \
  -I c -I c/generated -include c/shim.h \
  -c -o c/admit.o c/generated/admit.c
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -I c/generated \
  -c -o c/admit_glue.o c/admit_glue.c
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -I c/generated \
  -c -o c/proto.o c/proto.c
cc -o c/test_conn c/test_conn.o c/conn.o c/session.o c/admit.o c/admit_glue.o c/proto.o c/shim.o
./c/test_conn
```

A step that does not call `classify` allocates 0. That includes
`begin`, the handler reply, write progress, write done, write error,
an idle tick, eof of an empty buffer, eof while the handler is in
progress or while writing, and every event after close. A step that
classifies allocates 1, the `Classified` result. The stepper's own
moves allocate 0. `proto_begin` is outside that count. `decide`
allocates its one `Decision` inside the challenge handler, which
resets the arena before the next call.

`c/test_sess` checks the stepper by itself. With no arguments it
prints `OK`.

```sh
cc -Wall -Wextra -Werror -std=c11 -O2 \
  -I c -I c/generated -include c/shim.h \
  -c -o c/session.o c/generated/session.c
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -I c/generated \
  -c -o c/test_sess.o c/test_sess.c
cc -Wall -Wextra -Werror -std=c11 -O2 -I c -c -o c/shim.o c/shim.c
cc -o c/test_sess c/test_sess.o c/session.o c/shim.o
./c/test_sess
```
