# The host

The C host loop, reply order per key, writing a backend, and limits.
These sections used to live in the root README.

## The host loop

`c/muro_http.h` is the reusable server. `muro_http_serve` takes a
`MuroHttpConfig` and a handler `Request -> Response`. The config is
the bind host (NULL is `127.0.0.1`, IPv4 only), the port, the idle
timeout, the connection cap (1 through 65536 per worker, default 128), a log-name
prefix, and a worker count (1 through 64, default 1).
It does not carry a database path or a JWT key.
`muro_http_config_init` sets port 8080, 5000 ms, 128 connections,
a max body of 8388608, a drain of 1000 ms, 1 worker, an HTTP/2
concurrent stream limit of 100, gzip off, a gzip minimum of 256
bytes, and gzip level 1. WebSocket is off. The WebSocket message
cap is 67108864 bytes.
`muro_http_config_env` reads `MURO_HTTP_BIND`, `MURO_HTTP_PORT`,
`MURO_HTTP_IDLE_MS`, `MURO_HTTP_MAX_CONNECTIONS`,
`MURO_HTTP_MAX_BODY`, `MURO_HTTP_DRAIN_MS`, `MURO_HTTP_WORKERS`,
`MURO_HTTP_H2_MAX_STREAMS`, `MURO_HTTP_WAIT`, `MURO_HTTP_GZIP`,
`MURO_HTTP_GZIP_MIN_BYTES`, `MURO_HTTP_GZIP_LEVEL`,
`MURO_HTTP_WS_PATH`, `MURO_HTTP_WS_MAX_MESSAGE`, and
`MURO_HTTP_H2_PRIOR_ONLY`.
`muro_http_config_arg` consumes `--bind`, `--port`, `--idle-ms`,
`--max-connections`, `--max-body`, `--drain-ms`, `--workers`,
`--h2-max-streams`, `--wait`, `--gzip`, `--gzip-min-bytes`,
`--gzip-level`, `--ws-path`, `--ws-max-message`, `--h2-prior-only`,
and `--help`. A
bind host longer than 15 characters, or one `inet_pton` rejects,
makes `muro_http_serve` return -2. A connection cap outside
1..65536, a worker count outside 1..64, more than one worker on
port 0, a negative max body or drain time, an `h2_max_streams`
outside 0..256 (0 is the default of 100), a wait name this OS
cannot open, a `ws_path` that is set and is not a request path,
a negative `ws_max_message`, or a listen failure, returns -1.
SIGINT and SIGTERM
drain and return 0. Every successful listen prints
`listening <host> <port>`, including port 0. More than one worker
prints one line per listening socket.

The handler returns 0 to send the response, or -1 to close. Request
slices point at the receive buffer. That buffer stays live while the
host frames the response, after the handler returns. `reason`,
`headers`, and `body` must also stay live until that copy. A pointer
into the handler's stack does not. Extra headers are a block of
`Name: value` lines. A CR or LF in the reason, or a line break that
is not CRLF, is rejected. The host drops `Connection`,
`Content-Length`, `Transfer-Encoding`, and `Date` from that block
and writes its own. Every response gets `Date` in IMF-fixdate. The
host caches that rendering for one second. `close_after` forces
`Connection: close`. A status from 400 through 599 does too.
`owe_status` means a side effect has committed and a status must
still leave the socket. Return -1 with `owe_status` set still sends
the book's 500 before close when no status byte has been written.
Return -1 with `owe_status` clear sends nothing. If the response
does not fit, or the socket closes before any status byte, the host
copies the book's `httpInternal` bytes. It does not choose them. A
malformed request never calls the handler. The host copies
`httpMalformed`. 501, 413, and 417 are the same kind of copy
(`httpNotImplemented`, `httpTooLarge`, `httpExpect`) and do not call
the handler. `HEAD` sets the omit bit: the headers stay, including
`Content-Length` when the length is known, and no body bytes are
written.

`req->body_in` reads the body. A buffered body is already in
`req->body` as well. A streamed body has `req->body.n == 0` and
`muro_http_body_read` pulls the rest, through the server wait
(kqueue, epoll, or poll) when the socket has nothing queued. That
wait accepts and serves
other connections. It also arms the idle deadline while the image
is in decide or write, where the book timer is off. No body byte
before the deadline makes that read return. The caller then closes.
A byte of the body starts a new window. The echo pull is the write
phase: the 200 headers are already written, and
`c/test_http11` `check_body_idle` sees 200 and then a close. A
handler read is the decide phase, before any status byte.
`examples/hello` maps a failed `muro_http_body_read` to 400 with
body `bad\n`. `host_in_after` sees error 400 and copies
`httpMalformed` instead of that handler body, then closes.
`c/test_hello` `check_decide_idle` stalls `Content-Length: 20000`
and sees 400, body `malformed`, and a close. A tick for a socket
already inside that read does not step the image. In read and
idle, as in decide and write, it sets `body_idle` and clears the
deadline, so the next wait cannot arm a fresh window. The wire
tests cover decide and write. These servers do not read a body
while the image is in read or idle. `c/test_serve` still runs
that branch: `host_test_skipped_tick` marks the fd skipped, sets
the phase to read and to idle, and calls `on_tick`. It checks
that `body_idle` is set, the deadline is cleared, and the slot
stays open. That call is not a wire exchange. A nested read does not
watch a socket that is already inside a read, so those bytes stay
in the kernel until the inner read returns. Past eight nested
reads, the wait is `poll(2)` on this socket alone, and the same
deadline still bounds it. If the handler returns without reading a
streamed body, and the response pull will not read it either, the
host closes. That keeps unread body bytes from being parsed as the
next request. `MuroHttpResponse.pull` is the response side. With
`has_length`, the host writes `Content-Length` and then the pull's
bytes. Without a length, HTTP/1.1 is chunked and HTTP/1.0 is the
raw bytes followed by close. `HEAD` does not call `pull`.
`pull_end`, when set, runs once when the host drops that pull: the
body finished, `pull` returned -1, the connection closed with the
pull still stored, or the response did not keep the pull (`HEAD`, a
handler that returned -1, a response that did not fit). The argument
is `pull_user`. The callback must not call back into the host. NULL
means there is nothing to release.

`MuroHttpResponse.delay_ms` above 0 defers the response. The step
frames it as usual, and the host writes no byte of it until
`delay_ms` milliseconds have passed. To the step, the held span is an
outstanding write, the same as a socket that cannot take more, so the
books need no new state and their guarantees hold unchanged. While
it waits, the connection reads and steps nothing, so pipelined
requests behind it are answered after it, in order, and each later
delay counts from its own handler run. Bytes of an earlier batch that
the socket had not taken yet still go out first, and `idle_ms` still
bounds those unsent bytes. The deadline is one
millisecond past the handler's clock sample plus `delay_ms`, because
that sample is truncated to the millisecond, so no response leaves
early. Each worker keeps the deadlines in one min-heap whose backing arrays
grow on demand up to `max_conn`, and a connection holds at most one,
so the timer count per worker is bounded by its connection cap. The earliest deadline
feeds the wait timeout (epoll, kqueue, or poll), so a held
connection costs no wakeups until it is due. The socket is watched
only for the peer going away: `EPOLLRDHUP` on epoll, `EVFILT_READ`
with `NOTE_LOWAT` past any receive buffer and `EV_CLEAR` on kqueue,
and `POLLRDHUP` on Linux poll. Bytes from the peer do not wake the
wait, and a FIN or reset closes the connection and drops the held
response. poll without `POLLRDHUP` arms `POLLIN` and uses `MSG_PEEK`
to tell a FIN from pending bytes. Pending bytes drop `POLLIN` until
the hold is released, so the wait does not spin and those bytes are
not consumed. A half-close FIN that arrives behind unread bytes is
then only seen after the hold is released. A drain waits for a held response like any
in-flight request until `drain_ms`. A connection closed while held
sends nothing, not even an owed status, because that status would
leave early. `delay_ms` above `MURO_HTTP_DELAY_MAX_MS` (600000) is a
handler failure. HTTP/2 does not defer yet: a deferred response on a
stream takes the handler-failure path (500 with `owe_status`,
`RST_STREAM` otherwise) rather than answering early. A file body is read with `pread`
into that pull window. `sendfile` is not wired in. A later use of it
has to keep the same per-connection tail, the same pipelined batch,
and the same short-write order as a pull. TLS and HTTP/2 still copy
through the existing write path. The
default max body is 8388608. `0` rejects every positive length.
A length equal to the max is accepted, including 0. `--max-body`
and `MURO_HTTP_MAX_BODY` set it. Once the headers are
done and a `Content-Length` is known, `host_in_policy` returns 413
when that length is over the max. The host copies `httpTooLarge`
and closes. It does not read the body to the end first. That holds
for a length of at most `bodyLimit` (16384 by default) and for a
longer one, including `4294967295`. `c/test_http11` sends a prefix
of that body and still gets 413. A length of at most `bodyLimit`
that is within the max stays buffered: the image waits
until those bytes have arrived. A chunk whose size is already in
the buffer at that point, and whose decoded length would pass the
max, is 413 before the handler. A later chunk, read only after the
200 has been written, cannot become a 413. The host stops before
that chunk's data is copied out and closes the connection. The
chunked response has no last-chunk. `c/test_http11` checks that
close.

`Expect: 100-continue` on an otherwise acceptable HTTP/1.1 request
writes `HTTP/1.1 100 Continue` and `Date` before the body is read,
unless the body is already in the buffer or the method is `HEAD`.
A short write leaves the interim outstanding. Until the last byte
is written the socket is not watched for read, so bytes that arrive
during that write, including a pipelined request, stay in the kernel
and are classified together after the interim. The driver waits
until those headers have been taken, then sends the body and the
next request before the interim finishes. The host does not
send 100 on HTTP/1.0, and it does not turn that Expect into 417. Any
other Expect value on HTTP/1.1 is 417 and the body is not read.

SIGINT and SIGTERM set a flag. The loop then stops accepting,
closes idle connections (idle, or read with an empty buffer), and
lets a request that has already reached the handler finish. The
process exits 0 when no connection remains or `drain_ms` has passed.
The default is 1000. `--drain-ms` and `MURO_HTTP_DRAIN_MS` set it,
from 0 through 86400000. A negative max body or drain time makes
`muro_http_serve` return -1. The flag is noticed between waits and
inside `muro_http_body_read`. That arms the drain at once, on that
same turn: the listen socket closes, idle connections close, and
the body read keeps going until the body ends, `drain_ms` passes,
or the idle deadline passes with no further body byte. The process
then exits 0. One worker is that process. Above one worker, the
parent forwards SIGINT and SIGTERM and waits. Each worker drains
itself. The parent returns 0 when every worker exits 0.

`c/host.c` is the socket adapter. It owns the sockets, the buffers,
the connection table, the clock, and the wait. HTTP/1.1 for one
connection (classify, admit, the handler, keep or close, the body
limit, the idle deadline) is the step: `c/step_book.c` over the
generated step slice by default, or the handwritten reference step
`c/step.c`. The adapter reports facts and writes the span the
step returns. That span points at the
connection's own send buffer. `docs/protocol-backend.md` is the
contract. `make c-check` compiles both with
`-Wall -Wextra -Werror -std=c11 -O2`, then runs the drivers. The
loop does not choose a session move. The step writes 100, 413, and
417, and it writes 501 for a method the book marks with method code
1. It copies the book's 400 and the book's unimplemented transfer
coding (origin 2). `host_in_policy` does not answer that coding.
The adapter formats `Date` and passes 29 bytes in. The image
chooses malformed and unimplemented. A partial `100 Continue`
stays unsent until the wait can write the rest, and that socket is
not watched for read while the interim is short. `sent_100` is set
only after the last byte.

`c/host_poll.c` waits with kqueue on macOS and epoll on Linux.
`poll(2)` is compiled on both and is the fallback. `--wait poll`
or `MURO_HTTP_WAIT=poll` selects it. The idle tick is a one-shot
deadline on every backend, armed for the soonest connection
deadline. An earlier ready socket does not move that deadline.
`poll(2)` takes ready events from a rotating cursor, so a wait
that fills its event cap still visits high-index sockets on the
next wait. kqueue and epoll return kernel order. They do not keep
that cursor. A level-triggered fd that did not fit in the batch
stays ready for a later wait. When the idle tick is due, one
slot in the batch is the timer on every backend. An fd event is
not written into that slot. A write-only hangup without
writability is an error and closes that slot; a peer FIN while the
host is still reading becomes `evEof`, and a request that already
arrived can still be answered. The image's timer field says whether
that phase is waiting. A tick during the handler phase or write is
not delivered: the book would hold. While `muro_http_body_read` is
blocked in those phases, the host arms this same deadline.
`c/test_http11` sends `POST /echo` headers with
`Content-Length: 20000` and then no body. The stream server writes
200 and the socket closes after the idle timeout. A socket that
has sent only part of a header, or only part of a body, stays in
the set. The loop keeps serving the other sockets. A close that
still owes a status writes it and returns. That write does not
wait for the peer: `EAGAIN` returns immediately, so one full send
buffer cannot stall the table. The peer may miss that last status
if its window is already full.

The default is one worker. That path does not fork and does not
set `SO_REUSEPORT`. The books, the shim arena, and this loop are
single-threaded, so extra workers are processes, not threads.
Each has its own event loop, connection table, and arena.
`max_conn` is per worker. Connection slots are allocated on demand in
fixed-address chunks of 32 slots (preferring the lowest free index) up
to `max_conn` and freed at shutdown, so an idle worker does not hold
the full table. On Linux each worker binds the same
address with `SO_REUSEPORT` and accepts on it. macOS
`SO_REUSEPORT` does not spread accepted TCP connections, so there
the parent binds once, accepts with `poll(2)`, and passes each
socket to a worker with `SCM_RIGHTS`, round-robin. The listen
backlog is `SOMAXCONN`. If every worker channel is full, the
parent waits until one can take the socket and then scans the
workers again. It does not close an accepted socket because the
workers are busy. The parent's copy stays open until the worker
has received the fd and written one ack byte back. `EINTR` on
that send is retried. A channel that
errors is removed from the rotation. A worker that dies from a
signal or a non-zero status stops the rest of the pool. A drop
that does happen (the process is shutting down, or no worker
channel is left) is counted and written as
`handoff drop N: reason`, and the parent exits with
`handoff drops N`. The workers still use the selected wait. A
count that cannot be set up returns -1. The parent is not an
HTTP worker.

Each accepted socket is one `Conn` and one session. The adapter
turns an accepted fd, arrived bytes, a finished write, a hard write
error, a peer close, and a due deadline into `StepIn`. The step
feeds those through `proto_admit` and then `step`, the same order
as `c/test_conn`. A refusal closes the socket. The image does not
run. A read error closes the socket and is not `evError`: that
event holds while the phase is read. A response write error is
`evError`, and the image shuts. A `100 Continue` write error closes
with no `evError`, including when some of that span was already
written. That flag stays set until the last byte is accepted. A
short write is not a fact. The adapter retries the same pointer.

The write range in the image stays length 16. `priv/muro/http/render.muro`
is `httpRender(status, reason, date, extraHeaders, body, keep, omit)`.
The book writes the status line, then `Date`, then `Connection`,
then `Content-Length` or `Transfer-Encoding: chunked` or neither
(close-delimited), then the handler's extra headers, then the body
unless `omit` is 1. `--backend c` emits it. The host copies that
slice into its own buffer and writes it, reports `evProgress` for
the bytes the socket took, then `evDone`. A pulled body is more
than one write: the image stays in write until the last byte, and
`evDone` is that end. Pipelined bytes stay in the receive buffer.
`endOff` and `more` say where the next request starts. For a body
the host will stream, `endOff` is the end of the bytes already
buffered, so that prefix is consumed and not parsed again. The host
does not read the next request while a response is in progress. The
arena resets after each copy, including each chunk. Header walks do
not reset it, so a handler may still hold slices. A buffered
response has to fit the 69632-byte write buffer. A larger body is a
pull. A decoded chunked payload near 64 KiB can fail that copy and
the host closes. That limit is the 69632-byte write buffer. It is
not the stream threshold. Streaming starts above `bodyLimit` (16384 by default, set in `priv/muro/http/limits.muro`). The receive
buffer is 65536. The stream example uses a pull for a body that
size.

### Pipelined writes

`StepOut.more` is 1 when the receive buffer already holds bytes
past this response and the span is a finished buffered response.
The host then copies that span and asks the step for the next one
before it writes. Up to 32 spans, or 16384 bytes, leave in one
`write(2)` on plain TCP, or one `SSL_write` under TLS. The step
still receives one `MURO_STEP_WROTE` per span, in order. For a
copied span the host sends it when it takes the copy, so each
request's handler runs once. The last span of a batch stays
outstanding until the socket answers.

A single keep-alive response has `more` 0. It is written from the
step's pointer, with no extra copy and no extra syscall. The host
does not wait for another read to fill a batch. It writes when the
step has no further complete response in the bytes already read,
or when the 16384-byte or 32-span cap is reached.

A span larger than 16384 bytes is not copied. The host writes the
batch it has, then writes that span on its own. `100 Continue`, a
pulled or streamed body, and HTTP/2 are not batched.

A short write, `EAGAIN`, or a TLS `WANT_READ` / `WANT_WRITE` does
not rewind the step. The bytes the socket did not take stay in the
connection's tail buffer (at most 16384 bytes plus a close
response's status line). The host writes them first and in order,
and it does not read from the connection or step it until they are
out, so no later response can overtake them. A retry after a TLS
`WANT_*` presents the same bytes. When that first write accepted no
bytes, the host moves the stack batch onto the heap tail; under TLS
that retry is valid only because
`SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER` is set in `c/host_tls.c`. If
the peer takes nothing for a whole idle window, or the write fails
hard, the connection closes.

### Reply order per key

`priv/muro/http/family.muro` is a hold rule over a fixed script. It
is not the poll loop. One key is one connection. `accept` opens on
arrival and is never held. `reply` stays held while any earlier
instance of that same key is unresolved. An earlier accept counts,
and so does an earlier reply. Another key does not. The rule does
not order replies across different connections. `--backend fsm` emits
the dispatcher as `MuroHttp.FamilyFsm.Conns`. `--backend c` omits a
family, so `c/host.c` never calls it. The poll loop still admits
one socket through `admitChoice` and `muro__sess_conn_step`.

`mix muro.check` walks one fixed script: key `a` is accept, then
reply, then reply, and key `b` is accept. These lines hold:

- `drained`, on the one-reply meeting: 3 reachable states, 3
  transitions. When the host has taken the reply, its inbox is empty.
- `reply-order`: 3721 reachable states, 10521 transitions. An opened
  reply has every earlier reply of that key, known when it opened,
  resolved.
- `accept-free`: the same 3721 states and 10521 transitions. An
  accept is not held.
- `reply-opens`: the same 3721 states and 10521 transitions. A held
  reply is later opened. This is the script. It has no fairness
  filter.

`reply-order`, `accept-free`, and `reply-opens` share one graph.
3721 and 10521 are a regression pin of that script. 10521 is the
successor table, not a breadth-first parent map. A different count
means the script, the meeting, the hold rule, or the checker
explored a different graph. `test/family_test.exs` runs
`Muro.CLI.Check.run` on `family.muro` and asserts the `drained`
line and the three 3721 / 10521 lines. `mix test` runs that file.
The `check` job runs `mix test`, so those counts are a CI result.
The jobs do not print the counts as their own log line. The walk
is not a proof for every key count, and it is not a bound on live
sockets. The pin proves the hold rule for any number of keys and
any number of instances (`agda/Muro/Family.agda` in muro 0.22.34).
This repository does not contain that proof. The program that
writes the dispatcher is not proved. `test/family_test.exs` also
replays two keys on the emitted
dispatcher, in host order: accept, then reply. An accept on one key
opens while the other key has a live reply. A later reply stays held
until the earlier reply of that key resolves. A session step on a
held reply is refused. Withdrawing the held reply does not open it.
A reply whose turn has finished is reported until `resolved`. A
second send on `reply-out` is refused. That is the emitted machine.

The same pin does not prove three properties of the poll loop.

- `nconn` stays at most `max_conn`. The family has no numeric cap.
  `accept_some` accepts while `nconn < max_conn`. `c/test_serve`
  refuses a cap outside 1..65536, and accepts 1025 and 65536 on
  the flag and in the environment. The same program runs
  `host_test_skipped_tick` for a skipped fd in read and in idle.
  That check is the host `body_idle` flag, not this cap.
  `c/test_e2e` fills the table at `max_conn` 1 and across multiple
  chunks at `max_conn` 200, checks the cap, and reuses the slots.
- An accepted connection is eventually closed. `reply-opens` is the
  script above. A keep-alive connection stays open. The hold rule
  does not make the host resolve.
- A closed connection never arrives another reply. A later `reply`
  of that key can still open. On one connection, `neg/write_closed.muro`
  is refused, the stepper refuses a send after `end`, `admitChoice`
  on phase closed refuses, and the image returns the closed state.
  `close_slot` drops the fd. Those checks are not the family.

An older reply that arrives after a newer one has opened runs beside
it. The host does not do that. It does not read the next request
while a response is in progress. The formula does not say so.

## Writing a backend

A backend owns the bytes and the clock. It does not own the
HTTP/1.1 decisions. `c/step.h` is the contract.
`docs/protocol-backend.md` lists the facts and the actions.

Bind a recv buffer and a send buffer with `muro_http_step_bind`.
Report one fact at a time: a connection was accepted
(`MURO_STEP_ACCEPTED`), request bytes are already in the recv
buffer (`MURO_STEP_BYTES`), the peer closed
(`MURO_STEP_PEER_CLOSED`), a write of `n` bytes finished
(`MURO_STEP_WROTE`), that write failed hard
(`MURO_STEP_WRITE_FAILED`), or the armed deadline is due
(`MURO_STEP_NOW`). Pass monotonic time and 29 bytes of IMF-fixdate.
The step does not read the clock and does not call `read`,
`write`, `accept`, or `poll`.

Perform what comes back. Write `StepOut.bytes` from the pointer
the step returned. On the keep-alive path that pointer is inside
the send buffer passed to `muro_http_step_bind`. Copying it again
is the regression this split avoids. A short write retries that
same span and reports `MURO_STEP_WROTE` only for the bytes taken.
Arm `wake_at` (0 disarms). Close when `close_conn` is set. If
`status_now` is set, write `status` first without waiting out a
full send buffer.

Readable and writable are not facts. `:gen_tcp` has no readiness
event, and neither does a muro-beam process. Both can still report
"bytes arrived" and "write of n bytes finished".

`examples/adapter/mem.c` is that loop with no socket. `make c-check`
builds it as `c/test_step`. The reference server is still
`c/host.c`. Workers, the listen backlog, and `--wait poll` stay
there. `MURO_HTTP_WORKERS` and `--workers` are 1 through 64. The
default is 1 and does not fork. `--wait poll` or
`MURO_HTTP_WAIT=poll` forces `poll(2)`.

### Transport

`MuroHttpConfig.transport` is the byte stream under the step. NULL
is plain TCP: `read(2)` and `write(2)` on the socket and nothing
else. `c/host_tls.c` is the OpenSSL transport. `open` makes one
`SSL` per accepted socket. `SSL_ERROR_WANT_READ` and
`SSL_ERROR_WANT_WRITE` come back as `EAGAIN`, so the handshake and
every record wait in the same loop as any other socket.

A transport call can wait on the opposite readiness, and the
transport says which (`read_wants_write`, `write_wants_read`). The
host arms what that call waits for:

- `rd_blocked`: the last read returned `EAGAIN` waiting for a
  writable socket. The slot watches for writable as well as
  readable, and a writable event runs the read again.
- `wr_blocked`: the last write returned `EAGAIN` waiting for a
  readable socket. The parked span is not watched for writable (the
  socket would report ready at once and the retry would spin). The
  slot watches for readable, and the next readable event clears
  `wr_blocked` and resumes the write.
- A streamed body read (`muro_http_body_read`) honors
  `read_wants_write` too. `host_io_once` waits for writable on that
  fd while the read is blocked that way, and the poll fallback past
  eight nested reads polls for `POLLOUT` instead of `POLLIN`.

A record can leave decrypted bytes inside the transport after the
socket has drained (`pending`); `read_pending` reads those after
each turn, and the body reader checks `pending` before it waits.
Close drops the body reader's transport pointer, sends one
non-blocking `close_notify` unless the session failed, and frees the
transport connection. The step and the books see the same bytes
either way. `c/test_transport.c` exercises both blocked directions,
the streamed body wait, and the nested poll fallback with a mock
transport. `handshake` and `alpn_h2` are the last two fields of
`MuroHttpTransport`. The mock in `c/test_transport.c` sets both to
null. That transport has no handshake, so the host probes the
preface. The mock does not send one, and the connection stays
HTTP/1.1. A shorter positional
initializer is a `-Wmissing-field-initializers` error.

`c/host_tls.c` finishes the handshake with `SSL_accept` before any
application read. The server ALPN list is `h2`, then `http/1.1`.
`SSL_select_next_proto` follows that order. No ALPN extension keeps
HTTP/1.1, because the select callback does not run. A client that
offers ALPN and shares neither id fails the handshake.

When the selected protocol is `h2`, the slot calls `c/host_h2.c`
instead of `muro_http_step` for application bytes. That file calls
the emitted `h2`, `hpack`, and `h2sem` functions. It does not link
OpenSSL. The handler is the same `MuroHttpHandler`: the host builds
an HTTP/1.1 request image (`METHOD path HTTP/1.1`, `Host` from
`:authority` when the block has no `host`, other regular fields,
body in `req->body`) and copies the response out before
`muro_http_reset`. When gzip is enabled, that buffered response is
rewritten first, the same way as HTTP/1.1. `HEAD`, 204, and 304 send no `DATA`. A handler
`close_after` does not close the HTTP/2 connection.

The server's first flight is a non-ACK `SETTINGS` (header table
`hpack_advertisedHeaderTable()` (4096), push disabled, `h2_max_streams` concurrent streams (default 100, 1 through 256, set with `--h2-max-streams`), initial window `h2sem_recvInitialWindow(max_body)` (`clamp(max_body + 16384, 65535, 2^31-1)`),
max frame 16384, max header list `h2_defaultMaxHeaderList()` (65536)). After a valid preface it adds a one-time connection
`WINDOW_UPDATE` of `h2sem_recvConnRaise(max_body)` octets when `max_body > 49151`. Client `SETTINGS` is acked.
`SETTINGS_HEADER_TABLE_SIZE` caps the encoder dynamic table via
`hpack_encoderTableCap` (`min(peer, 4096)`).
`SETTINGS_INITIAL_WINDOW_SIZE` adjusts every existing stream send
window through `initialUpdate` and is the window for streams opened
later. `SETTINGS_MAX_FRAME_SIZE` caps each `DATA` frame the server
sends. `PING` is acked with the same 8 octets. `HEADERS` and
`CONTINUATION` are one header block, capped at
`h2_defaultMaxHeaderBlock()` (65536 octets) by
`h2_checkHeaderBlockDefault` (`GOAWAY` `ENHANCE_YOUR_CALM` when
exceeded). Only `END_HEADERS` is defined
on `CONTINUATION`; any other flag is ignored and every payload
octet is a fragment. `END_STREAM` is the flag on `HEADERS`. A
field block the host discards (a refused stream, a stream already
reset, or a stream error on `HEADERS`) is still decoded, so the
HPACK dynamic table stays aligned with the peer. A decode failure
is `GOAWAY` `COMPRESSION_ERROR`. The request body is buffered up
to `max_body`, then the handler runs. A declared `content-length`
above `max_body` (without `END_STREAM`) is rejected at `HEADERS` with
`413`, and a `DATA` frame past `max_body` is answered `413` with no
body (`h2sem_bodyHeaderAdmit`, `h2sem_bodyDataAdmit`); if the client
half is still open, the server immediately sends `RST_STREAM`
`NO_ERROR` (RFC 9113 §8.1) to close the stream and free its slot,
while the connection stays up. Concurrent uploads whose combined
buffered bytes would exceed `h2sem_recvBodyBudget(max_body)`
(`recvLimit - 16384` when `max_body` is at most 2147467263, and
`min(max_body, 2^31-1)` from 2147467264 through 2147483647) are refused on the offending stream with
`RST_STREAM` `REFUSED_STREAM` and release their held credit so active
streams cannot deadlock. An
allocation failure while copying a decoded field, building the
HTTP/1.1 request image, updating the dynamic table, buffering
the body, copying the handler response, or queueing the
response is `GOAWAY` `INTERNAL_ERROR`, and the connection
stops reading. Response `DATA` is split by the
peer max frame size and by `dataSend` on the connection and stream
windows, and it resumes when a `WINDOW_UPDATE` arrives. Receive windows start at `h2sem_recvInitialWindow(max_body)` (at least 16 KiB above `max_body` when `max_body` is at most 2147467263; from 2147467264 through 2147483647 the window stays at 2^31-1 and that headroom shrinks so the budget still covers `max_body`) and are managed by
`h2sem_recvData` and `h2sem_recvRelease`: unbuffered octets (padding
or dropped/413/refused/reset frames) are refunded at once, while
buffered request-body octets stay charged against the connection
window until the body is released (after the handler response is
copied, on 413 discard, on `RST_STREAM`, or on slot release), bounding
buffered request bodies across a connection to
`h2sem_recvBodyBudget(max_body)`.

A response `pull` is not capped by `max_body`. That limit applies
to the request body only. The host calls `pull` with the number of
octets `h2sem_sendable` allows for the next DATA frame, also capped
by the room left in the output buffer, and writes those bytes
straight into the frame. A known length (`has_length`) sends
`content-length` and puts `END_STREAM` on the last DATA frame. A
known length that ends early, or a `pull` that returns -1, is
`RST_STREAM` `INTERNAL_ERROR`. An unknown length omits
`content-length` and finishes with an empty DATA frame that carries
`END_STREAM`. `HEAD`, 204, and 304 do not call `pull`. `HEAD` with
`has_length` sends that `content-length` and no DATA. `pull_end`
runs once when the host drops the pull, including when the
connection is freed mid-body.

A connection error queues `GOAWAY` with `last_sid` (the highest
stream id accepted on `HEADERS`) and the book's code, then the host
closes after those bytes are written. A stream error sends
`RST_STREAM` and the connection stays up. A stream error that
follows a peer `RST_STREAM` in the same read (`DATA`, a
`WINDOW_UPDATE` of 0, a frame size error) still sends one
`RST_STREAM`, and never a second one for the same stream. Nothing is
sent in reply to the peer's `RST_STREAM` alone. A bad preface, once the
connection is already HTTP/2, is
`GOAWAY` `PROTOCOL_ERROR` after the initial `SETTINGS`. More than
`h2_max_streams` open streams gets `RST_STREAM` `REFUSED_STREAM`. A second field
block on the request is trailers and must carry `END_STREAM`; without it the
stream is `RST_STREAM` `PROTOCOL_ERROR` and later `DATA` is not
the request body. A handler can set `MuroHttpResponse.trailers`
to CRLF header lines. The host then omits `END_STREAM` on the
response `HEADERS` and on `DATA`, and sends a following `HEADERS`
block with `END_STREAM`. An empty body sends no `DATA` between
those blocks. `content-length` counts `DATA` octets only. That
block is not gzip-compressed. HTTP/1.1 leaves the field unsent.
A trailer block `h2sem` rejects is `RST_STREAM` `INTERNAL_ERROR`.
`HEADERS` on a non-zero even stream id is
`GOAWAY` `PROTOCOL_ERROR`. `PRIORITY` on an idle even stream is
ignored. A finished stream in state closed leaves its slot. The
id stays closed, so `HEADERS` on it is `GOAWAY` `STREAM_CLOSED`.
The idle deadline sends `GOAWAY` `NO_ERROR`. A peer `GOAWAY`
refuses new streams.

A connection with no TLS handshake is classified from its first
bytes, once, before the first request. `h2_checkPreface` classifies
those bytes. `h2_clearOpen` chooses the next step from that class,
whether the peer closed, whether the idle timer fired, and the
listener policy. The default policy is shared: HTTP/1.1, and also
the HTTP/2 connection preface. A strict prefix waits for more input
and refreshes the idle deadline. The preface may arrive one byte at
a time. When all 24 match, the connection is HTTP/2 from byte 0,
including any frames in the same read, and `c/host_h2.c` checks the
preface again. Any differing byte is HTTP/1.1, and the buffered
bytes are parsed unchanged. A partial preface that then ends, or
that sits until the idle timeout, is HTTP/1.1 on a shared listener.

`--h2-prior-only` or `MURO_HTTP_H2_PRIOR_ONLY=1` (`h2_prior_only`)
is HTTP/2 prior knowledge and nothing else. An invalid preface, or
a preface prefix ended by EOF or the idle timeout, is
`GOAWAY` with `PROTOCOL_ERROR` (error code 1), then the connection
closes. RFC 9113 section 3.4 allows a server to omit that GOAWAY
when the peer might not be HTTP/2. This listener has already
declared that it speaks only HTTP/2, so it sends the frame. A
preface prefix with the peer still open still waits. A matching
preface is HTTP/2 even if the peer has already closed. An idle
connection that received no bytes is the same as a prefix ended by
the idle timer.

An HTTP/1.1 request that carries `Upgrade: h2c`,
`Connection: Upgrade, HTTP2-Settings`, and `HTTP2-Settings` is
ordinary HTTP/1.1. RFC 9113 deprecated that Upgrade because the
mechanism was not widely deployed, and only prior knowledge is
supported. A TLS listener is unchanged: ALPN selects `h2` or
`http/1.1`, and this check does not run on a connection that has a
handshake.

`OPTIONS *` is answered before the application handler: 204, with
`Allow` listing `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`,
and `PATCH`, and the connection stays open. Set `options_star` on
the config to replace that response. The decision is in the router
book: `starAsk`, the predicate that is true only for the method
`OPTIONS` and the target exactly `*`, and `starCode`, `starStatus`,
and `starAllow`.

A plain-TCP listener can name one WebSocket path with `ws_path`,
`--ws-path`, or `MURO_HTTP_WS_PATH`. The default is off, and a server
that leaves it unset is unchanged. The path starts with `/`, it is
at most 256 bytes, and it has no space, no control byte, and no `?`
or `#`. An empty or invalid path makes `muro_http_serve` return -1.

After the preface check has chosen HTTP/1.1, the host looks at the
bytes already read. The first complete request whose path equals the
configured path and whose `Upgrade` field is `websocket` is the
upgrade. Earlier complete requests on that connection are answered
as HTTP/1.1. If a response is still being written, the upgrade is
set aside and taken when that response has left the socket, including
when it arrived in the same segment as the request in front of it or
in a later segment while the write was parked. The host looks again
whenever the connection is quiet: after a write finishes, after the
step is driven, and after a held tail is released. The upgrade and
any bytes after it go to `c/host_ws.c`.
The books there own the handshake, framing, masking, fragmentation,
Close, Ping, Pong, and UTF-8. The host reads, writes, and applies
backpressure. After each successful read it delivers every complete
message before reading again, and one readiness turn reads at most
256 KiB. A level-triggered wait reports bytes still queued, so one
connection cannot hold the loop for a whole burst. A short write stops
further reads until the queue drains. The write interest is the same
one HTTP/1.1 uses. Poll, kqueue, and epoll share that interest.
There is no backend-specific WebSocket path.

`ws_on_message` runs for each complete text or binary message. The
send function is valid only for that call, and the message bytes are
valid only until the call returns. A null callback accepts the
upgrade and sends no data frames. The host still answers Ping and
Close. A refused upgrade is the HTTP response `c/host_ws.c`
produces, and then the connection closes.

A TLS listener ignores `ws_path`. WebSocket is not served on it.

An open WebSocket uses the same `idle_ms` window as any other
connection. The window refreshes when input is accepted or a write
makes progress. When it expires the host sends Close 1001 with
reason `idle timeout` and waits 2 seconds for the peer's Close
before it drops the TCP connection. A connection that has not
finished the opening handshake is dropped with no Close frame.
On SIGINT or SIGTERM, a WebSocket with nothing queued
and no unread bytes is idle and closes at once. One that still has
output queued, or unread bytes, is not idle. A full idle window with
no write progress still closes it.

`--ws-max-message` (`MURO_HTTP_WS_MAX_MESSAGE`) is the largest
message and the largest frame, in bytes. The default is 67108864.
A value outside 1 through 2147483647 is rejected. A message over
the cap is refused with Close 1009 before the payload is buffered.

`make c-h2spec` runs [h2spec](https://github.com/summerwind/h2spec)
2.6.0 against `c/muro-hello-tls` and `c/muro-hello-ref-tls`, and
with `--cleartext` against `c/muro-hello` and `c/muro-hello-ref`.
Each run is the default suite and then `--strict`. `c/h2spec.sh`
makes a throwaway certificate for the TLS runs, starts each server
on an ephemeral port, and fails unless every case passes, except
the one cleartext case below. Both TLS servers pass all 146
default cases and all 147 strict cases. Both cleartext servers
pass 145 of 146 default cases and 146 of 147 strict cases. The one
failure is h2spec 3.5.2, which sends a preface that does not match
and expects `GOAWAY`. On a cleartext listener those bytes are
HTTP/1.1. The target is not part of `make c-check`, because it
needs h2spec on `PATH` (or `H2SPEC`). The TLS runs also need the
openssl CLI. `H2SPEC_TIMEOUT` sets the per-case timeout in
seconds (default 2).

## Response gzip

Gzip is a host feature on any handler's buffered response. It is
off unless `--gzip` or `MURO_HTTP_GZIP=1`. `MURO_HTTP_GZIP` is only
`0` or `1`. `--gzip-min-bytes` (`MURO_HTTP_GZIP_MIN_BYTES`, default
256) is the smallest body. `--gzip-level` (`MURO_HTTP_GZIP_LEVEL`,
default 1) is the compression level, 1 through 9. When the host is
built with libdeflate that number is a libdeflate level. Otherwise
it is a zlib level. Level 1 stays the default: on the json-comp mix
it has the highest requests per second divided by bytes per response
squared. Higher levels write a smaller body and a lower score. A bad
value fails config parsing. A server that does not enable gzip does
not compress and does not add `Vary`.

The rewrite runs after the handler returns and before framing. The
books still choose the status line, `Date`, `Connection`, and
`Content-Length`. `Content-Length` is the compressed size because
the host writes it from the body length. `Content-Type` is left as
the handler set it.

Compression happens only when every condition holds:

- gzip is enabled in the config
- the method is not `HEAD`
- the status can carry a body (not 1xx, 204, 205, 206, 304, or 416)
- the handler did not set `pull`, so the body is not streamed or chunked
- the handler header block has no `Content-Encoding` and no `Content-Range`
- `Cache-Control` has no `no-transform` token (comma list, case-insensitive)
- the body is at least the configured minimum
- the uncompressed response fits in the HTTP/1.1 send buffer (69632 bytes, status line and headers included). A body that does not fit is sent on the existing too-big path, uncompressed. HTTP/2 still refuses a body above 8 MiB
- `Content-Type`, taken before `;` and compared without regard to case, is `text/*` except `text/event-stream`, `application/json`, `application/javascript`, `application/xml`, `application/xhtml+xml`, `image/svg+xml`, or any type whose structured-syntax suffix is `+json` or `+xml`. No `Content-Type`, `text/event-stream`, or any other type, is not compressed
- the client accepts `gzip` or its alias `x-gzip`
- the gzip result is strictly smaller than the original, and the compressed response still fits

The host then adds `Content-Encoding: gzip`. Other handler headers
stay. A strong `ETag` (the value starts with `"`) is rewritten to
the weak form `W/"..."`. A weak `ETag` (`W/`, case-sensitive) stays.
The `ETag` changes only when the body bytes change.

`Vary: Accept-Encoding` is also sent when the response was eligible
but was not compressed: the client sent no `Accept-Encoding`, did
not list gzip, or sent `q=0`, or the compressed bytes were not
smaller, or the compressed frame would not fit. Eligible means gzip
is on, the body is buffered, the status can carry a body, the type
is compressible, the body is at least the minimum, there is no
`Content-Encoding` or `Content-Range`, there is no `no-transform`,
and (unless the method is `HEAD`) the uncompressed response fits.
If the handler already sent `Vary`, the host appends
`, Accept-Encoding` unless some `Vary` token is `Accept-Encoding`
or `*`. An empty `Vary` value (`Vary:` or `Vary:` with only spaces)
becomes `Vary: Accept-Encoding`, not `Vary: , Accept-Encoding`.
Ineligible responses (a tiny body, a non-compressible type,
204, 304, a pull, `no-transform`, an existing coding) do not gain
this `Vary`. `HEAD` of an eligible response gets that `Vary` and
the same uncompressed headers as a non-gzip server, including no
`Content-Encoding`. `HEAD` is not compressed.

`identity;q=0` or `*;q=0`, with no acceptable gzip, is not turned
into 406. The host sends the identity body.

`Accept-Encoding` lines are combined. Tokens match without regard
to case. `*` selects gzip only when gzip is not listed itself, so
`gzip;q=0, *` does not compress and `*;q=0, gzip` does. A qvalue of
0 is not acceptable. A qvalue is `0`, `0.`, `0` plus up to three
fraction digits, `1`, `1.`, or `1.000`. The parameter name `q` is
case-insensitive. Whitespace is allowed around `;` and around `=`
(`gzip ; q = 0.8`). RFC 9110 writes the weight as `q=` with no
space inside that token, so this parser is looser there. An invalid
qvalue, a second `q` on the same member (`gzip;q=0.5;q=0.8`), an
empty list, or a malformed token drops that member and does not
count it as an explicit gzip, so a later `*` can still match. Two
`q` parameters are not last-wins. Parameters other than `q` are
ignored. No header means do not compress.

`br` is not implemented. A list that also offers `br` still selects
gzip when gzip is acceptable.

Each request is compressed on its own. There is no cache of
compressed bodies. One worker process owns one compressor, created
in `host_gzip_install` and freed in `host_gzip_shutdown` when that
worker returns from `muro_http_serve`, including after SIGINT or
SIGTERM.

When the host is built with libdeflate (`pkg-config --exists
libdeflate`, or `LIBDEFLATE_CFLAGS` / `LIBDEFLATE_LIBS`), the
compressor is `libdeflate_alloc_compressor` at `gzip_level`. Each
body is one `libdeflate_gzip_compress` into a buffer of
`libdeflate_gzip_compress_bound` bytes. `LIBDEFLATE=0` forces the
zlib path even if the library is installed. A container image that
wants this path installs the libdeflate development package before
`make`. Without that package the build uses zlib and still gzips.

On the zlib path the compressor is one `z_stream`. `deflateReset`
runs before each request. The stream is `deflateInit2` with
windowBits 15+16 (a gzip wrapper), memLevel 8, and
`Z_DEFAULT_STRATEGY`, into one buffer of `deflateBound` plus 32
bytes, finished in one `Z_FINISH`.

The scratch stays live until the next rewrite or that shutdown,
which is after framing has copied the bytes into the connection
send buffer. Close, a short write, and a failed write do not free
the scratch early and do not leak it.

Responses the host writes itself (400, 413, 417, 501, 100 Continue,
and the other literals) never pass through this rewrite. A handler
status of 400 or above is not special: a 404 with a JSON body is
compressible.

HTTP/2, in a `-tls` build, applies the same rewrite in the one
place that takes the handler's buffered response, before those
bytes are copied onto the stream. `Content-Encoding` is not a
connection-specific field. A `pull` response is not compressed.
Flow control is unchanged.

Every binary that links the host links zlib: the plain servers, the
`-tls` servers, `muro-httpd`, and the host test binaries. Discovery
is `pkg-config zlib`, then `-lz`. `ZLIB_CFLAGS` and `ZLIB_LIBS`
override either one. libdeflate is optional and is added the same
way (`pkg-config libdeflate`, then `-ldeflate`, overridden by
`LIBDEFLATE_CFLAGS` and `LIBDEFLATE_LIBS`). `LIBDEFLATE=0` leaves
it out. An image build can install `libdeflate-dev` (or the
platform package of that name). The zlib fallback stays in the
tree either way.

## The JSON endpoint

`examples/json/json.c` is a server on this host, built as
`c/muro-json` and `c/muro-json-tls`. `GET /json/{count}?m={multiplier}`
reads `count` from `req->path` and `m` from `req->query`. The
dataset is loaded before `muro_http_serve`. Each response is
serialized into a buffer the host copies before the next handler
call on that worker. `c/muro-json-tls` calls
`muro_http_tls_attach_http11`, so ALPN offers only `http/1.1`.
The json-tls profile uses port 8081, `--tls-cert`, and `--tls-key`.
The dataset path, the 400 and 405 statuses, and the response shape
are in [examples.md](examples.md).

## Limits

- The core binds one IPv4 address. The default is `127.0.0.1`.
  `--bind` and `MURO_HTTP_BIND` select it. The stored host is at
  most 15 characters.
- The wait is kqueue on macOS, epoll on Linux, and `poll(2)`
  otherwise. `--wait` and `MURO_HTTP_WAIT` select `poll`, `kqueue`,
  or `epoll` when that backend is compiled. Past eight nested
  `muro_http_body_read` calls, the wait on that socket is `poll(2)`.
- Workers are 1 through 64 processes. The default is 1 and does
  not fork. More than one worker needs a fixed port. `max_conn` is
  per worker. Linux workers share the port with `SO_REUSEPORT`.
  Other systems pass accepted sockets from one listener. The
  backlog is `SOMAXCONN`. A busy handoff waits; it does not drop
  the accepted socket. The parent keeps its copy until the worker
  acks. `handoff drops N` on stderr is the count.
- `addCap` still wraps a `U64`. The driver reports a delta of 8.
- `bc-empty`, `bc-off-empty`, `bc-len-empty`, and `bc-long` reduce.
  They return before `jbScan`. A refl that walks the scanner does not
  finish. One byte of that scan took the checker past 30 GB.
  `c/test_body.c` checks the scanner.
- `render-empty-keep` typechecks (`Content-Length: 0`). `render.muro`
  is emitted as C only, so ExUnit does not run it. A positive length
  walks `rdShow` and is not an equation. `c/test_render` calls
  `httpRender`, `httpHead`, `httpChunked`, `httpDelim`, `httpChunk`,
  `httpLastChunk`, and the six literals. It checks a ten-byte body,
  `HEAD` omit of a non-empty body, one chunk of `hi`, the last-chunk
  bytes `0\r\n\r\n` that `httpLastChunk` returns, and the fixed date
  `Sun, 06 Nov 1994 08:49:37 GMT` in the emitted C. The host clock
  (`gmtime_r`, English names) is not that equation.
- The body book accepts any octet inside a JSON string, including a
  byte that is not UTF-8. The host turns that `body-ok` into
  `body-malformed` before `decide`. A `\u` surrogate
  (U+D800 through U+DFFF) is malformed in the book. Surrogate pairs
  are not decoded.
- A JWT claim name longer than 32 bytes is rejected. Header and
  payload JSON are decoded into a 4096-byte buffer.
- The receive buffer is 65536 bytes and the write buffer is 69632.
  A header block past `headerLimit` (16384 by default, set in
  `priv/muro/http/limits.muro`) is 414 when the request line itself
  passes that cap, and 431 otherwise. The C host calls
  `http_step_stepFact`, which passes that constant.
  `http_step_stepFactHl` takes the limit as one more `uint64_t`.
  A body past `bodyLimit`
  (16384 by default) is streamed,
  up to the max body (default 8 MiB). A known `Content-Length` over
  that max is 413 at the headers, including one of at most `bodyLimit`.
  The host does not read that body to the end first. A
  buffered response that does not fit the write buffer closes. A
  feed or a read that does not fit closes the socket. Create and like
  render inside the transaction. If that row does not fit, the store
  rolls back and the fact is `db-down`, so `decide` answers 500.
  The HTTP header on a row is under 256 bytes, so a row that fits in
  the row buffer fits in the write buffer. If the rendered response
  still does not fit after a committed write, or the host closes
  before any status byte is written, it sends 500 and the body
  `internal`. No path leaves a committed write with no HTTP status.
  The image's write range stays length 16. The host sends the
  rendered buffer, then `evDone`.
- `:memory:` is the default and is test-only. It cannot be WAL, so
  it is not a durable database and it does not meet the challenge
  rule that forbids an in-memory database. A file path does.
  `synchronous=NORMAL` is the value read back on every open store,
  including `:memory:`. With WAL and `synchronous=NORMAL`, a commit
  survives a process crash and may be lost on power loss. The reopen
  tests check a clean close and reopen, not crash or power-loss
  durability.
- An authorization value longer than 16384 bytes is `auth-bad-token`.
- Chunked body decoding (`c/host_stream.c`) bounds each chunk
  size+extension line at `HOST_IN_MAX_CHUNK_LINE` (4096 bytes) and
  total chunk trailers at `HOST_IN_MAX_TRAILERS` (16384 bytes),
  returning 400 on either overflow.
- Incomplete request heads, cleartext HTTP/2 preface probes, and
  partial HTTP/2 frames or open `CONTINUATION` blocks are bounded by
  a non-resetting `Slot.hdr_deadline` (`idle_ms`), and stalled socket
  writes (`EAGAIN` with no progress) are bounded by `Slot.write_deadline`
  (`idle_ms`).
- `close_slot()` calls `shutdown(fd, SHUT_WR)` and performs a
  non-blocking bounded `recv(..., MSG_DONTWAIT)` drain (up to 64 KiB
  of already-buffered bytes) before `close(fd)` so closing error
  responses (400/413/GOAWAY) are not aborted by a kernel TCP RST.
- HTTP/2 per-connection flood counters (`c/host_h2.c`) roll over on a
  10-second window (`HOST_H2_RATE_WINDOW_MS = 10000`) via
  `host_h2_set_now` and enforce the bounds modeled in
  `priv/muro/http2/h2.muro`. See [security-audit.md](security-audit.md).

