# Protocol step and backends

The HTTP/1.1 decisions for one connection live in the step. The
default step is `c/step_book.c` over the generated slice from
`priv/muro/http/step.muro`. The handwritten reference step is
`c/step.c`, linked by the `-ref` servers and by the differential
driver. A backend reports facts and performs the actions the step
returns. It does not classify, admit, or choose a status. The
reference backend is `c/host.c` (poll, kqueue, or epoll, worker processes, the
`SCM_RIGHTS` handoff). `examples/adapter/mem.c` is a second backend
with no socket. It is the pattern, not a second server.

The books stay where they were. `priv/muro/http/request.muro`,
`conn.muro`, `session.muro`, `admit.muro`, and `render.muro` do not
name a socket. `c/proto.c` is still the hand-written admit map.
`c/host_render.c` still copies one emitted response into a caller
buffer. `host_in_policy`, `host_in_bind`, `host_in_capture`,
`host_in_after`, and `host_in_take_next` in `c/host_stream.c` still
do not call the kernel. This split does not rewrite those pieces.
What moved is the loop that used to sit in `c/host.c`: image phase,
keep-alive or close, the body limit, 100 Continue, and the idle
deadline. `c/host.c` now turns an accepted fd, arrived bytes, a
finished write, a peer close, and the clock into `StepIn`, then
writes the span `StepOut` points at.

## Facts and actions

`c/step.h` is the contract. A fact is not kernel readiness. Readable
and writable are the adapter's problem. The step never sees them.

```c
typedef struct StepIn {
  int kind;
  size_t n;
  uint64_t now_ms;
  uint64_t deadline;
  const uint8_t *date;
  size_t date_n;
  int empty_before;
} StepIn;
```

`kind` is one of:

| value | meaning |
| --- | --- |
| `MURO_STEP_ACCEPTED` (1) | a connection was accepted; buffers are already bound |
| `MURO_STEP_BYTES` (2) | request bytes are already in the recv buffer |
| `MURO_STEP_PEER_CLOSED` (3) | the peer closed; bytes already read stay |
| `MURO_STEP_WROTE` (4) | the adapter accepted `n` bytes of the span |
| `MURO_STEP_WRITE_FAILED` (5) | that write failed hard |
| `MURO_STEP_NOW` (6) | monotonic time is `now_ms` and the armed deadline is due |

`n` is the byte count for `MURO_STEP_WROTE`. `now_ms` is the
adapter's monotonic clock. `deadline` is the absolute monotonic
millisecond already armed, or 0. `date` is 29 bytes of IMF-fixdate.
The step does not call `time` or `gmtime_r`. `empty_before` is 1
when the recv buffer was empty before this arrival. The reference
adapter sets it on `MURO_STEP_BYTES` and `MURO_STEP_PEER_CLOSED`.

```c
typedef struct StepOut {
  const uint8_t *bytes;
  size_t len;
  int read_more;
  int write_more;
  int interim;
  int cont;
  int close_conn;
  int status_now;
  const uint8_t *status;
  size_t status_len;
  uint64_t wake_at;
  int note;
  int note2;
  int note_phase;
  int note_ev;
  size_t note_n;
  size_t note_n2;
} StepOut;
```

`bytes` and `len` are the span to write. The pointer is into storage
the connection already owns. `read_more` 1 means the step still
needs request bytes. The adapter turns that into a read interest.
It is not a readiness event. `write_more` is set while a span is
outstanding. `interim` 1 means no byte of this `100 Continue` has
been written yet: the adapter does not read, and it may stall
before the first byte. `cont` 1 means the span is `100 Continue`
for its whole life, including after a short write. A hard error
while `cont` is set closes and is not `MURO_STEP_WRITE_FAILED`.
`wake_at` 0 disarms. Otherwise it is an
absolute monotonic millisecond. `close_conn` 1 means close.
`status_now` 1 means write `status` first, without waiting out a
full send buffer, then close. That pointer is the close area
(`HttpStep.spare`) or the send buffer.

`muro_http_step` returns 0 when `out` is filled, and -1 when the
connection must be closed (admit refused, fuel, setup). `note` may
be set either way. The reference adapter prints the same lines the
loop printed before this split:

| note | line |
| --- | --- |
| `MURO_STEP_NOTE_ADMIT` (1) | `admit refused phase %d ev %d` |
| `MURO_STEP_NOTE_TOO_BIG_COMMIT` (2) | `response is %zu bytes after commit; sending 500` |
| `MURO_STEP_NOTE_TOO_BIG` (3) | `response is %zu bytes` |
| `MURO_STEP_NOTE_HANDLER_500` (4) | `handler failed after a commit; sending 500` |
| `MURO_STEP_NOTE_FUEL` (5) | `pump fuel exhausted` |

A short write is not a fact. The adapter remembers the pointer and
the length and retries that same span. It reports `MURO_STEP_WROTE`
only for bytes the peer's window took. `EINTR` retries the write
and does not call the step again. `EAGAIN` returns to the wait.
One successful `write` is one `MURO_STEP_WROTE`, then one
`evProgress`, matching the old pump. Several HTTP/1.1 responses
already rendered from bytes in hand may share one socket write.
The adapter copies each such span, reports `MURO_STEP_WROTE` for
it when it takes the copy, and owns writing the bytes afterwards.
A single response is still one write and one `MURO_STEP_WROTE` for
the bytes the peer's window took. See `docs/host.md`.

`100 Continue` that fails hard closes without `MURO_STEP_WRITE_FAILED`.
That is the whole span: `cont` stays 1 after a short write, and the
adapter closes instead of reporting the failure. A response-body
write that fails hard is `MURO_STEP_WRITE_FAILED`,
which the step feeds as `evError`. A read error, a watch failure,
or a full recv buffer with no progress closes without a fact. If
the step still owes a status, `muro_http_step_close_status` returns
the rendered buffer or the book's 500. The adapter writes that
best-effort and does not wait for the peer.

`HttpStep` is the C state for one connection. A new backend uses
`StepIn` and `StepOut`. It does not read the image fields.
`read_more` and `write_more` on `HttpStep` are pointers at the
adapter's own ints. The step writes them while a handler or a
response pull is still on the stack, so a nested
`muro_http_body_read` sees the interest the image has reached.
`park_interim` does not write those live ints. It only fills
`StepOut.read_more` and `StepOut.write_more`. The adapter applies
them when it parks (a short write, or the test stall). A 100 that
the socket takes in one write leaves the previous read interest
until the handler runs.

Phases here are image phases: read 0, handle 1
(`MURO_STEP_PH_DECIDE`), write 2, idle 3, closed 4. Book phases
use other numbers for those roles. The mapping table is in Step 2.

## What moved, and what stayed

Moved into the step (`c/step_book.c` by default, `c/step.c` as the
handwritten reference): the per-connection pump. That is classify
through `conn.step`, `proto_admit`, the handler call, keep-alive
consume, pipelined `more`, 100 Continue bytes, 400 / 413 / 414 /
431 / 417 / 501 while still reading, the idle-deadline decision,
and the choice of which buffer a close still owes.

Stayed in the adapter (`c/host.c`, `c/host_poll.c`):

- `poll`, kqueue, epoll, and the nested `poll(2)` inside
  `host_io_once` after eight body reads
- `read`, `write`, `accept`, `close`, `listen`, `bind`, `fork`
- `sendmsg` / `recvmsg` and the `SCM_RIGHTS` handoff
- the listen backlog (`SOMAXCONN`), `SO_REUSEPORT` on Linux
- signals, drain, and the connection table. SIGINT and SIGTERM
  also write a self-pipe, so a wait that already passed the flag
  check still wakes. The parent reaps on that pipe and on
  SIGCHLD.
- logging (`fprintf`). The step returns a note code.
- `MURO_TEST_WRITE_LIMIT`, `MURO_TEST_WRITE_FAIL_AFTER`,
  `MURO_TEST_100_STALL`, `note_write`
- the clock. `drive` calls `host_date_fill` and `host_poll_now_ms`
  once per turn, not once per partial write.

Stayed, and not rewritten:

- `c/generated/*` from the books
- `c/proto.c` and `c/admit_glue.c` (the admit wall)
- `c/host_render.c` (response bytes)
- `host_in_policy`, `host_in_bind`, `host_in_capture`,
  `host_in_after`, `host_in_take_next`
- `c/host_date.c` (the adapter calls it; the step receives the
  29 bytes)

The step (`c/step_book.c` or `c/step.c`), `c/step.h`, and the quoted
headers they include (followed transitively) must not include
`unistd.h`,
`sys/socket.h`, `poll.h`, `sys/event.h`, `sys/epoll.h`, `fcntl.h`,
`time.h`, `sys/time.h`, `sys/mman.h`, `sys/select.h`, `sys/uio.h`,
or `sys/ioctl.h`. `make c-check` runs `sh c/check_step_pure.sh book`
and `sh c/check_step_pure.sh ref`.
The script rejects those includes and a call, with whitespace
allowed before `(`, to `read`, `write`, `pread`, `pwrite`,
`readv`, `writev`, `send`, `recv`, `accept`, `kqueue`,
`epoll_wait`, `poll`, `ppoll`, `select`, `fork`, `mmap`, `ioctl`,
`syscall`, `gettimeofday`, `usleep`, `sleep`, and the same family.
It also rejects an undefined symbol in `c/step.o` that is not
`memcpy`, `memmove`, `memset`, `memcmp`, `malloc`, `free`,
`realloc`, `calloc`, `strlen`, or `bzero`, a sanitizer or stack-check
symbol, or a symbol defined by the books, the admit wall, or the
render and stream helpers. `inject_next` frees a pipelined side
buffer after a streamed body. That body can keep the connection,
so `free` is on that path. A keep-alive `GET /` whose response is
already in the send buffer does not call `free`.

## Keep-alive, no second copy

One keep-alive `GET /` on the reference adapter:

1. `read` into the connection's recv buffer (`HttpStep.in`,
   65536 bytes, allocated once in `adopt_fd`).
2. `muro_http_step` with `MURO_STEP_BYTES`. The step classifies,
   calls the handler, and `host_copy_response` writes the status
   line into `HttpStep.out` (69632 bytes, also allocated once).
   That copy from the bump arena is the same copy the host made
   before this split. The arena resets after it.
3. `StepOut.bytes` points at `out + out_off`. `len` is the bytes
   not yet accepted. The step does not allocate a second buffer
   and does not `memcpy` those bytes.
4. The adapter `write`s from that pointer.
5. `MURO_STEP_WROTE` with the count the socket took. The step
   reports `evProgress`, then `evDone` when the span is finished,
   consumes the request, and returns `read_more` with no bytes.

`100 Continue` points at `HttpStep.cont` (160 bytes inside the
step). A close that still owes 500 points at `HttpStep.spare`
(512 bytes) or at `out` when the response was already rendered.
`EAGAIN` retries the same pointer. The test stall
(`MURO_TEST_100_STALL`) sleeps in the adapter and does not call
the step.

The deadline lives on the slot. The step returns `wake_at`. The
adapter stores it when it parks back to the wait, not after a
write that completed inside the same turn. `on_readable` clears
the slot deadline before the step. A one-shot 100 that the socket
takes immediately does not arm a deadline until the following read
park, which is what the old `hold_100` did. A short response write
returns `wake_at` 0. The deadline armed for the previous idle or
`100 Continue` is not copied onto that write. The body-wait
deadline is the adapter's, armed while a pull is on the stack, and
the park runs only after that wait has returned.

## Writing a backend

Bind the two buffers, then loop:

1. Fill a `StepIn`. On accept, `kind` is `MURO_STEP_ACCEPTED`,
   `now_ms` is the monotonic clock, and `date` is 29 bytes. The
   buffers are already the ones passed to `muro_http_step_bind`.
2. Call `muro_http_step`. On -1, close.
3. If `close_conn` is set, write `status` when `status_now` is set,
   then close. Do not wait for a full send buffer.
4. If `bytes` is set, write that span. On a short write, remember
   the pointer and call again later with `MURO_STEP_WROTE` and the
   count actually taken. On a hard error while `cont` is set, close
   and do not report a fact. On any other hard error, call again
   with `MURO_STEP_WRITE_FAILED`.
5. Otherwise arm `wake_at` and wait until bytes arrive, the peer
   closes, or the deadline is due. Report `MURO_STEP_BYTES`,
   `MURO_STEP_PEER_CLOSED`, or `MURO_STEP_NOW`. Put new request
   bytes in the recv buffer before `MURO_STEP_BYTES`. Set
   `empty_before` from the length before that read.

`:gen_tcp` and a muro-beam process can use the same six facts.
Neither one has kqueue readiness. The step does not grow an
`EvWritable` input for them.

`examples/adapter/mem.c` does this in one process. `make c/test_step`
links it. The keep-alive check requires `StepOut.bytes` to lie
inside the caller-owned send buffer. A `100 Continue` span points
at `HttpStep.cont`, including after a short write. The fixed date
`Sun, 06 Nov 1994 08:49:37 GMT` is injected and must appear in the
response. A partial request plus `MURO_STEP_PEER_CLOSED` must close
with 400 and `malformed`. The same driver checks a one-byte accept,
`MURO_STEP_WRITE_FAILED` on a response, a hard error after a short
`100 Continue`, `MURO_STEP_NOW` while that span is pending,
`status_now` for 413, 417, and 501, two pipelined GETs,
`empty_before` 0, and a body of 100001 bytes under a one-byte
window.

The default server is `c/muro-hello` through `c/host.c` and the
book step. `c/muro-hello-ref` is the same server on the handwritten
step. The memory adapter is not on that path.

Workers stay a host concern. The default is 1: no fork, no
`SO_REUSEPORT`. `--workers N` (1 through 64) and `MURO_HTTP_WORKERS`
set the count. Above 1, Linux binds each worker with
`SO_REUSEPORT`. Other systems bind once and pass fds with
`SCM_RIGHTS`. `--wait poll` or `MURO_HTTP_WAIT=poll` forces
`poll(2)`. The default wait is kqueue on macOS and epoll on Linux.

## Step 2

`priv/muro/http/step.muro` is a checked slice of `muro_http_step`.
`mix muro.gen` emits it as `c/generated/step_slice.c` with
`c_prefix` `http_step_`. The production host calls `c/step_book.c`,
which owns the recv buffer and the consume, calls the handler and
`host_copy_response`, and feeds `http_step_stepFact`. `c/host.c` is
unchanged. The handwritten function in `c/step.c` remains the
reference step (`c/muro-hello-ref`, `c/test_step_slice`). The slice
does not call the kernel or the clock, and it does not render bytes.

The book decides one read, the protocol write, the handler write,
and the idle tick. The numbers in this section are book phases.
Image phases are a different numbering:

| Number | Book phase | Image phase |
| --- | --- | --- |
| 0 | read | read (`MURO_STEP_PH_READ`) |
| 1 | protocol-error write | handle (`MURO_STEP_PH_DECIDE`) |
| 2 | closed | write (`MURO_STEP_PH_WRITE`) |
| 3 | handler write | idle (`MURO_STEP_PH_IDLE`) |
| 4 | idle | closed (`MURO_STEP_PH_CLOSED`) |

Book phase 0 is reading. Book phase 1 owes a protocol span and
closes when that span finishes: 400, 413, 414, 417, 431, and 501.
A request line with no LF in the first `headerLimit` bytes (16384 by
default, set in `priv/muro/http/limits.muro`) is 414. A header
block past `headerLimit` whose request line fit is 431. `stepFact`
passes that constant into `stepFactHl`. `stepFactHl` takes the same
arguments as `stepFact` plus a `U64` header limit, and `capCodeHl`
scans the first that many bytes with the same 431, 414, 400, 501
precedence. A block of that many bytes is still legal. `stepFact`,
`capCode`, and `step0` keep their signatures and call the new
variants with `headerLimit`. The C host still calls
`http_step_stepFact`. Book phase 3 owes
the handler span for a finished request the policy accepts. `keep` 0
returns to book phase 4 (idle) when that span finishes, and bytes
past the request are classified in that same step. A leftover that
is still a partial request reads again. `keep` 1 closes instead:
`Connection: close`, HTTP/1.0, or a peer close during the write.
That peer close drops a pipelined tail. Book phase 2 has closed. A
closed step ignores every later fact and disarms the deadline.
Book phase 5 is a handler shut before a span is parked. The image
stays in handle. A later fact is quiet, the same as a close.

`n` is the wrote count. `owed` is the outstanding span when `left`
is 0. A short write stores `left = owed - n`. The next wrote uses
that stored remainder, so a stale `owed` does not move the span.
`n` greater than or equal to that base finishes the span. The host
clamps the same way. A wrote with `left` 0 and `owed` 0 finishes
because the caller named an empty span. That finish is in the book
(`owe-empty-span`, `reply-empty-span`). The host has no such input.
It finishes from its own byte counter.

`finishWrite` sees only the unconsumed slice. That slice still
starts with the request whose response just finished, and the book
drops that framed prefix. The next write is given the tail, not the
original buffer. Passing the full two-GET buffer again classifies
the first request a second time. `pipe-full-again` is that second
reply. `pipe-done` passes the tail and is idle. `pipe-again-differs`
is that those spans are not equal. The full re-pass is outside the
contract.

`now`, `deadline`, and `idle` are the adapter clock. Accept arms
`now+idle` and ignores a carried deadline. A read or an idle step
keeps a carried deadline, and arms `now+idle` when the deadline is
0. A write parks with wake 0. `NOW` from read or from idle closes.
The book does not compare `now` with the deadline: the fact is the
tick. `NOW` during a write parks that same span again.

While a read is still open, 413, 417, and 501 are `status_now`.
Once classify has finished they are an owed span, including an
unknown transfer coding (501). A streamed body (Content-Length past
`bodyLimit`, 16384 by default, not yet in the buffer) whose length is within max is the
handler reply at the request keep while the peer is still open
(`stream-open`). The adapter sets `hclose` when that body stays
open and the response pull does not own it, so the wire says
`Connection: close`. The same body past max is an owed 413 span,
because classify already finished. On a peer close the within-max
body is the handler span with `keep` 1 (`stream-peer-reply`,
`stream-peer-done`). The completing write closes.

A finished buffered request on a peer close is a handler span
with `keep` 1 (`fin-get-reply`, `fin-body-reply`, `idle-peer-get`).
The completing write closes. A chunked body is in the book. The
book scans the framing (`chunkScan`) and decides the same status
and close as the host: a bad size is 400, a size or total past max
is 413, a finished body is a handler span, and a peer close before
the last chunk is 400. Method code 1 is 501 before that body
check, so a chunked TRACE is 501. `Expect: 100-continue` is in
the book. Book phase 6 owes the interim (span 6) while the body
is short. Phase 8 is that interim after the peer has closed.
Phase 7 is the read after the interim was sent, so a still-short
body does not park a second one. A body already in the buffer,
HTTP/1.0, HEAD, and a policy status (413, 417, 501) do not owe
it. A tick drops it and closes.

Bytes during a write park the same span (`write-bytes-holds`).
A wrote or a failure while the book is reading stays on the read
(`wrote-read`, `read-failed-holds`). The same facts while idle
stay idle (`idle-wrote-holds`, `idle-failed-holds`). The host
holds those facts the same way. Accept during a write
(`write-accept`, `owe-accept`) and accept while idle
(`idle-accept`) are a fresh read: `now+idle`, and the carried
deadline is dropped.

`cover` 1 is an unknown fact. The host returns -1 on that fact.
`hand` decides the handler paths. `hclose` is `close_after` (the
adapter also sets it when an open request body is not owned by
the response pull). `hbad` is a status 400..599. A refused
handler with `owe_status` is book phase 5, code 500. A buffered
body that does not fit is that same shut when `owe_status` is
clear, and a 500 write with `keep` 1 when it is set
(`hand-toobig`, `hand-toobig-owe`). A pull is a handler span
whose span field is 3 (content-length), 4 (chunked), or 5
(close-delimited). HEAD or a version other than HTTP/1.1 forces
the delimited span and `keep` 1. `cover` stays 0 on all of these.
`overStatus` owes 400 and 413, the codes the body reader sets.
Any other override is `cover` 1, and the adapter shuts with the
stuck note.
Not claimed here: fuel, and the host's deadline decision
(`on_tick` compares the clocks). The adapter clears a pending
interim on bytes or a peer close when the recv buffer was empty
before the arrival. The book itself keeps the interim across
those facts. An accept during the interim is a fresh read on
both sides. A later write can still re-park that interim on the
host, because accept does not clear its bytes. The adapter drops
them. That later write is not claimed. Bytes that complete the
request while that interim is still outstanding, and the recv
buffer was not empty, disarm the host and leave the book armed.
The sweep rewinds an empty buffer instead, so that race is not
in the differential. A response pull that leaves the request
body open does not force `Connection: close`. The host then
closes after the response because the body is still open. The
book finishes at the request keep. The test handler does not
pull, so that close is not claimed.

Every claim in the book header is an equation `mix muro.check`
reduces. Versus `origin/main`, this book adds 44 evidence
theorems and removes 5 (`chunk-outside`, `continue-outside`,
`stream-outside`, `write-accept-outside`, `idle-accept-outside`),
a net of +39, 182 total. `c/test_step_slice` feeds the same fact
and the same buffer to `http_step_stepFact` and to
`muro_http_step` on those paths, including short writes,
keep-alive, one pipelined leftover, a peer close during a short
write, bytes appended onto a leftover, idle `NOW`, a finished
request on a peer close, a within-max streamed body on a peer
close and while the peer is open, chunked bodies, 100 Continue,
accept during a write and while idle, a 400 or 413 body
override, and 414 / 431. It also compares `c/step_book.c` with
`muro_http_step` on every covered `StepOut`, including the
admit session (`proto_live`, `proto_done`, and the moves of the
last admit). It sweeps small fact sequences: a `Connection: close`
GET, two pipelined GETs, a streamed body (including one within
max), chunked bodies, a 100-continue request, and `ACCEPTED`,
along with the smaller buffers. Every `cover` 1 in the sweep
fails it, so `sweep-covered` is always 0. After a quiet close
(`Connection: close` or HTTP/1.0) a later fact stays quiet on
both sides. After a `status_now` close, the handwritten step
marks the connection shut (`PEND_SHUT`), and the driver requires
both sides to stay quiet. A quiet close (book phase 2, status 0)
must leave the image `CLOSED`, with one exact exception: a later
fact after `status_now`, which the host answers from `PEND_SHUT`
while its image is still `READ`. The driver accepts `READ` only
there, and only with `PEND_SHUT` set, `close_conn` 1, no read or
write interest, no `status_now`, and no bytes. It counts those
steps (`quiet-read-shut`) and fails if there are none.

Once the book has closed, every later fact is ignored. No second
span. `priv/muro/http/neg/step_span.muro` claims a span after the
413 close. It is not in `muro.exs`. `mix muro.check --fuel 5000000`
on that file refuses `span-after-close`, and `mix test` gates that
refusal.

The generated step returns span kinds, not pointers into the send
buffer. It does not call the handler, `host_copy_response`, or the
admit wall, and it does not update `in_len`. `c/step_book.c` does
that buffer and handler work and writes `Out` onto `StepOut`. That
adapter is the production `muro_http_step` (`-DMURO_STEP_BOOK`).
`cover=1` fails closed: `close_conn`, image closed, note 6
(`MURO_STEP_NOTE_COVER`). There is no fallback into `c/step.c`.
The handwritten step is still built as `c/muro-hello-ref` and is
the oracle `c/test_step_slice` compares the default against. A
keep-alive span from the handwritten step still points into the
send buffer bound by `muro_http_step_bind`. The admit wall stays
in C. Accept calls `proto_begin`. Each later fact calls
`proto_admit` with the image phase, the classifier tag, and the
reply bit the step passes. A refusal is note 1
(`MURO_STEP_NOTE_ADMIT`) and the same close or `-1` the host
returns. The adapter does not cover fuel or the deadline decision:
`c/host.c` `on_tick` still decides when a deadline is due, and the
book takes `NOW` as the tick. The interim, pull, and override
cases named above stay outside the differential for the reasons
given there. After a WROTE of a parked response, once any status
byte has left, `owe` is clear so `muro_http_step_close_status`
does not send that buffer again.
`make c-conformance` on `c/muro-hello` and `make c-conformance-ref`
on `c/muro-hello-ref` each pass 71 of 71. Those targets are not
part of `c-check`: they start the server with `--wait epoll`.
This step backend is HTTP/1.1. HTTP/2 is the C host after ALPN
`h2` (`c/host_h2.c`), not a second step image. There is no Elixir
or muro-beam backend.
