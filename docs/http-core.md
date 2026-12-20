# HTTP/1.1 core

The request classifier, the connection step, and the session stepper.
These sections used to live in the root README.

## The request classifier

`priv/muro/http/request.muro` classifies one receive buffer. It does
not name an application route. `classify` takes a `Slice` of the
request line, the headers, and any body bytes already in that buffer.
It returns a `Classified` value:

- status: `status-ok`, `status-malformed`, `status-need-more`, or
  `status-unimplemented`
- keepalive, from the HTTP version and `Connection` tokens

`methodView`, `targetView`, `pathView`, `queryView`, `versionView`,
and `bodyView` are zero-copy views. `pathView` strips the query at
`?`. `queryView` is the bytes after `?`, or empty when there is no
`?`. For an absolute-form `http` or `https` target those three views
are the path and query, not the `scheme://authority` prefix. An empty
path is `/`, the first slash of `://`. An empty path with a query is
not one contiguous slice: the book `targetView` is `?query`, and the
host prefixes `/`. `headerCount`, `headerName`, `headerValue`, and
`findHeader` walk the header block. `findHeader` is the first match,
ASCII case-insensitive, value trimmed. A missing header is the
out-of-range empty. An empty value is a zero-length slice inside
the buffer. `contentLength` is the parsed length when the header
is well-formed.

A header block longer than `headerLimit` (16384 by default) is
`status-malformed`. A `Content-Length` of at most `bodyLimit`
(16384 by default) that has not arrived stays
`status-need-more`. A longer declared length that has not all
arrived is `status-ok`: the host streams it. `bodyView` stays the
bytes already in the buffer, and it is empty for a chunked body.
The host decodes a finished chunked message, or streams one that
does not finish inside `bodyLimit` bytes. The receive buffer is 65536.
`headerLimit` and `bodyLimit` are set in `priv/muro/http/limits.muro`.
The connection step can take a different header limit: `stepFactHl`
in `step.muro` applies the same cap rules to a `U64` argument.
`classify` still uses the constant `headerLimit`.

`Transfer-Encoding: chunked` is the only coding the host reads.
A chunk extension is checked against the `chunk-ext` grammar and
then ignored. A bare semicolon, a token that is not tchar, or a
control character there is `status-malformed`. A trailer line needs a colon;
the host drops the trailers. A transfer-coding with a parameter is
`status-malformed`. RFC 9112 7.1 says chunked defines no parameters
and their presence SHOULD be an error. RFC 9112 7.2 says the same
SHOULD for a compression coding. `chunked;q=1`, `chunked ; q=1`,
`gzip;q=1`, `chu;nked`, and `chu;n=1` are all 400. Accepting the
parameter, or stripping it, would let a proxy disagree about where
the body ends. `chunked` has to be the final coding (RFC 9112 6.1):
`chunked, gzip` is `status-malformed`. `chunked;q=1, gzip`,
`chunked;q=1, chunked`, and `gzip;q=1, chunked` are malformed
because of the parameter. A later `chunked` does not make
`gzip;q=1, chunked` unimplemented.
`Transfer-Encoding` together
with `Content-Length` is `status-malformed` (RFC 9112 6.3). Chunked
on HTTP/1.0 is `status-malformed`. A chunk size that does not fit in
a `U64` is `status-malformed`. A coding other than `chunked`,
including `gzip` and `gzip, chunked`, is `status-unimplemented`.
`gzip;q=1` is malformed, not unimplemented.
The image stores origin 2 and the host copies `httpNotImplemented`.
`host_in_policy` does not return 501 for that coding. It returns
501 only for method code 1. The book does not know the configured
max body. A well-formed `Content-Length` above `bodyLimit` whose bytes
have not all arrived is `status-ok`. A `Content-Length` of at most
`bodyLimit` whose bytes have not arrived is `status-need-more`, including
when that length is above the max. The host answers 413 for a known
length over the max once the headers are done.

Known methods are `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `OPTIONS`,
and `PATCH`, case-sensitive. `OPTIONS` with target `*` is known. Any
other method with target `*` is `status-malformed`. A well-formed
method outside that set is not malformed. The host answers 501 and
does not call the handler. `Expect: 100-continue` is one value. Any
other Expect value is not malformed. On HTTP/1.1 the host answers
417.

A line without a colon, whitespace before the colon, a bad version,
a missing space, an empty request-target, a second `Content-Length`,
a duplicate `Host`, or a `Content-Length` of 4294967296 or more is
`status-malformed`. `4294967295` is a legal length in the book. The
host does not stream it. A known `Content-Length` over the max body
(default 8 MiB) is 413 at the headers, and the host does not read
that body. A body past `bodyLimit` is streamed only up to that max. A
leading `+` is malformed (RFC
9110 8.6). A trimmed digit string of 32 bytes or more is malformed,
so the digit fold does not walk an unbounded value. Space or tab
after the colon is still legal. The request line and the header
lines end in CRLF (RFC 9112 2.2). A bare LF there is
`status-malformed` as soon as that byte is seen, including a buffer
that has not reached a blank line. `headerEnd` returns only the CRLF
block end, so `headersDone` is false, `streamTake` is 0, and the
host does not copy a prefix of that buffer. `OPTIONS *` is a request-target.
A `Host` value is one host: userinfo, a path, a raw comma, or any
other byte outside the host grammar is `status-malformed`. An empty
`Host` on an HTTP/1.1 origin-form request is `status-malformed`.
An empty `Host` on asterisk-form, absolute-form, or HTTP/1.0 is
not. HTTP/1.1 still requires exactly one `Host` field on
absolute-form. The request line rejects bytes at or above 128. A
percent-encoded octet in the target stays, including `%C0%AF`.
`GET  HTTP/1.1` is not.

An absolute-form target whose scheme is `http` or `https` (ASCII
case ignored) is the full `http://` or `https://` prefix, then an
authority, with an optional path and query (RFC 9112 3.2.2, RFC 9110
4.2). A target without `//` is not absolute-form. The authority uses
the same host grammar as `Host`, plus a port in `0..65535`. An empty
port is the same as no port (RFC 3986 6.2.3, RFC 9110 4.2.3): the
effective host drops the trailing colon, so `http://h:/a` is `h` and
`http://[::1]:/a` is `[::1]`. Userinfo (`@`), an empty authority
(`http:///a`), a fragment (`#`), and `http:foo` or `http:/foo` on a
method other than `CONNECT` are `status-malformed`. `CONNECT` uses
authority-form only (RFC 9112 3.2.3). `CONNECT http:80`,
`CONNECT https:443`, and `CONNECT HTTP:80` are `status-ok` and the
target stays raw. `CONNECT http://h:443` is `status-malformed`. A
scheme other than `http` or `https`, including `ftp://`, is left as
the raw target. The `Host` header grammar is unchanged, so
`Host: h:99999` on an origin-form request stays legal. When
absolute-form is accepted, `findHeader` of `host` and `headerValue`
of a `Host` field return the authority, including when the `Host`
field is empty, disagrees, or, for `findHeader`, absent. That
includes HTTP/1.0. A `Host` field that fails the host grammar is
still `status-malformed`. `headerValue` does not invent a row.
Origin-form, asterisk-form, and HTTP/2 are unchanged.

HTTP/1.1 with the headers finished and not
exactly one `Host` is `status-malformed` (RFC 9112). HTTP/1.0 may
omit `Host`. A second `Host` is malformed for both. The previous
challenge server accepted an HTTP/1.1 request that omitted `Host`.
That request is now 400. `Connection` is a comma-separated list of
tokens, compared without regard to ASCII case. `enclose` and
`closeable` do not match `close`. `close, foo` and ` close ` do.
`close` in any `Connection` field closes the connection. A later
`keep-alive` does not override an earlier `close`, and `close` after
`keep-alive` still closes (RFC 9110). `Keep-Alive` on HTTP/1.0 keeps
the connection. A buffer that has not
reached a CRLF header terminator, or that is shorter than a
`Content-Length` of at most `bodyLimit`, is `status-need-more`. The host
check runs only after the headers are done, so a partial request
that still uses CRLF stays need-more. The function is total.
`framedEnd` is the first byte after this message. `streamTake` is 1
when the host must read the rest from the socket. Both have `refl`s
for a short `Content-Length`, an empty chunk, and the default
`bodyLimit` / `bodyLimit` + 1 boundary (16384 / 16385) with no
body bytes (`stream-take-hi`, `stream-end-hi`,
`stream-take-edge`, `stream-end-edge`). Those terms are the header
block alone. `c/test_classify` checks the same header-only buffers.
`stream-cl` and `cap-cl` are C checks in that file, not book
equations. They name the classify status of those buffers, not a
body of 16385 or 16384 bytes. A body past the default `bodyLimit` is
`c/test_http11` (a response of 1 MiB + 1, and a 20000-byte echo)
and `c/test_hello` (a 20000-byte echo). The hello echo sends the
headers, waits until `muro_http_body_read` is entered, then sends
the body.

Routing is `priv/muro/http/router.muro`. The host registers
patterns and handlers, and the book matches method and path,
including `:name` segments and a final `*`. See
[routing.md](routing.md). The challenge app still has its own
classifier, `priv/muro/challenge/route.muro` (`routeVerb`,
`routePath`, `routeId`, `routeIdn`). `priv/muro/challenge/decide.muro`
is the 46-equation challenge policy. The request book does not
import it.

The host answers `OPTIONS *` with 204 and `Allow` of the seven
known methods, from the router book, before the application
handler. `MuroHttpConfig.options_star` replaces that response.
`GET *` stays malformed.

## One connection step

`priv/muro/http/conn.muro` is one finite step of an HTTP/1 connection.
The host owns the socket, the buffer, and the clock. It calls `step`
and performs the action. The book does not loop. It does not call
`decide`.

`Conn` is unboxed data: thirteen machine words, passed by value. `Ev`
is unboxed. `step` returns the next `Conn`. The phase is read, decide,
write, idle, or closed. Half-closed is a flag. While it is set the
peer has sent FIN: the step may still write the pending response, and
it does not read again. Closed is terminal. Every event returns that
same state. Its action is close, which asks for no read and no write.

Events from the shim are bytes, peer eof, write progress, write done,
write error, an idle tick, and a handler reply. The reply event is
tag 6. Its `n0` is the handler's close-after bit. `n1` is 1 when the
HTTP status is 4xx or 5xx. That forces close, and the host admits
`reply-bad`. Any other status is `reply-ok` with the observe bit
clear. Actions
back are hold, want read, write, close, and call the handler. The
call-handler action is still named `do-decide` and the phase is
still `mode-decide`, so the admission map and the session traces
keep their positions. A write carries a range of length 16. That
range is not the message. The host owns the response bytes. The
book chooses a malformed request: origin 1, keep close, action
write, and the bytes are `httpMalformed`. An unknown transfer
coding is the same write with origin 2, and the bytes are
`httpNotImplemented`. `endOff` is the first byte
after the request. `more` is set when the buffer holds bytes past
that, so the shim can re-step a pipelined tail. The step does not
slice the buffer.

Keep-alive follows the classifier. HTTP/1.1 defaults to keep-alive.
`Connection: close` and HTTP/1.0 close after the response. The
handler may force close. A malformed request writes an error and
then closes. Need-more stays in read, unless the peer has already
sent FIN, which is an error response. An idle tick closes a
connection that is reading or idle, including the first request. A
tick during the handler phase or write holds in the book, and the
host does not deliver one there. A streamed body blocked in
`muro_http_body_read` still closes when that same idle deadline
passes. The wait is the host clock. It is not an image tick. The
echo pull reads the body while the image is in write.
`c/test_http11` `check_body_idle` sees 200 and then a close. A
handler that reads the body does it while the image is in decide.
`examples/hello` returns 400 when that read fails. `host_in_after`
sees the read error and copies `httpMalformed`. `c/test_hello`
`check_decide_idle` sees 400, body `malformed`, and a close.
These servers do not read a body while the image is in read or
idle. `c/test_serve` still runs that skipped tick:
`host_test_skipped_tick` marks the fd skipped, sets the phase to
read and to idle, and calls `on_tick`. It checks that `body_idle`
is set, the deadline is cleared, and the slot stays open. That
call is not a wire exchange.
`conn.muro` imports
`request.muro` and calls `classify`. It does not import `decide.muro`.

### The session stepper

`priv/muro/http/session.muro` is the protocol. `--backend c` emits it
as a stepper (`c/generated/session.c`). The host may offer a sequence
of moves for one image event. Each move is one call to
`muro__sess_conn_step` with the current state. The function returns
the next state, or refuses a move the protocol does not allow. The
host keeps the socket. The stepper does not loop.

The actions are the ones `MuroHttp.SessionFsm` takes. muro checks the
emitter by a walk of at most 14 states and depth at most 6, including
events the protocol does not allow. That walk is not a proof, and
this stepper is not "the same step". There is no `down` step. This
session's init takes no nat. A stepper that does takes `uint64_t`, so
a negative cannot be supplied. A wrong key, a bad position, or an
unknown session name returns `MURO_SESS_UNEXPECTED` from the step.
Init of an unknown name returns `MURO_SESS_INIT`.

`priv/muro/http/admit.muro` is the event-to-move map. `--backend c`
emits it as `admitChoice` (`c/generated/admit.c`). The inputs are the
host event and `st.at` on this stepper. The output is the sequence of
moves to offer, or a refusal, or no move. muro checks that function
by reduction. It does not check that an offer is a legal prefix of
`conn` from that position: a `run` is not a `conform`. The checker
has `prefix` for a list of directed moves from a position. This book
does not declare one.
`test/sess_agree_test.exs` steps each offer on the machine emitted
from `session.muro` and checks it against frozen scenario traces and
`Conn.check_trace`. That check is conformance. A two-request
keep-alive is deeper than the walk above.

`c/proto.c` applies the offer. It calls `muro__sess_conn_step` once
per move, rolls back when the stepper refuses, and passes `st.at`.
It does not choose talk versus timeout, open versus FIN, the piece
constructor, an immediate reply, the handler reply, or the
keep-or-close bit. `c/admit_glue.c` unpacks the unboxed offer and
turns the book's constructor tag into the name string the stepper
compares. The prelude is under `MURO__PRELUDE`, so that file includes
`session.h` and `admit.h` in one translation unit.
`c/test_conn` calls `proto_admit` before the HTTP image. A refused
move does not run the image.

`priv/muro/http/conn.muro` is the HTTP image: classify, call the
handler, a write range, keep-alive, the idle timer, the half-close
flag, and a pipelined offset. It does not name the session. A FIN that arrives
while a reply is already in progress is that flag. The session
chooses half-close before the piece. The later keep-or-close choice
is still a move on the stepper.

`test/conn_test.exs` replays `MuroHttp.SessionFsm.Conn.check_trace`
on the same exchanges the image runs. Three books under
`priv/muro/http/neg/` are refused by `mix muro.check`: a write after
`end`, a read after `end`, and a read after half-close. They are not
in `muro.exs`, so `mix muro.gen` does not emit them. After close, the
image returns the same closed state for every event. `shut` is that
terminal image and has no live session.

