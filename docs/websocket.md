# WebSocket books

Three books under `priv/muro/ws/` state RFC 6455 for octets and header
values a host already holds. None of them reads a socket, unmasks a
payload, computes `Sec-WebSocket-Accept`, or keeps a clock. They are
emitted to Elixir (`MuroHttp.WsUtf8`, `MuroHttp.WsFrame`,
`MuroHttp.WsUpgrade`), to Rust (`muro-http-rs`), and to C
(`c/generated/ws_utf8.c`, `ws_frame.c`, `ws_upgrade.c`), which the C
WebSocket host below links.

| Book | Decides | Host entry points |
| --- | --- | --- |
| `ws/utf8.muro` | Strict UTF-8 (RFC 3629) of text messages and close reasons, one octet at a time, across fragments | `utf8Step`, `utf8Feed` |
| `ws/frame.muro` | Frame header (§5.2), masking (§5.1), control frames (§5.5), fragmentation (§5.4), Close payload and status code (§5.5.1, §7.4) | `parseHead`, `fragFault`, `fragNext`, `fragTextual`, `closeKind`, `closeReply`, `validCode` |
| `ws/upgrade.muro` | The server side of the opening handshake (§4.2.1) | `upgradeCheck`, `upgradeStatus`, `isUpgrade` |

## utf8.muro

A nine-state automaton over thirteen octet classes (the rows of RFC
3629 §4). Overlong forms, surrogates, code points past U+10FFFF, and
stray continuation octets are refused at the first octet that makes the
input invalid, so a host that carries the state across fragments and
partly received frames fails a bad text message as early as RFC 6455
§8.1 allows. A message is text only if the state is `uAccept` after its
last octet. Checked properties over every state and class:
`reject-absorbs`, `ascii-keeps-accept` (a host may skip ASCII runs from
`uAccept`), `c0-c1-never`, `f5-ff-never`, `no-stray-continuation`,
`pending-needs-continuation` (fail fast), and `continuation-progress`.

## frame.muro

`parseHead s role maxLen` returns a `Head`: kind 0 ok, 1 more, 2 fail
with close code 1002 or 1009, then FIN, the opcode, the payload length,
the header length (2 to 14, masking key included), and the MASK bit.
No extension is negotiated, so RSV1-3 must be 0. 16- and 64-bit lengths
must be minimal and the 64-bit length's top bit 0. Checked properties:
`rsv-refused`, `reserved-opcode-refused`, `server-needs-mask`,
`client-refuses-mask`, `control-needs-fin`, `control-max-125`, and
`data-any-length` over every header field. For the message state:
`refused-keeps-message`, `no-interleave`, `fin-ends-message`,
`open-needs-data`, `textual-is-text`, `unstarted-continuation`, and
`close-keeps-message`, `ping-keeps-message` and `pong-keeps-message`
(control frames may arrive between fragments). For Close: an empty
payload has no status and a one-octet payload is always refused,
whatever the code word and reason. `validCode` accepts 1000-1003,
1007-1014, and 3000-4999. 1015 is never sent. 1016-2999 are refused.

## upgrade.muro

`upgradeCheck` takes the method, the version, and the values of
`Upgrade`, `Connection`, `Host`, `Sec-WebSocket-Version` (and how many
lines), and `Sec-WebSocket-Key` (and how many lines). A field on several
lines is passed joined with `,`. It names the first rule that fails, in
that order: GET, HTTP/1.1, `websocket` in `Upgrade`, `Upgrade` in
`Connection` (tokens are ASCII case-insensitive, whitespace around them
is ignored), a non-empty `Host`, exactly one version `13`, exactly one
key that is the base64 of 16 octets. `upgradeStatus` is 101, 426 for the
version, and 400 otherwise. The evidence shows each rule decides
whatever the fields it does not read.

## Tests

`mix muro.gen` writes `test/ws_utf8_test.exs`, `test/ws_frame_test.exs`,
and `test/ws_upgrade_test.exs` from the closed equations.
`test/ws_book_test.exs` compares the emitted modules with independent
statements written in the test: every one- and two-octet string and
Unicode scalar values against Erlang's UTF-8 decoder, every first and
second header octet for both roles, length boundaries, all 65536 close
codes, and seeded random headers, fragment sequences, keys, and token
lists.

## C host

`c/host_ws.c` (`c/host_ws.h`) is a server-side RFC 6455 connection
over bytes the caller already holds: no socket, no clock, no wait.
The caller feeds received bytes (`ws_conn_input`), takes messages
(`ws_conn_next`), queues replies (`ws_conn_send`, `ws_conn_close`),
and writes `ws_conn_out`. Every protocol decision is a call into an
emitted book:

| Decision | Book call |
| --- | --- |
| The HTTP/1.1 request carrying the upgrade is complete, malformed (400), or unimplemented (501); where it ends; its method, version, and header lines | `request.muro`: `statusOf`, `framedEnd`, `methodView`, `versionView`, `headerName`, `headerValue`, `nameEq` |
| The upgrade verdict and status (101, 400, 426); whether a request asks for WebSocket at all | `ws/upgrade.muro`: `upgradeCheck`, `upgradeStatus`, `isUpgrade` |
| Every frame header: RSV, opcode, the MASK rule, control-frame FIN and length, minimal lengths, the frame limit (1002, 1009) | `ws/frame.muro`: `parseHead`, `opOf`, `isControl` |
| Message state: continuation without a message, interleaving, text or binary | `ws/frame.muro`: `fragFault`, `fragNext`, `fragTextual` |
| Close payloads and the status echoed back | `ws/frame.muro`: `closeKind`, `closeReply`, `validCode` |
| UTF-8 of text messages and close reasons, failing fast inside a partly received frame and across fragments (1007) | `ws/utf8.muro`: `utf8Step` |

The C code keeps the buffers. It joins repeated header lines with
`,`, computes `Sec-WebSocket-Accept` with OpenSSL (SHA-1 and base64),
XORs payloads in place with the key `parseHead` located, reassembles
fragments (up to the message limit, 1009 above it), and encodes
outgoing frame headers. An ASCII run from `uAccept` is skipped
without stepping, which `ascii-keeps-accept` proves is the same
state. No extension or subprotocol is negotiated.

`examples/ws/echo.c` builds `c/muro-ws-echo`, the echo server
Autobahn runs against. It owns the sockets, the clock, and poll(2):

```
c/muro-ws-echo --port 9001
c/muro-ws-echo --port 9443 --tls-cert cert.pem --tls-key key.pem
```

| Flag | Environment | Default |
| --- | --- | --- |
| `--bind HOST` | `MURO_HTTP_BIND` | 127.0.0.1 |
| `--port N` (0 picks one; prints `listening HOST PORT`) | `MURO_HTTP_PORT` | 9001 |
| `--max-message BYTES` (also the frame limit) | `MURO_WS_MAX_MESSAGE` | 64 MiB |
| `--idle-ms MS` (Close 1001 after the upgrade when there is no progress; a stall before WS_OPEN is EOF or a hard drop) | `MURO_HTTP_IDLE_MS` | 60000 |
| `--max-connections N` | `MURO_HTTP_MAX_CONNECTIONS` | 1024 |
| `--tls-cert PEM --tls-key PEM` | `MURO_HTTP_TLS_CERT`, `MURO_HTTP_TLS_KEY` | plain TCP |

Every upgrade, on any path, is echoed. A plain HTTP request gets
`ws echo\n` and the connection closes. After sending Close it waits
2 seconds for the peer's; the server closes the TCP connection first
(RFC 6455 7.1.1). An oversized frame or message is refused with 1009
as soon as the header is parsed, without buffering the payload.
`--idle-ms` closes a connection when there is no protocol progress
for that long. Progress is consumed input, written output, or a
finished TLS handshake — not raw readiness or discarded bytes. After
the WebSocket upgrade, the server sends Close 1001. A stall before
`WS_OPEN` (TLS handshake or an incomplete HTTP upgrade) closes the
stream with EOF or a hard drop, not 1001. A connection still flushing
under backpressure is not treated as idle. An incomplete upgrade that
fills the request cap is refused with 431.

TLS comes from `c/host_tls.c` through `muro_http_tls_attach_http11`.
ALPN offers only `http/1.1`: a client that also offers `h2` is served
HTTP/1.1, and one that offers only `h2` is rejected with
`no_application_protocol` (RFC 7301). A client that offers no ALPN is
served HTTP/1.1. RFC 8441 is not served.

The main host (`c/host.c`, poll, kqueue, or epoll) can serve one
plain-TCP path the same way. `ws_path` is off unless the process
sets it (`--ws-path` or `MURO_HTTP_WS_PATH`). A request on that path
with `Upgrade: websocket` is handed to this engine after any earlier
HTTP/1.1 response on the connection has been written. Bytes of that
upgrade that arrive while the response is still being written are
held and scanned again when the connection is quiet. Anything else,
including that path with no upgrade, stays on the HTTP/1.1 step.
A TLS listener ignores the path. The idle rule is the host's
`idle_ms`. After the opening handshake, an idle timeout sends Close
1001 (`idle timeout`) and waits 2 seconds before the TCP connection
closes. A stall before the handshake finishes drops the connection
with no Close frame. `--ws-max-message` (`MURO_HTTP_WS_MAX_MESSAGE`)
caps each message and each frame. The default is 67108864 bytes.
A message over the cap is refused with Close 1009 before the payload
is buffered.
`examples/json/json.c` sets the path to `/ws` and echoes each text
or binary message as one frame of the same opcode.
`make c-ws-autobahn-main` runs this fuzzingclient against that route.
`c/muro-ws-echo` and `make c-ws-autobahn` are unchanged.

`make c-ws-check` (part of `make c-check`) checks that the generated
WebSocket books neither call the operating system nor allocate, runs
`c/test_ws` (scripted bytes fed whole, one octet at a time, and in
7-octet pieces: handshake, length forms, fragments with Ping, UTF-8
split across fragments, every violation and its close code, Close
payloads, limits, refusals), and runs `c/test_ws.py`, a socket client
against `c/muro-ws-echo` over TCP and TLS. `make c-ws-sanitize` does
both under ASan and UBSan. `make c-ws-autobahn` runs the Autobahn
fuzzingclient (cases 12 and 13, permessage-deflate, excluded); it
needs a user who can run docker, or `WSTEST` set to a local `wstest`.
