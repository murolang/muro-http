# HTTP/2 framing and stream states

`priv/muro/http2/h2.muro` is a checked book for the binary layer of
HTTP/2 (RFC 9113): the connection preface, the frame header, the
structural rules of each frame type, the field-block rule for
`CONTINUATION`, the error codes, and the stream state machine.
`mix muro.gen` emits it to `c/generated/h2.{c,h}` (C prefix `h2_`),
`lib/muro_http/h2.ex`, and `test/h2_test.exs`.

The book is a set of pure functions of octets and small enums. It does
not read a socket, keep a clock, decode HPACK, count flow-control
windows, or number streams. `c/host_h2.c` calls `checkPreface`,
`checkFramePhase`, `nextPhase`, `nextExpect`, `impliedState`,
`streamCounts`, `opensConcurrent`, `faultOpen`, `nextOpen`, `nextSid`,
`faultSid`, `setMaxConcurrent`, and `encOctet` for a TLS connection
whose ALPN
result is `h2`, and for a cleartext connection whose first bytes are
the preface. HPACK is [hpack.md](hpack.md). Windows and header
semantics are [h2sem.md](h2sem.md). The HTTP/1.1 books do not depend
on this book.

## Preface

`checkPreface s` returns `prefaceOk` when the first 24 octets are
`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` (octets after them are frames),
`prefacePartial` when fewer arrived and every one of them matches
(none included), and `prefaceBad` as soon as one octet is wrong.

`classifyPreface s` resolves a buffer on a shared cleartext port
directly to `OpenAct` (`openHttp2`, `openHttp1`, `openWait`, or
`openH2Err`):

- A matching 24-octet preface is `openHttp2`.
- Any strict prefix of the preface (including empty and prefixes valid
  for both HTTP/2 and HTTP/1.x) is `openWait`.
- An HTTP/1.x request line (`method SP request-target SP HTTP/1.DIGIT
  CRLF`) or a valid prefix of one (`isHttp1LinePrefix`), once it
  diverges from the preface, is `openHttp1`.
- A buffer that matches a non-empty preface prefix and then differs
  is `openH2Err` (`PROTOCOL_ERROR`), even before `LF` and even if
  a later octet is `HTTP/1` or `HTTP/2.0`.
- Otherwise, a known HTTP method followed by `SP` or `HTAB`
  (`hasKnownMethodWs`), or `HTTP/1` on the first line (`hasHttp1`),
  is `openHttp1` so the HTTP/1.1 core can reject a malformed
  request.
- Otherwise an ended first line (`LF`) is `openH2Err`; an
  unterminated line stays `openWait`. `HTTP/2.0` alone does not decide.

## Frame header

`parseHeader s` reads the nine-octet header (RFC 9113 4.1) into
`hdr ok len ty flags sid rbit`: a 24-bit length, 8-bit type, 8-bit
flags, and a 31-bit stream identifier. `ok` is 0 for fewer than nine
octets. The reserved bit is returned as `rbit` and is not part of
`sid`. `encOctet len ty flags sid i` is octet `i` of the header for
those fields. Each field is cut to its width, and the reserved bit is
always sent as 0. `roundTrip` decodes what `encOctet` wrote and
compares the fields.

## One frame

```
checkFramePhase f maxFrame role expect phase : Verdict
checkFrame f maxFrame role expect : Verdict
```

`f` starts at a frame. `maxFrame` is this endpoint's
`SETTINGS_MAX_FRAME_SIZE` (16384 to 16777215). `role` is `roleServer`
or `roleClient`. `expect` is the stream of an open field block, or 0.
`phase` is `ConnPhase`: `cpNeedSettings` right after the connection
preface, or `cpReady` once the peer's initial `SETTINGS` frame has
arrived (RFC 9113 §3.4, §6.5). `checkFrame` is `checkFramePhase` in
`cpReady`. The verdict is `verdict cls code`. The class tags are 0 ok,
1 ignore, 2 more, 3 stream error, and 4 connection error. `code` is
the RFC 9113 section 7 error code, whose C tag is its wire value.
`frameClass`, `frameCode`, `frameClassPhase`, and `frameCodePhase`
give the two as enums. `classAtDefault`, `classAtMax`, `classAtExpect`,
and `classAtPhase` (and the `code` versions) avoid raw machine words
so the generated ExUnit suite can run them. Host code calls
`checkFramePhase` and advances the phase with `nextPhase`.

`firstFrameOk ty flags` is true when `ty` is `SETTINGS` (4) and the
`ACK` flag (0x1) is clear; undefined flag bits are ignored (§4.1).
`phaseOk phase ty flags` is `firstFrameOk ty flags` in `cpNeedSettings`
and true in `cpReady`. `nextPhase phase ty flags` advances
`cpNeedSettings` to `cpReady` on a non-`ACK` `SETTINGS` frame and
keeps `cpReady` once set; call it only on a frame `checkFramePhase`
took. `nextPhaseN` is the `Nat` wrapper for ExUnit.

Rules, in the order the book applies them:

1. Fewer than nine octets is `more`.
2. In `cpNeedSettings`, the frame header must satisfy `firstFrameOk`
   (`SETTINGS` with `ACK` clear). Anything else — another frame type,
   an unknown type, or `SETTINGS` with `ACK` set — is a connection
   `PROTOCOL_ERROR` from the header, before the size check or payload
   wait (§3.4, §6.5).
3. While a field block is open, the next frame must be `CONTINUATION`
   on that stream. Anything else, an unknown type included, is a
   connection `PROTOCOL_ERROR`. With no block open, `CONTINUATION` is
   that error.
4. A length above `maxFrame` is refused from the header, before the
   payload arrives: `FRAME_SIZE_ERROR`, a connection error for
   `HEADERS`, `PUSH_PROMISE`, `CONTINUATION`, `SETTINGS`, and stream 0,
   otherwise a stream error (4.2).
5. Fewer octets than the header plus the length is `more`.
6. The frame's own rules (section 6). Octets after the frame are not
   read.

| Frame | Rules |
| --- | --- |
| `DATA` | stream 0 is `PROTOCOL_ERROR`; `PADDED` needs the Pad Length octet (`FRAME_SIZE_ERROR`), and a pad length of at least the payload length is `PROTOCOL_ERROR` |
| `HEADERS` | stream 0; the `PADDED` and `PRIORITY` fields must fit (`FRAME_SIZE_ERROR`); padding longer than what remains; a stream that depends on itself is a stream `PROTOCOL_ERROR` |
| `PRIORITY` | stream 0; length 5, else a stream `FRAME_SIZE_ERROR`; self-dependency |
| `RST_STREAM` | stream 0; length 4 |
| `SETTINGS` | stream 0 only; an ack has length 0; otherwise a multiple of 6; `ENABLE_PUSH` 0 or 1 (a client refuses 1), `INITIAL_WINDOW_SIZE` at most 2^31-1 (`FLOW_CONTROL_ERROR`), `MAX_FRAME_SIZE` 16384 to 16777215; the first bad parameter names the code; unknown ids are ignored |
| `PUSH_PROMISE` | a server refuses it (8.4); stream 0; padding; promised stream 0 |
| `PING` | stream 0; length 8 |
| `GOAWAY` | stream 0; length at least 8 |
| `WINDOW_UPDATE` | length 4; a zero increment is a stream error on a stream and a connection error on stream 0 |
| `CONTINUATION` | stream 0; only inside an open block |
| other types | `ignore` (4.1) |

`nextExpect ty flags sid expect` is the open block after a frame
`checkFrame` took: `HEADERS` and `PUSH_PROMISE` without `END_HEADERS`
open one on their stream, and `CONTINUATION` with `END_HEADERS` closes
it.

### Assembled header-block size cap (§6.5.2, §10.5.1)

```
defaultMaxHeaderBlock : U64      -- 65536
setHeaderTable : U64             -- 1 (SETTINGS_HEADER_TABLE_SIZE)
setMaxHeaderList : U64           -- 6 (SETTINGS_MAX_HEADER_LIST_SIZE)
codeEnhanceCalm : U64            -- 11 (ENHANCE_YOUR_CALM)
checkHeaderBlock have frag limit : Verdict
checkHeaderBlockDefault have frag : Verdict
```

`checkHeaderBlock` checks whether appending `frag` octets of a
`HEADERS` or `CONTINUATION` fragment to `have` already-assembled octets
stays within `limit`, without `U64` wraparound (`hdrBlockOver`). Passing
`limit` returns `clsConn` with `ENHANCE_YOUR_CALM` (11), because
dropping an incomplete or un-decoded HPACK block would desynchronize the
dynamic table (§4.3). `checkHeaderBlockDefault` applies
`defaultMaxHeaderBlock` (65536). `hdrBlockClass`, `hdrBlockCode`,
`hdrBlockClassDefault`, and `hdrBlockCodeDefault` are the `Nat` wrappers
for ExUnit.

### Protocol-legal DoS and uncompressed header-list bounds (§6.5.2, §10.5)

```
defaultMaxHeaderList : U64          -- 65536 (RFC 9113 §6.5.2 uncompressed sum(nl+vl+32))
headerFieldOverhead : U64           -- 32
defaultMaxHeaderFields : U64        -- 128
defaultMaxContinuations : U64       -- 32
defaultMaxTableUpdates : U64        -- 8
defaultMaxSettingsParams : U64      -- 64 (384 payload octets per SETTINGS frame)
defaultMaxSettingsFrames : U64      -- 64
defaultMaxPingFrames : U64          -- 64
defaultMaxPeerResets : U64          -- 200
defaultMaxServerResets : U64        -- 100
defaultMaxPriorityFrames : U64      -- 128
defaultMaxEmptyFrames : U64         -- 32
defaultMaxSmallWindowUpdates : U64  -- 256
smallWindowThreshold : U64          -- 1024
defaultMaxControlFrames : U64       -- 512
```

`checkBound count limit` returns `vOk` when `count <= limit` and
`clsConn` with `ENHANCE_YOUR_CALM` (11) otherwise. `checkHeaderList` and
`checkHeaderListDefault` check uncompressed header-list size
`have + nameLen + valueLen + 32 <= limit` with guarded subtractions so
no `U64` addition can wrap, and `hdrListNext` advances the running sum.
`checkSettingsParams` / `checkSettingsParamsDefault` bound the number of
6-octet parameters in one `SETTINGS` frame without multiplication
overflow. In `c/host_h2.c`, `checkHeaderFieldsDefault`,
`checkContinuationsDefault`, and `checkTableUpdatesDefault` are enforced
per header block; `checkEmptyFramesDefault` bounds consecutive empty or
ignored frames (reset on real progress); and
`checkSettingsFramesDefault`, `checkPingFramesDefault`,
`checkPeerResetsDefault`, `checkServerResetsDefault`,
`checkPriorityFramesDefault`, `checkSmallWindowUpdatesDefault` (using
`isSmallWindowUpdate`), and `checkControlFramesDefault` are enforced
across a 10-second tumbling window (`HOST_H2_RATE_WINDOW_MS`) fed by
`host_h2_set_now`. See [security-audit.md](security-audit.md).

## Stream states

`next s e` and `fault s e` are the role-free table of RFC 9113 5.1:
seven states (`ssIdle` to `ssClosed`) by sixteen events (a received or
sent `HEADERS`, `HEADERS` with `END_STREAM`, `DATA`, `DATA` with
`END_STREAM`, `RST_STREAM`, `PRIORITY`, `WINDOW_UPDATE`, and
`PUSH_PROMISE` naming the stream). `fault` is `fNone`, `fStreamClosed`
(stream error `STREAM_CLOSED`), `fStreamRefused` (stream error
`REFUSED_STREAM`), `fConnProtocol` (connection `PROTOCOL_ERROR`),
`fConnStreamClosed` (connection `STREAM_CLOSED`), or `fSend` (this
endpoint must not send that frame; nothing goes on the wire). A refused event keeps the state. `faultClass` and `faultCode`
map a fault to a verdict class and error code.

`faultSid s e role sid` and `nextSid s e role sid` (built on
`SidKind`, `sidKind`, `faultKind`, and `nextKind`) extend the stream
table with the endpoint's `Role` and the stream identifier
(RFC 9113 §5.1.1, §8.4):

- Stream identifier 0 (`skNil`) is refused in every state
  (`fConnProtocol` on receive, `fSend` on send).
- From `ssIdle`, `HEADERS` checks initiator parity (`peerSidOk` on
  receive, `localSidOk` on send): client-initiated streams are odd
  (`skOdd`) and server-initiated streams are even and nonzero
  (`skEven`). In particular, a client `HEADERS` on an even stream
  identifier is a connection `PROTOCOL_ERROR` (`fConnProtocol`) and
  leaves the stream `ssIdle`.
- From `ssIdle`, `PUSH_PROMISE` requires a server-initiated (even
  nonzero) promised stream identifier, and only a server may push
  (`roleServer` refuses `evRecvPush` with `fConnProtocol`; `roleClient`
  refuses `evSendPush` with `fSend`).
- `PRIORITY` is accepted in every state on any nonzero stream
  identifier (odd or even).
- Past `ssIdle`, any nonzero stream identifier follows `fault` and
  `next`.

`peerSidOk role sid` and `localSidOk role sid` expose the §5.1.1
initiator-parity predicates directly. `impliedState role sid
lastPeerSid lastLocalSid` gives the state (`ssIdle` or `ssClosed`) of
a stream not in the active table: opening a higher stream identifier
implicitly closes lower idle streams initiated by the same endpoint,
never streams of the opposite parity (§5.1.1). `sidKindN`, `faultSidN`,
`nextSidN`, and `impliedStateN` are the `Nat` wrappers for ExUnit.

`faultOpen s e role sid active limit` and `nextOpen s e role sid active
limit` (built on `StreamCap`, `streamCap`, `streamCounts`,
`opensConcurrent`, `faultCap`, and `nextCap`) enforce
`SETTINGS_MAX_CONCURRENT_STREAMS` (`setMaxConcurrent`, RFC 9113
§5.1.2):

- `streamCounts s` is true only for `ssOpen`, `ssHalfClosedLocal`, and
  `ssHalfClosedRemote`; idle, reserved, and closed streams do not count
  toward the limit (§5.1.2).
- `opensConcurrent s e` is true for `HEADERS` starting a stream from
  `ssIdle` or opening a reserved stream (`ssReservedRemote` on receive,
  `ssReservedLocal` on send). `PUSH_PROMISE` enters a reserved state
  and does not count, and `HEADERS` on an already-active stream
  (trailers or 1xx) does not open a new stream.
- `concurrentFault active limit` directly checks a received
  stream-opening `HEADERS` against the advertised limit (`fNone` while
  `active < limit`, `fStreamRefused` with class `clsStream` and code
  `refusedStream` at or above `limit`, including `limit = 0`).
- `faultOpen` checks `faultSid` first, so connection errors (stream 0,
  wrong initiator parity, closed stream) and stream-state errors always
  take precedence over `REFUSED_STREAM`. When `active >= limit` and `e`
  opens a concurrent stream, receive returns `fStreamRefused` and send
  returns `fSend` (an endpoint must not exceed its peer's limit), and
  `nextOpen` keeps `s`.
- `streamCapN`, `concurrentFaultN`, `faultOpenN`, and `nextOpenN` are
  the `Nat` wrappers for ExUnit.

A closed stream accepts `RST_STREAM`, `PRIORITY`, and `WINDOW_UPDATE`
from the peer, which may not yet know it closed. It answers `DATA` with
a stream `STREAM_CLOSED` and `HEADERS` with a connection
`STREAM_CLOSED`. The table does not tell a stream closed by
`RST_STREAM` from one closed by `END_STREAM`, and it keeps no clock.

## What is checked

`mix muro.check` reduces the closed equations: each frame rule above
with its class and code, the preface cases, header decode and
`roundTrip` on chosen values, the field-block steps, and request and
response lifecycles. It also checks properties for every state and
event: a refused event keeps the state, no event moves a stream back
(nothing returns to idle), a received frame is never a local-send
fault, closed is final, `RST_STREAM` closes every stream that has left
idle, `PRIORITY` is accepted in every state, and a promised stream has
to be idle. Those are the table by cases. Header `roundTrip` has no
proof for every word.

`make c-h2-check` (part of `make c-check`, so also `make c-sanitize`)
builds `c/test_h2.c` against `c/generated/h2.o`. It compares the
emitted object with a second statement of RFC 9113 written in that
file, on hand-built vectors for every rule above and on 1.5 million
seeded random frames, and checks:

- every preface prefix, and a wrong octet at each of the 24 positions
- `classifyPreface`, `isHttp1LinePrefix`, `hasKnownMethodWs`, and
  character classes across all 256 octets, all 24×255 single-byte
  preface corruptions, hand-built HTTP/1.x/HTTP/2/h2spec vectors with
  prefixes and monotonicity tails, and 50,000 seeded random buffers
- encode and parse round trips on boundaries and random words, the
  reserved bit, and the 24-bit and 31-bit limits
- growing prefixes of each frame type, which stay `more` until whole
- `SETTINGS` bounds for every parameter and both roles
- all 112 state and event pairs (`next` and `fault`), all 672
  state/event/role/stream-id-class tuples (`nextKind`, `faultKind`,
  `nextSid`, `faultSid`), `sidKind`, `peerSidOk`, `localSidOk`, and
  `impliedState`
- all 1,344 state/event/role/stream-id-class/capacity tuples
  (`faultCap`, `nextCap`, `faultOpen`, `nextOpen`), `streamCounts`,
  `opensConcurrent`, `streamCap`, and `concurrentFault`
- `CONTINUATION` interleaving, including that it is refused before the
  size rule and before the payload arrives
- `checkHeaderBlock` and `checkHeaderBlockDefault` across boundary words
  (including `UINT64_MAX` wraparound cases) and 100,000 random triples
- `ConnPhase` (`cpNeedSettings` and `cpReady`), exhaustive `firstFrameOk`,
  `phaseOk`, and `nextPhase` over all 256×256 `(type, flags)` pairs, and
  both phases in the random sweep

`mix test` runs the generated `test/h2_test.exs`. It covers the
equations whose arguments and results are not raw machine words. The
header, word, and `nextExpect` equations are skipped there (the
generated file lists them) and are covered by the C driver.

## C host

The framing book still does not decode HPACK or count windows. Those
are the other two HTTP/2 books. `c/host_h2.c` keeps the stream table,
the dynamic-table strings, and the bytes, and it calls the three
books. `c/host_tls.c` offers ALPN `h2` and then `http/1.1`. A
connection that selects `h2` is handled there. `http/1.1` and no
ALPN stay on the HTTP/1.1 path. A connection with no TLS handshake
is HTTP/2 when its first bytes are the connection preface, and
HTTP/1.1 otherwise, unless the listener is HTTP/2 prior knowledge
only (`--h2-prior-only`, `MURO_HTTP_H2_PRIOR_ONLY=1`). On that
listener an invalid preface, or a preface prefix ended by EOF or
the idle timeout, is `GOAWAY` `PROTOCOL_ERROR`. The choice is
`clearOpen` in `priv/muro/http2/h2.muro`. A strict prefix with the
peer still open waits. The same `c/host_h2.c` engine serves both
once the preface has matched. Only prior knowledge is supported.
RFC 9113 deprecated the HTTP/1.1 Upgrade to `h2c` because that
mechanism was not widely deployed. See [host.md](host.md).
