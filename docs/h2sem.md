# HTTP/2 flow control and field semantics

`priv/muro/http2/h2sem.muro` is a checked book for two parts of
HTTP/2 (RFC 9113) that come after framing: the flow-control windows of
§5.2 and §6.9, and the field rules of §8 for request, response, and
trailer field blocks, including `content-length` against the DATA
octets of a stream. `mix muro.gen` emits it to
`c/generated/h2sem.{c,h}` (C prefix `h2sem_`), `lib/muro_http/h2sem.ex`,
and `test/h2sem_test.exs`.

The book is a set of pure functions of words and slices. It does not
read a socket, parse frames (`h2.muro` does, see [http2.md](http2.md)),
or decode HPACK. Every function a host calls returns a word, a `WBool`,
or an `unboxed` record, so the C host path allocates nothing:
`c/test_h2sem.c` asserts `muro_http_allocs() == 0` after more than eight
million calls. On an ALPN `h2` connection, `c/host_h2.c` calls
`windowUpdate`, `dataSend`, `dataRecv`, `initialUpdate`, `recvInitialWindow`,
`recvConnRaise`, `recvData`, `recvRelease`, `fieldStep`, `blockEndWith`,
`dataStep`, and `finishStream`.

Records are read only through the getter functions listed below. C
code never names a `muro__f_*` field.

## Results

Window results carry a class word, an RFC 9113 §7 error code, and the
window or windows after the event. A refused event keeps the windows
it was given.

| Class word | `Class` | Meaning |
|---|---|---|
| 0 | `clsOk` | applied |
| 1 | `clsBlocked` | not sent yet: the windows do not allow it |
| 2 | `clsStream` | stream error (RST_STREAM) with the code |
| 3 | `clsConn` | connection error (GOAWAY) with the code |

`ErrCode` lists the fourteen §7 codes in code order, so the C tag of
each constructor is its wire code. The book uses `codeNone` (0),
`codeProtocol` (1, PROTOCOL_ERROR), and `codeFlow` (3,
FLOW_CONTROL_ERROR).

| Function | Returns |
|---|---|
| `winClass r`, `winCode r`, `winValue r` | the class, code, and window (I64) of a `Win` |
| `acctClass r`, `acctCode r`, `acctConn r`, `acctStream r` | the class, code, connection window, and stream window of an `Acct` |
| `ractClass r`, `ractCode r`, `ractConn r`, `ractStream r`, `ractConnWu r`, `ractStreamWu r`, `ractHeld r` | the class, code, updated connection and stream windows, `WINDOW_UPDATE` increments to send (0 for none), and updated held byte count of a `RecvAct` |
| `rrelClass r`, `rrelCode r`, `rrelConn r`, `rrelWu r`, `rrelHeld r` | the class, code, updated connection window, stream 0 `WINDOW_UPDATE` increment (0 for none), and remaining held count of a `RecvRel` |
| `classOf w`, `classWord c` | `Class` from its word (out of range gives `clsConn`) and back |
| `errOf c`, `codeWord e` | `ErrCode` from its wire code (unknown gives `internalError`, §7) and back |

## Flow-control windows

Windows are I64 words holding a signed 31-bit window. A window may go
negative after `SETTINGS_INITIAL_WINDOW_SIZE` shrinks (§6.9.2) and may
never exceed 2^31-1. Every window function takes windows in
[-2^31, 2^31-1], and its results stay in that range. `initialUpdate`
also refuses a result below -2^31, with the same connection
FLOW_CONTROL_ERROR as a result above 2^31-1. In any reachable RFC 9113
run that starts from a non-negative window, the result is at least
-(2^31-1), so that lower bound does not change RFC behavior.

| Function | Meaning |
|---|---|
| `maxWindow` | 2147483647 (2^31-1), as I64 |
| `minWindow` | -2147483648 (-2^31), as I64 |
| `defaultWindow` | 65535, the initial window of §6.9.2 |
| `defaultWindowWord` | 65535 as U64 |
| `recvHeadroom` | 16384 (one default `MAX_FRAME_SIZE` frame) as U64 |
| `maxWindowWord` | 2147483647 as U64 |
| `incrMask` | 0x7fffffff, the 31 increment bits |
| `nilWin` | 0 as I64 |
| `clsOkW`, `clsBlockedW`, `clsStreamW`, `clsConnW` | the class words 0..3 |
| `codeNone`, `codeProtocol`, `codeFlow` | the error codes 0, 1, 3 |

### WINDOW_UPDATE (§6.9, §6.9.1)

```
windowUpdate sid w incr : Win
```

`sid` is the frame's stream identifier, `w` the window it updates (the
connection window for stream 0), and `incr` the 32-bit payload. The
reserved bit is dropped (`incrOf incr` keeps the low 31 bits). An
increment of 0 is a PROTOCOL_ERROR, and a window that would pass
2^31-1 is a FLOW_CONTROL_ERROR. Both are connection errors on stream 0
and stream errors on any other stream, and both keep `w`. Otherwise
the result is `clsOk` with `w + incr`.

| Function | Meaning |
|---|---|
| `scopeOfNil nil` | `clsConnW` when `nil` is true, else `clsStreamW` |
| `scopeOf sid` | the error class for `sid`: connection for 0, stream otherwise |
| `incrOf incr` | `incr` with the reserved bit (and anything above 31 bits) cleared |
| `addIncr w incr` | `w + incrOf incr` |
| `overflows w incr` | `maxWindow < addIncr w incr` (signed) |
| `updatePick scope w incr nilIncr over` | the decision once the zero and overflow tests are words |
| `windowUpdate sid w incr` | the result above |

### Sending DATA (§6.9.1)

```
sendable c s maxFrame : U64
dataSend c s maxFrame len : Acct
```

`sendable` is how many DATA octets may go in the next frame: 0 when
the connection window `c` or the stream window `s` is 0 or negative,
else the least of `c`, `s`, and `maxFrame`. `dataSend` accounts one
frame of `len` octets. A `len` of 0 is always allowed and changes
nothing (an empty DATA frame, for example with END_STREAM). A `len`
above `sendable` is `clsBlocked` with the windows unchanged. Otherwise
both windows drop by `len`. Padding counts: `len` is the whole frame
payload.

| Function | Meaning |
|---|---|
| `nonPos w` | `w ≤ 0` (signed) |
| `minWord a b` | the smaller of two U64 words; a tie gives `a` |
| `minPick le a b` | `a` when `le`, else `b` |
| `sendPick c s maxFrame cBlocked sBlocked` | `sendable` once the two blocked tests are words |
| `sendable c s maxFrame` | the result above |
| `takeLen w len` | `w - len` |
| `sendGate c s len empty over` | `dataSend` once the empty and over tests are words |
| `dataSend c s maxFrame len` | the result above |

### Receiving DATA (§6.9, §6.9.1)

```
dataRecv c s len : Acct
```

A received DATA frame of `len` octets (padding included) beyond the
connection window is a connection FLOW_CONTROL_ERROR, windows
unchanged. Beyond the stream window, but within the connection window,
it is a stream FLOW_CONTROL_ERROR: the connection window still drops
by `len`, because the octets were sent on the connection (§6.9), and
the stream window is kept. Otherwise both drop by `len`. A `len` of 0
never exceeds a window, even a negative one.

| Function | Meaning |
|---|---|
| `exceeds w len` | `len > 0` and `w` does not cover `len`. A negative window is always exceeded. When `w ≥ 0`, the test is the unsigned comparison `asU64 w < len`, which is exact for every U64 length (a signed `w < len` would not be, once `len` is too large to fit in I64) |
| `recvPick c s len cOver sOver` | `dataRecv` once the two tests are words |
| `dataRecv c s len` | the result above |

### SETTINGS_INITIAL_WINDOW_SIZE (§6.5.2, §6.9.2)

```
initialUpdate old new w : Win
```

When `SETTINGS_INITIAL_WINDOW_SIZE` changes from `old` to `new`, every
stream window moves by `new - old`. A `new` above 2^31-1, or a stream
window that would pass 2^31-1 or fall below -2^31, is a connection
FLOW_CONTROL_ERROR with `w` kept. The result may be negative, as long
as it stays at least -2^31. The lower bound is a guard on the stated
window range: in any reachable RFC 9113 run that starts from a
non-negative window, the result is at least -(2^31-1), so the guard
does not change RFC behavior. The connection window is not changed by
this setting; a host does not call `initialUpdate` for it.

| Function | Meaning |
|---|---|
| `initialTooBig v` | `v > 2^31-1` |
| `shiftWindow old new w` | `w + (new - old)` |
| `initialOver old new w` | the shifted window is above 2^31-1 |
| `initialUnder old new w` | the shifted window is below -2^31 |
| `initialPick old new w big over under` | the decision once the three tests are words |
| `initialUpdate old new w` | the result above |

### Receive-window sizing, body admission, and refund policy (§6.5.2, §6.9, §8.1)

```
recvLimit maxBody : U64
recvBodyBudget maxBody : U64
recvInitialWindow maxBody : U64
recvConnRaise maxBody : U64
bodyHeaderAdmit hasLen len maxBody endStream : BodyAdmit
bodyDataAdmit streamHeld connHeld dataLen maxBody : BodyAdmit
recvData c s held flen dataLen keep endStream : RecvAct
recvRelease c held : RecvRel
```

Given a configured request-body limit `maxBody`, `recvLimit` picks
`max(satAdd(maxBody, recvHeadroom), 65535)` capped at `2^31-1`, where
`recvHeadroom` is 16384 (one default `MAX_FRAME_SIZE` frame). When
`maxBody + 16384` fits in `2^31-1` (`maxBody` at most 2147467263), the
window keeps 16 KiB above the buffered-body budget, so an overflowing
`DATA` frame can arrive and trigger `413` instead of stalling at window
0 when `maxBody` is at least 65535. `recvBodyBudget` is that budget:
`recvLimit maxBody - 16384` in this range (49151 for a small `maxBody`,
and `maxBody` itself from 49152 through 2147467263). When
`maxBody + 16384` is above `2^31-1`, `recvLimit` stays at `2^31-1` and
the reserved headroom shrinks: `recvBodyBudget` is
`min(maxBody, 2^31-1)`, so one stream can still buffer a legal body of
exactly `maxBody` up to 2147483647. The budget is the maximum total
buffered request-body octets held across all active streams on one
connection.
`recvInitialWindow` is the advertised `SETTINGS_INITIAL_WINDOW_SIZE`
and each new stream's starting receive window; `recvConnRaise` is the
one-time connection `WINDOW_UPDATE` increment after the preface (`0`
when `maxBody ≤ 49151`, meaning send no frame).

`bodyHeaderAdmit` checks a declared `content-length` when `HEADERS`
completes without `END_STREAM`: `len > maxBody` gives `baTooLarge`
(the host responds `413` and resets the stream with `NO_ERROR` at
once); requests with `END_STREAM` set pass so a non-zero
`content-length` is still caught as `PROTOCOL_ERROR` by `finishStream`
(§8.1.1). `bodyDataAdmit` checks incoming body octets against the
stream's `maxBody` first (`baTooLarge` → `413`) and then the connection
buffer budget `recvBodyBudget maxBody` (`baConnFull` → `RST_STREAM`
`REFUSED_STREAM`), with overflow-safe `overLength` arithmetic.

`recvData` accounts one received `DATA` frame of `flen` flow-controlled
octets carrying `dataLen` body octets (`flen - dataLen` is the pad
length byte and padding). When `keep` is non-zero, `min(dataLen, flen)`
body octets are added to `held` and stay charged against the receive
windows until `recvRelease`; any unbuffered padding octets are refunded
at once to the connection window, and to the stream window as well when
`endStream` is 0 (so heavy padding does not exhaust a stream window
before `maxBody`). When `keep` is 0 (a dropped, reset, refused, or
413-discarded frame), `flen` is refunded to the connection window at
once and `0` to the stream. An empty frame (`flen = 0`) is always
accepted with no `WINDOW_UPDATE`. Exceeding the connection window is a
connection `FLOW_CONTROL_ERROR` with nothing changed; exceeding only the
stream window is a stream `FLOW_CONTROL_ERROR` with `flen` refunded to
the connection.

`recvRelease` returns a stream's `held` octets to the connection window
when its buffered request body is released (after the response is copied
out, on 413 discard, on `RST_STREAM`, or when the stream slot is
released), emitting a stream 0 `WINDOW_UPDATE` of `held` when `held > 0`
and clearing `held` to `0`. The Nat trace invariant
(`recv-trace-invariant`, `recv-conn-invariant`) proves
`conn + sum(held) = recvLimit` in that model. It does not prove a
headroom bound. The host enforces the headroom by admitting body octets
through `bodyDataAdmit`, which keeps the buffered total within
`recvBodyBudget`.

| Function | Meaning |
|---|---|
| `maxPick le a b`, `maxWord a b` | the larger of two U64 words; a tie gives `b` |
| `recvLimit maxBody` | `clamp(satAdd(maxBody, 16384), 65535, 2^31-1)` |
| `recvBodyBudget maxBody` | connection buffered-body cap: `recvLimit - 16384` when `maxBody + 16384 <= 2^31-1`, otherwise `min(maxBody, 2^31-1)` |
| `recvInitialWindow maxBody` | advertised `SETTINGS_INITIAL_WINDOW_SIZE` (`recvLimit maxBody`) |
| `recvConnRaise maxBody` | one-time stream 0 `WINDOW_UPDATE` increment (`recvLimit maxBody - 65535`) |
| `bodyHeaderAdmit hasLen len maxBody endStream` | `baTooLarge` if `hasLen ≠ 0`, `endStream = 0`, and `len > maxBody`, else `baOk` |
| `bodyDataAdmit streamHeld connHeld dataLen maxBody` | `baOk`, `baTooLarge` (past `maxBody`), or `baConnFull` (past `recvBodyBudget maxBody`) |
| `addWin w n` | `w + n` as I64 |
| `recvKept flen dataLen keep` | `0` when `keep` is 0, else `minWord dataLen flen` |
| `recvStreamRefund unkept keep endStream` | `0` when `keep` is 0 or `endStream` is non-zero, else `unkept` |
| `recvDataOk`, `recvDataPick`, `recvData` | the DATA receive-window policy above |
| `recvReleasePick`, `recvRelease` | the held-body release refund above |

## Field blocks (§8.1, §8.2, §8.3)

The host drives the validator one decoded field at a time:

```
st0 = hsInit
st1 = fieldStep m st0 name1 value1
...
stN = blockEndWith m stK endStream
```

`m` is a `Mode`: `mRequest`, `mResponse`, or `mTrailer`, and `endStream`
is the `END_STREAM` flag from the opening `HEADERS` frame (`0` clear,
non-zero set). The state is an `Hs`. It keeps the first fault, and once
a fault is set every later `fieldStep`, `blockEndWith`, and `blockEnd`
returns the state unchanged. Every fault is a malformed message, which
§8.1.1 makes a stream error of type PROTOCOL_ERROR: `hsCode st` is
`codeNone` or `codeProtocol`. `blockEnd m st` is `blockEndWith m st 1`
for callers that do not pass the flag.
`dataStep` is not like this: it does not take or keep a previous fault
(it is only a function of `hasLen`, `len`, `got`, and `n`). The host
must stop at the first `dataStep` fault (18, `fLengthOver`) rather than
keep calling it.

### Faults

| Word | `Fault` | Rule |
|---|---|---|
| 0 | `fOk` | no fault |
| 1 | `fNameEmpty` | empty field name |
| 2 | `fNameChar` | a name octet outside lowercase tchar (§8.2.1) |
| 3 | `fValueChar` | a value contains NUL, CR, or LF |
| 4 | `fValueSpace` | a value starts or ends with SP or HTAB |
| 5 | `fPseudoLate` | a pseudo-header after a regular field (§8.3) |
| 6 | `fPseudoTrailer` | a pseudo-header in a trailer block |
| 7 | `fPseudoUnknown` | an unknown pseudo-header |
| 8 | `fPseudoRole` | a request pseudo-header in a response, or `:status` in a request |
| 9 | `fPseudoDup` | a pseudo-header given twice |
| 10 | `fConnHeader` | `connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, or `upgrade` (§8.2.2) |
| 11 | `fTe` | `te` with a value other than `trailers` |
| 12 | `fLengthBad` | `content-length` not a run of digits that fits in 64 bits |
| 13 | `fLengthConflict` | a second `content-length` with another value |
| 14 | `fPseudoMissing` | a request without `:method`, `:scheme`, and `:path`, or a response without `:status` |
| 15 | `fStatusBad` | `:status` not three digits |
| 16 | `fPathBad` | an `http`/`https` `:path` that does not start with `/` and is not `*` with OPTIONS |
| 17 | `fConnectBad` | CONNECT with `:scheme` or `:path`, or without a non-empty `:authority` (§8.5) |
| 18 | `fLengthOver` | more DATA octets than `content-length` |
| 19 | `fLengthShort` | the stream ended before `content-length` octets |
| 20 | `fTrailerNoEnd` | a trailer HEADERS block without END_STREAM (§8.1) |

`fieldStep` tests in this order, so the first matching rule names the
fault: a fault already set, then an empty name (1), then the value
(3, then 4). A name starting with `:` then goes to the pseudo-header
rules: trailer (6), late (5), unknown (7), role (8), duplicate (9),
and for `:status` its form (15). Any other name goes to the regular
rules: name octets (2), connection-specific (10), `te` (11), and
`content-length` (12, 13). `blockEndWith` adds 14, 16, and 17 for
requests, 14 for responses, and 20 for trailers when `endStream` is 0;
`blockEnd` assumes `endStream` is 1.

Repeating `content-length` with the same value is allowed (RFC 9110
§8.6).

### Octet and field tests

| Function | Meaning |
|---|---|
| `octAt s i` | octet `i` of `s`, or 256 past the end |
| `inRange c lo hi` | `lo ≤ c ≤ hi` |
| `isDigit c` | `0`..`9` |
| `nameOctet c` | a lowercase tchar: `a`-`z`, digits, ``!#$%&'*+-.^_`|~`` |
| `nameBad n` | some octet of `n` is not a `nameOctet` |
| `valueOctetBad c` | NUL, CR, or LF |
| `valueCharBad v` | some octet of `v` is `valueOctetBad` |
| `isWs c` | SP or HTAB |
| `valueEdgeBad v` | the first or last octet of `v` is SP or HTAB (an empty value is fine) |
| `valueFault v` | 0, 3, or 4 for `v` |
| `isPseudoName n` | `n` starts with `:` |
| `pseudoBit n` | 1 `:method`, 2 `:scheme`, 4 `:authority`, 8 `:path`, 16 `:status`, 0 otherwise |
| `bitRegular`, `bitStatus` | 32 (a regular field was seen) and 16 |
| `connSpecific n` | `n` is one of the five connection-specific names |
| `teBad n v` | `n` is `te` and `v` is not `trailers` |
| `methodKind v` | 1 `CONNECT`, 2 `OPTIONS`, 3 any other |
| `schemeKind v` | 1 `http` or `https`, 2 any other |
| `pathKind v` | 0 empty, 1 starts with `/`, 2 `*`, 3 any other |
| `authKind v` | 1 when `v` is non-empty, else 0 |
| `statusOk v` | `v` is three digits |
| `numPushWord ok val c`, `numPush acc b` | one step of the decimal fold; overflow or a non-digit clears `ok` |
| `numOf v` | the `Num` for `v` (an empty `v` is not a number) |
| `numOk r`, `numVal r` | the getters of `Num` |
| `lengthOk v`, `lengthOf v` | whether `v` is a `content-length` and its value |
| `isNil n`, `same a b`, `has bits bit` | `n = 0`, `a = b`, and `bits` has `bit` set |
| `wnot a`, `wor a b`, `wand a b` | `WBool` not, or, and |
| `plus64 a b`, `or64 a b` | U64 add and bitwise or |

### State

`Hs` holds the fault, the seen bits (the `pseudoBit` values and
`bitRegular`), the method, scheme, path, and authority kinds above,
and whether a `content-length` was seen with its value.

| Function | Meaning |
|---|---|
| `hsInit` | the empty state |
| `hsFault st`, `hsSeen st`, `hsMethod st`, `hsScheme st`, `hsPath st`, `hsAuth st`, `hsHasLength st`, `hsLength st` | the getters of `Hs` |
| `faultCode f` | `codeNone` for 0, else `codeProtocol` |
| `hsCode st` | `faultCode (hsFault st)` |
| `setFault st f` | `st` with fault `f` |
| `fieldStep m st n v` | one field, as above |
| `trailerEnd m endStream` | fault 20 when `m` is `mTrailer` and `endStream` is 0, else 0 (§8.1) |
| `blockEndWith m st endStream` | the end of the block with the `END_STREAM` flag, as above |
| `blockEnd m st` | `blockEndWith m st 1` |

The steps `fieldStep` is built from are exported too: `notePseudoWords`,
`notePseudo`, `roleBad`, `pseudoKnown`, `lateGate`, `pseudoStep`,
`noteLengthWords`, `noteLength`, `markRegular`, `lengthGate`,
`teGate`, `connGate`, `nameGate`, `regularStep`, `gateKind`,
`gateValue`, `gateName`, and `gateLive`. Each `...Gate` takes the
result of one test as a `WBool` and either sets that test's fault or
moves on to the next test. `blockEndWith` and `blockEnd` are built the
same way from `requestEndWords`, `requestEnd`, `trailerEnd`,
`endFaultWith`, `endFault`, `endLiveWith`, and `endLive`.

## Content-length and DATA (§8.1.1)

```
dataStep hasLen len got n : Body
finishStream hasLen len got : U64
```

`hasLen` and `len` come from `hsHasLength` and `hsLength` of the
request or response. `got` is the DATA octet count so far (start from
`bodyStart`, read with `bodyGot`), and `n` is the payload length of
one DATA frame without padding. Without a length, `dataStep` adds `n`
(saturating at 2^64-1) and never faults. With a length, a frame that
would pass it gives fault 18 with `got` kept. `finishStream`, at
END_STREAM, gives 19 when a length was given and `got` differs, else
0. Unlike `Hs`, `dataStep` is stateless in the fault bit: a later call
does not see an earlier fault, so the host must stop at the first one.

A response to HEAD, or a 204 or 304 response, carries no content even
with `content-length` (RFC 9110 §8.6). The host passes `hasLen` 0 for
those.

| Function | Meaning |
|---|---|
| `bodyStart` | fault 0, 0 octets |
| `bodyFault r`, `bodyGot r` | the getters of `Body` |
| `addSat a b` | `a + b`, or 2^64-1 on overflow |
| `overLength len got n` | `got > len` or `n > len - got` |
| `lengthPick over got n` | `dataStep` once the test is a word |
| `dataStep hasLen len got n` | the result above |
| `finishPick eq` | 0 when `eq`, else 19 |
| `finishStream hasLen len got` | the result above |

## Test wrappers

These functions exist so the closed equations below also run as ExUnit
tests, which need results as data. They build `Nat` and data values,
which allocate in C. A host does not call them.

| Function | Meaning |
|---|---|
| `faultOf w`, `faultWord f` | `Fault` from its word (out of range gives `fTrailerNoEnd`) and back |
| `winOf sg n`, `svalOf w` | a window from sign and magnitude, and back as `SVal` (`vPos n` or `vNeg n`) |
| `winRes r`, `acctRes r` | a `Win` or `Acct` as `WinRes` (`wres c e w`) or `AcctRes` (`ares c e conn stream`) |
| `updateN sid sg w incr` | `windowUpdate` |
| `sendableN cs c ss s maxFrame` | `sendable` |
| `sendN cs c ss s maxFrame len` | `dataSend` |
| `recvN cs c ss s len` | `dataRecv` |
| `initialN old new sg w` | `initialUpdate` |
| `recvLimitN mb`, `recvInitialWindowN mb`, `recvConnRaiseN mb` | receive-window sizing policy |
| `recvActRes r`, `recvDataN cs c ss s held flen dataLen keep es` | `recvData` as `RecvActRes` |
| `recvRelRes r`, `recvReleaseN cs c held` | `recvRelease` as `RecvRelRes` |
| `walkWords`, `walkStep`, `walkSt`, `walkBlockWith m blk endStream`, `walkBlock m blk` | the fold over an encoded block: each field is a 1-octet name length, the name, a 1-octet value length, and the value |
| `blockFaultWith m blk endStream`, `blockFault m blk` | `Fault` of `walkBlockWith` / `walkBlock` |
| `lenRes st`, `blockLength m blk` | the `content-length` of a block as `LenRes` (`lenNone` or `lenSome n`) |
| `dataStepN hasLen len got n`, `bodyRes r` | `dataStep` as `BodyRes` (`bres f got`) |
| `finishN hasLen len got` | `finishStream` as a `Fault` |

## Proofs

Every proof below holds for all arguments.

- **Round trips:** `class-word`, `err-word`, `fault-word`. Each
  constructor goes to its word and back. `fault-is-protocol`: every
  non-zero fault gives `codeProtocol`.
- **WINDOW_UPDATE:**
  - `zero-increment`, `zero-increment-rbit`, `zero-increment-keeps`:
    an increment of 0, or of only the reserved bit, is a
    PROTOCOL_ERROR and keeps the window.
  - `nil-increment-protocol`, `nil-increment-conn`,
    `nil-increment-stream`: the same with the class for any stream:
    connection on stream 0, stream otherwise.
  - `overflow-flow`, `overflow-keeps`, `overflow-conn`,
    `overflow-stream`: past 2^31-1 is a FLOW_CONTROL_ERROR that keeps
    the window, with the same scoping.
  - `update-adds`, `update-ok`: otherwise the result is `clsOk` with
    `addIncr w incr`.
- **sendable:**
  - `send-conn-blocked`, `send-stream-blocked`, `send-pick-stream`: a
    non-positive connection or stream window allows 0 octets.
  - `min-left`, `min-right`, `min-left-at`, `min-right-at`,
    `send-pick-frame`, `send-under-frame`, `send-under-windows`,
    `windows-under-conn`, `windows-under-stream`: the result is at
    most `maxFrame` and at most each window, as `AtMost` evidence.
    `AtMost` names how the bound holds (`amEq`, `amLe`, `amNotGe`,
    `amNil`). The kernel does not reduce `lei a a` on a variable word,
    so the evidence chains are not composed into one ≤. The C test
    checks the composed bound on every random case.
- **DATA:**
  - `send-empty-ok`, `send-empty-keeps-conn`,
    `send-empty-keeps-stream`: an empty frame is allowed and keeps both
    windows.
  - `send-over-blocked`: more than `sendable` is `clsBlocked`, with
    the windows kept.
  - `recv-empty-ok`: an empty frame received is always allowed.
  - `recv-conn-over`: past the connection window is a connection
    FLOW_CONTROL_ERROR with both windows kept.
  - `recv-stream-over`: past only the stream window is a stream
    FLOW_CONTROL_ERROR; the connection window drops by `len`.
  - `recv-within`: otherwise both windows drop by `len`.
- **SETTINGS:**
  - `initial-too-big`, `initial-overflow`, `initial-underflow`: a new
    value above 2^31-1, or a resulting window above 2^31-1 or below
    -2^31, is a connection FLOW_CONTROL_ERROR with the window kept.
  - `initial-shifts`: otherwise the window moves by `new - old`.
- **Receive-window policy:**
  - `recv-limit-at-most-max`, `recv-initial-eq-limit`, `recv-limit-small`,
    `recv-conn-raise-small`, `recv-limit-mid`, `recv-limit-large`,
    `recv-conn-raise-large-ok`: `recvLimit` stays within `[65535, 2^31-1]`,
    `recvConnRaise` is `0` at or below 65535, and at the cap the one-time
    `WINDOW_UPDATE` lands cleanly on `maxWindow`.
  - `recv-data-empty`, `recv-data-conn-over`, `recv-data-stream-over`,
    `recv-data-drop`, `recv-stream-refund-es`, `recv-stream-refund-open`:
    empty frames send no `WINDOW_UPDATE`, connection overflow changes
    nothing, stream overflow refunds `flen` to the connection, dropped
    frames refund `flen` to the connection only, and stream padding
    refunds fire only while open and buffering.
  - `recv-release-zero`, `recv-release-too-big`, `recv-release-over`,
    `recv-release-ok`: releasing `0` sends no `WINDOW_UPDATE`, overflow
    or `held > 2^31-1` is a connection `FLOW_CONTROL_ERROR`, and
    otherwise `held` is returned to the connection window and cleared.
  - `recv-budget-headroom`, `recv-budget-ceiling`, `body-header-no-len`,
    `body-header-end-stream`, `body-header-too-large`, `body-data-zero`,
    `body-data-stream-over`, `body-data-conn-full`: when
    `maxBody + 16384 <= 2^31-1`, `recvBodyBudget = recvLimit - 16384`;
    above that ceiling `recvBodyBudget = min(maxBody, 2^31-1)`. Header
    and data admission check the stream limit first (`baTooLarge` before
    `baConnFull`).
  - `stepModel-preserves`, `recv-trace-invariant`, `recv-conn-invariant`:
    inductive proof that `conn + sum(held) = recvLimit` in the Nat model,
    across any trace of stream opens, buffered or rejected `DATA` frames,
    drops, and body releases. Headroom is not part of this theorem. The
    host keeps it by calling `bodyDataAdmit` before it buffers.
- **Fields:**
  - `fault-sticks`, `fault-sticks-end`, `fault-sticks-end-with`: once
    set, a fault is never changed by `fieldStep`, `blockEnd`, or
    `blockEndWith`.
  - `block-end-agrees`, `trailer-end-request`, `trailer-end-response`,
    `end-live-request-flag`, `block-end-request-flag`,
    `end-live-response-flag`, `block-end-response-flag`: `blockEnd` is
    `blockEndWith` with `END_STREAM` set, and `END_STREAM` never
    affects requests or responses.
  - `trailer-end-clear`, `trailer-end-clear-zero`,
    `trailer-end-clear-code`, `trailer-end-set`: a trailer block
    without `END_STREAM` gives fault 20 (`codeProtocol`), and one with
    `END_STREAM` set and no earlier fault passes.
  - `empty-name`: an empty name gives 1.
  - `bad-value`: a value with a NUL, CR, or LF gives 3.
  - `trailer-no-pseudo`: a pseudo-header in a trailer gives 6.
  - `pseudo-late-request`, `pseudo-late-response`: a pseudo-header
    after a regular field gives 5.
  - `regular-name-char`: a regular name with a non-tchar octet gives
    2.
  - `conn-specific`, `conn-names`: each connection-specific name gives
    10.
  - `te-not-trailers`, `te-trailers-ok`: only `te: trailers` passes.
- **Content-length:**
  - `no-length-data`, `no-length-finish`: without a length, DATA never
    faults and the end never faults.
  - `length-over`: a frame past the length gives 18 and keeps `got`.
  - `length-within`: otherwise `got` grows by `n`.
  - `length-short`: a different total at the end gives 19.

The book also holds 262 closed equations, and each one is an ExUnit
test. They cover valid and invalid requests (CONNECT,
OPTIONS `*`, other schemes, pseudo-header order), every
pseudo-header fault, the 16 delimiter octets of RFC 9110 §5.6.2 in
names, uppercase names, values with control octets and edge
whitespace, each connection-specific name, `te`, `content-length`
(repeats, conflicts, 2^64-1, overflow), responses, trailers, and
worked cases of each window and body function.

## C test

`make c-h2sem-check` builds and runs `c/test_h2sem.c`, which is part
of `make c-check` and `make c-sanitize`. It has an independent C
reference for every rule above, and checks the book against it in
four ways:

- hand vectors for each rule and each fault;
- sweeps over boundary windows, increments, frame sizes, and lengths,
  and every single octet as a name and as a value;
- seeded random differential cases: about 1.5 million window events,
  400k random field blocks, 300k requests with each of
  `:scheme`, `:authority`, and `:path` present or missing and random
  regular fields after them, and 100k DATA streams;
- `muro_http_allocs() == 0` at the end.

It prints the number of checks (8592255 at this writing).

## Non-goals

- Frame parsing, HPACK, and stream states are other books.
- Extended CONNECT (`:protocol`, RFC 8441) is an unknown pseudo-header
  here.
- `:authority` syntax and the method token are not validated; only
  their presence and the kinds above are tracked.
- A `content-length` that is a comma list of equal values is
  malformed here.
- Window arguments outside [-2^31, 2^31-1] are a precondition the
  host keeps; the book does not check them.
- The `sendable` bounds are proved as `AtMost` evidence per step, not
  as one transitive ≤ (see Proofs).
- The test wrappers allocate; the host functions do not.
- A host passes `hasLen` 0 for bodiless responses.
- The connection window is not changed by
  `SETTINGS_INITIAL_WINDOW_SIZE`.
