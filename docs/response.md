# HTTP/1.1 client response parser and framing

`priv/muro/http/response.muro` is a checked book for client-side HTTP/1.1
response parsing, framing, header lookup, and incremental chunked
decoding (RFC 9112 §4, §5, §6, §7.1, §9.3; RFC 9110 §5.5, §5.6, §8.6,
§15). `mix muro.gen` emits `c/generated/response.{c,h}` (prefix `resp_`),
`lib/muro_http/response.ex`, and `test/response_test.exs`.

Every runtime path works over `Slice`, machine words, and `unboxed data`,
allocating 0 bytes (`c/test_response` asserts `muro_http_allocs() == 0`
across all checks, and `fuzz/response_fuzz` asserts it on every input).

## Public API

### Header parsing (`parseHead` / `parseHeadDefault`)

```text
parseHead        : ReqKind → U64 (maxLine) → U64 (maxHeader) → U64 (maxFields) → Slice → HeadRes
parseHeadDefault : ReqKind → Slice → HeadRes
```

Defaults: `defaultMaxLine` = 8192 octets, `defaultMaxHeader` = 16384
octets, `defaultMaxFields` = 128 fields.

`ReqKind` supplies the request method class that affects response
framing: `rkNormal` (0), `rkHead` (1), `rkConnect` (2).

`HeadRes` is an unboxed record read through getters:

| Getter | Return | Meaning |
| --- | --- | --- |
| `headStatus` | `RespStatus` | `rsNeedMore`, `rsOk`, or `rsErr` |
| `headErr` | `RespErr` | specific failure reason (11 codes) or `reNone` |
| `headVer` | `RespVer` | `rv10`, `rv11`, or `rvNone` |
| `headCode` | `U64` | 3-digit status code `100..999` when `rsOk`, else `0` |
| `headBodyMode` | `BodyMode` | `bmNone`, `bmLength`, `bmChunked`, or `bmClose` |
| `headKeep` | `Keep` | `kKeep` or `kClose` |
| `headEnd` | `U64` | byte length of the header section (offset of body start) |
| `headContentLength` | `U64` | parsed `Content-Length` (`0..2^64-1`) when present |
| `headHasContentLength` | `WBool` | whether a `Content-Length` header appeared |
| `headFieldCount` | `U64` | number of header field lines parsed |

### Rules enforced

- **Line endings (RFC 9112 §2.2):** CRLF required on every line; bare LF
  and bare CR (even in an unfinished buffer, except a lone trailing CR
  that may split CRLF) return `reBadLineEnd`.
- **Bounds:** `maxLine` caps every individual line (including CRLF);
  `maxHeader` caps the full header section (`hend`); `maxFields` caps
  the header field count. `parseHead` caps its scan at `maxHeader + 1`
  octets so body bytes past `maxHeader` are never scanned.
- **Status line (RFC 9112 §4):** exact `"HTTP/1.1"` or `"HTTP/1.0"`,
  single `SP`, 3-digit status code `100..999`, optional `SP` followed by
  a reason phrase of `HTAB / SP / VCHAR / obs-text`.
- **Header syntax (RFC 9112 §5, RFC 9110 §5.5–§5.6.2):** non-empty
  `1*tchar` field name before `:` (rejecting obs-fold and whitespace
  before `:`), field value of `HTAB / SP / VCHAR / obs-text` only.
- **Framing & anti-smuggling (RFC 9112 §6.1–§6.3):**
  - `Transfer-Encoding` together with `Content-Length` is always
    `reTeAndCl`.
  - Duplicate or non-`1*DIGIT` `Content-Length`, or overflow past
    `2^64-1`, is `reBadCl`.
  - `Transfer-Encoding` on `HTTP/1.0`, `1xx`, or `204`, parameters (`;`),
    empty elements, duplicate `chunked`, or `chunked` not final are
    `reBadTe`. Valid non-`chunked` codings (e.g. `gzip`, `gzip, chunked`)
    are `reUnsupportedTe`.
  - Non-zero `Content-Length` on `1xx` or `204` is `reBadCl`
    (`Content-Length: 0` on `204` is accepted for interop with
    `priv/muro/http/render.muro`).
  - `HEAD`, `1xx`, `204`, `304`, and `2xx` to `CONNECT` produce `bmNone`
    (`isNoBody`). Otherwise `Transfer-Encoding: chunked` selects
    `bmChunked`, `Content-Length` selects `bmLength`, and neither selects
    `bmClose`.
- **Persistence (RFC 9112 §9.3):** `bmClose`, `101`, `2xx` `CONNECT`,
  `Connection: close` (which beats `keep-alive`), and `HTTP/1.0` without
  `Connection: keep-alive` produce `kClose`.

### Views, header accessors, and fixed framing

- `reasonView` returns the reason-phrase sub-slice (empty if absent).
- `headerCount`, `hasHeader`, `findHeader` (ASCII case-insensitive,
  OWS-trimmed), `headerName`, and `headerValue` walk the header block
  without allocating.
- `fixedBodyReady`, `fixedFramedEnd`, and `fixedBodyView` frame `bmNone`
  and `bmLength` responses using overflow-safe subtraction against
  `sliceLen`.

### Chunked transfer coding (`chunkNext` / `chunkScan`)

```text
chunkStart       : Ck
chunkNext        : U64 (maxLine) → U64 (maxTrailer) → U64 (maxFields) → Ck → Slice → ChunkStep
chunkNextDefault : Ck → Slice → ChunkStep
chunkScan        : U64 (maxLine) → U64 (maxTrailer) → U64 (maxFields) → Slice → ChunkScanRes
chunkScanDefault : Slice → ChunkScanRes
```

`chunkNext` decodes chunk-size lines (checked `U64` hex), full RFC 9112
§7.1.1 `chunk-ext` grammar (`BWS`, `tchar`, `quoted-string`,
`quoted-pair`), O(1) payload spans (`ckData` returns `stepDataOff` /
`stepDataLen` inside the caller's slice without copying or folding over
payload octets), chunk data CRLF, and bounded trailers (`maxLine`,
`maxTrailer`, `maxFields`).

Whenever `chunkNext` returns `ckNeedMore`, `stepConsumed == sliceLen`,
so a streaming loop can safely advance by `stepConsumed` and read more
socket bytes without stalling. Trailing pipelined bytes after the final
CRLF are left unconsumed.

## Proofs and verification

- **Universal proofs in `priv/muro/http/response.muro`:** enum word
  round-trips, `head-always-no-body`, `status-100-no-body`,
  `status-101-no-body`, `status-204-no-body`, `status-304-no-body`,
  `connect-200-no-body`, `close-delim-always-closes`,
  `conn-close-always-closes`, `status-101-closes`, `connect-200-closes`,
  `http10-default-closes`, `http11-cl-keeps`, and `http11-chunked-keeps`.
- **Closed equations:** 93 ExUnit tests in `test/response_test.exs`.
- **C differential suite (`make c-response-check` / `c/test_response`):**
  compares emitted C against an independent C reference parser and
  chunked decoder across 0..255 byte sweeps, all status codes `0..999`,
  interop against `render.muro`, prefix monotonicity at every split
  point, limit and `U64_MAX` boundaries, 100 KiB chunk streaming, and
  150,000 random responses and chunked bodies, with `muro_http_allocs() == 0`.
- **Fuzzer (`make fuzz-response-smoke` / `fuzz/response_fuzz.c`):**
  libFuzzer + ASan + UBSan over both header parsing (prefix stability,
  accessor bounds, 0 allocs) and incremental vs single-pass chunked
  decoding, run in CI's `fuzz` job.
