# Security Audit: HTTP/1.1 and HTTP/2 CVEs and Production-Server Quirks

This document tracks the security audit of `muro-http` against known
HTTP/1.1 parser/smuggling CVEs, HTTP/2 protocol-legal DoS CVEs,
transport/host boundary attacks, and real-world client and reverse-proxy
quirks observed in battle-tested production HTTP servers (Kestrel,
nginx, Envoy, hyper/`h2`, and Go `net/http`).

Every row records:

- **Status**, one of:
  - `covered by Muro book`: already ruled out or bounded by a checked
    Muro book before this audit.
  - `mitigated in host`: already mitigated by the C host before this
    audit.
  - `fixed in this PR`: gap discovered during this audit and fixed in
    the Muro books and/or C host.
  - `out of scope / intentionally rejected`: deliberately rejected
    (strict RFC) or out of scope for `muro-http`'s architecture.
- **Protection location**: the exact book function/rule or C host
  mechanism.
- **Regression test**: automated test reproducing the vector on the C
  host and/or BEAM-emitted modules.

## Architecture note: C host vs BEAM side

`muro-http` has a single network server host, written in C
(`c/host.c`, `c/host_h2.c`, `c/host_tls.c`, `c/host_stream.c`,
`c/step_book.c`). There is no separate BEAM TCP server host in this
repository. The BEAM side consists of the generated Elixir modules in
`lib/muro_http/` (emitted directly from the same Muro books as
`c/generated/`) and their ExUnit suites in `test/`
(`test/request_test.exs`, `test/h2_test.exs`, `test/hpack_test.exs`,
`test/h2sem_test.exs`, and `test/security_audit_test.exs`). Protocol
bounds added to `priv/muro/http2/h2.muro` are therefore emitted and
verified on both C and BEAM.

## Running the regression suites

```sh
make c-security-audit            # plain + TLS against default and -ref servers
make c-sanitize-security-audit   # same suite under ASan + UBSan
make c-check                     # includes c/test_h2 and c/test_h2_host unit suites
mix test                         # includes test/h2_test.exs and test/security_audit_test.exs
```

Both `make c-security-audit` (normal and ASan/UBSan builds) and
`mix test` run in CI (`.github/workflows/muro.yml`).

---

## Part 1A: HTTP/1.1 Parser and Request-Smuggling CVEs

| CVE / Vulnerability Class | Status | Protection Location | Regression Test |
| --- | --- | --- | --- |
| CL.TE request smuggling (both `Content-Length` and `Transfer-Encoding`) | `covered by Muro book` | `priv/muro/http/request.muro` (`teApply`, `teBadSt` -> 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-cl-te`, `test/security_audit_test.exs` |
| TE.CL request smuggling (`Transfer-Encoding` then `Content-Length`) | `covered by Muro book` | `priv/muro/http/request.muro` (`clFlags`, `teBadSt` -> 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-te-cl`, `test/security_audit_test.exs` |
| TE.TE obfuscation (duplicate `Transfer-Encoding`, `chunked, chunked`, `chunked, gzip`, `;` params, vertical tab, TE on HTTP/1.0, unknown coding `gzip, chunked`/`xchunked`; valid OWS and mixed-case `ChUnKeD` decoded consistently) | `covered by Muro book` | `priv/muro/http/request.muro` (`teCode`, `teBits`, `teApply`, `teBadSt`, `teUnkSt` -> 400 or 501 `Connection: close`) | `c/test_security_audit.py::cve-h1-te-te-obfuscation`, `test/security_audit_test.exs` |
| Duplicate, conflicting, comma-joined, signed, empty, >31-digit, or overflowing `Content-Length` | `covered by Muro book` | `priv/muro/http/request.muro` (`clFlags`, `parseCL`, `digitsOrLong` -> 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-duplicate-content-length`, `test/security_audit_test.exs` |
| Bare LF and bare CR line endings (request line, header lines, values, `\r\r\n`, chunked framing) | `covered by Muro book` | `priv/muro/http/request.muro` (`stepB` bare-LF bit 8192, `skipReq`, `skipVal`, `ckSize`, `ckDataCr/Lf`, `ckTr/Lf` -> 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-bare-cr-lf`, `test/security_audit_test.exs` |
| `obs-fold` (obsolete line folding starting with SP or HTAB, with or without colon) | `covered by Muro book` | `priv/muro/http/request.muro` (`nameTokOk`, `finishLineAt` -> 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-obs-fold`, `test/security_audit_test.exs` |
| Whitespace before header colon (`Header : val`, `Content-Length : 5`, `Transfer-Encoding\t: chunked`) | `covered by Muro book` | `priv/muro/http/request.muro` (`nameTokOk` requires strict tchar up to `:`, else 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-ws-before-colon`, `test/security_audit_test.exs` |
| NUL (`0x00`), CTL (`0x01..0x1F`, `0x7F`), and non-ASCII in request target, header names, and values | `covered by Muro book` | `priv/muro/http/request.muro` (`isReqByte` restricts request line to `0x20..0x7E`; `isTchar` for names; `valOk` rejects NUL and CTLs other than HTAB -> 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-nul-and-ctl`, `test/security_audit_test.exs` |
| Chunk-size overflow (`> 2^64-1`), signs (`+`/`-`), `0x` prefix, leading space, malformed chunk extensions (CVE-2025-55315 class: empty ext, bad tokens, unterminated quoted-string, CTL/LF in ext) | `covered by Muro book` | `priv/muro/http/request.muro` (`ckSize`, `ckExt` -> 400 `Connection: close`) | `c/test_security_audit.py::cve-h1-chunk-size-and-ext`, `test/security_audit_test.exs` |
| Unbounded chunk-size leading zeros, oversized chunk extensions, and oversized chunk trailers on streamed/buffered chunked bodies | `fixed in this PR` | `c/host_stream.h`, `c/host_stream.c` (`HOST_IN_MAX_CHUNK_LINE = 4096`, `HOST_IN_MAX_TRAILERS = 16384` in `feed_ck`); `c/step_book.c` (`render_over` on `host_in_bind` 400/413 so default book step emits 400/413 instead of silent close) | `c/test_security_audit.py::cve-h1-chunk-size-and-ext`, `c/test_security_audit.py::cve-h1-malformed-trailers` |
| Malformed chunk trailers and framing-header smuggling via trailers (`Content-Length`/`Transfer-Encoding`/`Host` in trailers) | `covered by Muro book` | `priv/muro/http/request.muro` (`ckTr`/`ckTrLf` validates strict header syntax -> 400); `c/host_stream.c` discards all trailer fields so trailers never overwrite or smuggle request headers (RFC 9110 §6.5.1) | `c/test_security_audit.py::cve-h1-malformed-trailers`, `test/security_audit_test.exs` |
| Request-target authority mismatches (absolute-form with mismatched `Host`, missing `Host`, userinfo, empty authority, fragment, port >65535, opaque `http:foo`, `CONNECT` absolute-form or bad `Host` port) | `covered by Muro book` | `priv/muro/http/request.muro` (`absGood`, `absAuthOk`, `absBad`, `formBadRl`, `hostClass`, `findHeader`/`headerValue`): malformed targets and missing `Host` -> 400; `CONNECT` with authority-form gets `methodCode == 1` -> 501 close; valid absolute-form overrides `Host` with URI authority per RFC 9112 §3.2.2 | `c/test_security_audit.py::cve-h1-authority-mismatch`, `test/security_audit_test.exs` |
| Header and line length exhaustion (oversized request target, unknown method, single header, total header block, excessive header count) | `covered by Muro book` | `priv/muro/http/limits.muro` (`headerLimit = 16384`), `priv/muro/http/request.muro` (414 long target, 501 long unknown method, 400 long invalid method, 431 header block > 16384, bounding count to <= ~4090 in zero-alloc O(N)) | `c/test_security_audit.py::cve-h1-header-exhaustion` |
| Trailing garbage and pipelined error recovery (bytes behind a rejected request must never be parsed as a new request) | `covered by Muro book` | `priv/muro/http/conn.muro`, `priv/muro/http/step.muro`: every 4xx/5xx sets `keep = 1` (`Connection: close`) and drops buffered tail without advancing to another request | `c/test_security_audit.py::cve-h1-trailing-garbage-and-pipeline-error` |

---

## Part 1B: HTTP/2 Protocol-Legal DoS and Resource-Exhaustion CVEs

All HTTP/2 protocol bounds below are explicitly modeled as named
constants and overflow-safe pure verdict functions in
`priv/muro/http2/h2.muro` (returning `GOAWAY ENHANCE_YOUR_CALM` (11)
when exceeded) and enforced per connection in `c/host_h2.c`:
per-header-block (`defaultMaxHeaderBlock`, `defaultMaxHeaderList`,
`defaultMaxHeaderFields`, `defaultMaxContinuations`,
`defaultMaxTableUpdates`), per-frame (`defaultMaxSettingsParams`),
consecutive empty/ignored frames (`defaultMaxEmptyFrames`), and across
a 10-second tumbling window (`HOST_H2_RATE_WINDOW_MS = 10000`, fed via
`host_h2_set_now` from `c/host.c`) for rate counters
(`defaultMaxSettingsFrames`, `defaultMaxPingFrames`,
`defaultMaxPeerResets`, `defaultMaxServerResets`,
`defaultMaxPriorityFrames`, `defaultMaxSmallWindowUpdates`, and
`defaultMaxControlFrames`).

| CVE / Vulnerability Class | Status | Protection Location | Regression Test |
| --- | --- | --- | --- |
| Rapid Reset (CVE-2023-44487): rapid `HEADERS` + `RST_STREAM` floods | `fixed in this PR` | `priv/muro/http2/h2.muro` (`defaultMaxPeerResets = 200`, `checkPeerResetsDefault`, `defaultMaxControlFrames = 512`, `checkControlFramesDefault`); `c/host_h2.c` (`ftRstStream` -> `GOAWAY ENHANCE_YOUR_CALM`) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_h2_host.c::test_review_regressions`, `c/test_security_audit.py::cve-h2-rapid-reset`, `c/test_security_audit.py::cve-h2-control-frame-aggregate`, `c/test_security_audit.py::quirk-tls-alpn-edge-cases`, `test/security_audit_test.exs` |
| `CONTINUATION` flood (CVE-2024-27983, CVE-2024-27316, CVE-2024-30255): unbounded `CONTINUATION` frames before `END_HEADERS`, including empty payloads | `fixed in this PR` | `priv/muro/http2/h2.muro` (`defaultMaxContinuations = 32`, `checkContinuationsDefault`, `defaultMaxHeaderBlock = 65536`, `checkHeaderBlockDefault`); `c/host_h2.c` (`take_hdr_frag` -> `GOAWAY ENHANCE_YOUR_CALM`); `c/host.c` (`hdr_deadline` bounds slow trickle) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-continuation-flood`, `c/test_security_audit.py::transport-slowloris-h2`, `test/security_audit_test.exs` |
| MadeYouReset (CVE-2025-8671): provoking repeated server-emitted `RST_STREAM` via malformed frames or flow-control errors | `fixed in this PR` | `priv/muro/http2/h2.muro` (`defaultMaxServerResets = 100`, `checkServerResetsDefault`, `checkControlFramesDefault`); `c/host_h2.c` (`emit_rst` counts non-`NO_ERROR` resets -> `GOAWAY ENHANCE_YOUR_CALM`) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-madeyoureset`, `test/security_audit_test.exs` |
| `PING` flood (CVE-2019-9512) | `fixed in this PR` | `priv/muro/http2/h2.muro` (`defaultMaxPingFrames = 64`, `checkPingFramesDefault`, `checkControlFramesDefault`); `c/host_h2.c` (`ftPing` -> `GOAWAY ENHANCE_YOUR_CALM`; `H2_OUT_PAUSE = 64 KiB` also caps queued output) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-ping-flood`, `test/security_audit_test.exs` |
| `SETTINGS` flood (CVE-2019-9515): frame flood and oversized parameter lists in one frame | `fixed in this PR` | `priv/muro/http2/h2.muro` (`defaultMaxSettingsFrames = 64`, `checkSettingsFramesDefault`, `defaultMaxSettingsParams = 64`, `checkSettingsParamsDefault`, `checkControlFramesDefault`); `c/host_h2.c` (`on_settings` -> `GOAWAY ENHANCE_YOUR_CALM`) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-settings-flood`, `test/security_audit_test.exs` |
| Reset flood (CVE-2019-9514): `RST_STREAM` on idle or repeated resets on open/closed streams | `fixed in this PR` | `priv/muro/http2/h2.muro` (`fault` idle `evRecvRst` -> `GOAWAY PROTOCOL_ERROR`; `checkPeerResetsDefault` = 200 -> `GOAWAY ENHANCE_YOUR_CALM`); `c/host_h2.c` | `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-reset-flood` |
| Empty frames flood (CVE-2019-9518): consecutive empty `DATA` frames without `END_STREAM` (including padded 0-data frames) and ignored unknown frames | `fixed in this PR` | `priv/muro/http2/h2.muro` (`defaultMaxEmptyFrames = 32`, `checkEmptyFramesDefault`, `checkControlFramesDefault`); `c/host_h2.c` (`on_data` and `clsIgnore` -> `GOAWAY ENHANCE_YOUR_CALM`, reset on real progress) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-empty-frames-flood`, `test/security_audit_test.exs` |
| Data dribble and zero/tiny `WINDOW_UPDATE` flood (CVE-2019-9511) | `fixed in this PR` | `priv/muro/http2/h2.muro` (`checkWindow` rejects increment 0 with conn/stream `PROTOCOL_ERROR`; `smallWindowThreshold = 1024`, `isSmallWindowUpdate`, `defaultMaxSmallWindowUpdates = 256`, `checkSmallWindowUpdatesDefault` -> `GOAWAY ENHANCE_YOUR_CALM`); `c/host_h2.c` (`ftWindowUpdate`) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-data-dribble-and-zero-wu`, `test/security_audit_test.exs` |
| HPACK bomb (CVE-2016-6581) on kept and discarded (`keep == 0`) blocks, plus dynamic table churn (CVE-2019-9516) | `fixed in this PR` | `priv/muro/http2/h2.muro` (`defaultMaxHeaderList = 65536`, `checkHeaderListDefault` overflow-safe `sum(nl + vl + 32)`, `defaultMaxHeaderFields = 128`, `checkHeaderFieldsDefault`, `defaultMaxTableUpdates = 8`, `checkTableUpdatesDefault`); `priv/muro/http2/hpack.muro` (`advertisedHeaderTable = 4096`, `encoderTableCap`); `c/host_h2.c` (`decode_block` enforces all bounds on both `keep == 1` and `keep == 0`, avoids copying discarded indexed fields, and shrinks `c->scr` via `keep_or_free`) | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_header_block_cap`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-hpack-bomb-and-churn`, `test/security_audit_test.exs` |
| `PRIORITY` tree abuse (CVE-2019-9513): dependency cycles, deep trees, self-dependency, and frame floods | `fixed in this PR` | `priv/muro/http2/h2.muro` (`checkPriority` / `checkHeaders` reject self-dependency with stream `PROTOCOL_ERROR`; `defaultMaxPriorityFrames = 128`, `checkPriorityFramesDefault`); `c/host_h2.c` does not construct or store a priority tree at all (RFC 9113 §5.3 deprecated priority), so cycle/tree-depth abuse is architecturally impossible | `c/test_h2.c::test_dos_bounds`, `c/test_h2_host.c::test_dos_mitigations`, `c/test_security_audit.py::cve-h2-priority-abuse`, `test/security_audit_test.exs` |
| Zero-byte header names and oversized header lists (`SETTINGS_MAX_HEADER_LIST_SIZE` enforcement) | `fixed in this PR` | `priv/muro/http2/h2sem.muro` (`fieldStep` rejects empty header names with stream `PROTOCOL_ERROR`); `priv/muro/http2/h2.muro` (`defaultMaxHeaderList = 65536`, `checkHeaderListDefault`, `defaultMaxHeaderFields = 128`); `c/host_h2.c` (`decode_block` + `queue_preface_settings`) | `c/test_h2_host.c::test_header_block_cap`, `c/test_security_audit.py::cve-h2-zero-byte-header-and-oversize-list`, `test/security_audit_test.exs` |

---

## Part 1C: Transport and Host Boundary Checks

| Attack / Boundary Class | Status | Protection Location | Regression Test |
| --- | --- | --- | --- |
| Slowloris: dribbled HTTP/1.1 headers, cleartext preface probe, and HTTP/2 partial frames / skipped oversized frames / open `CONTINUATION` blocks | `fixed in this PR` | `c/host.c` (`Slot.hdr_deadline`, `update_hdr_deadline`, `slot_soonest_deadline`, `on_tick`): non-resetting deadline of `idle_ms` armed on the first partial read and cleared once headers/preface/frame complete; `c/host_h2.c` (`host_h2_in_partial`). Stalled TLS handshakes already stay bounded by `Slot.deadline` (`ensure_app` does not reset it). | `c/test_security_audit.py::transport-slowloris-h1`, `c/test_security_audit.py::transport-slowloris-probe`, `c/test_security_audit.py::transport-slowloris-h2`, `c/test_security_audit.py::transport-slowloris-h2-skip`, `c/test_security_audit.py::transport-h2-backpressure-survives`, `c/test_security_audit.py::transport-streamed-body-no-spin`, `c/test_tls.py::stalled-handshake-isolated-and-expires` |
| Slow-read clients (stalled socket writes / zero TCP receive window) | `fixed in this PR` | `c/host.c` (`Slot.write_deadline`, armed in `emit_span` on `EAGAIN`/`EWOULDBLOCK`, cleared on any write progress `n > 0`, enforced in `on_tick`) | `c/test_security_audit.py::transport-slow-read-h1` |
| Half-open connection floods and connection cap | `mitigated in host` | `c/host.c` (`--max-connections` per worker, default 128, max 65536; on-demand 32-slot chunks; `sync_listen` stops accepting at cap; idle connections closed after `--idle-ms`, default 5000 ms) | `c/test_security_audit.py::transport-half-open-and-idle` |
| Per-connection memory caps under load | `fixed in this PR` | HTTP/1.1 fixed `IN_CAP` (65536) and `OUT_CAP` (69632) plus `HOST_IN_MAX_CHUNK_LINE` (4096) and `HOST_IN_MAX_TRAILERS` (16384); HTTP/2 `H2_IN_MAX` (256 KiB), `H2_OUT_PAUSE` (64 KiB), `H2_KEEP_MAX` (16 KiB) including `c->scr` shrinking via `keep_or_free`, HPACK table capped at 4096 bytes, `h2sem` per-connection receive body cap (`max_body`) | `c/test_security_audit.py::transport-memory-cap-under-load` (also verified under ASan/UBSan + LSan) |

---

## Part 2: Real-World Production-Server Quirks Audit

This table audits client and reverse-proxy quirks observed in Kestrel,
nginx, Envoy, hyper (`h2`), and Go `net/http` that RFC conformance
suites (`h2spec`, `http11probe`) do not fully cover. For each quirk, we
document whether `muro-http` intentionally rejects it (strict RFC in
the Muro book) or handles it, why that choice avoids request-smuggling
or desync, and which regression test enforces it.

| Quirk | Production Server Reference | muro-http Policy | Status | Protection / Implementation | Rationale | Regression Test |
| --- | --- | --- | --- | --- | --- | --- |
| LF-only HTTP/1.1 request lines and headers | nginx (`ngx_http_parse.c`), Go `net/http` (`net/textproto`), hyper (`http1_allow_obsolete_multiline_headers_in_responses` / lenient LF history) accept bare LF in some contexts | **Intentionally rejects** (400 `Connection: close`) | `covered by Muro book` | `priv/muro/http/request.muro` (`stepB` bit 8192) | Strict RFC 9112 §2.2 prevents line-ending smuggling when paired with proxies that treat CRLF vs LF differently | `c/test_security_audit.py::quirk-h1-legacy-framing`, `test/security_audit_test.exs` |
| Extra whitespace around request line (`GET  / HTTP/1.1`, `GET /  HTTP/1.1`, leading/trailing SP) | nginx (`ngx_http_parse.c`) tolerates extra spaces in request lines; Kestrel and Go historically differed on trailing SP | **Intentionally rejects** (400 `Connection: close`) | `covered by Muro book` | `priv/muro/http/request.muro` (`parseReqLine`, `skipReq`) | Strict single-SP RFC 9112 §3.1 framing prevents request-target splitting and cache-key poisoning behind CDNs | `c/test_security_audit.py::quirk-h1-legacy-framing`, `test/security_audit_test.exs` |
| Leading empty CRLF lines before request (`\r\nGET / HTTP/1.1...`) | RFC 9112 §2.2 "robustness" recommendation; accepted by nginx (`ngx_http_parse_request_line`), Go `net/http`, and Kestrel (1 leading CRLF) | **Intentionally rejects** (400 `Connection: close`) | `covered by Muro book` | `priv/muro/http/request.muro` (`parseReqLine`) | Rejecting leading CRLF eliminates request-boundary ambiguity on keep-alive/pipelined connections | `c/test_security_audit.py::quirk-h1-legacy-framing`, `test/security_audit_test.exs` |
| HTTP/0.9 style requests (`GET /\r\n`) | nginx (`ngx_http_parse.c`) and older proxies support HTTP/0.9 fallback | **Intentionally rejects** (400 `Connection: close`) | `covered by Muro book` | `priv/muro/http/request.muro` (`parseReqLine` requires `HTTP/1.DIGIT`) | HTTP/0.9 has no framing headers or status line and is a known smuggling/confusion vector | `c/test_security_audit.py::quirk-h1-legacy-framing`, `test/security_audit_test.exs` |
| Spaces or tabs before header colon (`Name : value`) | Older proxies and Go pre-CVE-2019-16276 / nginx lenient modes | **Intentionally rejects** (400 `Connection: close`) | `covered by Muro book` | `priv/muro/http/request.muro` (`nameTokOk`) | RFC 9112 §5.1 MUST reject with 400; tolerance directly enables CL/TE desync | `c/test_security_audit.py::quirk-h1-whitespace-casing-folding-duplicates`, `test/security_audit_test.exs` |
| Trailing OWS (SP/HTAB) in header values | Common from legacy proxies and CDNs; handled by Kestrel, nginx, Envoy, hyper, Go `net/http` | **Handles** (accepts and trims leading/trailing OWS) | `covered by Muro book` | `priv/muro/http/request.muro` (`trimmed`, `headerValue`, `findHeader`) | RFC 9110 §5.5 defines OWS around field values as insignificant; trimming cannot alter framing | `c/test_security_audit.py::quirk-h1-whitespace-casing-folding-duplicates`, `test/security_audit_test.exs` |
| `obs-fold` (multiline folded headers) | Legacy HTTP/1.0 proxies; Go `net/textproto.ReadMIMEHeader` historically unfolded; nginx/Envoy/Kestrel reject | **Intentionally rejects** (400 `Connection: close`) | `covered by Muro book` | `priv/muro/http/request.muro` (`nameTokOk`, `finishLineAt`) | RFC 9112 §5.2 deprecates `obs-fold` and recommends 400 rejection; unfolding risks header injection | `c/test_security_audit.py::quirk-h1-whitespace-casing-folding-duplicates`, `test/security_audit_test.exs` |
| Mixed-case header names and duplicate `Cookie` / list-valued headers (`X-Forwarded-For`) | Universal behind CDNs/proxies; Kestrel, nginx, Envoy, hyper, Go `net/http` preserve or merge list headers while matching names case-insensitively | **Handles** (case-insensitive lookup; preserves all non-singleton headers verbatim; rejects duplicate `Host`, `Content-Length`, `Transfer-Encoding`) | `covered by Muro book` | `priv/muro/http/request.muro` (`findHeader`, `headerName`/`headerValue`, `clFlags`, `teApply`, `hostFlags`) | Matches RFC 9110 §5.1/§5.3; singletons that affect framing/routing are strictly deduplicated (400 on duplicates) while `Cookie`/list headers remain intact | `c/test_security_audit.py::quirk-h1-whitespace-casing-folding-duplicates` |
| Unusual characters in header names (underscores `X_Custom` vs non-tchar `X(Bad)`) | nginx `underscores_in_headers off` silently drops underscored headers by default (CGI env var convention); Envoy/hyper/Go/Kestrel allow RFC tchar | **Handles valid tchar** (including `_`); **intentionally rejects non-tchar** (400) | `covered by Muro book` | `priv/muro/http/request.muro` (`isTchar` matches RFC 9110 §5.6.2) | Follows RFC 9110 §5.6.2 strictly; does not silently drop headers (silent drops cause proxy/origin header-smuggling mismatches) | `c/test_security_audit.py::quirk-h1-whitespace-casing-folding-duplicates`, `test/security_audit_test.exs` |
| `Connection` header token lists (`keep-alive, close`, HTTP/1.0 `Connection: foo, keep-alive`, `Proxy-Connection: keep-alive`, non-WebSocket `Upgrade: h2c`) | CDNs/reverse proxies frequently emit multi-token `Connection` lists, legacy `Proxy-Connection`, and opportunistic `Upgrade: h2c` (Go `net/http`, nginx, Kestrel, Envoy) | **Handles** multi-token `Connection` (`close` wins in any order; `keep-alive` enables HTTP/1.0 keep-alive); **ignores** `Proxy-Connection` and non-WebSocket `Upgrade` as ordinary headers | `covered by Muro book` | `priv/muro/http/request.muro` (`keepOf`, `finishConn`, `finishConnVal`, `mergeConnFl`); `c/host.c` (`ws_snip` only upgrades configured `--ws-path` WebSocket) | RFC 9110 §7.6.1 / RFC 9112 §9.3; ignoring `Proxy-Connection` avoids HTTP/1.0 keep-alive smuggling; ignoring `Upgrade: h2c` follows RFC 9113 (h2c upgrade deprecated) and prevents h2c upgrade smuggling behind reverse proxies | `c/test_security_audit.py::quirk-h1-connection-keepalive-upgrade`, `test/security_audit_test.exs` |
| Half-closed TCP (client calls `shutdown(SHUT_WR)` right after sending request(s)) | hyper (`http1_half_close`), Kestrel, nginx, Go `net/http` finish responding to buffered requests before closing | **Handles** (serves all complete buffered/pipelined requests, then closes cleanly) | `covered by Muro book` | `priv/muro/http/conn.muro` (`half` flag); `c/host.c` (`Slot.peer_eof`, `flush_peer_eof`) | Delivers responses safely without losing pipelined responses; cannot smuggle because peer write side is already closed | `c/test_security_audit.py::quirk-tcp-half-closed` |
| Pipelined error drain and close ordering (unread request body or pipelined bytes when returning 400/413) | nginx `lingering_close`, Envoy `delayed_close_timeout`, Go `net/http` `closeWriteAndWait`, Kestrel `Http1Connection` drain before close to avoid TCP RST wiping out 400/413 | **Handles (bounded non-blocking drain)** (`shutdown(SHUT_WR)` + non-blocking `recv(..., MSG_DONTWAIT)` up to 64 KiB before `close`) | `fixed in this PR` | `c/host.c` (`close_slot`) | Prevents kernel TCP RST on already-buffered unread bytes (e.g., 413 on oversized POST or 400 on pipelined junk) while never blocking the event loop or holding a connection slot open (see Open Gaps for async lingering close) | `c/test_security_audit.py::quirk-pipelined-error-drain-and-close-ordering` |
| Reset-after-response races (client sends TCP RST mid-response or right after response) | Common with mobile clients, load balancers, and curl/browsers aborting tabs (Kestrel, nginx, Envoy, hyper, Go `net/http`) | **Handles** (`SIGPIPE` ignored; hard write/read errors tear down only that slot cleanly without leaking or affecting peer slots) | `mitigated in host` | `c/host.c` (`signal(SIGPIPE, SIG_IGN)`, `emit_span`, `on_readable`, `close_slot`) | Isolated per-slot cleanup ensures zero cross-connection impact and zero memory leaks under ASan/UBSan | `c/test_security_audit.py::quirk-reset-after-response-race` |
| `Expect: 100-continue` edge cases (HTTP/1.1 delayed body, body sent early, 413 policy rejection, chunked body, unknown `Expect`, HTTP/1.0 `Expect`) | curl sends `Expect: 100-continue` for POST >1 KiB and falls back after 1s; Kestrel, nginx, Go `net/http`, hyper carefully avoid sending 100 on HTTP/1.0 or when rejecting with 413 | **Handles** RFC 9110 §10.1.1: sends 100 on HTTP/1.1 when body not yet buffered and policy passes; skips 100 when body already arrived or 413 rejects; returns 417 on unknown HTTP/1.1 `Expect`; ignores `Expect` on HTTP/1.0 | `covered by Muro book` | `priv/muro/http/request.muro` (`expectCode`), `c/host_stream.c` (`host_in_policy`), `c/step_book.c` / `c/step.c` | Prevents client deadlocks, avoids sending 100 before 413, and avoids 417 on legacy HTTP/1.0 clients | `c/test_security_audit.py::quirk-expect-100-continue` |
| HTTP/2 flow-control quirks (`SETTINGS_INITIAL_WINDOW_SIZE` driving send window negative, `WINDOW_UPDATE` overflow `> 2^31-1`, `DATA` after `END_STREAM`) | Envoy, hyper/`h2`, nginx, Kestrel, Go `x/net/http2` all track signed 32-bit windows for negative transitions and reset `DATA` after `END_STREAM` | **Handles** negative send windows accurately (`int64_t` + `h2sem_initialUpdate`); **strictly rejects** window overflow (`FLOW_CONTROL_ERROR`) and `DATA` after `END_STREAM` (`STREAM_CLOSED`) | `covered by Muro book` | `priv/muro/http2/h2sem.muro` (`initialUpdate`, `windowUpdate`, `dataSend`), `priv/muro/http2/h2.muro` (`fault`), `c/host_h2.c` | Full RFC 9113 §6.9 compliance; signed accounting prevents wraparound and stalls cleanly until positive window returns | `c/test_security_audit.py::quirk-h2-flow-control-edge-cases`, `test/security_audit_test.exs` |
| HPACK dynamic table churn and mid-block size updates | CVE-2019-9516 / Envoy / Go `http2` / `h2` enforce RFC 7541 §4.2 ordering (updates only at start of block) and cap updates per block | **Handles** up to 8 valid leading size updates (`<= 4096`); **strictly rejects** mid-block size updates (`COMPRESSION_ERROR`), updates `> 4096` (`COMPRESSION_ERROR`), and >8 updates per block (`ENHANCE_YOUR_CALM`) | `fixed in this PR` | `priv/muro/http2/hpack.muro` (`parseField`, `seenAfter`), `priv/muro/http2/h2.muro` (`defaultMaxTableUpdates = 8`, `checkTableUpdatesDefault`), `c/host_h2.c` (`decode_block`) | Preserves RFC 7541 §4.2 table synchronization while stopping dynamic-table eviction/churn CPU DoS | `c/test_security_audit.py::quirk-h2-hpack-churn-and-size-updates`, `c/test_h2_host.c::test_dos_mitigations` |
| HTTP/2 `PRIORITY` frames, deprecated `HEADERS` priority fields, `PADDED` frames, and `CONTINUATION` interleaving | Browsers and CDNs still emit `PRIORITY` frames and `HEADERS` with `PRIORITY`+`PADDED` flags; Envoy (`max_inbound_priority_frames_per_stream`) and hyper bound floods while ignoring scheduling hints | **Handles** valid `PRIORITY` and padded/priority `HEADERS` cleanly (ignoring scheduling weights); **strictly rejects** self-dependency, invalid padding, interleaved frames during open `CONTINUATION` (`PROTOCOL_ERROR`), and `PRIORITY` floods (`ENHANCE_YOUR_CALM`) | `fixed in this PR` | `priv/muro/http2/h2.muro` (`checkHeaders`, `checkPriority`, `checkData`, `contOk`, `defaultMaxPriorityFrames = 128`), `c/host_h2.c` | Full wire compatibility with legacy clients without priority-tree memory/CPU exposure | `c/test_security_audit.py::quirk-h2-priority-padding-continuation` |
| TLS/ALPN negotiation edge cases (no ALPN, `http/1.1` only, unsupported ALPN `spdy/3.1`, h2 preface on `http/1.1` ALPN, HTTP/1.1 on `h2` ALPN, `close_notify`) | nginx, Envoy, Kestrel, Go `net/http` enforce RFC 7301 ALPN fatal alert on mismatch and forbid post-ALPN protocol switching | **Handles** no ALPN as `http/1.1` and sends clean TLS `close_notify`; **strictly rejects** unsupported ALPN (`no_application_protocol` fatal alert), h2 preface over `http/1.1` ALPN (400 close), and HTTP/1.1 over `h2` ALPN (`GOAWAY PROTOCOL_ERROR`) | `mitigated in host` | `c/host_tls.c` (`alpn_select`/`alpn_pick` returning `SSL_TLSEXT_ERR_ALERT_FATAL`, `tls_close` calling `SSL_shutdown`), `c/host.c` (`ensure_app`) | Prevents ALPN downgrade/confusion attacks and ragged-EOF truncation on TLS close | `c/test_security_audit.py::quirk-tls-alpn-edge-cases`, `c/test_tls.py` |

---

## Remaining Open Gaps

The following areas are outside the current scope of `muro-http` or
remain partial mitigations and are documented here explicitly:

1. **No asynchronous multi-second lingering-close state machine**:
   `c/host.c:close_slot()` performs `shutdown(SHUT_WR)` followed by a
   non-blocking bounded drain (up to 64 KiB already queued in the kernel
   receive buffer) before `close()`. Unlike nginx's `lingering_close` or
   Envoy's `delayed_close_timeout`, `muro-http` does not keep a closing
   slot open in the poll loop to wait for additional in-flight TCP
   segments arriving milliseconds later (e.g., over a high-RTT WAN link
   while a client keeps streaming a multi-megabyte rejected POST body).
   Keeping a closing slot open would trade connection-table slot
   consumption against late-packet RST avoidance.
2. **No per-IP / multi-connection rate limiting or SYN/connection-flood
   admission control**:
   All HTTP/2 flood counters (`win_*`) and `--idle-ms` / `hdr_deadline`
   / `write_deadline` bounds are per connection, and `--max-connections`
   is a global per-worker cap. An attacker opening many concurrent
   connections from one IP is bounded by `--max-connections` and
   `--idle-ms`, not by a per-IP quota. Deployments exposed directly to
   the internet should place per-IP connection/rate limits at the
   firewall or edge proxy.
3. **HTTP/2 buffered response memory when a peer stalls `WINDOW_UPDATE`**:
   For buffered (non-pull) handler responses on HTTP/2, `c/host_h2.c`
   retains `s->resp_body` until peer flow-control windows allow sending.
   If a peer stops sending `WINDOW_UPDATE` on streams with large
   responses while keeping the TCP socket readable/quiet, memory stays
   bounded by `max_streams` and is reclaimed when `--idle-ms` fires
   (triggering `GOAWAY NO_ERROR` and closing the connection), but there
   is no separate per-connection byte budget across queued response
   bodies.
4. **No HTTP/1.1 `Upgrade: h2c` or RFC 8441 Extended `CONNECT`**:
   Cleartext HTTP/2 is prior knowledge only (`PRI * HTTP/2.0...`), per
   RFC 9113 deprecating `Upgrade: h2c`. WebSockets run on HTTP/1.1
   plain TCP (`--ws-path`), not over HTTP/2 Extended `CONNECT`.
5. **Streamed chunked/CL body total duration under slow non-zero trickle**:
   `muro_http_body_read` resets the per-read idle window whenever a
   streamed body byte arrives (`host_io_progress`), so a client
   streaming a multi-megabyte body (`> bodyLimit = 16384`) at 1 byte per
   `idle_ms - 100 ms` is bounded by `max_body * idle_ms` rather than a
   separate total-body wall-clock cap. Header/preface/buffered-request
   Slowloris (`<= 16384` bytes) and HTTP/2 partial-frame/CONTINUATION
   Slowloris are strictly bounded by `Slot.hdr_deadline` (`idle_ms`).
