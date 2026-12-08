# Benchmarks

TLS 1.3 comparison of muro-http against nginx 1.30.7 and
h2o 2.3.0-DEV, 3 December 2026. The headline is multiplexed
HTTP/2: the checked book server reaches 709,590 req/s at `-m 100`,
2.85× nginx. h2o was re-measured afterwards (see Correction below)
and reaches 994,700 req/s on the same test, so `book-tls` is 0.71×
h2o at that load. Handwritten C stays within 3% of the
book path across the matrix. The book step was the opt-in
`c/muro-hello-book-tls` when these runs were recorded. It is now
the default step, so that server is `c/muro-hello-tls`, and the
handwritten-C server is `c/muro-hello-ref-tls`. The tables keep the
names from the run (`book-tls`, `hello-tls`).

A later fair three-way run on 7 December 2026 measured all three
servers in one sitting with the server order rotated each round
(see the 7 December section below). At `-m 100` on disjoint
physical cores, muro-http reaches 1,390,860 req/s, 1.22× h2o and
5.60× nginx.

The older loopback HTTP/1.1 (no TLS) comparison, measured
with `bench/loadgen` on 23 November 2026, stays in the
README and in:

- [bench/perf3-2026-11-23.md](bench/perf3-2026-11-23.md)
- [bench/perf2-2026-11-23.md](bench/perf2-2026-11-23.md)
- [bench/perf-2026-11-23.md](bench/perf-2026-11-23.md)
- [bench/compare-2026-11-23.md](bench/compare-2026-11-23.md)
- [bench/NOTES.md](bench/NOTES.md)

## Method

Linux x86_64, Intel Core i7-7820HQ, 4 cores / 8 hardware
threads, governor `powersave`. OpenSSL 3.6.4. The tool is
`h2load` (`nghttp2/1.71.0`) with `-c 64 -t 4 -D 10`. Each
cell is a discarded 3-second warmup and the median of three
10-second rotated interleaved trials, except the h2o cells,
which are a 4 December solo re-measurement with the median
of five 10-second trials (see Correction below). The server is pinned
to 4 cores, and `h2load` to 4 cores. muro-http uses 4
workers (`reuseport`). The body on every server is `hello\n`
(6 bytes). TLS 1.3 `TLS_AES_128_GCM_SHA256` and X25519 are
pinned across all four servers. Every run had 0 failed,
errored, timeout, or non-2xx requests.

p50 and p99 are from the median run. The "vs nginx" column
is the median req/s of that server divided by nginx's median
req/s in the same mode.

## Servers

- muro-http `book-tls` (checked books; `c/muro-hello-tls` now) and
  `hello-tls` (handwritten C; `c/muro-hello-ref-tls` now), both with 4 workers
  (`reuseport`) and an HTTP/2 concurrent stream limit of 100.
- nginx 1.30.7, `return 200 "hello\n"`,
  `http2_max_concurrent_streams 128`, `access_log off`.
- h2o 2.3.0-DEV, a static 6-byte file (`file.file`) with
  etag and compression off,
  `http2-max-concurrent-requests-per-connection: 128`,
  `access-log: /dev/null`. This h2o build has no `mruby`, so the
  response is served from a file rather than a handler.

Default response headers differ slightly:

- muro-http sends `content-type`, `content-length`, and `date`.
- nginx adds `server`.
- h2o sends `server`, `content-type`, `accept-ranges`, and
  `content-length`.

## Summary

Median req/s:

| mode | muro-http `book-tls` | muro-http `hello-tls` | nginx 1.30.7 | h2o 2.3.0-DEV | `book-tls` vs nginx |
| --- | --- | --- | --- | --- | --- |
| TLS h2 `-m 100` | 709,590 | 702,410 | 249,017 | 994,700 | 2.85× |
| TLS h2 `-m 32` | 641,856 | 633,610 | 239,662 | 795,062 | 2.68× |
| TLS h2 `-m 1` | 114,405 | 115,617 | 118,741 | 129,083 | 0.96× |
| TLS HTTP/1.1 (`--h1`) | 128,921 | 132,468 | 127,722 | 129,878 | 1.01× |

The h2o column is from the 4 December solo re-measurement
(median of five 10-second trials; see Correction). The other
columns are the original 3 December interleaved three-trial
medians.

## TLS h2 `-m 100`

| server | req/s | range | p50 | p99 | vs nginx |
| --- | --- | --- | --- | --- | --- |
| muro-http `book-tls` | 709,590 | 708,650–717,930 | 8.42 ms | 20.71 ms | 2.85× |
| muro-http `hello-tls` | 702,410 | 676,510–704,090 | 7.72 ms | 23.42 ms | 2.82× |
| nginx 1.30.7 | 249,017 | 235,392–257,563 | 23.04 ms | 59.54 ms | 1.00× |
| h2o 2.3.0-DEV (re-measured) | 994,700 | 897,030–1,001,720 | 6.23 ms | 8.14 ms | 3.99× |

## TLS h2 `-m 32`

| server | req/s | range | p50 | p99 | vs nginx |
| --- | --- | --- | --- | --- | --- |
| muro-http `book-tls` | 641,856 | 626,838–649,162 | 2.77 ms | 7.19 ms | 2.68× |
| muro-http `hello-tls` | 633,610 | 613,600–639,942 | 2.55 ms | 8.96 ms | 2.64× |
| nginx 1.30.7 | 239,662 | 222,290–242,173 | 7.73 ms | 19.75 ms | 1.00× |
| h2o 2.3.0-DEV (re-measured) | 795,062 | 786,864–826,717 | 2.16 ms | 6.71 ms | 3.32× |

## TLS h2 `-m 1`

| server | req/s | range | p50 | p99 | vs nginx |
| --- | --- | --- | --- | --- | --- |
| muro-http `book-tls` | 114,405 | 108,954–118,484 | 454 µs | 1.34 ms | 0.96× |
| muro-http `hello-tls` | 115,617 | 109,873–119,006 | 416 µs | 1.25 ms | 0.97× |
| nginx 1.30.7 | 118,741 | 116,456–119,384 | 325 µs | 1.00 ms | 1.00× |
| h2o 2.3.0-DEV (re-measured) | 129,083 | 127,773–130,902 | 246 µs | 683 µs | 1.09× |

h2o and nginx lead this single-stream case by a small margin
(`book-tls` is 0.96× nginx and 0.89× h2o). h2o is 1.09× nginx.

## TLS HTTP/1.1 (`--h1`)

| server | req/s | range | p50 | p99 | vs nginx |
| --- | --- | --- | --- | --- | --- |
| muro-http `book-tls` | 128,921 | 128,506–133,681 | 400 µs | 1.83 ms | 1.01× |
| muro-http `hello-tls` | 132,468 | 130,836–136,139 | 415 µs | 1.58 ms | 1.04× |
| nginx 1.30.7 | 127,722 | 124,264–136,097 | 413 µs | 1.56 ms | 1.00× |
| h2o 2.3.0-DEV (re-measured) | 129,878 | 123,932–133,866 | 475 µs | 757 µs | 1.02× |

`book-tls` is 1.01× nginx. `hello-tls` is 1.04×. h2o is 1.02×.

## Notes

The checked book path and handwritten C stayed within 3% of
each other across the whole matrix. The multiplexed HTTP/2
modes (`-m 32` and `-m 100`) are where muro-http pulls ahead
of nginx, and behind h2o (0.71× at `-m 100`, 0.81× at `-m 32`).
Single-stream HTTP/2 and TLS HTTP/1.1 are a much tighter band,
with nginx and h2o slightly ahead at `-m 1`. On TLS HTTP/1.1,
`hello-tls` leads; `book-tls` is slightly ahead of nginx and
slightly behind h2o.

h2o served a static file because that build has no `mruby`.
The 6-byte body is the same on every server; the default
response headers are not.

## Correction (4 December 2026)

The h2o numbers first published here were measured with h2o's
access log enabled by mistake: the config line `access-log: ~`
makes h2o write every request to a file named `~` (it is not a
YAML null). The re-measurement set `access-log: /dev/null`
rather than omitting the directive, which is also what Servers
describes. They are roughly 3.8× higher at `-m 100`, 3.2× at
`-m 32`, and 1.4× for `-m 1` and TLS HTTP/1.1.

How the corrected rows were measured: same machine, same
`h2load` flags, cipher, group, cert, and core pinning as above,
but h2o on its own (not interleaved with the other servers) and
with the median of five 10-second trials instead of three, on
4 December 2026. The muro-http and nginx rows are the original
3 December measurements and were not repeated, so ratios between
those rows and h2o compare different sittings. A same-sitting
three-way run of all three servers, on a later muro-http build,
is the 7 December section below. nginx's config had
`access_log off` and is unaffected.

## HTTP/2 throughput work (4 December 2026)

Six builds of the default (checked-book) server, each one commit
further along this change, measured in one sitting. The tables above
are the 3 December runs of the code before this change and are left
as recorded.

- `base`: `main` before this change.
- `+zero`: the per-stream and per-response field arrays are no longer
  zeroed.
- `+memo`: decoded field strings go into one buffer, and repeated
  request and response header blocks are memoized.
- `+index`: streams are found by id through an index, and per-slot
  buffers are kept.
- `+date`: the `date` response header is indexed in the HPACK table.
- `+tls`: TLS records are read ahead, and the HTTP/2 read loop stops
  when nothing is buffered.

Method: the same machine, `h2load` flags (`-c 64 -t 4 -D 10`), cipher,
group, certificate, and core pinning as in Method above, `-m 100`,
`-m 1`, and `--h1`. The six builds were interleaved (rotated order) in
one run, and each cell is the median of five 10-second trials. A trial
is discarded and rerun if processes outside the benchmark used more than
0.1 core during it (kernel threads are not counted, since they carry
the loopback traffic itself). Every trial had 0 failed, errored,
timeout, or non-2xx requests.

Median req/s (range of the five trials in brackets):

| build | `-m 100` | `-m 1` | `--h1` |
| --- | --- | --- | --- |
| `base` | 770,310 (712,530–791,560) | 120,200 (115,198–122,631) | 140,990 (135,136–150,777) |
| `+zero` | 795,100 (748,380–866,570) | 119,157 (113,386–125,005) | 144,611 (138,362–152,004) |
| `+memo` | 1,262,260 (1,212,750–1,342,930) | 129,385 (124,294–133,366) | 143,704 (139,448–152,350) |
| `+index` | 1,473,630 (1,458,440–1,636,380) | 129,242 (123,486–130,511) | 136,164 (134,936–146,655) |
| `+date` | 1,604,660 (1,430,300–1,690,580) | 134,734 (127,908–140,294) | 139,802 (130,303–149,309) |
| `+tls` | 1,594,030 (1,402,720–1,720,800) | 124,905 (120,702–134,415) | 144,404 (142,690–160,214) |

`+tls` is 2.07× `base` at `-m 100`. The `-m 1` and `--h1` cells move by
less than the trial-to-trial range (about ±8%), so those columns do not
separate adjacent builds. A second interleaved run of only `+date` and
`+tls` at `-m 1` gave 139,117 and 136,541 req/s (ranges 136,225–140,518
and 135,576–138,750), so the two are equal within noise there. The
tail latency at `-m 100` fell from 20.07 ms (`base`) to 4.36 ms (`+tls`)
at p99 and from 7.67 ms to 1.99 ms at p50.

User-space CPU per request (`perf stat` on the four server processes,
`cycles:u`, over 5 seconds of a 14-second run; one measurement per
cell):

| build | `-m 100` cycles | `-m 100` instructions | `-m 1` cycles | `-m 1` instructions |
| --- | --- | --- | --- | --- |
| `base` | 17,519 | 24,643 | 64,435 | 32,490 |
| `+zero` | 15,246 | 23,193 | 62,275 | 32,015 |
| `+memo` | 8,657 | 10,287 | 47,869 | 23,371 |
| `+index` | 5,417 | 5,970 | 49,816 | 24,751 |
| `+date` | 5,415 | 6,061 | 51,112 | 24,963 |
| `+tls` | 5,047 | 5,684 | 53,462 | 29,019 |

At `-m 1` the cost is dominated by the kernel and OpenSSL, and IPC is
about 0.5, so user-space cycles there mostly measure how long the core
waits on the socket. `+tls` cut the server's `read(2)` calls from 3.0 to
1.0 per request at `-m 1` (`write(2)` stays at 1.0).

Against the other servers (median req/s). The viltrum and nginx cells
are from a separate sitting on the same day with the same harness and
settings; the h2o cells are the re-measurement in Correction below:

| mode | `+tls` | viltrum | h2o 2.3.0-DEV | nginx 1.30.7 |
| --- | --- | --- | --- | --- |
| TLS h2 `-m 100` | 1,594,030 | 2,078,110 | 994,700 | 274,229 |
| TLS h2 `-m 1` | 124,905 | 142,909 | 129,083 | 131,491 |
| TLS HTTP/1.1 (`--h1`) | 144,404 | 165,235 | 129,878 | 143,817 |

Because those cells come from different sittings than the `+tls`
cells, these ratios carry that caveat. At `-m 100` the checked
server is now 0.77× viltrum and 1.60× h2o. viltrum uses about 2,000
user-space cycles per request at `-m 100`, against about 5,000 here.
The fair same-sitting `-m 100` result for muro-http against h2o is
1.22× (see the 7 December section below).
What is left in the profile at `-m 100` is spread over the request
dispatch, per-stream bookkeeping, and buffer growth, and is mostly
cache misses (IPC about 1.1) rather than one hot function.

What the checked code still does per request: the HPACK decode and the
`h2sem` field and block checks run on every block that is not a repeat
of the previous one on the same table state. A repeat reuses the earlier
verdict only when the decoder table generation is unchanged (a table
insert, an eviction, or a `SETTINGS_HEADER_TABLE_SIZE` change bumps it),
and a block that fails is never stored. The tests in `c/test_h2_host.c`
check each of those cases.

## Pipelined HTTP/1.1 writes (4 December 2026)

Plain TCP, keep-alive `GET /`. The hello server answers every GET with `200`, `Content-Type: text/plain`, and the body `hello\n` (6 bytes). These numbers are only this server before and after the write batching. They are not a comparison with any other server.

The machine is a 4-core/8-thread x86-64 laptop running Linux. The CPU governor was `schedutil` and was left as it was. The server is pinned to logical CPUs 0-3 and the load generator to 4-7. Those sets are hyperthread siblings of the same four cores, so the load generator and the server share the CPU. Build is the repo default `OPT=-O2`. `ulimit -n` was 8192. Both binaries are `c/muro-hello` with 4 workers (`reuseport`) and epoll. The before binary is `origin/main` at `fa84001`, built in a second worktree. The after binary is the tip of the pull request. The load generator is `bench/loadgen` from this branch for both, because the earlier load generator has no `--pipeline`. Every server start gets a discarded `--duration 2` warmup, then one `--duration 5` run. Before and after alternate, and the order flips each repetition. Each cell is the median of five runs. The laptop throttles under sustained load, so there was a 100 s pause between repetitions. Errors were 0 on every run.

```
taskset -c 0-3 ./c/muro-hello --bind 127.0.0.1 --port 18180 --max-connections 1024 --idle-ms 60000 --workers 4 --wait epoll
taskset -c 4-7 ./bench/loadgen --host 127.0.0.1 --port 18180 --concurrency N --duration 5 --mode keepalive --pipeline D
```

`N` is 512 or 64. `D` is 16 or 1. `--pipeline 1` is the single-request keep-alive path.

Median req/s (range of the five runs in brackets), `after / before` from the medians, and the range of the five paired ratios (each repetition's after over its before):

| connections | depth | before `fa84001` | after | after / before | paired range |
| --- | --- | --- | --- | --- | --- |
| 512 | 16 | 320,439 (273,158–320,888) | 936,812 (901,093–1,050,193) | 2.92× | 2.81–3.83× |
| 64 | 16 | 226,747 (207,488–239,802) | 757,314 (706,825–810,923) | 3.34× | 3.12–3.65× |
| 512 | 1 | 200,228 (181,079–204,339) | 190,806 (185,759–210,743) | 0.95× | 0.93–1.05× |
| 64 | 1 | 210,583 (188,050–255,150) | 202,847 (199,468–214,851) | 0.96× | 0.80–1.08× |

p50 / p99 of the median run, microseconds. For depth 16 this is the time for the whole burst, recorded once per response:

| connections | depth | before p50 | before p99 | after p50 | after p99 |
| --- | --- | --- | --- | --- | --- |
| 512 | 16 | 25,325 | 29,834 | 8,091 | 35,046 |
| 64 | 16 | 3,707 | 17,911 | 1,215 | 5,686 |
| 512 | 1 | 1,877 | 12,174 | 1,705 | 15,599 |
| 64 | 1 | 297 | 670 | 285 | 997 |

Depth 16 is one `write(2)` per batch of responses that were already in the receive buffer. At depth 1 the medians are 0.95 and 0.96 of the before binary, with paired ratios from 0.80 to 1.08 (the high before values in the 64-connection depth-1 cell, up to 255,150, are single runs on a freshly cooled machine). Earlier sittings of the same cells on this laptop, taken while it was throttled, gave 1.00 and 1.01. The one-request path does not enter the copy; its only added work is computing the `more` hint when a response is parked. TLS was not measured (`bench/loadgen` speaks plain TCP).

## Static files over TLS HTTP/2 (5 December 2026)

`c/muro-static-tls`, 4 workers, TLS 1.3, on the same laptop as the tables above. The server is pinned to logical CPUs 0-3 and h2load (`nghttp2/1.71.0`) to 4-7. The client is

```
h2load -i uris.txt -H 'Accept-Encoding: br;q=1, gzip;q=0.8' -c N -m 32 -t 4 -D 10
```

with `N` of 512 or 64. One HTTP/1.1 run uses `--h1 -c 64 -m 1 -D 10`. The URI list is 20 files under `/static/`, from 3 KB to 300 KB, most with a `.br` and a `.gz` sibling. The server is `--workers 4 --max-connections 1024 --idle-ms 30000`. The before binary is `origin/main` at `158c01f`. The after binary is this branch. Each shape is three runs on one server process tree, and the cell is the median. p99 is the log column of microseconds until the end of the response, at index `round(0.99 * (n - 1))`. The load average at the first run was 0.94 before and 1.73 after, and it climbed during the runs because of the bench. Every official run had 0 failed, 0 errored, and 0 timeout, and every logged status was 200.

| shape | before req/s | after req/s | before p99 ms | after p99 ms | after / before |
| --- | --- | --- | --- | --- | --- |
| 512 conn, 32 streams | 50,844.80 | 71,852.80 | 375.255 | 283.659 | 1.41× |
| 64 conn, 32 streams | 47,903.30 | 66,280.40 | 125.191 | 71.320 | 1.38× |
| HTTP/1.1, 64 conn, 1 stream | 37,516.00 | 46,407.00 | 4.147 | 3.837 | 1.24× |

The three runs, in order. Peak RSS is `VmRSS` of the server process plus its workers. The process tree stays up across the runs, so a later peak includes earlier allocations.

| run | before req/s | before p99 ms | before RSS kB | after req/s | after p99 ms | after RSS kB |
| --- | --- | --- | --- | --- | --- | --- |
| 512 r1 | 49,811.20 | 406.248 | 574,460 | 47,157.60 | 2,483.357 | 419,252 |
| 512 r2 | 51,873.50 | 375.255 | 662,736 | 71,852.80 | 268.243 | 451,892 |
| 512 r3 | 50,844.80 | 367.890 | 780,420 | 72,249.60 | 283.659 | 574,500 |
| 64 r1 | 47,903.30 | 125.191 | 730,032 | 70,746.70 | 64.503 | 577,772 |
| 64 r2 | 42,388.70 | 130.812 | 721,748 | 63,746.80 | 85.607 | 580,256 |
| 64 r3 | 50,937.60 | 84.988 | 723,268 | 66,280.40 | 71.320 | 585,524 |
| h1 | 37,516.00 | 4.147 | 717,784 | 46,407.00 | 3.837 | 585,960 |

The first 512-connection run fills the worker caches while the requests are in flight, and its p99 is 2,483 ms. The next two runs on that same server are the warm cache. A separate 3 second count of read syscalls (`/proc/<pid>/io` `syscr`, after a 2 second warmup, 64 connections) was 793,206 before and 213,207 after. The server does not advertise a larger frame size or receive window. The peer max frame in these runs is 16 KiB.

## Three-way TLS 1.3 HTTP/2, rotated order (7 December 2026)

muro-http, h2o, and nginx on one machine in one sitting, with the
server order rotated each round. The muro-http build is `main` at
`9413c4ba`, after the static-file and HTTP/2 throughput work above.

### Method

Linux x86_64, Intel Core i7-7820HQ, 4 cores / 8 hardware threads,
governor `powersave`. OpenSSL 3.6.4. Servers: `c/muro-hello-tls`
(`-O2`, `--workers 4`), h2o 2.3.0-DEV (`num-threads: 4`, CMake
Release), and nginx 1.30.7 (`worker_processes 4`, `-O2`). Every
server answers `GET /` with the same 6-byte `hello\n` over
TLS 1.3 and HTTP/2 on loopback.

Server settings:

- muro-http: 4 workers (`reuseport`) and
  `--h2-max-streams 128`.
- h2o: a static 6-byte file (`file.file`) with etag and
  compression off, and
  `http2-max-concurrent-requests-per-connection: 128`. The
  config had no `access-log` directive, so h2o kept no access
  log.
- nginx: `return 200 "hello\n"`,
  `http2_max_concurrent_streams 128`, and `access_log off`.

The TLS cipher `TLS_AES_128_GCM_SHA256` and the group X25519 are
pinned by `h2load` (`--tls13-ciphers` and `--groups`), and all
three servers use the same certificate as in Method above. The
load is `h2load` (`nghttp2/1.71.0`) with `-c 64 -t 4 -D 10` and
`-m 100`, `-m 10`, or `-m 1`. Each run has a discarded
3-second warmup. Each server runs 5 rounds per stream count,
the order of the three servers rotates each round, and a cell
is the median of the 5 runs. Every run had 0 failed, errored,
timeout, or non-2xx requests.

Two core layouts were measured back to back:

- Disjoint physical cores: server on logical CPUs 0, 1, 4, 5 and
  load on 2, 3, 6, 7, so the server and the load generator do not
  share a core.
- Shared hyperthreads: server on 0-3 and load on 4-7, the siblings
  of the same four cores.

### Disjoint physical cores

Median req/s:

| streams | muro-http | h2o | nginx | muro-http / h2o | muro-http / nginx |
|---|---:|---:|---:|---:|---:|
| `-m 100` | 1,390,860 | 1,142,920 | 248,546 | 1.22× | 5.60× |
| `-m 10` | 761,657 | 723,909 | 223,429 | 1.05× | 3.41× |
| `-m 1` | 138,580 | 136,938 | 130,520 | 1.01× | 1.06× |

At `-m 100` the per-round muro-http / h2o ratio ranged from 1.17
to 1.25. p50 / p99 of the median run at `-m 100`: muro-http
2.26 / 5.92 ms, h2o 3.78 / 13.16 ms, nginx 25.47 / 32.17 ms.

### Shared hyperthreads

Median req/s:

| streams | muro-http | h2o | nginx | muro-http / h2o | muro-http / nginx |
|---|---:|---:|---:|---:|---:|
| `-m 100` | 1,395,440 | 1,155,490 | 284,880 | 1.21× | 4.90× |
| `-m 10` | 718,145 | 652,362 | 232,466 | 1.10× | 3.09× |
| `-m 1` | 132,829 | 130,809 | 125,011 | 1.02× | 1.06× |

At `-m 100` the per-round muro-http / h2o ratio ranged from 1.06
to 1.31, and the muro-http runs spread 23% (1,258,940 to
1,584,380), so this layout is noisier than the disjoint one.

The laptop throttles under sustained load: package temperature
was 72-94 C and the mean CPU frequency 2,887-3,694 MHz across
the sitting. Treat the ratios as this machine's result, not a
general one.
