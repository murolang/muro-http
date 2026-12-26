# HTTP client

The client uses the same checked books as the server. Response
framing, HTTP/2 framing, HPACK, header limits, and stream state are
not reimplemented in the host. New books decide the client-only
policy: what bytes a request may contain, how a redirect is followed,
which proxy is used, which certificate name is acceptable, and
whether an HTTP/2 stream is safe to retry.

`c/client.c` is the C host. It performs I/O and calls OpenSSL.
`MuroHttp.Client` is the BEAM host. It performs sockets and `:ssl`.
Neither host invents those rules.

## Books

| Book | Prefix | Role |
| --- | --- | --- |
| `priv/muro/http/response.muro` | `resp_` | HTTP/1.1 response head, body mode, chunked decoder |
| `priv/muro/http/creq.muro` | `creq_` | Request line, target form, header names and values, `Content-Length` width |
| `priv/muro/http/url.muro` | `url_` | Absolute `http` and `https` URLs, relative resolution class |
| `priv/muro/http/redir.muro` | `redir_` | Redirect limit, scheme downgrade, method rewrite, sensitive headers |
| `priv/muro/http/altsvc.muro` | `alts_` | Bounded `Alt-Svc` |
| `priv/muro/http/proxy.muro` | `npx_` | `NO_PROXY` and proxy route |
| `priv/muro/http/tlsauth.muro` | `tlsn_` | Which name or IP the certificate must match, and whether a request may be sent |
| `priv/muro/http2/h2.muro` | `h2_` | Frames, connection phase, stream state. The host passes `roleClient` |
| `priv/muro/http2/hpack.muro` | `hpack_` | HPACK encode and decode |
| `priv/muro/http2/h2sem.muro` | `h2sem_` | Response field rules (`mResponse`) and header-list checks |
| `priv/muro/http2/h2client.muro` | `h2cl_` | Client preface, SETTINGS, odd stream ids, RFC 9113 section 8.7 disposition |

`mix muro.gen` emits C, Elixir, and ExUnit for each new book.
Closed equations in the books are the ExUnit tests.

## HTTP/1.1

`creq.muro` accepts a method of 1 to 64 tchars, an origin-form target
that starts with `/`, an asterisk-form target only as `*`, an
absolute-form target only for lowercase `http://` or `https://` with
no userinfo, and an authority-form target that contains a colon and
no slash. Header names are tokens. Values are SP, HTAB, VCHAR, and
obs-text. A caller-supplied `Host`, `Content-Length`,
`Transfer-Encoding`, or `Connection` is rejected, so the host cannot
emit a second copy of a framing header. A body is framed with
`Content-Length`. The digits come from `clWidth` and `clDigit`.

The host does not send `Connection`. A caller-supplied `Connection`
header is rejected by `creq.muro`, so keep-alive is a host decision.
HTTP/1.1 persistence is the default. `response.muro` selects the
body: `Content-Length`, chunked, close-delimited, or no body for
HEAD, 1xx, 204, and 304. It also decides whether the socket may be
reused (`headKeep`). A response fully framed by `Content-Length` or
chunked encoding is returned to the idle pool when that decision is
keep. A close-delimited body, `Connection: close`, status 101, a 2xx
to CONNECT, a protocol error, or a truncated or failed read is not
reused. The host closes that socket.

The pool key is the origin scheme, host, and port, plus the proxy
authority when the request uses a proxy, and the CA file and CA
directory. An `http` socket and an `https` socket do not share a
slot. A different trust store does not share a socket either, so
that request still runs its own handshake. In the C host a missing
CA and an empty string are different keys, because the handshake
loads the default verify paths only when both pointers are missing.
The host keeps at most 8 idle
connections and drops the oldest when the pool is full. Before reuse
it checks that the peer has not already closed the idle socket or
sent unexpected bytes. A stale socket is discarded. The request opens
a new connection, so one stale idle socket does not fail the request
when that connection succeeds. A redirect to a different origin uses
that origin's socket. Cleartext `http2_prior` does not take or return
a pooled HTTP/1.1 socket. HTTP/2 connections are not pooled.
`muro_client_pool_flush` drops idle sockets. A request in progress
is not affected.

Informational 1xx responses other than 101 are discarded and the
next head is read. Line and header caps are the response book
defaults (8192 and 16384). The host stops a body at 8 MiB. A socket
error while reading a close-delimited body is a failure. End of
file is the end of that body.

## HTTP/2

The host writes `clientPreface` and `settingsFrame` from
`h2client.muro` before any request byte. Those bytes are not request
bytes for the retry disposition. The first stream id is 1.
`clientSidOk` requires an odd id in `1 .. 2^31-1`. Stream state uses
`h2_faultSid` and `h2_nextSid` with `roleClient`. Frames are admitted
with `h2_checkFramePhase` in the client role.

Request header blocks are static-table indexes when the value
matches, otherwise a literal without indexing. The dynamic table is
not updated by the encoder. Response blocks go through
`muro_hpack_decode_response`, which calls `hpack_parseField`, the
`h2` header-block and header-list caps (65536), and `h2sem_fieldStep`
in `mResponse`. Huffman decoding uses `hpack_huffOctet` into a caller
buffer. `hpack_huffDecode` allocates and is not used.

Flow control and `content-length` go through `h2sem`. The host sends
a connection `WINDOW_UPDATE` and, after the request `HEADERS`, a
stream `WINDOW_UPDATE`, each raising the receive window from 65535
to the 8 MiB body budget. It waits for the peer's `WINDOW_UPDATE`
when the send window is exhausted. A window above 2^31-1 is a
flow-control error. `RST_STREAM` before the body is finished, or
`END_STREAM` with a `DATA` count other than `content-length`, is an
error. HEAD, 204, and 304 have no payload, so a declared
`content-length` is not checked against `DATA`. A `Location` value
longer than the URL buffer is not followed.

## Retry disposition (RFC 9113 section 8.7)

`h2client.muro` returns three dispositions:

| Disposition | When | Retry |
| --- | --- | --- |
| `dispUnprocessed` | No request byte of this stream was written, or `REFUSED_STREAM`, or `GOAWAY` whose `last_stream_id` is strictly below this stream id, and no terminal response was received after a send | `retryAny` |
| `dispIndeterminate` | Request bytes were written and the stream was reset or the connection dropped without that guarantee | `retryIdempotent` |
| `dispProcessed` | A terminal response arrived after request bytes were written | `retryNever` |

`zeroProcessing` is the section 8.7 guarantee. The checked equation
`unprocessed-only-when-safe` states that `dispUnprocessed` is returned
exactly when `zeroProcessing` is true. A terminal response after a
send is not unprocessed, even if `REFUSED_STREAM` or a lower
`GOAWAY` is also present. `retryAllows` applies the caller idempotent
flag: `retryAny` ignores it, `retryIdempotent` requires it, and
`retryNever` refuses it.

`muro_client_exchange` stores the tags on `MuroClientResponse`.
`muro_client_retry_allowed` calls `retryAllows`. Callers do not
reconstruct the decision from a raw transport error. The HTTP/1.1
host uses the same function: no bytes written is unprocessed, a
terminal response is processed, and a drop after a send with no
`GOAWAY` proof is indeterminate.

## Redirects

`redir.muro` follows 301, 302, 303, 307, and 308. The default limit
is 10. `hops >= max` stops with `whyLimit`. The host returns
`MURO_CLIENT_ERR_REDIRECT` when that stop happens after at least one
follow. `max_redirects` 0 does not follow. A negative
`max_redirects` selects the book default.

`https` to `http` is `whyDowngrade` and is not followed. Any other
scheme is `whyBadScheme`. 301, 302, and 303 rewrite the method to
GET, except HEAD which stays HEAD, and drop the body when the new
method is GET. 307 and 308 keep the method and the body.

The rebuilt URL never contains userinfo. `Authorization`, `Cookie`,
and `Proxy-Authorization` are dropped when the origin changes.
Origin is scheme, host, and port, with default ports 80 and 443, and
a case-insensitive host. `Host`, `Content-Length`,
`Transfer-Encoding`, and `Connection` are always regenerated.
`Content-Type` is dropped when the method changes to GET.
`url.muro` classifies a relative `Location`. The host merges the
bytes. A missing `Location` returns the 3xx response and does not
follow.

## Proxy and Alt-Svc

`proxy.muro` matches `NO_PROXY`: `*`, an exact host, a leading-dot
suffix (the apex and subdomains), `*.example.com` (subdomains only),
an optional port, and CIDR for IPv4 and IPv6. Bracketed IPv6 may
carry a port. Matching is case-insensitive. An IP host matches only
an IP pattern.

No proxy, or a `NO_PROXY` hit, is a direct connection. `https` with a
proxy is `CONNECT`. `http` with a proxy is absolute-form to the
proxy. Userinfo is not copied into either target. The proxy URL must
be `http`.

`proxy.muro` is only that client forward proxy. It answers how this
process reaches an origin. `rproxy.muro` is the server reverse-proxy
policy: whether an accepted inbound request may be forwarded, which
header names to drop, and which status an upstream failure becomes.
The request-target, including an absolute-form host and the `Host`
field, is not a dial address. `npx_choose` must not be reused as an
upstream selector. That would turn the client-supplied target into
an open proxy. See [reverse-proxy.md](reverse-proxy.md).

`altsvc.muro` parses at most 2048 bytes and 8 alternatives. `clear`
is a distinct result. Over the limit is an error and the list is not
truncated. `ma` defaults to 86400. The host copies the first
alternative's protocol id and port onto the response. A bad `Alt-Svc`
does not fail the response.

## TLS

Verification is on. The host loads `ca_file` or `ca_path` when set,
otherwise the default CA paths. The minimum protocol is TLS 1.2.
ALPN offers `h2` and `http/1.1`, or only `http/1.1` when
`alpn_http11_only` is set. The negotiated value selects the protocol.
Cleartext stays HTTP/1.1 unless `http2_prior` is set, in which case
the host writes the connection preface. An empty ALPN result on TLS
is HTTP/1.1.

The host does not call `SSL_set1_host`. It reads DNS SANs, IP SANs,
and the CN, and calls `tlsn_verify`. An IP literal matches only an IP
SAN. A DNS name matches DNS SANs when any DNS SAN is present, and
matches the CN only when no DNS SAN is present. A wildcard is one
leftmost label. One trailing dot is ignored. SNI is sent only for a
DNS name, and that name has one trailing dot removed.

`tlsn_maySend` allows an `https` request only after the chain and
the name check both succeed. While it is false, the host writes no
HTTP bytes.
`MURO_CLIENT_ERR_TLS` is a chain or handshake failure.
`MURO_CLIENT_ERR_UNVERIFIED` is a chain that verified and a name that
did not. Cleartext `http` may be sent without a certificate.

## C API

`c/client.h` is the public surface.

`muro_client_config_init` sets `max_redirects` to -1 (book default)
and `timeout_ms` to 5000. `ca_file`, `ca_path`, `no_proxy`, and
`proxy` start empty. `proxy` is `http://host:port`.

`muro_client_exchange` returns 0 when an HTTP response was read,
including a 3xx that was not followed. Any other return is a
`MURO_CLIENT_ERR_*` code. `disposition` and `retry` are filled in
both cases. `muro_client_response_free` releases the copies.

`idempotent` on the request is not read by the exchange. Pass it to
`muro_client_retry_allowed` with the response `retry` tag.

## Tests

`make c-client-check` runs `c/test_client` against `c/muro-hello` and
`c/muro-hello-tls` on loopback. That is part of `make c-check` and
`make c-sanitize`. The suite covers book decisions with
`muro_http_allocs() == 0`, plain HTTP/1.1, cleartext prior-knowledge
HTTP/2, bodies larger than the initial flow-control window, a
truncated HTTP/2 body, a reset during a close-delimited body, HEAD
with no body, a private CA (IP SAN match, IP SAN mismatch, DNS name
mismatch, untrusted CA, ALPN `h2` and `http/1.1`), redirects that drop
credentials across origins, 307 method and body retention, relative
`Location`, `NO_PROXY` CIDR, and a live `REFUSED_STREAM` from
`--h2-max-streams 1`. No outside server is required.

`make fuzz-hpack-client-smoke` builds `fuzz/hpack_client_fuzz` with
libFuzzer, ASan, and UBSan, replays `fuzz/hpack_corpus`, and fuzzes
for 10 seconds. `make fuzz-smoke` includes that run.
`make fuzz-response-smoke` is the existing client response parser
fuzzer.

## Elixir host

`MuroHttp.Client` owns the socket while a request is in flight
(`active: false`). After a reusable HTTP/1.1 response the socket
moves to `MuroHttp.Client.Pool` until the next request for that
origin. The pool key is scheme, host, port, the proxy authority when
a proxy is used, and the CA file and directory. An empty CA string
is the same as a missing one on this host, because both use the
default CA store. The C host keeps those two apart.
The host keeps at most 8 idle sockets. The process calls
`MuroHttp.Creq`, `MuroHttp.Url`, `MuroHttp.Redir`,
`MuroHttp.Altsvc`, `MuroHttp.Proxy`, `MuroHttp.TlsAuth`,
`MuroHttp.H2Client`, `MuroHttp.Response`, `MuroHttp.H2`,
`MuroHttp.Hpack`, and `MuroHttp.H2sem`. Certificate bytes go through
`TlsAuth` for the name decision. The process does not map a raw
socket error onto a retry class. HTTP/2 connections are not pooled.

`config/1` matches `muro_client_config_init`: `max_redirects` `-1`
selects the book default, and `timeout_ms` `0` selects 5000.
`exchange/2` returns `{:ok, response}` when an HTTP response was
read, including a 3xx that was not followed. Any other result is
`{:error, response}`, including the 3xx returned when the redirect
limit stops the client after at least one follow. `disposition` and
`retry` are the `h2client`
tags in both cases. `retry_allowed?/2` calls `retryAllows`. The
exchange does not read the caller idempotent flag.

TLS uses `:ssl` with peer verification, TLS 1.2 or later, and ALPN
`h2` and `http/1.1` (or only `http/1.1` when `alpn_http11_only` is
set). The OTP hostname check is not used. The host reads DNS SANs,
IP SANs, and the CN, and calls `TlsAuth.verify`. `maySend` false
means the host writes no HTTP bytes. Cleartext `http2_prior` writes
the connection preface. An empty ALPN result on TLS is HTTP/1.1.

## Other hosts

A host owns the socket and the platform TLS stack. It calls these
books and does not reimplement them. `maySend` false means the host
writes no request bytes. `dispositionOf` and `retryOf` are what the
caller sees.
