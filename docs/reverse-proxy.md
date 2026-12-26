# Reverse proxy

`priv/muro/http/proxy.muro` is the client forward proxy (`npx_`).
It matches `NO_PROXY` and returns direct, `CONNECT`, or absolute-form.
`priv/muro/http/rproxy.muro` is the server reverse-proxy policy
(`rpx_`, `MuroHttp.Rproxy`). It does not share that route. The
request-target host is never a dial address, and `npx_choose` is not
an upstream selector.

The book returns decisions on slices and small words the host already
holds. It does not listen, dial, or write bytes. This slice does not
change `c/host.c`, `c/host_h2.c`, `c/host_stream.c`, or `c/client.c`.
`c/generated/rproxy.c` is its own object. It is not in `HOST_COMMON`.
`c/test_rproxy` links that object and `c/shim.o` only.

## What the book decides

`upAct` forwards form 0 (origin-form) and form 1 (absolute-form
`http` or `https` that the inbound parser already accepted). Form 2
(asterisk-form, authority-form, another scheme, or anything else) is
rejected. Only `GET` and `HEAD` are forwarded, and only when the
body-present flag is false. The method match is case-sensitive.
Other methods, including `POST` and `CONNECT`, are rejected. A later
slice can widen the method set. The absolute-form authority is a
virtual-host key for a later slice. It is not where to connect.
One configured upstream is host configuration. `schemeOk` accepts
scheme word 1 (`http`) and 2 (`https`), the same numbering as
`npx_choose`.

`hopByHop` is true, ASCII case-insensitive, for the RFC 9110 section
7.6.1 set plus `Proxy-Connection`: `Connection`, `Keep-Alive`,
`Proxy-Connection`, `Transfer-Encoding`, `TE`, `Upgrade`, `Trailer`,
`Proxy-Authenticate`, and `Proxy-Authorization`. `connNames` is true
when one `Connection` field value nominates the header name as a
comma-separated token. The match is a whole token, so `enclose` does
not nominate `close`, and `Connection: close, x-foo` nominates
`x-foo` but not `x-foobar`. Several `Connection` fields are the
host's job: it calls `connNames` on each value.

`keepReq` is false for a hop-by-hop name, a `Connection`-nominated
name, `Host`, and `Content-Length`. The host regenerates those two.
Upstream `Host` is the configured authority, not the inbound `Host`.
`Content-Length` is the body length the host holds. `keepResp` uses
the same hop-by-hop and `Connection` rule, and is also false for
`Content-Length`, `Transfer-Encoding`, and `Date`, because the
response renderer writes those. `keepResp` of `Alt-Svc` stays true.
An end-to-end name such as `X-Request-Id` is kept. `redir.muro`
`keepHeader` is not this filter.

`failStatus` maps a cause word to a status:

| Cause | Word | Status |
| --- | --- | --- |
| Timeout | 6, client timeout | 504 |
| No upstream configured, or a scheme other than `http` or `https` | 10 | 503 |
| Connect, TLS, unverified name, protocol, redirect limit, proxy, closed | 2, 3, 4, 5, 7, 8, 9 | 502 |
| The client request book rejected the bytes | 1 | 500 |

Words 1 through 9 are the client error codes. Word 10 is not a
client error. Any other word is 502. A received HTTP status,
including a 3xx when redirects are not followed, is that status.
It is not a `failStatus` input. The host forwards it and does not
call this function.

## Left out of this slice

Sockets, a listening mode, request and response bodies, chunked
forwarding, trailers, `Via`, `Forwarded`, `X-Forwarded-*`, `CONNECT`
as a tunnel, WebSocket, more than one upstream, HTTP/2 as an
upstream, redirects, gzip policy, and stripping `Alt-Svc`.
