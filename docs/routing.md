# Routing, middleware, and the request

The host registers patterns, handlers, and middleware pointers.
`priv/muro/http/router.muro` matches the method and the path.
`priv/muro/http/pipe.muro` names the next pipeline step.
`priv/muro/http/query.muro` finds a query or form pair.
`priv/muro/http/json.muro` says whether a buffer is one JSON value.
None of those books holds a function pointer or allocates.

A server that still passes its own `MuroHttpHandler` to
`muro_http_serve` is unchanged. The router is optional.

## Routes

```c
MuroHttpRouter *r = muro_http_router_new();
muro_http_route(r, MURO_HTTP_GET, 1, "/users/:id", on_user, NULL,
                0, NULL, NULL, NULL);
muro_http_router_not_found(r, 404, "Not Found",
                           "Content-Type: text/plain\r\n", "not found\n");
muro_http_serve(&cfg, muro_http_router_serve, r);
```

`imply_head` non-zero adds `HEAD` when `GET` is registered. The
match itself does not. Patterns and methods are case-sensitive.
`/foo` does not match `/foo/`. `:name` is one segment, at most four
per pattern. A final `*` is a catch-all: `/static/*` matches
`/static`, `/static/`, and `/static/a`, and does not match
`/staticX`. The capture's name is `"*"`. The bytes are a span into
the request path. They are not copied. `/static` captures the empty
suffix, `/static/` captures `/`, and `/static/a` captures `/a`.
A catch-all registered as `/*` matches every path that starts with
`/`, including `/` itself. The capture is the whole path and
includes the leading slash: `/` captures `/` (one byte), `/a`
captures `/a`, and `//` captures `//`.

The match does not percent-decode. `%2F` is the three bytes `%`,
`2`, and `F`, not a slash, so `/a%2Fb` matches a static pattern of
those bytes and does not match `/a/b` or `/a/:id`. Empty segments
are not collapsed. The path `//` does not match `/` or `/:id`. A
static pattern `//` matches that path exactly, and a static
`/a//b` matches that path exactly and not `/a/b`. A pattern that
does not start with `/`, a star that is not last, or a `:` / `*`
pattern with an empty segment is rejected at registration.

The first route whose path and method match runs. When the path
matches and the method does not, the status is 405. `deny_status`
0 builds `Allow` as the OR of the method masks of every route
whose path matches (`HEAD` included when it was registered). The
first path-matching route supplies a custom deny. A non-zero
`deny_status` sends the header block and body the caller passed,
and does not add `Allow`. No path match is 404, from
`muro_http_router_not_found` or the default `404 Not Found`.

`MURO_HTTP_ANY_METHOD` matches every method, including one the book
does not name. It does not by itself add an Allow token.
`muro_http_param` reads a capture by name. It is valid only until
the handler returns, and only on a request the router served. The
caller's request object is not written back.

The hot path compares a whole static pattern, or one parameter
segment, or one catch-all prefix. A pattern with more than one
parameter, or a parameter that is not last, is one row of the
book's scan table. That table is built once, in caller-owned
memory. There is no per-request heap allocation.

## Middleware

```c
muro_http_use(r, require_user, NULL, add_header, NULL);
muro_http_route_use(r, "/users/:id", note_user, NULL, NULL, NULL);
```

`muro_http_use` wraps the whole router. `muro_http_route_use`
wraps routes already registered with that exact pattern. A later
registration of the same pattern does not inherit it. Before hooks
run in registration order. After hooks run in reverse. A before
that returns 1 skips later befores and the handler. Afters of
hooks that already ran still run. A negative return skips every
later hook, including afters, and fails the request. App middleware
sees a match only after routing. A 404 or 405 does not run the
matched route's middleware. Both callbacks NULL is rejected, so an
empty list does not enter the pipeline book: the route handler is
called directly.

## Request

Headers are `muro_http_header_count`, `muro_http_header_at`, and
`muro_http_header_find`. The body is `req->body` when it is
buffered, and `muro_http_body_read` when it is streamed.
`muro_http_body_copy` collects either into caller storage of a
fixed capacity. `muro_http_body_take` collects either into a heap
buffer the caller frees with `free`, and never writes past the
caller's cap (a longer body returns -2). `muro_http_body_discard`
reads a streamed body and drops the bytes. A buffered body stays
in `req->body` and is not read again through `body_in`. All three
return -1 when `body.n > 0` and `body.p` is NULL. When one of them
fails on a streamed body (-1, or -2 for `body_copy` and
`body_take`), bytes of that body have already been read, so the
accessor cannot be retried from the start. Fail the request or
close the connection.

`muro_http_query_get` returns the first pair whose key matches
after `+` and `%HH` decoding. A later pair with the same key sets
the duplicate flag and does not replace the value. `+` is a space.
A bad `%` fails only that value. When the value has no `+` and no
`%`, the span points into the request and the caller buffer may be
NULL. Otherwise the decoded bytes are written there.

`muro_http_form_get` uses the same rules on an
`application/x-www-form-urlencoded` body. The media type matches
any ASCII case, then optional whitespace, or whitespace, a
semicolon, and anything after that semicolon. A longer token does
not match. A streamed body with an empty buffered body returns -3:
copy it first. `muro_http_json_ok` is well-formedness of one JSON
value (depth 32, no raw controls, no lone surrogates). It does not
build a tree. Bytes at or above 0x80 are not checked as UTF-8.
32 nested arrays are accepted and 33 are rejected.

The query accessor scans the query slice. That slice is part of
the request target, inside the header block, so a query is at
most `headerLimit` (16384, `priv/muro/http/limits.muro`). The form
accessor scans the buffered body only. A body above `bodyLimit`
(16384) is streamed, the accessor returns -3, and the caller
copies it first. The host does not read a body past `max_body`
(default 8388608). `muro_http_body_take` and `muro_http_body_copy`
stop at the caller's cap. They do not raise `max_body`, and they
do not decide framing. `muro_http_json_ok` scans the slice it is
given and does not apply a length cap of its own. A request body
the host delivers is still capped by `max_body`. Each of these
accessors walks its whole slice on every call, so N lookups cost
N scans.

## OPTIONS *

`OPTIONS *` is not a route. The router book answers 204 with

```
Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH
```

and the host sends that before the application handler, on
HTTP/1.1 and on HTTP/2. The connection stays open. Set
`MuroHttpConfig.options_star` to answer it yourself. `GET *` and
every other method with target `*` stay malformed in the request
book.

The challenge classifier `priv/muro/challenge/route.muro` is a
fixed table for that app. It is not this router.
