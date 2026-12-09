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
the request path. They are not copied and they are not
percent-decoded. A pattern that does not start with `/`, a star
that is not last, or a `:` / `*` pattern with an empty segment is
rejected at registration.

The first route whose path and method match runs. When the path
matches and the method does not, the status is 405. The first
path-matching route supplies that response. `deny_status` 0 builds
`Allow` from the methods registered for the path (`HEAD` included
when it was registered). A non-zero `deny_status` sends the header
block and body the caller passed, and does not add `Allow`. No
path match is 404, from `muro_http_router_not_found` or the default
`404 Not Found`.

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
`muro_http_body_copy` collects either into caller storage.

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
