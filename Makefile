# Host objects and the emitted books. -include supplies muro__ALLOC.
CC ?= cc
OPT ?= -O2
# Link-time optimization lets the compiler inline the emitted Muro
# books across translation units on -O3 release builds while keeping
# default -O2 dev and test builds fast to link. LTO=0 disables it;
# LTO=1 forces it. Auto-LTO stays off when CFLAGS is overridden so
# custom compile flags (such as sanitizer targets) never mismatch
# bitcode compile and link flags.
ifndef LTO
  ifneq ($(filter -O3,$(OPT)),)
    ifeq ($(origin CFLAGS),undefined)
      LTO := 1
    else
      LTO := 0
    endif
  else
    LTO := 0
  endif
endif
ifeq ($(LTO),1)
  ifndef LTO_FLAGS
    LTO_FLAGS := $(shell t=$$(mktemp "$${TMPDIR:-/tmp}/muro-lto.XXXXXX") || exit 0; \
      for f in -flto=auto -flto; do \
        if printf 'int main(void){return 0;}\n' | $(CC) $(OPT) $$f $(LDFLAGS) -x c - -o "$$t" >/dev/null 2>&1; then \
          printf '%s' "$$f"; break; \
        fi; \
      done; rm -f "$$t")
  endif
else
  LTO_FLAGS :=
endif
DEPFLAGS = -MMD -MP
CFLAGS ?= -Wall -Wextra -Werror -std=c11 $(OPT) -D_GNU_SOURCE -I c -I c/generated -include c/shim.h
# Appended in every compile and link recipe so command-line CFLAGS=
# or LDFLAGS= overrides still write .d files and keep LTO flags
# symmetric across compile and link.
ALL_CFLAGS = $(CFLAGS) $(LTO_FLAGS) $(DEPFLAGS)
LDFLAGS ?=
ALL_LDFLAGS = $(if $(LTO_FLAGS),$(OPT) $(LTO_FLAGS)) $(LDFLAGS)
CHALLENGE_INC = -I examples/challenge

.PHONY: all c-check c-response-check c-client-check c-ws-check c-ws-sanitize c-ws-autobahn c-ws-autobahn-main c-sanitize c-conformance c-conformance-ref c-security-audit c-sanitize-security-audit clean fuzz fuzz-ref fuzz-response fuzz-hpack-client fuzz-hpack-client-smoke fuzz-smoke fuzz-response-smoke fuzz-smoke-ref books-check c-tls c-tls-check c-conformance-tls c-sanitize-tls c-h2-check c-hpack-check c-h2sem-check c-h2spec c-gzip-zlib c-gzip-libdeflate c-grpc-check

# c/host_tls.c and libssl are linked only by the -tls targets.
# Plain binaries link libcrypto: c/host_ws.c computes
# Sec-WebSocket-Accept. c-check builds the -tls servers so the
# HTTP/2 ALPN tests run. pkg-config is the
# usual discovery. A Homebrew prefix fills in when pkg-config has
# nothing, which is the macOS layout. Override either variable when
# both are wrong, e.g. OPENSSL_LIBS="-lssl -lcrypto".
ifndef OPENSSL_CFLAGS
  OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
endif
ifndef OPENSSL_LIBS
  OPENSSL_LIBS := $(shell pkg-config --libs openssl 2>/dev/null)
endif
ifeq ($(OPENSSL_CFLAGS)$(OPENSSL_LIBS),)
  BREW_OPENSSL := $(shell brew --prefix openssl@3 2>/dev/null || brew --prefix openssl 2>/dev/null)
endif
ifeq ($(OPENSSL_CFLAGS),)
  ifneq ($(BREW_OPENSSL),)
    OPENSSL_CFLAGS := -I$(BREW_OPENSSL)/include
  endif
endif
ifeq ($(OPENSSL_LIBS),)
  ifneq ($(BREW_OPENSSL),)
    OPENSSL_LIBS := -L$(BREW_OPENSSL)/lib -lssl -lcrypto
  else
    OPENSSL_LIBS := -lssl -lcrypto
  endif
endif

# zlib is linked into every binary that links the host, including
# the plain servers. pkg-config is the usual discovery. Override
# ZLIB_CFLAGS or ZLIB_LIBS when that result is wrong, for example
# ZLIB_LIBS="-lz".
ifndef ZLIB_CFLAGS
  ZLIB_CFLAGS := $(shell pkg-config --cflags zlib 2>/dev/null)
endif
ifndef ZLIB_LIBS
  ZLIB_LIBS := $(shell pkg-config --libs zlib 2>/dev/null)
endif
ifeq ($(ZLIB_LIBS),)
  ZLIB_LIBS := -lz
endif

# libdeflate is optional. pkg-config --exists libdeflate turns it on.
# LIBDEFLATE=0 forces the zlib gzip path even when the library is
# installed. LIBDEFLATE_CFLAGS and LIBDEFLATE_LIBS override pkg-config
# the same way ZLIB_CFLAGS and ZLIB_LIBS do. Compile host_gzip.c with
# LIBDEFLATE_CFLAGS_USE, which is empty on the zlib path.
ifndef LIBDEFLATE
  LIBDEFLATE := $(shell pkg-config --exists libdeflate >/dev/null 2>&1 && echo 1 || echo 0)
endif
ifeq ($(LIBDEFLATE),0)
  override LIBDEFLATE_CFLAGS :=
  override LIBDEFLATE_LIBS :=
  LIBDEFLATE_CFLAGS_USE :=
else
  ifeq ($(origin LIBDEFLATE_CFLAGS),undefined)
    LIBDEFLATE_CFLAGS := $(shell pkg-config --cflags libdeflate 2>/dev/null)
  endif
  ifeq ($(origin LIBDEFLATE_LIBS),undefined)
    LIBDEFLATE_LIBS := $(shell pkg-config --libs libdeflate 2>/dev/null)
  endif
  ifeq ($(strip $(LIBDEFLATE_LIBS)),)
    LIBDEFLATE_LIBS := -ldeflate
  endif
  LIBDEFLATE_CFLAGS_USE := $(LIBDEFLATE_CFLAGS) -DMURO_HTTP_LIBDEFLATE
endif

bench/loadgen: bench/loadgen.c
	$(CC) -Wall -Wextra -Werror -std=c11 -O2 $(DEPFLAGS) -o $@ bench/loadgen.c -pthread

SAN_CFLAGS = -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE -I c -I c/generated -include c/shim.h -g -fno-omit-frame-pointer -fsanitize=address,undefined
SAN_LDFLAGS = -fsanitize=address,undefined

all: c/muro-httpd c/muro-hello c/muro-stream c/muro-json c/muro-static c/muro-static-tls c/muro-grpc c/muro-grpc-tls c/test_classify c/test_conn c/test_sess c/test_render c/test_e2e c/test_body c/test_jwt c/test_json c/test_store c/test_poll c/test_timer c/test_route c/test_tags c/test_hello c/test_serve c/test_workers c/test_http11 c/test_step c/test_scan_cache c/test_step_slice c/test_h2 c/test_h2c_decide c/test_h2c c/test_hpack c/test_h2sem c/test_static c/test_static_cache c/test_pull_end c/test_pull_end_ref c/test_router

c/%.o: c/%.c
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

c/test_jwt.o c/test_body.o c/tag_pin.o c/test_store.o c/test_json.o c/test_e2e.o: c/%.o: c/%.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ $<

# The book defines scan and crlfEnd. Rename those definitions so every
# call, including the ones in this file, goes through c/scan_cache.c.
# The generated text stays as muro wrote it.
c/conn.patched.c: c/generated/conn.c
	sed -e 's/^HSt scan(/HSt scan_uncached(/' \
	    -e 's/^uint64_t crlfEnd(/uint64_t crlfEnd_uncached(/' \
	    -e 's/^Conn step(/Conn step_uncached(/' \
	    -e 's/^Classified \*classify(/Classified *classify_uncached(/' \
	    -e 's/^uint64_t methodCode(/uint64_t methodCode_uncached(/' \
	    -e 's/^uint64_t teCode(/uint64_t teCode_uncached(/' \
	    -e 's/^uint64_t framedEnd(/uint64_t framedEnd_uncached(/' \
	    -e 's/^uint64_t streamTake(/uint64_t streamTake_uncached(/' \
	    -e 's/^muro__slice bodyView(/muro__slice bodyView_uncached(/' $< > $@
	grep -q '^HSt scan_uncached(muro__slice s)' $@
	grep -q '^uint64_t crlfEnd_uncached(muro__slice s)' $@
	grep -q '^Conn step_uncached(Conn st, Ev ev_2)' $@
	grep -q '^Classified \*classify_uncached(muro__slice s)' $@
	grep -q '^uint64_t methodCode_uncached(muro__slice s)' $@
	grep -q '^uint64_t teCode_uncached(muro__slice s)' $@
	grep -q '^uint64_t framedEnd_uncached(muro__slice s)' $@
	grep -q '^uint64_t streamTake_uncached(muro__slice s)' $@
	grep -q '^muro__slice bodyView_uncached(muro__slice s)' $@

c/conn.o: c/conn.patched.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/conn.patched.c

c/session.o: c/generated/session.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/session.c

c/admit.o: c/generated/admit.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/admit.c

c/h2.o: c/generated/h2.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/h2.c

c/hpack.o: c/generated/hpack.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/hpack.c

c/h2sem.o: c/generated/h2sem.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/h2sem.c

c/request.o: c/generated/request.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/request.c

c/response.o: c/generated/response.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/response.c

c/creq.o: c/generated/creq.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/creq.c

c/url.o: c/generated/url.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/url.c

c/redir.o: c/generated/redir.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/redir.c

c/altsvc.o: c/generated/altsvc.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/altsvc.c

# proxy.muro emits c/generated/proxy.c. There is no handwritten c/proxy.c.
c/proxy.o: c/generated/proxy.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/proxy.c

# rproxy.muro emits c/generated/rproxy.c. Not part of HOST_COMMON.
# The driver links this object and c/shim.o only.
c/rproxy.o: c/generated/rproxy.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/rproxy.c

# h3.muro emits c/generated/h3.c. Not part of HOST_COMMON.
# The driver links this object and c/shim.o only.
c/h3.o: c/generated/h3.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/h3.c

c/tlsauth.o: c/generated/tlsauth.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/tlsauth.c

c/h2client.o: c/generated/h2client.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/h2client.c

# OpenSSL headers. The pattern rule does not pass OPENSSL_CFLAGS.
c/client.o: c/client.c c/client.h c/client_hpack.h
	$(CC) $(ALL_CFLAGS) $(OPENSSL_CFLAGS) -c -o $@ c/client.c

c/render.o: c/generated/render.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/render.c

c/body.o: c/generated/body.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/body.c

c/route.o: c/generated/route.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/route.c

# Handwritten c/router.c is c/router.o via the pattern rule. These are
# the generated books. Do not name them c/router.o or c/route.o.
c/rr.o: c/generated/router.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/router.c

c/pp.o: c/generated/pipe.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/pipe.c

c/qy.o: c/generated/query.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/query.c

c/js.o: c/generated/json.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/json.c

c/decide.o: c/generated/decide.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/decide.c

c/store.o: examples/challenge/store.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ examples/challenge/store.c

c/jwt.o: examples/challenge/jwt.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ examples/challenge/jwt.c

c/json_text.o: examples/challenge/json_text.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ examples/challenge/json_text.c

c/host_body.o: examples/challenge/host_body.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ examples/challenge/host_body.c

c/httpd.o: examples/challenge/httpd.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ examples/challenge/httpd.c

c/app.o: examples/challenge/app.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ examples/challenge/app.c

c/route_glue.o: examples/challenge/route_glue.c
	$(CC) $(ALL_CFLAGS) $(CHALLENGE_INC) -c -o $@ examples/challenge/route_glue.c

c/hello.o: examples/hello/hello.c
	$(CC) $(ALL_CFLAGS) -c -o $@ examples/hello/hello.c

c/count.o: examples/count/count.c
	$(CC) $(ALL_CFLAGS) -c -o $@ examples/count/count.c

c/mem_adapter.o: examples/adapter/mem.c
	$(CC) $(ALL_CFLAGS) -c -o $@ examples/adapter/mem.c

c/stream.o: examples/stream/stream.c
	$(CC) $(ALL_CFLAGS) -c -o $@ examples/stream/stream.c

c/static_http.o: examples/static/static_http.c examples/static/static_http.h
	$(CC) $(ALL_CFLAGS) -I examples/static -c -o $@ examples/static/static_http.c

c/test_static.o: c/test_static.c examples/static/static_http.h
	$(CC) $(ALL_CFLAGS) -I examples/static -c -o $@ c/test_static.c

c/test_static: c/test_static.o c/static_http.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_static.o c/static_http.o

c/json_arena.o: examples/json/json_arena.c examples/json/json_arena.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -I examples/json -c -o $@ examples/json/json_arena.c

c/json.o: examples/json/json.c examples/json/json_arena.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -I examples/json -c -o $@ examples/json/json.c

CORE = c/shim.o c/proto.o c/admit_glue.o c/session.o c/admit.o c/conn.o c/scan_cache.o c/step_memo.o c/view_memo.o c/memo_fill.o
# HTTP/2 books plus the connection engine. No OpenSSL in these objects.
H2OBJS = c/host_h2.o c/h2.o c/hpack.o c/h2sem.o
HOST_COMMON = c/host.o c/host_poll.o c/host_timer.o c/host_render.o c/host_date.o c/host_stream.o c/h2c.o c/host_gzip.o c/render.o c/router.o c/rr.o c/pp.o c/qy.o c/js.o $(H2OBJS) $(CORE) c/host_ws.o $(WSBOOKS)

c/host_gzip.o: c/host_gzip.c c/host_gzip.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) $(ZLIB_CFLAGS) $(LIBDEFLATE_CFLAGS_USE) -c -o $@ c/host_gzip.c
# The default host. The generated step slice plus the buffer adapter
# (c/step_book.c) decide each HTTP/1.1 connection fact, so every
# server below and the -tls builds link this step.
HOST = $(HOST_COMMON) c/step_book_host.o c/step_slice.o c/step_slice_memo.o
# The handwritten reference step (c/step.c). It is the oracle that
# c/test_step_slice compares the default step against. It is linked
# only by the -ref servers and the -ref tests, never by a default
# target.
REF_HOST = $(HOST_COMMON) c/step.o

c/test_classify: c/test_classify.o c/request.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_classify.o c/request.o c/shim.o

# HTTP/1.1 client response parser, framing, and chunked decoder
# (priv/muro/http/response.muro). Pure functions of slices and words;
# links c/render.o to verify interop with server-rendered responses.
c/test_response: c/test_response.o c/response.o c/render.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_response.o c/response.o c/render.o c/shim.o

# Reverse-proxy policy (priv/muro/http/rproxy.muro). Decisions only.
# Do not link c/request.o: both books emit global helpers.
c/test_rproxy: c/test_rproxy.o c/rproxy.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_rproxy.o c/rproxy.o c/shim.o

# HTTP/3 frame header (priv/muro/http3/h3.muro). One integer and one
# header. Not part of HOST_COMMON.
c/test_h3: c/test_h3.o c/h3.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_h3.o c/h3.o c/shim.o

c-response-check: c/test_response
	if grep -nE "\\<(read|write|accept|accept4|kqueue|kevent|epoll_wait|epoll_ctl|poll|ppoll|fork|sendmsg|recvmsg|socket|connect|listen|bind|close|send|recv|clock_gettime|gmtime|gettimeofday|malloc|realloc|calloc)[[:space:]]*\\([^0-9]" c/generated/response.c; then \
	  echo "c/generated/response.c calls the OS or allocates" >&2; exit 1; \
	fi
	./c/test_response

# HTTP client. Books decide request shape, redirects, proxy, TLS names,
# and HTTP/2 retry. The host is c/client.c (OpenSSL I/O only).
CLIENT_OBJS = c/client.o c/client_hpack.o c/creq.o c/url.o c/redir.o c/altsvc.o c/proxy.o c/tlsauth.o c/h2client.o c/response.o c/h2.o c/hpack.o c/h2sem.o c/shim.o

c/test_client: c/test_client.o $(CLIENT_OBJS)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_client.o $(CLIENT_OBJS) $(OPENSSL_LIBS)

c-client-check: c/test_client c/muro-hello c/muro-hello-tls
	./c/test_client c/muro-hello c/muro-hello-tls

c/test_conn: c/test_conn.o $(CORE)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_conn.o $(CORE)

c/test_scan_cache: c/test_scan_cache.o $(CORE)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_scan_cache.o $(CORE)

# HTTP/2 framing and stream states (priv/muro/http2/h2.muro). Pure
# functions of octets: no host, no socket, no OpenSSL.
c/test_h2: c/test_h2.o c/h2.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_h2.o c/h2.o c/shim.o

# Cleartext preface decision. No socket and no host.
c/test_h2c_decide: c/test_h2c_decide.o c/h2c.o c/h2.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_h2c_decide.o c/h2c.o c/h2.o c/shim.o

# Router, middleware, and request accessors. No socket. The live
# OPTIONS * check takes a hello binary on argv.
c/test_router: c/test_router.o c/router.o c/rr.o c/pp.o c/qy.o c/js.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_router.o c/router.o c/rr.o c/pp.o c/qy.o c/js.o c/shim.o

# Cleartext prior-knowledge HTTP/2 against a hello listener.
c/test_h2c: c/test_h2c.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_h2c.o

c-h2-check: c/test_h2
	./c/test_h2

# HPACK (priv/muro/http2/hpack.muro). Pure functions of octets: no host,
# no socket, no OpenSSL.
c/test_hpack: c/test_hpack.o c/hpack.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_hpack.o c/hpack.o c/shim.o

c-hpack-check: c/test_hpack
	./c/test_hpack

# HTTP/2 flow-control windows and field semantics
# (priv/muro/http2/h2sem.muro). Pure functions of words and slices.
c/test_h2sem: c/test_h2sem.o c/h2sem.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_h2sem.o c/h2sem.o c/shim.o

c-h2sem-check: c/test_h2sem
	./c/test_h2sem

# WebSocket (priv/muro/ws/*.muro). The books decide the handshake,
# every frame header, fragmentation, Close, and UTF-8. c/host_ws.c
# keeps the buffers and computes Sec-WebSocket-Accept with OpenSSL
# libcrypto. examples/ws/echo.c is the poll(2) echo server Autobahn
# runs against; TLS comes from c/host_tls.o when --tls-cert is set.
WSBOOKS = c/ws_frame.o c/ws_utf8.o c/ws_upgrade.o
WSHOST = c/host_ws.o $(WSBOOKS) c/request.o c/host_date.o c/shim.o

c/ws_frame.o: c/generated/ws_frame.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/ws_frame.c

c/ws_utf8.o: c/generated/ws_utf8.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/ws_utf8.c

c/ws_upgrade.o: c/generated/ws_upgrade.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/ws_upgrade.c

c/host_ws.o: c/host_ws.c c/host_ws.h c/host_date.h c/generated/ws_frame.h c/generated/ws_utf8.h c/generated/ws_upgrade.h c/generated/request.h
	$(CC) $(ALL_CFLAGS) $(OPENSSL_CFLAGS) -c -o $@ c/host_ws.c

c/test_ws.o: c/test_ws.c c/host_ws.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/test_ws.c

c/test_ws: c/test_ws.o $(WSHOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_ws.o $(WSHOST) $(OPENSSL_LIBS)

c/ws_echo.o: examples/ws/echo.c c/host_ws.h c/host_tls.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -c -o $@ examples/ws/echo.c

c/muro-ws-echo: c/ws_echo.o c/host_tls.o $(WSHOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/ws_echo.o c/host_tls.o $(WSHOST) $(OPENSSL_LIBS)

# Scripted engine cases, then a socket client against the echo
# server (plain and TLS). The generated WebSocket books must not call
# the operating system.
c-ws-check: c/test_ws c/muro-ws-echo
	if grep -nE "\\<(read|write|accept|accept4|kqueue|kevent|epoll_wait|epoll_ctl|poll|ppoll|fork|sendmsg|recvmsg|socket|connect|listen|bind|close|send|recv|clock_gettime|gmtime|gettimeofday|malloc|realloc|calloc)[[:space:]]*\\([^0-9]" c/generated/ws_frame.c c/generated/ws_utf8.c c/generated/ws_upgrade.c; then \
	  echo "a generated WebSocket book calls the OS or allocates" >&2; exit 1; \
	fi
	./c/test_ws
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_ws.py c/muro-ws-echo

c-ws-sanitize:
	rm -f c/test_ws c/muro-ws-echo c/test_ws.o c/ws_echo.o c/host_ws.o c/host_tls.o $(WSHOST)
	$(MAKE) c-ws-check LTO=0 CFLAGS="$(SAN_CFLAGS)" LDFLAGS="$(SAN_LDFLAGS)"

# Autobahn|Testsuite fuzzingclient against c/muro-ws-echo. Not part
# of c-check: it needs a user who can run docker, or WSTEST pointing
# at a local wstest. Report under c/autobahn-out/.
c-ws-autobahn: c/muro-ws-echo
	bash c/ws_autobahn.sh c/muro-ws-echo

# The same fuzzingclient against the plain JSON server's /ws.
# --idle-ms matches the poll echo server's window. The JSON server's
# own default idle is shorter than a full Autobahn run needs.
c-ws-autobahn-main: c/muro-json
	bash c/ws_autobahn.sh c/muro-json --path /ws -- --dataset examples/json/dataset.json --idle-ms 60000

# Same host as c/host_h2.o, plus allocation-failure hooks. The macro
# is not defined on the server objects.
c/host_h2_test.o: c/host_h2.c c/host_h2.h
	$(CC) $(ALL_CFLAGS) -DMURO_H2_TEST_HOOKS -c -o $@ c/host_h2.c

c/test_h2_host.o: c/test_h2_host.c c/host_h2.h
	$(CC) $(ALL_CFLAGS) -DMURO_H2_TEST_HOOKS -c -o $@ c/test_h2_host.c

c/test_h2_host: c/test_h2_host.o c/host_h2_test.o c/h2.o c/hpack.o c/h2sem.o c/host_date.o c/shim.o c/host_gzip.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_h2_host.o c/host_h2_test.o c/h2.o c/hpack.o c/h2sem.o c/host_date.o c/shim.o c/host_gzip.o $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_sess: c/test_sess.o c/session.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_sess.o c/session.o c/shim.o

c/test_render: c/test_render.o c/host_render.o c/host_date.o c/render.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_render.o c/host_render.o c/host_date.o c/render.o c/shim.o

c/test_e2e: c/test_e2e.o c/jwt.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_e2e.o c/jwt.o

c/test_body: c/test_body.o c/body.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_body.o c/body.o c/shim.o

c/test_jwt: c/test_jwt.o c/jwt.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_jwt.o c/jwt.o

c/test_json: c/test_json.o c/json_text.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_json.o c/json_text.o

c/test_store: c/test_store.o c/store.o c/json_text.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_store.o c/store.o c/json_text.o -lsqlite3

c/test_poll: c/test_poll.o c/host_poll.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_poll.o c/host_poll.o

c/test_timer: c/test_timer.o c/host_timer.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_timer.o c/host_timer.o

c/test_route: c/test_route.o c/route.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_route.o c/route.o c/shim.o

c/test_tags: c/test_tags.o c/tag_pin.o c/decide.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_tags.o c/tag_pin.o c/decide.o c/shim.o

c/test_hello: c/test_hello.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_hello.o

c/test_serve: c/test_serve.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_serve.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_workers: c/test_workers.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_workers.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_transport: c/test_transport.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_transport.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-httpd: c/httpd.o c/app.o c/route_glue.o c/host_body.o c/body.o c/decide.o c/route.o c/jwt.o c/json_text.o c/store.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/httpd.o c/app.o c/route_glue.o c/host_body.o c/body.o c/decide.o c/route.o c/jwt.o c/json_text.o c/store.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS) -lsqlite3

c/muro-hello: c/hello.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/hello.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

# c/step_book.c compiled with -DMURO_STEP_BOOK exports muro_http_step
# and the rest of the step API. c/step_book.o (no macro) is the same
# adapter for the differential driver c/test_step_slice, which links it
# next to the reference step.
c/step_book_host.o: c/step_book.c c/step_book.h c/step.h c/host_render.h c/host_stream.h c/host_gzip.h c/generated/step_slice.h
	$(CC) $(ALL_CFLAGS) -DMURO_STEP_BOOK -c -o $@ c/step_book.c

c/test_book_host: c/test_book_host.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_book_host.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_delay_host: c/test_delay_host.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_delay_host.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_delay_host_ref: c/test_delay_host.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_delay_host.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_pull_end: c/test_pull_end.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_pull_end.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_pull_end_ref: c/test_pull_end.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_pull_end.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-stream: c/stream.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/stream.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-json: c/json.o c/json_arena.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/json.o c/json_arena.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_http11: c/test_http11.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_http11.o

c/test_pipebatch: c/test_pipebatch.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_pipebatch.o

c/test_step: c/mem_adapter.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/mem_adapter.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_step_ref: c/mem_adapter.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/mem_adapter.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

# The reference servers: the same programs on the handwritten step.
c/muro-hello-ref: c/hello.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/hello.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-count: c/count.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/count.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-count-ref: c/count.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/count.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

# The book defines onBufV, the clock-free read verdict. Rename that
# definition so every call, including the one in onBuf, goes through
# c/step_slice_memo.c. The generated text stays as muro wrote it.
c/step_slice.patched.c: c/generated/step_slice.c
	sed -e 's/^http_step_Out http_step_onBufV(/http_step_Out http_step_onBufV_uncached(/' $< > $@
	grep -q '^http_step_Out http_step_onBufV_uncached(uint64_t fin, uint64_t sent, muro__slice s, uint64_t max, uint64_t hend, uint64_t te, uint64_t sawCL, uint64_t cl)' $@

c/step_slice.o: c/step_slice.patched.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/step_slice.patched.c

c/step_slice_memo.o: c/step_slice_memo.c c/generated/step_slice.h c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/step_slice_memo.c

# Differential driver: the reference step (muro_http_step) against the
# adapter and the slice. Links REF_HOST, plus the adapter without
# -DMURO_STEP_BOOK so the two do not collide.
c/test_step_slice: c/test_step_slice.o c/step_slice.o c/step_slice_memo.o c/step_book.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_step_slice.o c/step_slice.o c/step_slice_memo.o c/step_book.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

# TLS builds. Same host and book objects as the plain servers. The
# transport is chosen at run time: no --tls-cert, no TLS.
c/host_tls.o: c/host_tls.c c/host_tls.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) $(OPENSSL_CFLAGS) -c -o $@ c/host_tls.c

c/hello_tls.o: examples/hello/hello.c c/host_tls.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -DMURO_HTTP_TLS -c -o $@ examples/hello/hello.c

c/json_tls.o: examples/json/json.c examples/json/json_arena.h c/host_tls.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -I examples/json -DMURO_HTTP_TLS -c -o $@ examples/json/json.c

c/muro-json-tls: c/json_tls.o c/json_arena.o c/host_tls.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/json_tls.o c/json_arena.o c/host_tls.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-hello-tls: c/hello_tls.o c/host_tls.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/hello_tls.o c/host_tls.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

# gRPC unary calls. The book is not linked into HOST. The example
# and the arena entry call it. GetSum lives in examples/grpc/getsum.c.
# host_h2 writes the trailer HEADERS block.
c/grpc.o: c/generated/grpc.c c/shim.h
	$(CC) $(ALL_CFLAGS) -c -o $@ c/generated/grpc.c

c/test_grpc: c/test_grpc.o c/grpc.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_grpc.o c/grpc.o c/shim.o

c/getsum.o: examples/grpc/getsum.c examples/grpc/getsum.h
	$(CC) $(ALL_CFLAGS) -I examples/grpc -c -o $@ examples/grpc/getsum.c

c/test_getsum.o: c/test_getsum.c examples/grpc/getsum.h c/generated/grpc.h
	$(CC) $(ALL_CFLAGS) -I examples/grpc -c -o $@ c/test_getsum.c

c/test_getsum: c/test_getsum.o c/getsum.o c/grpc.o c/shim.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_getsum.o c/getsum.o c/grpc.o c/shim.o

c/grpc_reply.o: examples/grpc/grpc_reply.c examples/grpc/grpc_reply.h examples/grpc/getsum.h c/muro_http.h c/generated/grpc.h
	$(CC) $(ALL_CFLAGS) -I examples/grpc -c -o $@ examples/grpc/grpc_reply.c

c/grpc_main.o: examples/grpc/grpc.c examples/grpc/grpc_reply.h c/muro_http.h c/generated/grpc.h
	$(CC) $(ALL_CFLAGS) -I examples/grpc -c -o $@ examples/grpc/grpc.c

c/grpc_tls.o: examples/grpc/grpc.c examples/grpc/grpc_reply.h c/host_tls.h c/muro_http.h c/generated/grpc.h
	$(CC) $(ALL_CFLAGS) -I examples/grpc -DMURO_HTTP_TLS -c -o $@ examples/grpc/grpc.c

c/muro-grpc: c/grpc_main.o c/grpc_reply.o c/getsum.o c/grpc.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/grpc_main.o c/grpc_reply.o c/getsum.o c/grpc.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-grpc-tls: c/grpc_tls.o c/grpc_reply.o c/getsum.o c/grpc.o c/host_tls.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/grpc_tls.o c/grpc_reply.o c/getsum.o c/grpc.o c/host_tls.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c-grpc-check: c/test_grpc c/test_getsum c/muro-grpc c/muro-grpc-tls
	./c/test_grpc
	./c/test_getsum
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_grpc.py c/muro-grpc-tls c/muro-grpc

c/muro-hello-ref-tls: c/hello_tls.o c/host_tls.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/hello_tls.o c/host_tls.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/test_gzip.o: c/test_gzip.c c/host_gzip.h c/muro_http.h examples/json/json_arena.h
	$(CC) $(ALL_CFLAGS) $(ZLIB_CFLAGS) -I examples/json -c -o $@ c/test_gzip.c

c/test_gzip: c/test_gzip.o c/json_arena.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_gzip.o c/json_arena.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/count_tls.o: examples/count/count.c c/host_tls.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -DMURO_HTTP_TLS -c -o $@ examples/count/count.c

c/muro-count-tls: c/count_tls.o c/host_tls.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/count_tls.o c/host_tls.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/static_serve.o: examples/static/static_serve.c examples/static/static_serve.h examples/static/static_http.h examples/static/static_cache.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -I examples/static -c -o $@ examples/static/static_serve.c

c/static.o: examples/static/static.c examples/static/static_serve.h examples/static/static_http.h c/muro_http.h
	$(CC) $(ALL_CFLAGS) -I examples/static -c -o $@ examples/static/static.c

c/static_tls.o: examples/static/static.c examples/static/static_serve.h examples/static/static_http.h c/muro_http.h c/host_tls.h
	$(CC) $(ALL_CFLAGS) -I examples/static -DMURO_HTTP_TLS -c -o $@ examples/static/static.c

c/static_cache.o: examples/static/static_cache.c examples/static/static_cache.h
	$(CC) $(ALL_CFLAGS) -I examples/static -c -o $@ examples/static/static_cache.c

c/test_static_cache.o: c/test_static_cache.c examples/static/static_cache.h
	$(CC) $(ALL_CFLAGS) -I examples/static -c -o $@ c/test_static_cache.c

c/test_static_cache: c/test_static_cache.o c/static_cache.o
	$(CC) $(ALL_LDFLAGS) -o $@ c/test_static_cache.o c/static_cache.o

c/muro-static: c/static.o c/static_serve.o c/static_http.o c/static_cache.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/static.o c/static_serve.o c/static_http.o c/static_cache.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-static-tls: c/static_tls.o c/static_serve.o c/static_http.o c/static_cache.o c/host_tls.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/static_tls.o c/static_serve.o c/static_http.o c/static_cache.o c/host_tls.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/arena.o: examples/arena/arena.c examples/json/json_arena.h examples/static/static_serve.h examples/grpc/grpc_reply.h examples/grpc/getsum.h c/host_tls.h c/muro_http.h c/generated/grpc.h
	$(CC) $(ALL_CFLAGS) -I examples/json -I examples/static -I examples/grpc -DMURO_HTTP_TLS -c -o $@ examples/arena/arena.c

# Optional POST /json handler. This repository does not ship
# examples/json/json_post.c. An HttpArena entry copies it in before
# make, and it is compiled alone so the other arena handlers stay a
# small unit. The entry's arena.c declares json_post_handle.
ifneq ($(wildcard examples/json/json_post.c),)
c/json_post.o: examples/json/json_post.c examples/json/json_post.h $(wildcard examples/json/ryu/*)
	$(CC) $(ALL_CFLAGS) -I examples/json -c -o $@ examples/json/json_post.c
ARENA_JSON_POST := c/json_post.o
else
ARENA_JSON_POST :=
endif

c/muro-arena: c/arena.o $(ARENA_JSON_POST) c/json_arena.o c/static_serve.o c/static_http.o c/static_cache.o c/grpc_reply.o c/getsum.o c/grpc.o c/host_tls.o $(HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/arena.o $(ARENA_JSON_POST) c/json_arena.o c/static_serve.o c/static_http.o c/static_cache.o c/grpc_reply.o c/getsum.o c/grpc.o c/host_tls.o $(HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c/muro-count-ref-tls: c/count_tls.o c/host_tls.o $(REF_HOST)
	$(CC) $(ALL_LDFLAGS) -o $@ c/count_tls.o c/host_tls.o $(REF_HOST) $(OPENSSL_LIBS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

c-tls: c/muro-hello-tls c/muro-hello-ref-tls c/muro-static-tls

# HTTPS and ALPN cases, then the HTTP/1.1 suite over TLS, on the
# default server and on the reference-step server. Needs the openssl
# CLI for the throwaway certificate.
c-tls-check: c/muro-hello c/muro-hello-ref c/muro-hello-tls c/muro-hello-ref-tls c/muro-count-tls c/muro-count-ref-tls
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_tls.py c/muro-hello-tls c/muro-hello
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_tls.py c/muro-hello-ref-tls c/muro-hello-ref

c-conformance-tls: c/muro-hello-tls c/muro-hello-ref-tls
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_tls.py --conformance-only c/muro-hello-tls
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_tls.py --conformance-only c/muro-hello-ref-tls

c-sanitize-tls:
	$(MAKE) clean
	$(MAKE) c-tls-check LTO=0 CFLAGS="$(SAN_CFLAGS)" LDFLAGS="$(SAN_LDFLAGS)"

# h2spec 2.6.0 (default suite, then --strict) against the default
# and the reference-step servers, over TLS and over cleartext prior
# knowledge. Not part of c-check: it needs h2spec on PATH (or H2SPEC).
# The TLS runs also need the openssl CLI.
c-h2spec: c/muro-hello-tls c/muro-hello-ref-tls c/muro-hello c/muro-hello-ref
	sh c/h2spec.sh c/muro-hello-tls c/muro-hello-ref-tls
	sh c/h2spec.sh --cleartext c/muro-hello c/muro-hello-ref

# The suite starts the server with --wait epoll, so it is not part
# of c-check (the macOS job uses kqueue). Linux CI runs this target.
c-conformance: c/muro-hello c/muro-hello-ref
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_conformance.py c/muro-hello
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_conformance.py c/muro-hello-ref

# The same suite against the reference-step server only.
c-conformance-ref: c/muro-hello-ref
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_conformance.py c/muro-hello-ref

# Known HTTP/1.1 & HTTP/2 CVE audit and production-server quirks suite
# against the default and reference-step servers (plain and TLS).
c-security-audit: c/muro-hello c/muro-hello-ref c/muro-hello-tls c/muro-hello-ref-tls
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_security_audit.py c/muro-hello c/muro-hello-tls
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_security_audit.py c/muro-hello-ref c/muro-hello-ref-tls

c-sanitize-security-audit:
	$(MAKE) clean
	$(MAKE) c-security-audit LTO=0 CFLAGS="$(SAN_CFLAGS)" LDFLAGS="$(SAN_LDFLAGS)"

c-check: bench/loadgen c/test_h2 c/test_h2c_decide c/test_h2c c/test_hpack c/test_h2sem c/test_h2_host c/test_classify c/test_response c/test_rproxy c/test_h3 c/test_client c/test_conn c/test_scan_cache c/test_sess c/test_render c/test_body c/test_jwt c/test_json c/test_store c/test_poll c/test_timer c/test_route c/test_tags c/test_serve c/test_workers c/test_transport c/muro-httpd c/muro-hello c/muro-hello-ref c/muro-hello-tls c/muro-hello-ref-tls c/muro-count c/muro-count-ref c/muro-stream c/muro-json c/muro-json-tls c/muro-static c/muro-static-tls c/muro-arena c/muro-grpc c/muro-grpc-tls c/test_grpc c/test_getsum c/test_e2e c/test_hello c/test_http11 c/test_pipebatch c/test_step c/test_step_ref c/test_step_slice c/test_book_host c/test_gzip c/test_ws c/muro-ws-echo c/test_static c/test_static_cache c/test_pull_end c/test_pull_end_ref c/test_delay_host c/test_delay_host_ref c/test_router
	./c/test_classify
	$(MAKE) c-response-check
	if grep -nE "\\<(read|write|accept|accept4|kqueue|kevent|epoll_wait|epoll_ctl|poll|ppoll|fork|sendmsg|recvmsg|socket|connect|listen|bind|close|send|recv|clock_gettime|gmtime|gettimeofday|malloc|realloc|calloc)[[:space:]]*\\([^0-9]" c/generated/rproxy.c; then \
	  echo "c/generated/rproxy.c calls the OS or allocates" >&2; exit 1; \
	fi
	./c/test_rproxy
	if grep -nE "\\<(read|write|accept|accept4|kqueue|kevent|epoll_wait|epoll_ctl|poll|ppoll|fork|sendmsg|recvmsg|socket|connect|listen|bind|close|send|recv|clock_gettime|gmtime|gettimeofday|malloc|realloc|calloc)[[:space:]]*\\([^0-9]" c/generated/h3.c; then \
	  echo "c/generated/h3.c calls the OS or allocates" >&2; exit 1; \
	fi
	./c/test_h3
	$(MAKE) c-client-check
	./c/test_h2
	./c/test_h2c_decide
	./c/test_router c/muro-hello
	./c/test_h2c c/muro-hello
	./c/test_h2c c/muro-hello-ref
	./c/test_hpack
	./c/test_h2sem
	./c/test_h2_host
	./c/test_grpc
	./c/test_getsum
	./c/test_conn
	./c/test_scan_cache
	./c/test_sess
	./c/test_render
	./c/test_body
	./c/test_jwt
	./c/test_json
	./c/test_store
	./c/test_poll
	./c/test_timer
	./c/test_route
	./c/test_tags
	./c/test_serve
	./c/test_workers
	./c/test_transport
	./c/test_hello
	./c/test_gzip
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_gzip.py c/muro-hello c/muro-hello-ref c/muro-hello-tls
	./c/test_e2e c/muro-httpd
	./c/test_http11
	./c/test_pipebatch
	./c/test_static
	./c/test_static_cache
	./c/test_pull_end
	./c/test_pull_end_ref
	./c/test_delay_host
	./c/test_delay_host_ref
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_static.py c/muro-static c/muro-static-tls
	sh c/check_step_pure.sh book
	sh c/check_step_pure.sh ref
	./c/test_step
	./c/test_step_ref
	if grep -nE "\\<(read|write|accept|accept4|kqueue|kevent|epoll_wait|epoll_ctl|poll|ppoll|fork|sendmsg|recvmsg|socket|connect|listen|bind|close|send|recv|clock_gettime|gmtime|gettimeofday)[[:space:]]*\\([^0-9]" c/generated/step_slice.c c/generated/step_slice.h; then \
	  echo "c/generated/step_slice calls the OS" >&2; exit 1; \
	fi
	./c/test_step_slice
	./c/test_book_host
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_h2_tls.py c/muro-hello-tls c/muro-hello
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_grpc.py c/muro-grpc-tls c/muro-grpc
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_h2_tls.py c/muro-hello-ref-tls c/muro-hello-ref
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_json_arena.py c/muro-json c/muro-json-tls examples/json/dataset.json
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_ws_host.py c/muro-json c/muro-hello examples/json/dataset.json
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_arena.py c/muro-arena examples/json/dataset.json
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_arena_grpc.py c/muro-arena examples/json/dataset.json
	sh c/test_h2c_curl.sh c/muro-json examples/json/dataset.json
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_delay.py c/muro-json examples/json/dataset.json
	$(MAKE) c-ws-check

c-sanitize:
	$(MAKE) clean
	$(MAKE) c-check LTO=0 CFLAGS="$(SAN_CFLAGS)" LDFLAGS="$(SAN_LDFLAGS)"

# Gzip tests on the zlib fallback, then the same binaries removed so
# the next build does not keep host_gzip.o from LIBDEFLATE=0.
c-gzip-zlib:
	rm -f c/host_gzip.o c/test_gzip c/muro-hello c/muro-hello-ref c/muro-hello-tls
	$(MAKE) c/test_gzip c/muro-hello c/muro-hello-ref c/muro-hello-tls LIBDEFLATE=0
	./c/test_gzip
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_gzip.py c/muro-hello c/muro-hello-ref c/muro-hello-tls
	rm -f c/host_gzip.o c/test_gzip c/muro-hello c/muro-hello-ref c/muro-hello-tls

# Gzip tests with libdeflate when this tree was configured with it.
# LIBDEFLATE=0 is the fallback target above. A tree built without
# libdeflate runs the zlib path here too.
c-gzip-libdeflate:
	rm -f c/host_gzip.o c/test_gzip c/muro-hello c/muro-hello-ref c/muro-hello-tls
	$(MAKE) c/test_gzip c/muro-hello c/muro-hello-ref c/muro-hello-tls
	./c/test_gzip
	PYTHONDONTWRITEBYTECODE=1 python3 c/test_gzip.py c/muro-hello c/muro-hello-ref c/muro-hello-tls

clean:
	rm -f c/muro-hello-book c/muro-hello-book-tls
	rm -rf fuzz/obj
	rm -f c/*.o c/*.d bench/loadgen.d c/conn.patched.c c/step_slice.patched.c c/muro-httpd c/muro-hello c/muro-hello-ref c/muro-hello-tls c/muro-hello-ref-tls c/muro-count c/muro-count-ref c/muro-count-tls c/muro-count-ref-tls c/muro-stream c/muro-json c/muro-json-tls c/muro-static c/muro-static-tls c/test_classify c/test_response c/test_rproxy c/test_h3 c/test_client c/test_conn c/test_scan_cache c/test_sess c/test_render c/test_e2e c/test_admit c/test_body c/test_jwt c/test_json c/test_store c/test_poll c/test_timer c/test_route c/test_tags c/test_hello c/test_serve c/test_workers c/test_transport c/test_http11 c/test_pipebatch c/test_gzip c/test_step c/test_step_ref c/test_step_slice c/test_book_host c/test_h2 c/test_h2c_decide c/test_h2c c/test_hpack c/test_h2sem c/test_h2_host c/test_ws c/muro-ws-echo c/test_static c/test_static_cache c/test_pull_end c/test_pull_end_ref c/muro-arena c/muro-grpc c/muro-grpc-tls c/test_grpc c/test_getsum c/test_delay_host c/test_delay_host_ref c/test_router bench/loadgen fuzz/step_fuzz fuzz/step_fuzz_ref fuzz/response_fuzz fuzz/hpack_client_fuzz

# libFuzzer + ASan + UBSan. clang is fixed here so CC, c-check, and
# c-sanitize keep using $(CC). Objects stay under fuzz/obj/, not c/,
# and each translation unit is compiled on its own so -MMD writes one
# .d file per object. The default and reference targets use separate
# object directories because the default recipe passes -DMURO_STEP_BOOK
# to every file.
FUZZ_CC = clang
FUZZ_SAN = -fsanitize=fuzzer,address,undefined
FUZZ_CFLAGS = -std=c11 -g -O1 -fno-omit-frame-pointer -fno-sanitize-recover=undefined $(FUZZ_SAN) -Wall -Wextra -Werror -D_GNU_SOURCE -I c -I c/generated -include c/shim.h
# The server steps through c/conn.patched.c plus the scan cache and
# the step and view memos. The fuzzer links that same path, including
# the fill guard those memos call.
# c/generated/conn.c and c/generated/request.c define those symbols
# again. render.c is separate. The default fuzz target links the
# default step: the adapter (compiled with -DMURO_STEP_BOOK) and the
# patched slice with its memo. The -ref target links c/step.c.
FUZZ_COMMON = c/shim.c c/proto.c c/admit_glue.c c/host_render.c c/host_stream.c c/host_gzip.c c/conn.patched.c c/scan_cache.c c/step_memo.c c/view_memo.c c/memo_fill.c c/generated/session.c c/generated/admit.c c/generated/render.c
FUZZ_SRCS = fuzz/step_fuzz.c c/step_book.c c/step_slice.patched.c c/step_slice_memo.c $(FUZZ_COMMON)
FUZZ_REF_SRCS = fuzz/step_fuzz.c c/step.c $(FUZZ_COMMON)
FUZZ_RESP_SRCS = fuzz/response_fuzz.c c/generated/response.c c/shim.c
FUZZ_HPACK_SRCS = fuzz/hpack_client_fuzz.c c/client_hpack.c c/generated/hpack.c c/generated/h2.c c/generated/h2sem.c c/shim.c
FUZZ_OBJDIR_BOOK = fuzz/obj/book
FUZZ_OBJDIR_REF = fuzz/obj/ref
FUZZ_OBJDIR_RESP = fuzz/obj/resp
FUZZ_OBJDIR_HPACK = fuzz/obj/hpack
fuzz_obj = $(addprefix $(1)/,$(notdir $(2:.c=.o)))
FUZZ_BOOK_OBJS = $(call fuzz_obj,$(FUZZ_OBJDIR_BOOK),$(FUZZ_SRCS))
FUZZ_REF_OBJS = $(call fuzz_obj,$(FUZZ_OBJDIR_REF),$(FUZZ_REF_SRCS))
FUZZ_RESP_OBJS = $(call fuzz_obj,$(FUZZ_OBJDIR_RESP),$(FUZZ_RESP_SRCS))
FUZZ_HPACK_OBJS = $(call fuzz_obj,$(FUZZ_OBJDIR_HPACK),$(FUZZ_HPACK_SRCS))

define FUZZ_BOOK_RULE
$(FUZZ_OBJDIR_BOOK)/$(notdir $(1:.c=.o)): $(1) | $(FUZZ_OBJDIR_BOOK)
	$$(FUZZ_CC) $$(FUZZ_CFLAGS) $$(DEPFLAGS) $$(ZLIB_CFLAGS) $$(LIBDEFLATE_CFLAGS_USE) -DMURO_STEP_BOOK -c -o $$@ $$<
endef
$(foreach src,$(FUZZ_SRCS),$(eval $(call FUZZ_BOOK_RULE,$(src))))

define FUZZ_REF_RULE
$(FUZZ_OBJDIR_REF)/$(notdir $(1:.c=.o)): $(1) | $(FUZZ_OBJDIR_REF)
	$$(FUZZ_CC) $$(FUZZ_CFLAGS) $$(DEPFLAGS) $$(ZLIB_CFLAGS) $$(LIBDEFLATE_CFLAGS_USE) -c -o $$@ $$<
endef
$(foreach src,$(FUZZ_REF_SRCS),$(eval $(call FUZZ_REF_RULE,$(src))))

define FUZZ_RESP_RULE
$(FUZZ_OBJDIR_RESP)/$(notdir $(1:.c=.o)): $(1) | $(FUZZ_OBJDIR_RESP)
	$$(FUZZ_CC) $$(FUZZ_CFLAGS) $$(DEPFLAGS) -c -o $$@ $$<
endef
$(foreach src,$(FUZZ_RESP_SRCS),$(eval $(call FUZZ_RESP_RULE,$(src))))

define FUZZ_HPACK_RULE
$(FUZZ_OBJDIR_HPACK)/$(notdir $(1:.c=.o)): $(1) | $(FUZZ_OBJDIR_HPACK)
	$$(FUZZ_CC) $$(FUZZ_CFLAGS) $$(DEPFLAGS) -c -o $$@ $$<
endef
$(foreach src,$(FUZZ_HPACK_SRCS),$(eval $(call FUZZ_HPACK_RULE,$(src))))

$(FUZZ_OBJDIR_BOOK) $(FUZZ_OBJDIR_REF) $(FUZZ_OBJDIR_RESP) $(FUZZ_OBJDIR_HPACK):
	mkdir -p $@

fuzz/step_fuzz: $(FUZZ_BOOK_OBJS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(ZLIB_CFLAGS) -DMURO_STEP_BOOK -o $@ $(FUZZ_BOOK_OBJS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

fuzz/step_fuzz_ref: $(FUZZ_REF_OBJS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(ZLIB_CFLAGS) -o $@ $(FUZZ_REF_OBJS) $(ZLIB_LIBS) $(LIBDEFLATE_LIBS)

fuzz/response_fuzz: $(FUZZ_RESP_OBJS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ $(FUZZ_RESP_OBJS)

fuzz/hpack_client_fuzz: $(FUZZ_HPACK_OBJS)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ $(FUZZ_HPACK_OBJS)

fuzz: fuzz/step_fuzz fuzz/response_fuzz fuzz/hpack_client_fuzz

fuzz-ref: fuzz/step_fuzz_ref

fuzz-response: fuzz/response_fuzz

fuzz-hpack-client: fuzz/hpack_client_fuzz

# Replay the response seed corpus and fuzz for 15 seconds.
fuzz-response-smoke: fuzz/response_fuzz
	mkdir -p fuzz/work/resp
	./fuzz/response_fuzz -max_total_time=15 -timeout=5 -dict=fuzz/resp.dict -artifact_prefix=fuzz/work/ fuzz/work/resp fuzz/resp_corpus

# Client-side HPACK decode. 10 seconds. Does not call hpack_huffDecode.
fuzz-hpack-client-smoke: fuzz/hpack_client_fuzz
	mkdir -p fuzz/work/hpack
	./fuzz/hpack_client_fuzz -max_total_time=10 -timeout=5 -artifact_prefix=fuzz/work/ fuzz/work/hpack fuzz/hpack_corpus

# Replay the seed corpora and fuzz. Writes any artifact under
# fuzz/work/, which is gitignored.
fuzz-smoke: fuzz/step_fuzz fuzz/response_fuzz fuzz/hpack_client_fuzz
	mkdir -p fuzz/work/resp fuzz/work/hpack
	./fuzz/step_fuzz -max_total_time=45 -timeout=5 -dict=fuzz/http.dict -artifact_prefix=fuzz/work/ fuzz/corpus fuzz/crashes
	./fuzz/response_fuzz -max_total_time=15 -timeout=5 -dict=fuzz/resp.dict -artifact_prefix=fuzz/work/ fuzz/work/resp fuzz/resp_corpus
	./fuzz/hpack_client_fuzz -max_total_time=10 -timeout=5 -artifact_prefix=fuzz/work/ fuzz/work/hpack fuzz/hpack_corpus

# The same smoke run on the reference step.
fuzz-smoke-ref: fuzz/step_fuzz_ref
	mkdir -p fuzz/work
	./fuzz/step_fuzz_ref -max_total_time=45 -timeout=5 -dict=fuzz/http.dict -artifact_prefix=fuzz/work/ fuzz/corpus fuzz/crashes

# Type-check each unique book in muro.exs, then compare committed
# targets. Same checks as `mix muro.gen --check`.
books-check:
	sh scripts/check-books.sh

# Rebuild an object when a header it includes changes.
# -MMD -MP writes a .d file next to each .o, including the per-TU
# fuzz objects under fuzz/obj/ and bench/loadgen.d. Compile-flag
# changes are not recorded there; the sanitizer targets run
# make clean first so they do not mix flag sets.
-include $(wildcard c/*.d)
-include $(wildcard fuzz/obj/*/*.d)
-include $(wildcard bench/*.d)
