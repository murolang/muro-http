/* One process for every HttpArena profile muro-http can serve.
   Four listeners, each its own muro_http_serve process group.
   8080 is cleartext HTTP/1.1 and h2c prior knowledge, with gzip.
   8082 is cleartext HTTP/2 prior knowledge only, with gzip.
   8081 is TLS with ALPN http/1.1 only and gzip off.
   8443 is TLS with ALPN h2 then http/1.1 and gzip on.
   Workers default to one per CPU in the affinity mask, overridden
   globally by MURO_HTTP_WORKERS / --workers and per listener by
   MURO_HTTP_WORKERS_{H1,TLS,H2C,H2} / --workers-{h1,tls,h2c,h2}.
   Every route is registered on the router. No middleware is
   registered. A request that is not unary gRPC still enters
   muro_http_router_serve. POST /benchmark.BenchmarkService/GetSum,
   and any other path whose content type the gRPC book accepts, is
   answered by the gRPC example before the router.
   GET /delay/{ms} defers its response with MuroHttpResponse.delay_ms,
   which the host honours on HTTP/1.1 only. */

#include "json_arena.h"
#include "static_serve.h"
#include "grpc_reply.h"
#include "getsum.h"
#include "grpc.h"
#include "host_tls.h"
#include "muro_http.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__linux__)
#include <sched.h>
#include <sys/prctl.h>
#endif

#define NAME "muro-arena"
#define PORT_H1_DEFAULT 8080
#define PORT_TLS_DEFAULT 8081
#define PORT_H2C_DEFAULT 8082
#define PORT_H2_DEFAULT 8443
#define CERT_DEFAULT "/certs/server.crt"
#define KEY_DEFAULT "/certs/server.key"
#define DATASET_DEFAULT "/data/dataset.json"
#define STATIC_DEFAULT "/data/static"
#define WORKER_CAP 64
#define ECHO_SLOTS 1024
/* An inline body has to fit in the host write buffer (69632) with
   the status line and headers. Larger bodies are pulled from a copy. */
#define ECHO_INLINE_MAX 65536
#define SUM_SLOTS 256

static const char TEXT[] = "Content-Type: text/plain\r\n";
static const char OCTET[] = "Content-Type: application/octet-stream\r\n";

static const char ALLOW_BASE[] = "Content-Type: text/plain\r\nAllow: GET, HEAD, POST\r\n";
static const char ALLOW_PIPE[] = "Content-Type: text/plain\r\nAllow: GET\r\n";
static const char ALLOW_DELAY[] = "Content-Type: text/plain\r\nAllow: GET\r\n";
static const char ALLOW_ECHO[] = "Content-Type: text/plain\r\nAllow: POST\r\n";
static const char ALLOW_SPEC[] =
    "Content-Type: text/plain\r\nAllow: GET, HEAD, POST, OPTIONS\r\n";
static const char ALLOW_SPEC_HDR[] = "Content-Type: text/plain\r\nAllow: GET, POST\r\n";
static const char ALLOW_SPEC_ONLY[] = "Allow: GET, HEAD, POST, OPTIONS\r\n";

/* Lenient decimal sum, the previous HttpArena entry. A missing or
   non-numeric query value counts as 0. examples/json /baseline2 is
   stricter (400 on bad input) and is not used here: the validator
   sends valid input, and some profiles POST a body. The digit string
   lives in a 256-slot ring because the host reads the body after the
   handler returns and HTTP/2 can have several responses in flight. */
static char g_sum[SUM_SLOTS][32];
static unsigned g_sum_at;

static char *g_spec;
static size_t g_spec_cap;

/* Reply frame and trailer bytes for unary GetSum. The HTTP/2 host
   copies both into the stream before it returns to the poll loop,
   and HTTP/1.1 copies the body into the response buffer the same
   way, so one slot would do for that copy. HTTP/2 can still have
   several responses in flight, and a handler that re-enters the
   poll loop (a streamed body) can run another call before the outer
   copy. The ring is the same bound as the sum text above and as the
   host's maximum concurrent streams. Workers are processes, so it
   is not shared across them. */
static uint8_t g_grpc_body[SUM_SLOTS][16];
static char g_grpc_trail[SUM_SLOTS][96];
static unsigned g_grpc_at;

typedef struct EchoSlot {
  uint8_t *buf;
  size_t n;
  size_t off;
  int live;
} EchoSlot;

static EchoSlot g_echo[ECHO_SLOTS];

static int g_ports[4];
static int g_workers[4];
static const int g_gzip[4] = {1, 0, 1, 1};
static const int g_tls[4] = {0, 1, 0, 2};
static int g_child_index;
#if defined(__linux__)
static pid_t parent_pid;
#endif
static int g_wake[2] = {-1, -1};
static sigset_t g_oldmask;
static volatile sig_atomic_t g_sig;

static void usage(FILE *out) {
  fputs("muro-arena: one process group per HttpArena profile\n"
        "\n"
        "  --bind HOST            IPv4 address. default 0.0.0.0\n"
        "  --base-port N          ports N, N+1, N+2, N+3\n"
        "  --port-h1 N            plaintext HTTP/1.1 and h2c. default 8080\n"
        "  --port-tls N           TLS, ALPN http/1.1 only, gzip off. default 8081\n"
        "  --port-h2c N           plaintext HTTP/2 prior knowledge only. default 8082\n"
        "  --port-h2 N            TLS, ALPN h2 then http/1.1. default 8443\n"
        "  --cert PEM             certificate chain. default /certs/server.crt\n"
        "  --key PEM              private key. default /certs/server.key\n"
        "  --dataset PATH         50-item JSON dataset. default /data/dataset.json\n"
        "  --static-dir PATH      files for /static/. default /data/static\n"
        "  --idle-ms N            idle tick. default 5000\n"
        "  --max-connections N    accept cap per worker. default 1024\n"
        "  --max-body N           body cap in bytes. default 8388608\n"
        "  --drain-ms N           SIGINT/SIGTERM drain. default 1000\n"
        "  --workers N            processes per listener. default one per CPU, max 64\n"
        "  --workers-h1 N         processes for --port-h1 (1..64)\n"
        "  --workers-tls N        processes for --port-tls (1..64)\n"
        "  --workers-h2c N        processes for --port-h2c (1..64)\n"
        "  --workers-h2 N         processes for --port-h2 (1..64)\n"
        "  --h2-max-streams N     HTTP/2 concurrent streams. default 100, max 256\n"
        "  --wait NAME            poll, kqueue, or epoll. default is native\n"
        "  --tls-cert PEM         same as --cert\n"
        "  --tls-key PEM          same as --key\n"
        "  --gzip-min-bytes N     smallest body to gzip. default 256\n"
        "  --gzip-level N         gzip level, 1 through 9. default 1\n"
        "\n"
        "The same names work as MURO_HTTP_BASE_PORT, MURO_HTTP_PORT_H1,\n"
        "MURO_HTTP_PORT_TLS, MURO_HTTP_PORT_H2C, MURO_HTTP_PORT_H2,\n"
        "MURO_HTTP_WORKERS_H1, MURO_HTTP_WORKERS_TLS, MURO_HTTP_WORKERS_H2C,\n"
        "MURO_HTTP_WORKERS_H2, MURO_HTTP_DATASET, MURO_HTTP_STATIC_DIR,\n"
        "MURO_HTTP_TLS_CERT, and MURO_HTTP_TLS_KEY. --port is not used.\n"
        "Gzip is on for the plaintext ports and the HTTP/2 TLS port, and\n"
        "off for the HTTP/1.1 TLS port. --gzip does not change that.\n"
        "The level is a libdeflate level when the binary is built with\n"
        "libdeflate, and a zlib level otherwise.\n"
        "Workers default to the CPU count in the affinity mask, overridden\n"
        "for all listeners by MURO_HTTP_WORKERS or --workers, and per\n"
        "listener by MURO_HTTP_WORKERS_{H1,TLS,H2C,H2} or\n"
        "--workers-{h1,tls,h2c,h2}, in 1..64.\n"
        "Each port is its own process group. SIGINT and SIGTERM stop every\n"
        "group. If one listener exits on its own, the others are stopped\n"
        "and this process exits non-zero.\n"
        "\n"
        "Routes on every port: GET, HEAD, and POST /baseline11 and\n"
        "/baseline2 (lenient decimal a+b, plus a POST body integer),\n"
        "GET /pipeline, POST /echo, GET /json/{count}?m=, GET and HEAD\n"
        "/static/<name>, /spec, and /spec/headers. This is the binary an\n"
        "HttpArena entry runs.\n"
        "\n"
        "POST /benchmark.BenchmarkService/GetSum is unary gRPC.\n"
        "application/grpc, or application/grpc+ and a subtype, with\n"
        "te: trailers and one SumRequest frame, answers 200, a SumReply\n"
        "frame of a+b (32-bit wrap), and on HTTP/2 a trailer block\n"
        "grpc-status: 0. A gRPC content type on any other path uses\n"
        "that example: an unknown path is grpc-status 12. GetSum with a\n"
        "non-gRPC type is 415. A gRPC type with a method other than\n"
        "POST is 405. A missing te is 400. On HTTP/2 a te other than\n"
        "trailers is RST_STREAM PROTOCOL_ERROR before the book runs.\n"
        "On HTTP/1.1 that value is 400. The 415, 405, and 400 answers\n"
        "are plain HTTP. Other gRPC faults are HTTP 200 with an empty\n"
        "body and a trailer block. HTTP/1.1 does not send that block.\n"
        "The plaintext shared port and the prior-knowledge port answer\n"
        "the call over h2c. The TLS h2 port answers it over HTTP/2.\n"
        "\n"
        "GET /delay/{ms} answers 200 with ms as text/plain after ms\n"
        "milliseconds. ms is decimal digits, at most 600000; /delay/0\n"
        "answers at once. A missing, non-numeric, negative or larger ms\n"
        "is 400, and any other method is 405 with Allow: GET. The wait\n"
        "is the host's per-connection timer, so it blocks nothing else.\n"
        "HTTP/2 does not defer a response, so only /delay/0 is answered\n"
        "there; the host refuses the stream for any other value.\n",
        out);
}

static int reply(MuroHttpResponse *resp, int status, const char *reason, const char *headers,
                 const char *body) {
  resp->status = status;
  resp->reason = reason;
  resp->reason_len = strlen(reason);
  resp->headers = headers;
  resp->headers_len = headers ? strlen(headers) : 0;
  resp->body = body ? (const uint8_t *)body : NULL;
  resp->body_len = body ? strlen(body) : 0;
  return 0;
}

static int method_is(const MuroHttpSlice *m, const char *lit) {
  size_t n = strlen(lit);
  return m->p && m->n == n && memcmp(m->p, lit, n) == 0;
}

/* Whole token, signed decimal. Leading zeros are numeric. '+' and any
   other non-digit is 0. Overflow is 0. */
static int64_t parse_full(const uint8_t *s, size_t n) {
  size_t i = 0;
  int neg = 0;
  int any = 0;
  uint64_t v = 0;
  if (!s || n == 0) return 0;
  if (s[0] == '-') {
    neg = 1;
    i = 1;
  }
  for (; i < n; i++) {
    unsigned d;
    if (s[i] < '0' || s[i] > '9') return 0;
    any = 1;
    d = (unsigned)(s[i] - '0');
    if (v > (UINT64_MAX - d) / 10u) return 0;
    v = v * 10u + d;
  }
  if (!any) return 0;
  if (!neg) {
    if (v > (uint64_t)INT64_MAX) return 0;
    return (int64_t)v;
  }
  if (v > (uint64_t)INT64_MAX + 1u) return 0;
  if (v == (uint64_t)INT64_MAX + 1u) return INT64_MIN;
  return -(int64_t)v;
}

/* First matching one-letter key, through the query book. Absent, a
   bad escape, or a value that is not a whole signed decimal is 0.
   A later duplicate does not replace the first value. */
static int64_t query_int(const MuroHttpRequest *req, char key) {
  char name[2];
  uint8_t dst[256];
  MuroHttpSlice out;
  int rc;
  name[0] = key;
  name[1] = 0;
  rc = muro_http_query_get(req, name, dst, sizeof dst, &out, NULL);
  if (rc != 1 || !out.p) return 0;
  return parse_full(out.p, out.n);
}

/* Skip leading space, optional '-', then digits. Trailing junk is
   ignored. Overflow is 0. */
static int64_t body_int(const uint8_t *s, size_t n) {
  size_t i = 0;
  int neg = 0;
  int any = 0;
  uint64_t v = 0;
  if (!s) return 0;
  while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
  if (i < n && s[i] == '-') {
    neg = 1;
    i++;
  }
  for (; i < n; i++) {
    unsigned d;
    if (s[i] < '0' || s[i] > '9') break;
    any = 1;
    d = (unsigned)(s[i] - '0');
    if (v > (UINT64_MAX - d) / 10u) return 0;
    v = v * 10u + d;
  }
  if (!any) return 0;
  if (!neg) {
    if (v > (uint64_t)INT64_MAX) return 0;
    return (int64_t)v;
  }
  if (v > (uint64_t)INT64_MAX + 1u) return 0;
  if (v == (uint64_t)INT64_MAX + 1u) return INT64_MIN;
  return -(int64_t)v;
}

static size_t fmt_i64(char *dst, int64_t v) {
  char tmp[24];
  size_t k = 0;
  size_t o = 0;
  uint64_t u;
  if (v < 0) {
    dst[o++] = '-';
    u = (uint64_t)(-(v + 1)) + 1u;
  } else {
    u = (uint64_t)v;
  }
  if (u < 10u) {
    dst[o++] = (char)('0' + u);
    dst[o] = 0;
    return o;
  }
  do {
    tmp[k++] = (char)('0' + (u % 10u));
    u /= 10u;
  } while (u);
  while (k > 0) dst[o++] = tmp[--k];
  dst[o] = 0;
  return o;
}

static int put_sum(MuroHttpResponse *resp, int64_t total) {
  char *slot = g_sum[g_sum_at++ % SUM_SLOTS];
  size_t n = fmt_i64(slot, total);
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = TEXT;
  resp->headers_len = sizeof TEXT - 1;
  resp->body = (const uint8_t *)slot;
  resp->body_len = n;
  return 0;
}

/* Whole token of 1..9 decimal digits, at most MURO_HTTP_DELAY_MAX_MS.
   Leading zeros are numeric. A sign, a space, or anything else fails. */
static int parse_delay(const uint8_t *s, size_t n, uint32_t *out) {
  uint32_t v = 0;
  size_t i;
  if (!s || n == 0 || n > 9) return -1;
  for (i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return -1;
    v = v * 10u + (uint32_t)(s[i] - '0');
  }
  if (v > MURO_HTTP_DELAY_MAX_MS) return -1;
  *out = v;
  return 0;
}

static int baseline(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  int64_t a;
  int64_t b;
  int64_t total;
  int post = method_is(&req->method, "POST");
  a = query_int(req, 'a');
  b = query_int(req, 'b');
  if (__builtin_add_overflow(a, b, &total))
    return reply(resp, 400, "Bad Request", TEXT, "bad\n");
  if (post) {
    /* A short integer stays on the stack. A buffered body that does
       not fit, and every streamed body, is owned storage from
       muro_http_body_take. body_copy on a stream that does not fit
       would consume bytes, so that path is take only. */
    uint8_t stack[4096];
    uint8_t *heap = NULL;
    const uint8_t *bytes = stack;
    size_t n = 0;
    int64_t extra;
    int rc;
    if (req->body.n == 0 && req->body_in)
      rc = muro_http_body_take(req, &heap, SIZE_MAX, &n);
    else
      rc = muro_http_body_copy(req, stack, sizeof stack, &n);
    if (rc == -2) rc = muro_http_body_take(req, &heap, SIZE_MAX, &n);
    if (rc != 1) {
      free(heap);
      return reply(resp, 400, "Bad Request", TEXT, "bad request\n");
    }
    if (heap) bytes = heap;
    extra = body_int(bytes, n);
    free(heap);
    if (__builtin_add_overflow(total, extra, &total))
      return reply(resp, 400, "Bad Request", TEXT, "bad\n");
  }
  return put_sum(resp, total);
}

static EchoSlot *echo_slot(void) {
  int i;
  for (i = 0; i < ECHO_SLOTS; i++) {
    if (!g_echo[i].live) {
      g_echo[i].live = 1;
      g_echo[i].buf = NULL;
      g_echo[i].n = 0;
      g_echo[i].off = 0;
      return &g_echo[i];
    }
  }
  return NULL;
}

static void echo_end(void *user) {
  EchoSlot *s = user;
  if (!s || !s->live) return;
  free(s->buf);
  s->buf = NULL;
  s->n = 0;
  s->off = 0;
  s->live = 0;
}

static int echo_pull(uint8_t *dst, size_t cap, void *user) {
  EchoSlot *s = user;
  size_t n;
  if (!s || !s->live || !s->buf) return -1;
  if (s->off >= s->n) return 0;
  if (cap == 0) return -1;
  n = s->n - s->off;
  if (n > cap) n = cap;
  if (n > 1048576u) n = 1048576u;
  memcpy(dst, s->buf + s->off, n);
  s->off += n;
  return (int)n;
}

static void echo_shutdown(void) {
  int i;
  for (i = 0; i < ECHO_SLOTS; i++) {
    if (!g_echo[i].live) continue;
    free(g_echo[i].buf);
    g_echo[i].buf = NULL;
    g_echo[i].live = 0;
  }
}

/* 0 ok, -1 allocation, -2 no slot, -3 read. */
static int echo_load(const MuroHttpRequest *req, EchoSlot **out) {
  EchoSlot *s = echo_slot();
  uint8_t *buf = NULL;
  size_t n = 0;
  if (!s) return -2;
  if (muro_http_body_take(req, &buf, SIZE_MAX, &n) != 1) {
    s->live = 0;
    free(buf);
    return req->body.n > 0 ? -1 : -3;
  }
  s->buf = buf;
  s->n = n;
  *out = s;
  return 0;
}

static int echo_body(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  EchoSlot *s = NULL;
  int rc = echo_load(req, &s);
  if (rc == -2) return reply(resp, 503, "Service Unavailable", TEXT, "busy\n");
  if (rc == -3) return reply(resp, 400, "Bad Request", TEXT, "bad request\n");
  if (rc < 0) return reply(resp, 500, "Internal Server Error", TEXT, "error\n");
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = OCTET;
  resp->headers_len = sizeof OCTET - 1;
  resp->pull_user = s;
  resp->pull_end = echo_end;
  if (s->n > ECHO_INLINE_MAX) {
    resp->pull = echo_pull;
    resp->has_length = 1;
    resp->content_length = s->n;
    return 0;
  }
  resp->body = s->buf;
  resp->body_len = s->n;
  return 0;
}

static int spec_headers(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  size_t count = muro_http_header_count(req);
  size_t need = 1;
  size_t n = 0;
  size_t i;
  if (muro_http_body_discard(req) != 1)
    return reply(resp, 400, "Bad Request", TEXT, "bad request\n");
  for (i = 0; i < count; i++) {
    MuroHttpSlice name;
    MuroHttpSlice value;
    if (!muro_http_header_at(req, i, &name, &value)) continue;
    if (need > SIZE_MAX - name.n - value.n - 3)
      return reply(resp, 500, "Internal Server Error", TEXT, "error\n");
    need += name.n + value.n + 3;
  }
  if (need > g_spec_cap) {
    char *np = realloc(g_spec, need);
    if (!np) return reply(resp, 500, "Internal Server Error", TEXT, "error\n");
    g_spec = np;
    g_spec_cap = need;
  }
  for (i = 0; i < count; i++) {
    MuroHttpSlice name;
    MuroHttpSlice value;
    if (!muro_http_header_at(req, i, &name, &value)) continue;
    if (name.n && name.p) {
      memcpy(g_spec + n, name.p, name.n);
      n += name.n;
    }
    g_spec[n++] = ':';
    g_spec[n++] = ' ';
    if (value.n && value.p) {
      memcpy(g_spec + n, value.p, value.n);
      n += value.n;
    }
    g_spec[n++] = '\n';
  }
  g_spec[n] = 0;
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = TEXT;
  resp->headers_len = sizeof TEXT - 1;
  resp->body = (const uint8_t *)g_spec;
  resp->body_len = n;
  return 0;
}

static MuroHttpRouter *g_router;

static int h_base(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  return baseline(req, resp);
}

static int h_pipe(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  return reply(resp, 200, "OK", TEXT, "ok");
}

static int h_echo(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  return echo_body(req, resp);
}

static int h_spec_get(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  return reply(resp, 200, "OK", TEXT, "spec ok");
}

static int h_spec_post(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  return echo_body(req, resp);
}

static int h_spec_opt(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  return reply(resp, 200, "OK", ALLOW_SPEC_ONLY, NULL);
}

static int h_spec_hdr(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  return spec_headers(req, resp);
}

static int h_json(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  MuroHttpSlice sp;
  uint8_t dst[256];
  MuroHttpSlice q;
  int dup = 0;
  int64_t count = 0;
  int64_t m = 0;
  int rc;
  (void)user;
  if (muro_http_param(req, "count", &sp) != 1 || json_arena_i64(sp.p, sp.n, &count) < 0)
    return reply(resp, 400, "Bad Request", TEXT, "bad\n");
  rc = muro_http_query_get(req, "m", dst, sizeof dst, &q, &dup);
  if (rc != 1 || dup || !q.p || json_arena_i64(q.p, q.n, &m) < 0)
    return reply(resp, 400, "Bad Request", TEXT, "bad\n");
  return json_arena_respond(count, m, resp);
}

static int h_bad(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  return reply(resp, 400, "Bad Request", TEXT, "bad\n");
}

static int h_delay(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  MuroHttpSlice sp;
  uint32_t ms = 0;
  int rc;
  (void)user;
  if (muro_http_param(req, "ms", &sp) != 1 || parse_delay(sp.p, sp.n, &ms) < 0)
    return reply(resp, 400, "Bad Request", TEXT, "bad\n");
  rc = put_sum(resp, (int64_t)ms);
  if (rc == 0 && resp->status == 200) resp->delay_ms = ms;
  return rc;
}

static int add_route(unsigned methods, const char *pattern, MuroHttpHandler fn, int deny,
                     const char *headers, const char *body) {
  return muro_http_route(g_router, methods, 0, pattern, fn, NULL, deny, "Method Not Allowed",
                         headers, body);
}

static int build_router(void) {
  g_router = muro_http_router_new();
  if (!g_router) return -1;
  if (add_route(MURO_HTTP_GET | MURO_HTTP_HEAD | MURO_HTTP_POST, "/baseline11", h_base, 405,
                ALLOW_BASE, "method\n") < 0)
    return -1;
  if (add_route(MURO_HTTP_GET | MURO_HTTP_HEAD | MURO_HTTP_POST, "/baseline2", h_base, 405,
                ALLOW_BASE, "method\n") < 0)
    return -1;
  if (add_route(MURO_HTTP_GET, "/pipeline", h_pipe, 405, ALLOW_PIPE, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_POST, "/echo", h_echo, 405, ALLOW_ECHO, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET | MURO_HTTP_HEAD, "/spec", h_spec_get, 405, ALLOW_SPEC, "method\n") < 0)
    return -1;
  if (add_route(MURO_HTTP_POST, "/spec", h_spec_post, 0, NULL, NULL) < 0) return -1;
  if (add_route(MURO_HTTP_OPTIONS, "/spec", h_spec_opt, 0, NULL, NULL) < 0) return -1;
  if (add_route(MURO_HTTP_GET | MURO_HTTP_POST, "/spec/headers", h_spec_hdr, 405, ALLOW_SPEC_HDR,
                "method\n") < 0)
    return -1;
  if (add_route(MURO_HTTP_GET, "/json/:count", h_json, 405, TEXT, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET, "/json", h_bad, 405, TEXT, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET, "/json/", h_bad, 405, TEXT, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET, "/json/*", h_bad, 405, TEXT, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET, "/delay/:ms", h_delay, 405, ALLOW_DELAY, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET, "/delay", h_bad, 405, ALLOW_DELAY, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET, "/delay/", h_bad, 405, ALLOW_DELAY, "method\n") < 0) return -1;
  if (add_route(MURO_HTTP_GET, "/delay/*", h_bad, 405, ALLOW_DELAY, "method\n") < 0) return -1;
  if (muro_http_route(g_router, MURO_HTTP_ANY_METHOD, 0, "/static/*", static_serve_on_req, NULL, 0,
                      NULL, NULL, NULL) < 0)
    return -1;
  muro_http_router_not_found(g_router, 404, "Not Found", TEXT, "not found\n");
  return 0;
}

/* GetSum is always the gRPC example, so a non-gRPC type on that
   path is 415 rather than the router's 404. Any other path whose
   content type the book accepts is a gRPC call too. */
static int grpc_request(const MuroHttpRequest *req) {
  MuroHttpSlice ctype;
  if (getsum_path(req->path.p, req->path.n)) return 1;
  ctype.p = NULL;
  ctype.n = 0;
  if (!muro_http_header_find(req, "content-type", &ctype)) return 0;
  return grpc_isGrpcType(muro__slice_of(ctype.p, ctype.n)) ? 1 : 0;
}

static int grpc_on(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  unsigned slot = g_grpc_at++ % SUM_SLOTS;
  return grpc_reply_fill(req, resp, g_grpc_body[slot], sizeof g_grpc_body[slot], g_grpc_trail[slot],
                         sizeof g_grpc_trail[slot]);
}

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  /* Absolute-form is already path and query. A target that still
     does not start with '/' is not a route. OPTIONS * is answered
     before this handler. */
  if (!req->target.p || req->target.n == 0 || req->target.p[0] != '/')
    return reply(resp, 400, "Bad Request", TEXT, "bad request\n");
  if (grpc_request(req)) return grpc_on(req, resp);
  return muro_http_router_serve(req, resp, g_router);
}

static int parse_port(const char *s, int *out) {
  char *end = NULL;
  long v;
  if (!s || !s[0]) return -1;
  errno = 0;
  v = strtol(s, &end, 10);
  if (errno || !end || *end || v < 1 || v > 65535) return -1;
  *out = (int)v;
  return 0;
}

static int apply_base(int base) {
  int i;
  if (base < 1 || base > 65535 - 3) return -1;
  for (i = 0; i < 4; i++) g_ports[i] = base + i;
  return 0;
}

static int ports_ok(void) {
  int i;
  int j;
  for (i = 0; i < 4; i++) {
    if (g_ports[i] < 1 || g_ports[i] > 65535) return -1;
    for (j = 0; j < i; j++) {
      if (g_ports[i] == g_ports[j]) return -1;
    }
  }
  return 0;
}

static int env_port(const char *name, int *slot) {
  const char *v = getenv(name);
  if (!v) return 0;
  if (parse_port(v, slot) < 0) {
    fprintf(stderr, "%s: bad %s\n", NAME, name);
    return -1;
  }
  return 0;
}

static int parse_workers(const char *s, int *out) {
  char *end = NULL;
  long v;
  if (!s || !s[0]) return -1;
  errno = 0;
  v = strtol(s, &end, 10);
  if (errno || !end || *end || v < 1 || v > WORKER_CAP) return -1;
  *out = (int)v;
  return 0;
}

static int env_workers(const char *name, int *slot) {
  const char *v = getenv(name);
  if (!v) return 0;
  if (parse_workers(v, slot) < 0) {
    fprintf(stderr, "%s: bad %s\n", NAME, name);
    return -1;
  }
  return 0;
}

static int take_path(int *index, int argc, char **argv, const char *flag, const char **dst) {
  if (*index + 1 >= argc || !argv[*index + 1] || !argv[*index + 1][0]) {
    fprintf(stderr, "%s: %s needs a value\n", NAME, flag);
    return -1;
  }
  *dst = argv[++*index];
  return 0;
}

static int wake_open(int fds[2]) {
#if defined(__linux__)
  return pipe2(fds, O_CLOEXEC | O_NONBLOCK);
#else
  int fl;
  if (pipe(fds) < 0) return -1;
  if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(fds[1], F_SETFD, FD_CLOEXEC) < 0) return -1;
  fl = fcntl(fds[0], F_GETFL);
  if (fl < 0 || fcntl(fds[0], F_SETFL, fl | O_NONBLOCK) < 0) return -1;
  fl = fcntl(fds[1], F_GETFL);
  if (fl < 0 || fcntl(fds[1], F_SETFL, fl | O_NONBLOCK) < 0) return -1;
  return 0;
#endif
}

static int readable(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    fprintf(stderr, "%s: cannot open %s: %s\n", NAME, path, strerror(errno));
    return -1;
  }
  fclose(f);
  return 0;
}

static int cpu_count(void) {
  long n;
#if defined(__linux__)
  cpu_set_t set;
  if (sched_getaffinity(0, sizeof set, &set) == 0) {
    int c = CPU_COUNT(&set);
    if (c > 0) return c > WORKER_CAP ? WORKER_CAP : c;
  }
#endif
  n = sysconf(_SC_NPROCESSORS_ONLN);
  if (n < 1) return 1;
  if (n > WORKER_CAP) return WORKER_CAP;
  return (int)n;
}

static void on_parent_signal(int sig) {
  int saved = errno;
  unsigned char b = (unsigned char)sig;
  /* SIGCHLD only wakes the wait loop. SIGINT and SIGTERM request a stop. */
  if (sig == SIGINT || sig == SIGTERM) g_sig = sig;
  if (g_wake[1] >= 0) {
    ssize_t w = write(g_wake[1], &b, 1);
    (void)w;
  }
  errno = saved;
}

static void stop_kids(const pid_t *kids, int n) {
  int i;
  for (i = 0; i < n; i++) {
    if (kids[i] <= 0) continue;
    if (kill(-kids[i], SIGTERM) < 0) kill(kids[i], SIGTERM);
  }
}

static int child_ok(int status, int user_stop) {
  if (!user_stop) return 0;
  if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 1;
  if (WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM) return 1;
  return 0;
}

static void child_cleanup(void) {
  echo_shutdown();
  free(g_spec);
  g_spec = NULL;
  g_spec_cap = 0;
  json_arena_free();
  static_serve_close();
  muro_http_router_free(g_router);
  g_router = NULL;
}

static int run_listener(MuroHttpConfig cfg, int index) {
  int rc;
  cfg.port = g_ports[index];
  cfg.workers = g_workers[index];
  cfg.gzip = g_gzip[index];
  cfg.name = NAME;
  cfg.transport = NULL;
  cfg.h2_prior_only = index == 2 ? 1 : 0;
  if (build_router() < 0) {
    muro_http_router_free(g_router);
    g_router = NULL;
    return 2;
  }
  if (g_tls[index] == 0) {
    cfg.tls_cert = NULL;
    cfg.tls_key = NULL;
  } else if (g_tls[index] == 1) {
    if (muro_http_tls_attach_http11(&cfg) < 0) return 2;
  } else if (muro_http_tls_attach(&cfg) < 0) {
    return 2;
  }
  rc = muro_http_serve(&cfg, on_req, NULL);
  child_cleanup();
  if (rc == -2) return 2;
  return rc == 0 ? 0 : 1;
}

static int supervise(pid_t *kids) {
  int alive[4] = {1, 1, 1, 1};
  int left = 4;
  int user_stop = 0;
  int failed = 0;
  int i;
  while (left > 0) {
    struct pollfd pfd;
    unsigned char buf[32];
    if ((g_sig == SIGINT || g_sig == SIGTERM) && !user_stop) {
      user_stop = 1;
      stop_kids(kids, 4);
      g_sig = 0;
    }
    for (;;) {
      int status = 0;
      pid_t pid = waitpid(-1, &status, WNOHANG);
      if (pid <= 0) break;
      for (i = 0; i < 4; i++) {
        if (kids[i] != pid) continue;
        kids[i] = 0;
        if (alive[i]) {
          alive[i] = 0;
          left--;
        }
        if (!child_ok(status, user_stop)) {
          failed = 1;
          if (!user_stop) {
            user_stop = 1;
            stop_kids(kids, 4);
          }
        }
        break;
      }
    }
    if (left == 0) break;
    pfd.fd = g_wake[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 1000) < 0 && errno != EINTR) {
      failed = 1;
      stop_kids(kids, 4);
    }
    while (g_wake[0] >= 0 && read(g_wake[0], buf, sizeof buf) > 0) {
    }
  }
  return failed ? 1 : 0;
}

int main(int argc, char **argv) {
  MuroHttpConfig cfg;
  const char *dataset = DATASET_DEFAULT;
  const char *static_dir = STATIC_DEFAULT;
  const char *env;
  pid_t kids[4];
  sigset_t block;
  struct sigaction sa;
  int i;
  int rc;

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      usage(stdout);
      return 0;
    }
  }

  g_ports[0] = PORT_H1_DEFAULT;
  g_ports[1] = PORT_TLS_DEFAULT;
  g_ports[2] = PORT_H2C_DEFAULT;
  g_ports[3] = PORT_H2_DEFAULT;
  {
    int def_w = cpu_count();
    for (i = 0; i < 4; i++) g_workers[i] = def_w;
  }

  muro_http_config_init(&cfg);
  cfg.name = NAME;
  cfg.workers = 0;
  cfg.max_conn = 1024;
  if (muro_http_config_env(&cfg) < 0) return 2;
  if (cfg.workers != 0) {
    for (i = 0; i < 4; i++) g_workers[i] = cfg.workers;
  }
  if (env_workers("MURO_HTTP_WORKERS_H1", &g_workers[0]) < 0) return 2;
  if (env_workers("MURO_HTTP_WORKERS_TLS", &g_workers[1]) < 0) return 2;
  if (env_workers("MURO_HTTP_WORKERS_H2C", &g_workers[2]) < 0) return 2;
  if (env_workers("MURO_HTTP_WORKERS_H2", &g_workers[3]) < 0) return 2;

  env = getenv("MURO_HTTP_BASE_PORT");
  if (env) {
    int base = 0;
    if (parse_port(env, &base) < 0 || apply_base(base) < 0) {
      fprintf(stderr, "%s: bad MURO_HTTP_BASE_PORT\n", NAME);
      return 2;
    }
  }
  if (env_port("MURO_HTTP_PORT_H1", &g_ports[0]) < 0) return 2;
  if (env_port("MURO_HTTP_PORT_TLS", &g_ports[1]) < 0) return 2;
  if (env_port("MURO_HTTP_PORT_H2C", &g_ports[2]) < 0) return 2;
  if (env_port("MURO_HTTP_PORT_H2", &g_ports[3]) < 0) return 2;

  env = getenv("MURO_HTTP_DATASET");
  if (env) {
    if (!env[0]) {
      fprintf(stderr, "%s: bad MURO_HTTP_DATASET\n", NAME);
      return 2;
    }
    dataset = env;
  }
  env = getenv("MURO_HTTP_STATIC_DIR");
  if (env && env[0]) static_dir = env;

  for (i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "--port") == 0) {
      fprintf(stderr, "%s: --port is not used; pass --base-port or --port-h1\n", NAME);
      return 2;
    }
    if (strcmp(a, "--dataset") == 0) {
      if (take_path(&i, argc, argv, a, &dataset) < 0) return 2;
      continue;
    }
    if (strcmp(a, "--static-dir") == 0) {
      if (take_path(&i, argc, argv, a, &static_dir) < 0) return 2;
      continue;
    }
    if (strcmp(a, "--cert") == 0) {
      if (take_path(&i, argc, argv, a, &cfg.tls_cert) < 0) return 2;
      continue;
    }
    if (strcmp(a, "--key") == 0) {
      if (take_path(&i, argc, argv, a, &cfg.tls_key) < 0) return 2;
      continue;
    }
    if (strcmp(a, "--base-port") == 0) {
      int base = 0;
      if (i + 1 >= argc || parse_port(argv[i + 1], &base) < 0 || apply_base(base) < 0) {
        fprintf(stderr, "%s: bad --base-port\n", NAME);
        return 2;
      }
      i++;
      continue;
    }
    if (strcmp(a, "--port-h1") == 0 || strcmp(a, "--port-tls") == 0 ||
        strcmp(a, "--port-h2c") == 0 || strcmp(a, "--port-h2") == 0) {
      int slot = 3;
      int port = 0;
      if (strcmp(a, "--port-h1") == 0) slot = 0;
      else if (strcmp(a, "--port-tls") == 0) slot = 1;
      else if (strcmp(a, "--port-h2c") == 0) slot = 2;
      if (i + 1 >= argc || parse_port(argv[i + 1], &port) < 0) {
        fprintf(stderr, "%s: bad %s\n", NAME, a);
        return 2;
      }
      g_ports[slot] = port;
      i++;
      continue;
    }
    if (strcmp(a, "--workers-h1") == 0 || strcmp(a, "--workers-tls") == 0 ||
        strcmp(a, "--workers-h2c") == 0 || strcmp(a, "--workers-h2") == 0) {
      int slot = 3;
      int w = 0;
      if (strcmp(a, "--workers-h1") == 0) slot = 0;
      else if (strcmp(a, "--workers-tls") == 0) slot = 1;
      else if (strcmp(a, "--workers-h2c") == 0) slot = 2;
      if (i + 1 >= argc || parse_workers(argv[i + 1], &w) < 0) {
        fprintf(stderr, "%s: bad %s\n", NAME, a);
        return 2;
      }
      g_workers[slot] = w;
      i++;
      continue;
    }
    rc = muro_http_config_arg(&cfg, &i, argc, argv);
    if (rc == 2) {
      usage(stdout);
      return 0;
    }
    if (rc < 0) return 2;
    if (rc == 1) {
      if (strcmp(a, "--workers") == 0) {
        int j;
        for (j = 0; j < 4; j++) g_workers[j] = cfg.workers;
      }
      continue;
    }
    fprintf(stderr, "%s: unknown argument %s\n", NAME, a);
    usage(stderr);
    return 2;
  }

  for (i = 0; i < 4; i++) {
    if (g_workers[i] < 1) g_workers[i] = 1;
    if (g_workers[i] > WORKER_CAP) g_workers[i] = WORKER_CAP;
  }
  if (!cfg.bind_host) cfg.bind_host = "0.0.0.0";
  if (!cfg.tls_cert) cfg.tls_cert = CERT_DEFAULT;
  if (!cfg.tls_key) cfg.tls_key = KEY_DEFAULT;
  if (ports_ok() < 0) {
    fprintf(stderr, "%s: ports must be distinct and in 1..65535\n", NAME);
    return 2;
  }
  if (json_arena_load(dataset, NAME) < 0) return 2;
  if (static_serve_open(static_dir, NAME) < 0) {
    json_arena_free();
    return 2;
  }
  if (readable(cfg.tls_cert) < 0 || readable(cfg.tls_key) < 0) {
    json_arena_free();
    static_serve_close();
    return 2;
  }

  if (wake_open(g_wake) < 0) {
    fprintf(stderr, "%s: pipe: %s\n", NAME, strerror(errno));
    json_arena_free();
    static_serve_close();
    return 1;
  }
  sigemptyset(&block);
  sigaddset(&block, SIGINT);
  sigaddset(&block, SIGTERM);
  sigaddset(&block, SIGCHLD);
  if (sigprocmask(SIG_BLOCK, &block, &g_oldmask) < 0) {
    fprintf(stderr, "%s: sigprocmask: %s\n", NAME, strerror(errno));
    json_arena_free();
    static_serve_close();
    return 1;
  }
  signal(SIGPIPE, SIG_IGN);
  fflush(stdout);
  fflush(stderr);
  memset(kids, 0, sizeof kids);
#if defined(__linux__)
  /* The supervisor's own PID. A listener compares its parent against
     this, not against 1: when the arena binary is PID 1 of a
     container, its listeners have a parent whose PID is 1, and a
     getppid() == 1 test would take that for a dead parent. */
  parent_pid = getpid();
#endif
  for (i = 0; i < 4; i++) {
    pid_t pid;
    g_child_index = i;
    do {
      pid = fork();
    } while (pid < 0 && errno == EINTR);
    if (pid < 0) {
      fprintf(stderr, "%s: fork: %s\n", NAME, strerror(errno));
      stop_kids(kids, i);
      while (waitpid(-1, NULL, 0) > 0) {
      }
      json_arena_free();
      static_serve_close();
      return 1;
    }
    if (pid == 0) {
      int code;
      if (g_wake[0] >= 0) close(g_wake[0]);
      if (g_wake[1] >= 0) close(g_wake[1]);
      setpgid(0, 0);
#if defined(__linux__)
      prctl(PR_SET_PDEATHSIG, SIGTERM);
      if (getppid() != parent_pid) _exit(1);
#endif
      sigprocmask(SIG_SETMASK, &g_oldmask, NULL);
      code = run_listener(cfg, g_child_index);
      _exit(code);
    }
    kids[i] = pid;
    setpgid(pid, pid);
  }
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_parent_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGCHLD, &sa, NULL);
  sigprocmask(SIG_SETMASK, &g_oldmask, NULL);
  rc = supervise(kids);
  json_arena_free();
  static_serve_close();
  if (g_wake[0] >= 0) close(g_wake[0]);
  if (g_wake[1] >= 0) close(g_wake[1]);
  return rc;
}
