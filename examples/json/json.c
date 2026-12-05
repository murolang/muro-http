/* HttpArena JSON server. GET /json/{count}?m={multiplier} returns the
   first count items of the dataset with total = price * quantity * m.
   GET /baseline2?a=&b= returns a+b as text/plain. GET /delay/{ms}
   answers ms milliseconds later with ms as text/plain: the handler
   sets delay_ms and the host parks the connection on its timer, so
   one worker carries many waiting requests at once. The dataset is
   loaded once at startup. Each JSON response is serialized from that
   table into g_body. The sum uses g_sum. One worker is one process,
   and the host copies those buffers before the next handler call on
   that worker. A pointer into this stack would dangle. There is no
   cache of (count, m) bodies.

   c/muro-json is plain HTTP. c/muro-json-tls is the same handler
   with ALPN http/1.1 only. The json-tls profile listens on 8081.
   GET /ws with Upgrade: websocket echoes each data message. A TLS
   listener does not serve that upgrade. The dataset parser and
   /json handler live in json_arena.c. */

#include "json_arena.h"
#include "muro_http.h"
#ifdef MURO_HTTP_TLS
#include "host_tls.h"
#endif

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME "muro-json"
#define DATASET_DEFAULT "/data/dataset.json"

static int method_is(const MuroHttpSlice *m, const char *lit) {
  size_t n = strlen(lit);
  return m->p && m->n == n && memcmp(m->p, lit, n) == 0;
}

static int baseline_path(const MuroHttpSlice *path) {
  return path->p && path->n == 10 && memcmp(path->p, "/baseline2", 10) == 0;
}

/* 0 when the query is exactly one a and one b, each a strict integer.
   An empty pair, a missing value, a duplicate, or any other key is -1. */
static int query_ab(const MuroHttpSlice *q, int64_t *a, int64_t *b) {
  const uint8_t *p;
  size_t n;
  size_t i = 0;
  int got_a = 0;
  int got_b = 0;
  if (!q || !q->p || q->n == 0) return -1;
  p = q->p;
  n = q->n;
  /* A trailing separator is an empty pair. */
  if (p[n - 1] == '&') return -1;
  while (i < n) {
    size_t start = i;
    size_t eq;
    size_t end;
    int64_t v;
    while (i < n && p[i] != '&') i++;
    end = i;
    if (i < n && p[i] == '&') i++;
    if (end == start) return -1;
    eq = start;
    while (eq < end && p[eq] != '=') eq++;
    if (eq == end || eq != start + 1) return -1;
    if (json_arena_i64(p + eq + 1, end - (eq + 1), &v) < 0) return -1;
    if (p[start] == 'a') {
      if (got_a) return -1;
      *a = v;
      got_a = 1;
    } else if (p[start] == 'b') {
      if (got_b) return -1;
      *b = v;
      got_b = 1;
    } else {
      return -1;
    }
  }
  return (got_a && got_b) ? 0 : -1;
}

static int reply(MuroHttpResponse *resp, int status, const char *reason, const char *type,
                 const char *body) {
  resp->status = status;
  resp->reason = reason;
  resp->reason_len = strlen(reason);
  resp->headers = type;
  resp->headers_len = strlen(type);
  resp->body = (const uint8_t *)body;
  resp->body_len = strlen(body);
  return 0;
}

/* Decimal a+b, no newline. The host copies g_sum before the next call. */
static char g_sum[32];

static int baseline2(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  static const char text_type[] = "Content-Type: text/plain\r\n";
  int64_t a = 0;
  int64_t b = 0;
  int64_t total = 0;
  int n;
  if (!method_is(&req->method, "GET")) {
    return reply(resp, 405, "Method Not Allowed", text_type, "method\n");
  }
  if (query_ab(&req->query, &a, &b) < 0 || __builtin_add_overflow(a, b, &total)) {
    return reply(resp, 400, "Bad Request", text_type, "bad\n");
  }
  n = snprintf(g_sum, sizeof g_sum, "%" PRId64, total);
  if (n < 0 || (size_t)n >= sizeof g_sum) {
    return reply(resp, 500, "Internal Server Error", text_type, "error\n");
  }
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = text_type;
  resp->headers_len = sizeof text_type - 1;
  resp->body = (const uint8_t *)g_sum;
  resp->body_len = (size_t)n;
  return 0;
}

static int delay_path(const MuroHttpSlice *path) {
  return path->p && path->n > 7 && memcmp(path->p, "/delay/", 7) == 0;
}

/* Decimal ms, no newline. The host copies g_delay before the next call. */
static char g_delay[24];

/* GET /delay/{ms}: ms is a plain decimal 0..MURO_HTTP_DELAY_MAX_MS.
   The body is that number. 0 answers at once. */
static int delay(const MuroHttpRequest *req, MuroHttpResponse *resp) {
  static const char text_type[] = "Content-Type: text/plain\r\n";
  const uint8_t *d = req->path.p + 7;
  size_t dn = req->path.n - 7;
  uint64_t ms = 0;
  size_t i;
  int n;
  if (!method_is(&req->method, "GET")) {
    return reply(resp, 405, "Method Not Allowed", text_type, "method\n");
  }
  if (dn == 0 || dn > 9) return reply(resp, 400, "Bad Request", text_type, "bad\n");
  for (i = 0; i < dn; i++) {
    if (d[i] < '0' || d[i] > '9') return reply(resp, 400, "Bad Request", text_type, "bad\n");
    ms = ms * 10u + (uint64_t)(d[i] - '0');
  }
  if (ms > MURO_HTTP_DELAY_MAX_MS) return reply(resp, 400, "Bad Request", text_type, "bad\n");
  n = snprintf(g_delay, sizeof g_delay, "%" PRIu64, ms);
  if (n < 0 || (size_t)n >= sizeof g_delay) {
    return reply(resp, 500, "Internal Server Error", text_type, "error\n");
  }
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->headers = text_type;
  resp->headers_len = sizeof text_type - 1;
  resp->body = (const uint8_t *)g_delay;
  resp->body_len = (size_t)n;
  resp->delay_ms = (uint32_t)ms;
  return 0;
}

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  static const char text_type[] = "Content-Type: text/plain\r\n";
  (void)user;
  if (baseline_path(&req->path)) return baseline2(req, resp);
  if (delay_path(&req->path)) return delay(req, resp);
  if (json_arena_dispatch(req, resp)) return 0;
  return reply(resp, 404, "Not Found", text_type, "missing\n");
}

/* One data frame, same opcode, same bytes. Ping and Close stay in the host. */
static void json_ws_echo(int op, const uint8_t *p, size_t n, MuroHttpWsSend send, void *ws,
                         void *user) {
  (void)user;
  if (send) (void)send(ws, op, p, n);
}

static void dataset_usage(FILE *out) {
  fputs("  --dataset PATH         50-item JSON dataset. default /data/dataset.json\n"
        "\n"
        "MURO_HTTP_DATASET is used when --dataset is absent.\n"
        "GET /json/{count}?m={multiplier} returns the first count items\n"
        "(count is 1..50). Each item keeps the dataset fields and adds\n"
        "total = price * quantity * m. The body is {\"items\":[...],\"count\":N}\n"
        "with Content-Type: application/json, serialized for that request.\n"
        "A missing or unusable count or m is 400. Any other method on\n"
        "/json is 405. GET /baseline2?a=&b= returns a+b as text/plain\n"
        "with no newline. a and b use the same integer rules as m, the\n"
        "query has exactly those two keys, and a missing value, any\n"
        "other key, a duplicate, an empty pair, or a sum that does not\n"
        "fit in 64 bits is 400. Any other method on /baseline2 is 405.\n"
        "GET /delay/{ms} answers ms milliseconds later with ms as\n"
        "text/plain and no newline. ms is decimal digits, 0..600000;\n"
        "anything else is 400. Any other method on /delay is 405.\n"
        "Any other path is 404. GET /ws with Upgrade: websocket echoes\n"
        "each text or binary message as one frame of the same opcode.\n"
        "That path is /ws unless --ws-path or MURO_HTTP_WS_PATH sets\n"
        "another. The same request without the upgrade is 404. A TLS\n"
        "listener does not serve the upgrade. The json-tls profile uses\n"
        "the TLS build on port 8081 with --tls-cert and --tls-key. That\n"
        "build offers ALPN http/1.1 only.\n",
        out);
}

/* 0 ok, -1 error. Removes --dataset from the argv config_parse sees. */
static int filter_args(int argc, char **argv, const char **dataset, int *outc, char ***outv) {
  const char *env;
  char **nv;
  int i;
  int j = 0;
  *dataset = DATASET_DEFAULT;
  env = getenv("MURO_HTTP_DATASET");
  if (env) {
    if (!env[0]) {
      fprintf(stderr, "%s: bad MURO_HTTP_DATASET\n", NAME);
      return -1;
    }
    *dataset = env;
  }
  nv = calloc((size_t)argc + 1, sizeof(char *));
  if (!nv) {
    fprintf(stderr, "%s: out of memory\n", NAME);
    return -1;
  }
  for (i = 0; i < argc; i++) {
    if (i > 0 && strcmp(argv[i], "--dataset") == 0) {
      if (i + 1 >= argc || !argv[i + 1] || !argv[i + 1][0]) {
        fprintf(stderr, "%s: --dataset needs a path\n", NAME);
        free(nv);
        return -1;
      }
      *dataset = argv[++i];
      continue;
    }
    nv[j++] = argv[i];
  }
  nv[j] = NULL;
  *outc = j;
  *outv = nv;
  return 0;
}


int main(int argc, char **argv) {
  MuroHttpConfig cfg;
  const char *dataset = NULL;
  char **av = NULL;
  int ac = 0;
  int rc;
  if (filter_args(argc, argv, &dataset, &ac, &av) < 0) return 2;
  muro_http_config_init(&cfg);
  cfg.name = NAME;
  rc = muro_http_config_parse(&cfg, ac, av);
  free(av);
  if (rc > 0) {
    dataset_usage(stdout);
    return 0;
  }
  if (rc < 0) return 2;
  if (!cfg.ws_path) cfg.ws_path = "/ws";
  cfg.ws_on_message = json_ws_echo;
  if (json_arena_load(dataset, NAME) < 0) return 2;
#ifdef MURO_HTTP_TLS
  if (muro_http_tls_attach_http11(&cfg) < 0) {
    json_arena_free();
    return 2;
  }
#endif
  rc = muro_http_serve(&cfg, on_req, NULL);
  json_arena_free();
  if (rc == -2) return 2;
  return rc == 0 ? 0 : 1;
}
