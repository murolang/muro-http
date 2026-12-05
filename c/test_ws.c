/* c/host_ws.c over scripted bytes: no socket. Each case feeds a
   client's bytes (whole, then one octet at a time) and checks what
   the books made the server answer. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "host_ws.h"

static int failures;
static int checks;

#define CHECK(cond, ...)                                                                     \
  do {                                                                                     \
    checks++;                                                                              \
    if (!(cond)) {                                                                         \
      failures++;                                                                          \
      fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                                 \
      fprintf(stderr, __VA_ARGS__);                                                        \
      fprintf(stderr, "\n");                                                               \
    }                                                                                      \
  } while (0)

typedef struct Buf {
  unsigned char *p;
  size_t n, cap;
} Buf;

static void put(Buf *b, const void *p, size_t n) {
  if (b->n + n > b->cap) {
    size_t c = b->cap ? b->cap : 256;
    while (c < b->n + n) c *= 2;
    b->p = realloc(b->p, c);
    if (!b->p) abort();
    b->cap = c;
  }
  if (n) memcpy(b->p + b->n, p, n);
  b->n += n;
}

static void puts_(Buf *b, const char *s) { put(b, s, strlen(s)); }

static const char *UPGRADE = "GET /chat HTTP/1.1\r\n"
                             "Host: server.example.com\r\n"
                             "Upgrade: websocket\r\n"
                             "Connection: Upgrade\r\n"
                             "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                             "Sec-WebSocket-Version: 13\r\n"
                             "\r\n";

/* One client frame. masked 0 sends it unmasked (a violation). rsv
   sets RSV bits. len_form forces the 16- or 64-bit length form. */
static void frame_ex(Buf *b, int fin, int rsv, int op, const void *p, size_t n, int masked,
                     int len_form) {
  unsigned char h[14];
  size_t hn = 0;
  static const unsigned char key[4] = {0x37, 0xfa, 0x21, 0x3d};
  size_t i;
  h[hn++] = (unsigned char)((fin ? 0x80 : 0) | ((rsv & 7) << 4) | (op & 0x0f));
  if (n < 126 && len_form == 0) {
    h[hn++] = (unsigned char)((masked ? 0x80 : 0) | n);
  } else if (n <= 0xffff && len_form != 64) {
    h[hn++] = (unsigned char)((masked ? 0x80 : 0) | 126);
    h[hn++] = (unsigned char)(n >> 8);
    h[hn++] = (unsigned char)n;
  } else {
    h[hn++] = (unsigned char)((masked ? 0x80 : 0) | 127);
    for (i = 0; i < 8; i++) h[hn++] = (unsigned char)((unsigned long long)n >> (56 - 8 * i));
  }
  if (masked) {
    memcpy(h + hn, key, 4);
    hn += 4;
  }
  put(b, h, hn);
  for (i = 0; i < n; i++) {
    unsigned char c = ((const unsigned char *)p)[i];
    if (masked) c ^= key[i & 3];
    put(b, &c, 1);
  }
}

static void frame(Buf *b, int fin, int op, const void *p, size_t n) {
  frame_ex(b, fin, 0, op, p, n, 1, 0);
}

/* A 64-bit length header with declared payload length, followed by
   only n payload octets. Used to test 1009 before buffering. */
static void frame_declared(Buf *b, int fin, int op, unsigned long long declared,
                           const void *p, size_t n) {
  unsigned char h[14];
  size_t hn = 0;
  static const unsigned char key[4] = {0x37, 0xfa, 0x21, 0x3d};
  size_t i;
  h[hn++] = (unsigned char)((fin ? 0x80 : 0) | (op & 0x0f));
  if (declared < 126) {
    h[hn++] = (unsigned char)(0x80 | (unsigned)declared);
  } else if (declared <= 0xffff) {
    h[hn++] = (unsigned char)(0x80 | 126);
    h[hn++] = (unsigned char)(declared >> 8);
    h[hn++] = (unsigned char)declared;
  } else {
    h[hn++] = (unsigned char)(0x80 | 127);
    for (i = 0; i < 8; i++)
      h[hn++] = (unsigned char)(declared >> (56 - 8 * (unsigned)i));
  }
  memcpy(h + hn, key, 4);
  hn += 4;
  put(b, h, hn);
  for (i = 0; i < n; i++) {
    unsigned char c = ((const unsigned char *)p)[i];
    c ^= key[i & 3];
    put(b, &c, 1);
  }
}

/* Close status of frames starting at the first octet (no HTTP head). */
static int close_of(const Buf *b) {
  size_t i = 0, n = b->n;
  const unsigned char *p = b->p;
  int code = -1;
  while (i + 2 <= n) {
    int op = p[i] & 0x0f;
    size_t len = p[i + 1] & 0x7f;
    size_t h = 2;
    if (len == 126) {
      if (i + 4 > n) break;
      len = ((size_t)p[i + 2] << 8) | p[i + 3];
      h = 4;
    } else if (len == 127) {
      size_t k;
      if (i + 10 > n) break;
      len = 0;
      for (k = 0; k < 8; k++) len = (len << 8) | p[i + 2 + k];
      h = 10;
    }
    if (i + h + len > n) break;
    if (op == 8) code = len >= 2 ? (p[i + h] << 8) | p[i + h + 1] : 0;
    else code = -1;
    i += h + len;
  }
  return code;
}

/* What the server did with a script. */
typedef struct Run {
  Buf out;     /* bytes the server queued */
  Buf msgs;    /* every message: op byte, 4-byte length, payload */
  int nmsg;
  int state;
} Run;

static void run_free(Run *r) {
  free(r->out.p);
  free(r->msgs.p);
  memset(r, 0, sizeof *r);
}

static void drain(WsConn *c, Run *r, int echo) {
  WsMessage m;
  size_t n;
  const unsigned char *p;
  while (ws_conn_next(c, &m) == 1) {
    unsigned char hdr[5];
    hdr[0] = (unsigned char)m.op;
    hdr[1] = (unsigned char)(m.n >> 24);
    hdr[2] = (unsigned char)(m.n >> 16);
    hdr[3] = (unsigned char)(m.n >> 8);
    hdr[4] = (unsigned char)m.n;
    put(&r->msgs, hdr, 5);
    put(&r->msgs, m.p, m.n);
    r->nmsg++;
    if (echo) ws_conn_send(c, m.op, m.p, m.n);
  }
  p = ws_conn_out(c, &n);
  if (p) {
    put(&r->out, p, n);
    ws_conn_wrote(c, n);
  }
}

/* step 0 feeds everything at once; otherwise step octets per call. */
static void run_script(const WsConfig *cfg, const Buf *in, size_t step, int eof, Run *r) {
  WsConn c;
  size_t i = 0;
  memset(r, 0, sizeof *r);
  ws_conn_init(&c, cfg);
  if (step == 0) step = in->n ? in->n : 1;
  while (i < in->n) {
    size_t k = in->n - i < step ? in->n - i : step;
    ws_conn_input(&c, in->p + i, k);
    i += k;
    drain(&c, r, 1);
  }
  drain(&c, r, 1);
  if (eof) {
    ws_conn_eof(&c);
    drain(&c, r, 1);
  }
  r->state = c.state;
  ws_conn_free(&c);
}

/* Skip the HTTP response head in out; return the frame bytes. */
static const unsigned char *after_head(const Run *r, size_t *n) {
  size_t i;
  for (i = 0; i + 3 < r->out.n; i++) {
    if (memcmp(r->out.p + i, "\r\n\r\n", 4) == 0) {
      *n = r->out.n - i - 4;
      return r->out.p + i + 4;
    }
  }
  *n = 0;
  return NULL;
}

static int starts_with(const Buf *b, const char *s) {
  size_t n = strlen(s);
  return b->n >= n && memcmp(b->p, s, n) == 0;
}

static int contains(const Buf *b, const char *s) {
  size_t n = strlen(s);
  size_t i;
  for (i = 0; i + n <= b->n; i++)
    if (memcmp(b->p + i, s, n) == 0) return 1;
  return 0;
}

/* The close code of the last frame the server sent, -1 if it is
   not a Close, 0 for an empty Close. */
static int last_close(const Run *r) {
  size_t n;
  const unsigned char *p = after_head(r, &n);
  size_t i = 0;
  int code = -1;
  if (!p) return -1;
  while (i + 2 <= n) {
    int op = p[i] & 0x0f;
    size_t len = p[i + 1] & 0x7f;
    size_t h = 2;
    if (len == 126) {
      len = ((size_t)p[i + 2] << 8) | p[i + 3];
      h = 4;
    } else if (len == 127) {
      size_t k;
      len = 0;
      for (k = 0; k < 8; k++) len = (len << 8) | p[i + 2 + k];
      h = 10;
    }
    if (op == 8) code = len >= 2 ? (p[i + h] << 8) | p[i + h + 1] : 0;
    else code = -1;
    i += h + len;
  }
  return code;
}

/* Both ways of feeding must agree. */
static void both(const char *name, const WsConfig *cfg, const Buf *in, int eof,
                 void (*check)(const char *, const Run *)) {
  Run r;
  char label[128];
  size_t steps[] = {0, 1, 7};
  size_t k;
  for (k = 0; k < sizeof steps / sizeof steps[0]; k++) {
    snprintf(label, sizeof label, "%s/step%zu", name, steps[k]);
    run_script(cfg, in, steps[k], eof, &r);
    check(label, &r);
    run_free(&r);
  }
}

static void ck_accept(const char *name, const Run *r) {
  CHECK(starts_with(&r->out, "HTTP/1.1 101 Switching Protocols\r\n"), "%s: 101", name);
  CHECK(contains(&r->out, "\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
        "%s: accept key", name);
  CHECK(contains(&r->out, "\r\nUpgrade: websocket\r\n"), "%s: upgrade", name);
  CHECK(r->state == WS_OPEN, "%s: open (%d)", name, r->state);
}

static void ck_hello_echo(const char *name, const Run *r) {
  size_t n;
  const unsigned char *p = after_head(r, &n);
  static const unsigned char want[] = {0x81, 0x05, 'H', 'e', 'l', 'l', 'o'};
  CHECK(r->nmsg == 1, "%s: one message (%d)", name, r->nmsg);
  CHECK(p && n >= sizeof want && memcmp(p, want, sizeof want) == 0, "%s: echoed frame", name);
}

static int g_want_code;
static void ck_close(const char *name, const Run *r) {
  CHECK(last_close(r) == g_want_code, "%s: close %d, want %d", name, last_close(r), g_want_code);
  CHECK(r->state == WS_CLOSED, "%s: closed (%d)", name, r->state);
}

static int g_want_status;
static void ck_status(const char *name, const Run *r) {
  char s[32];
  snprintf(s, sizeof s, "HTTP/1.1 %d ", g_want_status);
  CHECK(starts_with(&r->out, s), "%s: want %d, got %.20s", name, g_want_status,
        r->out.n ? (const char *)r->out.p : "(nothing)");
  CHECK(r->state == WS_CLOSED, "%s: closed", name);
}

static const char *g_want_msgs;
static size_t g_want_msgs_n;
static void ck_msgs(const char *name, const Run *r) {
  CHECK(r->msgs.n == g_want_msgs_n && memcmp(r->msgs.p, g_want_msgs, g_want_msgs_n) == 0,
        "%s: messages differ (%zu vs %zu)", name, r->msgs.n, g_want_msgs_n);
}

static void with_close(int code, const char *name, const Buf *in) {
  WsConfig cfg;
  ws_config_init(&cfg);
  g_want_code = code;
  both(name, &cfg, in, 0, ck_close);
}

static void with_status(int status, const char *name, const char *req) {
  WsConfig cfg;
  Buf b = {0};
  ws_config_init(&cfg);
  puts_(&b, req);
  g_want_status = status;
  both(name, &cfg, &b, 0, ck_status);
  free(b.p);
}

int main(void) {
  WsConfig cfg;
  Buf b = {0};
  char key[29];

  ws_config_init(&cfg);

  /* RFC 6455 1.3. */
  CHECK(ws_accept_key((const unsigned char *)"dGhlIHNhbXBsZSBub25jZQ==", 24, key) == 0 &&
            strcmp(key, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0,
        "accept key %s", key);

  /* Handshake, then a masked "Hello" (RFC 6455 5.7). */
  puts_(&b, UPGRADE);
  both("accept", &cfg, &b, 0, ck_accept);
  {
    static const unsigned char hello[] = {0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d,
                                          0x7f, 0x9f, 0x4d, 0x51, 0x58};
    put(&b, hello, sizeof hello);
    both("hello", &cfg, &b, 0, ck_hello_echo);
  }
  b.n = 0;

  /* Fragmented text with a Ping between the fragments (RFC 6455 5.4),
     then binary in the 16- and 64-bit length forms. */
  {
    static const char want[] = "\x01\x00\x00\x00\x0bHello world"
                               "\x02\x00\x00\x01\x2c";
    Buf w = {0};
    unsigned char big[300];
    static unsigned char huge[70000];
    size_t i;
    for (i = 0; i < sizeof big; i++) big[i] = (unsigned char)i;
    for (i = 0; i < sizeof huge; i++) huge[i] = (unsigned char)(i * 7);
    puts_(&b, UPGRADE);
    frame(&b, 0, 1, "Hello", 5);
    frame(&b, 1, 9, "pp", 2);
    frame(&b, 0, 0, " wor", 4);
    frame(&b, 1, 0, "ld", 2);
    frame(&b, 1, 2, big, sizeof big);
    frame(&b, 1, 2, huge, sizeof huge);
    put(&w, want, sizeof want - 1);
    put(&w, big, sizeof big);
    put(&w, "\x02\x00\x01\x11\x70", 5);
    put(&w, huge, sizeof huge);
    g_want_msgs = (const char *)w.p;
    g_want_msgs_n = w.n;
    both("fragments", &cfg, &b, 0, ck_msgs);
    {
      Run r;
      size_t n;
      const unsigned char *p;
      run_script(&cfg, &b, 0, 0, &r);
      p = after_head(&r, &n);
      CHECK(p && n >= 4 && p[0] == 0x8a && p[1] == 2 && p[2] == 'p' && p[3] == 'p',
            "pong carries the ping payload");
      run_free(&r);
    }
    free(w.p);
    b.n = 0;
  }

  /* The 64-bit form of a short length is not minimal: 1002. */
  puts_(&b, UPGRADE);
  frame_ex(&b, 1, 0, 2, "abc", 3, 1, 64);
  with_close(1002, "nonminimal64", &b);
  b.n = 0;

  /* Valid multi-byte text: euro sign split across fragments. */
  {
    static const char want[] = "\x01\x00\x00\x00\x07" "a\xe2\x82\xac" "bcd";
    puts_(&b, UPGRADE);
    frame(&b, 0, 1, "a\xe2", 2);
    frame(&b, 0, 0, "\x82", 1);
    frame(&b, 1, 0, "\xac" "bcd", 4);
    g_want_msgs = want;
    g_want_msgs_n = sizeof want - 1;
    both("utf8-split", &cfg, &b, 0, ck_msgs);
    b.n = 0;
  }

  /* Violations and the code the book answers with. */
  puts_(&b, UPGRADE);
  frame_ex(&b, 1, 0, 1, "hi", 2, 0, 0);
  with_close(1002, "unmasked", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame_ex(&b, 1, 4, 1, "hi", 2, 1, 0);
  with_close(1002, "rsv1", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 3, "x", 1);
  with_close(1002, "reserved-op", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 0x0b, "x", 1);
  with_close(1002, "reserved-control", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 0, 9, "x", 1);
  with_close(1002, "ping-not-fin", &b);
  b.n = 0;

  {
    unsigned char p126[126];
    memset(p126, 'a', sizeof p126);
    puts_(&b, UPGRADE);
    frame(&b, 1, 9, p126, sizeof p126);
    with_close(1002, "ping-126", &b);
    b.n = 0;
  }

  puts_(&b, UPGRADE);
  frame(&b, 1, 0, "x", 1);
  with_close(1002, "unstarted-continuation", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 0, 1, "a", 1);
  frame(&b, 1, 2, "b", 1);
  with_close(1002, "interleaved", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 1, "\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5\xed\xa0\x80", 14);
  with_close(1007, "surrogate", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 1, "\xe2\x82", 2);
  with_close(1007, "truncated-text", &b);
  b.n = 0;

  /* Fail fast: an invalid octet in a frame whose payload has not all
     arrived, and in an unfinished fragmented message. */
  {
    unsigned char big[2000];
    Run r;
    memset(big, 'a', sizeof big);
    big[10] = 0xff;
    puts_(&b, UPGRADE);
    frame(&b, 1, 1, big, sizeof big);
    b.n -= 1000;
    run_script(&cfg, &b, 0, 0, &r);
    CHECK(last_close(&r) == 1007, "fail-fast partial frame: %d", last_close(&r));
    run_free(&r);
    b.n = 0;
    puts_(&b, UPGRADE);
    frame(&b, 0, 1, "ok\xf5", 3);
    run_script(&cfg, &b, 0, 0, &r);
    CHECK(last_close(&r) == 1007, "fail-fast fragment: %d", last_close(&r));
    run_free(&r);
    b.n = 0;
  }

  /* Close payloads. */
  puts_(&b, UPGRADE);
  frame(&b, 1, 8, "\x03\xe8" "bye", 5);
  with_close(1000, "close-1000", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 8, "\x0f\xa0", 2);
  with_close(4000, "close-4000-echoed", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 8, "", 0);
  with_close(0, "close-empty", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 8, "\x03", 1);
  with_close(1002, "close-one-octet", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 8, "\x03\xed", 2);
  with_close(1002, "close-1005", &b);
  b.n = 0;

  puts_(&b, UPGRADE);
  frame(&b, 1, 8, "\x03\xe8\xff", 3);
  with_close(1007, "close-bad-reason", &b);
  b.n = 0;

  /* Nothing after a Close is read. */
  {
    Run r;
    puts_(&b, UPGRADE);
    frame(&b, 1, 8, "\x03\xe8", 2);
    frame(&b, 1, 1, "late", 4);
    run_script(&cfg, &b, 0, 0, &r);
    CHECK(r.nmsg == 0 && last_close(&r) == 1000, "data after close is ignored");
    run_free(&r);
    b.n = 0;
  }

  /* Limits: a frame or a message over max-message is 1009. */
  {
    WsConfig small;
    unsigned char p[64];
    memset(p, 'z', sizeof p);
    ws_config_init(&small);
    small.max_message = 40;
    small.max_frame = 40;
    puts_(&b, UPGRADE);
    frame(&b, 1, 2, p, 41);
    g_want_code = 1009;
    both("frame-too-big", &small, &b, 0, ck_close);
    b.n = 0;
    puts_(&b, UPGRADE);
    frame(&b, 0, 2, p, 30);
    frame(&b, 1, 0, p, 30);
    both("message-too-big", &small, &b, 0, ck_close);
    b.n = 0;

    /* Declared payload over the limit: 1009 as soon as the header is
       parsed, without buffering the trickle that follows. */
    {
      WsConn c;
      WsMessage m;
      Buf in = {0};
      Buf out = {0};
      unsigned char trickle[200];
      size_t cap_up, unread;
      const unsigned char *p;
      size_t n;
      memset(trickle, 'x', sizeof trickle);
      ws_conn_init(&c, &small);
      puts_(&in, UPGRADE);
      ws_conn_input(&c, in.p, in.n);
      CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_OPEN, "open before oversize header");
      p = ws_conn_out(&c, &n);
      if (p) ws_conn_wrote(&c, n);
      cap_up = ws_conn_rbuf_cap(&c);
      in.n = 0;
      frame_declared(&in, 1, 2, 1ULL << 40, trickle, sizeof trickle);
      ws_conn_input(&c, in.p, 14);
      unread = c.rlen - c.rpos;
      CHECK(unread <= 14, "oversize header: only the header is held (%zu)", unread);
      CHECK(ws_conn_rbuf_cap(&c) == cap_up, "oversize header: rbuf cap stayed %zu, now %zu",
            cap_up, ws_conn_rbuf_cap(&c));
      ws_conn_input(&c, in.p + 14, in.n - 14);
      unread = c.rlen - c.rpos;
      CHECK(unread <= 14, "oversize trickle: payload not buffered (%zu)", unread);
      CHECK(ws_conn_rbuf_cap(&c) == cap_up, "oversize trickle: rbuf cap stayed %zu, now %zu",
            cap_up, ws_conn_rbuf_cap(&c));
      CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_CLOSED, "oversize header closes");
      p = ws_conn_out(&c, &n);
      if (p) put(&out, p, n);
      CHECK(close_of(&out) == 1009, "oversize header is 1009, got %d", close_of(&out));
      ws_conn_free(&c);
      free(in.p);
      free(out.p);
    }

    /* Same, one shot: upgrade already done, header plus trickle in one
       input. The payload still must not enter rbuf. */
    {
      WsConn c;
      WsMessage m;
      Buf in = {0};
      Buf out = {0};
      unsigned char trickle[200];
      size_t cap_up, unread;
      const unsigned char *p;
      size_t n;
      memset(trickle, 'y', sizeof trickle);
      ws_conn_init(&c, &small);
      puts_(&in, UPGRADE);
      ws_conn_input(&c, in.p, in.n);
      CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_OPEN, "open before one-shot oversize");
      p = ws_conn_out(&c, &n);
      if (p) ws_conn_wrote(&c, n);
      cap_up = ws_conn_rbuf_cap(&c);
      in.n = 0;
      frame_declared(&in, 1, 2, 1ULL << 40, trickle, sizeof trickle);
      ws_conn_input(&c, in.p, in.n);
      unread = c.rlen - c.rpos;
      CHECK(unread <= 14, "one-shot oversize: only the header is held (%zu)", unread);
      CHECK(ws_conn_rbuf_cap(&c) == cap_up, "one-shot oversize: rbuf cap stayed %zu, now %zu",
            cap_up, ws_conn_rbuf_cap(&c));
      CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_CLOSED, "one-shot oversize closes");
      p = ws_conn_out(&c, &n);
      if (p) put(&out, p, n);
      CHECK(close_of(&out) == 1009, "one-shot oversize is 1009, got %d", close_of(&out));
      ws_conn_free(&c);
      free(in.p);
      free(out.p);
    }

    /* A continuation that would push the message over the limit is
       1009 from the header; its payload is not buffered. */
    {
      WsConn c;
      WsMessage m;
      Buf in = {0};
      Buf out = {0};
      unsigned char p30[30], trickle[80];
      size_t cap_mid, unread;
      const unsigned char *p;
      size_t n;
      memset(p30, 'z', sizeof p30);
      memset(trickle, 'w', sizeof trickle);
      ws_conn_init(&c, &small);
      puts_(&in, UPGRADE);
      frame(&in, 0, 2, p30, 30);
      ws_conn_input(&c, in.p, in.n);
      CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_OPEN, "open after first fragment");
      p = ws_conn_out(&c, &n);
      if (p) ws_conn_wrote(&c, n);
      cap_mid = ws_conn_rbuf_cap(&c);
      in.n = 0;
      frame_declared(&in, 1, 0, 30, trickle, sizeof trickle);
      ws_conn_input(&c, in.p, in.n);
      unread = c.rlen - c.rpos;
      CHECK(unread <= 14, "fragment oversize: only the header is held (%zu)", unread);
      CHECK(ws_conn_rbuf_cap(&c) == cap_mid, "fragment oversize: rbuf cap stayed %zu, now %zu",
            cap_mid, ws_conn_rbuf_cap(&c));
      CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_CLOSED, "fragment oversize closes");
      p = ws_conn_out(&c, &n);
      if (p) put(&out, p, n);
      CHECK(close_of(&out) == 1009, "fragment oversize is 1009, got %d", close_of(&out));
      ws_conn_free(&c);
      free(in.p);
      free(out.p);
    }
  }

  /* An app-initiated close waits for the peer's Close. */
  {
    WsConn c;
    WsMessage m;
    Buf in = {0};
    ws_conn_init(&c, &cfg);
    puts_(&in, UPGRADE);
    ws_conn_input(&c, in.p, in.n);
    CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_OPEN, "open for app close");
    CHECK(ws_conn_close(&c, 1005, NULL, 0) < 0, "1005 may not be sent");
    CHECK(ws_conn_close(&c, 1000, "done", 4) == 0 && c.state == WS_CLOSE_SENT, "close sent");
    CHECK(ws_conn_send(&c, WS_OP_TEXT, (const unsigned char *)"x", 1) < 0, "no send after close");
    in.n = 0;
    frame(&in, 1, 1, "ignored", 7);
    frame(&in, 1, 9, "p", 1);
    frame(&in, 1, 8, "\x03\xe8", 2);
    ws_conn_input(&c, in.p, in.n);
    CHECK(ws_conn_next(&c, &m) == 0, "no message while closing");
    CHECK(c.state == WS_CLOSED && c.peer_closed && c.peer_code == 1000, "peer close seen");
    ws_conn_free(&c);
    free(in.p);
  }

  /* An incomplete request at exactly max_request is 431, and one
     octet under the cap still waits. A complete upgrade of exactly
     max_request is accepted. */
  {
    WsConfig tight;
    WsConn c;
    WsMessage m;
    Buf in = {0};
    const unsigned char *p;
    size_t n;
    const size_t cap = 256;
    const char *head = "GET /chat HTTP/1.1\r\nHost: x";
    ws_config_init(&tight);
    tight.max_request = cap;

    /* max_request - 1, still incomplete: stays in handshake. */
    ws_conn_init(&c, &tight);
    puts_(&in, head);
    while (in.n < cap - 1) put(&in, "y", 1);
    CHECK(in.n == cap - 1, "short request length %zu", in.n);
    CHECK(ws_conn_input(&c, in.p, in.n) == (int)in.n, "accepted max_request-1");
    CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_HANDSHAKE,
          "need-more under the cap stays in handshake (%d)", c.state);
    /* The last octet reaches the cap: 431, no more input accepted. */
    CHECK(ws_conn_input(&c, (const unsigned char *)"z", 1) == 1, "accepted the cap octet");
    CHECK(ws_conn_input(&c, (const unsigned char *)"junk", 4) == 0, "nothing past the cap");
    CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_CLOSED, "closed at exact max_request");
    p = ws_conn_out(&c, &n);
    CHECK(p && n >= 13 && memcmp(p, "HTTP/1.1 431 ", 13) == 0, "431 at exact max_request");
    ws_conn_free(&c);
    free(in.p);
    in.p = NULL;
    in.n = in.cap = 0;

    /* One shot: exactly max_request incomplete octets. */
    ws_conn_init(&c, &tight);
    puts_(&in, head);
    while (in.n < cap) put(&in, "y", 1);
    CHECK(in.n == cap, "one-shot length %zu", in.n);
    CHECK(ws_conn_input(&c, in.p, in.n) == (int)cap, "accepted exact max_request in one shot");
    CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_CLOSED, "one-shot at cap closes");
    p = ws_conn_out(&c, &n);
    CHECK(p && n >= 13 && memcmp(p, "HTTP/1.1 431 ", 13) == 0, "one-shot 431");
    ws_conn_free(&c);
    free(in.p);
    in.p = NULL;
    in.n = in.cap = 0;

    /* A complete upgrade padded to exactly max_request still 101s. */
    ws_conn_init(&c, &tight);
    puts_(&in,
          "GET /chat HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\n"
          "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
          "Sec-WebSocket-Version: 13\r\nX: ");
    while (in.n + 4 < cap) put(&in, "p", 1);
    puts_(&in, "\r\n\r\n");
    CHECK(in.n == cap, "complete upgrade padded to %zu, got %zu", cap, in.n);
    CHECK(ws_conn_input(&c, in.p, in.n) == (int)cap, "accepted complete at cap");
    CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_OPEN, "complete at cap is open (%d)", c.state);
    p = ws_conn_out(&c, &n);
    CHECK(p && n >= 12 && memcmp(p, "HTTP/1.1 101", 12) == 0, "101 at exact max_request");
    ws_conn_free(&c);
    free(in.p);
  }

  /* Handshake refusals: the book's status. */
  with_status(426, "ws-version-8",
              "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n");
  with_status(400, "post",
              "POST / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
              "Content-Length: 0\r\n\r\n");
  with_status(400, "short-key",
              "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              "Sec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Version: 13\r\n\r\n");
  with_status(400, "two-keys",
              "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
  with_status(400, "no-connection-upgrade",
              "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: keep-alive\r\n"
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
  with_status(400, "http10",
              "GET / HTTP/1.0\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
  with_status(400, "malformed", "GET / HTTP/1.1\r\nHost h\r\n\r\n");
  with_status(404, "plain-http", "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  {
    WsConfig plain;
    Run r;
    ws_config_init(&plain);
    plain.http_body = "ws echo\n";
    b.n = 0;
    puts_(&b, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    run_script(&plain, &b, 0, 0, &r);
    CHECK(starts_with(&r.out, "HTTP/1.1 200 OK\r\n") && contains(&r.out, "\r\n\r\nws echo\n"),
          "plain HTTP body");
    run_free(&r);
    b.n = 0;
  }
  /* Header lines joined: Connection on two lines, mixed case. */
  {
    Run r;
    b.n = 0;
    puts_(&b, "GET / HTTP/1.1\r\nhost: h\r\nUPGRADE: WebSocket\r\nConnection: keep-alive\r\n"
              "connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
              "sec-websocket-version: 13\r\n\r\n");
    run_script(&cfg, &b, 0, 0, &r);
    CHECK(starts_with(&r.out, "HTTP/1.1 101 "), "joined fields upgrade");
    run_free(&r);
    b.n = 0;
  }
  /* EOF before a Close: closed, nothing sent after the 101. */
  {
    Run r;
    size_t n;
    puts_(&b, UPGRADE);
    run_script(&cfg, &b, 0, 1, &r);
    CHECK(r.state == WS_CLOSED && after_head(&r, &n) && n == 0, "eof closes quietly");
    run_free(&r);
    b.n = 0;
  }

  free(b.p);

  /* ws_upgrade_off: the main host uses this to decide, at a request
     boundary, whether the bytes already read are a WebSocket upgrade.
     It does not answer the request. */
  {
    const char *up = "GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                     "Sec-WebSocket-Version: 13\r\n\r\n";
    const char *badver = "GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n"
                         "Connection: Upgrade\r\n"
                         "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                         "Sec-WebSocket-Version: 8\r\n\r\n";
    const char *nokey = "GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n"
                        "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n";
    const char *plain = "GET /ws HTTP/1.1\r\nHost: h\r\n\r\n";
    const char *other = "GET /other HTTP/1.1\r\nHost: h\r\n\r\n";
    const char *query = "GET /ws?x=1 HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n";
    char cat[1024];
    size_t un, on, qn;
    unsigned char frame[6] = {0x81, 0x80, 0x37, 0xfa, 0x21, 0x3d};
    un = strlen(up);
    on = strlen(other);
    qn = strlen(query);
    CHECK(ws_upgrade_off(NULL, 0, "/ws") == 0, "empty buffer");
    CHECK(ws_upgrade_off((const uint8_t *)up, un, NULL) == un, "no path");
    CHECK(ws_upgrade_off((const uint8_t *)up, un, "") == un, "empty path");
    CHECK(ws_upgrade_off((const uint8_t *)up, un, "/ws") == 0, "upgrade at 0");
    CHECK(ws_upgrade_off((const uint8_t *)up, un, "/chat") == un, "other path");
    CHECK(ws_upgrade_off((const uint8_t *)plain, strlen(plain), "/ws") == strlen(plain),
          "no upgrade header");
    CHECK(ws_upgrade_off((const uint8_t *)badver, strlen(badver), "/ws") == 0, "bad version still upgrades");
    CHECK(ws_upgrade_off((const uint8_t *)nokey, strlen(nokey), "/ws") == 0, "missing key still upgrades");
    CHECK(ws_upgrade_off((const uint8_t *)up, un - 4, "/ws") == un - 4, "incomplete request");
    CHECK(ws_upgrade_off((const uint8_t *)query, qn, "/ws") == 0, "query path");
    memcpy(cat, other, on);
    memcpy(cat + on, up, un);
    CHECK(ws_upgrade_off((const uint8_t *)cat, on + un, "/ws") == on, "after a keep-alive request");
    memcpy(cat, up, un);
    memcpy(cat + un, frame, sizeof frame);
    CHECK(ws_upgrade_off((const uint8_t *)cat, un + sizeof frame, "/ws") == 0, "frames after the request");
    memcpy(cat, other, on);
    memcpy(cat + on, other, on);
    memcpy(cat + on + on, up, un);
    CHECK(ws_upgrade_off((const uint8_t *)cat, on + on + un, "/ws") == on + on, "two requests then upgrade");
    {
      const char *partial = "GET /ws HTTP/1.1\r\nHost: h\r\n";
      size_t pn = strlen(partial);
      CHECK(ws_upgrade_off((const uint8_t *)partial, pn, "/ws") == pn, "partial headers stay put");
    }
  }

  /* 4 MiB as 64-byte fragments. The ingress scan used to walk every
     buffered frame on each input, which is quadratic in the fragment
     count. With or without ws_conn_next between inputs, the header
     bytes examined stay proportional to the fragment count, and a
     wall clock well under the quadratic time. Interleaved delivery
     also keeps the inbound buffer from growing with the message. */
  {
    enum { CHUNK = 64, NFRAG = (4 * 1024 * 1024) / CHUNK };
    unsigned char *pay = malloc((size_t)NFRAG * CHUNK);
    size_t *foff = malloc((size_t)NFRAG * sizeof(size_t));
    size_t *flen = malloc((size_t)NFRAG * sizeof(size_t));
    int pass;
    Buf frag = {0};
    size_t i;
    CHECK(pay && foff && flen, "fragment fixture allocated");
    if (pay && foff && flen) {
      for (i = 0; i < (size_t)NFRAG * CHUNK; i++) pay[i] = (unsigned char)(i * 131u);
      for (i = 0; i < (size_t)NFRAG; i++) {
        size_t k = CHUNK;
        int fin = i + 1 == (size_t)NFRAG;
        foff[i] = frag.n;
        frame(&frag, fin, i == 0 ? 2 : 0, pay + i * CHUNK, k);
        flen[i] = frag.n - foff[i];
      }
      for (pass = 0; pass < 2; pass++) {
        WsConn c;
        WsMessage m;
        struct timespec t0, t1;
        memset(&m, 0, sizeof m);
        uint64_t scanned0, scanned, ms;
        size_t rpeak = 0;
        int nmsg = 0;
        ws_conn_init(&c, NULL);
        ws_conn_input(&c, (const unsigned char *)UPGRADE, strlen(UPGRADE));
        CHECK(ws_conn_next(&c, &m) == 0 && c.state == WS_OPEN, "fragment pass %d open", pass);
        scanned0 = ws_conn_ingress_scanned(&c);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (i = 0; i < (size_t)NFRAG; i++) {
          int took = ws_conn_input(&c, frag.p + foff[i], flen[i]);
          size_t cap;
          CHECK(took == (int)flen[i], "fragment %zu accepted %d", i, took);
          cap = ws_conn_rbuf_cap(&c);
          if (cap > rpeak) rpeak = cap;
          if (pass == 1) {
            int nx = ws_conn_next(&c, &m);
            if (i + 1 < (size_t)NFRAG) {
              CHECK(nx == 0 && c.state == WS_OPEN, "mid fragment %zu next %d state %d", i, nx,
                    c.state);
            } else if (nx == 1) {
              nmsg++;
            }
          }
        }
        if (pass == 0) {
          while (ws_conn_next(&c, &m) == 1) nmsg++;
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        /* Borrow when the nanosecond field wraps. A raw unsigned cast
           of a negative delta reports a huge duration. */
        {
          time_t dsec = t1.tv_sec - t0.tv_sec;
          long dnsec = t1.tv_nsec - t0.tv_nsec;
          if (dnsec < 0) {
            dsec--;
            dnsec += 1000000000L;
          }
          if (dsec < 0) {
            ms = 0;
          } else {
            ms = (uint64_t)dsec * 1000u + (uint64_t)dnsec / 1000000u;
          }
        }
        scanned = ws_conn_ingress_scanned(&c) - scanned0;
        CHECK(nmsg == 1 && m.n == (size_t)NFRAG * CHUNK && m.p &&
                  memcmp(m.p, pay, m.n) == 0,
              "fragment pass %d message %d len %zu", pass, nmsg, m.n);
        /* A few header parses per fragment. The old scan was about
           nfrag^2 / 2 header walks, thousands of times this budget. */
        CHECK(scanned < (uint64_t)NFRAG * 64u, "fragment pass %d scanned %llu", pass,
              (unsigned long long)scanned);
        CHECK(ms < 8000u, "fragment pass %d took %llu ms", pass, (unsigned long long)ms);
        if (pass == 1) {
          CHECK(rpeak <= 8192, "interleaved rbuf cap %zu", rpeak);
        }
        printf("fragment-ingress pass %d scanned %llu ms %llu rbuf %zu\n", pass,
               (unsigned long long)scanned, (unsigned long long)ms, rpeak);
        ws_conn_free(&c);
      }
    }
    free(pay);
    free(foff);
    free(flen);
    free(frag.p);
  }

  if (failures) {
    fprintf(stderr, "test_ws: %d of %d checks failed\n", failures, checks);
    return 1;
  }
  printf("test_ws: %d checks ok\n", checks);
  return 0;
}
