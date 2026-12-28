/* The HTTP/2 host: allocation failures and the concurrent stream
   limit. MURO_H2_TEST_HOOKS is set only on the host object this file
   links. An allocation failure must queue GOAWAY INTERNAL_ERROR and
   leave nothing allocated after free. */

#include "host_h2.h"
#include "host_date.h"
#include "hpack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long checks;
static int failures;

#define CHECK(cond, ...)                                                  \
  do {                                                                    \
    checks++;                                                             \
    if (!(cond)) {                                                        \
      failures++;                                                         \
      if (failures <= 40) {                                               \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);              \
        fprintf(stderr, __VA_ARGS__);                                     \
        fputc('\n', stderr);                                              \
      }                                                                   \
    }                                                                     \
  } while (0)

static const uint8_t PREFACE[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

static int handle(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  resp->status = 200;
  resp->headers = "content-type: text/plain\r\n";
  resp->headers_len = strlen(resp->headers);
  resp->body = (const uint8_t *)"hello\n";
  resp->body_len = 6;
  return 0;
}

static size_t put_frame(uint8_t *d, size_t cap, uint8_t ty, uint8_t flags, uint32_t sid,
                        const uint8_t *p, size_t n) {
  size_t i;
  if (n > 0xffffffu || 9 + n > cap) return 0;
  d[0] = (uint8_t)(n >> 16);
  d[1] = (uint8_t)(n >> 8);
  d[2] = (uint8_t)n;
  d[3] = ty;
  d[4] = flags;
  d[5] = (uint8_t)(sid >> 24);
  d[6] = (uint8_t)(sid >> 16);
  d[7] = (uint8_t)(sid >> 8);
  d[8] = (uint8_t)sid;
  for (i = 0; i < n; i++) d[9 + i] = p[i];
  return 9 + n;
}

static int goaway_code(const uint8_t *p, size_t n, uint32_t *code) {
  size_t i = 0;
  int saw = 0;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    if (i + 9 + len > n) return saw;
    if (p[i + 3] == 7 && len >= 8) {
      size_t o = i + 9;
      *code = ((uint32_t)p[o + 4] << 24) | ((uint32_t)p[o + 5] << 16) | ((uint32_t)p[o + 6] << 8) |
              (uint32_t)p[o + 7];
      saw = 1;
    }
    i += 9 + len;
  }
  return saw;
}

static int headers_on(const uint8_t *p, size_t n, uint32_t sid) {
  size_t i = 0;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint32_t id;
    if (i + 9 + len > n) return 0;
    id = ((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) | ((uint32_t)p[i + 7] << 8) |
         (uint32_t)p[i + 8];
    if (p[i + 3] == 1 && (id & 0x7fffffffu) == sid) return 1;
    i += 9 + len;
  }
  return 0;
}

static int contains(const uint8_t *p, size_t n, const char *s) {
  size_t m = strlen(s);
  size_t i;
  if (m > n) return 0;
  for (i = 0; i + m <= n; i++) {
    if (memcmp(p + i, s, m) == 0) return 1;
  }
  return 0;
}

/* Indexed GET, https, without-indexing authority, indexed "/". */
static const uint8_t GET_BLOCK[] = {0x82, 0x87, 0x01, 0x09, '1', '2', '7', '.', '0', '.',
                                    '0', '.', '1', 0x84};

/* Incremental :method GET. One dynamic insert. */
static const uint8_t INC_BLOCK[] = {0x42, 0x03, 'G', 'E', 'T'};

/* POST https authority /echo, no dynamic insert. */
static const uint8_t POST_BLOCK[] = {0x83, 0x87, 0x01, 0x09, '1', '2', '7', '.', '0', '.',
                                     '0', '.', '1', 0x04, 0x05, '/', 'e', 'c', 'h', 'o'};

/* Literal without indexing, Huffman name and value "a" (5-bit code
   00011 plus EOS padding 111). The first allocation in decode is the
   Huffman output buffer, not a static-table copy. */
static const uint8_t HUFF_BLOCK[] = {0x00, 0x81, 0x1f, 0x81, 0x1f};

static size_t preface_settings(uint8_t *b, size_t cap) {
  size_t n = 0;
  if (cap < sizeof PREFACE - 1) return 0;
  memcpy(b, PREFACE, sizeof PREFACE - 1);
  n = sizeof PREFACE - 1;
  return n + put_frame(b + n, cap - n, 4, 0, 0, NULL, 0);
}

static void expect_internal(HostH2 *c, const char *what) {
  const uint8_t *p;
  size_t n = 0;
  uint32_t code = 0;
  p = host_h2_pending(c, &n);
  CHECK(host_h2_closing(c), "%s did not close", what);
  CHECK(!host_h2_want_read(c), "%s still wants read", what);
  CHECK(p && goaway_code(p, n, &code) && code == 2, "%s goaway %u (have frame %d)", what,
        (unsigned)code, p ? 1 : 0);
  CHECK(host_h2_input(c, NULL, 0) < 0, "%s accepted more input", what);
}

static void test_dyn_decode_oom(void) {
  uint8_t b[256];
  size_t n;
  HostH2 *c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (!c) return;
  n = preface_settings(b, sizeof b);
  n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, INC_BLOCK, sizeof INC_BLOCK);
  host_h2_test_fail_dyn(1);
  CHECK(host_h2_input(c, b, n) < 0, "decode oom input");
  expect_internal(c, "decode oom");
  host_h2_free(c);
}

static void test_dyn_encode_oom(void) {
  uint8_t b[256];
  size_t n;
  HostH2 *c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (!c) return;
  n = preface_settings(b, sizeof b);
  n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
  host_h2_test_fail_dyn(1);
  CHECK(host_h2_input(c, b, n) < 0, "encode oom input");
  expect_internal(c, "encode oom");
  host_h2_free(c);
}

static void test_body_oom(void) {
  uint8_t b[256];
  size_t n;
  static const uint8_t payload[] = {'h', 'i'};
  HostH2 *c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (!c) return;
  n = preface_settings(b, sizeof b);
  n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
  n += put_frame(b + n, sizeof b - n, 0, 0x01, 1, payload, sizeof payload);
  host_h2_test_fail_body(1);
  CHECK(host_h2_input(c, b, n) < 0, "body oom input");
  expect_internal(c, "body oom");
  host_h2_free(c);
}

static void test_body_cap_stays_up(void) {
  uint8_t b[256];
  size_t n;
  static const uint8_t payload[16] = {'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h',
                                      'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p'};
  const uint8_t *p;
  size_t pn = 0;
  uint32_t code = 99;
  HostH2 *c = host_h2_new(handle, NULL, 8, 0);
  CHECK(c != NULL, "alloc");
  if (!c) return;
  n = preface_settings(b, sizeof b);
  n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
  n += put_frame(b + n, sizeof b - n, 0, 0x01, 1, payload, sizeof payload);
  CHECK(host_h2_input(c, b, n) == 0, "over max closed the connection");
  CHECK(!host_h2_closing(c), "over max set closing");
  p = host_h2_pending(c, &pn);
  CHECK(p && contains(p, pn, "413"), "missing 413");
  CHECK(!(p && goaway_code(p, pn, &code)), "over max sent goaway %u", (unsigned)code);
  n = put_frame(b, sizeof b, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
  CHECK(host_h2_input(c, b, n) == 0, "next stream failed");
  p = host_h2_pending(c, &pn);
  CHECK(p && headers_on(p, pn, 3), "no response on stream 3");
  CHECK(!host_h2_closing(c), "next stream closed the connection");
  host_h2_free(c);
}

static void feed_get_oom(void (*fail)(int), int n, const char *what) {
  uint8_t b[256];
  size_t len;
  HostH2 *c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (!c) return;
  len = preface_settings(b, sizeof b);
  len += put_frame(b + len, sizeof b - len, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
  fail(n);
  CHECK(host_h2_input(c, b, len) < 0, "%s input", what);
  expect_internal(c, what);
  fail(0);
  host_h2_free(c);
}

static void test_copy_oom(void) {
  /* Indexed :method GET is the first field; take_index copies it. */
  feed_get_oom(host_h2_test_fail_copy, 1, "copy oom");
}

static void test_huff_oom(void) {
  uint8_t b[256];
  size_t n;
  HostH2 *c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (!c) return;
  n = preface_settings(b, sizeof b);
  n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, HUFF_BLOCK, sizeof HUFF_BLOCK);
  host_h2_test_fail_copy(1);
  CHECK(host_h2_input(c, b, n) < 0, "huff oom input");
  expect_internal(c, "huff oom");
  host_h2_test_fail_copy(0);
  host_h2_free(c);
}

static void test_h1_oom(void) {
  feed_get_oom(host_h2_test_fail_h1, 1, "h1 oom");
}

static void test_resp_header_oom(void) {
  feed_get_oom(host_h2_test_fail_resp, 1, "resp header oom");
}

static void test_resp_body_oom(void) {
  /* The handler copies headers first, then the body. n=2 must skip
     the header malloc and fail the body dup, which also frees the
     copied headers. A "fail the next n" hook would stop on the
     header malloc and leave the counter at 1. */
  uint8_t b[256];
  size_t len;
  HostH2 *c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (!c) return;
  len = preface_settings(b, sizeof b);
  len += put_frame(b + len, sizeof b - len, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
  host_h2_test_fail_resp(2);
  CHECK(host_h2_input(c, b, len) < 0, "resp body oom input");
  expect_internal(c, "resp body oom");
  CHECK(host_h2_test_fail_resp_left() == 0, "resp body oom stopped on the header copy");
  host_h2_test_fail_resp(0);
  host_h2_free(c);
}


/* Value of SETTINGS id in the first non-ACK SETTINGS frame, or -1. */
static long settings_value(const uint8_t *p, size_t n, unsigned id) {
  size_t i = 0;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    if (i + 9 + len > n) return -1;
    if (p[i + 3] == 4 && !(p[i + 4] & 1)) {
      size_t o;
      for (o = i + 9; o + 6 <= i + 9 + len; o += 6) {
        if ((unsigned)((p[o] << 8) | p[o + 1]) == id)
          return (long)(((unsigned long)p[o + 2] << 24) | ((unsigned long)p[o + 3] << 16) |
                        ((unsigned long)p[o + 4] << 8) | (unsigned long)p[o + 5]);
      }
      return -1;
    }
    i += 9 + len;
  }
  return -1;
}

/* RST_STREAM code for sid, or -1 when none was sent. */
static long rst_code(const uint8_t *p, size_t n, uint32_t sid) {
  size_t i = 0;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint32_t id;
    if (i + 9 + len > n) return -1;
    id = ((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) | ((uint32_t)p[i + 7] << 8) |
         (uint32_t)p[i + 8];
    if (p[i + 3] == 3 && len == 4 && id == sid) {
      return (long)(((unsigned long)p[i + 9] << 24) | ((unsigned long)p[i + 10] << 16) |
                    ((unsigned long)p[i + 11] << 8) | (unsigned long)p[i + 12]);
    }
    i += 9 + len;
  }
  return -1;
}

static void test_streams_advertised(void) {
  static const int want[] = {0, 1, 4, 100, 256};
  size_t k;
  for (k = 0; k < sizeof want / sizeof want[0]; k++) {
    HostH2 *c = host_h2_new(handle, NULL, 1024, want[k]);
    const uint8_t *p;
    size_t n = 0;
    long adv;
    CHECK(c != NULL, "alloc %d", want[k]);
    if (!c) continue;
    p = host_h2_pending(c, &n);
    adv = p ? settings_value(p, n, 3) : -1;
    CHECK(adv == (want[k] ? want[k] : HOST_H2_DEFAULT_STREAMS), "advertised %ld for %d", adv,
          want[k]);
    host_h2_free(c);
  }
  CHECK(HOST_H2_DEFAULT_STREAMS == 100, "default is 100");
}

static void test_streams_range(void) {
  HostH2 *c;
  CHECK(host_h2_new(handle, NULL, 1024, -1) == NULL, "negative accepted");
  CHECK(host_h2_new(handle, NULL, 1024, 257) == NULL, "257 accepted");
  CHECK(host_h2_new(handle, NULL, 1024, 1 << 30) == NULL, "huge accepted");
  c = host_h2_new(handle, NULL, 1024, 1);
  CHECK(c != NULL, "1 refused");
  host_h2_free(c);
  c = host_h2_new(handle, NULL, 1024, HOST_H2_MAX_STREAMS);
  CHECK(c != NULL, "max refused");
  host_h2_free(c);
}

/* max streams opened in one burst are served. The next is refused with
   REFUSED_STREAM, nothing else is reset, and the connection stays up.
   Once the burst has been answered the slots are free again. */
static void test_streams_cap(int max) {
  static uint8_t b[32768];
  HostH2 *c = host_h2_new(handle, NULL, 1024, max);
  const uint8_t *p;
  size_t n = 0, len;
  uint32_t sid;
  uint32_t last = 2 * (uint32_t)max + 1;
  uint32_t i;
  CHECK(c != NULL, "alloc %d", max);
  if (!c) return;
  len = preface_settings(b, sizeof b);
  for (i = 0; i <= (uint32_t)max; i++) {
    sid = 2 * i + 1;
    len += put_frame(b + len, sizeof b - len, 1, 0x05, sid, GET_BLOCK, sizeof GET_BLOCK);
  }
  CHECK(host_h2_input(c, b, len) == 0, "burst of %d closed the connection", max + 1);
  p = host_h2_pending(c, &n);
  CHECK(p != NULL, "no output for %d", max);
  if (p) {
    uint32_t refused = 0, served = 0;
    CHECK(rst_code(p, n, last) == 7, "stream %u rst %ld for cap %d", (unsigned)last,
          rst_code(p, n, last), max);
    for (i = 0; i < (uint32_t)max; i++) {
      sid = 2 * i + 1;
      if (headers_on(p, n, sid)) served++;
      if (rst_code(p, n, sid) >= 0) refused++;
    }
    CHECK(served == (uint32_t)max, "served %u of %d", (unsigned)served, max);
    CHECK(refused == 0, "%u streams under the cap were reset", (unsigned)refused);
    CHECK(!headers_on(p, n, last), "refused stream %u got a response", (unsigned)last);
    CHECK(!host_h2_closing(c), "cap %d queued a goaway", max);
  }
  host_h2_consume(c, n);
  len = put_frame(b, sizeof b, 1, 0x05, last + 2, GET_BLOCK, sizeof GET_BLOCK);
  CHECK(host_h2_input(c, b, len) == 0, "stream after the burst, cap %d", max);
  p = host_h2_pending(c, &n);
  CHECK(p && headers_on(p, n, last + 2) && rst_code(p, n, last + 2) < 0,
        "stream after the burst was not served, cap %d", max);
  host_h2_free(c);
}

/* Header block memos. A repeated block is only taken from the memo
   on the same HPACK table, and a response block only for the same
   status, content-length, date, and header lines. */

static int memo_status = 200;
static const char *memo_body = "hello\n";
static const char *memo_headers = "content-type: text/plain\r\n";

/* Answers with the request path as the body, or memo_body when the
   path is "/". */
static int memo_handle(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  resp->status = memo_status;
  resp->headers = memo_headers;
  resp->headers_len = strlen(memo_headers);
  if (req->path.n == 1) {
    resp->body = (const uint8_t *)memo_body;
    resp->body_len = strlen(memo_body);
  } else {
    resp->body = req->path.p;
    resp->body_len = req->path.n;
  }
  return 0;
}

/* Payload of the first frame of type ty on sid, or NULL. */
static const uint8_t *frame_on(const uint8_t *p, size_t n, uint8_t ty, uint32_t sid, size_t *len_out) {
  size_t i = 0;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint32_t id;
    if (i + 9 + len > n) return NULL;
    id = ((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) | ((uint32_t)p[i + 7] << 8) |
         (uint32_t)p[i + 8];
    if (p[i + 3] == ty && (id & 0x7fffffffu) == sid) {
      *len_out = len;
      return p + i + 9;
    }
    i += 9 + len;
  }
  return NULL;
}

static int body_is(const uint8_t *p, size_t n, uint32_t sid, const char *want) {
  size_t len = 0;
  const uint8_t *d = frame_on(p, n, 0, sid, &len);
  return d && len == strlen(want) && memcmp(d, want, len) == 0;
}

/* Send one END_STREAM HEADERS block on sid and leave its output in
   out and out_n. The previous output is consumed first. */
static int send_block(HostH2 *c, uint32_t sid, const uint8_t *blk, size_t bn, const uint8_t **out,
                      size_t *out_n) {
  static uint8_t b[4096];
  size_t n = 0;
  int rc;
  (void)host_h2_pending(c, &n);
  host_h2_consume(c, n);
  n = put_frame(b, sizeof b, 1, 0x05, sid, blk, bn);
  rc = host_h2_input(c, b, n);
  *out = host_h2_pending(c, out_n);
  return rc;
}

static HostH2 *memo_conn(void) {
  uint8_t b[256];
  size_t n;
  HostH2 *c = host_h2_new(memo_handle, NULL, 1024, 0);
  if (!c) return NULL;
  n = preface_settings(b, sizeof b);
  if (host_h2_input(c, b, n) < 0) {
    host_h2_free(c);
    return NULL;
  }
  return c;
}

/* GET https authority, then :path with incremental indexing. */
#define REQ_HEAD 0x82, 0x87, 0x01, 0x09, '1', '2', '7', '.', '0', '.', '0', '.', '1'
static const uint8_t INS_A[] = {REQ_HEAD, 0x44, 0x02, '/', 'a'};
static const uint8_t INS_B[] = {REQ_HEAD, 0x44, 0x02, '/', 'b'};
/* :path is dynamic index 62, the newest entry, or 63. */
static const uint8_t DYN_PATH[] = {REQ_HEAD, 0xbe};
static const uint8_t DYN_PATH2[] = {REQ_HEAD, 0xbf};
/* Size update to 0 (empties the table), back to 4096, then GET /. */
static const uint8_t EMPTY_TABLE[] = {0x20, 0x3f, 0xe1, 0x1f, REQ_HEAD, 0x84};
/* An uppercase field name, a stream error (RFC 9113 8.2.1). */
static const uint8_t UPPER[] = {REQ_HEAD, 0x84, 0x00, 0x01, 'X', 0x01, 'y'};

static void test_request_memo_insert(void) {
  const uint8_t *p;
  size_t n;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  CHECK(send_block(c, 1, INS_A, sizeof INS_A, &p, &n) == 0 && body_is(p, n, 1, "/a"), "insert /a");
  CHECK(send_block(c, 3, DYN_PATH, sizeof DYN_PATH, &p, &n) == 0 && body_is(p, n, 3, "/a"),
        "index 62 is /a");
  CHECK(send_block(c, 5, DYN_PATH, sizeof DYN_PATH, &p, &n) == 0 && body_is(p, n, 5, "/a"),
        "repeat on the same table is /a");
  /* The same octets after an insert name a different entry. */
  CHECK(send_block(c, 7, INS_B, sizeof INS_B, &p, &n) == 0 && body_is(p, n, 7, "/b"), "insert /b");
  CHECK(send_block(c, 9, DYN_PATH, sizeof DYN_PATH, &p, &n) == 0 && body_is(p, n, 9, "/b"),
        "after an insert index 62 is /b, not the memo's /a");
  host_h2_free(c);
  /* A block that inserts is decoded, and inserts, every time. */
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  CHECK(send_block(c, 1, INS_A, sizeof INS_A, &p, &n) == 0, "insert /a");
  CHECK(send_block(c, 3, INS_A, sizeof INS_A, &p, &n) == 0, "insert /a again");
  CHECK(send_block(c, 5, DYN_PATH2, sizeof DYN_PATH2, &p, &n) == 0 && body_is(p, n, 5, "/a"),
        "the repeated insert did not reach the table");
  host_h2_free(c);
}

static void test_request_memo_evict(void) {
  const uint8_t *p;
  size_t n;
  uint32_t code = 0;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  CHECK(send_block(c, 1, INS_A, sizeof INS_A, &p, &n) == 0, "insert /a");
  CHECK(send_block(c, 3, DYN_PATH, sizeof DYN_PATH, &p, &n) == 0 && body_is(p, n, 3, "/a"),
        "index 62 is /a");
  /* A size update evicts every entry. Index 62 no longer exists, so
     the repeated block is a COMPRESSION_ERROR, not the memo's /a. */
  CHECK(send_block(c, 5, EMPTY_TABLE, sizeof EMPTY_TABLE, &p, &n) == 0 && body_is(p, n, 5, "hello\n"),
        "size update block served");
  CHECK(send_block(c, 7, DYN_PATH, sizeof DYN_PATH, &p, &n) < 0, "evicted index accepted");
  CHECK(p && goaway_code(p, n, &code) && code == 9, "evicted index goaway %u", (unsigned)code);
  CHECK(!body_is(p, n, 7, "/a"), "evicted index served from the memo");
  host_h2_free(c);
}

static void test_request_memo_invalid(void) {
  const uint8_t *p;
  size_t n;
  uint32_t code = 0;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  CHECK(send_block(c, 1, UPPER, sizeof UPPER, &p, &n) == 0 && rst_code(p, n, 1) == 1,
        "uppercase name rst %ld", p ? rst_code(p, n, 1) : -2);
  CHECK(send_block(c, 3, UPPER, sizeof UPPER, &p, &n) == 0 && rst_code(p, n, 3) == 1 &&
            !headers_on(p, n, 3),
        "repeated uppercase name rst %ld", p ? rst_code(p, n, 3) : -2);
  /* A valid block between two invalid ones does not make the second
     one valid. */
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0 && headers_on(p, n, 5), "valid GET");
  CHECK(send_block(c, 7, UPPER, sizeof UPPER, &p, &n) == 0 && rst_code(p, n, 7) == 1,
        "uppercase name after a valid block rst %ld", p ? rst_code(p, n, 7) : -2);
  host_h2_free(c);
  /* Index 62 on a fresh table is a decode error every time. */
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  CHECK(send_block(c, 1, DYN_PATH, sizeof DYN_PATH, &p, &n) < 0 && p && goaway_code(p, n, &code) &&
            code == 9,
        "index 62 on an empty table goaway %u", (unsigned)code);
  host_h2_free(c);
}

static const uint8_t *resp_block(const uint8_t *p, size_t n, uint32_t sid, size_t *bn) {
  return frame_on(p, n, 1, sid, bn);
}

static void test_response_memo(void) {
  const uint8_t *p, *h;
  size_t n, hn = 0;
  uint8_t first[256];
  size_t first_n;
  char d0[30], d1[30];
  /* Incremental indexing of static name 28 (content-length), value "8". */
  static const uint8_t len8[] = {0x5c, 0x01, '8'};
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  memo_status = 200;
  memo_body = "hello\n";
  /* Start right after a second boundary so the next responses share
     a date. */
  host_date_fill(d0);
  do host_date_fill(d1);
  while (memcmp(d0, d1, 29) == 0);
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "first");
  h = resp_block(p, n, 1, &hn);
  CHECK(h && contains(h, hn, "text/plain") && contains(h, hn, d1), "first response has literals");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "second");
  h = resp_block(p, n, 3, &hn);
  CHECK(h && !contains(h, hn, "text/plain") && !contains(h, hn, d1) && hn < sizeof first,
        "second response indexes content-type and date");
  if (!h || hn >= sizeof first) {
    host_h2_free(c);
    return;
  }
  memcpy(first, h, hn);
  first_n = hn;
  host_h2_test_reset_hits();
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "third");
  h = resp_block(p, n, 5, &hn);
  host_date_fill(d0);
  CHECK(h && memcmp(d0, d1, 29) == 0, "date rolled during the memo check");
  CHECK(host_h2_test_rs_hits() == 1, "third response was not a memo hit (%u)",
        host_h2_test_rs_hits());
  CHECK(h && hn == first_n && memcmp(h, first, hn) == 0, "same inputs, different block");
  /* Status. */
  memo_status = 404;
  CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "404");
  h = resp_block(p, n, 7, &hn);
  CHECK(h && hn && h[0] == 0x8d, "404 block starts 0x%02x", h && hn ? h[0] : 0);
  memo_status = 200;
  CHECK(send_block(c, 9, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "200 again");
  h = resp_block(p, n, 9, &hn);
  CHECK(h && hn && h[0] == 0x88, "200 block starts 0x%02x", h && hn ? h[0] : 0);
  /* Date: with everything else equal, the next second's date must be
     sent, not the memo's index to the previous one. */
  CHECK(send_block(c, 21, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "same response again");
  host_date_fill(d0);
  do host_date_fill(d1);
  while (memcmp(d0, d1, 29) == 0);
  CHECK(send_block(c, 23, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "next second");
  h = resp_block(p, n, 23, &hn);
  CHECK(h && contains(h, hn, d1), "new date not sent");
  /* Content-length: the same response once more, then a longer body. */
  CHECK(send_block(c, 25, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "same response again");
  memo_body = "hello!!\n";
  CHECK(send_block(c, 27, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "length 8");
  h = resp_block(p, n, 27, &hn);
  CHECK(h && hn >= sizeof len8, "length 8 block");
  if (h) {
    size_t i;
    int saw = 0;
    for (i = 0; i + sizeof len8 <= hn; i++)
      if (memcmp(h + i, len8, sizeof len8) == 0) saw = 1;
    CHECK(saw, "content-length 8 not encoded");
  }
  CHECK(body_is(p, n, 27, "hello!!\n"), "length 8 body");
  memo_body = "hello\n";
  host_h2_free(c);
}

/* SETTINGS_HEADER_TABLE_SIZE 0 empties the encoder table. The next
   response cannot use the memo's indexes into it. */
static void test_response_memo_table_size(void) {
  static const uint8_t zero[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
  uint8_t b[64];
  const uint8_t *p, *h;
  size_t n, hn = 0, len;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  memo_status = 200;
  memo_body = "hello\n";
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "first");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "second");
  h = resp_block(p, n, 3, &hn);
  CHECK(h && !contains(h, hn, "text/plain"), "second indexes content-type");
  host_h2_consume(c, n);
  len = put_frame(b, sizeof b, 4, 0, 0, zero, sizeof zero);
  CHECK(host_h2_input(c, b, len) == 0, "settings");
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after settings");
  h = resp_block(p, n, 5, &hn);
  CHECK(h && contains(h, hn, "text/plain"), "content-type indexed into an empty table");
  {
    size_t i;
    int dyn = 0;
    /* A one-octet indexed field 0xbe..0xff names a dynamic entry. */
    for (i = 0; h && i < hn; i++)
      if (h[i] >= 0xbe) dyn = 1;
    CHECK(!dyn, "dynamic index after the table was emptied");
  }
  host_h2_free(c);
}

/* SETTINGS_HEADER_TABLE_SIZE payload, sent as a non-ACK SETTINGS frame. */
static int send_table_size(HostH2 *c, uint32_t cap) {
  uint8_t b[32], pl[6];
  size_t n = 0, len;
  pl[0] = 0;
  pl[1] = 1;
  pl[2] = (uint8_t)(cap >> 24);
  pl[3] = (uint8_t)(cap >> 16);
  pl[4] = (uint8_t)(cap >> 8);
  pl[5] = (uint8_t)cap;
  (void)host_h2_pending(c, &n);
  host_h2_consume(c, n);
  len = put_frame(b, sizeof b, 4, 0, 0, pl, sizeof pl);
  return host_h2_input(c, b, len);
}

/* RFC 7541 §6.3: a Dynamic Table Size Update is 001 plus a 5-bit prefix
   integer. 0 if one was read into *val, -1 if the next octet is not an
   update or the integer is truncated. */
static int take_size_update(const uint8_t *h, size_t hn, size_t *i, uint64_t *val) {
  uint64_t v, m;
  if (*i >= hn || (h[*i] & 0xe0) != 0x20) return -1;
  v = (uint64_t)(h[*i] & 0x1f);
  (*i)++;
  if (v < 31) {
    *val = v;
    return 0;
  }
  m = 1;
  while (*i < hn) {
    uint8_t b = h[(*i)++];
    if (m > (UINT64_MAX - (uint64_t)(b & 0x7f)) / 1) return -1;
    v += (uint64_t)(b & 0x7f) * m;
    if (!(b & 0x80)) {
      *val = v;
      return 0;
    }
    if (m > UINT64_MAX / 128) return -1;
    m *= 128;
  }
  return -1;
}

/* The peer lowered, then raised, SETTINGS_HEADER_TABLE_SIZE. The next
   header block must start with a size update for the minimum, then one
   for the final cap (RFC 7541 §4.2). An unchanged setting, or a later
   block after the update was sent, must not start with one. A change
   also invalidates the response memo, so a warmed block is not reused
   without the update. */
static void test_encoder_table_size_update(void) {
  const uint8_t *p, *h;
  size_t n, hn = 0, i;
  uint8_t warm[256];
  size_t warm_n;
  uint64_t v = 0, v2 = 0;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  memo_status = 200;
  memo_body = "hello\n";
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "first");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "warm");
  h = resp_block(p, n, 3, &hn);
  CHECK(h && hn && (h[0] & 0xe0) != 0x20 && hn < sizeof warm, "warm starts with a size update");
  if (!h || hn >= sizeof warm) {
    host_h2_free(c);
    return;
  }
  memcpy(warm, h, hn);
  warm_n = hn;

  /* The same advertised size is not a change. */
  CHECK(send_table_size(c, 4096) == 0, "settings 4096");
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after unchanged");
  h = resp_block(p, n, 5, &hn);
  CHECK(h && hn == warm_n && memcmp(h, warm, hn) == 0, "unchanged settings rewrote the block");

  /* A lower cap: one size update, then the same field octets (256
     still holds date, content-type, and content-length). The memo
     must not send the warmed block as-is. */
  CHECK(send_table_size(c, 256) == 0, "settings 256");
  CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after lower");
  h = resp_block(p, n, 7, &hn);
  i = 0;
  CHECK(h && take_size_update(h, hn, &i, &v) == 0 && v == 256, "lower update is %llu",
        (unsigned long long)v);
  CHECK(h && take_size_update(h, hn, &i, &v2) < 0, "lower emitted a second update %llu",
        (unsigned long long)v2);
  CHECK(h && i < hn && hn - i == warm_n && memcmp(h + i, warm, warm_n) == 0,
        "lower did not keep the field encoding");
  CHECK(h && (hn != warm_n || memcmp(h, warm, hn) != 0), "lower reused the memo block");

  /* Once the update has been sent, the next block is the memo again. */
  CHECK(send_block(c, 9, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after lower ack");
  h = resp_block(p, n, 9, &hn);
  CHECK(h && hn == warm_n && memcmp(h, warm, hn) == 0, "block after the lower update was prefixed");

  /* Lower then raise between two blocks: emit 64, then 4096. */
  CHECK(send_table_size(c, 64) == 0, "settings 64");
  CHECK(send_table_size(c, 4096) == 0, "settings 4096 after 64");
  CHECK(send_block(c, 11, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after lower-then-raise");
  h = resp_block(p, n, 11, &hn);
  i = 0;
  v = v2 = 0;
  CHECK(h && take_size_update(h, hn, &i, &v) == 0 && v == 64, "min update is %llu",
        (unsigned long long)v);
  CHECK(h && take_size_update(h, hn, &i, &v2) == 0 && v2 == 4096, "final update is %llu",
        (unsigned long long)v2);
  CHECK(h && i < hn && (h[i] & 0xe0) != 0x20, "a third size update after min-then-final");
  CHECK(h && (hn < i || hn - i != warm_n || memcmp(h, warm, warm_n) != 0),
        "lower-then-raise reused the memo block");

  /* SETTINGS 0 empties the table: a size update of 0, and content-type
     is a literal again. */
  CHECK(send_table_size(c, 0) == 0, "settings 0");
  CHECK(send_block(c, 13, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after zero");
  h = resp_block(p, n, 13, &hn);
  i = 0;
  v = 0;
  CHECK(h && take_size_update(h, hn, &i, &v) == 0 && v == 0, "zero update is %llu",
        (unsigned long long)v);
  CHECK(h && contains(h + i, hn - i, "text/plain"), "content-type still indexed after a zero cap");
  host_h2_free(c);
}

/* Header block order on the wire. An independent HPACK decoder (RFC
   7541) reads the server's HEADERS in the order they are written. A
   block that names a dynamic entry before the block that inserted it,
   or that skips a pending size update, fails to decode there. */

typedef struct {
  char n[48];
  char v[48];
} TFld;

typedef struct {
  TFld e[128];
  int ne;
  size_t size, cap, limit;
  int must;
} TDec;

static const char *const T_STATIC[62][2] = {
    {"", ""}, {":authority", ""}, {":method", "GET"}, {":method", "POST"}, {":path", "/"},
    {":path", "/index.html"}, {":scheme", "http"}, {":scheme", "https"}, {":status", "200"},
    {":status", "204"}, {":status", "206"}, {":status", "304"}, {":status", "400"},
    {":status", "404"}, {":status", "500"}, {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"}, {"accept-language", ""}, {"accept-ranges", ""},
    {"accept", ""}, {"access-control-allow-origin", ""}, {"age", ""}, {"allow", ""},
    {"authorization", ""}, {"cache-control", ""}, {"content-disposition", ""},
    {"content-encoding", ""}, {"content-language", ""}, {"content-length", ""},
    {"content-location", ""}, {"content-range", ""}, {"content-type", ""}, {"cookie", ""},
    {"date", ""}, {"etag", ""}, {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""},
    {"if-match", ""}, {"if-modified-since", ""}, {"if-none-match", ""}, {"if-range", ""},
    {"if-unmodified-since", ""}, {"last-modified", ""}, {"link", ""}, {"location", ""},
    {"max-forwards", ""}, {"proxy-authenticate", ""}, {"proxy-authorization", ""}, {"range", ""},
    {"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""}, {"set-cookie", ""},
    {"strict-transport-security", ""}, {"transfer-encoding", ""}, {"user-agent", ""},
    {"vary", ""}, {"via", ""}, {"www-authenticate", ""}};

static void t_init(TDec *d) {
  memset(d, 0, sizeof *d);
  d->cap = d->limit = 4096;
}

/* The peer's SETTINGS_HEADER_TABLE_SIZE. Lowering it below the table
   in use obliges the server to open its next block with an update. */
static void t_setting(TDec *d, size_t limit) {
  d->limit = limit;
  if (limit < d->cap) d->must = 1;
}

static int t_int(const uint8_t *p, size_t n, size_t *i, int bits, uint64_t *out) {
  uint64_t mask = ((uint64_t)1 << bits) - 1, v, m = 1;
  if (*i >= n) return -1;
  v = p[(*i)++] & mask;
  if (v < mask) {
    *out = v;
    return 0;
  }
  while (*i < n && m < ((uint64_t)1 << 40)) {
    uint8_t b = p[(*i)++];
    v += (uint64_t)(b & 0x7f) * m;
    if (!(b & 0x80)) {
      *out = v;
      return 0;
    }
    m <<= 7;
  }
  return -1;
}

/* No Huffman: the server writes raw octets. */
static int t_str(const uint8_t *p, size_t n, size_t *i, char *dst, size_t cap) {
  uint64_t len;
  if (*i >= n || (p[*i] & 0x80)) return -1;
  if (t_int(p, n, i, 7, &len) < 0 || len >= cap || *i + len > n) return -1;
  memcpy(dst, p + *i, (size_t)len);
  dst[len] = 0;
  *i += (size_t)len;
  return 0;
}

static void t_evict(TDec *d, size_t room) {
  while (d->ne && d->size + room > d->cap) {
    d->ne--;
    d->size -= strlen(d->e[d->ne].n) + strlen(d->e[d->ne].v) + 32;
  }
}

static void t_add(TDec *d, const TFld *f) {
  size_t sz = strlen(f->n) + strlen(f->v) + 32;
  t_evict(d, sz);
  if (sz > d->cap || d->ne >= 128) return;
  memmove(d->e + 1, d->e, (size_t)d->ne * sizeof d->e[0]);
  d->e[0] = *f;
  d->ne++;
  d->size += sz;
}

static int t_lookup(const TDec *d, uint64_t ix, TFld *f) {
  if (ix >= 1 && ix <= 61) {
    snprintf(f->n, sizeof f->n, "%s", T_STATIC[ix][0]);
    snprintf(f->v, sizeof f->v, "%s", T_STATIC[ix][1]);
    return 0;
  }
  if (ix >= 62 && ix - 62 < (uint64_t)d->ne) {
    *f = d->e[ix - 62];
    return 0;
  }
  return -1;
}

/* 0 on success. -1: a bad index (a dynamic entry that is not there) or
   malformed octets. -2: a size update that is late or above the
   peer's limit. -3: the block did not open with the update the peer's
   lowered setting requires. */
static int t_decode(TDec *d, const uint8_t *p, size_t n, TFld *out, int max, int *nout) {
  size_t i = 0;
  int nf = 0;
  int head = 1;
  *nout = 0;
  while (i < n) {
    uint8_t b = p[i];
    TFld f;
    uint64_t ix;
    if (b & 0x80) {
      if (d->must) return -3;
      if (t_int(p, n, &i, 7, &ix) < 0 || t_lookup(d, ix, &f) < 0) return -1;
      head = 0;
    } else if ((b & 0xe0) == 0x20) {
      uint64_t cap;
      if (!head) return -2;
      if (t_int(p, n, &i, 5, &cap) < 0) return -1;
      if (cap > d->limit) return -2;
      d->cap = cap;
      t_evict(d, 0);
      d->must = 0;
      continue;
    } else {
      int inc = (b & 0xc0) == 0x40;
      if (d->must) return -3;
      if (t_int(p, n, &i, inc ? 6 : 4, &ix) < 0) return -1;
      if (ix) {
        if (t_lookup(d, ix, &f) < 0) return -1;
      } else if (t_str(p, n, &i, f.n, sizeof f.n) < 0) {
        return -1;
      }
      if (t_str(p, n, &i, f.v, sizeof f.v) < 0) return -1;
      if (inc) t_add(d, &f);
      head = 0;
    }
    if (nf < max) out[nf++] = f;
  }
  if (d->must) return -3;
  *nout = nf;
  return 0;
}

static int t_find(const TFld *f, int nf, const char *name, const char *value) {
  int k;
  for (k = 0; k < nf; k++)
    if (strcmp(f[k].n, name) == 0 && (!value || strcmp(f[k].v, value) == 0)) return 1;
  return 0;
}

/* Two responses with the repeated static fields. An independent
   decoder (this file's RFC 7541 table, not the encoder) must recover
   the same fields from both blocks. The second block indexes the
   repeated values, and leaves set-cookie and authorization literal. */
static void test_response_index_roundtrip(void) {
  static const char *extra =
      "content-type: text/css\r\n"
      "content-encoding: br\r\n"
      "vary: accept-encoding\r\n"
      "cache-control: public\r\n"
      "etag: \"abc\"\r\n"
      "last-modified: Mon, 01 Jan 2024 00:00:00 GMT\r\n"
      "server: muro\r\n"
      "accept-ranges: bytes\r\n"
      "x-content-type-options: nosniff\r\n"
      "set-cookie: a=b\r\n"
      "authorization: secret\r\n";
  static const char *names[] = {
      ":status", "content-type", "content-encoding", "vary", "cache-control", "etag",
      "last-modified", "server", "accept-ranges", "x-content-type-options", "set-cookie",
      "authorization", "content-length", "date"};
  static const char *vals[] = {
      "200", "text/css", "br", "accept-encoding", "public", "\"abc\"",
      "Mon, 01 Jan 2024 00:00:00 GMT", "muro", "bytes", "nosniff", "a=b", "secret", "6", NULL};
  const uint8_t *p, *h1, *h2;
  size_t n, n1 = 0, n2 = 0;
  TDec td;
  TFld f1[16], f2[16];
  int nf1 = 0, nf2 = 0, i;
  const char *saved = memo_headers;
  HostH2 *c;
  memo_headers = extra;
  memo_status = 200;
  memo_body = "hello\n";
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) {
    memo_headers = saved;
    return;
  }
  t_init(&td);
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "first");
  h1 = resp_block(p, n, 1, &n1);
  CHECK(h1 && t_decode(&td, h1, n1, f1, 16, &nf1) == 0, "first decode");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "second");
  h2 = resp_block(p, n, 3, &n2);
  CHECK(h2 && t_decode(&td, h2, n2, f2, 16, &nf2) == 0, "second decode");
  CHECK(nf1 == 14 && nf2 == 14, "field counts %d %d", nf1, nf2);
  for (i = 0; i < 14; i++) {
    CHECK(t_find(f1, nf1, names[i], vals[i]) && t_find(f2, nf2, names[i], vals[i]),
          "field %s", names[i]);
  }
  CHECK(h2 && n2 < n1, "second block is not smaller (%zu vs %zu)", n2, n1);
  CHECK(h2 && !contains(h2, n2, "text/css") && !contains(h2, n2, "nosniff") &&
            !contains(h2, n2, "accept-encoding") && contains(h2, n2, "a=b") &&
            contains(h2, n2, "secret"),
        "second block indexing");
  host_h2_free(c);
  memo_headers = saved;
}

/* A new field in the middle of a block shifts indexes the decoder
   has already applied. Later fields must name the entries from
   before that insert. */
static void test_index_shift(void) {
  const char *saved = memo_headers;
  const uint8_t *p, *h;
  size_t n, hn = 0;
  TDec td;
  TFld f[16];
  int nf = 0, nlen = 0, i;
  HostH2 *c;
  memo_headers = "content-type: text/plain\r\n";
  memo_status = 200;
  memo_body = "hello\n";
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) {
    memo_headers = saved;
    return;
  }
  t_init(&td);
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "warm");
  h = resp_block(p, n, 1, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "warm decode");
  memo_headers = "content-type: text/plain\r\netag: \"abc\"\r\n";
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "shifted");
  h = resp_block(p, n, 3, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "shifted decode");
  for (i = 0; i < nf; i++)
    if (strcmp(f[i].n, "content-length") == 0) nlen++;
  CHECK(nlen == 1 && t_find(f, nf, "content-length", "6") && t_find(f, nf, "etag", "\"abc\"") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "date", NULL),
        "shifted fields len=%d nf=%d", nlen, nf);
  host_h2_free(c);
  memo_headers = saved;
}

/* Distinct indexed values past the 4096-byte encoder cap. The
   independent decoder must accept every block, stay within the cap,
   drop the oldest value, and still hold the newest. */
static void test_encoder_evict_under_cap(void) {
  enum { N = 70, VLEN = 40 };
  char line[128];
  char val[VLEN + 1];
  char first[VLEN + 1], last[VLEN + 1];
  const char *saved = memo_headers;
  const uint8_t *p, *h;
  size_t n, hn;
  HostH2 *c;
  TDec td;
  int i, k, saw_first = 0, saw_last = 0;
  memset(first, 0, sizeof first);
  memset(last, 0, sizeof last);
  memo_status = 200;
  memo_body = "hello\n";
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  t_init(&td);
  for (i = 0; i < N; i++) {
    TFld f[16];
    int nf = 0, rc;
    char num[8];
    int nl;
    memset(val, 'x', VLEN);
    val[VLEN] = 0;
    nl = snprintf(num, sizeof num, "%02d", i);
    CHECK(nl == 2, "value tag");
    memcpy(val, num, 2);
    if (i == 0) memcpy(first, val, sizeof val);
    if (i == N - 1) memcpy(last, val, sizeof val);
    snprintf(line, sizeof line, "cache-control: %s\r\ncontent-type: text/plain\r\n", val);
    memo_headers = line;
    hn = 0;
    CHECK(send_block(c, (uint32_t)(2 * i + 1), GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0,
          "response %d", i);
    h = resp_block(p, n, (uint32_t)(2 * i + 1), &hn);
    rc = h ? t_decode(&td, h, hn, f, 16, &nf) : -1;
    CHECK(rc == 0 && t_find(f, nf, "cache-control", val), "decode %d rc %d", i, rc);
    CHECK(td.size <= td.cap && td.cap <= 4096, "table %zu over cap %zu", td.size, td.cap);
  }
  for (k = 0; k < td.ne; k++) {
    if (strcmp(td.e[k].n, "cache-control") != 0) continue;
    if (strcmp(td.e[k].v, first) == 0) saw_first = 1;
    if (strcmp(td.e[k].v, last) == 0) saw_last = 1;
  }
  CHECK(!saw_first, "oldest cache-control still indexed");
  CHECK(saw_last, "newest cache-control was evicted");
  CHECK(td.ne > 1 && td.size + 85 > 4096, "table not filled (size %zu entries %d)", td.size, td.ne);
  host_h2_free(c);
  memo_headers = saved;
}

/* After the date rolls, the next response of a cached shape must still
   decode. The date insert shifts dynamic indexes; the memo is patched
   rather than rebuilt. */
static void test_date_roll_memo(void) {
  const uint8_t *p, *h;
  size_t n, hn = 0;
  char d0[30], d1[30];
  TDec td;
  TFld f[16];
  int nf = 0;
  HostH2 *c;
  memo_headers = "content-type: text/plain\r\n";
  memo_status = 200;
  memo_body = "hello\n";
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  t_init(&td);
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "warm");
  h = resp_block(p, n, 1, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "warm decode");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "store");
  h = resp_block(p, n, 3, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "store decode");
  host_date_fill(d0);
  do host_date_fill(d1);
  while (memcmp(d0, d1, 29) == 0);
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "rolled");
  h = resp_block(p, n, 5, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, "date", d1) &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "content-length", "6"),
        "rolled decode");
  host_date_fill(d0);
  host_h2_test_reset_hits();
  CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "patched");
  h = resp_block(p, n, 7, &hn);
  CHECK(memcmp(d0, d1, 29) == 0, "date rolled again");
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, "date", d1) &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, ":status", "200"),
        "patched decode");
  CHECK(host_h2_test_rs_hits() == 1, "patched response was not a memo hit (%u)",
        host_h2_test_rs_hits());
  host_h2_free(c);
}

/* SETTINGS_HEADER_TABLE_SIZE 0, and a drop to 64 then a raise to
   4096, both evict. The next blocks must decode as the new table,
   including the block after the size update has been sent. */
static void test_table_size_memo_decodes(void) {
  static const uint8_t zero[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
  uint8_t b[64];
  const uint8_t *p, *h;
  size_t n, hn = 0, len;
  TDec td;
  TFld f[16];
  int nf = 0;
  HostH2 *c;
  memo_status = 200;
  memo_body = "hello\n";
  memo_headers = "content-type: text/plain\r\n";
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "warm");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "store");
  host_h2_consume(c, n);
  len = put_frame(b, sizeof b, 4, 0, 0, zero, sizeof zero);
  CHECK(host_h2_input(c, b, len) == 0, "settings 0");
  t_init(&td);
  t_setting(&td, 0);
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after empty");
  h = resp_block(p, n, 5, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "content-length", "6"),
        "empty table decode");
  CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after the update was sent");
  h = resp_block(p, n, 7, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "date", NULL),
        "second block after the table was emptied");
  host_h2_free(c);

  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "warm again");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "store again");
  CHECK(send_table_size(c, 64) == 0, "settings 64");
  CHECK(send_table_size(c, 4096) == 0, "settings 4096");
  t_init(&td);
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after lower-then-raise");
  h = resp_block(p, n, 5, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "content-length", "6"),
        "lower-then-raise decode");
  CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after the size updates");
  h = resp_block(p, n, 7, &hn);
  CHECK(h && (h[0] & 0xe0) != 0x20 && t_decode(&td, h, hn, f, 16, &nf) == 0 &&
            t_find(f, nf, ":status", "200") && t_find(f, nf, "content-type", "text/plain"),
        "block after the size updates");
  host_h2_free(c);
}

/* A planted Huffman literal cannot be rewritten when the date is
   inserted. That failure drops every memo. The next blocks are
   encoded again and decode; the planted octets are not sent. */
static void test_huffman_memo_dropped(void) {
  static const uint8_t poison[] = {0x00, 0x81, 0x1f, 0x81, 0x1f, 0xbe};
  const char *mark = "\x81\x1f\x81\x1f";
  const uint8_t *p, *h;
  size_t n, hn = 0;
  char d0[30], d1[30];
  TDec td;
  TFld f[16];
  int nf = 0;
  HostH2 *c;
  memo_headers = "content-type: text/plain\r\n";
  memo_status = 200;
  memo_body = "hello\n";
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  t_init(&td);
  host_date_fill(d0);
  do host_date_fill(d1);
  while (memcmp(d0, d1, 29) == 0);
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "warm 200");
  h = resp_block(p, n, 1, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "warm 200 decode");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "store 200");
  h = resp_block(p, n, 3, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "store 200 decode");
  memo_status = 404;
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "store 404");
  h = resp_block(p, n, 5, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "404"),
        "store 404 decode");
  CHECK(host_h2_test_replace_rs(c, 404, "6", memo_headers, strlen(memo_headers), poison,
                                sizeof poison) == 0,
        "plant Huffman memo");
  host_date_fill(d0);
  do host_date_fill(d1);
  while (memcmp(d0, d1, 29) == 0);
  memo_status = 200;
  CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "date insert");
  h = resp_block(p, n, 7, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "date", d1),
        "date insert decode");
  host_date_fill(d0);
  CHECK(memcmp(d0, d1, 29) == 0, "date rolled again");
  memo_status = 404;
  host_h2_test_reset_hits();
  CHECK(send_block(c, 9, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after drop");
  h = resp_block(p, n, 9, &hn);
  CHECK(host_h2_test_rs_hits() == 0, "Huffman memo was reused (%u)", host_h2_test_rs_hits());
  CHECK(h && !contains(h, hn, mark), "planted Huffman bytes were sent");
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "404") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "content-length", "6") &&
            t_find(f, nf, "date", d1),
        "dropped memo re-encoded");
  memo_status = 200;
  host_h2_test_reset_hits();
  CHECK(send_block(c, 11, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "sibling after drop");
  h = resp_block(p, n, 11, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "date", d1),
        "sibling after a Huffman drop");
  host_h2_free(c);
  memo_status = 200;
  memo_body = "hello\n";
  memo_headers = "content-type: text/plain\r\n";
}

/* The planted literal sits on the shape whose date rolls. That
   response must not copy it. The memo is dropped, the roll is
   encoded fresh and stored, and the next response is a hit. */
static void test_huffman_memo_date_roll(void) {
  static const uint8_t poison[] = {0x00, 0x81, 0x1f, 0x81, 0x1f, 0xbe};
  const char *mark = "\x81\x1f\x81\x1f";
  const uint8_t *p, *h;
  size_t n, hn = 0;
  char d0[30], d1[30];
  TDec td;
  TFld f[16];
  int nf = 0;
  HostH2 *c;
  memo_headers = "content-type: text/plain\r\n";
  memo_status = 200;
  memo_body = "hello\n";
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  t_init(&td);
  host_date_fill(d0);
  do host_date_fill(d1);
  while (memcmp(d0, d1, 29) == 0);
  CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "warm");
  h = resp_block(p, n, 1, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "warm decode");
  CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "store");
  h = resp_block(p, n, 3, &hn);
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0, "store decode");
  CHECK(host_h2_test_replace_rs(c, 200, "6", memo_headers, strlen(memo_headers), poison,
                                sizeof poison) == 0,
        "plant Huffman memo");
  host_date_fill(d0);
  do host_date_fill(d1);
  while (memcmp(d0, d1, 29) == 0);
  host_h2_test_reset_hits();
  CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "rolled");
  h = resp_block(p, n, 5, &hn);
  CHECK(host_h2_test_rs_hits() == 0, "Huffman memo was reused on the roll (%u)",
        host_h2_test_rs_hits());
  CHECK(h && !contains(h, hn, mark), "planted Huffman bytes were sent");
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "content-length", "6") &&
            t_find(f, nf, "date", d1),
        "rolled decode");
  host_date_fill(d0);
  CHECK(memcmp(d0, d1, 29) == 0, "date rolled again");
  host_h2_test_reset_hits();
  CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "after the drop");
  h = resp_block(p, n, 7, &hn);
  CHECK(h && !contains(h, hn, mark), "planted Huffman bytes were sent after the drop");
  CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
            t_find(f, nf, "content-type", "text/plain") && t_find(f, nf, "content-length", "6") &&
            t_find(f, nf, "date", d1),
        "re-memoized response");
  CHECK(host_h2_test_rs_hits() == 1, "fresh encode did not re-memoize (%u)",
        host_h2_test_rs_hits());
  host_h2_free(c);
  memo_status = 200;
  memo_body = "hello\n";
  memo_headers = "content-type: text/plain\r\n";
}

/* Decodes every HEADERS block in p, in the order written, on td.
   Returns how many decoded to a 200 text/plain response with a date.
   *bad is the first failure code, 0 if none, and *order the stream ids
   in wire order. */
static int wire_blocks(TDec *td, const uint8_t *p, size_t n, int *bad, uint32_t *order, int max_order,
                       int *nblocks) {
  static uint8_t blk[8192];
  size_t i = 0, bl = 0;
  uint32_t cur = 0;
  int good = 0;
  *bad = 0;
  *nblocks = 0;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint8_t ty = p[i + 3], fl = p[i + 4];
    uint32_t id = (((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) |
                   ((uint32_t)p[i + 7] << 8) | (uint32_t)p[i + 8]) & 0x7fffffffu;
    if (i + 9 + len > n) break;
    if (ty == 1 || ty == 9) {
      if (ty == 1) {
        bl = 0;
        cur = id;
      }
      if (bl + len <= sizeof blk) {
        memcpy(blk + bl, p + i + 9, len);
        bl += len;
      }
      if (fl & 0x04) {
        TFld f[16];
        int nf = 0;
        int rc = t_decode(td, blk, bl, f, 16, &nf);
        if (*nblocks < max_order) order[*nblocks] = cur;
        (*nblocks)++;
        if (rc != 0) {
          if (!*bad) *bad = rc;
        } else if (t_find(f, nf, ":status", "200") && t_find(f, nf, "content-type", "text/plain") &&
                   t_find(f, nf, "date", NULL)) {
          good++;
        } else if (!*bad) {
          *bad = -4;
        }
      }
    }
    i += 9 + len;
  }
  return good;
}

/* Frames for an input: HEADERS (no END_STREAM) on each id, then the
   id's closing DATA, in the orders given. */
static size_t put_open(uint8_t *b, size_t cap, uint32_t sid) {
  return put_frame(b, cap, 1, 0x04, sid, GET_BLOCK, sizeof GET_BLOCK);
}
static size_t put_close(uint8_t *b, size_t cap, uint32_t sid) {
  return put_frame(b, cap, 0, 0x01, sid, NULL, 0);
}

static int feed_wire(HostH2 *c, TDec *td, const uint8_t *in, size_t in_n, int want, const char *what,
                     uint32_t *order, int *nblocks) {
  const uint8_t *p;
  size_t n = 0;
  int bad, good;
  uint32_t dummy[64];
  int nb = 0;
  (void)host_h2_pending(c, &n);
  host_h2_consume(c, n);
  CHECK(host_h2_input(c, in, in_n) == 0, "%s: input", what);
  p = host_h2_pending(c, &n);
  good = wire_blocks(td, p ? p : (const uint8_t *)"", p ? n : 0, &bad, order ? order : dummy,
                     order ? 64 : 64, &nb);
  if (nblocks) *nblocks = nb;
  CHECK(nb == want && good == want && bad == 0,
        "%s: %d blocks, %d decoded in wire order, first failure %d (want %d)", what, nb, good, bad,
        want);
  return bad;
}

/* The case a reviewer raised: stream 1 stays open, stream 3 finishes
   and inserts date and content-type, then stream 1 finishes and
   refers to those entries. Stream 1 sits in the lower slot. */
static void test_header_order(void) {
  static uint8_t b[8192];
  size_t n;
  uint32_t order[64];
  int nb = 0;
  int k;
  TDec td;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  memo_status = 200;
  memo_body = "hello\n";
  t_init(&td);
  n = put_open(b, sizeof b, 1);
  CHECK(host_h2_input(c, b, n) == 0, "open stream 1");
  n = put_frame(b, sizeof b, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
  n += put_close(b + n, sizeof b - n, 1);
  feed_wire(c, &td, b, n, 2, "stream 3 then stream 1", order, &nb);
  /* Stream 1 is in the lower slot, so its block is written first,
     and the peer must be able to decode it first. */
  CHECK(nb == 2 && order[0] == 1 && order[1] == 3, "wire order %u %u", (unsigned)order[0],
        (unsigned)order[1]);
  host_h2_free(c);

  /* Eight streams open, closed highest id first, in one input. */
  c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  t_init(&td);
  n = 0;
  for (k = 0; k < 8; k++) n += put_open(b + n, sizeof b - n, (uint32_t)(1 + 2 * k));
  CHECK(host_h2_input(c, b, n) == 0, "open eight");
  n = 0;
  for (k = 7; k >= 0; k--) n += put_close(b + n, sizeof b - n, (uint32_t)(1 + 2 * k));
  feed_wire(c, &td, b, n, 8, "eight streams closed in reverse", order, &nb);
  for (k = 0; k < 8 && nb == 8; k++)
    CHECK(order[k] == (uint32_t)(1 + 2 * k), "slot wire order at %d is %u", k, (unsigned)order[k]);
  /* The next input, in slot order, still decodes on the same table. */
  n = 0;
  for (k = 0; k < 8; k++) n += put_open(b + n, sizeof b - n, (uint32_t)(17 + 2 * k));
  CHECK(host_h2_input(c, b, n) == 0, "open eight more");
  n = 0;
  for (k = 0; k < 8; k++) n += put_close(b + n, sizeof b - n, (uint32_t)(17 + 2 * ((k * 3) % 8)));
  /* Ids 17.. close in the order 0,3,6,1,4,7,2,5. The table is stable
     now, so these are memo hits and must decode in wire order too. */
  host_h2_test_reset_hits();
  feed_wire(c, &td, b, n, 8, "eight more, permuted", NULL, NULL);
  CHECK(host_h2_test_rs_hits() >= 1, "permuted batch had no memo hit (%u)", host_h2_test_rs_hits());
  host_h2_free(c);
}

/* A size update must open the first block on the wire, whichever
   stream's response was queued first. */
static void test_header_order_size_update(void) {
  static uint8_t b[8192];
  size_t n;
  uint32_t order[64];
  int nb = 0;
  TDec td;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  memo_status = 200;
  memo_body = "hello\n";
  t_init(&td);
  /* Warm both sides, then open stream 5 and 7. */
  n = put_frame(b, sizeof b, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
  feed_wire(c, &td, b, n, 1, "warm", NULL, NULL);
  n = put_open(b, sizeof b, 5);
  CHECK(host_h2_input(c, b, n) == 0, "open stream 5");
  CHECK(send_table_size(c, 256) == 0, "lower the table size");
  t_setting(&td, 256);
  n = put_frame(b, sizeof b, 1, 0x05, 7, GET_BLOCK, sizeof GET_BLOCK);
  n += put_close(b + n, sizeof b - n, 5);
  feed_wire(c, &td, b, n, 2, "update with reversed close order", order, &nb);
  CHECK(nb == 2 && order[0] == 5 && order[1] == 7, "update wire order %u %u", (unsigned)order[0],
        (unsigned)order[1]);
  host_h2_free(c);
}

/* A response that was queued and then never sent must not leave the
   server's table ahead of the peer's. */
static void test_header_order_reset(void) {
  static uint8_t b[8192];
  uint8_t rst[4] = {0, 0, 0, 8};
  size_t n;
  TDec td;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  memo_status = 200;
  memo_body = "hello\n";
  t_init(&td);
  /* Stream 1 is asked and cancelled in the same input. */
  n = put_frame(b, sizeof b, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
  n += put_frame(b + n, sizeof b - n, 3, 0, 1, rst, sizeof rst);
  {
    const uint8_t *p;
    size_t pn = 0;
    int bad, nb = 0;
    uint32_t order[8];
    (void)host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    CHECK(host_h2_input(c, b, n) == 0, "ask and cancel");
    p = host_h2_pending(c, &pn);
    /* Whatever was written for stream 1 is read by the peer too. */
    (void)wire_blocks(&td, p ? p : (const uint8_t *)"", p ? pn : 0, &bad, order, 8, &nb);
    CHECK(bad == 0, "cancelled stream block failed to decode (%d)", bad);
  }
  n = put_frame(b, sizeof b, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
  feed_wire(c, &td, b, n, 1, "next stream after a cancelled one", NULL, NULL);
  host_h2_free(c);
}

/* One stream stays open while thousands of later ids pass through the
   id index, including ids whose home position collides with it. */
static void test_stream_index(void) {
  static uint8_t b[65536];
  static const uint8_t post_hdr[] = {0x83, 0x87, 0x01, 0x09, '1', '2', '7', '.', '0', '.',
                                     '0', '.', '1', 0x84};
  const uint8_t *p;
  size_t n = 0, len;
  uint32_t sid, i;
  int served = 0;
  HostH2 *c = memo_conn();
  CHECK(c != NULL, "alloc");
  if (!c) return;
  memo_body = "hello\n";
  len = put_frame(b, sizeof b, 1, 0x04, 1, post_hdr, sizeof post_hdr);
  CHECK(host_h2_input(c, b, len) == 0, "open stream 1");
  for (sid = 3; sid < 3 + 2 * 9000; sid += 2 * 50) {
    (void)host_h2_pending(c, &n);
    host_h2_consume(c, n);
    len = 0;
    for (i = 0; i < 50; i++)
      len += put_frame(b + len, sizeof b - len, 1, 0x05, sid + 2 * i, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, len) == 0, "batch at %u", (unsigned)sid);
    p = host_h2_pending(c, &n);
    for (i = 0; p && i < 50; i++) served += headers_on(p, n, sid + 2 * i);
  }
  CHECK(served == 9000, "served %d of 9000", served);
  (void)host_h2_pending(c, &n);
  host_h2_consume(c, n);
  len = put_frame(b, sizeof b, 0, 0x01, 1, (const uint8_t *)"x", 1);
  CHECK(host_h2_input(c, b, len) == 0, "end stream 1");
  p = host_h2_pending(c, &n);
  CHECK(p && headers_on(p, n, 1) && rst_code(p, n, 1) < 0, "stream 1 not found after 9000 ids");
  host_h2_free(c);
}

/* RST_STREAM frames for sid in the output. */
static int rst_count(const uint8_t *p, size_t n, uint32_t sid) {
  size_t i = 0;
  int k = 0;
  while (p && i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint32_t id;
    if (i + 9 + len > n) break;
    id = ((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) | ((uint32_t)p[i + 7] << 8) |
         (uint32_t)p[i + 8];
    if (p[i + 3] == 3 && id == sid) k++;
    i += 9 + len;
  }
  return k;
}

/* Opens stream 1 (HEADERS without END_STREAM), then appends tail
   frames in the same input. peer_rst puts a peer RST_STREAM(CANCEL)
   before the tail. The output is left in *p and *n. */
typedef struct {
  int peer_rst;
  int wu_zero;  /* WINDOW_UPDATE with an increment of 0 */
  int wu_one;   /* WINDOW_UPDATE with an increment of 1 */
  int prio;     /* a valid 5 octet PRIORITY */
  int prio_bad; /* a 4 octet PRIORITY, a stream FRAME_SIZE error */
  int data;
  int wu_zero2; /* a second WINDOW_UPDATE of 0 after everything else */
} RstCase;

static void rst_case_run(const RstCase *k, const char *what, long want_code, int want_count) {
  uint8_t b[1024];
  const uint8_t rst[4] = {0, 0, 0, 8};
  const uint8_t wz[4] = {0, 0, 0, 0};
  const uint8_t w1[4] = {0, 0, 0, 1};
  const uint8_t pr[5] = {0, 0, 0, 0, 16};
  const uint8_t data[4] = {'t', 'e', 's', 't'};
  HostH2 *c = host_h2_new(handle, NULL, 1024, 0);
  const uint8_t *p;
  size_t n = 0, len;
  CHECK(c != NULL, "%s: alloc", what);
  if (!c) return;
  len = preface_settings(b, sizeof b);
  len += put_frame(b + len, sizeof b - len, 1, 0x04, 1, GET_BLOCK, sizeof GET_BLOCK);
  if (k->peer_rst) len += put_frame(b + len, sizeof b - len, 3, 0, 1, rst, 4);
  if (k->wu_zero) len += put_frame(b + len, sizeof b - len, 8, 0, 1, wz, 4);
  if (k->wu_one) len += put_frame(b + len, sizeof b - len, 8, 0, 1, w1, 4);
  if (k->prio) len += put_frame(b + len, sizeof b - len, 2, 0, 1, pr, 5);
  if (k->prio_bad) len += put_frame(b + len, sizeof b - len, 2, 0, 1, pr, 4);
  if (k->data) len += put_frame(b + len, sizeof b - len, 0, 0x01, 1, data, 4);
  if (k->wu_zero2) len += put_frame(b + len, sizeof b - len, 8, 0, 1, wz, 4);
  CHECK(host_h2_input(c, b, len) == 0, "%s: closed the connection", what);
  p = host_h2_pending(c, &n);
  CHECK(p != NULL, "%s: no output", what);
  CHECK(rst_count(p, n, 1) == want_count, "%s: %d RST_STREAM frames, want %d", what,
        rst_count(p, n, 1), want_count);
  if (want_count > 0)
    CHECK(rst_code(p, n, 1) == want_code, "%s: code %ld, want %ld", what, rst_code(p, n, 1),
          want_code);
  host_h2_free(c);
}

/* After a peer RST_STREAM the slot is released only on a later read, so
   frames in the same input still find the stream. Every stream error
   among them is one local RST_STREAM. Valid frames on the closed
   stream are ignored. Nothing answers a bare peer RST_STREAM, and
   this side never sends two for one stream. */
static void test_peer_rst_class(void) {
  RstCase k;
  memset(&k, 0, sizeof k);
  k.peer_rst = 1;
  rst_case_run(&k, "peer RST alone", -1, 0);
  k.wu_one = 1;
  rst_case_run(&k, "peer RST then valid WINDOW_UPDATE", -1, 0);
  k.prio = 1;
  rst_case_run(&k, "peer RST then valid WINDOW_UPDATE and PRIORITY", -1, 0);
  memset(&k, 0, sizeof k);
  k.peer_rst = 1;
  k.wu_zero = 1;
  rst_case_run(&k, "peer RST then WINDOW_UPDATE 0", 1, 1);
  memset(&k, 0, sizeof k);
  k.peer_rst = 1;
  k.data = 1;
  rst_case_run(&k, "peer RST then DATA", 5, 1);
  memset(&k, 0, sizeof k);
  k.peer_rst = 1;
  k.prio_bad = 1;
  rst_case_run(&k, "peer RST then short PRIORITY", 6, 1);
  memset(&k, 0, sizeof k);
  k.peer_rst = 1;
  k.wu_zero = 1;
  k.data = 1;
  k.prio_bad = 1;
  k.wu_zero2 = 1;
  rst_case_run(&k, "peer RST then four stream errors", 1, 1);
  /* This side resets first, then more bad frames arrive. */
  memset(&k, 0, sizeof k);
  k.wu_zero = 1;
  rst_case_run(&k, "our RST alone", 1, 1);
  k.data = 1;
  k.prio_bad = 1;
  k.wu_zero2 = 1;
  rst_case_run(&k, "our RST then more bad frames", 1, 1);
}

/* Literal without indexing, name index 2 (:method), value HEAD,
   indexed :scheme https, without-indexing authority, indexed "/". */
static const uint8_t HEAD_BLOCK[] = {0x02, 0x04, 'H', 'E', 'A', 'D', 0x87, 0x01, 0x09, '1', '2',
                                    '7', '.', '0', '.', '0', '.', '1', 0x84};

struct PullSt {
  const uint8_t *p;
  size_t n;
  size_t off;
  size_t max_cap;
  int calls;
  int ends;
  int mode;
};

static struct PullSt pst;

static int test_pull(uint8_t *dst, size_t cap, void *user) {
  struct PullSt *st = user;
  size_t n;
  st->calls++;
  if (cap > st->max_cap) st->max_cap = cap;
  if (st->mode == 2) return -1;
  if (st->mode == 1) return 0;
  if (st->off >= st->n) return 0;
  n = st->n - st->off;
  if (n > cap) n = cap;
  memcpy(dst, st->p + st->off, n);
  st->off += n;
  return (int)n;
}

static void test_end(void *user) { ((struct PullSt *)user)->ends++; }

static int pull_handle(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  resp->status = 200;
  resp->headers = "content-type: text/plain\r\n";
  resp->headers_len = strlen(resp->headers);
  resp->pull = test_pull;
  resp->pull_user = &pst;
  resp->pull_end = test_end;
  resp->has_length = 1;
  resp->content_length = pst.n;
  return 0;
}

static void pst_reset(const uint8_t *body, size_t n, int mode) {
  memset(&pst, 0, sizeof pst);
  pst.p = body;
  pst.n = n;
  pst.mode = mode;
}

struct Wire {
  size_t got;
  size_t frames;
  size_t max_len;
  size_t lens[8];
  int rst;
  int goaway;
  int hdr_es;
  int needle;
};

static void wire_init(struct Wire *w) {
  memset(w, 0, sizeof *w);
  w->rst = -1;
}

static void scan_wire(const uint8_t *p, size_t n, uint8_t *acc, size_t acc_cap, struct Wire *w,
                     const char *need) {
  size_t i = 0;
  if (need && contains(p, n, need)) w->needle = 1;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint8_t ty = p[i + 3];
    uint8_t flags = p[i + 4];
    uint32_t id;
    if (i + 9 + len > n) return;
    id = ((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) | ((uint32_t)p[i + 7] << 8) |
         (uint32_t)p[i + 8];
    id &= 0x7fffffffu;
    if (ty == 7) w->goaway = 1;
    if (id == 1 && ty == 0) {
      if (acc && w->got + len <= acc_cap) memcpy(acc + w->got, p + i + 9, len);
      if (w->frames < 8) w->lens[w->frames] = len;
      w->frames++;
      w->got += len;
      if (len > w->max_len) w->max_len = len;
    } else if (id == 1 && ty == 3 && len >= 4) {
      const uint8_t *c = p + i + 9;
      w->rst = (int)(((uint32_t)c[0] << 24) | ((uint32_t)c[1] << 16) | ((uint32_t)c[2] << 8) | c[3]);
    } else if (id == 1 && ty == 1 && (flags & 0x1))
      w->hdr_es = 1;
    i += 9 + len;
  }
}

static size_t put_setting(uint8_t *d, uint16_t id, uint32_t v) {
  d[0] = (uint8_t)(id >> 8);
  d[1] = (uint8_t)id;
  d[2] = (uint8_t)(v >> 24);
  d[3] = (uint8_t)(v >> 16);
  d[4] = (uint8_t)(v >> 8);
  d[5] = (uint8_t)v;
  return 6;
}

static size_t build_req(uint8_t *b, size_t cap, const uint8_t *block, size_t block_n, const uint8_t *set,
                        size_t set_n, uint32_t wu) {
  size_t n = 0;
  size_t k;
  uint8_t wub[4];
  if (cap < sizeof PREFACE - 1) return 0;
  memcpy(b, PREFACE, sizeof PREFACE - 1);
  n = sizeof PREFACE - 1;
  k = put_frame(b + n, cap - n, 4, 0, 0, set, set_n);
  if (!k) return 0;
  n += k;
  if (wu) {
    wub[0] = (uint8_t)(wu >> 24);
    wub[1] = (uint8_t)(wu >> 16);
    wub[2] = (uint8_t)(wu >> 8);
    wub[3] = (uint8_t)wu;
    k = put_frame(b + n, cap - n, 8, 0, 0, wub, 4);
    if (!k) return 0;
    n += k;
  }
  k = put_frame(b + n, cap - n, 1, 0x5, 1, block, block_n);
  if (!k) return 0;
  return n + k;
}

static int push_wire(HostH2 *c, const uint8_t *extra, size_t extra_n, uint8_t *acc, size_t acc_cap,
                     struct Wire *w, const char *need) {
  int rc = 0;
  int guard = 0;
  if (extra && extra_n) rc = host_h2_input(c, extra, extra_n);
  while (guard++ < 40) {
    size_t n = 0;
    const uint8_t *p = host_h2_pending(c, &n);
    if (!p || !n) break;
    scan_wire(p, n, acc, acc_cap, w, need);
    host_h2_consume(c, n);
  }
  return rc;
}

static size_t window_pair(uint8_t *b, size_t cap, uint32_t sid, uint32_t incr) {
  uint8_t p[4];
  p[0] = (uint8_t)(incr >> 24);
  p[1] = (uint8_t)(incr >> 16);
  p[2] = (uint8_t)(incr >> 8);
  p[3] = (uint8_t)incr;
  return put_frame(b, cap, 8, 0, sid, p, 4);
}

static void test_pull_large(void) {
  enum { N = 200000 };
  uint8_t *body;
  uint8_t *acc;
  uint8_t set[6];
  uint8_t req[128];
  size_t req_n;
  size_t i;
  HostH2 *c;
  struct Wire w;
  body = malloc(N);
  acc = malloc(N);
  CHECK(body && acc, "alloc");
  if (!body || !acc) {
    free(body);
    free(acc);
    return;
  }
  for (i = 0; i < N; i++) body[i] = (uint8_t)(i * 3u + 1u);
  pst_reset(body, N, 0);
  put_setting(set, 4, 1u << 20);
  req_n = build_req(req, sizeof req, GET_BLOCK, sizeof GET_BLOCK, set, sizeof set, 1u << 20);
  c = host_h2_new(pull_handle, NULL, 100, 4);
  CHECK(c != NULL, "alloc conn");
  wire_init(&w);
  if (c) {
    CHECK(req_n > 0 && push_wire(c, req, req_n, acc, N, &w, NULL) == 0, "input");
    CHECK(w.rst < 0, "rst %d", w.rst);
    CHECK(!w.goaway, "goaway");
    CHECK(w.got == N, "got %lu", (unsigned long)w.got);
    CHECK(w.got == N && memcmp(acc, body, N) == 0, "body");
    CHECK(pst.max_cap > 0 && pst.max_cap <= 16384, "cap %lu", (unsigned long)pst.max_cap);
    CHECK(w.max_len <= 16384 && w.frames > 1, "frames %lu max %lu", (unsigned long)w.frames,
          (unsigned long)w.max_len);
    CHECK(pst.ends == 1, "ends %d", pst.ends);
    host_h2_free(c);
    CHECK(pst.ends == 1, "free ended again %d", pst.ends);
  }
  free(body);
  free(acc);
}

static void test_pull_window(void) {
  enum { N = 5000 };
  uint8_t body[N];
  uint8_t acc[N];
  uint8_t set[6];
  uint8_t req[128];
  uint8_t wu[64];
  size_t req_n, wu_n, k;
  size_t i;
  HostH2 *c;
  struct Wire w;
  for (i = 0; i < N; i++) body[i] = (uint8_t)(i + 7u);
  pst_reset(body, N, 0);
  put_setting(set, 4, 1000);
  req_n = build_req(req, sizeof req, GET_BLOCK, sizeof GET_BLOCK, set, sizeof set, 0);
  c = host_h2_new(pull_handle, NULL, 100, 4);
  CHECK(c != NULL, "alloc");
  wire_init(&w);
  if (!c) return;
  CHECK(req_n > 0 && push_wire(c, req, req_n, acc, N, &w, NULL) == 0, "input");
  CHECK(pst.off == 1000, "pulled %lu", (unsigned long)pst.off);
  CHECK(pst.max_cap > 0 && pst.max_cap <= 1000, "cap %lu", (unsigned long)pst.max_cap);
  CHECK(pst.ends == 0, "ended early");
  CHECK(w.got == 1000, "sent %lu", (unsigned long)w.got);
  CHECK(w.rst < 0 && !w.goaway, "rst %d goaway %d", w.rst, w.goaway);
  wu_n = 0;
  k = window_pair(wu + wu_n, sizeof wu - wu_n, 0, 1u << 20);
  CHECK(k > 0, "conn wu");
  wu_n += k;
  k = window_pair(wu + wu_n, sizeof wu - wu_n, 1, 1u << 20);
  CHECK(k > 0, "stream wu");
  wu_n += k;
  CHECK(push_wire(c, wu, wu_n, acc, N, &w, NULL) == 0, "resume");
  CHECK(w.got == N, "got %lu", (unsigned long)w.got);
  CHECK(w.got == N && memcmp(acc, body, N) == 0, "body");
  CHECK(pst.ends == 1, "ends %d", pst.ends);
  CHECK(w.rst < 0 && !w.goaway, "rst after resume %d", w.rst);
  host_h2_free(c);
  CHECK(pst.ends == 1, "free ended again");
}

static void test_pull_max_frame(void) {
  enum { N = 50000 };
  uint8_t *body = malloc(N);
  uint8_t *acc = malloc(N);
  uint8_t set[12];
  uint8_t req[128];
  size_t req_n, i;
  HostH2 *c;
  struct Wire w;
  CHECK(body && acc, "alloc");
  if (!body || !acc) {
    free(body);
    free(acc);
    return;
  }
  for (i = 0; i < N; i++) body[i] = (uint8_t)i;
  pst_reset(body, N, 0);
  put_setting(set, 4, 1u << 20);
  put_setting(set + 6, 5, 20000);
  req_n = build_req(req, sizeof req, GET_BLOCK, sizeof GET_BLOCK, set, 12, 1u << 20);
  c = host_h2_new(pull_handle, NULL, 64, 4);
  CHECK(c != NULL, "alloc");
  wire_init(&w);
  if (c) {
    CHECK(req_n > 0 && push_wire(c, req, req_n, acc, N, &w, NULL) == 0, "input");
    CHECK(w.frames == 3, "frames %lu", (unsigned long)w.frames);
    CHECK(w.lens[0] == 20000 && w.lens[1] == 20000 && w.lens[2] == 10000, "lens %lu %lu %lu",
          (unsigned long)w.lens[0], (unsigned long)w.lens[1], (unsigned long)w.lens[2]);
    CHECK(pst.max_cap <= 20000 && pst.max_cap > 16384, "cap %lu", (unsigned long)pst.max_cap);
    CHECK(w.got == N && memcmp(acc, body, N) == 0, "body");
    CHECK(pst.ends == 1 && w.rst < 0 && !w.goaway, "end %d rst %d", pst.ends, w.rst);
    host_h2_free(c);
  }
  free(body);
  free(acc);
}

static void test_pull_head(void) {
  uint8_t set[6];
  uint8_t req[128];
  size_t req_n;
  HostH2 *c;
  struct Wire w;
  pst_reset(NULL, 123456, 0);
  put_setting(set, 4, 65535);
  req_n = build_req(req, sizeof req, HEAD_BLOCK, sizeof HEAD_BLOCK, set, sizeof set, 0);
  c = host_h2_new(pull_handle, NULL, 100, 4);
  CHECK(c != NULL, "alloc");
  wire_init(&w);
  if (!c) return;
  CHECK(req_n > 0 && push_wire(c, req, req_n, NULL, 0, &w, "123456") == 0, "input");
  CHECK(pst.calls == 0, "pull calls %d", pst.calls);
  CHECK(pst.ends == 1, "ends %d", pst.ends);
  CHECK(w.frames == 0, "data frames %lu", (unsigned long)w.frames);
  CHECK(w.hdr_es, "headers did not end the stream");
  CHECK(w.needle, "content-length missing");
  CHECK(w.rst < 0 && !w.goaway, "rst %d", w.rst);
  host_h2_free(c);
  CHECK(pst.ends == 1, "free ended again");
}

static int pull_open_handle(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  resp->status = 200;
  resp->headers = "content-type: text/plain\r\n";
  resp->headers_len = strlen(resp->headers);
  resp->pull = test_pull;
  resp->pull_user = &pst;
  resp->pull_end = test_end;
  resp->has_length = 0;
  resp->content_length = 0;
  return 0;
}

static void scan_head_sid(const uint8_t *p, size_t n, uint32_t sid, int *hdr_seen, int *hdr_es,
                          size_t *data_frames, size_t *data_bytes, int *rst, int *goaway) {
  size_t i = 0;
  while (p && i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint8_t ty = p[i + 3];
    uint8_t fl = p[i + 4];
    uint32_t id;
    if (i + 9 + len > n) return;
    id = (((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) | ((uint32_t)p[i + 7] << 8) |
          (uint32_t)p[i + 8]) &
         0x7fffffffu;
    if (ty == 7) *goaway = 1;
    if (id == sid) {
      if (ty == 1) {
        *hdr_seen = 1;
        if (fl & 0x01) *hdr_es = 1;
      } else if (ty == 0) {
        (*data_frames)++;
        *data_bytes += len;
      } else if (ty == 3 && len >= 4) {
        const uint8_t *c = p + i + 9;
        *rst = (int)(((uint32_t)c[0] << 24) | ((uint32_t)c[1] << 16) | ((uint32_t)c[2] << 8) |
                     c[3]);
      }
    }
    i += 9 + len;
  }
}

/* Repeated HEAD requests hitting the unchanged-table rq_h1 memo must
   never emit DATA frames on either pull routes or buffered slow-path
   routes (RFC 9110 9.3.2 / RFC 9113 8.1). */
static void test_head_rq_memo_no_data(void) {
  uint8_t body[300];
  uint8_t b[256];
  size_t n;
  HostH2 *c;
  TDec td;
  TFld f[16];
  int nf = 0;
  uint32_t sid;
  memset(body, 'p', sizeof body);

  /* 1. Sequential HEAD on pull route with known length (streams 1, 3, 5). */
  pst_reset(body, sizeof body, 0);
  c = host_h2_new(pull_handle, NULL, 1024, 8);
  CHECK(c != NULL, "head pull alloc");
  if (c) {
    const uint8_t *p;
    size_t pn = 0;
    t_init(&td);
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "head pull preface");
    (void)host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int k = 0; k < 3; k++) {
      int hdr_seen = 0, hdr_es = 0, rst = -1, ga = 0;
      size_t df = 0, db = 0, hn = 0;
      const uint8_t *h;
      sid = (uint32_t)(1 + 2 * k);
      n = put_frame(b, sizeof b, 1, 0x05, sid, HEAD_BLOCK, sizeof HEAD_BLOCK);
      CHECK(host_h2_input(c, b, n) == 0, "head pull s%u input", (unsigned)sid);
      p = host_h2_pending(c, &pn);
      scan_head_sid(p, pn, sid, &hdr_seen, &hdr_es, &df, &db, &rst, &ga);
      h = resp_block(p, pn, sid, &hn);
      CHECK(hdr_seen && hdr_es, "head pull s%u missing HEADERS END_STREAM", (unsigned)sid);
      CHECK(df == 0 && db == 0, "head pull s%u emitted %lu DATA frames (%lu bytes)", (unsigned)sid,
            (unsigned long)df, (unsigned long)db);
      CHECK(rst < 0 && !ga, "head pull s%u rst=%d goaway=%d", (unsigned)sid, rst, ga);
      CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
                t_find(f, nf, "content-length", "300"),
            "head pull s%u headers", (unsigned)sid);
      CHECK(pst.calls == 0 && pst.ends == k + 1, "head pull s%u calls=%d ends=%d", (unsigned)sid,
            pst.calls, pst.ends);
      host_h2_consume(c, pn);
    }
    host_h2_free(c);
  }

  /* 2. Sequential HEAD on pull route with unknown length (streams 1, 3). */
  pst_reset(body, sizeof body, 0);
  c = host_h2_new(pull_open_handle, NULL, 1024, 8);
  CHECK(c != NULL, "head pull open alloc");
  if (c) {
    const uint8_t *p;
    size_t pn = 0;
    t_init(&td);
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "head pull open preface");
    (void)host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int k = 0; k < 2; k++) {
      int hdr_seen = 0, hdr_es = 0, rst = -1, ga = 0;
      size_t df = 0, db = 0, hn = 0;
      const uint8_t *h;
      sid = (uint32_t)(1 + 2 * k);
      n = put_frame(b, sizeof b, 1, 0x05, sid, HEAD_BLOCK, sizeof HEAD_BLOCK);
      CHECK(host_h2_input(c, b, n) == 0, "head pull open s%u input", (unsigned)sid);
      p = host_h2_pending(c, &pn);
      scan_head_sid(p, pn, sid, &hdr_seen, &hdr_es, &df, &db, &rst, &ga);
      h = resp_block(p, pn, sid, &hn);
      CHECK(hdr_seen && hdr_es, "head pull open s%u missing HEADERS END_STREAM", (unsigned)sid);
      CHECK(df == 0 && db == 0, "head pull open s%u emitted %lu DATA frames (%lu bytes)",
            (unsigned)sid, (unsigned long)df, (unsigned long)db);
      CHECK(rst < 0 && !ga, "head pull open s%u rst=%d goaway=%d", (unsigned)sid, rst, ga);
      CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
                !t_find(f, nf, "content-length", NULL),
            "head pull open s%u headers", (unsigned)sid);
      CHECK(pst.calls == 0 && pst.ends == k + 1, "head pull open s%u calls=%d ends=%d",
            (unsigned)sid, pst.calls, pst.ends);
      host_h2_consume(c, pn);
    }
    host_h2_free(c);
  }

  /* 3. Concurrent buffered HEAD on slow path (stream 1 stays open so
     nbusy > 1 skips direct emit; streams 3, 5, 7 repeat HEAD). */
  c = host_h2_new(handle, NULL, 1024, 8);
  CHECK(c != NULL, "head slow buffered alloc");
  if (c) {
    const uint8_t *p;
    size_t pn = 0;
    int hdr1 = 0, es1 = 0, rst1 = -1, ga1 = 0;
    size_t df1 = 0, db1 = 0;
    t_init(&td);
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "head slow open s1");
    (void)host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int k = 0; k < 3; k++) {
      int hdr_seen = 0, hdr_es = 0, rst = -1, ga = 0;
      size_t df = 0, db = 0, hn = 0;
      const uint8_t *h;
      sid = (uint32_t)(3 + 2 * k);
      n = put_frame(b, sizeof b, 1, 0x05, sid, HEAD_BLOCK, sizeof HEAD_BLOCK);
      CHECK(host_h2_input(c, b, n) == 0, "head slow s%u input", (unsigned)sid);
      p = host_h2_pending(c, &pn);
      scan_head_sid(p, pn, sid, &hdr_seen, &hdr_es, &df, &db, &rst, &ga);
      h = resp_block(p, pn, sid, &hn);
      CHECK(hdr_seen && hdr_es, "head slow s%u missing HEADERS END_STREAM", (unsigned)sid);
      CHECK(df == 0 && db == 0, "head slow s%u emitted %lu DATA frames (%lu bytes)", (unsigned)sid,
            (unsigned long)df, (unsigned long)db);
      CHECK(rst < 0 && !ga, "head slow s%u rst=%d goaway=%d", (unsigned)sid, rst, ga);
      CHECK(h && t_decode(&td, h, hn, f, 16, &nf) == 0 && t_find(f, nf, ":status", "200") &&
                t_find(f, nf, "content-length", "6"),
            "head slow s%u headers", (unsigned)sid);
      host_h2_consume(c, pn);
    }
    /* Close stream 1 and confirm it responds with its normal body. */
    n = put_frame(b, sizeof b, 0, 0x01, 1, NULL, 0);
    CHECK(host_h2_input(c, b, n) == 0, "head slow close s1");
    p = host_h2_pending(c, &pn);
    scan_head_sid(p, pn, 1, &hdr1, &es1, &df1, &db1, &rst1, &ga1);
    CHECK(hdr1 && !es1 && df1 == 1 && db1 == 6 && rst1 < 0 && !ga1,
          "head slow s1 finish hdr=%d es=%d df=%lu db=%lu rst=%d ga=%d", hdr1, es1,
          (unsigned long)df1, (unsigned long)db1, rst1, ga1);
    host_h2_consume(c, pn);
    host_h2_free(c);
  }
}

static void test_pull_free_mid(void) {
  uint8_t body[4000];
  uint8_t set[6];
  uint8_t req[128];
  size_t req_n, i;
  HostH2 *c;
  struct Wire w;
  for (i = 0; i < sizeof body; i++) body[i] = (uint8_t)i;
  pst_reset(body, sizeof body, 0);
  put_setting(set, 4, 1000);
  req_n = build_req(req, sizeof req, GET_BLOCK, sizeof GET_BLOCK, set, sizeof set, 0);
  c = host_h2_new(pull_handle, NULL, 100, 4);
  CHECK(c != NULL, "alloc");
  wire_init(&w);
  if (!c) return;
  CHECK(req_n > 0 && push_wire(c, req, req_n, NULL, 0, &w, NULL) == 0, "input");
  CHECK(pst.ends == 0 && pst.off == 1000, "off %lu ends %d", (unsigned long)pst.off, pst.ends);
  host_h2_free(c);
  CHECK(pst.ends == 1, "ends %d", pst.ends);
}

static void test_pull_short(int mode, const char *what) {
  uint8_t body[1000];
  uint8_t set[6];
  uint8_t req[128];
  size_t req_n;
  HostH2 *c;
  struct Wire w;
  memset(body, 5, sizeof body);
  pst_reset(body, sizeof body, mode);
  put_setting(set, 4, 1u << 20);
  req_n = build_req(req, sizeof req, GET_BLOCK, sizeof GET_BLOCK, set, sizeof set, 1u << 20);
  c = host_h2_new(pull_handle, NULL, 100, 4);
  CHECK(c != NULL, "%s alloc", what);
  wire_init(&w);
  if (!c) return;
  CHECK(req_n > 0, "%s req", what);
  (void)push_wire(c, req, req_n, NULL, 0, &w, NULL);
  CHECK(w.rst == 2, "%s rst %d", what, w.rst);
  CHECK(!w.goaway, "%s goaway", what);
  CHECK(pst.ends == 1, "%s ends %d", what, pst.ends);
  host_h2_free(c);
  CHECK(pst.ends == 1, "%s free ended again", what);
}

static int pull_handle_n(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  struct PullSt *st = user;
  (void)req;
  resp->status = 200;
  resp->headers = "content-type: text/plain\r\n";
  resp->headers_len = strlen(resp->headers);
  resp->pull = test_pull;
  resp->pull_user = st;
  resp->pull_end = test_end;
  resp->has_length = 1;
  resp->content_length = st->n;
  return 0;
}

static struct PullSt pst_m[2];
static int pull_seq;

static int pull_handle_multi(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  int i = pull_seq;
  (void)user;
  if (pull_seq < 2) pull_seq++;
  return pull_handle_n(req, resp, &pst_m[i]);
}

static void scan_sid(const uint8_t *p, size_t n, uint32_t want, uint8_t *acc, size_t acc_cap,
                     size_t *got, int *rst, int *goaway) {
  size_t i = 0;
  while (i + 9 <= n) {
    size_t len = ((size_t)p[i] << 16) | ((size_t)p[i + 1] << 8) | (size_t)p[i + 2];
    uint8_t ty = p[i + 3];
    uint32_t id;
    if (i + 9 + len > n) return;
    id = ((uint32_t)p[i + 5] << 24) | ((uint32_t)p[i + 6] << 16) | ((uint32_t)p[i + 7] << 8) |
         (uint32_t)p[i + 8];
    id &= 0x7fffffffu;
    if (ty == 7) *goaway = 1;
    if (id == want && ty == 0) {
      if (acc && *got + len <= acc_cap) memcpy(acc + *got, p + i + 9, len);
      *got += len;
    } else if (id == want && ty == 3 && len >= 4) {
      const uint8_t *c = p + i + 9;
      *rst = (int)(((uint32_t)c[0] << 24) | ((uint32_t)c[1] << 16) | ((uint32_t)c[2] << 8) | c[3]);
    }
    i += 9 + len;
  }
}

static int push_sids(HostH2 *c, const uint8_t *extra, size_t extra_n, uint8_t *acc1, size_t cap1,
                     size_t *got1, uint8_t *acc3, size_t cap3, size_t *got3, int *rst1, int *rst3,
                     int *goaway) {
  int rc = 0;
  int guard = 0;
  if (extra && extra_n) rc = host_h2_input(c, extra, extra_n);
  while (guard++ < 80) {
    size_t n = 0;
    const uint8_t *p = host_h2_pending(c, &n);
    if (!p || !n) break;
    scan_sid(p, n, 1, acc1, cap1, got1, rst1, goaway);
    scan_sid(p, n, 3, acc3, cap3, got3, rst3, goaway);
    host_h2_consume(c, n);
  }
  return rc;
}

/* Peer RST_STREAM while a pull is mid-body. pull_end runs and no
   further DATA is written on that stream. */
static void test_pull_peer_rst_mid(void) {
  uint8_t body[4000];
  uint8_t acc[4000];
  uint8_t set[6];
  uint8_t req[128];
  uint8_t rst[16];
  size_t req_n, rst_n, i;
  HostH2 *c;
  struct Wire w;
  uint8_t code[4] = {0, 0, 0, 8};
  size_t got = 0;
  int rst_code = -1;
  int goaway = 0;
  for (i = 0; i < sizeof body; i++) body[i] = (uint8_t)i;
  pst_reset(body, sizeof body, 0);
  put_setting(set, 4, 1000);
  req_n = build_req(req, sizeof req, GET_BLOCK, sizeof GET_BLOCK, set, sizeof set, 0);
  c = host_h2_new(pull_handle, NULL, 100, 4);
  CHECK(c != NULL, "alloc");
  wire_init(&w);
  if (!c) return;
  CHECK(req_n > 0 && push_wire(c, req, req_n, acc, sizeof acc, &w, NULL) == 0, "input");
  CHECK(pst.ends == 0 && pst.off == 1000, "off %lu ends %d", (unsigned long)pst.off, pst.ends);
  CHECK(w.got == 1000, "sent %lu", (unsigned long)w.got);
  rst_n = put_frame(rst, sizeof rst, 3, 0, 1, code, 4);
  CHECK(rst_n > 0, "rst frame");
  got = w.got;
  CHECK(push_sids(c, rst, rst_n, acc, sizeof acc, &got, NULL, 0, &got, &rst_code, &rst_code,
                  &goaway) == 0,
        "peer rst");
  CHECK(pst.ends == 1, "ends %d", pst.ends);
  CHECK(got == 1000, "data after rst %lu", (unsigned long)got);
  CHECK(!goaway, "goaway");
  host_h2_free(c);
  CHECK(pst.ends == 1, "free ended again");
}

/* Two streams share the connection window. Neither finishes until the
   connection window is raised, and both complete after it is. */
static void test_pull_conn_window(void) {
  enum { N = 40000 };
  uint8_t *a;
  uint8_t *b;
  uint8_t *acc1;
  uint8_t *acc3;
  uint8_t set[6];
  uint8_t req[256];
  uint8_t wu[16];
  size_t n = 0, k, i;
  size_t got1 = 0, got3 = 0;
  int rst1 = -1, rst3 = -1, goaway = 0;
  HostH2 *c;
  a = malloc(N);
  b = malloc(N);
  acc1 = malloc(N);
  acc3 = malloc(N);
  CHECK(a && b && acc1 && acc3, "alloc");
  if (!a || !b || !acc1 || !acc3) {
    free(a);
    free(b);
    free(acc1);
    free(acc3);
    return;
  }
  for (i = 0; i < N; i++) {
    a[i] = (uint8_t)(i * 3u + 1u);
    b[i] = (uint8_t)(i * 5u + 2u);
  }
  memset(pst_m, 0, sizeof pst_m);
  pst_m[0].p = a;
  pst_m[0].n = N;
  pst_m[1].p = b;
  pst_m[1].n = N;
  pull_seq = 0;
  put_setting(set, 4, 1u << 20);
  memcpy(req, PREFACE, sizeof PREFACE - 1);
  n = sizeof PREFACE - 1;
  k = put_frame(req + n, sizeof req - n, 4, 0, 0, set, sizeof set);
  CHECK(k > 0, "settings");
  n += k;
  k = put_frame(req + n, sizeof req - n, 1, 0x5, 1, GET_BLOCK, sizeof GET_BLOCK);
  CHECK(k > 0, "headers 1");
  n += k;
  k = put_frame(req + n, sizeof req - n, 1, 0x5, 3, GET_BLOCK, sizeof GET_BLOCK);
  CHECK(k > 0, "headers 3");
  n += k;
  c = host_h2_new(pull_handle_multi, NULL, 100, 4);
  CHECK(c != NULL, "alloc conn");
  if (!c) {
    free(a);
    free(b);
    free(acc1);
    free(acc3);
    return;
  }
  CHECK(push_sids(c, req, n, acc1, N, &got1, acc3, N, &got3, &rst1, &rst3, &goaway) == 0, "input");
  CHECK(got1 + got3 == 65535, "conn window used %lu + %lu", (unsigned long)got1, (unsigned long)got3);
  CHECK(got1 + got3 < (size_t)N * 2, "both finished on the initial window");
  CHECK(got1 < N || got3 < N, "finished early %lu %lu", (unsigned long)got1, (unsigned long)got3);
  CHECK(pst_m[0].ends == 0 && pst_m[1].ends == 0, "ended early");
  CHECK(rst1 < 0 && rst3 < 0 && !goaway, "rst %d %d goaway %d", rst1, rst3, goaway);
  k = window_pair(wu, sizeof wu, 0, 1u << 20);
  CHECK(k > 0, "conn wu");
  CHECK(push_sids(c, wu, k, acc1, N, &got1, acc3, N, &got3, &rst1, &rst3, &goaway) == 0, "resume");
  CHECK(got1 == N && got3 == N, "got %lu %lu", (unsigned long)got1, (unsigned long)got3);
  CHECK(memcmp(acc1, a, N) == 0, "body 1");
  CHECK(memcmp(acc3, b, N) == 0, "body 3");
  CHECK(pst_m[0].ends == 1 && pst_m[1].ends == 1, "ends %d %d", pst_m[0].ends, pst_m[1].ends);
  CHECK(rst1 < 0 && rst3 < 0 && !goaway, "rst after %d %d", rst1, rst3);
  host_h2_free(c);
  CHECK(pst_m[0].ends == 1 && pst_m[1].ends == 1, "free ended again");
  free(a);
  free(b);
  free(acc1);
  free(acc3);
}

static void expect_goaway_code(HostH2 *c, uint32_t want, const char *what) {
  const uint8_t *p;
  size_t n = 0;
  uint32_t code = 0;
  p = host_h2_pending(c, &n);
  CHECK(host_h2_closing(c), "%s did not close", what);
  CHECK(!host_h2_want_read(c), "%s still wants read", what);
  CHECK(p && goaway_code(p, n, &code) && code == want, "%s goaway %u want %u (have %d)", what,
        (unsigned)code, (unsigned)want, p ? 1 : 0);
}

static void test_first_frame_settings(void) {
  uint8_t b[256];
  size_t n;
  HostH2 *c;
  /* 1. HEADERS as the first frame after the preface -> GOAWAY PROTOCOL_ERROR. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    memcpy(b, PREFACE, sizeof PREFACE - 1);
    n = sizeof PREFACE - 1;
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) < 0, "headers first rejected");
    expect_goaway_code(c, 1, "headers first");
    host_h2_free(c);
  }
  /* 2. SETTINGS ACK as the first frame -> GOAWAY PROTOCOL_ERROR. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    memcpy(b, PREFACE, sizeof PREFACE - 1);
    n = sizeof PREFACE - 1;
    n += put_frame(b + n, sizeof b - n, 4, 0x01, 0, NULL, 0);
    CHECK(host_h2_input(c, b, n) < 0, "settings ack first rejected");
    expect_goaway_code(c, 1, "settings ack first");
    host_h2_free(c);
  }
  /* 3. SETTINGS ACK with payload as the first frame -> GOAWAY PROTOCOL_ERROR. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    uint8_t set[6] = {0, 3, 0, 0, 0, 100};
    memcpy(b, PREFACE, sizeof PREFACE - 1);
    n = sizeof PREFACE - 1;
    n += put_frame(b + n, sizeof b - n, 4, 0x01, 0, set, sizeof set);
    CHECK(host_h2_input(c, b, n) < 0, "settings ack body first rejected");
    expect_goaway_code(c, 1, "settings ack body first");
    host_h2_free(c);
  }
  /* 4. Unknown extension frame as the first frame -> GOAWAY PROTOCOL_ERROR. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    memcpy(b, PREFACE, sizeof PREFACE - 1);
    n = sizeof PREFACE - 1;
    n += put_frame(b + n, sizeof b - n, 0x0b, 0, 0, NULL, 0);
    CHECK(host_h2_input(c, b, n) < 0, "unknown first rejected");
    expect_goaway_code(c, 1, "unknown first");
    host_h2_free(c);
  }
  /* 5. Oversized PRIORITY header only (payload not arrived) as first frame
     -> GOAWAY PROTOCOL_ERROR immediately, not RST_STREAM FRAME_SIZE_ERROR. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    uint8_t hdr[9] = {0x00, 0x40, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    memcpy(b, PREFACE, sizeof PREFACE - 1);
    n = sizeof PREFACE - 1;
    memcpy(b + n, hdr, sizeof hdr);
    n += sizeof hdr;
    CHECK(host_h2_input(c, b, n) < 0, "oversize priority first rejected");
    expect_goaway_code(c, 1, "oversize priority first");
    host_h2_free(c);
  }
  /* 6. Partial SETTINGS frame waits for its payload, then advances phase
     so SETTINGS ACK and HEADERS succeed. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    uint8_t set[6] = {0, 3, 0, 0, 0, 100};
    const uint8_t *p;
    size_t pn = 0;
    memcpy(b, PREFACE, sizeof PREFACE - 1);
    n = sizeof PREFACE - 1;
    n += put_frame(b + n, sizeof b - n, 4, 0xfe, 0, set, sizeof set);
    /* Feed preface + 9-octet SETTINGS header + 3 bytes of the 6-byte payload. */
    CHECK(host_h2_input(c, b, n - 3) == 0, "partial initial settings waits");
    CHECK(!host_h2_closing(c), "still open on partial initial settings");
    /* Finish the SETTINGS payload, then send SETTINGS ACK and a GET request. */
    CHECK(host_h2_input(c, b + n - 3, 3) == 0, "finish initial settings");
    n = put_frame(b, sizeof b, 4, 0x01, 0, NULL, 0);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "ack and get after initial settings");
    CHECK(!host_h2_closing(c), "still open after ack and get");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1), "response headers on stream 1");
    host_h2_free(c);
  }
}

static int goaway_detail(const uint8_t *b, size_t n, uint32_t *last_sid, uint32_t *code) {
  size_t off = 0;
  while (off + 9 <= n) {
    uint32_t len = ((uint32_t)b[off] << 16) | ((uint32_t)b[off + 1] << 8) | b[off + 2];
    if (off + 9 + len > n) break;
    if (b[off + 3] == 7 && len >= 8) {
      if (last_sid)
        *last_sid = (((uint32_t)b[off + 9] << 24) | ((uint32_t)b[off + 10] << 16) |
                     ((uint32_t)b[off + 11] << 8) | b[off + 12]) & 0x7fffffffu;
      if (code)
        *code = ((uint32_t)b[off + 13] << 24) | ((uint32_t)b[off + 14] << 16) |
                ((uint32_t)b[off + 15] << 8) | b[off + 16];
      return 1;
    }
    off += 9 + len;
  }
  return 0;
}

/* RFC 9113 §5.1.1: client HEADERS on an even stream id is a connection
   PROTOCOL_ERROR via the book's faultSid/impliedState rules, including
   when a higher odd stream has already been opened or when the HEADERS
   also has a stream-level self-dependency error. */
static void test_even_stream_id(void) {
  uint8_t b[512];
  size_t n;
  HostH2 *c;

  /* 1. Client HEADERS (END_HEADERS|END_STREAM, END_HEADERS only, and
     incomplete block without END_HEADERS) on idle even stream 2 -> GOAWAY PROTOCOL_ERROR. */
  {
    static const uint8_t flag_cases[3] = { 0x05, 0x04, 0x00 };
    unsigned i;
    for (i = 0; i < 3; i++) {
      c = host_h2_new(handle, NULL, 1024, 0);
      CHECK(c != NULL, "alloc");
      if (!c) continue;
      n = preface_settings(b, sizeof b);
      n += put_frame(b + n, sizeof b - n, 1, flag_cases[i], 2, GET_BLOCK, sizeof GET_BLOCK);
      CHECK(host_h2_input(c, b, n) < 0, "even headers flags=%u rejected", (unsigned)flag_cases[i]);
      expect_goaway_code(c, 1, "even headers");
      host_h2_free(c);
    }
  }

  /* 2. Client HEADERS on even stream 2 AFTER odd stream 3 completed
     -> GOAWAY PROTOCOL_ERROR (not STREAM_CLOSED) with last_stream_id = 3. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    const uint8_t *p;
    size_t pn = 0;
    uint32_t last = 99, code = 0;
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "odd stream 3 accepted");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 3), "response on stream 3");
    host_h2_consume(c, pn);
    n = put_frame(b, sizeof b, 1, 0x05, 2, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) < 0, "even stream 2 after odd 3 rejected");
    p = host_h2_pending(c, &pn);
    CHECK(host_h2_closing(c), "closing on even 2 after odd 3");
    CHECK(p && goaway_detail(p, pn, &last, &code) && code == 1 && last == 3,
          "even 2 after odd 3: code=%u last=%u", (unsigned)code, (unsigned)last);
    host_h2_free(c);
  }

  /* 3. Client HEADERS on even stream 2 with PRIORITY self-dependency
     (framing clsStream) -> GOAWAY PROTOCOL_ERROR, not RST_STREAM. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    uint8_t payload[5 + sizeof GET_BLOCK];
    payload[0] = 0; payload[1] = 0; payload[2] = 0; payload[3] = 2; payload[4] = 16;
    memcpy(payload + 5, GET_BLOCK, sizeof GET_BLOCK);
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x25, 2, payload, sizeof payload);
    CHECK(host_h2_input(c, b, n) < 0, "even headers self-dep rejected");
    expect_goaway_code(c, 1, "even headers self-dep");
    host_h2_free(c);
  }

  /* 4. DATA, RST_STREAM, and WINDOW_UPDATE on even stream 2 AFTER odd
     stream 3 -> GOAWAY PROTOCOL_ERROR (stream 2 stays ssIdle, never
     implicitly closed by odd stream 3). */
  {
    static const uint8_t rst_p[4] = {0, 0, 0, 8};
    static const uint8_t wu_p[4] = {0, 0, 0, 1};
    static const uint8_t data_p[1] = {'x'};
    static const struct { uint8_t ty; const uint8_t *p; size_t len; const char *name; } cases[3] = {
      { 0, data_p, sizeof data_p, "even data after odd 3" },
      { 3, rst_p, sizeof rst_p, "even rst after odd 3" },
      { 8, wu_p, sizeof wu_p, "even wu after odd 3" }
    };
    unsigned i;
    for (i = 0; i < 3; i++) {
      size_t pn = 0;
      c = host_h2_new(handle, NULL, 1024, 0);
      CHECK(c != NULL, "alloc");
      if (!c) continue;
      n = preface_settings(b, sizeof b);
      n += put_frame(b + n, sizeof b - n, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
      CHECK(host_h2_input(c, b, n) == 0, "%s: odd 3 ok", cases[i].name);
      (void)host_h2_pending(c, &pn);
      if (pn) host_h2_consume(c, pn);
      n = put_frame(b, sizeof b, cases[i].ty, 0, 2, cases[i].p, cases[i].len);
      CHECK(host_h2_input(c, b, n) < 0, "%s rejected", cases[i].name);
      expect_goaway_code(c, 1, cases[i].name);
      host_h2_free(c);
    }
  }

  /* 5. PRIORITY on even stream 2 before and after odd stream 3 stays allowed. */
  c = host_h2_new(handle, NULL, 1024, 0);
  CHECK(c != NULL, "alloc");
  if (c) {
    static const uint8_t prio[5] = {0, 0, 0, 0, 15};
    const uint8_t *p;
    size_t pn = 0;
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 2, 0, 2, prio, sizeof prio);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
    n += put_frame(b + n, sizeof b - n, 2, 0, 2, prio, sizeof prio);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 5, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "priority on even 2 ok");
    CHECK(!host_h2_closing(c), "open after priority on even 2");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 3) && headers_on(p, pn, 5), "responses on 3 and 5");
    host_h2_free(c);
  }
}

/* Concurrency edge cases with SETTINGS_MAX_CONCURRENT_STREAMS = 1:
   1. Trailers on an already-open stream succeed at full concurrency while
      a new stream gets REFUSED_STREAM.
   2. A connection error (even stream id) still beats REFUSED_STREAM.
   3. A refused HEADERS+CONTINUATION block still updates HPACK dynamic table.
   4. Reusing a refused stream id is GOAWAY STREAM_CLOSED. */
static void test_streams_concurrency_edge_cases(void) {
  static const uint8_t POST_BLOCK[] = {
    0x83, /* :method POST */
    0x87, /* :scheme https */
    0x84, /* :path / */
    0x41, 0x09, '1', '2', '7', '.', '0', '.', '0', '.', '1'
  };
  static const uint8_t TRAILER_BLOCK[] = {
    0x00, 0x07, 'x', '-', 't', 'r', 'a', 'i', 'l', 0x03, 'y', 'e', 's'
  };
  /* Stream 3 inserts 4 dynamic entries split across HEADERS + CONTINUATION. */
  static const uint8_t INS_PART1[] = {
    0x42, 0x03, 'G', 'E', 'T',
    0x47, 0x05, 'h', 't', 't', 'p', 's'
  };
  static const uint8_t INS_PART2[] = {
    0x41, 0x09, '1', '2', '7', '.', '0', '.', '0', '.', '1',
    0x44, 0x01, '/'
  };
  /* Indexed references to those 4 dynamic entries (65, 64, 63, 62). */
  static const uint8_t REUSE_BLOCK[] = { 0xc1, 0xc0, 0xbf, 0xbe };
  uint8_t b[4096];
  size_t n, pn = 0;
  const uint8_t *p;
  HostH2 *c;

  /* 1. Trailers on already-open stream 1 succeed while active == max_streams == 1,
     and concurrent stream 3 gets REFUSED_STREAM; stream 5 succeeds after stream 1 ends. */
  c = host_h2_new(handle, NULL, 1024, 1);
  CHECK(c != NULL, "alloc cap 1 trailers");
  if (c) {
    n = preface_settings(b, sizeof b);
    /* Open stream 1 without END_STREAM (active = 1 == max_streams). */
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    /* Stream 3 arrives at full concurrency -> REFUSED_STREAM. */
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
    /* DATA and trailer HEADERS+END_STREAM on already-open stream 1 -> allowed! */
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, (const uint8_t *)"abc", 3);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, TRAILER_BLOCK, sizeof TRAILER_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "trailers at cap 1 input ok");
    CHECK(!host_h2_closing(c), "trailers at cap 1 stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p != NULL, "trailers at cap 1 output");
    if (p) {
      CHECK(rst_code(p, pn, 3) == 7, "stream 3 refused with 7, got %ld", rst_code(p, pn, 3));
      CHECK(headers_on(p, pn, 1) && rst_code(p, pn, 1) < 0, "stream 1 served with trailers");
      CHECK(!headers_on(p, pn, 3), "stream 3 not served");
    }
    host_h2_consume(c, pn);
    /* Stream 5 succeeds now that stream 1 closed. */
    n = put_frame(b, sizeof b, 1, 0x05, 5, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "stream 5 after trailers ok");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 5) && rst_code(p, pn, 5) < 0, "stream 5 served");
    host_h2_free(c);
  }

  /* 2. Even stream 2 at full concurrency -> GOAWAY PROTOCOL_ERROR (1), not REFUSED_STREAM. */
  c = host_h2_new(handle, NULL, 1024, 1);
  CHECK(c != NULL, "alloc cap 1 even");
  if (c) {
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 2, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) < 0, "even stream 2 at cap 1 rejected");
    expect_goaway_code(c, 1, "even stream 2 at cap 1");
    host_h2_free(c);
  }

  /* 3. Refused stream 3 with HEADERS + CONTINUATION still updates HPACK table. */
  c = host_h2_new(handle, NULL, 1024, 1);
  CHECK(c != NULL, "alloc cap 1 continuation");
  if (c) {
    static const uint8_t rst_cancel[4] = {0, 0, 0, 8};
    n = preface_settings(b, sizeof b);
    /* Hold stream 1 open (active = 1 == max_streams). */
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, GET_BLOCK, sizeof GET_BLOCK);
    /* Stream 3: HEADERS without END_HEADERS, then CONTINUATION with END_HEADERS. */
    n += put_frame(b + n, sizeof b - n, 1, 0x01, 3, INS_PART1, sizeof INS_PART1);
    n += put_frame(b + n, sizeof b - n, 9, 0x04, 3, INS_PART2, sizeof INS_PART2);
    /* Client cancels stream 1 so a slot is free, then opens stream 5 using dynamic indexes. */
    n += put_frame(b + n, sizeof b - n, 3, 0x00, 1, rst_cancel, sizeof rst_cancel);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 5, REUSE_BLOCK, sizeof REUSE_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "refused continuation hpack ok");
    CHECK(!host_h2_closing(c), "refused continuation stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p != NULL, "refused continuation output");
    if (p) {
      CHECK(rst_code(p, pn, 3) == 7, "stream 3 refused with 7, got %ld", rst_code(p, pn, 3));
      CHECK(headers_on(p, pn, 5) && rst_code(p, pn, 5) < 0, "stream 5 decoded dynamic entries");
    }
    host_h2_consume(c, pn);
    /* 4. Reusing refused stream 3 -> GOAWAY STREAM_CLOSED (5). */
    n = put_frame(b, sizeof b, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) < 0, "reusing refused stream 3 rejected");
    expect_goaway_code(c, 5, "reusing refused stream 3");
    host_h2_free(c);
  }
}

/* RFC 9113 §8.1: a trailer HEADERS block must carry END_STREAM (on HEADERS,
   not CONTINUATION). HPACK dynamic table updates inside a rejected trailer
   block must still take effect so later streams decode cleanly. */
static void test_trailer_end_stream(void) {
  /* :method POST (0x83), :scheme http (0x86), :path / (0x84). */
  static const uint8_t POST_BLOCK[] = {0x83, 0x86, 0x84};
  /* Literal with incremental indexing: new name "x-tr" (4) = "ok" (2) -> dyn index 62. */
  static const uint8_t TRAIL_INS[] = {0x40, 0x04, 'x', '-', 't', 'r', 0x02, 'o', 'k'};
  /* Split TRAIL_INS across HEADERS + CONTINUATION. */
  static const uint8_t TRAIL_PART1[] = {0x40, 0x04, 'x', '-', 't', 'r'};
  static const uint8_t TRAIL_PART2[] = {0x02, 'o', 'k'};
  /* GET / plus indexed dynamic entry 62 (0xbe = 0x80 | 62). */
  static const uint8_t GET_WITH_62[] = {0x82, 0x86, 0x84, 0xbe};
  uint8_t b[1024];
  size_t n, pn = 0;
  const uint8_t *p;
  HostH2 *c;

  /* 1. Trailer HEADERS without END_STREAM: RST_STREAM PROTOCOL_ERROR (1),
     dynamic table entry 62 preserved for stream 3. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "alloc trailer no-es");
  if (c) {
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, (const uint8_t *)"hi", 2);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, TRAIL_INS, sizeof TRAIL_INS);
    n += put_frame(b + n, sizeof b - n, 0, 0x01, 1, (const uint8_t *)"!", 1);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 3, GET_WITH_62, sizeof GET_WITH_62);
    CHECK(host_h2_input(c, b, n) == 0, "trailer no-es input ok");
    CHECK(!host_h2_closing(c), "trailer no-es conn stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p != NULL, "trailer no-es output");
    if (p) {
      CHECK(rst_code(p, pn, 1) == 1, "trailer no-es rst 1, got %ld", rst_code(p, pn, 1));
      CHECK(!headers_on(p, pn, 1), "trailer no-es no response on stream 1");
      CHECK(headers_on(p, pn, 3) && rst_code(p, pn, 3) < 0,
            "stream 3 served using dynamic table from rejected trailer");
    }
    host_h2_free(c);
  }

  /* 2. Empty trailer HEADERS without END_STREAM: RST_STREAM PROTOCOL_ERROR (1). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "alloc empty trailer no-es");
  if (c) {
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, NULL, 0);
    CHECK(host_h2_input(c, b, n) == 0, "empty trailer no-es input ok");
    CHECK(!host_h2_closing(c), "empty trailer no-es conn stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p != NULL, "empty trailer no-es output");
    if (p) {
      CHECK(rst_code(p, pn, 1) == 1, "empty trailer no-es rst 1, got %ld", rst_code(p, pn, 1));
      CHECK(!headers_on(p, pn, 1), "empty trailer no-es no response on stream 1");
    }
    host_h2_free(c);
  }

  /* 3. Trailer HEADERS without END_STREAM + CONTINUATION carrying bit 0x01:
     RFC 9113 §6.10 ignores END_STREAM on CONTINUATION -> RST_STREAM PROTOCOL_ERROR (1). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "alloc trailer cont fake-es");
  if (c) {
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 1, 0x00, 1, TRAIL_PART1, sizeof TRAIL_PART1);
    n += put_frame(b + n, sizeof b - n, 9, 0x05, 1, TRAIL_PART2, sizeof TRAIL_PART2);
    CHECK(host_h2_input(c, b, n) == 0, "trailer cont fake-es input ok");
    CHECK(!host_h2_closing(c), "trailer cont fake-es conn stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p != NULL, "trailer cont fake-es output");
    if (p) {
      CHECK(rst_code(p, pn, 1) == 1, "trailer cont fake-es rst 1, got %ld", rst_code(p, pn, 1));
      CHECK(!headers_on(p, pn, 1), "trailer cont fake-es no response on stream 1");
    }
    host_h2_free(c);
  }

  /* 4. Trailer HEADERS with END_STREAM + CONTINUATION (END_HEADERS): accepted and served. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "alloc trailer cont ok");
  if (c) {
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 1, 0x01, 1, TRAIL_PART1, sizeof TRAIL_PART1);
    n += put_frame(b + n, sizeof b - n, 9, 0x04, 1, TRAIL_PART2, sizeof TRAIL_PART2);
    CHECK(host_h2_input(c, b, n) == 0, "trailer cont ok input ok");
    CHECK(!host_h2_closing(c), "trailer cont ok conn stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p != NULL, "trailer cont ok output");
    if (p) {
      CHECK(headers_on(p, pn, 1) && rst_code(p, pn, 1) < 0, "trailer cont ok served");
    }
    host_h2_free(c);
  }
}

/* Sum of WINDOW_UPDATE increments on stream sid in p[0..n). */
static uint64_t wu_sum(const uint8_t *p, size_t n, uint32_t sid) {
  size_t i = 0;
  uint64_t total = 0;
  while (i + 9 <= n) {
    uint32_t len = ((uint32_t)p[i] << 16) | ((uint32_t)p[i + 1] << 8) | p[i + 2];
    uint8_t ty = p[i + 3];
    uint32_t id = (((uint32_t)p[i + 5] & 0x7fu) << 24) | ((uint32_t)p[i + 6] << 16) |
                  ((uint32_t)p[i + 7] << 8) | p[i + 8];
    if (i + 9 + len > n) break;
    if (ty == 8 && len == 4 && id == sid) {
      uint32_t inc = (((uint32_t)p[i + 9] & 0x7fu) << 24) | ((uint32_t)p[i + 10] << 16) |
                     ((uint32_t)p[i + 11] << 8) | p[i + 12];
      total += inc;
    }
    i += 9 + len;
  }
  return total;
}

/* RFC 9113 §6.5.2, §6.9, §8.1 receive-window policy: sizing with 16 KiB
   headroom from max_body, one-time connection raise, hold-until-release
   connection body budget (REFUSED_STREAM instead of deadlock), immediate
   413 at HEADERS on content-length > max_body, 413 + RST_STREAM(NO_ERROR)
   on open streams past max_body (including max_body >= 65535), refund on
   handler completion / peer RST / 413 / REFUSED_STREAM, and padding refund. */
static void test_recv_window_policy(void) {
  static const uint8_t POST_BLOCK[] = {0x83, 0x86, 0x84};
  /* POST https / + content-length: 65536 (literal without indexing, idx 28 = 0x0f 0x0d) */
  static const uint8_t POST_CL_65536[] = {0x83, 0x86, 0x84, 0x0f, 0x0d, 0x05, '6', '5', '5', '3', '6'};
  /* POST https / + content-length: 65535 */
  static const uint8_t POST_CL_65535[] = {0x83, 0x86, 0x84, 0x0f, 0x0d, 0x05, '6', '5', '5', '3', '5'};
  /* POST https / + content-length: 1 */
  static const uint8_t POST_CL_1[] = {0x83, 0x86, 0x84, 0x0f, 0x0d, 0x01, '1'};
  static uint8_t chunk[16384];
  uint8_t b[131072];
  size_t n, pn = 0;
  const uint8_t *p;
  HostH2 *c;
  memset(chunk, 'a', sizeof chunk);

  /* 1. Sizing: max(max_body + 16384, 65535) capped at 2^31-1. */
  {
    static const uint64_t caps[] = {0, 8, 49151, 49152, 65535, 100000, 8388608};
    for (size_t k = 0; k < sizeof(caps) / sizeof(caps[0]); k++) {
      uint64_t target = caps[k] + 16384u;
      uint64_t want = target < 65535u ? 65535u : target;
      uint64_t want_raise = want - 65535u;
      c = host_h2_new(handle, NULL, caps[k], 16);
      CHECK(c != NULL, "recv policy alloc %llu", (unsigned long long)caps[k]);
      if (!c) continue;
      p = host_h2_pending(c, &pn);
      CHECK(p && settings_value(p, pn, 4) == (long)want,
            "max_body %llu advertised initial window %ld want %llu",
            (unsigned long long)caps[k], p ? settings_value(p, pn, 4) : -1,
            (unsigned long long)want);
      host_h2_consume(c, pn);
      n = preface_settings(b, sizeof b);
      CHECK(host_h2_input(c, b, n) == 0, "recv policy preface %llu", (unsigned long long)caps[k]);
      p = host_h2_pending(c, &pn);
      CHECK(wu_sum(p, pn, 0) == want_raise,
            "max_body %llu conn raise %llu want %llu",
            (unsigned long long)caps[k], (unsigned long long)wu_sum(p, pn, 0),
            (unsigned long long)want_raise);
      host_h2_free(c);
    }
  }

  /* 2. Hold-until-release & connection body budget: with max_body 65535,
     recvLimit is 81919 and recvBodyBudget is 65535. Two streams fill 65535
     with no WU emitted (16384 headroom stays open); 1 more byte on stream 3
     triggers RST_STREAM(REFUSED_STREAM) and refunds stream 3's 25535 bytes
     so stream 1 can still finish cleanly (no deadlock, no GOAWAY). */
  c = host_h2_new(handle, NULL, 65535, 16);
  CHECK(c != NULL, "alloc recv bound");
  if (c) {
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "recv bound preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    n = put_frame(b, sizeof b, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 7232); /* 40000 on stream 1 */
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 3, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 3, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 3, chunk, 9151); /* 25535 on stream 3; total 65535 */
    CHECK(host_h2_input(c, b, n) == 0, "recv bound fill 65535 ok");
    CHECK(!host_h2_closing(c), "recv bound stays open at 65535");
    p = host_h2_pending(c, &pn);
    CHECK(wu_sum(p, pn, 0) == 0 && wu_sum(p, pn, 1) == 0 && wu_sum(p, pn, 3) == 0,
          "no WU while bodies held: c=%llu s1=%llu s3=%llu",
          (unsigned long long)wu_sum(p, pn, 0), (unsigned long long)wu_sum(p, pn, 1),
          (unsigned long long)wu_sum(p, pn, 3));

    /* 1 byte past connection body budget (still within 16384 headroom) ->
       stream 3 gets RST_STREAM REFUSED_STREAM (7) and releases 25536 octets. */
    n = put_frame(b, sizeof b, 0, 0x00, 3, chunk, 1);
    CHECK(host_h2_input(c, b, n) == 0, "conn budget breach keeps conn open");
    CHECK(!host_h2_closing(c), "conn budget breach no goaway");
    p = host_h2_pending(c, &pn);
    CHECK(p && rst_code(p, pn, 3) == 7, "stream 3 refused got %ld want 7",
          p ? rst_code(p, pn, 3) : -1L);
    CHECK(wu_sum(p, pn, 0) == 25536, "stream 3 refuse refunded %llu want 25536",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_consume(c, pn);

    /* Stream 1 is unaffected and finishes cleanly with 200. */
    n = put_frame(b, sizeof b, 0, 0x01, 1, chunk, 10000);
    CHECK(host_h2_input(c, b, n) == 0, "stream 1 finishes after stream 3 refused");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1) && rst_code(p, pn, 1) < 0, "stream 1 answered cleanly");
    CHECK(wu_sum(p, pn, 0) == 50000, "stream 1 refunded %llu want 50000",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_free(c);
  }

  /* 2b. With max_body 65535 the connection window keeps 16384 octets above
     the body budget (recvLimit 81919, recvBodyBudget 65535). After stream 1
     holds 40000 and stream 3 holds 25535, that headroom is what remains of
     the connection window. One more 16384-octet DATA frame on stream 1 fits
     in the window, so this is not a connection FLOW_CONTROL_ERROR. The
     assertions are that host_h2_input returns 0 and the connection does not
     close. The frame is past the body budget (the host refuses that stream);
     this block does not assert a GOAWAY. */
  c = host_h2_new(handle, NULL, 65535, 16);
  CHECK(c != NULL, "alloc recv flow error");
  if (c) {
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "recv flow preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    /* 40000 on stream 1 and 25535 on stream 3 fill the body budget.
       The connection window is the remaining 16384. */
    n = put_frame(b, sizeof b, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 7232);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 3, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 3, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 3, chunk, 9151);
    CHECK(host_h2_input(c, b, n) == 0, "flow fill ok");
    /* 16384 more octets fit in the remaining window. */
    n = put_frame(b, sizeof b, 0, 0x00, 1, chunk, 16384);
    CHECK(host_h2_input(c, b, n) == 0, "16384 fits headroom and refuses cleanly");
    CHECK(!host_h2_closing(c), "still no goaway");
    host_h2_free(c);
  }

  /* 3. Refund on handler completion: finishing stream 1 returns 40000 to
     conn window, letting stream 3 finish cleanly and return 35535. */
  c = host_h2_new(handle, NULL, 65535, 16);
  CHECK(c != NULL, "alloc recv refund");
  if (c) {
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "recv refund preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    n = put_frame(b, sizeof b, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 7232); /* 40000 */
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 3, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 3, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 3, chunk, 9151); /* 25535 */
    CHECK(host_h2_input(c, b, n) == 0, "recv refund fill ok");
    /* Finish stream 1 with empty DATA+END_STREAM -> releases 40000. */
    n = put_frame(b, sizeof b, 0, 0x01, 1, NULL, 0);
    CHECK(host_h2_input(c, b, n) == 0, "recv refund end stream 1");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1), "stream 1 answered");
    CHECK(wu_sum(p, pn, 0) == 40000, "stream 1 release refunded %llu want 40000",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_consume(c, pn);

    /* Now stream 3 sends 10000 more bytes + END_STREAM. */
    n = put_frame(b, sizeof b, 0, 0x01, 3, chunk, 10000);
    CHECK(host_h2_input(c, b, n) == 0, "stream 3 after refund ok");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 3), "stream 3 answered");
    CHECK(wu_sum(p, pn, 0) == 35535, "stream 3 release refunded %llu want 35535",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_free(c);
  }

  /* 3b. Issue #126: max_body + 1 upload (with max_body >= 65535) does NOT stall:
     headroom lets the overflowing DATA frame arrive, returns 413 + RST_STREAM(NO_ERROR)
     when END_STREAM is clear, frees the stream slot, and handles in-flight trailing DATA. */
  c = host_h2_new(handle, NULL, 65535, 1); /* max_streams = 1 proves slot closes! */
  CHECK(c != NULL, "alloc 413 headroom+rst");
  if (c) {
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "413 headroom preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    /* Upload exactly max_body (65535) bytes without END_STREAM, then 1 byte without END_STREAM. */
    n = put_frame(b, sizeof b, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 16383); /* 65535 */
    CHECK(host_h2_input(c, b, n) == 0, "upload exact 65535 ok");
    p = host_h2_pending(c, &pn);
    CHECK(wu_sum(p, pn, 0) == 0, "no WU at exact 65535");

    /* Byte 65536 (no END_STREAM) fits in the 16384 headroom -> 413 + RST_STREAM(NO_ERROR).
       A pipelined trailing DATA(500) in the same read refunds conn window and does not
       kill the connection or emit a second RST_STREAM. */
    n = put_frame(b, sizeof b, 0, 0x00, 1, chunk, 1);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 500);
    CHECK(host_h2_input(c, b, n) == 0, "byte 65536 + pipelined DATA triggers 413");
    CHECK(!host_h2_closing(c), "413 stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1) && contains(p, pn, "413"), "413 sent on stream 1");
    CHECK(p && rst_code(p, pn, 1) == 0, "413 open stream sent RST_STREAM(NO_ERROR) got %ld",
          p ? rst_code(p, pn, 1) : -1L);
    CHECK(wu_sum(p, pn, 0) == 66036, "413 + pipelined DATA refunded %llu want 66036",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_consume(c, pn);

    /* A later DATA(200) after the closed slot has been released still refunds conn window
       and replies RST_STREAM(STREAM_CLOSED) (5) without closing the connection. */
    n = put_frame(b, sizeof b, 0, 0x01, 1, chunk, 200);
    CHECK(host_h2_input(c, b, n) == 0, "late DATA after slot release ok");
    CHECK(!host_h2_closing(c), "late DATA keeps conn open");
    p = host_h2_pending(c, &pn);
    CHECK(wu_sum(p, pn, 0) == 200, "late DATA refunded %llu want 200",
          (unsigned long long)wu_sum(p, pn, 0));
    CHECK(p && rst_code(p, pn, 1) == 5, "late DATA sent STREAM_CLOSED got %ld",
          p ? rst_code(p, pn, 1) : -1L);
    host_h2_consume(c, pn);

    /* With max_streams == 1, stream 3 succeeds immediately because stream 1 is closed! */
    n = put_frame(b, sizeof b, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "stream 3 accepted after 413 closed slot");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 3) && rst_code(p, pn, 3) < 0, "stream 3 answered 200");
    host_h2_free(c);
  }

  /* 3c. Issue #126: content-length > max_body at HEADERS returns 413 + RST_STREAM(NO_ERROR)
     immediately; content-length > max_body WITH END_STREAM is PROTOCOL_ERROR (mismatch);
     content-length == max_body is admitted. */
  c = host_h2_new(handle, NULL, 65535, 1);
  CHECK(c != NULL, "alloc 413 headers");
  if (c) {
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "413 headers preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    /* content-length: 65536 (no END_STREAM) -> immediate 413 + RST_STREAM(NO_ERROR). */
    n = put_frame(b, sizeof b, 1, 0x04, 1, POST_CL_65536, sizeof POST_CL_65536);
    CHECK(host_h2_input(c, b, n) == 0, "cl 65536 at HEADERS");
    CHECK(!host_h2_closing(c), "cl 65536 conn open");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1) && contains(p, pn, "413"), "cl 65536 sent 413");
    CHECK(p && rst_code(p, pn, 1) == 0, "cl 65536 sent RST_STREAM(NO_ERROR) got %ld",
          p ? rst_code(p, pn, 1) : -1L);
    host_h2_consume(c, pn);

    /* content-length: 65536 WITH END_STREAM -> RST_STREAM(PROTOCOL_ERROR) (1), not 413. */
    n = put_frame(b, sizeof b, 1, 0x05, 3, POST_CL_65536, sizeof POST_CL_65536);
    CHECK(host_h2_input(c, b, n) == 0, "cl 65536 + ES");
    p = host_h2_pending(c, &pn);
    CHECK(p && !headers_on(p, pn, 3) && rst_code(p, pn, 3) == 1,
          "cl 65536 + ES sent PROTOCOL_ERROR got %ld", p ? rst_code(p, pn, 3) : -1L);
    host_h2_consume(c, pn);

    /* content-length: 65535 (no END_STREAM) -> admitted, upload 65535 -> 200. */
    n = put_frame(b, sizeof b, 1, 0x04, 5, POST_CL_65535, sizeof POST_CL_65535);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 5, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 5, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 5, chunk, 16384);
    n += put_frame(b + n, sizeof b - n, 0, 0x01, 5, chunk, 16383);
    CHECK(host_h2_input(c, b, n) == 0, "cl 65535 exact accepted");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 5) && !contains(p, pn, "413") && rst_code(p, pn, 5) < 0,
          "cl 65535 exact answered 200");
    host_h2_free(c);
  }

  /* 3d. max_body == 0: content-length: 1 at HEADERS gets 413 + RST_STREAM(NO_ERROR). */
  c = host_h2_new(handle, NULL, 0, 1);
  CHECK(c != NULL, "alloc max_body 0");
  if (c) {
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_CL_1, sizeof POST_CL_1);
    CHECK(host_h2_input(c, b, n) == 0, "max_body 0 cl 1");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1) && contains(p, pn, "413") && rst_code(p, pn, 1) == 0,
          "max_body 0 cl 1 -> 413 + NO_ERROR");
    host_h2_free(c);
  }

  /* 4. Refund on peer RST_STREAM and on 413 body discard (both with END_STREAM
     -> no RST_STREAM, and without END_STREAM -> RST_STREAM(NO_ERROR)). */
  c = host_h2_new(handle, NULL, 100, 16);
  CHECK(c != NULL, "alloc recv rst+413");
  if (c) {
    static const uint8_t rst_cancel[4] = {0, 0, 0, 8};
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "rst+413 preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    /* Stream 1 holds 80 bytes, then peer sends RST_STREAM -> 80 refunded. */
    n = put_frame(b, sizeof b, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 1, chunk, 80);
    CHECK(host_h2_input(c, b, n) == 0, "rst hold 80");
    p = host_h2_pending(c, &pn);
    CHECK(wu_sum(p, pn, 0) == 0, "no WU before peer RST");
    n = put_frame(b, sizeof b, 3, 0x00, 1, rst_cancel, 4);
    CHECK(host_h2_input(c, b, n) == 0, "peer RST input");
    p = host_h2_pending(c, &pn);
    CHECK(wu_sum(p, pn, 0) == 80, "peer RST refunded %llu want 80",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_consume(c, pn);

    /* Stream 3 holds 60 bytes, then receives 60 more WITH END_STREAM -> 413, no RST, 120 refunded. */
    n = put_frame(b, sizeof b, 1, 0x04, 3, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 3, chunk, 60);
    CHECK(host_h2_input(c, b, n) == 0, "413 hold 60");
    p = host_h2_pending(c, &pn);
    CHECK(wu_sum(p, pn, 0) == 0, "no WU before 413");
    n = put_frame(b, sizeof b, 0, 0x01, 3, chunk, 60);
    CHECK(host_h2_input(c, b, n) == 0, "413 over max_body + ES");
    p = host_h2_pending(c, &pn);
    CHECK(p && contains(p, pn, "413") && rst_code(p, pn, 3) < 0,
          "413 with ES sent no RST_STREAM");
    CHECK(wu_sum(p, pn, 0) == 120, "413 refunded %llu want 120",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_consume(c, pn);

    /* Stream 5 holds 60 bytes, then receives 60 more WITHOUT END_STREAM -> 413 + RST_STREAM(NO_ERROR) + 120 refunded. */
    n = put_frame(b, sizeof b, 1, 0x04, 5, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 5, chunk, 60);
    n += put_frame(b + n, sizeof b - n, 0, 0x00, 5, chunk, 60);
    CHECK(host_h2_input(c, b, n) == 0, "413 over max_body no ES");
    p = host_h2_pending(c, &pn);
    CHECK(p && contains(p, pn, "413") && rst_code(p, pn, 5) == 0,
          "413 without ES sent RST_STREAM(NO_ERROR) got %ld", p ? rst_code(p, pn, 5) : -1L);
    CHECK(wu_sum(p, pn, 0) == 120, "413 no-ES refunded %llu want 120",
          (unsigned long long)wu_sum(p, pn, 0));
    host_h2_free(c);
  }

  /* 5. Heavy padding refunded to stream and connection: 400 padded frames
     of 2 bytes body + 200 bytes padding (81200 wire bytes > 65535 window,
     800 body bytes <= max_body 1024) succeed without FLOW_CONTROL_ERROR. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "alloc recv padding");
  if (c) {
    uint8_t padded[1 + 2 + 200];
    uint64_t total_cwu = 0, total_swu = 0;
    padded[0] = 200;
    padded[1] = 'x';
    padded[2] = 'y';
    memset(padded + 3, 0, 200);
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "padding open");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int f = 0; f < 400; f++) {
      uint8_t fl = (uint8_t)(0x08 | (f == 399 ? 0x01 : 0x00));
      n = put_frame(b, sizeof b, 0, fl, 1, padded, sizeof padded);
      CHECK(host_h2_input(c, b, n) == 0, "padded frame %d ok", f);
      p = host_h2_pending(c, &pn);
      if (p) {
        total_cwu += wu_sum(p, pn, 0);
        total_swu += wu_sum(p, pn, 1);
        if (f == 399) CHECK(headers_on(p, pn, 1) && rst_code(p, pn, 1) < 0, "padded stream served");
        host_h2_consume(c, pn);
      }
    }
    CHECK(!host_h2_closing(c), "padding conn open");
    CHECK(total_cwu == 400ULL * sizeof(padded), "padding conn WU %llu want %llu",
          (unsigned long long)total_cwu, (unsigned long long)(400ULL * sizeof(padded)));
    /* 399 open frames refunded 201 bytes padding each; final END_STREAM frame sends no stream WU. */
    CHECK(total_swu == 399ULL * 201ULL, "padding stream WU %llu want %llu",
          (unsigned long long)total_swu, (unsigned long long)(399ULL * 201ULL));
    host_h2_free(c);
  }
}

static size_t enc_hpack_int(uint8_t *dst, size_t val, unsigned nbits, uint8_t tag) {
  size_t limit = ((size_t)1 << nbits) - 1;
  size_t n = 0;
  if (val < limit) {
    dst[n++] = (uint8_t)(tag | val);
    return n;
  }
  dst[n++] = (uint8_t)(tag | limit);
  val -= limit;
  while (val >= 128) {
    dst[n++] = (uint8_t)((val & 0x7fu) | 0x80u);
    val >>= 7;
  }
  dst[n++] = (uint8_t)val;
  return n;
}

static size_t huff_repeat(uint8_t ch, size_t count, uint8_t *dst, size_t cap) {
  hpack_He st = hpack_heStart();
  size_t out = 0;
  for (size_t i = 0; i < count; i++) {
    st = hpack_huffPush(st, ch);
    uint64_t k = hpack_heCount(st);
    for (uint64_t j = 0; j < k && out < cap; j++) {
      dst[out++] = (uint8_t)hpack_heOctet(st, j);
    }
  }
  {
    uint64_t fl = hpack_huffFlush(st);
    if (fl <= 255 && out < cap) dst[out++] = (uint8_t)fl;
  }
  return out;
}

/* RFC 9113 §6.5.2 & §10.5.1: server advertises SETTINGS_MAX_HEADER_LIST_SIZE
   (id 6) == 65536, accepts an assembled wire header block of exact size 65536
   across HEADERS + CONTINUATION (when uncompressed header list <= 65536),
   rejects 65537 wire octets with GOAWAY ENHANCE_YOUR_CALM (11), and enforces
   uncompressed SETTINGS_MAX_HEADER_LIST_SIZE (sum(nl + vl + 32) <= 65536). */
static void test_header_block_cap(void) {
  static uint8_t blk[65536];
  static uint8_t hbuf[20000];
  uint8_t b[20000];
  size_t n, pn = 0, pos = 0, hn;
  const uint8_t *p;
  HostH2 *c;

  /* 1. Initial SETTINGS advertises SETTINGS_MAX_HEADER_LIST_SIZE == 65536. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "hdr cap alloc settings");
  if (c) {
    p = host_h2_pending(c, &pn);
    CHECK(p && settings_value(p, pn, 6) == 65536,
          "advertised SETTINGS_MAX_HEADER_LIST_SIZE %ld want 65536",
          p ? settings_value(p, pn, 6) : -1);
    host_h2_free(c);
  }

  /* Build a valid 65536-byte wire HPACK block whose uncompressed header list
     size stays well under 65536 (using 13-bit Huffman-encoded '~' values so
     each Huffman string is <= 32768 wire octets and total uncompressed is
     ~47013 <= 65536). */
  blk[pos++] = 0x82; /* :method GET */
  blk[pos++] = 0x86; /* :scheme http */
  blk[pos++] = 0x84; /* :path / */
  hn = huff_repeat('~', 10000, hbuf, sizeof hbuf);
  CHECK(hn == 16250, "huff 10000 '~' len %zu want 16250", hn);
  for (int k = 0; k < 3; k++) {
    blk[pos++] = 0x00;
    blk[pos++] = 0x01;
    blk[pos++] = (uint8_t)('a' + k);
    pos += enc_hpack_int(blk + pos, hn, 7, 0x80);
    memcpy(blk + pos, hbuf, hn);
    pos += hn;
  }
  {
    /* Pad with one raw field "d" to hit exactly 65536 wire bytes. */
    size_t left = 65536 - pos;
    uint8_t len_enc[8];
    size_t vlen = left - 3;
    size_t ln = enc_hpack_int(len_enc, vlen - 4, 7, 0x00);
    vlen = left - 3 - ln;
    ln = enc_hpack_int(len_enc, vlen, 7, 0x00);
    blk[pos++] = 0x00;
    blk[pos++] = 0x01;
    blk[pos++] = 'd';
    memcpy(blk + pos, len_enc, ln);
    pos += ln;
    memset(blk + pos, 'a', vlen);
    pos += vlen;
    CHECK(pos == 65536, "built exact 65536 wire block (%zu)", pos);
  }

  /* 2. Exact 65536 octets across HEADERS (16384) + 3 CONTINUATION (16384 each)
     + empty CONTINUATION(END_HEADERS) -> accepted and served 200. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "hdr cap alloc exact");
  if (c) {
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "hdr cap exact preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    n = put_frame(b, sizeof b, 1, 0x01, 1, blk, 16384);
    CHECK(host_h2_input(c, b, n) == 0, "hdr cap exact frag 0");
    for (size_t off = 16384; off < 65536; off += 16384) {
      n = put_frame(b, sizeof b, 9, 0x00, 1, blk + off, 16384);
      CHECK(host_h2_input(c, b, n) == 0, "hdr cap exact frag %zu", off);
    }
    /* Empty CONTINUATION with END_HEADERS at exact 65536 -> allowed. */
    n = put_frame(b, sizeof b, 9, 0x04, 1, NULL, 0);
    CHECK(host_h2_input(c, b, n) == 0, "hdr cap exact end ok");
    CHECK(!host_h2_closing(c), "hdr cap exact stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1) && rst_code(p, pn, 1) < 0, "hdr cap exact served");
    host_h2_free(c);
  }

  /* 3. 65537 octets (1 byte past defaultMaxHeaderBlock) -> GOAWAY ENHANCE_YOUR_CALM (11). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "hdr cap alloc over");
  if (c) {
    uint8_t one = 'z';
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "hdr cap over preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    n = put_frame(b, sizeof b, 1, 0x01, 1, blk, 16384);
    CHECK(host_h2_input(c, b, n) == 0, "hdr cap over frag 0");
    for (size_t off = 16384; off < 65536; off += 16384) {
      n = put_frame(b, sizeof b, 9, 0x00, 1, blk + off, 16384);
      CHECK(host_h2_input(c, b, n) == 0, "hdr cap over frag %zu", off);
    }
    n = put_frame(b, sizeof b, 9, 0x04, 1, &one, 1);
    CHECK(host_h2_input(c, b, n) < 0, "hdr cap 65537 rejected");
    expect_goaway_code(c, 11, "hdr cap 65537 ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 4. Uncompressed SETTINGS_MAX_HEADER_LIST_SIZE exact boundary:
     :method GET (42) + :scheme http (43) + :path / (38) = 123,
     plus 16 * 4064 (dynamic entry "k" + 4031 'a's, referenced 15 times) = 65024,
     plus "z" + 356 'b's (389) = 65536 exact -> 200 OK; 357 'b's = 65537 -> ENHANCE_YOUR_CALM. */
  for (int over = 0; over <= 1; over++) {
    uint8_t ublk[5000];
    size_t u = 0;
    ublk[u++] = 0x82;
    ublk[u++] = 0x86;
    ublk[u++] = 0x84;
    /* Literal with incremental indexing: name "k", value 4031 'a's (entry size 4064). */
    ublk[u++] = 0x40;
    ublk[u++] = 0x01;
    ublk[u++] = 'k';
    u += enc_hpack_int(ublk + u, 4031, 7, 0x00);
    memset(ublk + u, 'a', 4031);
    u += 4031;
    for (int r = 0; r < 15; r++) ublk[u++] = 0xbe; /* indexed 62 */
    ublk[u++] = 0x00;
    ublk[u++] = 0x01;
    ublk[u++] = 'z';
    u += enc_hpack_int(ublk + u, (size_t)(356 + over), 7, 0x00);
    memset(ublk + u, 'b', (size_t)(356 + over));
    u += (size_t)(356 + over);

    c = host_h2_new(handle, NULL, 1024, 16);
    CHECK(c != NULL, "uncomp alloc %d", over);
    if (c) {
      n = preface_settings(b, sizeof b);
      n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, ublk, u);
      if (!over) {
        CHECK(host_h2_input(c, b, n) == 0, "uncomp 65536 ok");
        CHECK(!host_h2_closing(c), "uncomp 65536 open");
        p = host_h2_pending(c, &pn);
        CHECK(p && headers_on(p, pn, 1) && rst_code(p, pn, 1) < 0, "uncomp 65536 served");
      } else {
        CHECK(host_h2_input(c, b, n) < 0, "uncomp 65537 rejected");
        expect_goaway_code(c, 11, "uncomp 65537 ENHANCE_YOUR_CALM");
      }
      host_h2_free(c);
    }
  }
}

/* RFC 9113 §6.5.2 & RFC 7541 §4.2: server advertises SETTINGS_HEADER_TABLE_SIZE
   == 4096, caps its encoder dynamic table at 4096 when the peer sends larger
   values, and rejects request Dynamic Table Size Updates above 4096 with
   GOAWAY COMPRESSION_ERROR (9). */
static void test_header_table_cap(void) {
  uint8_t b[512];
  const uint8_t *p, *h;
  size_t n, pn = 0, hn = 0, i;
  uint8_t warm[256];
  size_t warm_n;
  uint64_t v = 0, v2 = 0;
  HostH2 *c;

  /* 1. Initial SETTINGS advertises SETTINGS_HEADER_TABLE_SIZE (id 1) == 4096. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "hdr table cap alloc settings");
  if (c) {
    p = host_h2_pending(c, &pn);
    CHECK(p && settings_value(p, pn, 1) == 4096,
          "advertised SETTINGS_HEADER_TABLE_SIZE %ld want 4096",
          p ? settings_value(p, pn, 1) : -1);
    host_h2_free(c);
  }

  /* 2. Peer sends SETTINGS_HEADER_TABLE_SIZE > 4096: encoder stays capped at
     4096 (no size update from 4096, and raising past 4096 after lowering
     signals 4096 instead of the peer's larger value). */
  c = memo_conn();
  CHECK(c != NULL, "hdr table cap memo alloc");
  if (c) {
    memo_status = 200;
    memo_body = "hello\n";
    CHECK(send_block(c, 1, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "tbl first");
    CHECK(send_block(c, 3, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "tbl warm");
    h = resp_block(p, n, 3, &hn);
    CHECK(h && hn && (h[0] & 0xe0) != 0x20 && hn < sizeof warm, "tbl warm clean");
    if (h && hn < sizeof warm) {
      memcpy(warm, h, hn);
      warm_n = hn;

      /* Peer raises to 65536 and 0xffffffffu while encoder is already at 4096:
         cap stays 4096 -> no size update emitted, warmed memo reused. */
      CHECK(send_table_size(c, 65536) == 0, "tbl settings 65536");
      CHECK(send_table_size(c, 0xffffffffu) == 0, "tbl settings u32max");
      CHECK(send_block(c, 5, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "tbl after over-cap");
      h = resp_block(p, n, 5, &hn);
      CHECK(h && hn == warm_n && memcmp(h, warm, hn) == 0,
            "peer > 4096 from 4096 kept cap at 4096 without size update");

      /* Lower to 64, then raise to 65536: encoder signals 64, then 4096 (capped). */
      CHECK(send_table_size(c, 64) == 0, "tbl settings 64");
      CHECK(send_table_size(c, 65536) == 0, "tbl settings 65536 after 64");
      CHECK(send_block(c, 7, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "tbl after 64->65536");
      h = resp_block(p, n, 7, &hn);
      i = 0;
      v = v2 = 0;
      CHECK(h && take_size_update(h, hn, &i, &v) == 0 && v == 64, "tbl min update %llu want 64",
            (unsigned long long)v);
      CHECK(h && take_size_update(h, hn, &i, &v2) == 0 && v2 == 4096,
            "tbl capped update %llu want 4096", (unsigned long long)v2);
      CHECK(h && i < hn && (h[i] & 0xe0) != 0x20, "tbl no third update");

      /* Lower to 0, then raise to 0xffffffffu: encoder signals 0, then 4096. */
      CHECK(send_table_size(c, 0) == 0, "tbl settings 0");
      CHECK(send_table_size(c, 0xffffffffu) == 0, "tbl settings u32max after 0");
      CHECK(send_block(c, 9, GET_BLOCK, sizeof GET_BLOCK, &p, &n) == 0, "tbl after 0->u32max");
      h = resp_block(p, n, 9, &hn);
      i = 0;
      v = v2 = 0;
      CHECK(h && take_size_update(h, hn, &i, &v) == 0 && v == 0, "tbl min0 update %llu want 0",
            (unsigned long long)v);
      CHECK(h && take_size_update(h, hn, &i, &v2) == 0 && v2 == 4096,
            "tbl u32max capped update %llu want 4096", (unsigned long long)v2);
      CHECK(h && i < hn && (h[i] & 0xe0) != 0x20, "tbl no third update after 0");
    }
    host_h2_free(c);
  }

  /* 3. Request Dynamic Table Size Update of 4096 succeeds; 4097 fails with
     GOAWAY COMPRESSION_ERROR (9). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "hdr table dec alloc");
  if (c) {
    /* 0x3f 0xe1 0x1f = size update 4096; followed by GET / */
    static const uint8_t UPD_4096[] = {0x3f, 0xe1, 0x1f, 0x82, 0x86, 0x84};
    /* 0x3f 0xe2 0x1f = size update 4097; followed by GET / */
    static const uint8_t UPD_4097[] = {0x3f, 0xe2, 0x1f, 0x82, 0x86, 0x84};
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "tbl dec preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);

    n = put_frame(b, sizeof b, 1, 0x05, 1, UPD_4096, sizeof UPD_4096);
    CHECK(host_h2_input(c, b, n) == 0, "tbl dec update 4096 ok");
    CHECK(!host_h2_closing(c), "tbl dec 4096 stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 1) && rst_code(p, pn, 1) < 0, "tbl dec 4096 served");
    host_h2_consume(c, pn);

    n = put_frame(b, sizeof b, 1, 0x05, 3, UPD_4097, sizeof UPD_4097);
    CHECK(host_h2_input(c, b, n) < 0, "tbl dec update 4097 rejected");
    expect_goaway_code(c, 9, "tbl dec 4097 COMPRESSION_ERROR");
    host_h2_free(c);
  }
}

/* CVE-2016-6581, CVE-2019-9511..9518, CVE-2023-44487, CVE-2024-27983,
   CVE-2025-8671: protocol-legal HTTP/2 DoS bounds enforced by h2.muro
   verdicts in c/host_h2.c. */
static void test_dos_mitigations(void) {
  uint8_t b[16384];
  size_t n, pn = 0;
  const uint8_t *p;
  HostH2 *c;

  /* 1. HPACK bomb on a discarded header block (keep == 0 via refused stream
     past max_streams=1): dynamic entry of 4064 bytes referenced 20 times ->
     81280 uncompressed > 65536 -> GOAWAY ENHANCE_YOUR_CALM (11). */
  c = host_h2_new(handle, NULL, 1024, 1);
  CHECK(c != NULL, "dos hpack bomb alloc");
  if (c) {
    uint8_t bomb[5000];
    size_t u = 0;
    bomb[u++] = 0x82;
    bomb[u++] = 0x86;
    bomb[u++] = 0x84;
    bomb[u++] = 0x40;
    bomb[u++] = 0x01;
    bomb[u++] = 'k';
    u += enc_hpack_int(bomb + u, 4031, 7, 0x00);
    memset(bomb + u, 'a', 4031);
    u += 4031;
    for (int r = 0; r < 20; r++) bomb[u++] = 0xbe;
    n = preface_settings(b, sizeof b);
    /* Open stream 1 without END_STREAM so max_streams=1 is full. */
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "dos bomb open s1");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    /* Stream 3 is refused (REFUSED_STREAM, keep == 0) with HPACK bomb block. */
    n = put_frame(b, sizeof b, 1, 0x05, 3, bomb, u);
    CHECK(host_h2_input(c, b, n) < 0, "dos discarded hpack bomb rejected");
    expect_goaway_code(c, 11, "dos discarded hpack bomb ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 2. Dynamic Table Size Update churn (CVE-2019-9516): 8 updates ok, 9th -> ENHANCE_YOUR_CALM. */
  for (int cnt = 8; cnt <= 9; cnt++) {
    uint8_t blk[32];
    size_t u = 0;
    for (int i = 0; i < cnt; i++) blk[u++] = (uint8_t)(0x20 + (i & 1));
    blk[u++] = 0x82;
    blk[u++] = 0x86;
    blk[u++] = 0x84;
    c = host_h2_new(handle, NULL, 1024, 16);
    CHECK(c != NULL, "dos tbl churn alloc %d", cnt);
    if (c) {
      n = preface_settings(b, sizeof b);
      n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, blk, u);
      if (cnt == 8) {
        CHECK(host_h2_input(c, b, n) == 0, "dos 8 table updates ok");
        CHECK(!host_h2_closing(c), "dos 8 table updates open");
      } else {
        CHECK(host_h2_input(c, b, n) < 0, "dos 9 table updates rejected");
        expect_goaway_code(c, 11, "dos 9 table updates ENHANCE_YOUR_CALM");
      }
      host_h2_free(c);
    }
  }

  /* 3. Field count cap on discarded block: 129 indexed fields -> ENHANCE_YOUR_CALM. */
  c = host_h2_new(handle, NULL, 1024, 1);
  CHECK(c != NULL, "dos fields discard alloc");
  if (c) {
    uint8_t many[132];
    many[0] = 0x82;
    many[1] = 0x86;
    many[2] = 0x84;
    memset(many + 3, 0x82, 126); /* total 129 fields */
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "dos fields open s1");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    n = put_frame(b, sizeof b, 1, 0x05, 3, many, 129);
    CHECK(host_h2_input(c, b, n) < 0, "dos 129 discarded fields rejected");
    expect_goaway_code(c, 11, "dos 129 discarded fields ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 4. CONTINUATION flood (CVE-2024-27983 / CVE-2024-27316 / CVE-2024-30255):
     32 empty CONTINUATIONs + END_HEADERS ok; 33rd -> GOAWAY ENHANCE_YOUR_CALM. */
  for (int cnt = 32; cnt <= 33; cnt++) {
    c = host_h2_new(handle, NULL, 1024, 16);
    CHECK(c != NULL, "dos cont alloc %d", cnt);
    if (c) {
      n = preface_settings(b, sizeof b);
      n += put_frame(b + n, sizeof b - n, 1, 0x01, 1, GET_BLOCK, sizeof GET_BLOCK);
      CHECK(host_h2_input(c, b, n) == 0, "dos cont open %d", cnt);
      CHECK(host_h2_in_partial(c) == 1, "dos cont partial %d", cnt);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
      int rc = 0;
      for (int i = 1; i <= cnt; i++) {
        uint8_t fl = (i == cnt) ? 0x04 : 0x00;
        n = put_frame(b, sizeof b, 9, fl, 1, NULL, 0);
        rc = host_h2_input(c, b, n);
        if (rc < 0) break;
      }
      if (cnt == 32) {
        CHECK(rc == 0 && !host_h2_closing(c), "dos 32 continuations ok");
        CHECK(host_h2_in_partial(c) == 0, "dos 32 continuations complete");
        p = host_h2_pending(c, &pn);
        CHECK(p && headers_on(p, pn, 1), "dos 32 continuations served");
      } else {
        CHECK(rc < 0, "dos 33 continuations rejected");
        expect_goaway_code(c, 11, "dos 33 continuations ENHANCE_YOUR_CALM");
      }
      host_h2_free(c);
    }
  }

  /* 5. Rapid Reset / Reset Flood (CVE-2023-44487, CVE-2019-9514):
     200 HEADERS + RST_STREAM pairs ok; 201st -> GOAWAY ENHANCE_YOUR_CALM. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos rapid reset alloc");
  if (c) {
    uint8_t rst_cancel[4] = {0, 0, 0, 8};
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "dos rapid reset preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 200; i++) {
      uint32_t sid = (uint32_t)(2 * i + 1);
      n = put_frame(b, sizeof b, 1, 0x04, sid, POST_BLOCK, sizeof POST_BLOCK);
      n += put_frame(b + n, sizeof b - n, 3, 0x00, sid, rst_cancel, 4);
      CHECK(host_h2_input(c, b, n) == 0, "dos rapid reset %d ok", i + 1);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    n = put_frame(b, sizeof b, 1, 0x04, 401, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 3, 0x00, 401, rst_cancel, 4);
    CHECK(host_h2_input(c, b, n) < 0, "dos 201st rapid reset rejected");
    expect_goaway_code(c, 11, "dos rapid reset ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 6. MadeYouReset (CVE-2025-8671): 100 zero-increment stream WINDOW_UPDATEs
     trigger 100 server RST_STREAMs (ok); 101st -> GOAWAY ENHANCE_YOUR_CALM. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos madeyoureset alloc");
  if (c) {
    uint8_t zero_wu[4] = {0, 0, 0, 0};
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "dos myr preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 100; i++) {
      uint32_t sid = (uint32_t)(2 * i + 1);
      n = put_frame(b, sizeof b, 1, 0x04, sid, POST_BLOCK, sizeof POST_BLOCK);
      n += put_frame(b + n, sizeof b - n, 8, 0x00, sid, zero_wu, 4);
      CHECK(host_h2_input(c, b, n) == 0, "dos myr %d ok", i + 1);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    n = put_frame(b, sizeof b, 1, 0x04, 201, POST_BLOCK, sizeof POST_BLOCK);
    n += put_frame(b + n, sizeof b - n, 8, 0x00, 201, zero_wu, 4);
    CHECK(host_h2_input(c, b, n) < 0, "dos 101st madeyoureset rejected");
    expect_goaway_code(c, 11, "dos madeyoureset ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 7. PING flood (CVE-2019-9512) + rate window rollover (host_h2_set_now). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos ping alloc");
  if (c) {
    uint8_t ping[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    host_h2_set_now(c, 1000);
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "dos ping preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 64; i++) {
      n = put_frame(b, sizeof b, 6, 0x00, 0, ping, 8);
      CHECK(host_h2_input(c, b, n) == 0, "dos ping %d ok", i + 1);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    /* Advance past rate window -> counters reset; 64 more PINGs succeed. */
    host_h2_set_now(c, 1000 + HOST_H2_RATE_WINDOW_MS);
    for (int i = 0; i < 64; i++) {
      n = put_frame(b, sizeof b, 6, 0x00, 0, ping, 8);
      CHECK(host_h2_input(c, b, n) == 0, "dos ping window2 %d ok", i + 1);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    /* 65th in the same window -> GOAWAY ENHANCE_YOUR_CALM. */
    n = put_frame(b, sizeof b, 6, 0x00, 0, ping, 8);
    CHECK(host_h2_input(c, b, n) < 0, "dos 65th ping rejected");
    expect_goaway_code(c, 11, "dos ping flood ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 8. SETTINGS flood (CVE-2019-9515): frame count (64 ok, 65 -> CALM) and
     per-frame parameter count (64 params ok, 65 params -> CALM). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos settings flood alloc");
  if (c) {
    n = preface_settings(b, sizeof b); /* counts as SETTINGS frame #1 */
    CHECK(host_h2_input(c, b, n) == 0, "dos settings preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 1; i < 64; i++) {
      n = put_frame(b, sizeof b, 4, 0x00, 0, NULL, 0);
      CHECK(host_h2_input(c, b, n) == 0, "dos settings %d ok", i + 1);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    n = put_frame(b, sizeof b, 4, 0x00, 0, NULL, 0);
    CHECK(host_h2_input(c, b, n) < 0, "dos 65th settings rejected");
    expect_goaway_code(c, 11, "dos settings flood ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos settings params alloc");
  if (c) {
    uint8_t sp[65 * 6];
    memset(sp, 0, sizeof sp);
    for (int i = 0; i < 65; i++) {
      sp[i * 6 + 1] = 0x03; /* MAX_CONCURRENT_STREAMS */
      sp[i * 6 + 5] = 100;
    }
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "dos settings params preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    n = put_frame(b, sizeof b, 4, 0x00, 0, sp, 64 * 6);
    CHECK(host_h2_input(c, b, n) == 0, "dos 64 settings params ok");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    n = put_frame(b, sizeof b, 4, 0x00, 0, sp, 65 * 6);
    CHECK(host_h2_input(c, b, n) < 0, "dos 65 settings params rejected");
    expect_goaway_code(c, 11, "dos settings params ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 9. PRIORITY flood (CVE-2019-9513): 128 ok, 129 -> ENHANCE_YOUR_CALM. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos priority alloc");
  if (c) {
    uint8_t prio[5] = {0, 0, 0, 0, 16};
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "dos prio preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 128; i++) {
      n = put_frame(b, sizeof b, 2, 0x00, 1, prio, 5);
      CHECK(host_h2_input(c, b, n) == 0, "dos prio %d ok", i + 1);
    }
    n = put_frame(b, sizeof b, 2, 0x00, 1, prio, 5);
    CHECK(host_h2_input(c, b, n) < 0, "dos 129th prio rejected");
    expect_goaway_code(c, 11, "dos prio flood ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 10. Empty frames flood (CVE-2019-9518): 32 empty non-END_STREAM DATA frames
     ok, non-empty DATA resets streak, 33 consecutive -> ENHANCE_YOUR_CALM. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos empty data alloc");
  if (c) {
    uint8_t one = 'a';
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "dos empty open s1");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 32; i++) {
      n = put_frame(b, sizeof b, 0, 0x00, 1, NULL, 0);
      CHECK(host_h2_input(c, b, n) == 0, "dos empty %d ok", i + 1);
    }
    /* 1 byte of real data resets the consecutive empty counter. */
    n = put_frame(b, sizeof b, 0, 0x00, 1, &one, 1);
    CHECK(host_h2_input(c, b, n) == 0, "dos non-empty resets streak");
    for (int i = 0; i < 32; i++) {
      n = put_frame(b, sizeof b, 0, 0x00, 1, NULL, 0);
      CHECK(host_h2_input(c, b, n) == 0, "dos empty2 %d ok", i + 1);
    }
    n = put_frame(b, sizeof b, 0, 0x00, 1, NULL, 0);
    CHECK(host_h2_input(c, b, n) < 0, "dos 33rd empty data rejected");
    expect_goaway_code(c, 11, "dos empty data ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }

  /* 11. Small WINDOW_UPDATE flood (CVE-2019-9511): 256 increments of 1 ok,
     257th -> ENHANCE_YOUR_CALM; increments of 1024 are not counted. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "dos small wu alloc");
  if (c) {
    uint8_t wu1[4] = {0, 0, 0, 1};
    uint8_t wu1024[4] = {0, 0, 4, 0};
    n = preface_settings(b, sizeof b);
    CHECK(host_h2_input(c, b, n) == 0, "dos wu preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 300; i++) {
      n = put_frame(b, sizeof b, 8, 0x00, 0, wu1024, 4);
      CHECK(host_h2_input(c, b, n) == 0, "dos large wu %d ok", i + 1);
    }
    for (int i = 0; i < 256; i++) {
      n = put_frame(b, sizeof b, 8, 0x00, 0, wu1, 4);
      CHECK(host_h2_input(c, b, n) == 0, "dos small wu %d ok", i + 1);
    }
    n = put_frame(b, sizeof b, 8, 0x00, 0, wu1, 4);
    CHECK(host_h2_input(c, b, n) < 0, "dos 257th small wu rejected");
    expect_goaway_code(c, 11, "dos small wu ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }
}

static uint8_t big_resp_body[20000];

static int handle_big(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  memset(big_resp_body, 'B', sizeof big_resp_body);
  resp->status = 200;
  resp->headers = "content-type: application/octet-stream\r\n";
  resp->headers_len = strlen(resp->headers);
  resp->body = big_resp_body;
  resp->body_len = sizeof big_resp_body;
  return 0;
}

/* 12. Aggregate control frames cap (defaultMaxControlFrames = 512),
   peer GOAWAY and closed-stream large WINDOW_UPDATE accounting,
   host_h2_in_partial backpressure + c->skip tracking, and NULL+0
   scratch-pointer safety in decode_block. */
static void test_review_regressions(void) {
  uint8_t b[16384];
  size_t n, pn = 0;
  const uint8_t *p;
  HostH2 *c;

  /* A. c->scr == NULL empty-literal paths in decode_block (C11 NULL+0 UB check). */
  /* A1: discarded HEADERS (self-dependency stream error -> keep == 0) on a fresh
     HostH2 whose first field is rep == 1, idx == 1 (:authority), empty raw value. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "scr null a1 alloc");
  if (c) {
    /* 5-byte priority (dep=1 self-dep, weight=16) + 0x41 (inc idx 1) + 0x00 (empty val). */
    uint8_t blk[] = {0, 0, 0, 1, 16, 0x41, 0x00};
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x25, 1, blk, sizeof blk);
    CHECK(host_h2_input(c, b, n) == 0, "scr null a1 input");
    CHECK(!host_h2_closing(c), "scr null a1 stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p && rst_code(p, pn, 1) == 1, "scr null a1 stream PROTOCOL_ERROR");
    host_h2_consume(c, pn);
    /* Follow-up normal request confirms dynamic table stayed intact. */
    n = put_frame(b, sizeof b, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "scr null a1 followup");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 3), "scr null a1 followup served");
    host_h2_free(c);
  }
  /* A2: discarded HEADERS on fresh HostH2 with rep == 1, idx == 0, empty name + empty value. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "scr null a2 alloc");
  if (c) {
    uint8_t blk[] = {0, 0, 0, 1, 16, 0x40, 0x00, 0x00};
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x25, 1, blk, sizeof blk);
    CHECK(host_h2_input(c, b, n) == 0, "scr null a2 input");
    CHECK(!host_h2_closing(c), "scr null a2 stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p && rst_code(p, pn, 1) == 1, "scr null a2 stream PROTOCOL_ERROR");
    host_h2_free(c);
  }
  /* A3: kept HEADERS on fresh HostH2 with rep == 3, idx == 0, empty name + empty value. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "scr null a3 alloc");
  if (c) {
    uint8_t blk[] = {0x00, 0x00, 0x00};
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, blk, sizeof blk);
    CHECK(host_h2_input(c, b, n) == 0, "scr null a3 input");
    CHECK(!host_h2_closing(c), "scr null a3 stays open");
    p = host_h2_pending(c, &pn);
    CHECK(p && rst_code(p, pn, 1) == 1, "scr null a3 empty name PROTOCOL_ERROR");
    host_h2_free(c);
  }

  /* B. host_h2_in_partial under output backpressure (complete frames paused in inb). */
  c = host_h2_new(handle_big, NULL, 1024, 16);
  CHECK(c != NULL, "partial backpressure alloc");
  if (c) {
    uint8_t set_win[6] = {0, 4, 0, 0x10, 0, 0}; /* INITIAL_WINDOW_SIZE = 1 MiB */
    uint8_t conn_wu[4] = {0, 0x10, 0, 0};      /* conn WINDOW_UPDATE +1 MiB */
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 4, 0x00, 0, set_win, 6);
    n += put_frame(b + n, sizeof b - n, 8, 0x00, 0, conn_wu, 4);
    CHECK(host_h2_input(c, b, n) == 0, "partial bp preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    /* Queue 4 big responses (80 KiB > H2_OUT_PAUSE = 64 KiB) so pump fills outb >= 64 KiB. */
    n = 0;
    for (int i = 0; i < 4; i++)
      n += put_frame(b + n, sizeof b - n, 1, 0x05, (uint32_t)(2 * i + 1), GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "partial bp burst 1");
    p = host_h2_pending(c, &pn);
    CHECK(p && pn >= 65536, "partial bp filled outb (%zu)", pn);
    CHECK(!host_h2_want_read(c), "partial bp paused reads");
    /* Feed 2 more complete requests while output is backpressured: they sit in inb unparsed. */
    n = put_frame(b, sizeof b, 1, 0x05, 9, GET_BLOCK, sizeof GET_BLOCK);
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 11, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "partial bp burst 2 while paused");
    CHECK(host_h2_in_partial(c) == 0, "partial bp complete frames not misclassified as partial");
    /* Partial consume lowers out_live below H2_OUT_PAUSE before drive() runs: still not partial. */
    host_h2_consume(c, 16384);
    CHECK(host_h2_in_partial(c) == 0, "partial bp after partial flush still not partial");
    /* Drain everything; confirm streams 9 and 11 are served cleanly. */
    int saw9 = 0, saw11 = 0;
    for (int step = 0; step < 32; step++) {
      p = host_h2_pending(c, &pn);
      if (!p || pn == 0) break;
      if (headers_on(p, pn, 9)) saw9 = 1;
      if (headers_on(p, pn, 11)) saw11 = 1;
      host_h2_consume(c, pn);
    }
    CHECK(saw9 && saw11, "partial bp queued frames served (%d %d)", saw9, saw11);
    CHECK(host_h2_in_partial(c) == 0, "partial bp clean at end");
    host_h2_free(c);
  }

  /* C. host_h2_in_partial during skipped oversized frame (c->skip > 0). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "partial skip alloc");
  if (c) {
    uint8_t hdr9[9];
    uint8_t chunk[1000];
    memset(chunk, 'z', sizeof chunk);
    n = preface_settings(b, sizeof b);
    n += put_frame(b + n, sizeof b - n, 1, 0x04, 1, POST_BLOCK, sizeof POST_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "partial skip open s1");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    /* 9-byte DATA header claiming 20000 bytes (> 16384 max_frame) -> stream error + c->skip = 20000. */
    hdr9[0] = (uint8_t)(20000 >> 16);
    hdr9[1] = (uint8_t)(20000 >> 8);
    hdr9[2] = (uint8_t)(20000 & 0xff);
    hdr9[3] = 0; /* DATA */
    hdr9[4] = 0;
    hdr9[5] = 0; hdr9[6] = 0; hdr9[7] = 0; hdr9[8] = 1;
    CHECK(host_h2_input(c, hdr9, 9) == 0, "partial skip oversized hdr");
    p = host_h2_pending(c, &pn);
    CHECK(p && rst_code(p, pn, 1) == 6, "partial skip FRAME_SIZE_ERROR rst");
    host_h2_consume(c, pn);
    CHECK(host_h2_in_partial(c) == 1, "partial skip active after header");
    /* Trickling payload keeps host_h2_in_partial == 1 until all 20000 bytes arrive. */
    for (int i = 0; i < 19; i++) {
      CHECK(host_h2_input(c, chunk, sizeof chunk) == 0, "partial skip chunk %d", i);
      CHECK(host_h2_in_partial(c) == 1, "partial skip still partial %d", i);
    }
    CHECK(host_h2_input(c, chunk, sizeof chunk) == 0, "partial skip final chunk");
    CHECK(host_h2_in_partial(c) == 0, "partial skip cleared when done");
    /* Follow-up request works cleanly. */
    n = put_frame(b, sizeof b, 1, 0x05, 3, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "partial skip followup");
    p = host_h2_pending(c, &pn);
    CHECK(p && headers_on(p, pn, 3), "partial skip followup served");
    host_h2_free(c);
  }

  /* D. Aggregate control frame limit (defaultMaxControlFrames = 512). */
  /* D1: unsolicited PING ACK flood (511 after preface SETTINGS = 512 ok; 512th -> CALM). */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "agg ping ack alloc");
  if (c) {
    uint8_t ping[8] = {0};
    n = preface_settings(b, sizeof b); /* control frame #1 */
    CHECK(host_h2_input(c, b, n) == 0, "agg ping ack preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 511; i++) {
      n = put_frame(b, sizeof b, 6, 0x01, 0, ping, 8);
      CHECK(host_h2_input(c, b, n) == 0, "agg ping ack %d ok", i + 1);
    }
    n = put_frame(b, sizeof b, 6, 0x01, 0, ping, 8);
    CHECK(host_h2_input(c, b, n) < 0, "agg 512th ping ack rejected");
    expect_goaway_code(c, 11, "agg ping ack ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }
  /* D2: mixed control frames each strictly below per-category limit, summing past 512. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "agg mixed alloc");
  if (c) {
    uint8_t ping[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t prio[5] = {0, 0, 0, 0, 16};
    uint8_t wu1[4] = {0, 0, 0, 1};
    uint8_t rst_cancel[4] = {0, 0, 0, 8};
    n = preface_settings(b, sizeof b); /* #1 */
    CHECK(host_h2_input(c, b, n) == 0, "agg mixed preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 60; i++) { /* 60 SETTINGS (< 64) -> total 61 */
      n = put_frame(b, sizeof b, 4, 0x00, 0, NULL, 0);
      CHECK(host_h2_input(c, b, n) == 0, "agg mixed set %d", i);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    for (int i = 0; i < 60; i++) { /* 60 PING (< 64) -> total 121 */
      n = put_frame(b, sizeof b, 6, 0x00, 0, ping, 8);
      CHECK(host_h2_input(c, b, n) == 0, "agg mixed ping %d", i);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    for (int i = 0; i < 120; i++) { /* 120 PRIORITY (< 128) -> total 241 */
      n = put_frame(b, sizeof b, 2, 0x00, 1, prio, 5);
      CHECK(host_h2_input(c, b, n) == 0, "agg mixed prio %d", i);
    }
    for (int i = 0; i < 200; i++) { /* 200 small WU (< 256) -> total 441 */
      n = put_frame(b, sizeof b, 8, 0x00, 0, wu1, 4);
      CHECK(host_h2_input(c, b, n) == 0, "agg mixed wu %d", i);
    }
    for (int i = 0; i < 71; i++) { /* 71 peer RST (< 200) -> total 512 */
      uint32_t sid = (uint32_t)(2 * i + 1);
      n = put_frame(b, sizeof b, 1, 0x04, sid, POST_BLOCK, sizeof POST_BLOCK);
      n += put_frame(b + n, sizeof b - n, 3, 0x00, sid, rst_cancel, 4);
      CHECK(host_h2_input(c, b, n) == 0, "agg mixed rst %d", i);
      p = host_h2_pending(c, &pn);
      host_h2_consume(c, pn);
    }
    /* 513th control frame (61st PING, well under 64) triggers aggregate cap. */
    n = put_frame(b, sizeof b, 6, 0x00, 0, ping, 8);
    CHECK(host_h2_input(c, b, n) < 0, "agg mixed 513th rejected");
    expect_goaway_code(c, 11, "agg mixed ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }
  /* D3: repeated peer GOAWAY frames count toward aggregate control frames. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "agg goaway alloc");
  if (c) {
    uint8_t ga[8] = {0};
    n = preface_settings(b, sizeof b); /* #1 */
    CHECK(host_h2_input(c, b, n) == 0, "agg goaway preface");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    for (int i = 0; i < 511; i++) {
      n = put_frame(b, sizeof b, 7, 0x00, 0, ga, 8);
      CHECK(host_h2_input(c, b, n) == 0, "agg goaway %d ok", i + 1);
    }
    n = put_frame(b, sizeof b, 7, 0x00, 0, ga, 8);
    CHECK(host_h2_input(c, b, n) < 0, "agg 512th goaway rejected");
    expect_goaway_code(c, 11, "agg goaway ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }
  /* D4: large WINDOW_UPDATE on an already-closed stream counts toward control frames,
     while large WINDOW_UPDATE on stream 0 does not. */
  c = host_h2_new(handle, NULL, 1024, 16);
  CHECK(c != NULL, "agg closed wu alloc");
  if (c) {
    uint8_t wu1024[4] = {0, 0, 4, 0};
    n = preface_settings(b, sizeof b); /* #1 */
    n += put_frame(b + n, sizeof b - n, 1, 0x05, 1, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(host_h2_input(c, b, n) == 0, "agg closed wu s1");
    p = host_h2_pending(c, &pn);
    host_h2_consume(c, pn);
    /* Stream 1 is now closed and released. 600 large WUs on stream 0 stay allowed. */
    for (int i = 0; i < 600; i++) {
      n = put_frame(b, sizeof b, 8, 0x00, 0, wu1024, 4);
      CHECK(host_h2_input(c, b, n) == 0, "agg conn large wu %d ok", i + 1);
    }
    for (int i = 0; i < 511; i++) {
      n = put_frame(b, sizeof b, 8, 0x00, 1, wu1024, 4);
      CHECK(host_h2_input(c, b, n) == 0, "agg closed wu %d ok", i + 1);
    }
    n = put_frame(b, sizeof b, 8, 0x00, 1, wu1024, 4);
    CHECK(host_h2_input(c, b, n) < 0, "agg 512th closed wu rejected");
    expect_goaway_code(c, 11, "agg closed wu ENHANCE_YOUR_CALM");
    host_h2_free(c);
  }
}

int main(void) {
  test_first_frame_settings();
  test_even_stream_id();
  test_streams_concurrency_edge_cases();
  test_trailer_end_stream();
  test_recv_window_policy();
  test_header_block_cap();
  test_header_table_cap();
  test_dos_mitigations();
  test_review_regressions();
  test_dyn_decode_oom();
  test_dyn_encode_oom();
  test_body_oom();
  test_body_cap_stays_up();
  test_copy_oom();
  test_huff_oom();
  test_h1_oom();
  test_resp_header_oom();
  test_resp_body_oom();
  test_streams_advertised();
  test_streams_range();
  test_streams_cap(1);
  test_streams_cap(4);
  test_streams_cap(32);
  test_streams_cap(100);
  test_streams_cap(256);
  test_peer_rst_class();
  test_request_memo_insert();
  test_request_memo_evict();
  test_request_memo_invalid();
  test_response_memo();
  test_response_memo_table_size();
  test_encoder_table_size_update();
  test_response_index_roundtrip();
  test_index_shift();
  test_encoder_evict_under_cap();
  test_date_roll_memo();
  test_table_size_memo_decodes();
  test_huffman_memo_dropped();
  test_huffman_memo_date_roll();
  test_header_order();
  test_header_order_size_update();
  test_header_order_reset();
  test_stream_index();
  test_pull_large();
  test_pull_window();
  test_pull_max_frame();
  test_pull_head();
  test_head_rq_memo_no_data();
  test_pull_free_mid();
  test_pull_short(1, "short");
  test_pull_short(2, "pull -1");
  test_pull_peer_rst_mid();
  test_pull_conn_window();
  if (failures) {
    fprintf(stderr, "%d failed, %lu checks\n", failures, checks);
    return 1;
  }
  printf("ok %lu checks\n", checks);
  return 0;
}
