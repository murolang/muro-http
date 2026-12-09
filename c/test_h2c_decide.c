/* Preface decision, with no socket. Every prefix length, a wrong
   octet at every position, and octets that follow a real preface. */

#include "h2c.h"

#include <stdio.h>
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

/* Shared listener, peer still open, idle not fired. */
static int decide2(const uint8_t *p, size_t n) {
  return h2c_decide(p, n, 0, 0, 0);
}

static void test_prefixes(void) {
  size_t n;
  CHECK(sizeof PREFACE - 1 == 24, "preface is 24 octets");
  CHECK(decide2(NULL, 0) == H2C_NEED, "empty");
  CHECK(decide2(PREFACE, 0) == H2C_NEED, "zero length");
  for (n = 1; n < 24; n++) {
    CHECK(decide2(PREFACE, n) == H2C_NEED, "prefix %zu", n);
  }
  CHECK(decide2(PREFACE, 24) == H2C_HTTP2, "exact preface");
}

static void test_tail(void) {
  uint8_t b[64];
  memcpy(b, PREFACE, 24);
  b[24] = 0;
  b[25] = 4;
  b[26] = 0;
  CHECK(decide2(b, 27) == H2C_HTTP2, "preface then a frame header");
  memset(b + 24, 0xff, 40);
  CHECK(decide2(b, 64) == H2C_HTTP2, "preface then junk still HTTP/2");
}

static void test_wrong_octet(void) {
  size_t i, n;
  unsigned delta;
  for (i = 0; i < 24; i++) {
    uint8_t one[40];
    memcpy(one, PREFACE, 24);
    one[i] = (uint8_t)(one[i] ^ 1);
    for (n = 0; n <= 24; n++) {
      int want = n <= i ? H2C_NEED : H2C_HTTP1;
      CHECK(decide2(one, n) == want, "xor 1 at %zu, %zu octets", i, n);
    }
    memcpy(one + 24, PREFACE, 16);
    CHECK(decide2(one, 40) == H2C_HTTP1, "wrong octet %zu then more", i);
    for (delta = 1; delta < 256; delta++) {
      uint8_t b[24];
      memcpy(b, PREFACE, 24);
      b[i] = (uint8_t)(PREFACE[i] ^ (uint8_t)delta);
      CHECK(decide2(b, i + 1) == H2C_HTTP1, "delta %u at %zu", delta, i);
      CHECK(decide2(b, 24) == H2C_HTTP1, "delta %u at %zu full", delta, i);
    }
  }
}

static void test_http11(void) {
  static const char *reqs[] = {
      "GET / HTTP/1.1\r\n\r\n",
      "POST / HTTP/1.1\r\n\r\n",
      "PUT / HTTP/1.1\r\n\r\n",
      "PATCH / HTTP/1.1\r\n\r\n",
      "PROPFIND / HTTP/1.1\r\n\r\n",
      "P",
      "PR",
      "PRI * HTTP/1.1\r\n\r\nSM\r\n\r\n",
      "GET / HTTP/2.0\r\nHost: h\r\n\r\n",
  };
  size_t i;
  /* "P" and "PR" are real prefixes. The rest diverge. */
  CHECK(decide2((const uint8_t *)"P", 1) == H2C_NEED, "P is a prefix");
  CHECK(decide2((const uint8_t *)"PR", 2) == H2C_NEED, "PR is a prefix");
  CHECK(decide2((const uint8_t *)"PO", 2) == H2C_HTTP1, "PO diverges");
  CHECK(decide2((const uint8_t *)"PU", 2) == H2C_HTTP1, "PU diverges");
  CHECK(decide2((const uint8_t *)"PA", 2) == H2C_HTTP1, "PA diverges");
  for (i = 0; i < sizeof reqs / sizeof reqs[0]; i++) {
    const char *s = reqs[i];
    size_t n = strlen(s);
    int got;
    if (n <= 2 && (s[0] == 'P') && (n == 1 || s[1] == 'R')) continue;
    got = decide2((const uint8_t *)s, n);
    CHECK(got == H2C_HTTP1, "request %s decided %d", s, got);
  }
}

static void test_h2_only(void) {
  uint8_t bad[8];
  memset(bad, 'X', sizeof bad);
  CHECK(h2c_decide(bad, sizeof bad, 0, 0, 1) == H2C_ERR, "bad preface h2-only");
  CHECK(h2c_decide(PREFACE, 8, 0, 0, 1) == H2C_NEED, "partial still waiting");
  CHECK(h2c_decide(PREFACE, 8, 1, 0, 1) == H2C_ERR, "partial eof h2-only");
  CHECK(h2c_decide(PREFACE, 8, 0, 1, 1) == H2C_ERR, "partial idle h2-only");
  CHECK(h2c_decide(PREFACE, 24, 1, 1, 1) == H2C_HTTP2, "full preface even if closed");
  CHECK(h2c_decide(bad, sizeof bad, 0, 0, 0) == H2C_HTTP1, "bad preface shared");
  CHECK(h2c_decide(PREFACE, 8, 1, 0, 0) == H2C_HTTP1, "partial eof shared");
  CHECK(h2c_decide(NULL, 0, 0, 1, 1) == H2C_ERR, "idle empty h2-only");
  CHECK(h2c_decide(NULL, 0, 0, 1, 0) == H2C_HTTP1, "idle empty shared");
}

int main(void) {
  test_prefixes();
  test_tail();
  test_wrong_octet();
  test_http11();
  test_h2_only();
  if (failures) {
    fprintf(stderr, "test_h2c_decide: %d of %lu checks failed\n", failures, checks);
    return 1;
  }
  printf("OK (%lu checks)\n", checks);
  return 0;
}
