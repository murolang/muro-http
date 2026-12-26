/* SumRequest and SumReply codec. The gRPC book does not contain it. */

#include <stdio.h>
#include <string.h>

#include "getsum.h"
#include "grpc.h"

static int failures;
static int checks;

#define CHECK(cond, ...)                                                                   \
  do {                                                                                     \
    checks++;                                                                              \
    if (!(cond)) {                                                                         \
      failures++;                                                                          \
      fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                                 \
      fprintf(stderr, __VA_ARGS__);                                                        \
      fprintf(stderr, "\n");                                                               \
    }                                                                                      \
  } while (0)

static const uint8_t *PATH = (const uint8_t *)"/benchmark.BenchmarkService/GetSum";

static void expect_dec(const char *name, const uint8_t *p, size_t n, int ok, uint32_t a, uint32_t b) {
  uint32_t ga = 9;
  uint32_t gb = 9;
  int rc = getsum_decode(p, n, &ga, &gb);
  if (!ok) {
    CHECK(rc != 0, "%s want fail", name);
    return;
  }
  CHECK(rc == 0 && ga == a && gb == b, "%s rc %d a %u b %u", name, rc, ga, gb);
}

static void expect_payload(const char *name, uint32_t sum, const uint8_t *want, size_t n) {
  uint8_t buf[16];
  size_t got = getsum_payload_put(sum, buf, sizeof buf);
  CHECK(getsum_payload_len(sum) == n, "%s len %zu want %zu", name, getsum_payload_len(sum), n);
  CHECK(got == n && memcmp(buf, want, n) == 0, "%s bytes", name);
}

static void expect_frame(const char *name, uint32_t sum, const uint8_t *want, size_t n) {
  uint8_t buf[16];
  uint8_t pay[11];
  size_t plen = getsum_payload_put(sum, pay, sizeof pay);
  size_t i;
  CHECK(plen + 5 == n, "%s frame len", name);
  for (i = 0; i < 5; i++) buf[i] = (uint8_t)grpc_frameHeadByte(plen, i);
  memcpy(buf + 5, pay, plen);
  CHECK(memcmp(buf, want, n) == 0, "%s frame", name);
}

int main(void) {
  static const uint8_t arena[] = {0x08, 0x01, 0x10, 0x02};
  static const uint8_t skipu[] = {0x18, 0x01, 0x08, 0x01, 0x10, 0x02};
  static const uint8_t dup[] = {0x08, 0x01, 0x08, 0x05, 0x10, 0x02};
  static const uint8_t badw[] = {0x0a, 0x01, 0x00};
  static const uint8_t neg[] = {0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
                                0x10, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01};
  static const uint8_t pay3[] = {0x08, 0x03};
  static const uint8_t pay0[] = {0x08, 0x00};
  static const uint8_t pay127[] = {0x08, 0x7f};
  static const uint8_t pay128[] = {0x08, 0x80, 0x01};
  static const uint8_t paymax[] = {0x08, 0xff, 0xff, 0xff, 0xff, 0x07};
  static const uint8_t payneg[] = {0x08, 0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01};
  static const uint8_t reply3[] = {0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x03};
  static const uint8_t reply0[] = {0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00};
  static const uint8_t bmin[] = {0x08, 0x80, 0x80, 0x80, 0x80, 0xf8, 0xff, 0xff, 0xff, 0xff, 0x01};
  uint8_t nine[18];
  uint8_t eight[16];
  uint8_t fixed64[1 + 8 + 4];
  uint8_t fixed32[1 + 4 + 4];
  uint8_t lendelim[2 + 3 + 4];
  unsigned i;
  uint32_t a = 0;
  uint32_t b = 0;

  CHECK(getsum_path(PATH, 34) == 1, "path");
  CHECK(getsum_path(PATH, 33) == 0, "path short");
  CHECK(getsum_path(PATH, 35) == 0, "path long");
  CHECK(getsum_path((const uint8_t *)"/nope", 5) == 0, "nope");
  CHECK(getsum_path((const uint8_t *)"/benchmark.BenchmarkService/getsum", 34) == 0, "case");
  CHECK(getsum_path((const uint8_t *)"/other.Service/Method", 20) == 0, "other");
  CHECK(getsum_path(NULL, 0) == 0, "null");

  CHECK(getsum_add32(1, 2) == 3, "1+2");
  CHECK(getsum_add32(4294967295u, 4294967294u) == 4294967293u, "-1+-2");
  CHECK(getsum_add32(2147483648u, 4294967295u) == 2147483647u, "min+-1");
  CHECK(getsum_add32(100, 999) == 1099, "100+999");
  CHECK(getsum_add32(127, 128) == 255, "127+128");

  expect_dec("arena", arena, sizeof arena, 1, 1, 2);
  expect_dec("empty", NULL, 0, 1, 0, 0);
  expect_dec("empty-bytes", (const uint8_t *)"", 0, 1, 0, 0);
  expect_dec("skip", skipu, sizeof skipu, 1, 1, 2);
  expect_dec("dup", dup, sizeof dup, 1, 5, 2);
  expect_dec("bad-wire", badw, sizeof badw, 0, 0, 0);
  expect_dec("neg", neg, sizeof neg, 1, 4294967295u, 4294967294u);
  CHECK(getsum_decode(neg, sizeof neg, &a, &b) == 0, "neg rc");
  CHECK(getsum_add32(a, b) == 4294967293u, "neg sum");

  memset(nine, 0, sizeof nine);
  for (i = 0; i < 9; i++) {
    nine[i * 2] = 0x18;
    nine[i * 2 + 1] = 0x01;
  }
  expect_dec("nine", nine, sizeof nine, 0, 0, 0);
  memset(eight, 0, sizeof eight);
  for (i = 0; i < 8; i++) {
    eight[i * 2] = 0x18;
    eight[i * 2 + 1] = 0x01;
  }
  expect_dec("eight", eight, sizeof eight, 1, 0, 0);

  memset(fixed64, 0, sizeof fixed64);
  fixed64[0] = 0x19;
  fixed64[9] = 0x08;
  fixed64[10] = 0x01;
  fixed64[11] = 0x10;
  fixed64[12] = 0x02;
  expect_dec("fixed64", fixed64, sizeof fixed64, 1, 1, 2);

  memset(fixed32, 0, sizeof fixed32);
  fixed32[0] = 0x1d;
  fixed32[5] = 0x08;
  fixed32[6] = 0x01;
  fixed32[7] = 0x10;
  fixed32[8] = 0x02;
  expect_dec("fixed32", fixed32, sizeof fixed32, 1, 1, 2);

  lendelim[0] = 0x1a;
  lendelim[1] = 0x03;
  lendelim[2] = 0x01;
  lendelim[3] = 0x02;
  lendelim[4] = 0x03;
  lendelim[5] = 0x08;
  lendelim[6] = 0x01;
  lendelim[7] = 0x10;
  lendelim[8] = 0x02;
  expect_dec("len", lendelim, sizeof lendelim, 1, 1, 2);

  expect_dec("field0", (const uint8_t *)"\x00", 1, 0, 0, 0);
  expect_dec("group", (const uint8_t *)"\x1b", 1, 0, 0, 0);
  expect_dec("trunc-var", (const uint8_t *)"\x08\x80", 2, 0, 0, 0);
  {
    uint8_t ten[11];
    memset(ten, 0xff, 10);
    ten[0] = 0x08;
    ten[10] = 0x02;
    expect_dec("tenth", ten, sizeof ten, 0, 0, 0);
  }

  expect_payload("p3", 3, pay3, sizeof pay3);
  expect_payload("p0", 0, pay0, sizeof pay0);
  expect_payload("p127", 127, pay127, sizeof pay127);
  expect_payload("p128", 128, pay128, sizeof pay128);
  expect_payload("pmax", 2147483647u, paymax, sizeof paymax);
  expect_payload("pneg", 4294967293u, payneg, sizeof payneg);
  expect_payload("pmin", 2147483648u, bmin, sizeof bmin);
  CHECK(getsum_payload_put(3, NULL, 8) == 0, "null dst");
  {
    uint8_t one[1] = {0};
    CHECK(getsum_payload_put(3, one, 1) == 0, "short dst");
  }

  expect_frame("r3", 3, reply3, sizeof reply3);
  expect_frame("r0", 0, reply0, sizeof reply0);
  {
    uint8_t frame[16];
    uint8_t pay[11];
    size_t plen = getsum_payload_put(4294967293u, pay, sizeof pay);
    size_t i;
    CHECK(plen == 11, "neg payload");
    for (i = 0; i < 5; i++) frame[i] = (uint8_t)grpc_frameHeadByte(plen, i);
    memcpy(frame + 5, pay, plen);
    CHECK(frame[4] == 11 && frame[6] == 253 && frame[15] == 1, "neg frame bytes");
    CHECK(grpc_frameHeadLen() == 5, "head");
  }

  if (failures) {
    fprintf(stderr, "%d checks, %d failed\n", checks, failures);
    return 1;
  }
  printf("ok %d checks\n", checks);
  return 0;
}
