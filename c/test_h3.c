/* Book checks for priv/muro/http3/h3.muro. No socket. */

#include <stdio.h>
#include <stdint.h>

#include "h3.h"

static int failures;
static int checks;

#define CHECK(cond, ...)                                                       \
  do {                                                                         \
    checks++;                                                                  \
    if (!(cond)) {                                                             \
      failures++;                                                              \
      fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                     \
      fprintf(stderr, __VA_ARGS__);                                            \
      fprintf(stderr, "\n");                                                   \
    }                                                                          \
  } while (0)

static muro__slice B(const uint8_t *p, size_t n) { return muro__slice_of(p, n); }

static void check_vi(const char *name, const uint8_t *p, size_t n, uint64_t ok, uint64_t value,
                      uint64_t used) {
  h3_Vi v = h3_varint(B(p, n));
  CHECK(h3_viOk(v) == ok, "%s ok %llu", name, (unsigned long long)h3_viOk(v));
  CHECK(h3_viValue(v) == value, "%s value %llu", name, (unsigned long long)h3_viValue(v));
  CHECK(h3_viN(v) == used, "%s n %llu", name, (unsigned long long)h3_viN(v));
}

static void check_fh(const char *name, const uint8_t *p, size_t n, uint64_t ok, uint64_t ty,
                      uint64_t len, uint64_t used) {
  h3_Fh h = h3_frameHeader(B(p, n));
  CHECK(h3_fhOk(h) == ok, "%s ok %llu", name, (unsigned long long)h3_fhOk(h));
  CHECK(h3_fhType(h) == ty, "%s type %llu", name, (unsigned long long)h3_fhType(h));
  CHECK(h3_fhLen(h) == len, "%s length %llu", name, (unsigned long long)h3_fhLen(h));
  CHECK(h3_fhN(h) == used, "%s n %llu", name, (unsigned long long)h3_fhN(h));
}

static void check_varints(void) {
  static const uint8_t b1[] = {0x25};
  static const uint8_t b2[] = {0x7b, 0xbd};
  static const uint8_t b4[] = {0x9d, 0x7f, 0x3e, 0x7d};
  static const uint8_t b8[] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c};
  static const uint8_t b37[] = {0x40, 0x25};
  static const uint8_t rest[] = {0x25, 0xff};
  static const uint8_t max1[] = {0x3f};
  static const uint8_t max2[] = {0x7f, 0xff};
  static const uint8_t max4[] = {0xbf, 0xff, 0xff, 0xff};
  static const uint8_t max8[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  static const uint8_t zero[] = {0x00};
  static const uint8_t t2[] = {0x7b};
  static const uint8_t t4[] = {0x9d, 0x7f, 0x3e};
  static const uint8_t t8[] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8};
  static const uint8_t t4one[] = {0x80};
  static const uint8_t t8one[] = {0xc0};

  check_vi("1", b1, sizeof b1, 1, 37, 1);
  check_vi("2", b2, sizeof b2, 1, 15293, 2);
  check_vi("4", b4, sizeof b4, 1, 494878333, 4);
  check_vi("8", b8, sizeof b8, 1, 151288809941952652ull, 8);
  check_vi("2-of-37", b37, sizeof b37, 1, 37, 2);
  check_vi("1-rest", rest, sizeof rest, 1, 37, 1);
  check_vi("max-1", max1, sizeof max1, 1, 63, 1);
  check_vi("max-2", max2, sizeof max2, 1, 16383, 2);
  check_vi("max-4", max4, sizeof max4, 1, 1073741823ull, 4);
  check_vi("max-8", max8, sizeof max8, 1, 4611686018427387903ull, 8);
  check_vi("zero", zero, sizeof zero, 1, 0, 1);
  check_vi("empty", zero, 0, 0, 0, 0);
  check_vi("trunc-2", t2, sizeof t2, 0, 0, 0);
  check_vi("trunc-4", t4, sizeof t4, 0, 0, 0);
  check_vi("trunc-8", t8, sizeof t8, 0, 0, 0);
  check_vi("trunc-4-one", t4one, sizeof t4one, 0, 0, 0);
  check_vi("trunc-8-one", t8one, sizeof t8one, 0, 0, 0);
}

static void check_headers(void) {
  static const uint8_t short_h[] = {0x00, 0x04};
  static const uint8_t payload[] = {0x00, 0x04, 0x61, 0x62, 0x63, 0x64};
  static const uint8_t zero[] = {0x00, 0x00};
  static const uint8_t rfc[] = {0x25, 0x7b, 0xbd};
  static const uint8_t long_ty[] = {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c, 0x00};
  static const uint8_t trunc_ty[] = {0x40};
  static const uint8_t trunc_len[] = {0x00, 0x40};
  static const uint8_t trunc_after[] = {0x40, 0x00};

  check_fh("short", short_h, sizeof short_h, 1, 0, 4, 2);
  check_fh("payload", payload, sizeof payload, 1, 0, 4, 2);
  check_fh("zero", zero, sizeof zero, 1, 0, 0, 2);
  check_fh("rfc", rfc, sizeof rfc, 1, 37, 15293, 3);
  check_fh("long-type", long_ty, sizeof long_ty, 1, 151288809941952652ull, 0, 9);
  check_fh("empty", zero, 0, 0, 0, 0, 0);
  check_fh("trunc-type", trunc_ty, sizeof trunc_ty, 0, 0, 0, 0);
  check_fh("trunc-len", trunc_len, sizeof trunc_len, 0, 0, 0, 0);
  check_fh("trunc-after-type", trunc_after, sizeof trunc_after, 0, 0, 0, 0);
}

int main(void) {
  unsigned long before = muro_http_allocs();
  CHECK(before == 0, "allocs start");
  check_varints();
  check_headers();
  CHECK(muro_http_allocs() == 0, "allocs");
  if (failures) {
    fprintf(stderr, "%d of %d checks failed\n", failures, checks);
    return 1;
  }
  printf("ok %d\n", checks);
  return 0;
}
