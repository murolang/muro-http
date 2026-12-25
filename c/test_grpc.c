/* Book checks for priv/muro/grpc/grpc.muro. No socket. */

#include <stdio.h>
#include <string.h>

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

static muro__slice S(const void *p, size_t n) { return muro__slice_of((const uint8_t *)p, n); }

static const char *POST = "POST";
static const char *PATH = "/benchmark.BenchmarkService/GetSum";
static const char *CT = "application/grpc";
static const char *TE = "trailers";

static grpc_Verdict judge_body(const char *method, const char *path, const char *ctype, const char *te,
                               const uint8_t *body, size_t n) {
  return grpc_judge(S(method, strlen(method)), S(path, strlen(path)), S(ctype, strlen(ctype)),
                    S(te, strlen(te)), S(body, n));
}

static grpc_CallFault fault_body(const char *method, const char *path, const char *ctype, const char *te,
                                 const uint8_t *body, size_t n) {
  return grpc_judgeFault(S(method, strlen(method)), S(path, strlen(path)), S(ctype, strlen(ctype)),
                         S(te, strlen(te)), S(body, n));
}

static void expect_fault(const char *name, grpc_CallFault got, grpc_CallFault want) {
  CHECK(got == want, "%s fault %d want %d", name, (int)got, (int)want);
}

static void check_reply(uint64_t sum, const uint8_t *want, size_t n) {
  uint64_t len = grpc_replyFrameLen(sum);
  uint64_t i;
  CHECK(len == n, "reply len %llu want %zu", (unsigned long long)len, n);
  for (i = 0; i < n && i < len; i++) {
    uint64_t b = grpc_replyByte(sum, i);
    CHECK(b == want[i], "reply[%llu]=%llu want %u", (unsigned long long)i, (unsigned long long)b, want[i]);
  }
}

static void check_varint(uint64_t v, const uint8_t *want, size_t n) {
  uint64_t len = grpc_int32VarLen(v);
  uint64_t i;
  CHECK(len == n, "varint len %llu want %zu for %llu", (unsigned long long)len, n, (unsigned long long)v);
  for (i = 0; i < n && i < len; i++) {
    uint64_t b = grpc_int32Byte(v, i);
    CHECK(b == want[i], "varint %llu [%llu]=%llu want %u", (unsigned long long)v, (unsigned long long)i,
          (unsigned long long)b, want[i]);
  }
}

int main(void) {
  static const uint8_t arena[] = {0x00, 0x00, 0x00, 0x00, 0x04, 0x08, 0x01, 0x10, 0x02};
  static const uint8_t reply3[] = {0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x03};
  static const uint8_t reply0[] = {0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00};
  static const uint8_t b127[] = {0x7f};
  static const uint8_t b128[] = {0x80, 0x01};
  static const uint8_t bmax[] = {0xff, 0xff, 0xff, 0xff, 0x07};
  static const uint8_t bneg[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01};
  static const uint8_t bmin[] = {0x80, 0x80, 0x80, 0x80, 0xf8, 0xff, 0xff, 0xff, 0xff, 0x01};
  static const uint8_t negmsg[] = {0x00, 0x00, 0x00, 0x00, 0x16, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0xff, 0x01, 0x10, 0xfe, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0xff, 0x01};
  static const uint8_t skipu[] = {0x00, 0x00, 0x00, 0x00, 0x06, 0x18, 0x01, 0x08, 0x01, 0x10, 0x02};
  static const uint8_t dup[] = {0x00, 0x00, 0x00, 0x00, 0x06, 0x08, 0x01, 0x08, 0x05, 0x10, 0x02};
  static const uint8_t emptyf[] = {0x00, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t comp[] = {0x01, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t badf[] = {0x02, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t trunc[] = {0x00, 0x00, 0x00, 0x00, 0x04, 0x08, 0x01};
  static const uint8_t extra[] = {0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x01, 0xff};
  static const uint8_t badw[] = {0x00, 0x00, 0x00, 0x00, 0x03, 0x0a, 0x01, 0x00};
  static const uint8_t over[] = {0x00, 0x00, 0x40, 0x00, 0x01};
  uint8_t nine[5 + 18];
  uint8_t fixed64[5 + 1 + 8 + 4];
  grpc_Verdict v;
  unsigned i;
  uint64_t n;

  for (n = 0; n <= 16; n++) CHECK(grpc_statusInRange(n) == 1, "status %llu", (unsigned long long)n);
  CHECK(grpc_statusInRange(17) == 0, "status 17");
  CHECK(grpc_defaultMaxMsg() == 4194304ull, "cap");

  CHECK(grpc_add32(1, 2) == 3, "1+2");
  CHECK(grpc_add32(4294967295ull, 4294967294ull) == 4294967293ull, "-1+-2");
  CHECK(grpc_add32(2147483648ull, 4294967295ull) == 2147483647ull, "min+-1");
  CHECK(grpc_add32(100, 999) == 1099, "100+999");
  CHECK(grpc_add32(127, 128) == 255, "127+128");

  check_varint(0, (const uint8_t *)"\x00", 1);
  check_varint(127, b127, 1);
  check_varint(128, b128, 2);
  check_varint(16383, (const uint8_t *)"\xff\x7f", 2);
  check_varint(16384, (const uint8_t *)"\x80\x80\x01", 3);
  check_varint(2097151, (const uint8_t *)"\xff\xff\x7f", 3);
  check_varint(2097152, (const uint8_t *)"\x80\x80\x80\x01", 4);
  check_varint(268435455, (const uint8_t *)"\xff\xff\xff\x7f", 4);
  check_varint(268435456, (const uint8_t *)"\x80\x80\x80\x80\x01", 5);
  check_varint(2147483647ull, bmax, 5);
  check_varint(4294967295ull, bneg, 10);
  check_varint(2147483648ull, bmin, 10);
  CHECK(grpc_int32Byte(4294967295ull, 10) == 0, "past end");

  check_reply(3, reply3, sizeof reply3);
  check_reply(0, reply0, sizeof reply0);
  CHECK(grpc_replyFrameLen(4294967293ull) == 16, "neg reply len");
  CHECK(grpc_replyByte(4294967293ull, 6) == 253, "neg reply low");
  CHECK(grpc_replyByte(4294967293ull, 15) == 1, "neg reply high");

  expect_fault("arena", fault_body(POST, PATH, CT, TE, arena, sizeof arena), grpc_muro__tag_CallFault_callOk);
  v = judge_body(POST, PATH, CT, TE, arena, sizeof arena);
  CHECK(grpc_verdictA(v) == 1 && grpc_verdictB(v) == 2, "arena fields");
  CHECK(grpc_verdictHttp(v) == 200 && grpc_verdictGrpc(v) == 0, "arena status");
  CHECK(grpc_formOf(grpc_muro__tag_CallFault_callOk) == grpc_muro__tag_ReplyForm_formMessage, "form ok");
  CHECK(grpc_add32(grpc_verdictA(v), grpc_verdictB(v)) == 3, "arena sum");

  expect_fault("plus", fault_body(POST, PATH, "application/grpc+proto", TE, arena, sizeof arena),
               grpc_muro__tag_CallFault_callOk);
  expect_fault("case", fault_body(POST, PATH, "Application/gRPC", "Trailers", arena, sizeof arena),
               grpc_muro__tag_CallFault_callOk);
  expect_fault("param", fault_body(POST, PATH, "application/grpc;foo=1", TE, arena, sizeof arena),
               grpc_muro__tag_CallFault_callOk);
  expect_fault("grpcx", fault_body(POST, PATH, "application/grpcx", TE, arena, sizeof arena),
               grpc_muro__tag_CallFault_callType);
  expect_fault("empty-plus", fault_body(POST, PATH, "application/grpc+", TE, arena, sizeof arena),
               grpc_muro__tag_CallFault_callType);
  expect_fault("get-bare", fault_body("GET", "/", "", "", NULL, 0), grpc_muro__tag_CallFault_callType);
  expect_fault("get-grpc", fault_body("GET", PATH, CT, TE, NULL, 0), grpc_muro__tag_CallFault_callMethod);
  expect_fault("post-lower", fault_body("post", PATH, CT, TE, arena, sizeof arena),
               grpc_muro__tag_CallFault_callMethod);
  expect_fault("missing-te", fault_body(POST, PATH, CT, "", arena, sizeof arena), grpc_muro__tag_CallFault_callTe);
  expect_fault("bad-te", fault_body(POST, PATH, CT, "trailers, deflate", arena, sizeof arena),
               grpc_muro__tag_CallFault_callTe);
  expect_fault("bad-path", fault_body(POST, "/nope", CT, TE, arena, sizeof arena),
               grpc_muro__tag_CallFault_callPath);

  CHECK(grpc_httpOf(grpc_muro__tag_CallFault_callType) == 415, "415");
  CHECK(grpc_httpOf(grpc_muro__tag_CallFault_callMethod) == 405, "405");
  CHECK(grpc_httpOf(grpc_muro__tag_CallFault_callTe) == 400, "400");
  CHECK(grpc_httpOf(grpc_muro__tag_CallFault_callPath) == 200, "path http");
  CHECK(grpc_grpcOf(grpc_muro__tag_CallFault_callPath) == 12, "unimplemented");
  CHECK(grpc_grpcOf(grpc_muro__tag_CallFault_callCompressed) == 12, "compressed code");
  CHECK(grpc_grpcOf(grpc_muro__tag_CallFault_callBadFlag) == 13, "bad flag code");
  CHECK(grpc_grpcOf(grpc_muro__tag_CallFault_callTrunc) == 13, "trunc code");
  CHECK(grpc_grpcOf(grpc_muro__tag_CallFault_callOversizze) == 8, "oversize code");
  CHECK(grpc_grpcOf(grpc_muro__tag_CallFault_callProto) == 3, "proto code");
  CHECK(grpc_formOf(grpc_muro__tag_CallFault_callType) == grpc_muro__tag_ReplyForm_formHttp, "form http");
  CHECK(grpc_formOf(grpc_muro__tag_CallFault_callPath) == grpc_muro__tag_ReplyForm_formTrailers, "form trail");
  CHECK(grpc_noteOf(grpc_muro__tag_CallFault_callPath) == grpc_muro__tag_Note_noteUnimplemented, "note path");
  CHECK(grpc_noteOf(grpc_muro__tag_CallFault_callProto) == grpc_muro__tag_Note_noteBadBody, "note proto");
  CHECK(grpc_noteOf(grpc_muro__tag_CallFault_callOk) == grpc_muro__tag_Note_noteNone, "note ok");

  expect_fault("compressed", fault_body(POST, PATH, CT, TE, comp, sizeof comp),
               grpc_muro__tag_CallFault_callCompressed);
  expect_fault("bad-flag", fault_body(POST, PATH, CT, TE, badf, sizeof badf),
               grpc_muro__tag_CallFault_callBadFlag);
  expect_fault("trunc", fault_body(POST, PATH, CT, TE, trunc, sizeof trunc), grpc_muro__tag_CallFault_callTrunc);
  expect_fault("extra", fault_body(POST, PATH, CT, TE, extra, sizeof extra), grpc_muro__tag_CallFault_callTrunc);
  expect_fault("oversize",
               grpc_judgeFaultAt(S(POST, 4), S(PATH, strlen(PATH)), S(CT, strlen(CT)), S(TE, strlen(TE)),
                                 S(over, sizeof over), 4194304ull),
               grpc_muro__tag_CallFault_callOversizze);
  expect_fault("oversize-short-max",
               grpc_judgeFaultAt(S(POST, 4), S(PATH, strlen(PATH)), S(CT, strlen(CT)), S(TE, strlen(TE)),
                                 S(arena, sizeof arena), 3),
               grpc_muro__tag_CallFault_callOversizze);
  expect_fault("bad-wire", fault_body(POST, PATH, CT, TE, badw, sizeof badw), grpc_muro__tag_CallFault_callProto);
  expect_fault("empty", fault_body(POST, PATH, CT, TE, emptyf, sizeof emptyf), grpc_muro__tag_CallFault_callOk);
  v = judge_body(POST, PATH, CT, TE, emptyf, sizeof emptyf);
  CHECK(grpc_verdictA(v) == 0 && grpc_verdictB(v) == 0, "empty fields");

  expect_fault("skip", fault_body(POST, PATH, CT, TE, skipu, sizeof skipu), grpc_muro__tag_CallFault_callOk);
  v = judge_body(POST, PATH, CT, TE, skipu, sizeof skipu);
  CHECK(grpc_verdictA(v) == 1, "skip a");
  expect_fault("dup", fault_body(POST, PATH, CT, TE, dup, sizeof dup), grpc_muro__tag_CallFault_callOk);
  v = judge_body(POST, PATH, CT, TE, dup, sizeof dup);
  CHECK(grpc_verdictA(v) == 5 && grpc_verdictB(v) == 2, "dup last");

  expect_fault("neg", fault_body(POST, PATH, CT, TE, negmsg, sizeof negmsg), grpc_muro__tag_CallFault_callOk);
  v = judge_body(POST, PATH, CT, TE, negmsg, sizeof negmsg);
  CHECK(grpc_verdictA(v) == 4294967295ull, "a=-1");
  CHECK(grpc_verdictB(v) == 4294967294ull, "b=-2");
  CHECK(grpc_add32(grpc_verdictA(v), grpc_verdictB(v)) == 4294967293ull, "neg sum");

  memset(nine, 0, sizeof nine);
  nine[4] = 18;
  for (i = 0; i < 9; i++) {
    nine[5 + i * 2] = 0x18;
    nine[6 + i * 2] = 0x01;
  }
  expect_fault("nine", fault_body(POST, PATH, CT, TE, nine, sizeof nine), grpc_muro__tag_CallFault_callProto);

  memset(fixed64, 0, sizeof fixed64);
  fixed64[4] = 13;
  fixed64[5] = 0x19;
  fixed64[14] = 0x08;
  fixed64[15] = 0x01;
  fixed64[16] = 0x10;
  fixed64[17] = 0x02;
  expect_fault("fixed64", fault_body(POST, PATH, CT, TE, fixed64, sizeof fixed64),
               grpc_muro__tag_CallFault_callOk);
  v = judge_body(POST, PATH, CT, TE, fixed64, sizeof fixed64);
  CHECK(grpc_verdictA(v) == 1 && grpc_verdictB(v) == 2, "after fixed64");

  if (failures) {
    fprintf(stderr, "%d checks, %d failed\n", checks, failures);
    return 1;
  }
  printf("ok %d checks\n", checks);
  return 0;
}
