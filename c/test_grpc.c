/* Book checks for priv/muro/grpc/grpc.muro. No socket.
   The service codec is not in this book. */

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
static const char *CT = "application/grpc";
static const char *TE = "trailers";

static grpc_Verdict admit_body(const char *method, const char *ctype, const char *te, const uint8_t *body,
                               size_t n) {
  return grpc_admit(S(method, strlen(method)), S(ctype, strlen(ctype)), S(te, strlen(te)), S(body, n));
}

static grpc_CallFault fault_body(const char *method, const char *ctype, const char *te, const uint8_t *body,
                                 size_t n) {
  return grpc_admitFault(S(method, strlen(method)), S(ctype, strlen(ctype)), S(te, strlen(te)), S(body, n));
}

static void expect_fault(const char *name, grpc_CallFault got, grpc_CallFault want) {
  CHECK(got == want, "%s fault %d want %d", name, (int)got, (int)want);
}

static void check_head(uint64_t n, const uint8_t *want) {
  uint64_t i;
  CHECK(grpc_frameHeadLen() == 5, "head len");
  for (i = 0; i < 5; i++) {
    uint64_t b = grpc_frameHeadByte(n, i);
    CHECK(b == want[i], "head[%llu]=%llu want %u for len %llu", (unsigned long long)i, (unsigned long long)b,
          want[i], (unsigned long long)n);
  }
  CHECK(grpc_frameHeadByte(n, 5) == 0, "head past");
}

int main(void) {
  static const uint8_t msg[] = {0x00, 0x00, 0x00, 0x00, 0x02, 0x11, 0x22};
  static const uint8_t emptyf[] = {0x00, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t comp[] = {0x01, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t badf[] = {0x02, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t trunc[] = {0x00, 0x00, 0x00, 0x00, 0x04, 0x11};
  static const uint8_t extra[] = {0x00, 0x00, 0x00, 0x00, 0x01, 0x11, 0x22};
  static const uint8_t over[] = {0x00, 0x00, 0x40, 0x00, 0x01};
  static const uint8_t head2[] = {0x00, 0x00, 0x00, 0x00, 0x02};
  static const uint8_t head258[] = {0x00, 0x00, 0x00, 0x01, 0x02};
  static const uint8_t head16m[] = {0x00, 0x01, 0x00, 0x00, 0x00};
  grpc_Verdict v;
  uint64_t n;

  for (n = 0; n <= 16; n++) CHECK(grpc_statusInRange(n) == 1, "status %llu", (unsigned long long)n);
  CHECK(grpc_statusInRange(17) == 0, "status 17");
  CHECK(grpc_defaultMaxMsg() == 4194304ull, "cap");

  check_head(2, head2);
  check_head(258, head258);
  check_head(16777216ull, head16m);
  CHECK(grpc_frameHeadByte(4294967298ull, 4) == 2, "low 32 of length");

  expect_fault("msg", fault_body(POST, CT, TE, msg, sizeof msg), grpc_muro__tag_CallFault_callOk);
  v = admit_body(POST, CT, TE, msg, sizeof msg);
  CHECK(grpc_verdictOff(v) == 5 && grpc_verdictLen(v) == 2, "payload bounds");
  CHECK(grpc_verdictHttp(v) == 200 && grpc_verdictGrpc(v) == 0, "ok status");
  CHECK(grpc_formOf(grpc_muro__tag_CallFault_callOk) == grpc_muro__tag_ReplyForm_formMessage, "form ok");

  expect_fault("plus", fault_body(POST, "application/grpc+proto", TE, msg, sizeof msg),
               grpc_muro__tag_CallFault_callOk);
  expect_fault("case", fault_body(POST, "Application/gRPC", "Trailers", msg, sizeof msg),
               grpc_muro__tag_CallFault_callOk);
  expect_fault("param", fault_body(POST, "application/grpc;foo=1", TE, msg, sizeof msg),
               grpc_muro__tag_CallFault_callOk);
  expect_fault("grpcx", fault_body(POST, "application/grpcx", TE, msg, sizeof msg),
               grpc_muro__tag_CallFault_callType);
  expect_fault("empty-plus", fault_body(POST, "application/grpc+", TE, msg, sizeof msg),
               grpc_muro__tag_CallFault_callType);
  expect_fault("get-bare", fault_body("GET", "", "", NULL, 0), grpc_muro__tag_CallFault_callType);
  expect_fault("get-grpc", fault_body("GET", CT, TE, NULL, 0), grpc_muro__tag_CallFault_callMethod);
  expect_fault("post-lower", fault_body("post", CT, TE, msg, sizeof msg), grpc_muro__tag_CallFault_callMethod);
  expect_fault("missing-te", fault_body(POST, CT, "", msg, sizeof msg), grpc_muro__tag_CallFault_callTe);
  expect_fault("bad-te", fault_body(POST, CT, "trailers, deflate", msg, sizeof msg),
               grpc_muro__tag_CallFault_callTe);
  expect_fault("type-before-method", fault_body("GET", "text/plain", TE, NULL, 0),
               grpc_muro__tag_CallFault_callType);
  expect_fault("te-before-frame", fault_body(POST, CT, "", (const uint8_t *)"\x00", 1),
               grpc_muro__tag_CallFault_callTe);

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
  CHECK(grpc_verdictFault(grpc_unimplemented()) == grpc_faultWord(grpc_muro__tag_CallFault_callPath),
        "unimplemented fault");
  CHECK(grpc_verdictGrpc(grpc_unimplemented()) == 12, "unimplemented code");
  CHECK(grpc_verdictGrpc(grpc_invalidArgument()) == 3, "invalid code");
  CHECK(grpc_formOf(grpc_faultOfWord(grpc_verdictFault(grpc_invalidArgument()))) ==
            grpc_muro__tag_ReplyForm_formTrailers,
        "invalid form");

  expect_fault("compressed", fault_body(POST, CT, TE, comp, sizeof comp),
               grpc_muro__tag_CallFault_callCompressed);
  expect_fault("bad-flag", fault_body(POST, CT, TE, badf, sizeof badf), grpc_muro__tag_CallFault_callBadFlag);
  expect_fault("trunc", fault_body(POST, CT, TE, trunc, sizeof trunc), grpc_muro__tag_CallFault_callTrunc);
  expect_fault("extra", fault_body(POST, CT, TE, extra, sizeof extra), grpc_muro__tag_CallFault_callTrunc);
  expect_fault("oversize", fault_body(POST, CT, TE, over, sizeof over), grpc_muro__tag_CallFault_callOversizze);
  {
    static const uint8_t overmax[] = {0x00, 0x00, 0x00, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44};
    expect_fault("oversize-max",
                 grpc_admitFaultAt(S(POST, 4), S(CT, strlen(CT)), S(TE, strlen(TE)), S(overmax, sizeof overmax), 3),
                 grpc_muro__tag_CallFault_callOversizze);
  }
  expect_fault("empty", fault_body(POST, CT, TE, emptyf, sizeof emptyf), grpc_muro__tag_CallFault_callOk);
  v = admit_body(POST, CT, TE, emptyf, sizeof emptyf);
  CHECK(grpc_verdictOff(v) == 5 && grpc_verdictLen(v) == 0, "empty payload");
  v = admit_body(POST, CT, TE, trunc, sizeof trunc);
  CHECK(grpc_verdictOff(v) == 0 && grpc_verdictLen(v) == 0, "trunc bounds");

  expect_fault("unwrap-bad-flag", grpc_unwrapFault(S(badf, sizeof badf)), grpc_muro__tag_CallFault_callBadFlag);
  expect_fault("flag-before-oversize", grpc_unwrapFault(S("\x02\xff\xff\xff\xff", 5)),
               grpc_muro__tag_CallFault_callBadFlag);
  expect_fault("compressed-before-oversize", grpc_unwrapFault(S("\x01\xff\xff\xff\xff", 5)),
               grpc_muro__tag_CallFault_callCompressed);
  expect_fault("short", grpc_unwrapFault(S("\x00\x00\x00\x00", 4)), grpc_muro__tag_CallFault_callTrunc);
  v = grpc_unwrap(S(msg, sizeof msg));
  CHECK(grpc_verdictOff(v) == 5 && grpc_verdictLen(v) == 2, "unwrap bounds");

  if (failures) {
    fprintf(stderr, "%d checks, %d failed\n", checks, failures);
    return 1;
  }
  printf("ok %d checks\n", checks);
  return 0;
}
