/* Book checks for priv/muro/http/rproxy.muro. No socket, no dial. */

#include <stdio.h>
#include <string.h>

#include "rproxy.h"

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

static muro__slice S(const char *p) { return muro__slice_of((const uint8_t *)p, strlen(p)); }

static void check_words(void) {
  CHECK(rpx_formOrigin() == 0, "form origin");
  CHECK(rpx_formAbsolute() == 1, "form absolute");
  CHECK(rpx_formOther() == 2, "form other");
  CHECK(rpx_schemeHttp() == 1, "scheme http");
  CHECK(rpx_schemeHttps() == 2, "scheme https");
  CHECK(rpx_causeRequest() == 1, "cause request");
  CHECK(rpx_causeConnect() == 2, "cause connect");
  CHECK(rpx_causeTls() == 3, "cause tls");
  CHECK(rpx_causeUnverified() == 4, "cause unverified");
  CHECK(rpx_causeProtocol() == 5, "cause protocol");
  CHECK(rpx_causeTimeout() == 6, "cause timeout");
  CHECK(rpx_causeRedirect() == 7, "cause redirect");
  CHECK(rpx_causeProxy() == 8, "cause proxy");
  CHECK(rpx_causeClosed() == 9, "cause closed");
  CHECK(rpx_causeNoUpstream() == 10, "cause no upstream");
}

static void check_hop(void) {
  CHECK(rpx_hopByHop(S("Transfer-Encoding")) == 1, "te mixed");
  CHECK(rpx_hopByHop(S("transfer-encoding")) == 1, "te lower");
  CHECK(rpx_hopByHop(S("TRANSFER-ENCODING")) == 1, "te upper");
  CHECK(rpx_hopByHop(S("Proxy-Connection")) == 1, "proxy-connection");
  CHECK(rpx_hopByHop(S("Connection")) == 1, "connection");
  CHECK(rpx_hopByHop(S("Keep-Alive")) == 1, "keep-alive");
  CHECK(rpx_hopByHop(S("TE")) == 1, "te");
  CHECK(rpx_hopByHop(S("Upgrade")) == 1, "upgrade");
  CHECK(rpx_hopByHop(S("Trailer")) == 1, "trailer");
  CHECK(rpx_hopByHop(S("Proxy-Authenticate")) == 1, "proxy-authenticate");
  CHECK(rpx_hopByHop(S("Proxy-Authorization")) == 1, "proxy-authorization");
  CHECK(rpx_hopByHop(S("Host")) == 0, "host");
  CHECK(rpx_hopByHop(S("Content-Length")) == 0, "content-length");
  CHECK(rpx_hopByHop(S("Date")) == 0, "date");
  CHECK(rpx_hopByHop(S("Alt-Svc")) == 0, "alt-svc");
  CHECK(rpx_hopByHop(S("X-Request-Id")) == 0, "x-request-id");
  CHECK(rpx_hopByHop(S("te")) == 1, "te lower name");
  CHECK(rpx_hopByHop(S("trailers")) == 0, "trailers is not trailer");
}

static void check_conn(void) {
  static const char tabbed[] = {'c', 'l', 'o', 's', 'e', ',', '\t', 'x', '-', 'f', 'o', 'o'};
  CHECK(rpx_connNames(S("enclose"), S("close")) == 0, "enclose");
  CHECK(rpx_connNames(S("close"), S("close")) == 1, "close exact");
  CHECK(rpx_connNames(S("close, x-foo"), S("x-foo")) == 1, "x-foo");
  CHECK(rpx_connNames(S("close, x-foo"), S("x-foobar")) == 0, "x-foobar");
  CHECK(rpx_connNames(S("close, x-foo"), S("close")) == 1, "close in list");
  CHECK(rpx_connNames(S("x-foobar"), S("x-foo")) == 0, "prefix");
  CHECK(rpx_connNames(S("Close, X-Foo"), S("x-foo")) == 1, "case");
  CHECK(rpx_connNames(muro__slice_of((const uint8_t *)tabbed, sizeof tabbed), S("x-foo")) == 1, "tab");
  CHECK(rpx_connNames(S(" close , x-foo "), S("x-foo")) == 1, "ows");
  CHECK(rpx_connNames(S(""), S("close")) == 0, "empty value");
  CHECK(rpx_connNames(S("close"), S("")) == 0, "empty name");
}

static void check_keep(void) {
  CHECK(rpx_keepReq(S("X-Request-Id"), 0) == 1, "req xid");
  CHECK(rpx_keepReq(S("X-Request-Id"), 1) == 0, "req xid named");
  CHECK(rpx_keepReq(S("Host"), 0) == 0, "req host");
  CHECK(rpx_keepReq(S("host"), 0) == 0, "req host lower");
  CHECK(rpx_keepReq(S("Content-Length"), 0) == 0, "req length");
  CHECK(rpx_keepReq(S("Transfer-Encoding"), 0) == 0, "req te");
  CHECK(rpx_keepReq(S("Proxy-Connection"), 0) == 0, "req proxy-connection");
  CHECK(rpx_keepReq(S("Content-Type"), 0) == 1, "req type");
  CHECK(rpx_keepResp(S("Date"), 0) == 0, "resp date");
  CHECK(rpx_keepResp(S("date"), 0) == 0, "resp date lower");
  CHECK(rpx_keepResp(S("Content-Length"), 0) == 0, "resp length");
  CHECK(rpx_keepResp(S("Transfer-Encoding"), 0) == 0, "resp te");
  CHECK(rpx_keepResp(S("Alt-Svc"), 0) == 1, "resp alt-svc");
  CHECK(rpx_keepResp(S("X-Request-Id"), 0) == 1, "resp xid");
  CHECK(rpx_keepResp(S("X-Request-Id"), 1) == 0, "resp xid named");
  CHECK(rpx_keepResp(S("Host"), 0) == 1, "resp host");
  CHECK(rpx_keepResp(S("Content-Type"), 0) == 1, "resp type");
}

static void check_act(void) {
  CHECK(rpx_upAct(0, S("GET"), 0) == rpx_muro__tag_Act_actForward, "get origin");
  CHECK(rpx_upAct(1, S("GET"), 0) == rpx_muro__tag_Act_actForward, "get absolute");
  CHECK(rpx_upAct(0, S("HEAD"), 0) == rpx_muro__tag_Act_actForward, "head origin");
  CHECK(rpx_upAct(1, S("HEAD"), 0) == rpx_muro__tag_Act_actForward, "head absolute");
  CHECK(rpx_upAct(0, S("POST"), 0) == rpx_muro__tag_Act_actReject, "post");
  CHECK(rpx_upAct(0, S("CONNECT"), 0) == rpx_muro__tag_Act_actReject, "connect");
  CHECK(rpx_upAct(2, S("GET"), 0) == rpx_muro__tag_Act_actReject, "form other");
  CHECK(rpx_upAct(0, S("GET"), 1) == rpx_muro__tag_Act_actReject, "get body");
  CHECK(rpx_upAct(1, S("HEAD"), 1) == rpx_muro__tag_Act_actReject, "head body");
  CHECK(rpx_upAct(0, S("get"), 0) == rpx_muro__tag_Act_actReject, "get lower");
  CHECK(rpx_upAct(0, S("OPTIONS"), 0) == rpx_muro__tag_Act_actReject, "options");
  CHECK(rpx_upAct(0, S("TRACE"), 0) == rpx_muro__tag_Act_actReject, "trace");
  CHECK(rpx_upAct(9, S("GET"), 0) == rpx_muro__tag_Act_actReject, "form 9");
  CHECK(rpx_upAct(2, S("CONNECT"), 0) == rpx_muro__tag_Act_actReject, "connect form 2");
}

static void check_scheme(void) {
  CHECK(rpx_schemeOk(1) == 1, "http");
  CHECK(rpx_schemeOk(2) == 1, "https");
  CHECK(rpx_schemeOk(0) == 0, "scheme 0");
  CHECK(rpx_schemeOk(3) == 0, "scheme 3");
  CHECK(rpx_schemeOk(9) == 0, "scheme 9");
}

static void check_fail(void) {
  CHECK(rpx_failStatus(6) == 504, "timeout");
  CHECK(rpx_failStatus(2) == 502, "connect");
  CHECK(rpx_failStatus(3) == 502, "tls");
  CHECK(rpx_failStatus(4) == 502, "unverified");
  CHECK(rpx_failStatus(5) == 502, "protocol");
  CHECK(rpx_failStatus(7) == 502, "redirect");
  CHECK(rpx_failStatus(8) == 502, "proxy");
  CHECK(rpx_failStatus(9) == 502, "closed");
  CHECK(rpx_failStatus(10) == 503, "no upstream");
  CHECK(rpx_failStatus(1) == 500, "request");
  /* A received status is not an input. The total function does not echo it. */
  CHECK(rpx_failStatus(301) == 502, "status is not echoed");
  CHECK(rpx_failStatus(200) == 502, "200 is not echoed");
  CHECK(rpx_failStatus(0) == 502, "word 0");
}

int main(void) {
  unsigned long before = muro_http_allocs();
  CHECK(before == 0, "allocs start");
  check_words();
  check_hop();
  check_conn();
  check_keep();
  check_act();
  check_scheme();
  check_fail();
  CHECK(muro_http_allocs() == 0, "allocs");
  if (failures) {
    fprintf(stderr, "%d of %d checks failed\n", failures, checks);
    return 1;
  }
  printf("ok %d\n", checks);
  return 0;
}
