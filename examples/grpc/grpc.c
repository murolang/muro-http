/* Unary gRPC GetSum on the HTTP/2 host.
   POST /benchmark.BenchmarkService/GetSum.
   The book in priv/muro/grpc/grpc.muro decides the frame, the
   content-type, te, the path, and the int32 sum. This file copies
   those answers onto MuroHttpResponse. The host writes DATA, then
   HEADERS with END_STREAM when trailers is set.

   Pointers stored on resp must outlive this function. The host
   copies them after the return, before another request on this
   process reuses reply_buf or trail_buf. A pointer into this stack
   would dangle. Workers are processes, so the static buffers are
   not shared. */

#include "muro_http.h"
#include "grpc.h"
#ifdef MURO_HTTP_TLS
#include "host_tls.h"
#endif

#include <string.h>

static uint8_t reply_buf[16];
static char trail_buf[96];

static const char *CTYPE = "content-type: application/grpc\r\n";

static muro__slice sl(const uint8_t *p, size_t n) { return muro__slice_of(p, n); }

static const char *note_text(grpc_Note note) {
  switch (note) {
    case grpc_muro__tag_Note_noteUnimplemented:
      return "unimplemented";
    case grpc_muro__tag_Note_noteCompressed:
      return "compressed";
    case grpc_muro__tag_Note_noteBadFlag:
      return "bad-flag";
    case grpc_muro__tag_Note_noteTruncated:
      return "truncated";
    /* C rewrites the substring size, so the tag is noteOversizze. */
    case grpc_muro__tag_Note_noteOversizze:
      return "oversize";
    case grpc_muro__tag_Note_noteBadBody:
      return "bad-body";
    case grpc_muro__tag_Note_noteNone:
    default:
      return NULL;
  }
}

static void set_reason(MuroHttpResponse *resp, int status) {
  const char *reason = "OK";
  if (status == 415) reason = "Unsupported Media Type";
  else if (status == 405) reason = "Method Not Allowed";
  else if (status == 400) reason = "Bad Request";
  resp->status = status;
  resp->reason = reason;
  resp->reason_len = strlen(reason);
}

/* grpc-status is 0..16, so two digits. msg is a fixed token or NULL. */
static size_t write_trailers(unsigned code, const char *msg) {
  size_t n = 0;
  const char *p = "grpc-status: ";
  while (*p) trail_buf[n++] = *p++;
  if (code >= 10) trail_buf[n++] = (char)('0' + (code / 10));
  trail_buf[n++] = (char)('0' + (code % 10));
  trail_buf[n++] = '\r';
  trail_buf[n++] = '\n';
  if (msg) {
    p = "grpc-message: ";
    while (*p) trail_buf[n++] = *p++;
    while (*msg) trail_buf[n++] = *msg++;
    trail_buf[n++] = '\r';
    trail_buf[n++] = '\n';
  }
  return n;
}

static void grpc_headers(MuroHttpResponse *resp) {
  resp->headers = CTYPE;
  resp->headers_len = strlen(CTYPE);
}

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  MuroHttpSlice ctype;
  MuroHttpSlice te;
  grpc_Verdict v;
  grpc_CallFault fault;
  grpc_ReplyForm form;
  int status;
  (void)user;
  ctype.p = NULL;
  ctype.n = 0;
  te.p = NULL;
  te.n = 0;
  muro_http_header_find(req, "content-type", &ctype);
  muro_http_header_find(req, "te", &te);
  v = grpc_judge(sl(req->method.p, req->method.n), sl(req->path.p, req->path.n), sl(ctype.p, ctype.n),
                 sl(te.p, te.n), sl(req->body.p, req->body.n));
  fault = grpc_faultOfWord(grpc_verdictFault(v));
  form = grpc_formOf(fault);
  status = (int)grpc_verdictHttp(v);
  set_reason(resp, status);
  if (form == grpc_muro__tag_ReplyForm_formHttp) {
    const char *body = "bad\n";
    if (status == 415) body = "unsupported\n";
    else if (status == 405) body = "method\n";
    resp->body = (const uint8_t *)body;
    resp->body_len = strlen(body);
    return 0;
  }
  grpc_headers(resp);
  if (form == grpc_muro__tag_ReplyForm_formMessage) {
    uint64_t sum = grpc_add32(grpc_verdictA(v), grpc_verdictB(v));
    uint64_t n = grpc_replyFrameLen(sum);
    uint64_t i;
    if (n > sizeof reply_buf) n = sizeof reply_buf;
    for (i = 0; i < n; i++) reply_buf[i] = (uint8_t)grpc_replyByte(sum, i);
    resp->body = reply_buf;
    resp->body_len = (size_t)n;
    resp->trailers = trail_buf;
    resp->trailers_len = write_trailers(0, NULL);
    return 0;
  }
  {
    const char *msg = note_text(grpc_noteOf(fault));
    unsigned code = (unsigned)grpc_verdictGrpc(v);
    resp->body = NULL;
    resp->body_len = 0;
    resp->trailers = trail_buf;
    resp->trailers_len = write_trailers(code, msg);
  }
  return 0;
}

int main(int argc, char **argv) {
  MuroHttpConfig cfg;
  int rc;
  muro_http_config_init(&cfg);
  cfg.name = "muro-grpc";
  /* Arena unary-grpc is prior-knowledge h2c. A flag or env can still
     override this. 4096 covers the 1024-connection profile. */
  cfg.h2_prior_only = 1;
  cfg.max_conn = 4096;
  rc = muro_http_config_parse(&cfg, argc, argv);
  if (rc > 0) return 0;
  if (rc < 0) return 2;
#ifdef MURO_HTTP_TLS
  if (muro_http_tls_attach(&cfg) < 0) return 2;
#endif
  rc = muro_http_serve(&cfg, on_req, NULL);
  if (rc == -2) return 2;
  return rc == 0 ? 0 : 1;
}
