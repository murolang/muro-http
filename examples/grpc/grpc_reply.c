/* Verdict to MuroHttpResponse for unary GetSum.
   priv/muro/grpc/grpc.muro decides the frame, the content-type, te,
   the path, and the int32 sum. This file copies those answers onto
   the response. The host writes DATA, then HEADERS with END_STREAM
   when trailers is set. HTTP/1.1 leaves that block unsent. */

#include "grpc_reply.h"
#include "grpc.h"

#include <string.h>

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

/* grpc-status is 0..16, so two digits. msg is a fixed token or NULL.
   The longest block this book emits fits in 96 bytes. Returns 0 when
   dst is too small for that block. */
static size_t write_trailers(char *dst, size_t cap, unsigned code, const char *msg) {
  char tmp[96];
  size_t n = 0;
  const char *p = "grpc-status: ";
  while (*p) tmp[n++] = *p++;
  if (code >= 10) tmp[n++] = (char)('0' + (code / 10u));
  tmp[n++] = (char)('0' + (code % 10u));
  tmp[n++] = '\r';
  tmp[n++] = '\n';
  if (msg) {
    p = "grpc-message: ";
    while (*p) tmp[n++] = *p++;
    while (*msg) tmp[n++] = *msg++;
    tmp[n++] = '\r';
    tmp[n++] = '\n';
  }
  if (!dst || n > cap) return 0;
  memcpy(dst, tmp, n);
  return n;
}

static void grpc_headers(MuroHttpResponse *resp) {
  resp->headers = CTYPE;
  resp->headers_len = strlen(CTYPE);
}

int grpc_reply_fill(const MuroHttpRequest *req, MuroHttpResponse *resp, uint8_t *body,
                    size_t body_cap, char *trail, size_t trail_cap) {
  MuroHttpSlice ctype;
  MuroHttpSlice te;
  grpc_Verdict v;
  grpc_CallFault fault;
  grpc_ReplyForm form;
  int status;
  ctype.p = NULL;
  ctype.n = 0;
  te.p = NULL;
  te.n = 0;
  resp->trailers = NULL;
  resp->trailers_len = 0;
  muro_http_header_find(req, "content-type", &ctype);
  muro_http_header_find(req, "te", &te);
  v = grpc_judge(sl(req->method.p, req->method.n), sl(req->path.p, req->path.n), sl(ctype.p, ctype.n),
                 sl(te.p, te.n), sl(req->body.p, req->body.n));
  fault = grpc_faultOfWord(grpc_verdictFault(v));
  form = grpc_formOf(fault);
  status = (int)grpc_verdictHttp(v);
  set_reason(resp, status);
  if (form == grpc_muro__tag_ReplyForm_formHttp) {
    const char *text = "bad\n";
    if (status == 415) text = "unsupported\n";
    else if (status == 405) text = "method\n";
    resp->headers = NULL;
    resp->headers_len = 0;
    resp->body = (const uint8_t *)text;
    resp->body_len = strlen(text);
    return 0;
  }
  grpc_headers(resp);
  if (form == grpc_muro__tag_ReplyForm_formMessage) {
    uint64_t sum = grpc_add32(grpc_verdictA(v), grpc_verdictB(v));
    uint64_t n = grpc_replyFrameLen(sum);
    uint64_t i;
    size_t tn;
    if (!body || n > body_cap) n = body ? body_cap : 0;
    for (i = 0; i < n; i++) body[i] = (uint8_t)grpc_replyByte(sum, i);
    resp->body = body;
    resp->body_len = (size_t)n;
    tn = write_trailers(trail, trail_cap, 0, NULL);
    if (tn) {
      resp->trailers = trail;
      resp->trailers_len = tn;
    }
    return 0;
  }
  {
    const char *msg = note_text(grpc_noteOf(fault));
    unsigned code = (unsigned)grpc_verdictGrpc(v);
    size_t tn = write_trailers(trail, trail_cap, code, msg);
    resp->body = NULL;
    resp->body_len = 0;
    if (tn) {
      resp->trailers = trail;
      resp->trailers_len = tn;
    }
  }
  return 0;
}
