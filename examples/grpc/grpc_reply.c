/* Verdict to MuroHttpResponse for unary GetSum.
   priv/muro/grpc/grpc.muro checks the content type, the method, te,
   and the length-prefixed frame, and it writes the 5-byte reply
   header. examples/grpc/getsum.c matches the path and codes the
   int32 sum. The host writes DATA, then HEADERS with END_STREAM
   when trailers is set. HTTP/1.1 leaves that block unsent.

   An unknown path is grpc-status 12 before the frame is unwrapped,
   so a bad frame on that path stays 12. */

#include "grpc_reply.h"
#include "getsum.h"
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

static int apply_fault(MuroHttpResponse *resp, grpc_CallFault fault, char *trail, size_t trail_cap) {
  grpc_ReplyForm form = grpc_formOf(fault);
  int status = (int)grpc_httpOf(fault);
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
  {
    const char *msg = note_text(grpc_noteOf(fault));
    unsigned code = (unsigned)grpc_grpcOf(fault);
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

/* Flag 0 and a 4-byte length, then the SumReply payload. A short
   buffer keeps the leading bytes, the same as a truncated frame. */
static size_t write_frame(uint8_t *dst, size_t cap, uint32_t sum) {
  uint8_t tmp[16];
  size_t plen;
  size_t total;
  size_t i;
  if (!dst || cap == 0) return 0;
  plen = getsum_payload_len(sum);
  if (plen < 2 || plen > 11) return 0;
  if (getsum_payload_put(sum, tmp + 5, sizeof tmp - 5) != plen) return 0;
  for (i = 0; i < 5; i++) tmp[i] = (uint8_t)grpc_frameHeadByte(plen, i);
  total = 5 + plen;
  if (total > cap) total = cap;
  memcpy(dst, tmp, total);
  return total;
}

int grpc_reply_fill(const MuroHttpRequest *req, MuroHttpResponse *resp, uint8_t *body,
                    size_t body_cap, char *trail, size_t trail_cap) {
  MuroHttpSlice ctype;
  MuroHttpSlice te;
  grpc_CallFault hf;
  grpc_Verdict v;
  grpc_CallFault fault;
  uint64_t off;
  uint64_t len;
  uint32_t a;
  uint32_t b;
  uint32_t sum;
  size_t n;
  size_t tn;
  ctype.p = NULL;
  ctype.n = 0;
  te.p = NULL;
  te.n = 0;
  resp->trailers = NULL;
  resp->trailers_len = 0;
  muro_http_header_find(req, "content-type", &ctype);
  muro_http_header_find(req, "te", &te);
  hf = grpc_headerFault(sl(req->method.p, req->method.n), sl(ctype.p, ctype.n), sl(te.p, te.n));
  if (hf != grpc_muro__tag_CallFault_callOk) return apply_fault(resp, hf, trail, trail_cap);
  /* Path before the frame, so an unknown method stays status 12
     even when the body would be status 13 or 8. */
  if (!getsum_path(req->path.p, req->path.n))
    return apply_fault(resp, grpc_muro__tag_CallFault_callPath, trail, trail_cap);
  v = grpc_unwrap(sl(req->body.p, req->body.n));
  fault = grpc_faultOfWord(grpc_verdictFault(v));
  if (fault != grpc_muro__tag_CallFault_callOk) return apply_fault(resp, fault, trail, trail_cap);
  off = grpc_verdictOff(v);
  len = grpc_verdictLen(v);
  if (off > req->body.n || len > req->body.n - off ||
      getsum_decode(req->body.p + (size_t)off, (size_t)len, &a, &b) != 0)
    return apply_fault(resp, grpc_muro__tag_CallFault_callProto, trail, trail_cap);
  sum = getsum_add32(a, b);
  grpc_headers(resp);
  set_reason(resp, 200);
  n = write_frame(body, body_cap, sum);
  resp->body = n ? body : NULL;
  resp->body_len = n;
  tn = write_trailers(trail, trail_cap, 0, NULL);
  if (tn) {
    resp->trailers = trail;
    resp->trailers_len = tn;
  }
  return 0;
}
