/* RFC 6455 server connection over held bytes. See host_ws.h. Every
   protocol decision is a call into an emitted book. */

#include "host_ws.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include "host_date.h"
#include "request.h"
#include "ws_frame.h"
#include "ws_upgrade.h"
#include "ws_utf8.h"

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

/* The most header octets parseHead reads (2 + 8 + 4). */
#define WS_MAX_HEADER 14

/* Header lines of one field joined with ",", at most this long. A
   longer field is passed cut; the book then refuses it. */
#define WS_FIELD_MAX 4096

void ws_config_init(WsConfig *cfg) {
  if (!cfg) return;
  cfg->max_frame = (uint64_t)64 << 20;
  cfg->max_message = (size_t)64 << 20;
  cfg->max_request = 64 * 1024;
  cfg->http_body = NULL;
}

int ws_conn_init(WsConn *c, const WsConfig *cfg) {
  if (!c) return -1;
  memset(c, 0, sizeof *c);
  if (cfg) c->cfg = *cfg;
  else ws_config_init(&c->cfg);
  c->state = WS_HANDSHAKE;
  c->frag = ws_frame_muro__tag_Frag_fragIdle;
  c->utf8 = ws_utf8_muro__tag_Utf8_uAccept;
  return 0;
}

void ws_conn_free(WsConn *c) {
  if (!c) return;
  free(c->rbuf);
  free(c->wbuf);
  free(c->mbuf);
  c->rbuf = c->wbuf = c->mbuf = NULL;
  c->rlen = c->rpos = c->rcap = 0;
  c->wlen = c->wpos = c->wcap = 0;
  c->mlen = c->mcap = 0;
}

static int grow(uint8_t **buf, size_t *cap, size_t need) {
  size_t n;
  uint8_t *p;
  if (need <= *cap) return 0;
  n = *cap ? *cap : 4096;
  while (n < need) {
    if (n > ((size_t)-1) / 2) {
      n = need;
      break;
    }
    n *= 2;
  }
  p = realloc(*buf, n);
  if (!p) return -1;
  *buf = p;
  *cap = n;
  return 0;
}

/* The scan frontier is an index into rbuf. Any change to rpos, or a
   compacting move of the bytes, makes those indexes stale. */
static void ingress_forget(WsConn *c) { c->scan_live = 0; }

static void drop_input(WsConn *c) {
  c->rlen = c->rpos = 0;
  c->done = 0;
  ingress_forget(c);
}

static muro__slice sl(const uint8_t *p, size_t n) { return muro__slice_of(p, n); }

static muro__slice sl_str(const char *s) { return muro__slice_of((const uint8_t *)s, strlen(s)); }

/* Out of memory: nothing more can be queued safely. */
static void fail_hard(WsConn *c) {
  c->state = WS_CLOSED;
  drop_input(c);
  c->mlen = 0;
}

static int out_put(WsConn *c, const void *p, size_t n) {
  if (n == 0) return 0;
  if (c->wpos == c->wlen) c->wpos = c->wlen = 0;
  if (c->wlen + n < c->wlen) return -1;
  if (grow(&c->wbuf, &c->wcap, c->wlen + n) < 0) return -1;
  memcpy(c->wbuf + c->wlen, p, n);
  c->wlen += n;
  return 0;
}

static int out_str(WsConn *c, const char *s) { return out_put(c, s, strlen(s)); }

const uint8_t *ws_conn_out(const WsConn *c, size_t *n) {
  if (!c || c->wpos >= c->wlen) {
    if (n) *n = 0;
    return NULL;
  }
  if (n) *n = c->wlen - c->wpos;
  return c->wbuf + c->wpos;
}

void ws_conn_wrote(WsConn *c, size_t n) {
  if (!c) return;
  if (n > c->wlen - c->wpos) n = c->wlen - c->wpos;
  c->wpos += n;
  if (c->wpos == c->wlen) c->wpos = c->wlen = 0;
}

int ws_conn_done(const WsConn *c) { return c && c->state == WS_CLOSED && c->wpos >= c->wlen; }

/* Parsed frame header. Shared by ingress_room (no side effects) and
   read_head (which fails the connection on a violation). */
typedef struct Head {
  int fin;
  int masked;
  ws_frame_Op op;
  uint64_t len;
  size_t hlen;
  const uint8_t *key; /* NULL when unmasked; set only by read_head */
} Head;

/* 1 header at p, 0 need more, -1 violation (*code is the close code). */
static int look_head(const uint8_t *p, size_t n, uint64_t max_frame, Head *h, uint64_t *code) {
  size_t take = n < WS_MAX_HEADER ? n : WS_MAX_HEADER;
  ws_frame_Head hd = ws_frame_parseHead(sl(p, take), ws_frame_muro__tag_Role_roleServer, max_frame);
  uint64_t kind = hd.muro__as.frame.muro__f_0;
  if (code) *code = hd.muro__as.frame.muro__f_1;
  if (kind == 1) return 0;
  if (kind != 0) return -1;
  h->fin = hd.muro__as.frame.muro__f_2 == 1;
  h->op = ws_frame_opOf(hd.muro__as.frame.muro__f_3);
  h->len = hd.muro__as.frame.muro__f_4;
  h->hlen = (size_t)hd.muro__as.frame.muro__f_5;
  h->masked = hd.muro__as.frame.muro__f_6 == 1;
  h->key = NULL;
  return 1;
}

static int message_too_big(size_t base, uint64_t len, size_t max_message) {
  if (len > (uint64_t)max_message) return 1;
  if (base > max_message - (size_t)len) return 1;
  return 0;
}

/* Remember where the room scan stopped so the next call does not walk
   the complete frames again. off and mlen are the scan cursor. */
static size_t ingress_stop(WsConn *c, size_t anchor, size_t anchor_mlen, size_t off, size_t mlen,
                           size_t room) {
  c->scan_live = 1;
  c->scan_anchor = anchor;
  c->scan_anchor_mlen = anchor_mlen;
  c->scan_off = off;
  c->scan_mlen = mlen;
  return room;
}

/* Room for frames beginning at off, with the current reassembled
   message length mlen. 0 means the next header already refuses the
   frame or the payload would exceed the limit. Complete frames are
   skipped from the saved frontier, so a long run of tiny frames is
   linear in the number of frames. */
static size_t frame_ingress_room(WsConn *c, size_t off, size_t mlen) {
  size_t anchor = off;
  size_t anchor_mlen = mlen;
  if (c->scan_live && c->scan_anchor == anchor && c->scan_anchor_mlen == anchor_mlen &&
      c->scan_off >= off && c->scan_off <= c->rlen) {
    off = c->scan_off;
    mlen = c->scan_mlen;
  }
  for (;;) {
    Head h;
    size_t avail = c->rlen - off;
    uint64_t code = 0;
    uint64_t need;
    int r;
    if (avail == 0) return ingress_stop(c, anchor, anchor_mlen, off, mlen, WS_MAX_HEADER);
    c->ingress_scanned += avail < (size_t)WS_MAX_HEADER ? avail : (size_t)WS_MAX_HEADER;
    r = look_head(c->rbuf + off, avail, c->cfg.max_frame, &h, &code);
    if (r == 0) return ingress_stop(c, anchor, anchor_mlen, off, mlen, WS_MAX_HEADER - avail);
    if (r < 0) return ingress_stop(c, anchor, anchor_mlen, off, mlen, 0);
    if (h.hlen > avail) return ingress_stop(c, anchor, anchor_mlen, off, mlen, h.hlen - avail);
    if (!ws_frame_isControl(h.op)) {
      size_t base = (h.op == ws_frame_muro__tag_Op_opCont) ? mlen : 0;
      if (message_too_big(base, h.len, c->cfg.max_message))
        return ingress_stop(c, anchor, anchor_mlen, off, mlen, 0);
    }
    need = (uint64_t)h.hlen + h.len;
    if (need < h.len) return ingress_stop(c, anchor, anchor_mlen, off, mlen, 0);
    if (need > (uint64_t)avail)
      return ingress_stop(c, anchor, anchor_mlen, off, mlen, (size_t)(need - avail));
    if (!ws_frame_isControl(h.op)) {
      if (h.op != ws_frame_muro__tag_Op_opCont) mlen = 0;
      mlen += (size_t)h.len;
      if (h.fin) mlen = 0;
    }
    off += h.hlen + (size_t)h.len;
  }
}

/* How many more inbound bytes may be appended without growing past
   the limit plus a maximum header, or past a header that already
   refuses the frame. 0 means stop. During the handshake, the request
   is capped at max_request; bytes past a complete request are frames
   and use the frame cap. */
static size_t ingress_room(WsConn *c) {
  if (c->state == WS_CLOSED) return 0;
  if (c->state == WS_HANDSHAKE) {
    muro__slice s = sl(c->rbuf + c->rpos, c->rlen - c->rpos);
    Status st;
    uint64_t end;
    if (s.n == 0) return c->cfg.max_request;
    st = statusOf(s);
    if (st == muro__tag_Status_statuszdneedzdmore) {
      if (s.n >= c->cfg.max_request) return 0;
      return c->cfg.max_request - (size_t)s.n;
    }
    if (st == muro__tag_Status_statuszdmalformed ||
        st == muro__tag_Status_statuszdunimplemented) {
      /* handshake() will close; do not grow further. */
      return 0;
    }
    end = framedEnd(s);
    if (end > s.n) end = s.n;
    if (end > c->cfg.max_request) return 0;
    return frame_ingress_room(c, c->rpos + (size_t)end, 0);
  }
  return frame_ingress_room(c, c->rpos, c->mlen);
}

int ws_conn_input(WsConn *c, const uint8_t *p, size_t n) {
  size_t got = 0;
  if (!c) return -1;
  if (c->state == WS_CLOSED || n == 0) return 0;
  while (n > 0 && c->state != WS_CLOSED) {
    size_t want, take;
    if (c->rpos > 0 && c->rpos == c->rlen) {
      c->rpos = c->rlen = 0;
      ingress_forget(c);
    }
    want = ingress_room(c);
    if (want == 0) break;
    take = n < want ? n : want;
    if (c->rlen + take < c->rlen) {
      fail_hard(c);
      return -1;
    }
    if (c->rlen + take > c->rcap && c->rpos > 0) {
      memmove(c->rbuf, c->rbuf + c->rpos, c->rlen - c->rpos);
      c->rlen -= c->rpos;
      c->rpos = 0;
      ingress_forget(c);
    }
    if (grow(&c->rbuf, &c->rcap, c->rlen + take) < 0) {
      fail_hard(c);
      return -1;
    }
    memcpy(c->rbuf + c->rlen, p, take);
    c->rlen += take;
    p += take;
    n -= take;
    got += take;
  }
  return got > (size_t)INT_MAX ? INT_MAX : (int)got;
}

size_t ws_conn_rbuf_cap(const WsConn *c) { return c ? c->rcap : 0; }

uint64_t ws_conn_ingress_scanned(const WsConn *c) { return c ? c->ingress_scanned : 0; }

/* ---------------------------------------------------------------- */
/* Frames out. Encoding is host work: the server never masks. */

static int put_frame(WsConn *c, int fin, unsigned opword, const uint8_t *p, size_t n) {
  uint8_t h[10];
  size_t hn = 0;
  int i;
  h[hn++] = (uint8_t)((fin ? 0x80u : 0u) | (opword & 0x0fu));
  if (n < 126) {
    h[hn++] = (uint8_t)n;
  } else if (n <= 0xffff) {
    h[hn++] = 126;
    h[hn++] = (uint8_t)(n >> 8);
    h[hn++] = (uint8_t)n;
  } else {
    uint64_t v = (uint64_t)n;
    h[hn++] = 127;
    for (i = 7; i >= 0; i--) h[hn++] = (uint8_t)(v >> (8 * i));
  }
  if (out_put(c, h, hn) < 0) return -1;
  if (out_put(c, p, n) < 0) return -1;
  return 0;
}

static unsigned op_word(ws_frame_Op op) { return (unsigned)ws_frame_opWord(op); }

static int put_close(WsConn *c, unsigned code, const char *why, size_t why_n) {
  uint8_t body[125];
  size_t n = 0;
  if (code != 0) {
    body[0] = (uint8_t)(code >> 8);
    body[1] = (uint8_t)code;
    n = 2;
    if (why_n > 123) why_n = 123;
    if (why && why_n) memcpy(body + 2, why, why_n);
    n += why_n;
  }
  c->sent_code = code ? code : 1005;
  return put_frame(c, 1, op_word(ws_frame_muro__tag_Op_opClose), body, n);
}

/* A violation: send Close with the code the book chose, then stop
   reading. The host closes the stream once the Close is written. */
static void fail_ws(WsConn *c, unsigned code, const char *why) {
  if (c->state == WS_OPEN) {
    if (put_close(c, code, why, strlen(why)) < 0) {
      fail_hard(c);
      return;
    }
  }
  c->state = WS_CLOSED;
  drop_input(c);
  c->mlen = 0;
}

int ws_conn_send(WsConn *c, int op, const uint8_t *p, size_t n) {
  ws_frame_Op o;
  if (!c || c->state != WS_OPEN) return -1;
  if (op == WS_OP_TEXT) o = ws_frame_muro__tag_Op_opText;
  else if (op == WS_OP_BINARY) o = ws_frame_muro__tag_Op_opBinary;
  else return -1;
  if (n && !p) return -1;
  if (put_frame(c, 1, op_word(o), p, n) < 0) {
    fail_hard(c);
    return -1;
  }
  return 0;
}

int ws_conn_close(WsConn *c, unsigned code, const char *reason, size_t reason_n) {
  if (!c || c->state != WS_OPEN) return -1;
  if (!ws_frame_validCode((uint64_t)code)) return -1;
  if (reason_n > 123) {
    /* Cut on a UTF-8 boundary: back off continuation octets. */
    reason_n = 123;
    while (reason_n > 0 && ((uint8_t)reason[reason_n] & 0xc0u) == 0x80u) reason_n--;
  }
  if (put_close(c, code, reason, reason_n) < 0) {
    fail_hard(c);
    return -1;
  }
  c->state = WS_CLOSE_SENT;
  return 0;
}

void ws_conn_eof(WsConn *c) {
  if (!c) return;
  /* No Close frame on the way out: the stream is gone (1006). */
  c->state = WS_CLOSED;
  drop_input(c);
  c->mlen = 0;
}

/* ---------------------------------------------------------------- */
/* UTF-8. Every non-ASCII octet goes through the book's utf8Step.
   From uAccept an ASCII run is skipped without stepping:
   ascii-keeps-accept in ws/utf8.muro proves utf8Next uAccept cAscii
   is uAccept. uReject absorbs (reject-absorbs), so the walk stops. */

static int utf8_feed(int s, const uint8_t *p, size_t n) {
  size_t i = 0;
  ws_utf8_Utf8 st = (ws_utf8_Utf8)s;
  while (i < n) {
    if (st == ws_utf8_muro__tag_Utf8_uAccept) {
      while (i < n && p[i] < 0x80) i++;
      if (i == n) break;
    }
    st = ws_utf8_utf8Step(st, p[i]);
    if (st == ws_utf8_muro__tag_Utf8_uReject) break;
    i++;
  }
  return (int)st;
}

/* ---------------------------------------------------------------- */
/* The opening handshake. */

typedef struct Field {
  uint8_t v[WS_FIELD_MAX];
  size_t n;
  uint64_t lines;
  /* The first line, as the request holds it. */
  muro__slice first;
} Field;

/* Every line of the field `name`, joined with "," (RFC 9110 5.3).
   Names are matched by the request book's nameEq. */
static void field_join(muro__slice req, const char *name, Field *f) {
  uint64_t i;
  uint64_t count = headerCount(req);
  muro__slice want = sl_str(name);
  f->n = 0;
  f->lines = 0;
  f->first = muro__slice_empty();
  for (i = 0; i < count; i++) {
    muro__slice nm = headerName(req, i);
    muro__slice v;
    size_t take;
    if (nameEq(nm, want) != muro__tag_Bool_true_k) continue;
    v = headerValue(req, i);
    if (f->lines == 0) f->first = v;
    if (f->lines > 0 && f->n < sizeof f->v) f->v[f->n++] = ',';
    take = v.n;
    if (take > sizeof f->v - f->n) take = sizeof f->v - f->n;
    if (take) memcpy(f->v + f->n, v.p, take);
    f->n += take;
    f->lines++;
  }
}

int ws_accept_key(const uint8_t *key, size_t key_n, char out[29]) {
  unsigned char md[SHA_DIGEST_LENGTH];
  EVP_MD_CTX *ctx;
  unsigned int mdn = 0;
  int ok;
  /* Optional whitespace around the value is not part of the key. */
  while (key_n > 0 && (key[0] == ' ' || key[0] == '\t')) {
    key++;
    key_n--;
  }
  while (key_n > 0 && (key[key_n - 1] == ' ' || key[key_n - 1] == '\t')) key_n--;
  ctx = EVP_MD_CTX_new();
  if (!ctx) {
    ERR_clear_error();
    return -1;
  }
  ok = EVP_DigestInit_ex(ctx, EVP_sha1(), NULL) == 1 &&
       (key_n == 0 || EVP_DigestUpdate(ctx, key, key_n) == 1) &&
       EVP_DigestUpdate(ctx, WS_GUID, sizeof WS_GUID - 1) == 1 &&
       EVP_DigestFinal_ex(ctx, md, &mdn) == 1 && mdn == SHA_DIGEST_LENGTH;
  EVP_MD_CTX_free(ctx);
  if (!ok) {
    ERR_clear_error();
    return -1;
  }
  if (EVP_EncodeBlock((unsigned char *)out, md, SHA_DIGEST_LENGTH) != 28) {
    ERR_clear_error();
    return -1;
  }
  out[28] = '\0';
  return 0;
}

static const char *reason_of(unsigned status) {
  switch (status) {
  case 101:
    return "Switching Protocols";
  case 200:
    return "OK";
  case 400:
    return "Bad Request";
  case 404:
    return "Not Found";
  case 426:
    return "Upgrade Required";
  case 431:
    return "Request Header Fields Too Large";
  case 501:
    return "Not Implemented";
  default:
    return "Error";
  }
}

/* A complete HTTP response that closes the connection. extra is
   zero or more header lines, each ending in CRLF. */
static int put_http(WsConn *c, unsigned status, const char *extra, const char *body, int head) {
  char line[256];
  char date[30];
  size_t bn = body ? strlen(body) : 0;
  host_date_fill(date);
  snprintf(line, sizeof line,
           "HTTP/1.1 %u %s\r\nDate: %s\r\nContent-Type: text/plain; charset=utf-8\r\n"
           "Content-Length: %zu\r\nConnection: close\r\n",
           status, reason_of(status), date, bn);
  if (out_str(c, line) < 0) return -1;
  if (extra && out_str(c, extra) < 0) return -1;
  if (out_str(c, "\r\n") < 0) return -1;
  if (!head && bn && out_put(c, body, bn) < 0) return -1;
  return 0;
}

static const char *why_of(ws_up_Upgrade v) {
  switch (v) {
  case ws_up_muro__tag_Upgrade_upMethod:
    return "websocket upgrade must be GET\n";
  case ws_up_muro__tag_Upgrade_upVersion:
    return "websocket upgrade needs HTTP/1.1\n";
  case ws_up_muro__tag_Upgrade_upUpgrade:
    return "missing Upgrade: websocket\n";
  case ws_up_muro__tag_Upgrade_upConnection:
    return "missing Connection: Upgrade\n";
  case ws_up_muro__tag_Upgrade_upHost:
    return "missing Host\n";
  case ws_up_muro__tag_Upgrade_upWsVersion:
    return "unsupported Sec-WebSocket-Version\n";
  case ws_up_muro__tag_Upgrade_upKey:
    return "Sec-WebSocket-Key must be 16 base64-encoded bytes\n";
  default:
    return "bad request\n";
  }
}

/* The request is [rpos, rpos + n). Answer it and leave state OPEN
   (101) or CLOSED (any other answer). */
static int answer_request(WsConn *c, muro__slice req) {
  Field up, conn, host, ver, key;
  muro__slice method = methodView(req);
  muro__slice version = versionView(req);
  ws_up_Upgrade v;
  unsigned status;
  int head = method.n == 4 && memcmp(method.p, "HEAD", 4) == 0;

  field_join(req, "upgrade", &up);
  if (!ws_up_isUpgrade(sl(up.v, up.n))) {
    /* Not a WebSocket request: the plain HTTP answer. */
    c->state = WS_CLOSED;
    if (c->cfg.http_body) return put_http(c, 200, NULL, c->cfg.http_body, head);
    return put_http(c, 404, NULL, "not found\n", head);
  }
  field_join(req, "connection", &conn);
  field_join(req, "host", &host);
  field_join(req, "sec-websocket-version", &ver);
  field_join(req, "sec-websocket-key", &key);
  v = ws_up_upgradeCheck(method, version, sl(up.v, up.n), sl(conn.v, conn.n),
                         sl(host.v, host.n), sl(ver.v, ver.n), ver.lines, sl(key.v, key.n),
                         key.lines);
  status = (unsigned)ws_up_upgradeStatus(v);
  if (v == ws_up_muro__tag_Upgrade_upOk) {
    char accept[29];
    char date[30];
    char resp[256];
    /* The book checked there is exactly one key line. */
    if (ws_accept_key(key.first.p, key.first.n, accept) < 0) {
      c->state = WS_CLOSED;
      return 0;
    }
    host_date_fill(date);
    snprintf(resp, sizeof resp,
             "HTTP/1.1 %u %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             "Sec-WebSocket-Accept: %s\r\nDate: %s\r\n\r\n",
             status, reason_of(status), accept, date);
    if (out_str(c, resp) < 0) return -1;
    c->state = WS_OPEN;
    c->upgraded = 1;
    return 0;
  }
  c->state = WS_CLOSED;
  if (v == ws_up_muro__tag_Upgrade_upMethod) return put_http(c, status, "Allow: GET\r\n", why_of(v), head);
  if (v == ws_up_muro__tag_Upgrade_upWsVersion)
    return put_http(c, status, "Sec-WebSocket-Version: 13\r\n", why_of(v), head);
  return put_http(c, status, NULL, why_of(v), head);
}

/* An incomplete or oversize request at the cap: 431 (RFC 6585). */
static int refuse_too_large(WsConn *c) {
  c->state = WS_CLOSED;
  drop_input(c);
  return put_http(c, 431, NULL, "request too large\n", 0);
}

/* 0 more bytes are needed or the request was answered. */
static int handshake(WsConn *c) {
  muro__slice s = sl(c->rbuf + c->rpos, c->rlen - c->rpos);
  Status st;
  uint64_t end;
  if (s.n == 0) return 0;
  st = statusOf(s);
  if (st == muro__tag_Status_statuszdneedzdmore) {
    /* Same bound as ingress_room: a need-more request that has
       reached max_request can never complete. */
    if (s.n >= c->cfg.max_request) return refuse_too_large(c);
    return 0;
  }
  if (st == muro__tag_Status_statuszdmalformed) {
    c->state = WS_CLOSED;
    drop_input(c);
    return put_http(c, 400, NULL, "bad request\n", 0);
  }
  if (st == muro__tag_Status_statuszdunimplemented) {
    c->state = WS_CLOSED;
    drop_input(c);
    return put_http(c, 501, NULL, "not implemented\n", 0);
  }
  end = framedEnd(s);
  if (end > s.n) end = s.n;
  if (end > c->cfg.max_request) return refuse_too_large(c);
  if (answer_request(c, sl(s.p, (size_t)end)) < 0) return -1;
  if (c->state != WS_OPEN) {
    drop_input(c);
    return 0;
  }
  /* Bytes past the request are the first frames. */
  c->rpos += (size_t)end;
  ingress_forget(c);
  return 0;
}

size_t ws_upgrade_off(const uint8_t *buf, size_t n, const char *path) {
  size_t off = 0;
  size_t plen;
  if (!path || !path[0] || (!buf && n > 0)) return n;
  plen = strlen(path);
  while (off < n) {
    muro__slice s = sl(buf + off, n - off);
    Status st;
    uint64_t end;
    int match = 0;
    st = statusOf(s);
    if (st != muro__tag_Status_statuszdok) {
      muro_http_reset();
      return n;
    }
    end = framedEnd(s);
    if (end == 0 || end > s.n) {
      muro_http_reset();
      return n;
    }
    {
      muro__slice req = sl(s.p, (size_t)end);
      muro__slice pv = pathView(req);
      Field up;
      field_join(req, "upgrade", &up);
      if (pv.n == plen && pv.p && memcmp(pv.p, path, plen) == 0 &&
          ws_up_isUpgrade(sl(up.v, up.n)))
        match = 1;
    }
    muro_http_reset();
    if (match) return off;
    off += (size_t)end;
  }
  return n;
}

/* ---------------------------------------------------------------- */
/* Frames in. */

/* -1 violation (already answered), 0 need more, 1 a header. */
static int read_head(WsConn *c, Head *h) {
  size_t avail = c->rlen - c->rpos;
  uint64_t code = 0;
  int r = look_head(c->rbuf + c->rpos, avail, c->cfg.max_frame, h, &code);
  if (r == 0) return 0;
  if (r < 0) {
    fail_ws(c, (unsigned)code,
            code == WS_CLOSE_TOO_BIG ? "frame too large" : "frame header violates RFC 6455 5.2");
    return -1;
  }
  h->key = h->masked ? c->rbuf + c->rpos + h->hlen - 4 : NULL;
  if (h->op == ws_frame_muro__tag_Op_opReserved) {
    /* parseHead refuses reserved opcodes; kept for a total match. */
    fail_ws(c, WS_CLOSE_PROTOCOL, "reserved opcode");
    return -1;
  }
  if (!ws_frame_isControl(h->op) && c->state != WS_CLOSED) {
    size_t base = (h->op == ws_frame_muro__tag_Op_opCont) ? c->mlen : 0;
    if (message_too_big(base, h->len, c->cfg.max_message)) {
      fail_ws(c, WS_CLOSE_TOO_BIG, "message too large");
      return -1;
    }
  }
  return 1;
}

/* Unmask payload octets [from, to) in place (RFC 6455 5.3). */
static void unmask(uint8_t *p, const uint8_t *key, size_t from, size_t to) {
  size_t i;
  if (!key) return;
  for (i = from; i < to; i++) p[i] ^= key[i & 3];
}

/* The message state accepts this data frame and it is text. */
static int textual_fits(const WsConn *c, const Head *h) {
  ws_frame_Frag f = (ws_frame_Frag)c->frag;
  if (ws_frame_fragFault(f, h->op, (uint8_t)h->fin) != ws_frame_muro__tag_FragFault_ffNone)
    return 0;
  return ws_frame_fragTextual(f, h->op) != 0;
}

/* A text frame whose payload has partly arrived: unmask and validate
   what is here, so invalid UTF-8 fails as early as RFC 6455 8.1
   allows. Each octet is unmasked and fed once. 1 still valid. */
static int early_text(WsConn *c, const Head *h) {
  uint8_t *pay = c->rbuf + c->rpos + h->hlen;
  size_t got = c->rlen - c->rpos - h->hlen;
  if (c->state != WS_OPEN || !textual_fits(c, h)) return 1;
  if (got <= c->done) return 1;
  if (c->done == 0 && h->op == ws_frame_muro__tag_Op_opText)
    c->utf8 = ws_utf8_muro__tag_Utf8_uAccept;
  unmask(pay, h->key, c->done, got);
  c->utf8 = utf8_feed(c->utf8, pay + c->done, got - c->done);
  c->done = got;
  if (c->utf8 == ws_utf8_muro__tag_Utf8_uReject) {
    fail_ws(c, WS_CLOSE_INVALID, "invalid UTF-8");
    return 0;
  }
  return 1;
}

static void on_close(WsConn *c, const uint8_t *p, size_t n) {
  uint64_t code = n >= 2 ? ((uint64_t)p[0] << 8) | p[1] : 0;
  int reason_ok =
      n <= 2 || utf8_feed(ws_utf8_muro__tag_Utf8_uAccept, p + 2, n - 2) ==
                    ws_utf8_muro__tag_Utf8_uAccept;
  ws_frame_Close k = ws_frame_closeKind((uint64_t)n, code, (uint8_t)reason_ok);
  uint64_t reply = ws_frame_closeReply(k, code);
  switch (k) {
  case ws_frame_muro__tag_Close_closeEmpty:
  case ws_frame_muro__tag_Close_closeOk:
    break;
  case ws_frame_muro__tag_Close_closeShort:
    fail_ws(c, (unsigned)reply, "one-byte close payload");
    return;
  case ws_frame_muro__tag_Close_closeCode:
    fail_ws(c, (unsigned)reply, "invalid close code");
    return;
  default:
    fail_ws(c, (unsigned)reply, "close reason is not UTF-8");
    return;
  }
  c->peer_closed = 1;
  c->peer_code = (unsigned)code;
  if (c->state == WS_OPEN) {
    /* Echo the status code (RFC 6455 5.5.1): the book's closeReply,
       0 for a Close with no payload. */
    if (put_close(c, (unsigned)reply, NULL, 0) < 0) {
      fail_hard(c);
      return;
    }
  }
  /* The server closes the TCP connection first (RFC 6455 7.1.1). */
  c->state = WS_CLOSED;
  drop_input(c);
  c->mlen = 0;
}

/* A complete data frame. 1 with a message in *msg. */
static int on_data(WsConn *c, const Head *h, uint8_t *pay, size_t n, size_t pre, WsMessage *msg) {
  ws_frame_Frag f = (ws_frame_Frag)c->frag;
  ws_frame_FragFault ff = ws_frame_fragFault(f, h->op, (uint8_t)h->fin);
  int textual;
  int starts;
  if (ff == ws_frame_muro__tag_FragFault_ffUnstarted) {
    fail_ws(c, WS_CLOSE_PROTOCOL, "continuation without a message");
    return -1;
  }
  if (ff == ws_frame_muro__tag_FragFault_ffInterleaved) {
    fail_ws(c, WS_CLOSE_PROTOCOL, "new message inside a fragmented one");
    return -1;
  }
  if (ff != ws_frame_muro__tag_FragFault_ffNone) {
    fail_ws(c, WS_CLOSE_PROTOCOL, "reserved opcode");
    return -1;
  }
  textual = ws_frame_fragTextual(f, h->op) != 0;
  starts = h->op != ws_frame_muro__tag_Op_opCont;
  c->frag = (int)ws_frame_fragNext(f, h->op, (uint8_t)h->fin);
  if (c->state != WS_OPEN) {
    /* After our Close, data is discarded (RFC 6455 5.5.1). */
    c->mlen = 0;
    return 0;
  }
  if (starts) {
    if (pre == 0) c->utf8 = ws_utf8_muro__tag_Utf8_uAccept;
    c->mlen = 0;
    c->mop = h->op == ws_frame_muro__tag_Op_opText ? WS_OP_TEXT : WS_OP_BINARY;
  }
  if (c->mlen + n < c->mlen || c->mlen + n > c->cfg.max_message) {
    fail_ws(c, WS_CLOSE_TOO_BIG, "message too large");
    return -1;
  }
  if (textual) {
    /* Fail fast (RFC 6455 8.1): the state crosses fragments. */
    if (pre < n) c->utf8 = utf8_feed(c->utf8, pay + pre, n - pre);
    if (c->utf8 == ws_utf8_muro__tag_Utf8_uReject ||
        (h->fin && c->utf8 != ws_utf8_muro__tag_Utf8_uAccept)) {
      fail_ws(c, WS_CLOSE_INVALID, "invalid UTF-8");
      return -1;
    }
  }
  if (starts && h->fin) {
    /* One-frame message: hand out the payload where it lies. */
    msg->op = c->mop;
    msg->p = pay;
    msg->n = n;
    c->utf8 = ws_utf8_muro__tag_Utf8_uAccept;
    return 1;
  }
  if (grow(&c->mbuf, &c->mcap, c->mlen + n) < 0) {
    fail_hard(c);
    return -1;
  }
  if (n) memcpy(c->mbuf + c->mlen, pay, n);
  c->mlen += n;
  if (!h->fin) return 0;
  msg->op = c->mop;
  msg->p = c->mbuf;
  msg->n = c->mlen;
  c->mlen = 0;
  c->utf8 = ws_utf8_muro__tag_Utf8_uAccept;
  return 1;
}

int ws_conn_next(WsConn *c, WsMessage *msg) {
  if (!c || !msg) return 0;
  if (c->state == WS_HANDSHAKE) {
    if (handshake(c) < 0) {
      fail_hard(c);
      return 0;
    }
  }
  while (c->state == WS_OPEN || c->state == WS_CLOSE_SENT) {
    Head h;
    size_t avail = c->rlen - c->rpos;
    size_t n;
    size_t pre;
    uint8_t *pay;
    int r = read_head(c, &h);
    if (r <= 0) return 0;
    if (h.len > (uint64_t)(avail - h.hlen)) {
      /* Partly here. Text is validated as it arrives. */
      if (h.op == ws_frame_muro__tag_Op_opText || h.op == ws_frame_muro__tag_Op_opCont) {
        if (!early_text(c, &h)) return 0;
      }
      return 0;
    }
    n = (size_t)h.len;
    pay = c->rbuf + c->rpos + h.hlen;
    pre = c->done;
    unmask(pay, h.key, pre, n);
    c->done = 0;
    c->rpos += h.hlen + n;
    ingress_forget(c);
    if (ws_frame_isControl(h.op)) {
      if (h.op == ws_frame_muro__tag_Op_opPing) {
        /* Answer until a Close has been received (RFC 6455 5.5.2). */
        if (!c->peer_closed &&
            put_frame(c, 1, op_word(ws_frame_muro__tag_Op_opPong), pay, n) < 0) {
          fail_hard(c);
          return 0;
        }
      } else if (h.op == ws_frame_muro__tag_Op_opClose) {
        on_close(c, pay, n);
        return 0;
      }
      continue;
    }
    r = on_data(c, &h, pay, n, pre, msg);
    if (r == 1) return 1;
    if (r < 0) return 0;
  }
  return 0;
}
