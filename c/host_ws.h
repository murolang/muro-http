#ifndef MURO_HTTP_HOST_WS_H
#define MURO_HTTP_HOST_WS_H

#include <stddef.h>
#include <stdint.h>

/* RFC 6455 WebSocket, server side, over bytes the caller already
   holds. No socket, no clock, no wait. The caller feeds received
   bytes with ws_conn_input, takes the bytes to send from ws_conn_out,
   and asks ws_conn_next for messages.

   The protocol decisions come from the emitted books:
   priv/muro/http/request.muro frames and validates the HTTP/1.1
   request that carries the upgrade (statusOf, framedEnd, the header
   views). priv/muro/ws/upgrade.muro decides the opening handshake
   (upgradeCheck, upgradeStatus, isUpgrade). priv/muro/ws/frame.muro
   decides every frame header (parseHead: RSV, opcode, the masking
   rule, control frames, minimal lengths, the payload limit), the
   message state (fragFault, fragNext, fragTextual), and Close
   payloads (closeKind, closeReply). priv/muro/ws/utf8.muro decides
   UTF-8 one octet at a time (utf8Step).

   This file keeps the buffers: it joins header lines, computes
   Sec-WebSocket-Accept with OpenSSL (SHA-1 and base64), unmasks
   payloads with the key the book located, reassembles fragments,
   and encodes outgoing frame headers. */

/* Close status codes this host sends (RFC 6455 7.4.1). The book
   chooses 1002, 1007, and 1009 for received frames. */
#define WS_CLOSE_NORMAL 1000
#define WS_CLOSE_GOING_AWAY 1001
#define WS_CLOSE_PROTOCOL 1002
#define WS_CLOSE_INVALID 1007
#define WS_CLOSE_TOO_BIG 1009

/* Data opcodes for ws_conn_send and WsMessage.op (RFC 6455 5.2). */
#define WS_OP_TEXT 1
#define WS_OP_BINARY 2

typedef struct WsConfig {
  /* Largest single frame payload. parseHead answers 1009 above it. */
  uint64_t max_frame;
  /* Largest reassembled message. 1009 above it. */
  size_t max_message;
  /* Largest HTTP request carrying the upgrade. Over it the
     connection closes without a response. */
  size_t max_request;
  /* Body of the 200 answer to a plain HTTP request (one with no
     Upgrade: websocket). NULL answers those with 404. */
  const char *http_body;
} WsConfig;

/* 64 MiB frames and messages, 64 KiB requests, no plain HTTP body. */
void ws_config_init(WsConfig *cfg);

enum {
  WS_HANDSHAKE = 0, /* reading the HTTP/1.1 request */
  WS_OPEN = 1,      /* messages flow both ways */
  WS_CLOSE_SENT = 2, /* our Close is queued, waiting for the peer's */
  WS_CLOSED = 3     /* nothing more is read; flush ws_conn_out, then close */
};

typedef struct WsMessage {
  int op; /* WS_OP_TEXT or WS_OP_BINARY */
  const uint8_t *p;
  size_t n;
} WsMessage;

typedef struct WsConn {
  WsConfig cfg;
  int state;
  /* 1 once a 101 went out. 0 for a refused or plain HTTP request. */
  int upgraded;
  /* Received bytes. [rpos, rlen) is unread. */
  uint8_t *rbuf;
  size_t rlen, rpos, rcap;
  /* Bytes to send. [wpos, wlen) is pending. */
  uint8_t *wbuf;
  size_t wlen, wpos, wcap;
  /* A fragmented message being reassembled. */
  uint8_t *mbuf;
  size_t mlen, mcap;
  int mop;
  /* The book's message state (fragNext) and UTF-8 state (utf8Step). */
  int frag;
  int utf8;
  /* Payload octets of the frame at rpos already unmasked in place
     and, for text, already fed to the UTF-8 automaton. */
  size_t done;
  /* Peer Close: 1 once received. code 0 when it had no payload. */
  int peer_closed;
  unsigned peer_code;
  /* Close code this end sent, 0 if none. */
  unsigned sent_code;
  /* Ingress-room scan frontier. When scan_live is set, a scan that
     started at (scan_anchor, scan_anchor_mlen) has already accounted
     for every complete frame before scan_off, and scan_mlen is the
     running reassembled length at that point. The next room check
     resumes there. Cleared when rpos changes or the buffer is
     compacted, because those moves change what the offsets mean. */
  size_t scan_anchor;
  size_t scan_anchor_mlen;
  size_t scan_off;
  size_t scan_mlen;
  int scan_live;
  /* Header octets the ingress-room scan has handed to the frame
     parser since init. Many tiny frames should make this grow in
     proportion to the frame count. */
  uint64_t ingress_scanned;
} WsConn;

/* 0 ok. cfg NULL takes ws_config_init. */
int ws_conn_init(WsConn *c, const WsConfig *cfg);
void ws_conn_free(WsConn *c);

/* Append received bytes, stopping before the payload of a frame the
   header already refuses (1009 or a header violation). Returns how
   many octets were accepted, or -1 out of memory (the connection is
   then WS_CLOSED). Bytes after WS_CLOSED, and bytes past a full
   incomplete request at max_request, are not accepted. */
int ws_conn_input(WsConn *c, const uint8_t *p, size_t n);

/* Run the books over the unread bytes: answer the handshake, Pings,
   and Close, fail the connection on a violation. Returns 1 with a
   complete text or binary message in *msg, valid until the next call
   that changes the connection. Returns 0 when more bytes are needed
   or the connection is closed. Text messages are valid UTF-8. */
int ws_conn_next(WsConn *c, WsMessage *msg);

/* The peer closed its side of the stream. A connection that has not
   finished the closing handshake ends abnormally (1006, no frame). */
void ws_conn_eof(WsConn *c);

/* Queue one unfragmented data frame. 0 ok, -1 when not WS_OPEN, op
   is not a data opcode, or memory runs out. */
int ws_conn_send(WsConn *c, int op, const uint8_t *p, size_t n);

/* Start the closing handshake with a code validCode accepts and a
   reason of at most 123 octets (longer is cut). 0 ok, -1 when not
   WS_OPEN or the code is not one validCode accepts. */
int ws_conn_close(WsConn *c, unsigned code, const char *reason, size_t reason_n);

/* Bytes waiting to be sent, and how many were written. */
const uint8_t *ws_conn_out(const WsConn *c, size_t *n);
void ws_conn_wrote(WsConn *c, size_t n);

/* 1 when the connection is WS_CLOSED and every queued byte has been
   taken: the host shuts the stream down. */
int ws_conn_done(const WsConn *c);

/* Where a WebSocket upgrade begins in buf, which starts at an
   HTTP/1.1 request boundary. path is the configured request-target
   path. Returns the offset of the first complete request whose
   path equals path and whose Upgrade field is a WebSocket upgrade
   (the book's isUpgrade). Bytes before that offset are complete
   requests that are not that upgrade. Returns n when buf holds no
   such request: an incomplete request ends the scan, and that
   prefix stays on the HTTP/1.1 path until the request is complete.
   path NULL or empty returns n. */
size_t ws_upgrade_off(const uint8_t *buf, size_t n, const char *path);

/* Sec-WebSocket-Accept for a key (RFC 6455 4.2.2): base64 of the
   SHA-1 of the key and the GUID. out gets 28 characters and a NUL.
   0 ok, -1 on an OpenSSL failure. */
int ws_accept_key(const uint8_t *key, size_t key_n, char out[29]);

/* Capacity of the inbound buffer, in bytes. Tests use this to check
   an oversize frame is refused before the payload is buffered. */
size_t ws_conn_rbuf_cap(const WsConn *c);

/* See WsConn.ingress_scanned. */
uint64_t ws_conn_ingress_scanned(const WsConn *c);

#endif
