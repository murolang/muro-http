#ifndef MURO_HTTP_H2C_H
#define MURO_HTTP_H2C_H

/* Prior-knowledge HTTP/2 on a connection that has no TLS transport.
   The book (h2_clearOpen) chooses wait, HTTP/1.1, HTTP/2, or an
   HTTP/2 connection error. This file does not read a socket.
   h2_only 0 is a shared listener: a bad preface, or a preface prefix
   ended by EOF or idle, is HTTP/1.1. h2_only 1 is HTTP/2 prior
   knowledge only: those same cases are H2C_ERR (GOAWAY
   PROTOCOL_ERROR, then close). A matching preface is HTTP/2 even
   when the peer has already closed. */

#include <stddef.h>
#include <stdint.h>

enum {
  /* Fewer than 24 octets, every one matches, peer still open. */
  H2C_NEED = 0,
  /* The first 24 octets are the preface. Octets after them are frames. */
  H2C_HTTP2 = 1,
  /* Shared listener: the bytes are an HTTP/1.1 connection. */
  H2C_HTTP1 = 2,
  /* h2-only listener: connection error, GOAWAY PROTOCOL_ERROR. */
  H2C_ERR = 3
};

/* `n` may be longer than 24. A null `p` with `n` 0 is a preface
   prefix. peer_end and idle are 0 or 1. h2_only is 0 or 1. */
int h2c_decide(const uint8_t *p, size_t n, int peer_end, int idle, int h2_only);

#endif
