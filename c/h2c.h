#ifndef MURO_HTTP_H2C_H
#define MURO_HTTP_H2C_H

/* Prior-knowledge HTTP/2 on a connection that has no TLS transport.
   The decision is the connection preface and nothing else. It does
   not read a socket. */

#include <stddef.h>
#include <stdint.h>

enum {
  /* Fewer than 24 octets, and every one matches the preface. */
  H2C_NEED = 0,
  /* The first 24 octets are the preface. Octets after them are frames. */
  H2C_HTTP2 = 1,
  /* Some octet differs. The bytes are an HTTP/1.1 connection. */
  H2C_HTTP1 = 2
};

/* `n` may be longer than 24. A null `p` with `n` 0 is H2C_NEED. */
int h2c_decide(const uint8_t *p, size_t n);

#endif
