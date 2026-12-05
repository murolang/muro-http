/* Cleartext HTTP/2 preface decision. The octets are the book's
   connection preface (h2_checkPreface). A strict prefix waits. The
   first differing octet is HTTP/1.1. Twenty-four matching octets are
   HTTP/2, and anything after them is left for the frame parser. */

#include "h2c.h"
#include "h2.h"

int h2c_decide(const uint8_t *p, size_t n) {
  h2_Preface pre = h2_checkPreface(muro__slice_of(p, n));
  if (pre == h2_muro__tag_Preface_prefaceOk) return H2C_HTTP2;
  if (pre == h2_muro__tag_Preface_prefacePartial) return H2C_NEED;
  return H2C_HTTP1;
}
