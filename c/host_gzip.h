#ifndef MURO_HTTP_HOST_GZIP_H
#define MURO_HTTP_HOST_GZIP_H

/* Optional gzip content-coding for a buffered handler response.
   The books still choose framing. This only rewrites the body and
   the extra header block the host is about to frame.

   One worker owns one compressor, allocated in host_gzip_install
   and freed in host_gzip_shutdown when that worker leaves
   muro_http_serve. libdeflate is used when the host is built with
   it. Otherwise the compressor is a zlib z_stream reset before
   each request. There is no cache of compressed bodies.
   The scratch buffers stay valid until the next apply or shutdown,
   which is after the host has copied them into the send buffer.
   A connection close, a short write, or a failed write does not
   own them.

   br is not implemented. An Accept-Encoding list that also offers
   br still selects gzip when gzip is acceptable. */

#include "muro_http.h"

#include <stddef.h>
#include <stdint.h>

/* 0 when gzip is off or the compressor is ready. -1 if setup fails.
   Replaces a previous install. Off frees any previous compressor and
   leaves no allocation. */
int host_gzip_install(const MuroHttpConfig *cfg);
void host_gzip_shutdown(void);

/* 1 when this one Accept-Encoding field value accepts gzip or
   x-gzip. A NULL or empty value does not. Invalid members are
   skipped. The function does not read past n. */
int host_gzip_accepts(const uint8_t *v, size_t n);

/* Rewrite resp when the worker has gzip on and the response is
   eligible. out_cap is the buffer host_copy_response writes into.
   0 means the caller grows its own buffer (HTTP/2) and the only
   cap is 8 MiB. is_head 1 adds Vary when eligible and does not
   compress. Pointers stored on resp stay valid until the next
   apply or shutdown on this worker. */
void host_gzip_apply(const MuroHttpRequest *req, MuroHttpResponse *resp, int is_head,
                     size_t out_cap);

#endif
