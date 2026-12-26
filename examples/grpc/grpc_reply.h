#ifndef GRPC_REPLY_H
#define GRPC_REPLY_H

#include "muro_http.h"

#include <stddef.h>
#include <stdint.h>

/* Map one unary call through the gRPC book and the GetSum codec
   onto resp. body receives the SumReply frame (at most 16 bytes)
   and trail receives the trailer block (at most 96 bytes covers
   grpc-status and the longest grpc-message this book emits).
   Either pointer may be unused when that form does not write it,
   but both must be non-NULL and at least that large. They must
   stay valid until the host copies them, which is after this
   function returns. A pointer into the caller's stack would
   dangle. Returns 0. */
int grpc_reply_fill(const MuroHttpRequest *req, MuroHttpResponse *resp, uint8_t *body,
                    size_t body_cap, char *trail, size_t trail_cap);

#endif
