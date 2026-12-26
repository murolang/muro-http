/* Unary gRPC GetSum on the HTTP/2 host.
   POST /benchmark.BenchmarkService/GetSum.
   grpc_reply_fill calls the book in priv/muro/grpc/grpc.muro for
   the unary frame and examples/grpc/getsum.c for the sum. It
   copies the answer onto MuroHttpResponse. The host writes DATA,
   then HEADERS with END_STREAM when trailers is set.

   Pointers stored on resp must outlive this function. The host
   copies them after the return, before another request on this
   process reuses reply_buf or trail_buf. A pointer into this stack
   would dangle. Workers are processes, so the static buffers are
   not shared. This server's handler does not re-enter the poll
   loop, and the host copies before the next call. */

#include "muro_http.h"
#include "grpc_reply.h"
#ifdef MURO_HTTP_TLS
#include "host_tls.h"
#endif

static uint8_t reply_buf[16];
static char trail_buf[96];

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  return grpc_reply_fill(req, resp, reply_buf, sizeof reply_buf, trail_buf, sizeof trail_buf);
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
