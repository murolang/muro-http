/* Static files on the host API. GET and HEAD /static/<name> stream
   a regular file from --static-dir. The handler lives in
   static_serve.c and is shared with muro-arena. Small files and
   their .br and .gz siblings are cached in the process. A larger
   file is pread into the host window. HEAD sends content_length
   and does not pull. There is no sendfile and no on-the-fly
   compression. A Range request is always the identity file. */

#include "muro_http.h"
#include "static_serve.h"
#ifdef MURO_HTTP_TLS
#include "host_tls.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *out) {
  fputs("muro-static: static files under /static/<name>\n"
        "\n"
        "  --bind HOST            IPv4 address. default 127.0.0.1\n"
        "  --port N               listen port (0 picks one). default 8080\n"
        "  --idle-ms N            idle tick. default 5000\n"
        "  --max-connections N    accept cap per worker. default 128, max 1024\n"
        "  --max-body N           body cap in bytes. default 8388608\n"
        "  --drain-ms N           SIGINT/SIGTERM drain. default 1000\n"
        "  --workers N            processes. default 1, max 64\n"
        "  --h2-max-streams N     HTTP/2 concurrent streams. default 100, max 256\n"
        "  --wait NAME            poll, kqueue, or epoll. default is native\n"
        "  --tls-cert PEM         serve HTTPS with this certificate chain\n"
        "  --tls-key PEM          private key for --tls-cert\n"
        "  --static-dir PATH      files for /static/. default /data/static\n"
        "  --http1-only           TLS ALPN offers only http/1.1\n"
        "\n"
        "MURO_HTTP_STATIC_DIR is used when --static-dir is absent.\n"
        "Plain TCP is HTTP/1.1. HTTPS on the -tls build offers h2 and\n"
        "http/1.1 unless --http1-only is set. A missing TLS build\n"
        "refuses --tls-cert.\n",
        out);
}


int main(int argc, char **argv) {
  MuroHttpConfig cfg;
  const char *dir = "/data/static";
  const char *env_dir;
  int http1_only = 0;
  int i;
  int rc;
  muro_http_config_init(&cfg);
  cfg.name = "muro-static";
  if (muro_http_config_env(&cfg) < 0) return 2;
  env_dir = getenv("MURO_HTTP_STATIC_DIR");
  if (env_dir && env_dir[0]) dir = env_dir;
  for (i = 1; i < argc; i++) {
    const char *a = argv[i];
    rc = muro_http_config_arg(&cfg, &i, argc, argv);
    if (rc == 2) {
      usage(stdout);
      return 0;
    }
    if (rc < 0) return 2;
    if (rc == 1) continue;
    if (strcmp(a, "--static-dir") == 0) {
      if (i + 1 >= argc || !argv[i + 1][0]) {
        fprintf(stderr, "muro-static: --static-dir needs a value\n");
        return 2;
      }
      dir = argv[++i];
      continue;
    }
    if (strcmp(a, "--http1-only") == 0) {
      http1_only = 1;
      continue;
    }
    fprintf(stderr, "muro-static: unknown argument %s\n", a);
    usage(stderr);
    return 2;
  }
  if (static_serve_open(dir, "muro-static") < 0) return 2;
#ifdef MURO_HTTP_TLS
  if (http1_only) {
    if (muro_http_tls_attach_http11(&cfg) < 0) return 2;
  } else if (muro_http_tls_attach(&cfg) < 0) {
    return 2;
  }
#else
  (void)http1_only;
#endif
  rc = muro_http_serve(&cfg, static_serve_on_req, NULL);
  static_serve_close();
  if (rc == -2) return 2;
  return rc == 0 ? 0 : 1;
}
