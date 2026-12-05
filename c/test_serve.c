/* muro_http_serve refuses a connection cap outside 1..MURO_HTTP_MAX_CONN
   and an h2_max_streams outside 0..256 before it allocates or listens.
   The flag and environment accept a cap through that maximum, including
   values that used to be refused (1025). host_test_skipped_tick drives
   the read and idle arm of on_tick while the fd is on the body-read
   skip list. */
#include "muro_http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* mode-read = 0 and mode-idle = 3, the same tags as conn.muro. */
extern int host_test_skipped_tick(int phase);

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)resp;
  (void)user;
  return 0;
}

static int refuse(int max_conn) {
  MuroHttpConfig cfg;
  muro_http_config_init(&cfg);
  cfg.max_conn = max_conn;
  cfg.port = 0;
  if (muro_http_serve(&cfg, on_req, NULL) != -1) {
    fprintf(stderr, "FAIL max_conn %d was accepted\n", max_conn);
    return 1;
  }
  return 0;
}

static int refuse_streams(int n) {
  MuroHttpConfig cfg;
  muro_http_config_init(&cfg);
  cfg.h2_max_streams = n;
  cfg.port = 0;
  if (muro_http_serve(&cfg, on_req, NULL) != -1) {
    fprintf(stderr, "FAIL h2_max_streams %d was accepted\n", n);
    return 1;
  }
  return 0;
}

int main(void) {
  if (host_test_skipped_tick(0) != 0) {
    fprintf(stderr, "FAIL skipped tick in read left body_idle unset\n");
    return 1;
  }
  if (host_test_skipped_tick(3) != 0) {
    fprintf(stderr, "FAIL skipped tick in idle left body_idle unset\n");
    return 1;
  }
  if (refuse(0) || refuse(-1) || refuse(MURO_HTTP_MAX_CONN + 1)) return 1;
  if (refuse_streams(-1) || refuse_streams(257) || refuse_streams(1 << 30)) return 1;
  /* 1025 and the new maximum are valid. Do not call serve with them:
     that would allocate the full slot table and listen. */
  {
    MuroHttpConfig cfg;
    char buf[16];
    char *av[4];
    int i;
    muro_http_config_init(&cfg);
    snprintf(buf, sizeof buf, "%d", 1025);
    av[0] = "t"; av[1] = "--max-connections"; av[2] = buf; av[3] = NULL;
    i = 1;
    if (muro_http_config_arg(&cfg, &i, 3, av) != 1 || cfg.max_conn != 1025) {
      fprintf(stderr, "FAIL --max-connections 1025 was refused\n");
      return 1;
    }
    muro_http_config_init(&cfg);
    snprintf(buf, sizeof buf, "%d", MURO_HTTP_MAX_CONN);
    av[2] = buf;
    i = 1;
    if (muro_http_config_arg(&cfg, &i, 3, av) != 1 || cfg.max_conn != MURO_HTTP_MAX_CONN) {
      fprintf(stderr, "FAIL --max-connections %d was refused\n", MURO_HTTP_MAX_CONN);
      return 1;
    }
    muro_http_config_init(&cfg);
    snprintf(buf, sizeof buf, "%d", MURO_HTTP_MAX_CONN + 1);
    av[2] = buf;
    i = 1;
    if (muro_http_config_arg(&cfg, &i, 3, av) != -1) {
      fprintf(stderr, "FAIL --max-connections %d was accepted\n", MURO_HTTP_MAX_CONN + 1);
      return 1;
    }
    muro_http_config_init(&cfg);
    if (setenv("MURO_HTTP_MAX_CONNECTIONS", "32768", 1) != 0 ||
        muro_http_config_env(&cfg) != 0 || cfg.max_conn != 32768) {
      fprintf(stderr, "FAIL MURO_HTTP_MAX_CONNECTIONS=32768 was refused\n");
      unsetenv("MURO_HTTP_MAX_CONNECTIONS");
      return 1;
    }
    unsetenv("MURO_HTTP_MAX_CONNECTIONS");
  }
  printf("OK\n");
  return 0;
}
