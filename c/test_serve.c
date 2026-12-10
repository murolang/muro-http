/* muro_http_serve refuses a connection cap outside 1..MURO_HTTP_MAX_CONN
   and an h2_max_streams outside 0..256 before it allocates or listens.
   The flag and environment accept a cap through that maximum, including
   values that used to be refused (1025). host_test_skipped_tick drives
   the read and idle arm of on_tick while the fd is on the body-read
   skip list. */
#include "muro_http.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* mode-read = 0 and mode-idle = 3, the same tags as conn.muro. */
extern int host_test_skipped_tick(int phase);

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)resp;
  (void)user;
  return 0;
}

/* Distinct from the book's 204 and from the handler's OPTIONS body,
   so a fall-through cannot look like the override. */
static int star_app(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)req;
  (void)user;
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->body = (const uint8_t *)"app-star\n";
  resp->body_len = 9;
  return 0;
}

static int on_dist(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  (void)user;
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  if (req && req->method.n == 7 && req->method.p && memcmp(req->method.p, "OPTIONS", 7) == 0) {
    resp->body = (const uint8_t *)"fell\n";
    resp->body_len = 5;
    return 0;
  }
  resp->body = (const uint8_t *)"hello\n";
  resp->body_len = 6;
  return 0;
}

static int serve_optstar(void) {
  MuroHttpConfig cfg;
  muro_http_config_init(&cfg);
  cfg.port = 0;
  cfg.options_star = star_app;
  return muro_http_serve(&cfg, on_dist, NULL) == 0 ? 0 : 1;
}

static int dial(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  if (fd < 0) return -1;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  addr.sin_addr.s_addr = htonl(0x7f000001);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int read_has(int fd, char *buf, size_t cap, const char *needle) {
  size_t n = 0;
  int spins = 0;
  while (n + 1 < cap && spins < 40) {
    struct pollfd pfd;
    ssize_t r;
    buf[n] = 0;
    if (strstr(buf, needle)) return 0;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 200) <= 0) {
      spins++;
      continue;
    }
    r = read(fd, buf + n, cap - 1 - n);
    if (r < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (r == 0) break;
    n += (size_t)r;
  }
  buf[n] = 0;
  return strstr(buf, needle) ? 0 : -1;
}

static int test_optstar(void) {
  int sp[2];
  pid_t pid;
  char line[128];
  size_t n = 0;
  int port = -1;
  int fd;
  char buf[2048];
  const char *opt = "OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *get = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *bad = "GET * HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
  if (pipe(sp) < 0) {
    fprintf(stderr, "FAIL optstar pipe\n");
    return 1;
  }
  pid = fork();
  if (pid < 0) {
    fprintf(stderr, "FAIL optstar fork\n");
    return 1;
  }
  if (pid == 0) {
    if (dup2(sp[1], STDOUT_FILENO) < 0) _exit(127);
    close(sp[0]);
    close(sp[1]);
    unsetenv("MURO_HTTP_PORT");
    unsetenv("MURO_HTTP_BIND");
    unsetenv("MURO_HTTP_H2_PRIOR_ONLY");
    _exit(serve_optstar());
  }
  close(sp[1]);
  while (port < 0) {
    struct pollfd pfd;
    ssize_t r;
    pfd.fd = sp[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) break;
    r = read(sp[0], line + n, 1);
    if (r <= 0) break;
    if (line[n] == '\n') {
      const char *p;
      line[n] = 0;
      p = strstr(line, "listening 127.0.0.1 ");
      if (p) port = atoi(p + 20);
      break;
    }
    if (n + 1 >= sizeof line) break;
    n++;
  }
  close(sp[0]);
  if (port <= 0) {
    fprintf(stderr, "FAIL optstar port\n");
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 1;
  }
  fd = dial(port);
  if (fd < 0) {
    fprintf(stderr, "FAIL optstar dial\n");
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 1;
  }
  if (write(fd, opt, strlen(opt)) != (ssize_t)strlen(opt) || read_has(fd, buf, sizeof buf, "app-star\n") != 0 ||
      !strstr(buf, " 200 ") || strstr(buf, " 204 ") || strstr(buf, "fell\n")) {
    fprintf(stderr, "FAIL optstar override: %s\n", buf);
    close(fd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 1;
  }
  if (write(fd, get, strlen(get)) != (ssize_t)strlen(get) || read_has(fd, buf, sizeof buf, "hello\n") != 0) {
    fprintf(stderr, "FAIL optstar keepalive: %s\n", buf);
    close(fd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 1;
  }
  close(fd);
  fd = dial(port);
  if (fd < 0 || write(fd, bad, strlen(bad)) != (ssize_t)strlen(bad) ||
      read_has(fd, buf, sizeof buf, " 400 ") != 0) {
    fprintf(stderr, "FAIL optstar GET * : %s\n", buf);
    if (fd >= 0) close(fd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 1;
  }
  close(fd);
  kill(pid, SIGTERM);
  waitpid(pid, NULL, 0);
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

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  if (argc > 1 && argv[1] && strcmp(argv[1], "optstar") == 0) return serve_optstar();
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
  if (test_optstar() != 0) return 1;
  printf("OK\n");
  return 0;
}
