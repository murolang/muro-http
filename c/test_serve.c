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
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* mode-read = 0 and mode-idle = 3, the same tags as conn.muro. */
extern int host_test_skipped_tick(int phase);
extern int host_test_skipped_hdr_deadline(void);
extern int host_test_h1_buf_pool(void);
extern unsigned long host_test_timer_ticks(void);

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
  int one = 1;
  struct sockaddr_in addr;
  if (fd < 0) return -1;
  (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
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

static int on_stream_upload(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  uint8_t dump[1024];
  size_t got = 0;
  (void)user;
  if (req && req->body_in) {
    for (;;) {
      int r = muro_http_body_read(req->body_in, dump, sizeof dump);
      if (r < 0) {
        resp->status = 400;
        resp->reason = "Bad Request";
        resp->reason_len = 11;
        resp->body = (const uint8_t *)"bad\n";
        resp->body_len = 4;
        return 0;
      }
      if (r == 0) break;
      got += (size_t)r;
    }
  } else if (req) {
    got = req->body.n;
  }
  resp->status = (got == 20480) ? 200 : 400;
  resp->reason = (got == 20480) ? "OK" : "Bad Request";
  resp->reason_len = (got == 20480) ? 2 : 11;
  resp->body = (const uint8_t *)(got == 20480 ? "ok\n" : "short\n");
  resp->body_len = got == 20480 ? 3 : 6;
  return 0;
}

static void sleep_ms(long ms) {
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (ms % 1000) * 1000000L;
  while (nanosleep(&ts, &ts) < 0 && errno == EINTR) continue;
}

/* Headers arrive across two reads (arming hdr_deadline), then a 20 KiB
   body streams across ~1760 ms (> idle_ms 1000 ms) with 90 ms gaps and
   TCP_NODELAY so loaded runners still finish inside the idle window.
   hdr_deadline must be cleared once headers complete so host_io_once
   does not spin at 1 ms timer wakeups during the ~760 ms past idle_ms. */
static int test_streamed_body_no_spin(void) {
  int sp[2];
  int tp[2];
  pid_t pid;
  char line[128];
  size_t n = 0;
  int port = -1;
  int fd;
  char buf[2048];
  uint8_t chunk[1024];
  unsigned long ticks = 999999ul;
  const char *hdr1 = "POST /upload HTTP/1.1\r\nHost: h\r\n";
  const char *hdr2 = "Content-Length: 20480\r\nConnection: close\r\n\r\n";
  if (pipe(sp) < 0) {
    fprintf(stderr, "FAIL nospin pipe1\n");
    return 1;
  }
  if (pipe(tp) < 0) {
    close(sp[0]);
    close(sp[1]);
    fprintf(stderr, "FAIL nospin pipe2\n");
    return 1;
  }
  pid = fork();
  if (pid < 0) {
    close(sp[0]); close(sp[1]); close(tp[0]); close(tp[1]);
    fprintf(stderr, "FAIL nospin fork\n");
    return 1;
  }
  if (pid == 0) {
    MuroHttpConfig cfg;
    unsigned long t;
    int rc;
    if (dup2(sp[1], STDOUT_FILENO) < 0) _exit(127);
    close(sp[0]);
    close(sp[1]);
    close(tp[0]);
    unsetenv("MURO_HTTP_PORT");
    unsetenv("MURO_HTTP_BIND");
    unsetenv("MURO_HTTP_H2_PRIOR_ONLY");
    muro_http_config_init(&cfg);
    cfg.port = 0;
    cfg.idle_ms = 1000;
    cfg.max_body = 65536;
    cfg.drain_ms = 500;
    rc = muro_http_serve(&cfg, on_stream_upload, NULL);
    t = host_test_timer_ticks();
    if (write(tp[1], &t, sizeof t) != (ssize_t)sizeof t) rc = -1;
    close(tp[1]);
    _exit(rc == 0 ? 0 : 1);
  }
  close(sp[1]);
  close(tp[1]);
  while (port < 0) {
    struct pollfd pfd;
    ssize_t r;
    pfd.fd = sp[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 5000) <= 0) break;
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
    fprintf(stderr, "FAIL nospin port\n");
    close(tp[0]);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 1;
  }
  fd = dial(port);
  if (fd < 0) {
    fprintf(stderr, "FAIL nospin dial\n");
    close(tp[0]);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return 1;
  }
  memset(chunk, 'b', sizeof chunk);
  /* Read 1: incomplete headers -> server arms hdr_deadline = T0 + 1000 ms. */
  if (write(fd, hdr1, strlen(hdr1)) != (ssize_t)strlen(hdr1)) {
    fprintf(stderr, "FAIL nospin hdr1\n");
    close(fd); close(tp[0]); kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    return 1;
  }
  sleep_ms(50);
  /* Read 2: complete headers + first body chunk -> enters h1_handler/host_io_once. */
  if (write(fd, hdr2, strlen(hdr2)) != (ssize_t)strlen(hdr2) ||
      write(fd, chunk, sizeof chunk) != (ssize_t)sizeof chunk) {
    fprintf(stderr, "FAIL nospin hdr2\n");
    close(fd); close(tp[0]); kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    return 1;
  }
  /* Drip remaining 19 KiB across ~1710 ms (total ~1760 ms > idle_ms 1000 ms)
     with 90 ms gaps, leaving > 900 ms of idle headroom per chunk. */
  for (int i = 0; i < 19; i++) {
    sleep_ms(90);
    if (write(fd, chunk, sizeof chunk) != (ssize_t)sizeof chunk) {
      fprintf(stderr, "FAIL nospin chunk %d (errno=%d)\n", i, errno);
      close(fd); close(tp[0]); kill(pid, SIGTERM); waitpid(pid, NULL, 0);
      return 1;
    }
  }
  if (read_has(fd, buf, sizeof buf, "ok\n") != 0 || !strstr(buf, " 200 ")) {
    fprintf(stderr, "FAIL nospin resp: %s\n", buf);
    close(fd); close(tp[0]); kill(pid, SIGTERM); waitpid(pid, NULL, 0);
    return 1;
  }
  close(fd);
  kill(pid, SIGTERM);
  if (read(tp[0], &ticks, sizeof ticks) != (ssize_t)sizeof ticks) {
    fprintf(stderr, "FAIL nospin read ticks\n");
    close(tp[0]);
    waitpid(pid, NULL, 0);
    return 1;
  }
  close(tp[0]);
  waitpid(pid, NULL, 0);
  if (ticks > 10) {
    fprintf(stderr, "FAIL nospin timer_ticks=%lu (expected <= 10; hdr_deadline busy-spin)\n",
            ticks);
    return 1;
  }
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
  if (host_test_skipped_hdr_deadline() != 0) {
    fprintf(stderr, "FAIL skipped hdr_deadline not ignored/cleared\n");
    return 1;
  }
  if (host_test_h1_buf_pool() != 0) {
    fprintf(stderr, "FAIL h1 buffer free list check failed\n");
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
  if (test_streamed_body_no_spin() != 0) return 1;
  printf("OK\n");
  return 0;
}
