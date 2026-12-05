/* Deferred responses through muro_http_serve with handlers the
   example servers do not have. Linked twice: the book step
   (c/test_delay_host) and the reference step (c/test_delay_host_ref).
   Each run is forced onto poll and onto the native wait.

   /d/MS        200 "ok" after MS.
   /big/MS      a committed (owe_status) body too large to frame: the
                step closes with its 500, and that 500 still waits MS.
   /bad/MS      503 after MS, then close.
   /over        delay_ms above MURO_HTTP_DELAY_MAX_MS: handler failure,
                nothing sent, connection closed at once.
   /over-owe    the same with owe_status: the 500 goes out at once.
   A FIN while /d/3000 is held closes without a response. */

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

static int failures;
static const char *active_wait = "default";
static uint8_t big[200000];

static void fail(const char *name, const char *what) {
  fprintf(stderr, "FAIL %s %s: %s\n", active_wait, name, what);
  failures += 1;
}

static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int path_is(const MuroHttpRequest *req, const char *lit, size_t *rest) {
  size_t n = strlen(lit);
  if (req->path.n < n || memcmp(req->path.p, lit, n) != 0) return 0;
  *rest = n;
  return 1;
}

static uint32_t num(const MuroHttpRequest *req, size_t off) {
  uint32_t v = 0;
  size_t i;
  for (i = off; i < req->path.n; i++) v = v * 10u + (uint32_t)(req->path.p[i] - '0');
  return v;
}

static int on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  size_t off = 0;
  (void)user;
  resp->status = 200;
  resp->reason = "OK";
  resp->reason_len = 2;
  resp->body = (const uint8_t *)"ok";
  resp->body_len = 2;
  if (path_is(req, "/d/", &off)) {
    resp->delay_ms = num(req, off);
    return 0;
  }
  if (path_is(req, "/big/", &off)) {
    resp->delay_ms = num(req, off);
    resp->owe_status = 1;
    resp->body = big;
    resp->body_len = sizeof big;
    return 0;
  }
  if (path_is(req, "/bad/", &off)) {
    resp->delay_ms = num(req, off);
    resp->status = 503;
    resp->reason = "Service Unavailable";
    resp->reason_len = 19;
    return 0;
  }
  if (path_is(req, "/over-owe", &off)) {
    resp->delay_ms = MURO_HTTP_DELAY_MAX_MS + 1u;
    resp->owe_status = 1;
    return 0;
  }
  if (path_is(req, "/over", &off)) {
    resp->delay_ms = MURO_HTTP_DELAY_MAX_MS + 1u;
    return 0;
  }
  return 0;
}

static pid_t start(int *port) {
  int out[2];
  pid_t pid;
  char line[128];
  size_t n = 0;
  if (pipe(out) < 0) return -1;
  pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    MuroHttpConfig cfg;
    dup2(out[1], 1);
    close(out[0]);
    close(out[1]);
    muro_http_config_init(&cfg);
    cfg.port = 0;
    cfg.drain_ms = 200;
    cfg.name = "test_delay_host";
    _exit(muro_http_serve(&cfg, on_req, NULL) == 0 ? 0 : 1);
  }
  close(out[1]);
  while (n + 1 < sizeof line) {
    struct pollfd pfd;
    ssize_t r;
    pfd.fd = out[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) break;
    r = read(out[0], line + n, 1);
    if (r <= 0) break;
    if (line[n] == '\n') break;
    n += 1;
  }
  line[n] = 0;
  close(out[0]);
  if (sscanf(line, "listening %*s %d", port) != 1) {
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
  }
  return pid;
}

static int dial(int port) {
  struct sockaddr_in a;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1;
  if (fd < 0) return -1;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
    close(fd);
    return -1;
  }
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  return fd;
}

/* Until EOF, a full head, or ms. *first is the elapsed time of the
   first byte, or -1. Returns the byte count. */
static size_t slurp(int fd, char *buf, size_t cap, int ms, uint64_t t0, long *first) {
  size_t n = 0;
  *first = -1;
  for (;;) {
    struct pollfd pfd;
    ssize_t r;
    long left = (long)ms - (long)(now_ms() - t0);
    if (left <= 0) break;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, (int)left) <= 0) break;
    r = read(fd, buf + n, cap - 1 - n);
    if (r <= 0) break;
    if (*first < 0) *first = (long)(now_ms() - t0);
    n += (size_t)r;
    if (n + 1 >= cap) break;
    /* A status line and its head are enough; a kept-alive
       connection would hold the read until ms. */
    buf[n] = 0;
    if (strstr(buf, "\r\n\r\n")) break;
  }
  buf[n] = 0;
  return n;
}

static void ask(int port, const char *name, const char *path, int close_hdr, const char *want,
                long min_ms, long max_ms) {
  char rq[256];
  char buf[4096];
  long first;
  uint64_t t0;
  int fd = dial(port);
  if (fd < 0) {
    fail(name, "connect");
    return;
  }
  snprintf(rq, sizeof rq, "GET %s HTTP/1.1\r\nHost: t\r\n%s\r\n", path,
           close_hdr ? "Connection: close\r\n" : "");
  t0 = now_ms();
  if (write(fd, rq, strlen(rq)) != (ssize_t)strlen(rq)) fail(name, "write");
  slurp(fd, buf, sizeof buf, 3000, t0, &first);
  close(fd);
  if (want == NULL) {
    if (first >= 0) fail(name, "got bytes, wanted none");
    return;
  }
  if (strncmp(buf, want, strlen(want)) != 0) {
    fprintf(stderr, "  got %.60s\n", buf);
    fail(name, "status");
  }
  if (first < min_ms) fail(name, "answered early");
  if (first > max_ms) fail(name, "answered late");
}

static void cancel_fin(int port) {
  char buf[256];
  long first;
  uint64_t t0;
  int fd = dial(port);
  static const char rq[] = "GET /d/3000 HTTP/1.1\r\nHost: t\r\n\r\n";
  if (fd < 0) {
    fail("cancel", "connect");
    return;
  }
  t0 = now_ms();
  if (write(fd, rq, sizeof rq - 1) != (ssize_t)(sizeof rq - 1)) fail("cancel", "write");
  usleep(50000);
  shutdown(fd, SHUT_WR);
  slurp(fd, buf, sizeof buf, 2500, t0, &first);
  if (first >= 0) fail("cancel", "response after FIN");
  if (now_ms() - t0 > 1500) fail("cancel", "no close before the delay");
  close(fd);
}

static void run(const char *wait) {
  int port = 0;
  pid_t pid;
  int st = 0;
  active_wait = wait ? wait : "default";
  if (wait) setenv("MURO_HTTP_WAIT", wait, 1);
  else unsetenv("MURO_HTTP_WAIT");
  pid = start(&port);
  if (pid < 0) {
    fail("start", "no banner");
    return;
  }
  ask(port, "plain", "/d/120", 0, "HTTP/1.1 200", 120, 1500);
  ask(port, "close header", "/d/120", 1, "HTTP/1.1 200", 120, 1500);
  ask(port, "committed 500", "/big/150", 0, "HTTP/1.1 500", 150, 1500);
  ask(port, "error status", "/bad/120", 0, "HTTP/1.1 503", 120, 1500);
  ask(port, "over max", "/over", 0, NULL, 0, 0);
  ask(port, "over max owed", "/over-owe", 0, "HTTP/1.1 500", 0, 500);
#ifndef POLLRDHUP
  /* poll without POLLRDHUP cannot see a FIN on a close-only watch. */
  if (!wait || strcmp(wait, "poll") != 0)
#endif
    cancel_fin(port);
  ask(port, "after cancel", "/d/0", 0, "HTTP/1.1 200", 0, 500);
  kill(pid, SIGTERM);
  if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) fail("exit", "status");
}

int main(void) {
  memset(big, 'b', sizeof big);
  signal(SIGPIPE, SIG_IGN);
  run("poll");
  run(NULL);
  unsetenv("MURO_HTTP_WAIT");
  if (failures) {
    fprintf(stderr, "%d failures\n", failures);
    return 1;
  }
  printf("OK\n");
  return 0;
}
