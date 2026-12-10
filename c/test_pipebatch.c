/* Pipelined HTTP/1.1 responses are written together. These checks
   drive c/muro-hello, the reference-step hello, c/muro-stream, and
   c/muro-httpd. A burst is compared with the same requests sent one
   at a time. Date values are the server clock, so they are scrubbed
   before the compare. MURO_TEST_WRITE_LOG is the write count. */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static const char *g_limit;
static const char *g_fail;
static const char *g_log;
static const char *g_db;
static const char *g_jwt;
static const char *g_admit;
static const char *g_max;

static void fail(const char *name, const char *what) {
  fprintf(stderr, "FAIL %s: %s\n", name, what);
  failures += 1;
}

static int parse_port(const char *line) {
  const char *p = "listening 127.0.0.1 ";
  size_t n = strlen(p);
  int port = -1;
  if (strncmp(line, p, n) != 0) return -1;
  if (sscanf(line + n, "%d", &port) != 1) return -1;
  if (port <= 0 || port > 65535) return -1;
  return port;
}

static pid_t start_bin(const char *bin, int *port) {
  int sp[2];
  pid_t pid;
  char buf[128];
  size_t n = 0;
  if (pipe(sp) < 0) return -1;
  pid = fork();
  if (pid < 0) {
    close(sp[0]);
    close(sp[1]);
    return -1;
  }
  if (pid == 0) {
    char *av[24];
    int argc = 0;
    alarm(0);
    if (dup2(sp[1], STDOUT_FILENO) < 0) _exit(127);
    close(sp[0]);
    close(sp[1]);
    unsetenv("MURO_HTTP_BIND");
    unsetenv("MURO_HTTP_PORT");
    unsetenv("MURO_HTTP_IDLE_MS");
    unsetenv("MURO_HTTP_MAX_CONNECTIONS");
    unsetenv("MURO_HTTP_MAX_BODY");
    unsetenv("MURO_HTTP_DRAIN_MS");
    unsetenv("MURO_HTTP_WORKERS");
    unsetenv("MURO_HTTP_WAIT");
    unsetenv("MURO_HTTP_DB");
    unsetenv("MURO_HTTP_JWT_KEY");
    unsetenv("MURO_TEST_WRITE_LIMIT");
    unsetenv("MURO_TEST_WRITE_FAIL_AFTER");
    unsetenv("MURO_TEST_WRITE_LOG");
    unsetenv("MURO_TEST_100_STALL");
    unsetenv("MURO_TEST_100_READY");
    unsetenv("MURO_TEST_IN_CAP");
    unsetenv("MURO_TEST_FAIL_DB_ADMIT");
    if (g_limit && g_limit[0]) setenv("MURO_TEST_WRITE_LIMIT", g_limit, 1);
    if (g_fail && g_fail[0]) setenv("MURO_TEST_WRITE_FAIL_AFTER", g_fail, 1);
    if (g_log && g_log[0]) setenv("MURO_TEST_WRITE_LOG", g_log, 1);
    if (g_admit && g_admit[0]) setenv("MURO_TEST_FAIL_DB_ADMIT", g_admit, 1);
    av[argc++] = (char *)bin;
    av[argc++] = "--bind";
    av[argc++] = "127.0.0.1";
    av[argc++] = "--port";
    av[argc++] = "0";
    av[argc++] = "--idle-ms";
    av[argc++] = "5000";
    av[argc++] = "--drain-ms";
    av[argc++] = "300";
    if (g_max && g_max[0]) {
      av[argc++] = "--max-connections";
      av[argc++] = (char *)g_max;
    }
    if (g_db && g_db[0]) {
      av[argc++] = "--db";
      av[argc++] = (char *)g_db;
    }
    if (g_jwt && g_jwt[0]) {
      av[argc++] = "--jwt-key";
      av[argc++] = (char *)g_jwt;
    }
    av[argc] = NULL;
    execv(bin, av);
    perror("exec");
    _exit(127);
  }
  close(sp[1]);
  while (n + 1 < sizeof buf) {
    struct pollfd pfd;
    ssize_t r;
    pfd.fd = sp[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) break;
    r = read(sp[0], buf + n, 1);
    if (r <= 0) break;
    if (buf[n] == '\n') {
      buf[n] = 0;
      break;
    }
    n += (size_t)r;
  }
  close(sp[0]);
  buf[n < sizeof buf ? n : sizeof buf - 1] = 0;
  *port = parse_port(buf);
  if (*port < 0) {
    fprintf(stderr, "FAIL start %s: banner '%s'\n", bin, buf);
    failures += 1;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
  }
  return pid;
}

static void stop_server(const char *name, pid_t pid) {
  int status = 0;
  int i;
  if (pid <= 0) return;
  kill(pid, SIGTERM);
  for (i = 0; i < 50; i++) {
    pid_t got = waitpid(pid, &status, WNOHANG);
    if (got == pid) {
      if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) fail(name, "server status");
      return;
    }
    if (got < 0) return;
    usleep(50000);
  }
  kill(pid, SIGKILL);
  waitpid(pid, NULL, 0);
  fail(name, "server did not stop");
}

static int dial(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  struct timeval tv;
  if (fd < 0) return -1;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
    close(fd);
    return -1;
  }
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(fd);
    return -1;
  }
  tv.tv_sec = 3;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  return fd;
}

static int send_all(int fd, const uint8_t *p, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t w = send(fd, p + off, n - off, MSG_NOSIGNAL);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

static void scrub_dates(uint8_t *p, size_t n) {
  size_t i;
  for (i = 0; i + 35 <= n; i++) {
    if (memcmp(p + i, "Date: ", 6) == 0) {
      memset(p + i + 6, 'X', 29);
      i += 34;
    }
  }
}

/* How many complete responses `buf` holds. head_at[i] is 1 when
   response i is a HEAD and its Content-Length is not on the wire.
   *used is the byte length of those complete responses. */
static int framed(const uint8_t *buf, size_t n, const int *head_at, int heads, int *complete,
                  size_t *used) {
  size_t off = 0;
  int k = 0;
  *complete = 0;
  *used = 0;
  while (off < n) {
    size_t i;
    size_t hdr;
    int cl = -1;
    int is_head = (head_at && k < heads && head_at[k]) ? 1 : 0;
    for (i = off; i + 3 < n; i++) {
      if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') break;
    }
    if (i + 3 >= n) break;
    hdr = i + 4;
    if (!is_head) {
      size_t j;
      cl = -1;
      for (j = off; j + 18 < hdr; j++) {
        if ((buf[j] == 'C' || buf[j] == 'c') && j + 16 < hdr &&
            (memcmp(buf + j, "Content-Length: ", 16) == 0 ||
             memcmp(buf + j, "content-length: ", 16) == 0)) {
          cl = 0;
          j += 16;
          while (j < hdr && buf[j] >= '0' && buf[j] <= '9') {
            cl = cl * 10 + (buf[j] - '0');
            j += 1;
          }
          break;
        }
      }
      if (cl < 0) return -1;
      if (hdr + (size_t)cl > n) break;
      off = hdr + (size_t)cl;
    } else {
      off = hdr;
    }
    k += 1;
    *complete = k;
    *used = off;
  }
  return 0;
}

static int recv_frames(int fd, uint8_t *buf, size_t cap, const int *head_at, int want, size_t *got) {
  size_t n = 0;
  for (;;) {
    int complete = 0;
    size_t used = 0;
    ssize_t r;
    if (framed(buf, n, head_at, want, &complete, &used) < 0) return -1;
    if (complete >= want) {
      *got = used;
      return 0;
    }
    if (n >= cap) return -1;
    r = recv(fd, buf + n, cap - n, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -1;
    if (r <= 0) {
      *got = n;
      return complete >= want ? 0 : -1;
    }
    n += (size_t)r;
  }
}

static int read_log_once(int *nwrite, size_t *sum) {
  FILE *f;
  char line[64];
  *nwrite = 0;
  *sum = 0;
  if (!g_log) return -1;
  f = fopen(g_log, "r");
  if (!f) return -1;
  while (fgets(line, sizeof line, f)) {
    char *end = NULL;
    unsigned long v = strtoul(line, &end, 10);
    if (end == line) continue;
    *nwrite += 1;
    *sum += (size_t)v;
  }
  fclose(f);
  return 0;
}

/* The server appends a log line after its write returns, so a
   client that has read the whole reply can look before the last
   line is there (slow under sanitizers). Read until the log exists
   and has stopped growing for two reads 20 ms apart. */
static int read_log(int *nwrite, size_t *sum) {
  int prev_n = -1;
  size_t prev_sum = 0;
  int i;
  for (i = 0; i < 100; i++) {
    int rc = read_log_once(nwrite, sum);
    if (rc == 0 && *nwrite > 0 && *nwrite == prev_n && *sum == prev_sum) return 0;
    prev_n = rc == 0 ? *nwrite : -1;
    prev_sum = rc == 0 ? *sum : 0;
    usleep(20000);
  }
  return read_log_once(nwrite, sum);
}

static void log_reset(char *path, size_t cap) {
  static int seq;
  snprintf(path, cap, "/tmp/muro-pb-%d-%d", (int)getpid(), seq++);
  unlink(path);
  g_log = path;
}

/* One connection, `count` copies of `one` (or `blob` if set). */
static int exchange(int port, const uint8_t *blob, size_t blob_n, const int *head_at, int count,
                    uint8_t *buf, size_t cap, size_t *got) {
  int fd = dial(port);
  if (fd < 0) return -1;
  if (send_all(fd, blob, blob_n) < 0) {
    close(fd);
    return -1;
  }
  if (recv_frames(fd, buf, cap, head_at, count, got) < 0) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

/* The same requests, one at a time, each on its own connection.
   `parts` is count request messages. */
static int exchange_solo(int port, const uint8_t *const *parts, const size_t *part_n, const int *head_at,
                         int count, uint8_t *buf, size_t cap, size_t *got) {
  size_t off = 0;
  int i;
  for (i = 0; i < count; i++) {
    size_t one = 0;
    int head = head_at ? head_at[i] : 0;
    const int one_head = head;
    if (off >= cap) return -1;
    if (exchange(port, parts[i], part_n[i], head ? &one_head : NULL, 1, buf + off, cap - off, &one) < 0)
      return -1;
    off += one;
  }
  *got = off;
  return 0;
}

static int same_bytes(const char *name, uint8_t *a, size_t an, uint8_t *b, size_t bn) {
  scrub_dates(a, an);
  scrub_dates(b, bn);
  if (an != bn || memcmp(a, b, an) != 0) {
    fprintf(stderr, "FAIL %s: pipeline %zu solo %zu\n", name, an, bn);
    failures += 1;
    return -1;
  }
  return 0;
}

static const char *GET1 = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";

static void check_burst(const char *bin, const char *name, int count, int want_fewer) {
  char lpath[80];
  char label[96];
  pid_t pid;
  int port = -1;
  int nwrite = 0;
  size_t sum = 0;
  size_t pn = 0;
  size_t sn = 0;
  uint8_t *pipe_buf;
  uint8_t *solo_buf;
  uint8_t *blob;
  const uint8_t *parts[1];
  size_t part_n[1];
  size_t one_n;
  int i;
  snprintf(label, sizeof label, "%s burst %d", name, count);
  pipe_buf = malloc(1 << 20);
  solo_buf = malloc(1 << 20);
  blob = malloc((size_t)count * 64);
  if (!pipe_buf || !solo_buf || !blob) {
    fail(label, "malloc");
    free(pipe_buf);
    free(solo_buf);
    free(blob);
    return;
  }
  one_n = strlen(GET1);
  for (i = 0; i < count; i++) memcpy(blob + (size_t)i * one_n, GET1, one_n);
  log_reset(lpath, sizeof lpath);
  g_limit = NULL;
  g_fail = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) {
    free(pipe_buf);
    free(solo_buf);
    free(blob);
    return;
  }
  if (exchange(port, blob, (size_t)count * one_n, NULL, count, pipe_buf, 1 << 20, &pn) < 0)
    fail(label, "pipeline");
  else if (read_log(&nwrite, &sum) < 0) fail(label, "write log");
  else if (sum != pn) {
    fprintf(stderr, "FAIL %s: write sum %zu wire %zu writes %d\n", label, sum, pn, nwrite);
    failures += 1;
  } else if (count == 1 && nwrite != 1) {
    fprintf(stderr, "FAIL %s: single request took %d writes\n", label, nwrite);
    failures += 1;
  } else if (want_fewer && !(nwrite > 0 && nwrite < count)) {
    fprintf(stderr, "FAIL %s: writes %d for %d responses\n", label, nwrite, count);
    failures += 1;
  }
  parts[0] = (const uint8_t *)GET1;
  part_n[0] = one_n;
  /* Solo responses, `count` connections, concatenated in order. */
  {
    size_t off = 0;
    for (i = 0; i < count; i++) {
      size_t one = 0;
      if (exchange(port, parts[0], part_n[0], NULL, 1, solo_buf + off, (1 << 20) - off, &one) < 0) {
        fail(label, "solo");
        off = 0;
        break;
      }
      off += one;
    }
    sn = off;
  }
  if (pn && sn) same_bytes(label, pipe_buf, pn, solo_buf, sn);
  stop_server(label, pid);
  unlink(lpath);
  g_log = NULL;
  free(pipe_buf);
  free(solo_buf);
  free(blob);
}

static void check_mixed_hello(const char *bin, const char *name) {
  char lpath[80];
  char label[96];
  const char *reqs[4];
  int heads[4];
  uint8_t blob[1024];
  size_t blob_n = 0;
  uint8_t *pipe_buf = malloc(1 << 16);
  uint8_t *solo_buf = malloc(1 << 16);
  const uint8_t *parts[4];
  size_t part_n[4];
  size_t pn = 0;
  size_t sn = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int i;
  snprintf(label, sizeof label, "%s mixed", name);
  reqs[0] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  reqs[1] = "POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nping";
  reqs[2] = "GET /nope HTTP/1.1\r\nHost: h\r\n\r\n";
  reqs[3] = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
  for (i = 0; i < 4; i++) {
    size_t n = strlen(reqs[i]);
    memcpy(blob + blob_n, reqs[i], n);
    parts[i] = blob + blob_n;
    part_n[i] = n;
    blob_n += n;
    heads[i] = 0;
  }
  /* A fifth request must not be answered: close is last above.
     This case puts close in the middle instead, checked below. */
  if (!pipe_buf || !solo_buf) {
    fail(label, "malloc");
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  log_reset(lpath, sizeof lpath);
  g_limit = NULL;
  g_fail = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) {
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  if (exchange(port, blob, blob_n, heads, 4, pipe_buf, 1 << 16, &pn) < 0) fail(label, "pipeline");
  if (read_log(&nwrite, &sum) == 0 && !(nwrite > 0 && nwrite < 4 && sum == pn)) {
    fprintf(stderr, "FAIL %s: writes %d sum %zu wire %zu\n", label, nwrite, sum, pn);
    failures += 1;
  }
  if (exchange_solo(port, parts, part_n, heads, 4, solo_buf, 1 << 16, &sn) < 0) fail(label, "solo");
  if (pn && sn) same_bytes(label, pipe_buf, pn, solo_buf, sn);
  stop_server(label, pid);
  unlink(lpath);
  g_log = NULL;
  free(pipe_buf);
  free(solo_buf);
}

static void check_close_middle(const char *bin, const char *name) {
  char label[96];
  const char *a = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *b = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
  const char *c = "GET /after HTTP/1.1\r\nHost: h\r\n\r\n";
  uint8_t blob[512];
  size_t blob_n;
  uint8_t *got = malloc(8192);
  uint8_t *solo = malloc(8192);
  const uint8_t *parts[2];
  size_t part_n[2];
  size_t pn = 0;
  size_t sn = 0;
  int port = -1;
  pid_t pid;
  int fd;
  snprintf(label, sizeof label, "%s close-middle", name);
  blob_n = 0;
  memcpy(blob + blob_n, a, strlen(a));
  parts[0] = blob + blob_n;
  part_n[0] = strlen(a);
  blob_n += strlen(a);
  memcpy(blob + blob_n, b, strlen(b));
  parts[1] = blob + blob_n;
  part_n[1] = strlen(b);
  blob_n += strlen(b);
  memcpy(blob + blob_n, c, strlen(c));
  blob_n += strlen(c);
  g_limit = NULL;
  g_fail = NULL;
  g_log = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) {
    free(got);
    free(solo);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob, blob_n) < 0) fail(label, "send");
  else if (recv_frames(fd, got, 8192, NULL, 2, &pn) < 0) fail(label, "read");
  else {
    uint8_t extra[64];
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 200) > 0) {
      ssize_t r = recv(fd, extra, sizeof extra, 0);
      if (r > 0) fail(label, "answered past close");
    }
  }
  if (fd >= 0) close(fd);
  if (exchange_solo(port, parts, part_n, NULL, 2, solo, 8192, &sn) < 0) fail(label, "solo");
  if (pn && sn) same_bytes(label, got, pn, solo, sn);
  stop_server(label, pid);
  free(got);
  free(solo);
}

static void check_malformed(const char *bin, const char *name) {
  char label[96];
  const char *a = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *bad = "NOTA REQUEST\r\n\r\n";
  const char *c = "GET /after HTTP/1.1\r\nHost: h\r\n\r\n";
  uint8_t blob[512];
  size_t blob_n = 0;
  uint8_t *got = malloc(8192);
  uint8_t *solo = malloc(8192);
  const uint8_t *parts[2];
  size_t part_n[2];
  size_t pn = 0;
  size_t sn = 0;
  int port = -1;
  pid_t pid;
  int fd;
  uint8_t extra[32];
  snprintf(label, sizeof label, "%s malformed", name);
  memcpy(blob + blob_n, a, strlen(a));
  parts[0] = (const uint8_t *)a;
  part_n[0] = strlen(a);
  blob_n += strlen(a);
  memcpy(blob + blob_n, bad, strlen(bad));
  parts[1] = (const uint8_t *)bad;
  part_n[1] = strlen(bad);
  blob_n += strlen(bad);
  memcpy(blob + blob_n, c, strlen(c));
  blob_n += strlen(c);
  g_limit = NULL;
  g_fail = NULL;
  g_log = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) {
    free(got);
    free(solo);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob, blob_n) < 0 || recv_frames(fd, got, 8192, NULL, 2, &pn) < 0)
    fail(label, "pipeline");
  else {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 200) > 0) {
      ssize_t r = recv(fd, extra, sizeof extra, 0);
      if (r > 0) fail(label, "answered past error");
    }
  }
  if (fd >= 0) close(fd);
  if (exchange_solo(port, parts, part_n, NULL, 2, solo, 8192, &sn) < 0) fail(label, "solo");
  if (pn && sn) same_bytes(label, got, pn, solo, sn);
  stop_server(label, pid);
  free(got);
  free(solo);
}

static void check_partial(const char *bin, const char *name) {
  char lpath[80];
  char label[96];
  enum { N = 8 };
  uint8_t *blob = malloc(N * 64);
  uint8_t *pipe_buf = malloc(1 << 16);
  uint8_t *solo_buf = malloc(1 << 16);
  size_t one = strlen(GET1);
  size_t pn = 0;
  size_t sn = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int i;
  snprintf(label, sizeof label, "%s partial", name);
  if (!blob || !pipe_buf || !solo_buf) {
    fail(label, "malloc");
    free(blob);
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  for (i = 0; i < N; i++) memcpy(blob + (size_t)i * one, GET1, one);
  log_reset(lpath, sizeof lpath);
  g_limit = "7";
  g_fail = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  g_limit = NULL;
  if (pid < 0) {
    free(blob);
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  if (exchange(port, blob, N * one, NULL, N, pipe_buf, 1 << 16, &pn) < 0) fail(label, "pipeline");
  if (read_log(&nwrite, &sum) < 0 || sum != pn || nwrite < N) {
    fprintf(stderr, "FAIL %s: writes %d sum %zu wire %zu\n", label, nwrite, sum, pn);
    failures += 1;
  }
  stop_server(label, pid);
  unlink(lpath);
  g_log = NULL;
  /* Solo, unlimited, for the byte compare. */
  pid = start_bin(bin, &port);
  if (pid > 0) {
    size_t off = 0;
    for (i = 0; i < N; i++) {
      size_t got = 0;
      if (exchange(port, (const uint8_t *)GET1, one, NULL, 1, solo_buf + off, (1 << 16) - off, &got) < 0) {
        fail(label, "solo");
        off = 0;
        break;
      }
      off += got;
    }
    sn = off;
    stop_server(label, pid);
  }
  if (pn && sn) same_bytes(label, pipe_buf, pn, solo_buf, sn);
  free(blob);
  free(pipe_buf);
  free(solo_buf);
}

static void check_eagain(const char *bin, const char *name) {
  char lpath[80];
  char label[96];
  enum { N = 64 };
  uint8_t *blob;
  uint8_t *pipe_buf;
  uint8_t *solo_buf;
  size_t one = strlen(GET1);
  size_t pn = 0;
  size_t sn = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int fd;
  int rcv = 1024;
  int i;
  snprintf(label, sizeof label, "%s eagain", name);
  blob = malloc(N * one);
  pipe_buf = malloc(1 << 16);
  solo_buf = malloc(1 << 16);
  if (!blob || !pipe_buf || !solo_buf) {
    fail(label, "malloc");
    free(blob);
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  for (i = 0; i < N; i++) memcpy(blob + (size_t)i * one, GET1, one);
  log_reset(lpath, sizeof lpath);
  g_limit = NULL;
  g_fail = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) {
    free(blob);
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) fail(label, "socket");
  else {
    struct sockaddr_in addr;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0 || send_all(fd, blob, N * one) < 0)
      fail(label, "send");
    else {
      struct timeval tv;
      /* Leave the window full long enough for the server to park. */
      usleep(200000);
      tv.tv_sec = 3;
      tv.tv_usec = 0;
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      if (recv_frames(fd, pipe_buf, 1 << 16, NULL, N, &pn) < 0) fail(label, "drain");
    }
    close(fd);
  }
  if (read_log(&nwrite, &sum) < 0 || (pn && sum != pn)) {
    fprintf(stderr, "FAIL %s: writes %d sum %zu wire %zu\n", label, nwrite, sum, pn);
    failures += 1;
  } else if (pn && nwrite < 2) {
    fprintf(stderr, "FAIL %s: send buffer never filled (%d writes)\n", label, nwrite);
    failures += 1;
  }
  g_log = NULL;
  unlink(lpath);
  {
    size_t off = 0;
    for (i = 0; i < N; i++) {
      size_t got = 0;
      if (exchange(port, (const uint8_t *)GET1, one, NULL, 1, solo_buf + off, (1 << 16) - off, &got) < 0) {
        fail(label, "solo");
        off = 0;
        break;
      }
      off += got;
    }
    sn = off;
  }
  if (pn && sn) same_bytes(label, pipe_buf, pn, solo_buf, sn);
  stop_server(label, pid);
  free(blob);
  free(pipe_buf);
  free(solo_buf);
}

static const char CLOSE_GET[] = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

static void check_peer_close(const char *bin, const char *name) {
  char label[96];
  enum { N = 16 };
  uint8_t *blob = malloc(N * 64);
  size_t one = strlen(GET1);
  int port = -1;
  pid_t pid;
  int fd;
  int i;
  uint8_t resp[512];
  size_t got = 0;
  snprintf(label, sizeof label, "%s peer-close", name);
  if (!blob) {
    fail(label, "malloc");
    return;
  }
  for (i = 0; i < N; i++) memcpy(blob + (size_t)i * one, GET1, one);
  g_limit = "8";
  g_fail = NULL;
  g_log = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = "1";
  pid = start_bin(bin, &port);
  g_limit = NULL;
  g_max = NULL;
  if (pid < 0) {
    free(blob);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob, N * one) < 0) fail(label, "send");
  else {
    usleep(100000);
    close(fd);
    fd = -1;
  }
  if (fd >= 0) close(fd);
  /* The only slot has to be free before this connects. */
  fd = dial(port);
  if (fd < 0 || send_all(fd, (const uint8_t *)CLOSE_GET, strlen(CLOSE_GET)) < 0 ||
      recv_frames(fd, resp, sizeof resp, NULL, 1, &got) < 0 || got < 8 || memcmp(resp, "HTTP/1.1", 8) != 0)
    fail(label, "slot stuck");
  if (fd >= 0) close(fd);
  stop_server(label, pid);
  free(blob);
}

static void check_fail_after(const char *bin, const char *name) {
  char lpath[80];
  char label[96];
  enum { N = 4 };
  uint8_t *blob = malloc(N * 64);
  uint8_t buf[1024];
  size_t one = strlen(GET1);
  size_t got = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int fd = -1;
  int i;
  uint8_t again[512];
  size_t agot = 0;
  snprintf(label, sizeof label, "%s fail-after", name);
  if (!blob) {
    fail(label, "malloc");
    return;
  }
  for (i = 0; i < N; i++) memcpy(blob + (size_t)i * one, GET1, one);
  log_reset(lpath, sizeof lpath);
  g_limit = "8";
  g_fail = "2";
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = "1";
  pid = start_bin(bin, &port);
  g_limit = NULL;
  g_fail = NULL;
  g_max = NULL;
  if (pid < 0) {
    free(blob);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob, N * one) < 0) fail(label, "send");
  else {
    struct pollfd pfd;
    size_t off = 0;
    pfd.fd = fd;
    pfd.events = POLLIN;
    while (off < sizeof buf && poll(&pfd, 1, 500) > 0) {
      ssize_t r = recv(fd, buf + off, sizeof buf - off, 0);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) break;
      off += (size_t)r;
    }
    got = off;
  }
  if (fd >= 0) close(fd);
  if (read_log(&nwrite, &sum) < 0 || nwrite < 1 || sum == 0 || (got && sum < got)) {
    fprintf(stderr, "FAIL %s: writes %d sum %zu got %zu\n", label, nwrite, sum, got);
    failures += 1;
  }
  /* The failure is cleared when that slot closes. A new request works. */
  fd = dial(port);
  if (fd < 0 || send_all(fd, (const uint8_t *)CLOSE_GET, strlen(CLOSE_GET)) < 0 ||
      recv_frames(fd, again, sizeof again, NULL, 1, &agot) < 0 || agot < 12)
    fail(label, "next connection");
  if (fd >= 0) close(fd);
  stop_server(label, pid);
  unlink(lpath);
  g_log = NULL;
  free(blob);
}

/* GET, HEAD, then Connection: close. A 4xx is not in this burst:
   the book closes on it, so a later request would not be answered. */
static void check_stream_head(void) {
  char lpath[80];
  const char *reqs[3];
  int heads[3];
  uint8_t blob[512];
  size_t blob_n = 0;
  uint8_t *pipe_buf = malloc(1 << 16);
  uint8_t *solo_buf = malloc(1 << 16);
  const uint8_t *parts[3];
  size_t part_n[3];
  size_t pn = 0;
  size_t sn = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int i;
  reqs[0] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  reqs[1] = "HEAD / HTTP/1.1\r\nHost: h\r\n\r\n";
  reqs[2] = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
  heads[0] = 0;
  heads[1] = 1;
  heads[2] = 0;
  for (i = 0; i < 3; i++) {
    size_t n = strlen(reqs[i]);
    memcpy(blob + blob_n, reqs[i], n);
    parts[i] = blob + blob_n;
    part_n[i] = n;
    blob_n += n;
  }
  if (!pipe_buf || !solo_buf) {
    fail("stream head", "malloc");
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  log_reset(lpath, sizeof lpath);
  g_limit = NULL;
  g_fail = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin("c/muro-stream", &port);
  if (pid < 0) {
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  if (exchange(port, blob, blob_n, heads, 3, pipe_buf, 1 << 16, &pn) < 0) fail("stream head", "pipeline");
  if (read_log(&nwrite, &sum) == 0 && !(nwrite > 0 && nwrite < 3 && sum == pn)) {
    fprintf(stderr, "FAIL stream head: writes %d sum %zu wire %zu\n", nwrite, sum, pn);
    failures += 1;
  }
  if (exchange_solo(port, parts, part_n, heads, 3, solo_buf, 1 << 16, &sn) < 0) fail("stream head", "solo");
  if (pn && sn) same_bytes("stream head", pipe_buf, pn, solo_buf, sn);
  stop_server("stream head", pid);
  unlink(lpath);
  g_log = NULL;
  free(pipe_buf);
  free(solo_buf);
}

/* 404 closes. The response before it is delivered, then the 404,
   and the request after it is not answered. */
static void check_stream_404(void) {
  char lpath[80];
  const char *a = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *b = "GET /missing HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *c = "GET /after HTTP/1.1\r\nHost: h\r\n\r\n";
  uint8_t blob[512];
  size_t blob_n = 0;
  uint8_t *got = malloc(8192);
  uint8_t *solo = malloc(8192);
  const uint8_t *parts[2];
  size_t part_n[2];
  size_t pn = 0;
  size_t sn = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int fd;
  parts[0] = (const uint8_t *)a;
  part_n[0] = strlen(a);
  parts[1] = (const uint8_t *)b;
  part_n[1] = strlen(b);
  memcpy(blob, a, part_n[0]);
  blob_n = part_n[0];
  memcpy(blob + blob_n, b, part_n[1]);
  blob_n += part_n[1];
  memcpy(blob + blob_n, c, strlen(c));
  blob_n += strlen(c);
  if (!got || !solo) {
    fail("stream 404", "malloc");
    free(got);
    free(solo);
    return;
  }
  log_reset(lpath, sizeof lpath);
  g_limit = NULL;
  g_fail = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin("c/muro-stream", &port);
  if (pid < 0) {
    free(got);
    free(solo);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob, blob_n) < 0 || recv_frames(fd, got, 8192, NULL, 2, &pn) < 0)
    fail("stream 404", "pipeline");
  else if (!memmem(got, pn, "ok\n", 3) || !memmem(got, pn, "missing\n", 8))
    fail("stream 404", "bodies");
  else {
    uint8_t extra[32];
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 200) > 0 && recv(fd, extra, sizeof extra, 0) > 0) fail("stream 404", "third");
  }
  if (fd >= 0) close(fd);
  if (read_log(&nwrite, &sum) == 0 && !(nwrite > 0 && nwrite < 2 && sum == pn)) {
    fprintf(stderr, "FAIL stream 404: writes %d sum %zu wire %zu\n", nwrite, sum, pn);
    failures += 1;
  }
  if (exchange_solo(port, parts, part_n, NULL, 2, solo, 8192, &sn) < 0) fail("stream 404", "solo");
  if (pn && sn) same_bytes("stream 404", got, pn, solo, sn);
  stop_server("stream 404", pid);
  unlink(lpath);
  g_log = NULL;
  free(got);
  free(solo);
}

static const char TOK[] =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZGEifQ.3KE6Im9uhSMiXa5L1JtMwmzrpKhdX6M3BvI4x3brFts";

static void check_httpd_404(void) {
  char lpath[80];
  const char *a = "GET /health HTTP/1.1\r\nHost: t\r\n\r\n";
  const char *b = "GET /missing HTTP/1.1\r\nHost: t\r\n\r\n";
  const char *c = "GET /health HTTP/1.1\r\nHost: t\r\n\r\n";
  uint8_t blob[512];
  size_t blob_n = 0;
  uint8_t *got = malloc(8192);
  uint8_t *solo = malloc(8192);
  const uint8_t *parts[2];
  size_t part_n[2];
  size_t pn = 0;
  size_t sn = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int fd;
  memcpy(blob, a, strlen(a));
  blob_n = strlen(a);
  parts[0] = (const uint8_t *)a;
  part_n[0] = strlen(a);
  memcpy(blob + blob_n, b, strlen(b));
  parts[1] = (const uint8_t *)b;
  part_n[1] = strlen(b);
  blob_n += strlen(b);
  memcpy(blob + blob_n, c, strlen(c));
  blob_n += strlen(c);
  if (!got || !solo) {
    fail("httpd 404", "malloc");
    free(got);
    free(solo);
    return;
  }
  log_reset(lpath, sizeof lpath);
  g_limit = NULL;
  g_fail = NULL;
  g_db = ":memory:";
  g_jwt = "muro-http-test-key";
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin("c/muro-httpd", &port);
  g_db = NULL;
  g_jwt = NULL;
  if (pid < 0) {
    free(got);
    free(solo);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob, blob_n) < 0 || recv_frames(fd, got, 8192, NULL, 2, &pn) < 0)
    fail("httpd 404", "pipeline");
  else if (!memmem(got, pn, "ok", 2) || !memmem(got, pn, "not-found", 9)) fail("httpd 404", "bodies");
  else {
    uint8_t extra[32];
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 200) > 0 && recv(fd, extra, sizeof extra, 0) > 0) fail("httpd 404", "third");
  }
  if (fd >= 0) close(fd);
  if (read_log(&nwrite, &sum) == 0 && !(nwrite > 0 && nwrite < 2 && sum == pn)) {
    fprintf(stderr, "FAIL httpd 404: writes %d sum %zu wire %zu\n", nwrite, sum, pn);
    failures += 1;
  }
  if (exchange_solo(port, parts, part_n, NULL, 2, solo, 8192, &sn) < 0) fail("httpd 404", "solo");
  if (pn && sn) same_bytes("httpd 404", got, pn, solo, sn);
  stop_server("httpd 404", pid);
  unlink(lpath);
  g_log = NULL;
  free(got);
  free(solo);
}

static void check_httpd_500(void) {
  char lpath[80];
  char req[1024];
  uint8_t *got = malloc(8192);
  size_t pn = 0;
  int nwrite = 0;
  size_t sum = 0;
  int port = -1;
  pid_t pid;
  int fd;
  int n;
  n = snprintf(req, sizeof req,
               "GET /health HTTP/1.1\r\nHost: t\r\n\r\n"
               "POST /posts HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer %s\r\n"
               "Content-Length: 13\r\n\r\n{\"text\":\"hi\"}"
               "GET /health HTTP/1.1\r\nHost: t\r\n\r\n",
               TOK);
  if (n < 0 || !got) {
    fail("httpd 500", "setup");
    free(got);
    return;
  }
  log_reset(lpath, sizeof lpath);
  g_limit = NULL;
  g_fail = NULL;
  g_db = ":memory:";
  g_jwt = "muro-http-test-key";
  g_admit = "1";
  g_max = NULL;
  pid = start_bin("c/muro-httpd", &port);
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  if (pid < 0) {
    free(got);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, (const uint8_t *)req, (size_t)n) < 0 ||
      recv_frames(fd, got, 8192, NULL, 2, &pn) < 0)
    fail("httpd 500", "pipeline");
  else if (!memmem(got, pn, "\r\n\r\nok", 6) || !memmem(got, pn, "internal", 8))
    fail("httpd 500", "bodies");
  else if (!memmem(got, pn, "500", 3)) fail("httpd 500", "status");
  else {
    uint8_t extra[32];
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 200) > 0 && recv(fd, extra, sizeof extra, 0) > 0) fail("httpd 500", "third");
  }
  if (fd >= 0) close(fd);
  if (read_log(&nwrite, &sum) == 0 && !(nwrite > 0 && nwrite < 2 && sum == pn)) {
    fprintf(stderr, "FAIL httpd 500: writes %d sum %zu wire %zu\n", nwrite, sum, pn);
    failures += 1;
  }
  stop_server("httpd 500", pid);
  unlink(lpath);
  g_log = NULL;
  free(got);
}

/* The handler of c/muro-count bumps a counter and puts the value in
   the body. A burst that the socket takes in pieces must still show
   n=1, n=2, ... in order, each once: a handler that ran again for a
   response the socket had not finished would skip a number. */
static const char COUNT_BIG[] = "GET /big HTTP/1.1\r\nHost: h\r\n\r\n";
static const char COUNT_LAST[] = "GET /big HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

/* Reads to EOF. Returns bytes read, or -1 on a timeout. */
static long read_to_eof(int fd, uint8_t *buf, size_t cap) {
  size_t got = 0;
  for (;;) {
    ssize_t r;
    if (got >= cap) return -1;
    r = recv(fd, buf + got, cap - got, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) return -1;
    if (r == 0) return (long)got;
    got += (size_t)r;
  }
}

/* Checks that `buf` is exactly `want` 200 responses whose bodies
   start n=first, n=first+1, ... Returns 0 when it is. */
static int check_sequence(const uint8_t *buf, size_t n, int want, unsigned long first, char *why,
                          size_t why_cap) {
  size_t i = 0;
  int seen = 0;
  while (i + 9 <= n) {
    if (memcmp(buf + i, "HTTP/1.1 ", 9) == 0) {
      if (i + 12 > n || memcmp(buf + i + 9, "200", 3) != 0) {
        snprintf(why, why_cap, "response %d is not 200", seen);
        return -1;
      }
      seen += 1;
    }
    if (buf[i] == '\n' && i + 3 <= n && buf[i + 1] == 'n' && buf[i + 2] == '=') {
      /* The body of a response begins after its blank line. This
         is a body line only when the previous two bytes close the
         header block. */
      if (i >= 3 && buf[i - 1] == '\r' && buf[i - 2] == '\n' && buf[i - 3] == '\r') {
        char *end = NULL;
        unsigned long v = strtoul((const char *)buf + i + 3, &end, 10);
        if (end == (const char *)buf + i + 3 || v != first + (unsigned long)(seen - 1)) {
          snprintf(why, why_cap, "response %d has n=%lu, want %lu", seen, v,
                   first + (unsigned long)(seen - 1));
          return -1;
        }
      }
    }
    i += 1;
  }
  if (seen != want) {
    snprintf(why, why_cap, "%d responses, want %d", seen, want);
    return -1;
  }
  return 0;
}

static void check_count(const char *bin, const char *name, const char *mode, const char *limit,
                        int count, int every, int rcvbuf) {
  char label[112];
  char why[96];
  uint8_t *blob = malloc((size_t)count * 64);
  uint8_t *buf = malloc((size_t)1 << 23);
  size_t blob_n = 0;
  size_t one;
  long got;
  int port = -1;
  pid_t pid;
  int fd;
  int i;
  snprintf(label, sizeof label, "%s count %s", name, mode);
  if (!blob || !buf) {
    fail(label, "malloc");
    free(blob);
    free(buf);
    return;
  }
  /* A /big every `every` requests (1 is all of them), small ones
     between, then a closing /big. Mixing sizes puts span boundaries
     at different places. */
  for (i = 0; i < count - 1; i++) {
    const char *req = (i % every == every - 1) ? COUNT_BIG : GET1;
    one = strlen(req);
    memcpy(blob + blob_n, req, one);
    blob_n += one;
  }
  one = strlen(COUNT_LAST);
  memcpy(blob + blob_n, COUNT_LAST, one);
  blob_n += one;
  g_limit = limit;
  g_fail = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  g_limit = NULL;
  if (pid < 0) {
    free(blob);
    free(buf);
    return;
  }
  fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) fail(label, "socket");
  else {
    struct sockaddr_in addr;
    struct timeval tv;
    if (rcvbuf > 0) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0 || send_all(fd, blob, blob_n) < 0)
      fail(label, "send");
    else {
      /* A client that does not read for a while leaves the server
         with a full socket and a parked batch. */
      if (rcvbuf > 0) usleep(300000);
      got = read_to_eof(fd, buf, (size_t)1 << 23);
      if (got < 0) fail(label, "read");
      else if (check_sequence(buf, (size_t)got, count, 1, why, sizeof why) < 0) fail(label, why);
    }
    close(fd);
  }
  /* The counter is the handler's run count. One more request is
     n=count+1 only if no request ran its handler twice. */
  {
    uint8_t one_buf[512];
    size_t gn = 0;
    int cfd = dial(port);
    if (cfd < 0) fail(label, "dial after");
    else {
      static const char CLOSE1[] = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
      if (send_all(cfd, (const uint8_t *)CLOSE1, sizeof CLOSE1 - 1) < 0) fail(label, "send after");
      else {
        got = read_to_eof(cfd, one_buf, sizeof one_buf);
        gn = got < 0 ? 0 : (size_t)got;
        if (check_sequence(one_buf, gn, 1, (unsigned long)count + 1, why, sizeof why) < 0)
          fail(label, why);
      }
      close(cfd);
    }
  }
  stop_server(label, pid);
  free(blob);
  free(buf);
}

static void check_count_bin(const char *bin, const char *name) {
  check_count(bin, name, "limit 7", "7", 40, 3, 0);
  check_count(bin, name, "limit 1", "1", 12, 2, 0);
  check_count(bin, name, "limit 1999", "1999", 60, 3, 0);
  /* About 4.5 MB of responses to a client that does not read: the
     server's socket buffer fills and a batch is parked. */
  check_count(bin, name, "stalled reader", NULL, 1500, 1, 1024);
}

/* Keep-alive requests, pipelined in one write, against the same
   requests sent one at a time. */
static void check_keep_batch(const char *bin, const char *name, const char *tag, const char **reqs,
                               int count) {
  char label[96];
  uint8_t blob[2048];
  uint8_t *pipe_buf = malloc(1 << 16);
  uint8_t *solo_buf = malloc(1 << 16);
  const uint8_t *parts[8];
  size_t part_n[8];
  size_t blob_n = 0;
  size_t pn = 0;
  size_t sn = 0;
  int port = -1;
  pid_t pid;
  int i;
  snprintf(label, sizeof label, "%s %s", name, tag);
  if (!pipe_buf || !solo_buf || count > 8) {
    fail(label, "malloc");
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  for (i = 0; i < count; i++) {
    size_t n = strlen(reqs[i]);
    if (blob_n + n > sizeof blob) {
      fail(label, "blob");
      free(pipe_buf);
      free(solo_buf);
      return;
    }
    memcpy(blob + blob_n, reqs[i], n);
    parts[i] = blob + blob_n;
    part_n[i] = n;
    blob_n += n;
  }
  g_limit = NULL;
  g_fail = NULL;
  g_log = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) {
    free(pipe_buf);
    free(solo_buf);
    return;
  }
  if (exchange(port, blob, blob_n, NULL, count, pipe_buf, 1 << 16, &pn) < 0) fail(label, "pipeline");
  if (exchange_solo(port, parts, part_n, NULL, count, solo_buf, 1 << 16, &sn) < 0) fail(label, "solo");
  if (pn && sn) same_bytes(label, pipe_buf, pn, solo_buf, sn);
  stop_server(label, pid);
  free(pipe_buf);
  free(solo_buf);
}

/* Complete HTTP/1.1 requests already in the recv buffer must all be
   answered when the peer half-closes in the same read. Delivering
   that FIN as PEER_CLOSED together with the bytes used to finish
   the first request with keep 1 and drop the rest. The host now
   steps the bytes first and closes after those responses are
   written. This check asks for two, then sixteen, then one, and
   counts 200 responses and hello bodies. read_to_eof also requires
   the server to close, so a missed FIN does not hang until idle. */
static int http_200_count(const uint8_t *buf, size_t n) {
  size_t i;
  int seen = 0;
  if (!buf) return 0;
  for (i = 0; i + 12 <= n; i++) {
    if (memcmp(buf + i, "HTTP/1.1 200", 12) == 0) seen += 1;
  }
  return seen;
}

static int hello_body_count(const uint8_t *buf, size_t n) {
  size_t i;
  int seen = 0;
  if (!buf) return 0;
  for (i = 3; i + 7 <= n; i++) {
    if (buf[i - 3] == '\r' && buf[i - 2] == '\n' && buf[i - 1] == '\r' && buf[i] == '\n' &&
        memcmp(buf + i + 1, "hello\n", 6) == 0)
      seen += 1;
  }
  return seen;
}

static long read_to_eof_ms(int fd, uint8_t *buf, size_t cap, int ms) {
  size_t got = 0;
  for (;;) {
    struct pollfd pfd;
    ssize_t r;
    int pr;
    if (got >= cap) return -1;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pr = poll(&pfd, 1, ms);
    if (pr < 0 && errno == EINTR) continue;
    if (pr <= 0) return -1;
    r = recv(fd, buf + got, cap - got, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) return -1;
    if (r == 0) return (long)got;
    got += (size_t)r;
  }
}

static int expect_hellos(const char *label, const char *side, const uint8_t *buf, size_t n, int want) {
  int codes = http_200_count(buf, n);
  int bodies = hello_body_count(buf, n);
  if (codes != want || bodies != want) {
    fprintf(stderr, "FAIL %s %s: 200=%d hello=%d want %d (%zu bytes)\n", label, side, codes, bodies,
            want, n);
    failures += 1;
    return -1;
  }
  return 0;
}

static void check_peer_bytes(const char *bin, const char *name) {
  char label[96];
  const char *one = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  size_t n = strlen(one);
  enum { N16 = 16 };
  uint8_t blob2[128];
  uint8_t *blob16 = malloc(N16 * 64);
  uint8_t *pipe_buf = malloc(8192);
  uint8_t *pipe16_buf = malloc(8192);
  uint8_t *solo_buf = malloc(8192);
  size_t pn = 0, p16 = 0, sn = 0;
  int port = -1;
  pid_t pid;
  int fd;
  long got;
  int i;
  snprintf(label, sizeof label, "%s peer-bytes", name);
  memcpy(blob2, one, n);
  memcpy(blob2 + n, one, n);
  if (!blob16 || !pipe_buf || !pipe16_buf || !solo_buf) {
    fail(label, "malloc");
    free(blob16);
    free(pipe_buf);
    free(pipe16_buf);
    free(solo_buf);
    return;
  }
  for (i = 0; i < N16; i++) memcpy(blob16 + (size_t)i * n, one, n);
  g_limit = NULL;
  g_fail = NULL;
  g_log = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) {
    free(blob16);
    free(pipe_buf);
    free(pipe16_buf);
    free(solo_buf);
    return;
  }
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob2, n * 2) < 0 || shutdown(fd, SHUT_WR) < 0) fail(label, "pipeline");
  else {
    got = read_to_eof_ms(fd, pipe_buf, 8192, 2000);
    if (got < 0) fail(label, "pipeline");
    else {
      pn = (size_t)got;
      expect_hellos(label, "pipeline", pipe_buf, pn, 2);
    }
  }
  if (fd >= 0) close(fd);
  fd = dial(port);
  if (fd < 0 || send_all(fd, blob16, n * (size_t)N16) < 0 || shutdown(fd, SHUT_WR) < 0)
    fail(label, "pipeline-16");
  else {
    got = read_to_eof_ms(fd, pipe16_buf, 8192, 2000);
    if (got < 0) fail(label, "pipeline-16");
    else {
      p16 = (size_t)got;
      expect_hellos(label, "pipeline-16", pipe16_buf, p16, N16);
    }
  }
  if (fd >= 0) close(fd);
  fd = dial(port);
  if (fd < 0 || send_all(fd, (const uint8_t *)one, n) < 0 || shutdown(fd, SHUT_WR) < 0)
    fail(label, "solo");
  else {
    got = read_to_eof_ms(fd, solo_buf, 8192, 2000);
    if (got < 0) fail(label, "solo");
    else {
      sn = (size_t)got;
      expect_hellos(label, "solo", solo_buf, sn, 1);
    }
  }
  if (fd >= 0) close(fd);
  stop_server(label, pid);
  free(blob16);
  free(pipe_buf);
  free(pipe16_buf);
  free(solo_buf);
}

/* The plaintext read loop does not take a second read after a short
   read to tell a half-close from EAGAIN. A half-close the wait has
   reported still has to close the connection once the responses are
   written, and a short read with no half-close has to leave a
   keep-alive connection open for the next request. A whole request
   sent at once is one short read when it is smaller than the receive
   buffer. */
static int closed_within(int fd, int ms) {
  struct pollfd pfd;
  uint8_t b;
  ssize_t r;
  int pr;
  pfd.fd = fd;
  pfd.events = POLLIN;
  do {
    pr = poll(&pfd, 1, ms);
  } while (pr < 0 && errno == EINTR);
  if (pr <= 0) return 0;
  r = recv(fd, &b, 1, MSG_DONTWAIT);
  return r == 0;
}

static void check_short_read(const char *bin, const char *name) {
  char label[96];
  const uint8_t *one = (const uint8_t *)GET1;
  size_t n = strlen(GET1);
  uint8_t buf[4096];
  size_t got = 0;
  int port = -1;
  pid_t pid;
  int fd;
  long eof;
  snprintf(label, sizeof label, "%s short-read", name);
  g_limit = NULL;
  g_fail = NULL;
  g_log = NULL;
  g_db = NULL;
  g_jwt = NULL;
  g_admit = NULL;
  g_max = NULL;
  pid = start_bin(bin, &port);
  if (pid < 0) return;

  /* No half-close: the first response arrives, the connection stays
     open, and a second request on it is answered. */
  fd = dial(port);
  if (fd < 0 || send_all(fd, one, n) < 0) fail(label, "send");
  else if (recv_frames(fd, buf, sizeof buf, NULL, 1, &got) < 0) fail(label, "first response");
  else {
    expect_hellos(label, "keep first", buf, got, 1);
    if (closed_within(fd, 300)) fail(label, "closed without half-close");
    else if (send_all(fd, one, n) < 0) fail(label, "send again");
    else if (recv_frames(fd, buf, sizeof buf, NULL, 1, &got) < 0) fail(label, "second response");
    else expect_hellos(label, "keep second", buf, got, 1);
  }
  if (fd >= 0) close(fd);

  /* Half-close right after one request: one response, then the
     server closes. */
  fd = dial(port);
  if (fd < 0 || send_all(fd, one, n) < 0 || shutdown(fd, SHUT_WR) < 0) fail(label, "half-close");
  else {
    eof = read_to_eof_ms(fd, buf, sizeof buf, 2000);
    if (eof < 0) fail(label, "half-close not closed");
    else expect_hellos(label, "half-close", buf, (size_t)eof, 1);
  }
  if (fd >= 0) close(fd);

  /* Two pipelined requests and a half-close: both answered, then
     the server closes. */
  fd = dial(port);
  if (fd < 0 || send_all(fd, one, n) < 0 || send_all(fd, one, n) < 0 || shutdown(fd, SHUT_WR) < 0)
    fail(label, "pipelined half-close");
  else {
    eof = read_to_eof_ms(fd, buf, sizeof buf, 2000);
    if (eof < 0) fail(label, "pipelined half-close not closed");
    else expect_hellos(label, "pipelined half-close", buf, (size_t)eof, 2);
  }
  if (fd >= 0) close(fd);
  stop_server(label, pid);
}

static void check_bin(const char *bin, const char *name) {
  const char *diff[3];
  const char *body[2];
  const char *chunk[2];
  diff[0] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  diff[1] = "GET /nope HTTP/1.1\r\nHost: h\r\n\r\n";
  diff[2] = "GET /other HTTP/1.1\r\nHost: h\r\n\r\n";
  body[0] = "POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nping";
  body[1] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  chunk[0] =
      "POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n0\r\n\r\n";
  chunk[1] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  check_burst(bin, name, 1, 0);
  check_burst(bin, name, 2, 1);
  check_burst(bin, name, 16, 1);
  check_burst(bin, name, 64, 1);
  check_burst(bin, name, 200, 1);
  check_mixed_hello(bin, name);
  check_close_middle(bin, name);
  check_malformed(bin, name);
  check_partial(bin, name);
  check_eagain(bin, name);
  check_peer_close(bin, name);
  check_fail_after(bin, name);
  check_keep_batch(bin, name, "diff", diff, 3);
  check_keep_batch(bin, name, "body", body, 2);
  check_keep_batch(bin, name, "chunk", chunk, 2);
  check_peer_bytes(bin, name);
  check_short_read(bin, name);
}

int main(void) {
  alarm(120);
  signal(SIGPIPE, SIG_IGN);
  check_bin("c/muro-hello", "hello");
  check_bin("c/muro-hello-ref", "hello-ref");
  check_count_bin("c/muro-count", "count");
  check_count_bin("c/muro-count-ref", "count-ref");
  check_stream_head();
  check_stream_404();
  check_httpd_404();
  check_httpd_500();
  if (failures) {
    fprintf(stderr, "%d failure%s\n", failures, failures == 1 ? "" : "s");
    return 1;
  }
  printf("ok\n");
  return 0;
}
