/* Cleartext prior-knowledge HTTP/2 against a hello server.
   The preface decision without a socket is c/test_h2c_decide.
   This file talks to a real listener: the first bytes choose
   HTTP/2 or HTTP/1.1, and both stay on that connection. */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned long checks;
static int failures;
static const char *bin_path = "c/muro-hello";

#define CHECK(cond, ...)                                                    \
  do {                                                                      \
    checks++;                                                               \
    if (!(cond)) {                                                          \
      failures++;                                                           \
      if (failures <= 40) {                                                 \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                \
        fprintf(stderr, __VA_ARGS__);                                       \
        fputc('\n', stderr);                                                \
      }                                                                     \
    }                                                                       \
  } while (0)

static const uint8_t PREFACE[24] = {'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
                                    '.', '0',  '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

/* Indexed GET, :scheme http, literal :authority, indexed "/". */
static const uint8_t GET_BLOCK[] = {0x82, 0x86, 0x01, 0x09, '1', '2', '7', '.', '0',
                                    '.',  '0',  '.',  '1',  0x84};

static uint64_t now_ms(void) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return (uint64_t)tv.tv_sec * 1000ull + (uint64_t)tv.tv_usec / 1000ull;
}

static int write_all(int fd, const void *p, size_t n) {
  const uint8_t *b = (const uint8_t *)p;
  size_t off = 0;
  while (off < n) {
    ssize_t w = write(fd, b + off, n - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

static size_t put_frame(uint8_t *d, size_t cap, uint8_t ty, uint8_t flags, uint32_t sid,
                        const uint8_t *p, size_t n) {
  size_t i;
  if (n > 0xffffffu || 9 + n > cap) return 0;
  d[0] = (uint8_t)(n >> 16);
  d[1] = (uint8_t)(n >> 8);
  d[2] = (uint8_t)n;
  d[3] = ty;
  d[4] = flags;
  d[5] = (uint8_t)(sid >> 24);
  d[6] = (uint8_t)(sid >> 16);
  d[7] = (uint8_t)(sid >> 8);
  d[8] = (uint8_t)sid;
  for (i = 0; i < n; i++) d[9 + i] = p[i];
  return 9 + n;
}

static int parse_port(const char *line) {
  const char *prefix = "listening 127.0.0.1 ";
  size_t n = strlen(prefix);
  int port = -1;
  if (strncmp(line, prefix, n) != 0) return -1;
  if (sscanf(line + n, "%d", &port) != 1) return -1;
  if (port <= 0 || port > 65535) return -1;
  return port;
}

static int listen_lines(int workers) {
#if defined(__linux__)
  return workers > 1 ? workers : 1;
#else
  (void)workers;
  return 1;
#endif
}

static void stop_server(pid_t pid) {
  int status = 0;
  int i;
  if (pid <= 0) return;
  kill(pid, SIGTERM);
  for (i = 0; i < 80; i++) {
    pid_t got = waitpid(pid, &status, WNOHANG);
    if (got == pid) {
      CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "server exit");
      return;
    }
    if (got < 0) return;
    usleep(20000);
  }
  kill(pid, SIGKILL);
  waitpid(pid, NULL, 0);
  CHECK(0, "server did not stop");
}

static pid_t start_server(int fixed_port, const char *idle, const char *wait_name, int workers,
                          int h2_only, int *port) {
  int sp[2];
  pid_t pid;
  int lines;
  int need;
  char line[128];
  size_t n = 0;
  if (pipe(sp) < 0) return -1;
  pid = fork();
  if (pid < 0) {
    close(sp[0]);
    close(sp[1]);
    return -1;
  }
  if (pid == 0) {
    char portbuf[16];
    char idlebuf[16];
    char wbuf[16];
    char *av[20];
    int ac = 0;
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
    unsetenv("MURO_HTTP_H2_MAX_STREAMS");
    unsetenv("MURO_HTTP_H2_PRIOR_ONLY");
    unsetenv("MURO_HTTP_DB");
    unsetenv("MURO_HTTP_JWT_KEY");
    snprintf(portbuf, sizeof portbuf, "%d", fixed_port > 0 ? fixed_port : 0);
    snprintf(idlebuf, sizeof idlebuf, "%s", idle && idle[0] ? idle : "5000");
    snprintf(wbuf, sizeof wbuf, "%d", workers > 0 ? workers : 1);
    av[ac++] = "muro-hello";
    av[ac++] = "--bind";
    av[ac++] = "127.0.0.1";
    av[ac++] = "--port";
    av[ac++] = portbuf;
    av[ac++] = "--idle-ms";
    av[ac++] = idlebuf;
    if (workers > 1) {
      av[ac++] = "--workers";
      av[ac++] = wbuf;
    }
    if (wait_name && wait_name[0]) {
      av[ac++] = "--wait";
      av[ac++] = (char *)wait_name;
    }
    if (h2_only) av[ac++] = "--h2-prior-only";
    av[ac] = NULL;
    execv(bin_path, av);
    perror("exec");
    _exit(127);
  }
  close(sp[1]);
  need = listen_lines(workers > 0 ? workers : 1);
  *port = -1;
  for (lines = 0; lines < need;) {
    struct pollfd pfd;
    ssize_t r;
    pfd.fd = sp[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 3000) <= 0) break;
    r = read(sp[0], line + n, 1);
    if (r <= 0) break;
    if (line[n] == '\n') {
      int p;
      line[n] = 0;
      p = parse_port(line);
      if (p < 0) break;
      if (*port < 0) *port = p;
      else if (*port != p) break;
      n = 0;
      lines++;
      continue;
    }
    if (n + 1 >= sizeof line) break;
    n++;
  }
  close(sp[0]);
  if (lines != need || *port < 0) {
    CHECK(0, "banner");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
  }
  return pid;
}

static int free_port(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  socklen_t len = sizeof addr;
  int port;
  if (fd < 0) return -1;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0 ||
      getsockname(fd, (struct sockaddr *)&addr, &len) < 0) {
    close(fd);
    return -1;
  }
  port = (int)ntohs(addr.sin_port);
  close(fd);
  return port;
}

static int dial(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  int one = 1;
  int fl;
  if (fd < 0) return -1;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(fd);
    return -1;
  }
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  fl = fcntl(fd, F_GETFL, 0);
  if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  return fd;
}

/* 0 when the socket stays quiet. 1 when a byte or EOF arrives. */
static int activity(int fd, int ms) {
  struct pollfd pfd;
  char b;
  ssize_t r;
  pfd.fd = fd;
  pfd.events = POLLIN;
  if (poll(&pfd, 1, ms) <= 0) return 0;
  r = recv(fd, &b, 1, MSG_PEEK);
  if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
  return 1;
}

static int status_of(const char *buf, size_t n, int *st) {
  size_t i = 0;
  int v = 0;
  if (n < 12 || strncmp(buf, "HTTP/1.", 7) != 0) return -1;
  while (i < n && buf[i] != ' ') i++;
  if (i >= n || buf[i] != ' ') return -1;
  i++;
  if (i >= n || buf[i] < '0' || buf[i] > '9') return -1;
  while (i < n && buf[i] >= '0' && buf[i] <= '9') {
    v = v * 10 + (buf[i] - '0');
    i++;
  }
  *st = v;
  return 0;
}

static int content_length(const char *hdr, size_t n, size_t *out) {
  size_t i;
  for (i = 0; i + 16 < n; i++) {
    if ((i == 0 || hdr[i - 1] == '\n') && strncasecmp(hdr + i, "content-length:", 15) == 0) {
      char *end = NULL;
      unsigned long v = strtoul(hdr + i + 15, &end, 10);
      if (end == hdr + i + 15) return -1;
      *out = (size_t)v;
      return 0;
    }
  }
  return -1;
}

static int header_has(const char *hdr, size_t n, const char *key, const char *word) {
  size_t klen = strlen(key);
  size_t wlen = strlen(word);
  size_t i;
  for (i = 0; i + klen + 1 < n; i++) {
    size_t j;
    if (!((i == 0 || hdr[i - 1] == '\n') && strncasecmp(hdr + i, key, klen) == 0 &&
          hdr[i + klen] == ':'))
      continue;
    j = i + klen + 1;
    while (j < n && hdr[j] != '\n' && hdr[j] != '\r') {
      if (j + wlen <= n && strncasecmp(hdr + j, word, wlen) == 0) return 1;
      j++;
    }
  }
  return 0;
}

/* Read one HTTP/1.1 response. *used is how many bytes of buf it consumed.
   Returns 0, or 1 if more bytes are required, or -1. */
static int parse_http(char *buf, size_t n, size_t *used, int *status, char **body, size_t *bn) {
  size_t i;
  size_t hlen = 0;
  size_t cl = 0;
  int saw = 0;
  for (i = 0; i + 3 < n; i++) {
    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
      hlen = i;
      saw = 1;
      break;
    }
  }
  if (!saw) return 1;
  if (status_of(buf, hlen, status) < 0) return -1;
  if (content_length(buf, hlen, &cl) < 0) return -1;
  if (n < hlen + 4 + cl) return 1;
  *body = buf + hlen + 4;
  *bn = cl;
  *used = hlen + 4 + cl;
  return 0;
}

static int read_http(int fd, char *buf, size_t cap, size_t *have, int *status, char **body,
                     size_t *bn) {
  uint64_t dead = now_ms() + 3000;
  size_t n = have ? *have : 0;
  for (;;) {
    size_t used = 0;
    int pr = parse_http(buf, n, &used, status, body, bn);
    if (pr == 0) {
      size_t left = n - used;
      /* Park the body at the end so the leftover of a pipeline can
         move to the front without covering it. */
      if (*bn > 64 || cap < *bn || cap - *bn < n) return -1;
      memmove(buf + cap - *bn, *body, *bn);
      *body = buf + cap - *bn;
      if (left) memmove(buf, buf + used, left);
      if (have) *have = left;
      return 0;
    }
    if (pr < 0) return -1;
    if (now_ms() >= dead) return -1;
    if (n >= cap) return -1;
    {
      struct pollfd pfd;
      ssize_t r;
      int left = (int)(dead - now_ms());
      if (left < 1) left = 1;
      pfd.fd = fd;
      pfd.events = POLLIN;
      if (poll(&pfd, 1, left) < 0) {
        if (errno == EINTR) continue;
        return -1;
      }
      r = read(fd, buf + n, cap - n);
      if (r < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return -1;
      }
      if (r == 0) return -1;
      n += (size_t)r;
    }
  }
}

/* Headers and body together, so Connection can be checked. */
static int http_full(int fd, const void *req, size_t req_n, int *status, char *storage, size_t cap,
                     char **body, size_t *bn, int *is_close) {
  size_t n = 0;
  size_t used = 0;
  uint64_t dead = now_ms() + 3000;
  if (write_all(fd, req, req_n) < 0) return -1;
  for (;;) {
    int pr = parse_http(storage, n, &used, status, body, bn);
    if (pr == 0) {
      if (is_close) *is_close = header_has(storage, used, "connection", "close");
      return 0;
    }
    if (pr < 0 || now_ms() >= dead || n >= cap) return -1;
    {
      struct pollfd pfd;
      ssize_t r;
      int left = (int)(dead - now_ms());
      if (left < 1) left = 1;
      pfd.fd = fd;
      pfd.events = POLLIN;
      if (poll(&pfd, 1, left) < 0) {
        if (errno == EINTR) continue;
        return -1;
      }
      r = read(fd, storage + n, cap - n);
      if (r < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return -1;
      }
      if (r == 0) return -1;
      n += (size_t)r;
    }
  }
}

typedef struct {
  int fd;
  uint8_t b[65536];
  size_t n;
  int acked;
} H2In;

static int h2_ack_settings(H2In *in) {
  uint8_t f[9];
  size_t n;
  if (in->acked) return 0;
  n = put_frame(f, sizeof f, 4, 0x1, 0, NULL, 0);
  if (write_all(in->fd, f, n) < 0) return -1;
  in->acked = 1;
  return 0;
}

static int h2_ack_ping(H2In *in, const uint8_t *p, size_t n) {
  uint8_t f[17];
  size_t k;
  if (n != 8) return -1;
  k = put_frame(f, sizeof f, 6, 0x1, 0, p, 8);
  return write_all(in->fd, f, k) < 0 ? -1 : 0;
}

typedef struct {
  uint8_t body[32];
  size_t n;
  int headers;
  int ended;
} H2Stream;

static int take_frame(H2In *in, uint64_t dead, uint8_t *ty, uint8_t *fl, uint32_t *sid,
                      uint8_t *pay, size_t paycap, size_t *pn) {
  for (;;) {
    if (in->n >= 9) {
      size_t len = ((size_t)in->b[0] << 16) | ((size_t)in->b[1] << 8) | (size_t)in->b[2];
      if (len > 16384 || 9 + len > sizeof in->b) return -1;
      if (in->n >= 9 + len) {
        *ty = in->b[3];
        *fl = in->b[4];
        *sid = (((uint32_t)in->b[5] << 24) | ((uint32_t)in->b[6] << 16) | ((uint32_t)in->b[7] << 8) |
                (uint32_t)in->b[8]) &
               0x7fffffffu;
        if (len > paycap) return -1;
        memcpy(pay, in->b + 9, len);
        *pn = len;
        memmove(in->b, in->b + 9 + len, in->n - (9 + len));
        in->n -= 9 + len;
        return 0;
      }
    }
    if (now_ms() >= dead) return -1;
    {
      struct pollfd pfd;
      ssize_t r;
      int left = (int)(dead - now_ms());
      if (left < 1) left = 1;
      pfd.fd = in->fd;
      pfd.events = POLLIN;
      if (poll(&pfd, 1, left) < 0) {
        if (errno == EINTR) continue;
        return -1;
      }
      if (in->n >= sizeof in->b) return -1;
      r = read(in->fd, in->b + in->n, sizeof in->b - in->n);
      if (r < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return -1;
      }
      if (r == 0) return -1;
      in->n += (size_t)r;
    }
  }
}

/* Client SETTINGS is already written. Read until every stream in
   0..nstreams-1 has ended with body hello\n. */
static int h2_collect(H2In *in, H2Stream *ss, int nstreams, int ms) {
  uint64_t dead = now_ms() + (uint64_t)ms;
  int first = 1;
  int done = 0;
  uint8_t pay[16384];
  while (done < nstreams) {
    uint8_t ty = 0;
    uint8_t fl = 0;
    uint32_t sid = 0;
    size_t pn = 0;
    int ix;
    if (take_frame(in, dead, &ty, &fl, &sid, pay, sizeof pay, &pn) < 0) return -1;
    if (first) {
      if (ty != 4) return -1;
      first = 0;
    }
    if (ty == 4 && (fl & 0x1) == 0) {
      if (h2_ack_settings(in) < 0) return -1;
      continue;
    }
    if (ty == 6 && (fl & 0x1) == 0) {
      if (h2_ack_ping(in, pay, pn) < 0) return -1;
      continue;
    }
    if (ty == 7) {
      uint32_t code;
      if (pn < 8) return -1;
      code = ((uint32_t)pay[4] << 24) | ((uint32_t)pay[5] << 16) | ((uint32_t)pay[6] << 8) | pay[7];
      if (code != 0) return -1;
      continue;
    }
    if (ty == 3) return -1;
    if (sid == 0 || (sid & 1u) == 0) continue;
    ix = (int)((sid - 1u) / 2u);
    if (ix < 0 || ix >= nstreams) return -1;
    if (ty == 1) ss[ix].headers = 1;
    if (ty == 0) {
      if (ss[ix].n + pn > sizeof ss[ix].body) return -1;
      memcpy(ss[ix].body + ss[ix].n, pay, pn);
      ss[ix].n += pn;
    }
    if (fl & 0x1) {
      if (ss[ix].ended) return -1;
      ss[ix].ended = 1;
      if (!ss[ix].headers || ss[ix].n != 6 || memcmp(ss[ix].body, "hello\n", 6) != 0) return -1;
      done++;
    }
  }
  return 0;
}

static int h2_open(int port, const uint8_t *msg, size_t n, H2In *in) {
  int fd = dial(port);
  if (fd < 0) return -1;
  memset(in, 0, sizeof *in);
  in->fd = fd;
  if (write_all(fd, msg, n) < 0) {
    close(fd);
    return -1;
  }
  return 0;
}

static size_t preface_settings(uint8_t *b, size_t cap) {
  size_t n = 24;
  if (cap < 24) return 0;
  memcpy(b, PREFACE, 24);
  n += put_frame(b + n, cap - n, 4, 0, 0, NULL, 0);
  return n;
}

static int h2_one(int port, const uint8_t *prefix, size_t prefix_n, int split_rest) {
  uint8_t msg[256];
  size_t n;
  size_t hs;
  H2In in;
  H2Stream s;
  memset(&s, 0, sizeof s);
  n = preface_settings(msg, sizeof msg);
  if (prefix && prefix_n) {
    if (prefix_n > n) return -1;
  }
  hs = put_frame(msg + n, sizeof msg - n, 1, 0x5, 1, GET_BLOCK, sizeof GET_BLOCK);
  if (n == 0 || hs == 0) return -1;
  n += hs;
  if (h2_open(port, prefix && prefix_n ? prefix : msg, prefix && prefix_n ? prefix_n : n, &in) < 0)
    return -1;
  if (split_rest) {
    if (write_all(in.fd, msg + prefix_n, n - prefix_n) < 0) {
      close(in.fd);
      return -1;
    }
  }
  if (h2_collect(&in, &s, 1, 3000) < 0) {
    close(in.fd);
    return -1;
  }
  close(in.fd);
  return 0;
}

static int h2_many(int port, int nstreams) {
  uint8_t msg[8192];
  H2Stream ss[100];
  H2In in;
  size_t n;
  int i;
  if (nstreams < 1 || nstreams > 100) return -1;
  memset(ss, 0, sizeof ss);
  n = preface_settings(msg, sizeof msg);
  for (i = 0; i < nstreams; i++) {
    size_t k = put_frame(msg + n, sizeof msg - n, 1, 0x5, (uint32_t)(1 + 2 * i), GET_BLOCK,
                         sizeof GET_BLOCK);
    if (k == 0) return -1;
    n += k;
  }
  if (h2_open(port, msg, n, &in) < 0) return -1;
  if (h2_collect(&in, ss, nstreams, 5000) < 0) {
    close(in.fd);
    return -1;
  }
  close(in.fd);
  return 0;
}

static int h2_bytewise(int port) {
  uint8_t msg[256];
  size_t n;
  size_t i;
  H2In in;
  H2Stream s;
  int fd;
  memset(&s, 0, sizeof s);
  n = preface_settings(msg, sizeof msg);
  n += put_frame(msg + n, sizeof msg - n, 1, 0x5, 1, GET_BLOCK, sizeof GET_BLOCK);
  fd = dial(port);
  if (fd < 0 || n == 0) return -1;
  for (i = 0; i < 24; i++) {
    if (write_all(fd, msg + i, 1) < 0) {
      close(fd);
      return -1;
    }
    usleep(2000);
  }
  if (write_all(fd, msg + 24, n - 24) < 0) {
    close(fd);
    return -1;
  }
  memset(&in, 0, sizeof in);
  in.fd = fd;
  if (h2_collect(&in, &s, 1, 3000) < 0) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

static void expect_h1(int port, const void *req, size_t n, int want, const char *body, int close_bit) {
  int fd = dial(port);
  char storage[4096];
  char *b = NULL;
  size_t bn = 0;
  int status = 0;
  int is_close = 0;
  int rc;
  CHECK(fd >= 0, "dial");
  if (fd < 0) return;
  rc = http_full(fd, req, n, &status, storage, sizeof storage, &b, &bn, &is_close);
  CHECK(rc == 0, "http read");
  if (rc == 0) {
    CHECK(status == want, "status %d want %d", status, want);
    CHECK(bn == strlen(body) && memcmp(b, body, bn) == 0, "body");
    CHECK(storage[0] == 'H', "not http");
    if (close_bit) CHECK(is_close, "connection close");
    else CHECK(!is_close, "unexpected close");
  }
  close(fd);
}

static void test_on(int port) {
  char storage[4096];
  char *b = NULL;
  size_t bn = 0;
  int status = 0;
  int is_close = 0;
  int fd;
  int i;
  const char *get = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *two = "GET / HTTP/1.1\r\nHost: h\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n";
  const char *post = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
  const char *put = "PUT / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
  const char *patch = "PATCH / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
  const char *prop = "PROPFIND / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
  const char *ver = "GET / HTTP/2.0\r\nHost: h\r\n\r\n";
  const char *pri = "PRI * HTTP/2.0\r\nHost: h\r\n\r\n";
  const char *up =
      "GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade, HTTP2-Settings\r\n"
      "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";

  CHECK(h2_one(port, NULL, 0, 0) == 0, "preface settings headers");
  CHECK(h2_bytewise(port) == 0, "preface one byte at a time");

  fd = dial(port);
  CHECK(fd >= 0, "dial 18");
  if (fd >= 0) {
    uint8_t msg[256];
    size_t n = preface_settings(msg, sizeof msg);
    H2In in;
    H2Stream s;
    memset(&s, 0, sizeof s);
    n += put_frame(msg + n, sizeof msg - n, 1, 0x5, 1, GET_BLOCK, sizeof GET_BLOCK);
    CHECK(write_all(fd, PREFACE, 18) == 0, "write 18");
    CHECK(activity(fd, 150) == 0, "18 octet prefix answered early");
    CHECK(write_all(fd, msg + 18, n - 18) == 0, "write rest");
    memset(&in, 0, sizeof in);
    in.fd = fd;
    CHECK(h2_collect(&in, &s, 1, 3000) == 0, "18 then frames");
    close(fd);
  }

  CHECK(h2_many(port, 100) == 0, "100 streams");

  fd = dial(port);
  CHECK(fd >= 0, "dial same");
  if (fd >= 0) {
    CHECK(http_full(fd, get, strlen(get), &status, storage, sizeof storage, &b, &bn, &is_close) == 0,
          "h1 read");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "h1 body");
    close(fd);
    CHECK(h2_one(port, NULL, 0, 0) == 0, "h2 body matches handler");
  }

  for (i = 0; i < 24; i++) {
    uint8_t bad[24];
    memcpy(bad, PREFACE, 24);
    bad[i] ^= 1;
    fd = dial(port);
    CHECK(fd >= 0, "dial bad %d", i);
    if (fd < 0) continue;
    CHECK(http_full(fd, bad, 24, &status, storage, sizeof storage, &b, &bn, &is_close) == 0,
          "bad read %d", i);
    CHECK(status == 400 && bn == 9 && memcmp(b, "malformed", 9) == 0, "bad body %d", i);
    CHECK(is_close, "bad close %d", i);
    CHECK(storage[0] == 'H', "bad entered h2 %d", i);
    close(fd);
  }

  expect_h1(port, ver, strlen(ver), 400, "malformed", 1);
  expect_h1(port, pri, strlen(pri), 400, "malformed", 1);

  fd = dial(port);
  CHECK(fd >= 0, "dial P");
  if (fd >= 0) {
    CHECK(write_all(fd, "P", 1) == 0, "write P");
    CHECK(activity(fd, 150) == 0, "P answered early");
    CHECK(http_full(fd, post + 1, strlen(post) - 1, &status, storage, sizeof storage, &b, &bn,
                    &is_close) == 0,
          "post rest");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "split post");
    close(fd);
  }

  fd = dial(port);
  CHECK(fd >= 0, "dial PR");
  if (fd >= 0) {
    CHECK(write_all(fd, "PR", 2) == 0, "write PR");
    CHECK(activity(fd, 150) == 0, "PR answered early");
    CHECK(write_all(fd, prop + 2, strlen(prop) - 2) == 0, "prop rest");
    {
      size_t have = 0;
      char buf[2048];
      char *body = NULL;
      size_t body_n = 0;
      /* Read the response that is already solicited. */
      CHECK(read_http(fd, buf, sizeof buf, &have, &status, &body, &body_n) == 0, "prop read");
      CHECK(status == 501 && body_n == 13 && memcmp(body, "unimplemented", 13) == 0, "propfind");
    }
    close(fd);
  }

  /* 405 on this handler is Connection: close. 200 stays keep-alive. */
  expect_h1(port, put, strlen(put), 405, "method\n", 1);
  expect_h1(port, patch, strlen(patch), 405, "method\n", 1);
  expect_h1(port, post, strlen(post), 200, "hello\n", 0);

  fd = dial(port);
  CHECK(fd >= 0, "dial keep");
  if (fd >= 0) {
    char buf[2048];
    size_t have = 0;
    CHECK(write_all(fd, get, strlen(get)) == 0, "keep write");
    CHECK(read_http(fd, buf, sizeof buf, &have, &status, &b, &bn) == 0, "keep 1");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "keep body 1");
    /* read_http left leftover in buf and set have. The body pointer
       aliases buf, which the next read overwrites. Copy is done. */
    have = 0;
    CHECK(write_all(fd, get, strlen(get)) == 0, "keep write 2");
    CHECK(read_http(fd, buf, sizeof buf, &have, &status, &b, &bn) == 0, "keep 2");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "keep body 2");
    close(fd);
  }

  fd = dial(port);
  CHECK(fd >= 0, "dial pipe");
  if (fd >= 0) {
    char buf[4096];
    size_t have = 0;
    CHECK(write_all(fd, two, strlen(two)) == 0, "pipe write");
    CHECK(read_http(fd, buf, sizeof buf, &have, &status, &b, &bn) == 0, "pipe 1");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "pipe body 1");
    CHECK(read_http(fd, buf, sizeof buf, &have, &status, &b, &bn) == 0, "pipe 2");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "pipe body 2");
    close(fd);
  }

  fd = dial(port);
  CHECK(fd >= 0, "dial upgrade");
  if (fd >= 0) {
    char buf[2048];
    size_t have = 0;
    CHECK(http_full(fd, up, strlen(up), &status, storage, sizeof storage, &b, &bn, &is_close) == 0,
          "upgrade read");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "upgrade body");
    CHECK(status != 101, "upgrade switched");
    CHECK(storage[0] == 'H', "upgrade not http");
    have = 0;
    CHECK(write_all(fd, get, strlen(get)) == 0, "upgrade next");
    CHECK(read_http(fd, buf, sizeof buf, &have, &status, &b, &bn) == 0, "upgrade keep");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "upgrade still h1");
    close(fd);
  }

  fd = dial(port);
  CHECK(fd >= 0, "dial eof prefix");
  if (fd >= 0) {
    char buf[128];
    size_t n = 0;
    uint64_t dead;
    /* EOF on a preface prefix is not HTTP/2. The HTTP/1.1 step still
       applies its idle timeout, so this does not wait for the close. */
    CHECK(write_all(fd, PREFACE, 8) == 0, "eof prefix");
    shutdown(fd, SHUT_WR);
    dead = now_ms() + 300;
    while (now_ms() < dead && n < sizeof buf) {
      struct pollfd pfd;
      ssize_t r;
      int left = (int)(dead - now_ms());
      if (left < 1) break;
      pfd.fd = fd;
      pfd.events = POLLIN;
      if (poll(&pfd, 1, left) <= 0) continue;
      r = read(fd, buf + n, sizeof buf - n);
      if (r < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        break;
      }
      if (r == 0) break;
      n += (size_t)r;
    }
    CHECK(n == 0 || (n >= 5 && memcmp(buf, "HTTP/", 5) == 0), "eof prefix became h2");
    close(fd);
  }
}

static void test_idle(void) {
  int port = 0;
  pid_t pid = start_server(0, "250", NULL, 1, 0, &port);
  int fd;
  char buf[64];
  size_t n = 0;
  int eof = 0;
  uint64_t dead;
  CHECK(pid > 0, "idle server");
  if (pid <= 0) return;
  fd = dial(port);
  CHECK(fd >= 0, "idle dial");
  if (fd >= 0) {
    CHECK(write_all(fd, PREFACE, 10) == 0, "idle prefix");
    CHECK(activity(fd, 120) == 0, "idle answered early");
    dead = now_ms() + 2000;
    while (now_ms() < dead && n < sizeof buf) {
      struct pollfd pfd;
      ssize_t r;
      pfd.fd = fd;
      pfd.events = POLLIN;
      if (poll(&pfd, 1, 200) <= 0) continue;
      r = read(fd, buf + n, sizeof buf - n);
      if (r < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        break;
      }
      if (r == 0) {
        eof = 1;
        break;
      }
      n += (size_t)r;
    }
    CHECK(eof && n == 0, "idle close wrote %zu", n);
    close(fd);
  }
  stop_server(pid);
}

static void test_poll(void) {
  int port = 0;
  pid_t pid = start_server(0, "5000", "poll", 1, 0, &port);
  uint8_t bad[24];
  int fd;
  char storage[2048];
  char *b = NULL;
  size_t bn = 0;
  int status = 0;
  int is_close = 0;
  const char *two = "GET / HTTP/1.1\r\nHost: h\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n";
  CHECK(pid > 0, "poll server");
  if (pid <= 0) return;
  CHECK(h2_one(port, NULL, 0, 0) == 0, "poll h2");
  CHECK(h2_bytewise(port) == 0, "poll bytes");
  fd = dial(port);
  CHECK(fd >= 0, "poll dial");
  if (fd >= 0) {
    char buf[4096];
    size_t have = 0;
    CHECK(write_all(fd, two, strlen(two)) == 0, "poll pipe");
    CHECK(read_http(fd, buf, sizeof buf, &have, &status, &b, &bn) == 0, "poll pipe 1");
    CHECK(status == 200 && bn == 6, "poll pipe body");
    CHECK(read_http(fd, buf, sizeof buf, &have, &status, &b, &bn) == 0, "poll pipe 2");
    CHECK(status == 200 && bn == 6, "poll pipe body 2");
    close(fd);
  }
  memcpy(bad, PREFACE, 24);
  bad[0] ^= 1;
  fd = dial(port);
  if (fd >= 0) {
    CHECK(http_full(fd, bad, 24, &status, storage, sizeof storage, &b, &bn, &is_close) == 0,
          "poll bad");
    CHECK(status == 400 && is_close && bn == 9, "poll bad status");
    close(fd);
  }
  stop_server(pid);
}

static void test_workers(void) {
  int port = free_port();
  pid_t pid;
  const char *get = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
  int fd;
  char storage[2048];
  char *b = NULL;
  size_t bn = 0;
  int status = 0;
  int is_close = 0;
  CHECK(port > 0, "workers port");
  if (port <= 0) return;
  pid = start_server(port, "5000", NULL, 2, 0, &port);
  CHECK(pid > 0, "workers server");
  if (pid <= 0) return;
  CHECK(h2_one(port, NULL, 0, 0) == 0, "workers h2");
  fd = dial(port);
  CHECK(fd >= 0, "workers dial");
  if (fd >= 0) {
    CHECK(http_full(fd, get, strlen(get), &status, storage, sizeof storage, &b, &bn, &is_close) == 0,
          "workers h1");
    CHECK(status == 200 && bn == 6 && memcmp(b, "hello\n", 6) == 0, "workers body");
    close(fd);
  }
  stop_server(pid);
}

static void test_help(void) {
  int sp[2];
  pid_t pid;
  char buf[4096];
  size_t n = 0;
  int status = 0;
  if (pipe(sp) < 0) {
    CHECK(0, "help pipe");
    return;
  }
  pid = fork();
  if (pid < 0) {
    CHECK(0, "help fork");
    close(sp[0]);
    close(sp[1]);
    return;
  }
  if (pid == 0) {
    char *av[] = {"muro-hello", "--help", NULL};
    alarm(0);
    if (dup2(sp[1], STDOUT_FILENO) < 0) _exit(127);
    close(sp[0]);
    close(sp[1]);
    execv(bin_path, av);
    _exit(127);
  }
  close(sp[1]);
  while (n + 1 < sizeof buf) {
    ssize_t r = read(sp[0], buf + n, sizeof buf - 1 - n);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    n += (size_t)r;
  }
  close(sp[0]);
  buf[n] = 0;
  waitpid(pid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "help status");
  CHECK(strstr(buf, "prior knowledge") != NULL, "help preface");
  CHECK(strstr(buf, "h2c") != NULL, "help h2c");
}

/* Invalid preface on an h2-only cleartext listener: GOAWAY,
   error code 1 (PROTOCOL_ERROR), then the socket closes. */
static void test_prior_only(void) {
  int port = 0;
  pid_t pid = start_server(0, "5000", NULL, 1, 1, &port);
  int fd;
  uint8_t bad[8];
  uint8_t buf[32];
  size_t n = 0;
  uint64_t dead;
  memset(bad, 'X', sizeof bad);
  CHECK(pid > 0, "h2-only server");
  if (pid <= 0) return;
  CHECK(h2_one(port, NULL, 0, 0) == 0, "h2-only real preface");
  fd = dial(port);
  CHECK(fd >= 0, "h2-only dial");
  if (fd >= 0) {
    CHECK(write_all(fd, bad, sizeof bad) == 0, "h2-only bad preface");
    dead = now_ms() + 1000;
    while (n < 17 && now_ms() < dead) {
      struct pollfd pfd;
      ssize_t r;
      pfd.fd = fd;
      pfd.events = POLLIN;
      if (poll(&pfd, 1, 200) <= 0) continue;
      r = read(fd, buf + n, 17 - n);
      if (r < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
        break;
      }
      if (r == 0) break;
      n += (size_t)r;
    }
    CHECK(n == 17, "goaway length %zu", n);
    CHECK(n == 17 && buf[0] == 0 && buf[1] == 0 && buf[2] == 8, "goaway payload len");
    CHECK(n == 17 && buf[3] == 7 && buf[4] == 0, "goaway type");
    CHECK(n == 17 && buf[13] == 0 && buf[14] == 0 && buf[15] == 0 && buf[16] == 1, "protocol error");
    close(fd);
  }
  stop_server(pid);
}

/* Literal :method OPTIONS, indexed :scheme, the same :authority as
   GET_BLOCK, literal :path *. The response does not Huffman-code
   new strings, so the Allow value is raw bytes. :status 204 is
   static index 9 (0x89). The name allow is static index 22 and is
   not inserted, so it is a literal without indexing: 4-bit prefix
   15, then 7, which is the two bytes 0x0f 0x07. */
static const uint8_t OPT_STAR[] = {0x02, 0x07, 'O', 'P', 'T', 'I', 'O', 'N', 'S', 0x86, 0x01, 0x09,
                                   '1',  '2',  '7', '.', '0', '.',  '0',  '.', '1',  0x04, 0x01, '*'};

static int bytes_at(const uint8_t *h, size_t n, const char *s) {
  size_t m = strlen(s);
  size_t i;
  if (m == 0 || m > n) return 0;
  for (i = 0; i + m <= n; i++) {
    if (memcmp(h + i, s, m) == 0) return 1;
  }
  return 0;
}

static int byte_is(const uint8_t *h, size_t n, uint8_t b) {
  size_t i;
  for (i = 0; i < n; i++) {
    if (h[i] == b) return 1;
  }
  return 0;
}

/* Raw "allow", or the static-index literal described above. */
static int allow_name(const uint8_t *h, size_t n) {
  size_t i;
  if (bytes_at(h, n, "allow")) return 1;
  if (n < 2) return 0;
  for (i = 0; i + 1 < n; i++) {
    if (h[i] == 0x0f && h[i + 1] == 0x07) return 1;
  }
  return 0;
}

/* OPTIONS * is 204 with Allow, and the connection stays up for a
   later GET. */
static void test_h2_options_star(int port) {
  uint8_t msg[512];
  size_t n;
  size_t gn;
  H2In in;
  H2Stream s;
  uint8_t pay[16384];
  uint8_t hdr[4096];
  size_t hdr_n = 0;
  int ended = 0;
  int saw = 0;
  uint64_t dead;
  const char *allow = "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH";
  memset(&in, 0, sizeof in);
  n = preface_settings(msg, sizeof msg);
  gn = put_frame(msg + n, sizeof msg - n, 1, 0x5, 1, OPT_STAR, sizeof OPT_STAR);
  CHECK(n > 0 && gn > 0, "options frame");
  if (n == 0 || gn == 0) return;
  n += gn;
  if (h2_open(port, msg, n, &in) < 0) {
    CHECK(0, "options open");
    return;
  }
  dead = now_ms() + 3000;
  while (!ended) {
    uint8_t ty = 0;
    uint8_t fl = 0;
    uint32_t sid = 0;
    size_t pn = 0;
    if (take_frame(&in, dead, &ty, &fl, &sid, pay, sizeof pay, &pn) < 0) {
      CHECK(0, "options frames");
      close(in.fd);
      return;
    }
    if (ty == 4 && (fl & 0x1) == 0) {
      if (h2_ack_settings(&in) < 0) {
        CHECK(0, "options settings ack");
        close(in.fd);
        return;
      }
      continue;
    }
    if (ty == 6 && (fl & 0x1) == 0) {
      if (h2_ack_ping(&in, pay, pn) < 0) {
        CHECK(0, "options ping");
        close(in.fd);
        return;
      }
      continue;
    }
    if (ty == 3) {
      CHECK(0, "options rst");
      close(in.fd);
      return;
    }
    if (sid == 1 && ty == 1) {
      if (hdr_n + pn > sizeof hdr) {
        CHECK(0, "options header cap");
        close(in.fd);
        return;
      }
      memcpy(hdr + hdr_n, pay, pn);
      hdr_n += pn;
      saw = 1;
    }
    if (sid == 1 && (fl & 0x1)) ended = 1;
  }
  CHECK(saw, "options headers");
  CHECK(byte_is(hdr, hdr_n, 0x89) || bytes_at(hdr, hdr_n, "204"), "options 204");
  CHECK(allow_name(hdr, hdr_n), "options allow name");
  CHECK(bytes_at(hdr, hdr_n, allow), "options allow value");
  gn = put_frame(msg, sizeof msg, 1, 0x5, 3, GET_BLOCK, sizeof GET_BLOCK);
  CHECK(gn > 0 && write_all(in.fd, msg, gn) == 0, "options then get");
  memset(&s, 0, sizeof s);
  dead = now_ms() + 3000;
  ended = 0;
  while (!ended) {
    uint8_t ty = 0;
    uint8_t fl = 0;
    uint32_t sid = 0;
    size_t pn = 0;
    if (take_frame(&in, dead, &ty, &fl, &sid, pay, sizeof pay, &pn) < 0) {
      CHECK(0, "get after options");
      close(in.fd);
      return;
    }
    if (ty == 4 && (fl & 0x1) == 0) {
      if (h2_ack_settings(&in) < 0) {
        close(in.fd);
        return;
      }
      continue;
    }
    if (ty == 3 && sid == 3) {
      CHECK(0, "get rst");
      close(in.fd);
      return;
    }
    if (sid == 3 && ty == 0) {
      if (s.n + pn > sizeof s.body) {
        CHECK(0, "get body cap");
        close(in.fd);
        return;
      }
      memcpy(s.body + s.n, pay, pn);
      s.n += pn;
    }
    if (sid == 3 && (fl & 0x1)) ended = 1;
  }
  CHECK(s.n == 6 && memcmp(s.body, "hello\n", 6) == 0, "get after OPTIONS *");
  close(in.fd);
}

static void test_server(void) {
  int port = 0;
  pid_t pid = start_server(0, "5000", NULL, 1, 0, &port);
  CHECK(pid > 0, "server");
  if (pid <= 0) return;
  test_on(port);
  test_h2_options_star(port);
  stop_server(pid);
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  alarm(180);
  if (argc > 1 && argv[1] && argv[1][0]) bin_path = argv[1];
  test_help();
  test_server();
  test_idle();
  test_poll();
  test_workers();
  test_prior_only();
  if (failures) {
    fprintf(stderr, "FAILED %d (%s)\n", failures, bin_path);
    return 1;
  }
  printf("OK %s (%lu checks)\n", bin_path, checks);
  return 0;
}
