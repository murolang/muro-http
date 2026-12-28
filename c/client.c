#include "client.h"

#include "altsvc.h"
#include "client_hpack.h"
#include "creq.h"
#include "h2.h"
#include "h2client.h"
#include "h2sem.h"
#include "proxy.h"
#include "redir.h"
#include "response.h"
#include "tlsauth.h"
#include "url.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CL_URL 8192
#define CL_HDR (16384 + 1)
#define CL_BODY (8u * 1024u * 1024u)
#define CL_HDRS 64
#define CL_POOL_KEY 4096

typedef struct {
  int fd;
  SSL *ssl;
  SSL_CTX *ctx;
  int64_t deadline;
  int err;
  uint8_t *push;
  size_t push_n, push_cap, push_off;
} Io;

static int wait_fd_fd(Io *io, int fd, int wr);
static int verdict_bad_local(h2_Verdict v);

static h2cl_Disposition disp_tag(int d) {
  if (d == (int)h2cl_muro__tag_Disposition_dispUnprocessed)
    return h2cl_muro__tag_Disposition_dispUnprocessed;
  if (d == (int)h2cl_muro__tag_Disposition_dispIndeterminate)
    return h2cl_muro__tag_Disposition_dispIndeterminate;
  return h2cl_muro__tag_Disposition_dispProcessed;
}

static h2cl_Retry retry_tag(int r) {
  if (r == (int)h2cl_muro__tag_Retry_retryAny) return h2cl_muro__tag_Retry_retryAny;
  if (r == (int)h2cl_muro__tag_Retry_retryIdempotent) return h2cl_muro__tag_Retry_retryIdempotent;
  return h2cl_muro__tag_Retry_retryNever;
}

static resp_ReqKind req_kind_of(int rk) {
  if (rk == (int)resp_muro__tag_ReqKind_rkHead) return resp_muro__tag_ReqKind_rkHead;
  if (rk == (int)resp_muro__tag_ReqKind_rkConnect) return resp_muro__tag_ReqKind_rkConnect;
  return resp_muro__tag_ReqKind_rkNormal;
}

static tlsn_HostKind tls_kind_of(uint64_t k) {
  if (k == 1) return tlsn_muro__tag_HostKind_hkDns;
  if (k == 2) return tlsn_muro__tag_HostKind_hkV4;
  if (k == 3) return tlsn_muro__tag_HostKind_hkV6;
  return tlsn_muro__tag_HostKind_hkBad;
}

typedef struct {
  char *name;
  char *value;
} OwnHdr;

static muro__slice S(const void *p, size_t n) {
  return muro__slice_of((const uint8_t *)(p ? p : ""), n);
}

static int64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_fd(Io *io, int wr) {
  struct pollfd p;
  int64_t left = io->deadline - now_ms();
  int r;
  if (left < 0) left = 0;
  p.fd = io->fd;
  p.events = wr ? POLLOUT : POLLIN;
  r = poll(&p, 1, (int)left);
  if (r == 0) {
    io->err = MURO_CLIENT_ERR_TIMEOUT;
    return -1;
  }
  if (r < 0) {
    if (errno == EINTR) return 0;
    io->err = MURO_CLIENT_ERR_CLOSED;
    return -1;
  }
  return 0;
}

static void io_init(Io *io, int64_t deadline) {
  memset(io, 0, sizeof *io);
  io->fd = -1;
  io->deadline = deadline;
}

static void io_close(Io *io) {
  if (!io) return;
  if (io->ssl) {
    ERR_clear_error();
    SSL_shutdown(io->ssl);
    ERR_clear_error();
    SSL_free(io->ssl);
    io->ssl = NULL;
  }
  if (io->ctx) {
    SSL_CTX_free(io->ctx);
    io->ctx = NULL;
  }
  if (io->fd >= 0) {
    close(io->fd);
    io->fd = -1;
  }
  free(io->push);
  io->push = NULL;
}

static int io_read_some(Io *io, uint8_t *p, size_t n, size_t *got) {
  *got = 0;
  if (!n) return 0;
  if (io->push && io->push_off < io->push_n) {
    size_t k = io->push_n - io->push_off;
    if (k > n) k = n;
    memcpy(p, io->push + io->push_off, k);
    io->push_off += k;
    *got = k;
    return 0;
  }
  for (;;) {
    ssize_t r;
    if (io->ssl) {
      int e;
      r = SSL_read(io->ssl, p, n > 0x7fffffff ? 0x7fffffff : (int)n);
      if (r > 0) {
        *got = (size_t)r;
        return 0;
      }
      e = SSL_get_error(io->ssl, (int)r);
      if (e == SSL_ERROR_WANT_READ) {
        if (wait_fd(io, 0) < 0) return -1;
        continue;
      }
      if (e == SSL_ERROR_WANT_WRITE) {
        if (wait_fd(io, 1) < 0) return -1;
        continue;
      }
      if (e == SSL_ERROR_ZERO_RETURN || r == 0) {
        ERR_clear_error();
        return 0;
      }
      ERR_clear_error();
      io->err = MURO_CLIENT_ERR_TLS;
      return -1;
    }
    r = recv(io->fd, p, n, 0);
    if (r > 0) {
      *got = (size_t)r;
      return 0;
    }
    if (r == 0) return 0;
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      if (wait_fd(io, 0) < 0) return -1;
      continue;
    }
    io->err = MURO_CLIENT_ERR_CLOSED;
    return -1;
  }
}

static int io_read_full(Io *io, uint8_t *p, size_t n) {
  size_t off = 0;
  while (off < n) {
    size_t g = 0;
    if (io_read_some(io, p + off, n - off, &g) < 0) return -1;
    if (g == 0) {
      io->err = MURO_CLIENT_ERR_CLOSED;
      return -1;
    }
    off += g;
  }
  return 0;
}

static int io_write(Io *io, const uint8_t *p, size_t n, size_t *wrote) {
  size_t off = 0;
  if (wrote) *wrote = 0;
  while (off < n) {
    ssize_t r;
    if (io->ssl) {
      int e;
      r = SSL_write(io->ssl, p + off, n - off > 0x7fffffff ? 0x7fffffff : (int)(n - off));
      if (r > 0) {
        off += (size_t)r;
        if (wrote) *wrote = off;
        continue;
      }
      e = SSL_get_error(io->ssl, (int)r);
      if (e == SSL_ERROR_WANT_READ) {
        if (wait_fd(io, 0) < 0) return -1;
        continue;
      }
      if (e == SSL_ERROR_WANT_WRITE) {
        if (wait_fd(io, 1) < 0) return -1;
        continue;
      }
      ERR_clear_error();
      io->err = MURO_CLIENT_ERR_TLS;
      return -1;
    }
    r = send(io->fd, p + off, n - off, MSG_NOSIGNAL);
    if (r > 0) {
      off += (size_t)r;
      if (wrote) *wrote = off;
      continue;
    }
    if (r < 0 && errno == EINTR) continue;
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (wait_fd(io, 1) < 0) return -1;
      continue;
    }
    io->err = MURO_CLIENT_ERR_CLOSED;
    return -1;
  }
  return 0;
}

static int io_write_all(Io *io, const void *p, size_t n) {
  return io_write(io, (const uint8_t *)p, n, NULL);
}

static int io_pushback(Io *io, const uint8_t *p, size_t n) {
  if (!n) return 0;
  if (io->push_off > 0 && io->push_off <= io->push_n) {
    memmove(io->push, io->push + io->push_off, io->push_n - io->push_off);
    io->push_n -= io->push_off;
    io->push_off = 0;
  }
  if (n > (size_t)-1 - io->push_n) return -1;
  if (io->push_n + n > io->push_cap) {
    size_t nc = io->push_cap ? io->push_cap : 256;
    uint8_t *np;
    while (nc < io->push_n + n) nc *= 2;
    np = (uint8_t *)realloc(io->push, nc);
    if (!np) return -1;
    io->push = np;
    io->push_cap = nc;
  }
  memcpy(io->push + io->push_n, p, n);
  io->push_n += n;
  return 0;
}

static int set_nb(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl < 0) return -1;
  return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static int set_cloexec(int fd) {
  int fl = fcntl(fd, F_GETFD, 0);
  if (fl < 0) return -1;
  return fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

static int io_buffered(const Io *io) { return io && io->push && io->push_off < io->push_n; }

/* 1 when the idle socket has already been closed or has unexpected
   bytes. 0 when a zero-wait poll sees nothing. */
static int io_stale(Io *io) {
  struct pollfd p;
  int r, err = 0;
  socklen_t el = sizeof err;
  if (!io || io->fd < 0) return 1;
  if (io_buffered(io)) return 1;
  if (getsockopt(io->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) return 1;
  if (io->ssl && SSL_pending(io->ssl) > 0) return 1;
  p.fd = io->fd;
  p.events = POLLIN;
  p.revents = 0;
  r = poll(&p, 1, 0);
  if (r < 0) return errno == EINTR ? io_stale(io) : 1;
  if (r == 0) return 0;
  return 1;
}

static int tcp_connect(Io *io, const char *host, uint64_t port) {
  char portbuf[16];
  struct addrinfo hints, *res = NULL, *ai;
  int rc, last = MURO_CLIENT_ERR_CONNECT;
  snprintf(portbuf, sizeof portbuf, "%llu", (unsigned long long)port);
  memset(&hints, 0, sizeof hints);
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = AF_UNSPEC;
  rc = getaddrinfo(host, portbuf, &hints, &res);
  if (rc != 0) {
    io->err = MURO_CLIENT_ERR_CONNECT;
    return -1;
  }
  for (ai = res; ai; ai = ai->ai_next) {
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    int so = 1;
    if (fd < 0) continue;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &so, sizeof so);
    if (set_nb(fd) < 0 || set_cloexec(fd) < 0) {
      close(fd);
      continue;
    }
    rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc < 0 && errno != EINPROGRESS) {
      close(fd);
      continue;
    }
    if (rc < 0) {
      if (wait_fd_fd(io, fd, 1) < 0) {
        last = io->err ? io->err : MURO_CLIENT_ERR_CONNECT;
        close(fd);
        if (last == MURO_CLIENT_ERR_TIMEOUT) break;
        continue;
      }
      {
        int err = 0;
        socklen_t el = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
          close(fd);
          continue;
        }
      }
    }
    io->fd = fd;
    freeaddrinfo(res);
    io->err = 0;
    return 0;
  }
  freeaddrinfo(res);
  io->err = last ? last : MURO_CLIENT_ERR_CONNECT;
  return -1;
}

/* poll a fd that is not io->fd yet (connect). */
static int wait_fd_fd(Io *io, int fd, int wr) {
  struct pollfd p;
  int64_t left = io->deadline - now_ms();
  int r;
  if (left < 0) left = 0;
  p.fd = fd;
  p.events = wr ? POLLOUT : POLLIN;
  r = poll(&p, 1, (int)left);
  if (r == 0) {
    io->err = MURO_CLIENT_ERR_TIMEOUT;
    return -1;
  }
  if (r < 0) {
    if (errno == EINTR) return wait_fd_fd(io, fd, wr);
    io->err = MURO_CLIENT_ERR_CONNECT;
    return -1;
  }
  return 0;
}

/* Idle HTTP/1.1 sockets. The key is scheme, host, port, the proxy
   authority when the request is proxied, and the CA file and directory.
   Each string is length-prefixed, so a '|' inside a host or a path
   cannot alias another tuple. A missing CA and an empty string are
   different keys: the handshake loads default verify paths only when
   both pointers are NULL. A key that does not fit is not pooled.
   Plain and TLS never share a socket, a redirect to another origin does
   not take this one, and a different trust store runs its own handshake.
   Newest is last. The oldest is dropped when the pool is full. */
typedef struct {
  int fd;
  SSL *ssl;
  SSL_CTX *ctx;
  uint8_t *push;
  size_t push_n, push_cap, push_off;
  char key[CL_POOL_KEY];
} PoolSlot;

static PoolSlot g_pool[MURO_CLIENT_POOL_MAX];
static int g_pool_n;
static atomic_flag g_pool_flag = ATOMIC_FLAG_INIT;

static void pool_lock(void) {
  while (atomic_flag_test_and_set_explicit(&g_pool_flag, memory_order_acquire)) {
  }
}

static void pool_unlock(void) { atomic_flag_clear_explicit(&g_pool_flag, memory_order_release); }

static void slot_close(PoolSlot *s) {
  Io io;
  if (!s) return;
  io_init(&io, 0);
  io.fd = s->fd;
  io.ssl = s->ssl;
  io.ctx = s->ctx;
  io.push = s->push;
  io.push_n = s->push_n;
  io.push_cap = s->push_cap;
  io.push_off = s->push_off;
  io_close(&io);
  memset(s, 0, sizeof *s);
  s->fd = -1;
}

static void io_install(Io *io, PoolSlot *s) {
  io->fd = s->fd;
  io->ssl = s->ssl;
  io->ctx = s->ctx;
  io->push = s->push;
  io->push_n = s->push_n;
  io->push_cap = s->push_cap;
  io->push_off = s->push_off;
  s->fd = -1;
  s->ssl = NULL;
  s->ctx = NULL;
  s->push = NULL;
  s->push_n = s->push_cap = s->push_off = 0;
}

static void io_detach(Io *io, PoolSlot *s) {
  memset(s, 0, sizeof *s);
  s->fd = io->fd;
  s->ssl = io->ssl;
  s->ctx = io->ctx;
  s->push = io->push;
  s->push_n = io->push_n;
  s->push_cap = io->push_cap;
  s->push_off = io->push_off;
  io->fd = -1;
  io->ssl = NULL;
  io->ctx = NULL;
  io->push = NULL;
  io->push_n = io->push_cap = io->push_off = 0;
}

static void fold_copy(char *d, size_t cap, const char *s) {
  size_t i = 0;
  if (!s) s = "";
  for (; s[i] && i + 1 < cap; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
    d[i] = (char)c;
  }
  d[i] = 0;
}

static int key_add_u(char *dst, size_t cap, size_t *n, unsigned long long v) {
  int k;
  if (*n >= cap) return -1;
  k = snprintf(dst + *n, cap - *n, "%llu:", v);
  if (k < 0 || (size_t)k >= cap - *n) return -1;
  *n += (size_t)k;
  return 0;
}

/* <len>:<bytes>: so the next field cannot be absorbed into this one. */
static int key_add_mem(char *dst, size_t cap, size_t *n, const char *s, size_t len) {
  int k;
  if (*n >= cap) return -1;
  k = snprintf(dst + *n, cap - *n, "%zu:", len);
  if (k < 0 || (size_t)k >= cap - *n) return -1;
  *n += (size_t)k;
  if (cap - *n < 2 || len > cap - *n - 2) return -1;
  if (len) memcpy(dst + *n, s, len);
  *n += len;
  dst[(*n)++] = ':';
  dst[*n] = 0;
  return 0;
}

/* Presence bit, then the bytes. NULL is absent. "" is present and empty. */
static int key_add_opt(char *dst, size_t cap, size_t *n, const char *s) {
  if (key_add_u(dst, cap, n, s ? 1ull : 0ull) < 0) return -1;
  return key_add_mem(dst, cap, n, s ? s : "", s ? strlen(s) : 0);
}

static int pool_key(char *dst, size_t cap, uint64_t sch, const char *host, uint64_t port,
                    const char *phost, uint64_t pport, int proxied, const char *ca_file,
                    const char *ca_path) {
  char h[512], p[512];
  size_t n = 0;
  fold_copy(h, sizeof h, host);
  fold_copy(p, sizeof p, proxied ? phost : "");
  if (cap == 0) return -1;
  dst[0] = 0;
  if (key_add_u(dst, cap, &n, sch) < 0) return -1;
  if (key_add_mem(dst, cap, &n, h, strlen(h)) < 0) return -1;
  if (key_add_u(dst, cap, &n, port) < 0) return -1;
  if (key_add_u(dst, cap, &n, proxied ? 1ull : 0ull) < 0) return -1;
  if (key_add_mem(dst, cap, &n, p, strlen(p)) < 0) return -1;
  if (key_add_u(dst, cap, &n, proxied ? pport : 0ull) < 0) return -1;
  if (key_add_opt(dst, cap, &n, ca_file) < 0) return -1;
  if (key_add_opt(dst, cap, &n, ca_path) < 0) return -1;
  return 0;
}

/* 1 when io now owns a live idle socket for key. Stale slots are closed
   and skipped so one dead idle socket does not fail the caller. */
static int pool_take(const char *key, Io *io) {
  int64_t deadline = io->deadline;
  for (;;) {
    PoolSlot slot;
    int found = 0, i;
    memset(&slot, 0, sizeof slot);
    slot.fd = -1;
    pool_lock();
    for (i = g_pool_n - 1; i >= 0; i--) {
      if (strcmp(g_pool[i].key, key) != 0) continue;
      slot = g_pool[i];
      if (i + 1 < g_pool_n)
        memmove(&g_pool[i], &g_pool[i + 1], (size_t)(g_pool_n - i - 1) * sizeof(PoolSlot));
      g_pool_n--;
      found = 1;
      break;
    }
    pool_unlock();
    if (!found) return 0;
    io_install(io, &slot);
    if (!io_stale(io)) return 1;
    io_close(io);
    io_init(io, deadline);
  }
}

static void pool_store(const char *key, Io *io) {
  PoolSlot slot, evict;
  int evicting = 0;
  memset(&evict, 0, sizeof evict);
  evict.fd = -1;
  if (!key || !io || io->fd < 0 || io_buffered(io) || io_stale(io)) {
    io_close(io);
    return;
  }
  memset(&slot, 0, sizeof slot);
  /* io_detach clears the slot, so the key is copied after it. */
  io_detach(io, &slot);
  snprintf(slot.key, sizeof slot.key, "%s", key);
  pool_lock();
  if (g_pool_n >= MURO_CLIENT_POOL_MAX) {
    evict = g_pool[0];
    memmove(&g_pool[0], &g_pool[1], (size_t)(g_pool_n - 1) * sizeof(PoolSlot));
    g_pool_n--;
    evicting = 1;
  }
  g_pool[g_pool_n++] = slot;
  pool_unlock();
  if (evicting) slot_close(&evict);
}

void muro_client_pool_flush(void) {
  PoolSlot old[MURO_CLIENT_POOL_MAX];
  int n, i;
  pool_lock();
  n = g_pool_n;
  if (n) memcpy(old, g_pool, (size_t)n * sizeof(PoolSlot));
  g_pool_n = 0;
  pool_unlock();
  for (i = 0; i < n; i++) slot_close(&old[i]);
}

static void set_disp(MuroClientResponse *out, int sent, uint64_t last_id, uint64_t sid, int has_go,
                     uint64_t rst, int rst_on, int terminal) {
  h2cl_Wire w = sent ? h2cl_muro__tag_Wire_wpSent : h2cl_muro__tag_Wire_wpNone;
  h2cl_Term t = terminal ? h2cl_muro__tag_Term_termResponse : h2cl_muro__tag_Term_termNone;
  out->disposition = (int)h2cl_dispositionOf(w, last_id, sid, has_go ? 1 : 0, rst, rst_on ? 1 : 0, t);
  out->retry = (int)h2cl_retryOf(disp_tag(out->disposition));
}

static void fail_out(MuroClientResponse *out, int err, const char *msg, int sent, uint64_t last,
                     uint64_t sid, int has_go, uint64_t rst, int rst_on, int terminal) {
  out->error = err;
  out->error_msg = msg;
  set_disp(out, sent, last, sid, has_go, rst, rst_on, terminal);
}

static int span_ok(size_t n, uint64_t a, uint64_t b) { return b >= a && (size_t)b <= n; }

static int app_mem(char *d, size_t cap, size_t *n, const void *s, size_t k) {
  if (k > cap - *n - 1) return -1;
  if (k) memcpy(d + *n, s, k);
  *n += k;
  d[*n] = 0;
  return 0;
}

static int push_seg(const uint8_t **sp, size_t *sl, int *ns, int cap, const uint8_t *p, size_t n) {
  uint64_t k = url_segKind(S(p, n));
  if (k == 2) {
    if (*ns > 0) (*ns)--;
    return 0;
  }
  if (k != 3) return 0;
  if (*ns >= cap) return -1;
  sp[*ns] = p;
  sl[*ns] = n;
  (*ns)++;
  return 0;
}

static int push_path(const uint8_t **sp, size_t *sl, int *ns, int cap, const uint8_t *s, size_t n) {
  size_t i = 0;
  if (!n) return 0;
  while (i < n) {
    size_t j = i;
    while (j < n && s[j] != '/') j++;
    if (push_seg(sp, sl, ns, cap, s + i, j - i) < 0) return -1;
    if (j >= n) break;
    i = j + 1;
  }
  return 0;
}

static int build_path(char *dst, size_t cap, const char *base, const char *loc, url_Url u) {
  uint64_t how = url_urlHow(u);
  uint64_t which = url_urlWhich(u);
  uint64_t slash = url_urlSlash(u);
  size_t bn = strlen(base), ln = strlen(loc), n = 0;
  const char *ps;
  size_t pn;
  if (how == 1) {
    ps = which == 0 ? loc : base;
    pn = which == 0 ? ln : bn;
    if (slash && app_mem(dst, cap, &n, "/", 1) < 0) return -1;
    if (!span_ok(pn, url_urlA0(u), url_urlA1(u))) return -1;
    if (app_mem(dst, cap, &n, ps + url_urlA0(u), (size_t)(url_urlA1(u) - url_urlA0(u))) < 0) return -1;
  } else if (how == 2) {
    if (slash && app_mem(dst, cap, &n, "/", 1) < 0) return -1;
    if (!span_ok(ln, url_urlA0(u), url_urlA1(u))) return -1;
    if (app_mem(dst, cap, &n, loc + url_urlA0(u), (size_t)(url_urlA1(u) - url_urlA0(u))) < 0) return -1;
  } else if (how == 3) {
    if (slash && app_mem(dst, cap, &n, "/", 1) < 0) return -1;
    if (!span_ok(bn, url_urlA0(u), url_urlA1(u))) return -1;
    if (!span_ok(ln, url_urlB0(u), url_urlB1(u))) return -1;
    if (app_mem(dst, cap, &n, base + url_urlA0(u), (size_t)(url_urlA1(u) - url_urlA0(u))) < 0) return -1;
    if (app_mem(dst, cap, &n, loc + url_urlB0(u), (size_t)(url_urlB1(u) - url_urlB0(u))) < 0) return -1;
  } else if (how == 4) {
    const uint8_t *sp[128];
    size_t sln[128];
    int ns = 0, i;
    uint64_t q = url_urlQsrc(u);
    if (!span_ok(bn, url_urlA0(u), url_urlA1(u))) return -1;
    if (!span_ok(ln, url_urlB0(u), url_urlB1(u))) return -1;
    if (push_path(sp, sln, &ns, 128, (const uint8_t *)base + url_urlA0(u),
                  (size_t)(url_urlA1(u) - url_urlA0(u))) < 0)
      return -1;
    if (push_path(sp, sln, &ns, 128, (const uint8_t *)loc + url_urlB0(u),
                  (size_t)(url_urlB1(u) - url_urlB0(u))) < 0)
      return -1;
    if (app_mem(dst, cap, &n, "/", 1) < 0) return -1;
    for (i = 0; i < ns; i++) {
      if (i && app_mem(dst, cap, &n, "/", 1) < 0) return -1;
      if (app_mem(dst, cap, &n, sp[i], sln[i]) < 0) return -1;
    }
    if (q == 1 || q == 2) {
      const char *qs = q == 1 ? base : loc;
      size_t qn = q == 1 ? bn : ln;
      if (!span_ok(qn, url_urlC0(u), url_urlC1(u))) return -1;
      if (app_mem(dst, cap, &n, qs + url_urlC0(u), (size_t)(url_urlC1(u) - url_urlC0(u))) < 0) return -1;
    }
  } else {
    return -1;
  }
  if (n == 0 && app_mem(dst, cap, &n, "/", 1) < 0) return -1;
  if (dst[0] != '/') return -1;
  return 0;
}

/* Absolute URL without userinfo or fragment. how 1 reads every offset
   from src (the string selected by which). Other how values read the
   origin from base. */
static int format_url(char *out, size_t cap, const char *base, const char *loc, url_Url u) {
  uint64_t how = url_urlHow(u);
  uint64_t which = url_urlWhich(u);
  const char *osrc;
  size_t on;
  char host[512], path[CL_URL];
  uint64_t sch, port, v6, h0, h1;
  const char *scheme;
  int defport, nn;
  if (!url_urlOk(u)) return -1;
  sch = url_urlSch(u);
  if (sch != 1 && sch != 2) return -1;
  if (how == 1) {
    osrc = which == 0 ? loc : base;
    on = strlen(osrc);
  } else {
    osrc = base;
    on = strlen(base);
  }
  h0 = url_urlHost0(u);
  h1 = url_urlHost1(u);
  if (!span_ok(on, h0, h1) || h1 == h0 || (size_t)(h1 - h0) >= sizeof host) return -1;
  memcpy(host, osrc + h0, (size_t)(h1 - h0));
  host[h1 - h0] = 0;
  port = url_urlPort(u);
  v6 = url_urlV6(u);
  if (build_path(path, sizeof path, how == 1 ? osrc : base, how == 1 ? osrc : loc, u) < 0) return -1;
  scheme = sch == 2 ? "https" : "http";
  defport = sch == 2 ? 443 : 80;
  if (v6) {
    if (port != (uint64_t)defport)
      nn = snprintf(out, cap, "%s://[%s]:%llu%s", scheme, host, (unsigned long long)port, path);
    else
      nn = snprintf(out, cap, "%s://[%s]%s", scheme, host, path);
  } else if (port != (uint64_t)defport) {
    nn = snprintf(out, cap, "%s://%s:%llu%s", scheme, host, (unsigned long long)port, path);
  } else {
    nn = snprintf(out, cap, "%s://%s%s", scheme, host, path);
  }
  if (nn < 0 || (size_t)nn >= cap) return -1;
  return 0;
}

static int canonical(const char *in, char *out, size_t cap) {
  url_Url u = url_parse(S(in, strlen(in)));
  if (!url_urlOk(u)) return -1;
  return format_url(out, cap, in, in, u);
}

static int resolve_loc(const char *base, const char *loc, char *out, size_t cap) {
  url_Url u = url_resolve(S(base, strlen(base)), S(loc, strlen(loc)));
  if (!url_urlOk(u)) return -1;
  if (url_urlHow(u) == 1) {
    const char *src = url_urlWhich(u) == 0 ? loc : base;
    return format_url(out, cap, src, src, u);
  }
  return format_url(out, cap, base, loc, u);
}

static int host_of(const char *url, char *host, size_t cap, uint64_t *port, uint64_t *sch, int *v6) {
  url_Url u = url_parse(S(url, strlen(url)));
  uint64_t h0, h1;
  if (!url_urlOk(u)) return -1;
  h0 = url_urlHost0(u);
  h1 = url_urlHost1(u);
  if (!span_ok(strlen(url), h0, h1) || (size_t)(h1 - h0) >= cap || h1 == h0) return -1;
  memcpy(host, url + h0, (size_t)(h1 - h0));
  host[h1 - h0] = 0;
  *port = url_urlPort(u);
  *sch = url_urlSch(u);
  *v6 = url_urlV6(u) ? 1 : 0;
  return 0;
}

static int origin_target(const char *url, char *dst, size_t cap) {
  url_Url u = url_parse(S(url, strlen(url)));
  if (!url_urlOk(u)) return -1;
  return build_path(dst, cap, url, url, u);
}

static int fmt_host(char *dst, size_t cap, const char *host, int v6, uint64_t port, uint64_t sch) {
  int defp = sch == 2 ? 443 : 80;
  int n;
  if (v6) {
    if (port != (uint64_t)defp)
      n = snprintf(dst, cap, "[%s]:%llu", host, (unsigned long long)port);
    else
      n = snprintf(dst, cap, "[%s]", host);
  } else if (port != (uint64_t)defp) {
    n = snprintf(dst, cap, "%s:%llu", host, (unsigned long long)port);
  } else {
    n = snprintf(dst, cap, "%s", host);
  }
  return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

/* CONNECT authority-form always carries the port, including 80 and 443.
   Host and :authority omit a default port. */
static int fmt_authority(char *dst, size_t cap, const char *host, int v6, uint64_t port) {
  int n;
  if (v6)
    n = snprintf(dst, cap, "[%s]:%llu", host, (unsigned long long)port);
  else
    n = snprintf(dst, cap, "%s:%llu", host, (unsigned long long)port);
  return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static const char *meth_from(uint64_t w, const char *orig) {
  static const char *t[] = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT"};
  if (w < 8) return t[w];
  return orig;
}

static int add_hdr(MuroClientResponse *out, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl) {
  char *ns, *vs;
  char **nn, **vv;
  if (out->header_count > 1024) return -1;
  ns = (char *)malloc(nl + 1);
  vs = (char *)malloc(vl + 1);
  if (!ns || !vs) {
    free(ns);
    free(vs);
    return -1;
  }
  if (nl) memcpy(ns, n, nl);
  ns[nl] = 0;
  if (vl) memcpy(vs, v, vl);
  vs[vl] = 0;
  nn = (char **)realloc(out->header_names, (out->header_count + 1) * sizeof *nn);
  vv = (char **)realloc(out->header_values, (out->header_count + 1) * sizeof *vv);
  if (!nn || !vv) {
    free(ns);
    free(vs);
    if (nn) out->header_names = nn;
    if (vv) out->header_values = vv;
    return -1;
  }
  out->header_names = nn;
  out->header_values = vv;
  out->header_names[out->header_count] = ns;
  out->header_values[out->header_count] = vs;
  out->header_count++;
  return 0;
}

static void take_alts(MuroClientResponse *out, muro__slice raw) {
  alts_ARes ar;
  alts_Alt a;
  uint64_t p0, p1;
  if (!raw.n) return;
  ar = alts_parse(raw);
  if (alts_aresSt(ar) == 1) {
    out->alt_clear = 1;
    return;
  }
  if (alts_aresSt(ar) != 0) return;
  out->alt_count = (int)alts_aresCount(ar);
  if (out->alt_count < 1) return;
  a = alts_nth(raw, 0);
  if (!alts_altOk(a)) return;
  p0 = alts_altP0(a);
  p1 = alts_altP1(a);
  if (p1 < p0 || (size_t)p1 > raw.n) return;
  if (p1 - p0 >= sizeof out->alt_proto) return;
  memcpy(out->alt_proto, raw.p + p0, (size_t)(p1 - p0));
  out->alt_proto[p1 - p0] = 0;
  out->alt_port = (int)alts_altPort(a);
}

static int append_body(uint8_t **body, size_t *blen, size_t *bcap, const uint8_t *p, size_t n) {
  if (n > CL_BODY - *blen) return -1;
  if (*blen + n > *bcap) {
    size_t nc = *bcap ? *bcap : 256;
    uint8_t *np;
    while (nc < *blen + n) {
      if (nc > CL_BODY / 2) {
        nc = CL_BODY;
        break;
      }
      nc *= 2;
    }
    if (nc < *blen + n) return -1;
    np = (uint8_t *)realloc(*body, nc ? nc : 1);
    if (!np) return -1;
    *body = np;
    *bcap = nc;
  }
  if (n) memcpy(*body + *blen, p, n);
  *blen += n;
  return 0;
}

static int read_h1(Io *io, int rk, MuroClientResponse *out, int sent, int *keep) {
  uint8_t *buf = NULL;
  size_t n = 0, cap = 0;
  int infos = 0;
  if (keep) *keep = 0;
  resp_HeadRes hr;
  resp_RespStatus st;
  uint64_t end, code;
  resp_BodyMode mode;
  for (;;) {
    if (n > 0) {
      hr = resp_parseHeadDefault(req_kind_of(rk), S(buf, n));
      st = resp_headStatus(hr);
      if (st == resp_muro__tag_RespStatus_rsErr) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "response head rejected", sent, 0, 0, 0, 0, 0, 0);
        return -1;
      }
      if (st == resp_muro__tag_RespStatus_rsOk) {
        code = resp_headCode(hr);
        end = resp_headEnd(hr);
        if (code >= 100 && code < 200 && code != 101 && infos < 8) {
          if (end > n) {
            free(buf);
            fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "informational overrun", sent, 0, 0, 0, 0, 0, 0);
            return -1;
          }
          memmove(buf, buf + end, n - (size_t)end);
          n -= (size_t)end;
          infos++;
          continue;
        }
        break;
      }
    }
    if (n >= CL_HDR) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "response headers too large", sent, 0, 0, 0, 0, 0, 0);
      return -1;
    }
    if (cap < n + 1024) {
      size_t nc = cap ? cap * 2 : 1024;
      uint8_t *np;
      if (nc > CL_HDR) nc = CL_HDR;
      if (nc <= n) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "response headers too large", sent, 0, 0, 0, 0, 0, 0);
        return -1;
      }
      np = (uint8_t *)realloc(buf, nc);
      if (!np) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "out of memory", sent, 0, 0, 0, 0, 0, 0);
        return -1;
      }
      buf = np;
      cap = nc;
    }
    {
      size_t g = 0;
      if (io_read_some(io, buf + n, cap - n, &g) < 0) {
        int err = io->err ? io->err : MURO_CLIENT_ERR_CLOSED;
        free(buf);
        fail_out(out, err, "reading response", sent, 0, 0, 0, 0, 0, 0);
        return -1;
      }
      if (g == 0) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_CLOSED, "connection closed before headers", sent, 0, 0, 0, 0, 0, 0);
        return -1;
      }
      n += g;
    }
  }
  code = resp_headCode(hr);
  end = resp_headEnd(hr);
  mode = resp_headBodyMode(hr);
  out->status = (int)code;
  {
    uint64_t fc = resp_headFieldCount(hr), i;
    muro__slice msg = S(buf, n);
    for (i = 0; i < fc; i++) {
      muro__slice nm = resp_headerName(msg, i);
      muro__slice vl = resp_headerValue(msg, i);
      if (add_hdr(out, nm.p, nm.n, vl.p, vl.n) < 0) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "out of memory", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
    }
    take_alts(out, resp_findHeader(msg, S("alt-svc", 7)));
  }
  if (mode == resp_muro__tag_BodyMode_bmNone) {
    if (end < n && io_pushback(io, buf + end, n - (size_t)end) < 0) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "pushback", sent, 0, 0, 0, 0, 0, 1);
      return -1;
    }
    free(buf);
    set_disp(out, sent, 0, 0, 0, 0, 0, 1);
    out->error = 0;
    out->error_msg = NULL;
    if (keep) *keep = resp_headKeep(hr) == resp_muro__tag_Keep_kKeep;
    return 0;
  }
  if (mode == resp_muro__tag_BodyMode_bmLength) {
    uint64_t cl = resp_headContentLength(hr);
    size_t have;
    if (!resp_headHasContentLength(hr) || cl > CL_BODY || end > n) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "content-length", sent, 0, 0, 0, 0, 0, 1);
      return -1;
    }
    have = n - (size_t)end;
    if (have > cl) {
      if (io_pushback(io, buf + end + (size_t)cl, have - (size_t)cl) < 0) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "pushback", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
      have = (size_t)cl;
    }
    out->body = (uint8_t *)malloc(cl ? (size_t)cl : 1);
    if (!out->body) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "out of memory", sent, 0, 0, 0, 0, 0, 1);
      return -1;
    }
    if (have) memcpy(out->body, buf + end, have);
    out->body_len = have;
    free(buf);
    buf = NULL;
    while (out->body_len < cl) {
      size_t g = 0;
      if (io_read_some(io, out->body + out->body_len, (size_t)cl - out->body_len, &g) < 0) {
        fail_out(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "reading body", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
      if (g == 0) {
        fail_out(out, MURO_CLIENT_ERR_CLOSED, "body short", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
      out->body_len += g;
    }
    set_disp(out, sent, 0, 0, 0, 0, 0, 1);
    out->error = 0;
    out->error_msg = NULL;
    if (keep) *keep = resp_headKeep(hr) == resp_muro__tag_Keep_kKeep;
    return 0;
  }
  if (mode == resp_muro__tag_BodyMode_bmChunked) {
    resp_Ck ck = resp_chunkStart();
    size_t pos = (size_t)end;
    size_t bcap = 0;
    if (end > n) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "chunk offset", sent, 0, 0, 0, 0, 0, 1);
      return -1;
    }
    while (!resp_ckIsDone(ck)) {
      resp_ChunkStep cs;
      resp_ChunkStatus cst;
      uint64_t used, doff, dlen;
      if (resp_ckIsBad(ck)) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "chunked body", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
      if (pos >= n) {
        size_t g = 0;
        if (cap < n + 1024) {
          size_t nc = cap ? cap * 2 : 2048;
          uint8_t *np;
          if (nc > CL_HDR + CL_BODY) nc = CL_HDR + CL_BODY;
          if (nc <= n) {
            free(buf);
            fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "chunked too large", sent, 0, 0, 0, 0, 0, 1);
            return -1;
          }
          np = (uint8_t *)realloc(buf, nc);
          if (!np) {
            free(buf);
            fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "out of memory", sent, 0, 0, 0, 0, 0, 1);
            return -1;
          }
          buf = np;
          cap = nc;
        }
        if (io_read_some(io, buf + n, cap - n, &g) < 0 || g == 0) {
          free(buf);
          fail_out(out, g == 0 ? MURO_CLIENT_ERR_CLOSED : io->err, "chunked read", sent, 0, 0, 0, 0, 0, 1);
          return -1;
        }
        n += g;
      }
      cs = resp_chunkNextDefault(ck, S(buf + pos, n - pos));
      cst = resp_stepStatus(cs);
      used = resp_stepConsumed(cs);
      doff = resp_stepDataOff(cs);
      dlen = resp_stepDataLen(cs);
      if (used > n - pos) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "chunk consumed", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
      if (cst == resp_muro__tag_ChunkStatus_ckData) {
        if (doff > used || dlen > used - doff ||
            append_body(&out->body, &out->body_len, &bcap, buf + pos + (size_t)doff, (size_t)dlen) < 0) {
          free(buf);
          fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "chunk data", sent, 0, 0, 0, 0, 0, 1);
          return -1;
        }
      } else if (cst == resp_muro__tag_ChunkStatus_ckBad) {
        free(buf);
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "chunked body", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
      pos += (size_t)used;
      ck = resp_stepNext(cs);
      if (cst == resp_muro__tag_ChunkStatus_ckDone) break;
    }
    if (pos < n && io_pushback(io, buf + pos, n - pos) < 0) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "pushback", sent, 0, 0, 0, 0, 0, 1);
      return -1;
    }
    free(buf);
    set_disp(out, sent, 0, 0, 0, 0, 0, 1);
    out->error = 0;
    out->error_msg = NULL;
    if (keep) *keep = resp_headKeep(hr) == resp_muro__tag_Keep_kKeep;
    return 0;
  }
  /* close-delimited */
  {
    size_t bcap = 0;
    if (end > n) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "close offset", sent, 0, 0, 0, 0, 0, 1);
      return -1;
    }
    if (append_body(&out->body, &out->body_len, &bcap, buf + end, n - (size_t)end) < 0) {
      free(buf);
      fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "body too large", sent, 0, 0, 0, 0, 0, 1);
      return -1;
    }
    free(buf);
    for (;;) {
      uint8_t tmp[2048];
      size_t g = 0;
      if (io_read_some(io, tmp, sizeof tmp, &g) < 0) {
        /* ECONNRESET and other recv failures are not a clean end.
           A peer close is g == 0 below. */
        fail_out(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "reading body", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
      if (g == 0) break;
      if (append_body(&out->body, &out->body_len, &bcap, tmp, g) < 0) {
        fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "body too large", sent, 0, 0, 0, 0, 0, 1);
        return -1;
      }
    }
    set_disp(out, sent, 0, 0, 0, 0, 0, 1);
    out->error = 0;
    out->error_msg = NULL;
    if (keep) *keep = resp_headKeep(hr) == resp_muro__tag_Keep_kKeep;
    return 0;
  }
}

static int wr_piece(Io *io, int *sent, const void *p, size_t n) {
  size_t wrote = 0;
  int rc;
  if (!n) return 0;
  rc = io_write(io, (const uint8_t *)p, n, &wrote);
  if (wrote) *sent = 1;
  return rc;
}

static int write_h1(Io *io, int *sent, const char *method, const char *target, creq_TargetKind tk,
                    const char *hosthdr, const MuroClientHeader *hs, size_t nh, const uint8_t *body,
                    size_t blen) {
  char clbuf[32];
  uint64_t width, i;
  creq_BodyPlan plan;
  if (!creq_methodOk(S(method, strlen(method))) || !creq_targetOk(tk, S(target, strlen(target)))) return -2;
  plan = creq_bodyPlan(blen ? 1 : 0, 0, 0, 0);
  if (plan == creq_muro__tag_BodyPlan_bpReject) return -2;
  if (wr_piece(io, sent, method, strlen(method)) < 0) return -1;
  if (wr_piece(io, sent, " ", 1) < 0) return -1;
  if (wr_piece(io, sent, target, strlen(target)) < 0) return -1;
  if (wr_piece(io, sent, " HTTP/1.1\r\nHost: ", 17) < 0) return -1;
  if (wr_piece(io, sent, hosthdr, strlen(hosthdr)) < 0) return -1;
  if (wr_piece(io, sent, "\r\n", 2) < 0) return -1;
  if (blen || plan == creq_muro__tag_BodyPlan_bpLength) {
    width = creq_clWidth((uint64_t)blen);
    if (width == 0 || width >= sizeof clbuf) return -2;
    for (i = 0; i < width; i++) clbuf[i] = (char)creq_clDigit((uint64_t)blen, i);
    clbuf[width] = 0;
    if (wr_piece(io, sent, "Content-Length: ", 16) < 0) return -1;
    if (wr_piece(io, sent, clbuf, (size_t)width) < 0) return -1;
    if (wr_piece(io, sent, "\r\n", 2) < 0) return -1;
  }
  for (i = 0; i < nh; i++) {
    const char *name = hs[i].name;
    const char *val = hs[i].value ? hs[i].value : "";
    if (!creq_callerHeaderOk(S(name, strlen(name))) || !creq_headerValueOk(S(val, strlen(val)))) return -2;
    if (wr_piece(io, sent, name, strlen(name)) < 0) return -1;
    if (wr_piece(io, sent, ": ", 2) < 0) return -1;
    if (wr_piece(io, sent, val, strlen(val)) < 0) return -1;
    if (wr_piece(io, sent, "\r\n", 2) < 0) return -1;
  }
  /* HTTP/1.1 persistence is the default. creq rejects a caller Connection
     header, so the host does not emit one. */
  if (wr_piece(io, sent, "\r\n", 2) < 0) return -1;
  if (blen && wr_piece(io, sent, body, blen) < 0) return -1;
  return 0;
}

static int name_eq(const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
  size_t i;
  if (an != bn) return 0;
  for (i = 0; i < an; i++) {
    uint8_t ca = a[i], cb = b[i];
    if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb - 'A' + 'a');
    if (ca != cb) return 0;
  }
  return 1;
}

static int ip_text(const uint8_t *p, size_t n, char *dst, size_t cap) {
  int k;
  if (n == 4) {
    k = snprintf(dst, cap, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
  } else if (n == 16) {
    k = snprintf(dst, cap, "%x:%x:%x:%x:%x:%x:%x:%x", (p[0] << 8) | p[1], (p[2] << 8) | p[3],
                 (p[4] << 8) | p[5], (p[6] << 8) | p[7], (p[8] << 8) | p[9], (p[10] << 8) | p[11],
                 (p[12] << 8) | p[13], (p[14] << 8) | p[15]);
  } else {
    return -1;
  }
  return (k < 0 || (size_t)k >= cap) ? -1 : 0;
}

/* int length of an ASN.1 string. OpenSSL 4.1 deprecates
   ASN1_STRING_length (int) and adds ASN1_STRING_get_length (size_t),
   which returns 0 when the length is negative. 4.1.0 is 0x40100000L
   in the 0xMNN00PP0L version layout. A value above INT_MAX becomes -1
   so callers keep the existing int comparison. */
static int asn1_string_len(const ASN1_STRING *s) {
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
  size_t n = ASN1_STRING_get_length(s);
  if (n > (size_t)INT_MAX) return -1;
  return (int)n;
#else
  return ASN1_STRING_length(s);
#endif
}

/* First commonName for the caller: buf_len >= 2 and a non-negative
   stored length. lastpos -1 searches from the start, so the first CN
   is used when several are present. Copies at most buf_len - 1 bytes,
   writes a trailing NUL, and returns the byte count, 0 for an empty
   value, or -1 when the CN is absent. An embedded NUL is payload, and
   a non-string value is still bounded by that copy limit. */
static int subject_cn(const X509_NAME *name, char *buf, size_t buf_len) {
  int idx, sl, ncopy;
  const X509_NAME_ENTRY *ent;
  const ASN1_STRING *data;
  const unsigned char *bytes;

  if (!name || !buf || buf_len < 2 || buf_len > (size_t)INT_MAX) return -1;
  /* 1.1.1 takes a non-const X509_NAME *. 3.x and 4.x take const. */
  idx = X509_NAME_get_index_by_NID((X509_NAME *)name, NID_commonName, -1);
  if (idx < 0) return -1;
  ent = X509_NAME_get_entry(name, idx);
  if (!ent) return -1;
  data = X509_NAME_ENTRY_get_data(ent);
  if (!data) return -1;
  sl = asn1_string_len(data);
  if (sl < 0) return -1;
  ncopy = sl;
  if ((size_t)ncopy >= buf_len) ncopy = (int)(buf_len - 1);
  if (ncopy > 0) {
    bytes = ASN1_STRING_get0_data(data);
    if (!bytes) return -1;
    memcpy(buf, bytes, (size_t)ncopy);
  }
  buf[ncopy] = 0;
  return ncopy;
}

static int tls_names_ok(SSL *ssl, const char *host, int v6, uint64_t sch) {
  X509 *cert;
  GENERAL_NAMES *names;
  npx_Addr host_addr;
  tlsn_HostKind kind;
  int saw_dns = 0, dns_ok = 0, ip_ok = 0, cn_ok = 0, i, n;
  char cn[256];
  int cn_n;
  long vr;
  tlsn_SchemeK sk;
  tlsn_Verdict verdict;
  int verified;
  (void)sch;
  vr = SSL_get_verify_result(ssl);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  cert = SSL_get1_peer_certificate(ssl);
#else
  cert = SSL_get_peer_certificate(ssl);
#endif
  host_addr = npx_classify(S(host, strlen(host)));
  kind = tls_kind_of(npx_addrKind(host_addr));
  if (cert && vr == X509_V_OK) {
    names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (names) {
      n = sk_GENERAL_NAME_num(names);
      for (i = 0; i < n; i++) {
        GENERAL_NAME *gn = sk_GENERAL_NAME_value(names, i);
        if (!gn) continue;
        if (gn->type == GEN_DNS && gn->d.dNSName) {
          const uint8_t *s = ASN1_STRING_get0_data(gn->d.dNSName);
          int sl = asn1_string_len(gn->d.dNSName);
          saw_dns = 1;
          if (sl > 0 && s && tlsn_dnsMatch(S(s, (size_t)sl), S(host, strlen(host)))) dns_ok = 1;
        } else if (gn->type == GEN_IPADD && gn->d.iPAddress) {
          const uint8_t *s = ASN1_STRING_get0_data(gn->d.iPAddress);
          int sl = asn1_string_len(gn->d.iPAddress);
          char text[80];
          npx_Addr san;
          if (sl > 0 && s && ip_text(s, (size_t)sl, text, sizeof text) == 0) {
            san = npx_classify(S(text, strlen(text)));
            if (npx_addrEq(npx_addrKind(host_addr), npx_addrHi(host_addr), npx_addrLo(host_addr), san))
              ip_ok = 1;
          }
        }
      }
      GENERAL_NAMES_free(names);
    }
    if (!saw_dns) {
      cn_n = subject_cn(X509_get_subject_name(cert), cn, sizeof cn);
      if (cn_n > 0 && tlsn_dnsMatch(S(cn, (size_t)cn_n), S(host, strlen(host)))) cn_ok = 1;
    }
  }
  if (cert) X509_free(cert);
  verdict = tlsn_verify(kind, saw_dns ? 1 : 0, dns_ok ? 1 : 0, ip_ok ? 1 : 0, cn_ok ? 1 : 0);
  verified = (vr == X509_V_OK) && verdict == tlsn_muro__tag_Verdict_tvOk;
  sk = sch == 2 ? tlsn_muro__tag_SchemeK_skHttps
                : sch == 1 ? tlsn_muro__tag_SchemeK_skHttp : tlsn_muro__tag_SchemeK_skOther;
  if (!tlsn_maySend(sk, verified ? 1 : 0)) return 0;
  (void)v6;
  return verified || sch != 2;
}

static int tls_handshake(Io *io, const MuroClientConfig *cfg, const char *host, int v6, uint64_t sch,
                         int *verified) {
  const unsigned char both[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  const unsigned char only[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
  SSL *ssl;
  npx_Addr addr;
  *verified = 0;
  io->ctx = SSL_CTX_new(TLS_client_method());
  if (!io->ctx) {
    ERR_clear_error();
    io->err = MURO_CLIENT_ERR_TLS;
    return -1;
  }
  SSL_CTX_set_min_proto_version(io->ctx, TLS1_2_VERSION);
  SSL_CTX_set_verify(io->ctx, SSL_VERIFY_PEER, NULL);
  if (cfg->ca_file || cfg->ca_path) {
    if (SSL_CTX_load_verify_locations(io->ctx, cfg->ca_file, cfg->ca_path) != 1) {
      ERR_clear_error();
      io->err = MURO_CLIENT_ERR_TLS;
      return -1;
    }
  } else if (SSL_CTX_set_default_verify_paths(io->ctx) != 1) {
    ERR_clear_error();
    io->err = MURO_CLIENT_ERR_TLS;
    return -1;
  }
  ssl = SSL_new(io->ctx);
  if (!ssl) {
    ERR_clear_error();
    io->err = MURO_CLIENT_ERR_TLS;
    return -1;
  }
  io->ssl = ssl;
  SSL_set_fd(ssl, io->fd);
  if (cfg->alpn_http11_only) SSL_set_alpn_protos(ssl, only, sizeof only);
  else SSL_set_alpn_protos(ssl, both, sizeof both);
  addr = npx_classify(S(host, strlen(host)));
  if (npx_addrKind(addr) == 1) {
    char sni[512];
    size_t L = strlen(host);
    if (L >= sizeof sni) L = sizeof sni - 1;
    memcpy(sni, host, L);
    sni[L] = 0;
    if (L && sni[L - 1] == '.') sni[L - 1] = 0;
    SSL_set_tlsext_host_name(ssl, sni);
  }
  ERR_clear_error();
  for (;;) {
    int r = SSL_connect(ssl);
    int e;
    if (r == 1) break;
    e = SSL_get_error(ssl, r);
    if (e == SSL_ERROR_WANT_READ) {
      if (wait_fd(io, 0) < 0) return -1;
      continue;
    }
    if (e == SSL_ERROR_WANT_WRITE) {
      if (wait_fd(io, 1) < 0) return -1;
      continue;
    }
    ERR_clear_error();
    io->err = MURO_CLIENT_ERR_TLS;
    return -1;
  }
  if (!tls_names_ok(ssl, host, v6, sch)) {
    ERR_clear_error();
    io->err = SSL_get_verify_result(ssl) == X509_V_OK ? MURO_CLIENT_ERR_UNVERIFIED : MURO_CLIENT_ERR_TLS;
    return -1;
  }
  ERR_clear_error();
  *verified = 1;
  (void)v6;
  return 0;
}

static int alpn_proto(SSL *ssl) {
  const unsigned char *p = NULL;
  unsigned int n = 0;
  if (!ssl) return 1;
  SSL_get0_alpn_selected(ssl, &p, &n);
  if (n == 2 && p && p[0] == 'h' && p[1] == '2') return 2;
  return 1;
}

static int apply_stream(h2_StreamState *st, h2_Event ev, uint64_t sid) {
  h2_Fault f = h2_faultSid(*st, ev, h2_muro__tag_Role_roleClient, sid);
  if (f != h2_muro__tag_Fault_fNone) return -1;
  *st = h2_nextSid(*st, ev, h2_muro__tag_Role_roleClient, sid);
  return 0;
}

static int write_frame(Io *io, int *sent, int is_req, uint64_t len, uint64_t ty, uint64_t flags,
                       uint64_t sid, const uint8_t *payload) {
  uint8_t hdr[9];
  uint64_t i;
  size_t wrote = 0;
  for (i = 0; i < 9; i++) hdr[i] = h2_encOctet(len, ty, flags, sid, i);
  if (io_write(io, hdr, 9, &wrote) < 0) {
    if (is_req && wrote) *sent = 1;
    return -1;
  }
  if (is_req) *sent = 1;
  if (len && payload && io_write_all(io, payload, (size_t)len) < 0) return -1;
  return 0;
}

static int read_frame(Io *io, uint8_t **out, size_t *outn, uint64_t max_frame) {
  uint8_t hdr[9];
  uint64_t n;
  uint8_t *f;
  if (io_read_full(io, hdr, 9) < 0) return -1;
  n = h2_hdrLen(S(hdr, 9));
  if (n > max_frame) {
    io->err = MURO_CLIENT_ERR_PROTOCOL;
    return -1;
  }
  f = (uint8_t *)malloc(9 + (size_t)n);
  if (!f) {
    io->err = MURO_CLIENT_ERR_PROTOCOL;
    return -1;
  }
  memcpy(f, hdr, 9);
  if (n && io_read_full(io, f + 9, (size_t)n) < 0) {
    free(f);
    return -1;
  }
  *out = f;
  *outn = 9 + (size_t)n;
  return 0;
}

static int payload_of(uint64_t flags, const uint8_t *p, uint64_t len, int headers, size_t *off, size_t *n) {
  size_t o = 0, pad = 0;
  if (flags & h2_flagPadded()) {
    if (len < 1) return -1;
    pad = p[0];
    o = 1;
  }
  if (headers && (flags & h2_flagPriority())) o += (size_t)h2_prioNeed(h2_flagPriority());
  if (o + pad > (size_t)len) return -1;
  *off = o;
  *n = (size_t)len - o - pad;
  return 0;
}

static int h2_fail(MuroClientResponse *out, int err, const char *msg, int sent, uint64_t last_id,
                   uint64_t sid, int has_go, uint64_t rst, int rst_on, int terminal, uint8_t *frame,
                   uint8_t *block, MuroHpackTable *table) {
  free(frame);
  free(block);
  if (table) muro_hpack_table_free(table);
  fail_out(out, err, msg, sent, last_id, sid, has_go, rst, rst_on, terminal);
  return -1;
}

static void h2_signal_err(Io *io, int *sent, int conn, uint64_t sid, uint64_t code) {
  uint8_t p[8];
  if (conn) {
    p[0] = (uint8_t)((sid >> 24) & 0x7f);
    p[1] = (uint8_t)(sid >> 16);
    p[2] = (uint8_t)(sid >> 8);
    p[3] = (uint8_t)sid;
    p[4] = (uint8_t)(code >> 24);
    p[5] = (uint8_t)(code >> 16);
    p[6] = (uint8_t)(code >> 8);
    p[7] = (uint8_t)code;
    (void)write_frame(io, sent, 0, 8, (uint64_t)h2_muro__tag_FrameType_ftGoaway, 0, 0, p);
  } else {
    p[0] = (uint8_t)(code >> 24);
    p[1] = (uint8_t)(code >> 16);
    p[2] = (uint8_t)(code >> 8);
    p[3] = (uint8_t)code;
    (void)write_frame(io, sent, 0, 4, (uint64_t)h2_muro__tag_FrameType_ftRstStream, 0, sid, p);
  }
}

static int h2_flow_fail(Io *io, int *sent, int conn, uint64_t sid, uint64_t code, MuroClientResponse *out,
                        uint64_t last_id, int has_go, uint64_t rst, int rst_on, int terminal, uint8_t *frame,
                        uint8_t *block, MuroHpackTable *table) {
  h2_signal_err(io, sent, conn, sid, code);
  return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "flow control", *sent, last_id, sid, has_go, rst, rst_on,
                 terminal, frame, block, table);
}

static int apply_window(int64_t *w, uint64_t sid, uint64_t incr, uint64_t *code, int *is_conn) {
  h2sem_Win r = h2sem_windowUpdate(sid, *w, incr);
  if (h2sem_winClass(r) == h2sem_clsOkW()) {
    *w = h2sem_winValue(r);
    return 0;
  }
  if (code) *code = h2sem_winCode(r);
  if (is_conn) *is_conn = h2sem_winClass(r) == h2sem_clsConnW();
  return -1;
}

static int apply_initial(uint64_t *peer_init, int64_t *stream, uint64_t val, uint64_t *code) {
  h2sem_Win r = h2sem_initialUpdate(*peer_init, val, *stream);
  if (h2sem_winClass(r) != h2sem_clsOkW()) {
    if (code) *code = h2sem_winCode(r);
    return -1;
  }
  *stream = h2sem_winValue(r);
  *peer_init = val;
  return 0;
}

static int emit_wu(Io *io, int *sent, uint64_t sid, uint64_t incr) {
  uint8_t p[4];
  if (!incr) return 0;
  p[0] = (uint8_t)((incr >> 24) & 0x7f);
  p[1] = (uint8_t)(incr >> 16);
  p[2] = (uint8_t)(incr >> 8);
  p[3] = (uint8_t)incr;
  return write_frame(io, sent, 0, 4, (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate, 0, sid, p);
}

static int emit_recv_wu(Io *io, int *sent, uint64_t sid, h2sem_RecvAct ra) {
  if (emit_wu(io, sent, 0, h2sem_ractConnWu(ra)) < 0) return -1;
  if (emit_wu(io, sent, sid, h2sem_ractStreamWu(ra)) < 0) return -1;
  return 0;
}

/* Bytes already queued for read. A zero wait so the send loop can
   drain a WINDOW_UPDATE before it writes another DATA frame. */
static int io_readable(Io *io) {
  struct pollfd p;
  int r;
  if (io->push && io->push_off < io->push_n) return 1;
  if (io->ssl && SSL_pending(io->ssl) > 0) return 1;
  p.fd = io->fd;
  p.events = POLLIN;
  for (;;) {
    r = poll(&p, 1, 0);
    if (r < 0 && errno == EINTR) continue;
    break;
  }
  if (r > 0 && (p.revents & (POLLIN | POLLERR | POLLHUP))) return 1;
  return 0;
}

/* 1 when the peer has queued an unread byte. A connection reset reports
   the next write error first, while that byte (often RST_STREAM) is still
   readable. Peek does not consume it. */
static int io_pending(Io *io) {
  unsigned char b;
  ssize_t n;
  if (io->push && io->push_off < io->push_n) return 1;
  if (io->ssl) {
    int pr;
    if (SSL_pending(io->ssl) > 0) return 1;
    pr = SSL_peek(io->ssl, &b, 1);
    if (pr <= 0) ERR_clear_error();
    return pr > 0;
  }
  do n = recv(io->fd, &b, 1, MSG_PEEK);
  while (n < 0 && errno == EINTR);
  return n > 0;
}

static int take_content_length(const MuroHpackField *f, int n, uint64_t *has, uint64_t *len) {
  int i;
  *has = 0;
  *len = 0;
  for (i = 0; i < n; i++) {
    h2sem_Num num;
    if (!name_eq(f[i].name, f[i].nl, (const uint8_t *)"content-length", 14)) continue;
    num = h2sem_numOf(S(f[i].value, f[i].vl));
    if (!h2sem_numOk(num)) return -1;
    *has = 1;
    *len = h2sem_numVal(num);
  }
  return 0;
}

static int h2_exchange(Io *io, MuroClientResponse *out, const char *method, const char *scheme,
                       const char *authority, const char *path, const MuroClientHeader *hs, size_t nh,
                       const uint8_t *body, size_t blen, int rk) {
  h2_ConnPhase phase = h2_muro__tag_ConnPhase_cpNeedSettings;
  h2_StreamState sst = h2_muro__tag_StreamState_ssIdle;
  uint64_t expect = 0;
  uint64_t sid = 1;
  uint64_t max_frame = h2cl_maxFrameSizze();
  int64_t send_conn = h2sem_defaultWindow();
  int64_t send_stream = h2sem_defaultWindow();
  uint64_t peer_init = h2sem_defaultWindowWord();
  int64_t recv_conn = h2sem_defaultWindow();
  int64_t recv_stream = h2sem_defaultWindow();
  uint64_t recv_held = 0;
  uint64_t raise = h2sem_recvConnRaise((uint64_t)CL_BODY);
  int sent = 0, got_settings = 0, acked = 0;
  int has_go = 0, rst_on = 0, terminal = 0;
  int headers_sent = 0, stream_raised = 0, stream_wu_sent = 0, peer_reset = 0;
  int no_body = rk == (int)resp_muro__tag_ReqKind_rkHead;
  uint64_t last_id = 0, rst_code = 0;
  uint64_t has_len = 0, content_len = 0, got = 0;
  uint64_t wu_code = 0;
  int wu_conn = 0;
  int body_complete = 0;
  size_t body_off = 0, body_cap = 0;
  uint8_t *block = NULL;
  size_t block_n = 0, block_cap = 0;
  int block_open = 0, block_es = 0;
  uint64_t block_sid = 0;
  MuroHpackTable table;
  const char *names[CL_HDRS], *values[CL_HDRS];
  uint8_t enc[8192];
  size_t enc_n = 0;
  size_t i;
  muro__slice pre, settings;
  if (!h2cl_clientSidOk(sid)) {
    fail_out(out, MURO_CLIENT_ERR_PROTOCOL, "stream id", 0, 0, sid, 0, 0, 0, 0);
    return -1;
  }
  muro_hpack_table_init(&table, h2cl_headerTableSizze());
  pre = h2cl_clientPreface();
  settings = h2cl_settingsFrame();
  if (io_write_all(io, pre.p, pre.n) < 0 || io_write_all(io, settings.p, settings.n) < 0) {
    return h2_fail(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "preface", 0, 0, sid, 0, 0, 0, 0, NULL,
                   NULL, &table);
  }
  /* recvConnRaise lifts the receive window from the default 65535 to the
     8 MiB body budget. The same increment is sent on the stream after
     HEADERS. Neither frame is a request byte. */
  if (raise) {
    if (apply_window(&recv_conn, 0, raise, &wu_code, &wu_conn) < 0)
      return h2_flow_fail(io, &sent, wu_conn, sid, wu_code, out, 0, 0, 0, 0, 0, NULL, NULL, &table);
    if (emit_wu(io, &sent, 0, raise) < 0)
      return h2_fail(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "window", 0, 0, sid, 0, 0, 0, 0, NULL,
                     NULL, &table);
  }
  sent = 0;
  for (i = 0; i < nh && i < CL_HDRS; i++) {
    names[i] = hs[i].name;
    values[i] = hs[i].value ? hs[i].value : "";
  }
  if (muro_hpack_encode_request(enc, sizeof enc, &enc_n, method, scheme, authority, path, names, values,
                                (int)nh) < 0) {
    return h2_fail(out, MURO_CLIENT_ERR_REQUEST, "hpack encode", 0, 0, sid, 0, 0, 0, 0, NULL, NULL, &table);
  }
  if (!raise) stream_wu_sent = 1;
  while (!body_complete && !peer_reset) {
    uint8_t *frame = NULL;
    size_t flen = 0;
    int do_read = 0;
    if (got_settings && !acked) {
      if (write_frame(io, &sent, 0, 0, h2_muro__tag_FrameType_ftSettings, h2_flagAck(), 0, NULL) < 0) {
        return h2_fail(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "settings ack", sent, last_id, sid,
                       has_go, rst_code, rst_on, terminal, NULL, block, &table);
      }
      acked = 1;
    }
    if (!got_settings || !acked || io_readable(io)) {
      do_read = 1;
    } else if (!headers_sent) {
      uint64_t fl = h2_flagEndHeaders();
      h2_Event ev;
      if (blen == 0) fl |= h2_flagEndStream();
      ev = blen == 0 ? h2_muro__tag_Event_evSendHeadersEnd : h2_muro__tag_Event_evSendHeaders;
      if (enc_n > max_frame || apply_stream(&sst, ev, sid) < 0 ||
          write_frame(io, &sent, 1, enc_n, h2_muro__tag_FrameType_ftHeaders, fl, sid, enc) < 0) {
        return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "request headers", sent, last_id, sid, has_go, rst_code,
                       rst_on, terminal, NULL, block, &table);
      }
      headers_sent = 1;
      /* WINDOW_UPDATE is legal in half-closed (local). An idle stream is not. */
      if (!stream_raised && raise) {
        if (apply_window(&recv_stream, sid, raise, &wu_code, &wu_conn) < 0)
          return h2_flow_fail(io, &sent, wu_conn, sid, wu_code, out, last_id, has_go, rst_code, rst_on,
                              terminal, NULL, block, &table);
        stream_raised = 1;
      }
    } else if (body_off < blen && stream_wu_sent) {
      uint64_t room = h2sem_sendable(send_conn, send_stream, max_frame);
      if (room > 0) {
        size_t remain = blen - body_off;
        size_t chunk;
        int last;
        h2sem_Acct acct;
        h2_Event dev;
        if (room > remain) room = remain;
        chunk = (size_t)room;
        last = body_off + chunk == blen;
        acct = h2sem_dataSend(send_conn, send_stream, max_frame, room);
        if (h2sem_acctClass(acct) != h2sem_clsOkW()) {
          return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "send window", 1, last_id, sid, has_go, rst_code,
                         rst_on, terminal, NULL, block, &table);
        }
        dev = last ? h2_muro__tag_Event_evSendDataEnd : h2_muro__tag_Event_evSendData;
        if (apply_stream(&sst, dev, sid) < 0 ||
            write_frame(io, &sent, 1, chunk, h2_muro__tag_FrameType_ftData, last ? h2_flagEndStream() : 0, sid,
                        body + body_off) < 0) {
          return h2_fail(out, io->err ? io->err : MURO_CLIENT_ERR_PROTOCOL, "request body", 1, last_id, sid,
                         has_go, rst_code, rst_on, terminal, NULL, block, &table);
        }
        send_conn = h2sem_acctConn(acct);
        send_stream = h2sem_acctStream(acct);
        body_off += chunk;
        continue;
      }
      /* Window is exhausted. Block in read_frame for a peer WINDOW_UPDATE. */
      do_read = 1;
    } else if (stream_wu_sent) {
      do_read = 1;
    }
    /* The stream WINDOW_UPDATE is not a request byte. If the peer has already
       queued RST_STREAM and then closed, the write fails with EPIPE while that
       frame is still readable. Read it and report rst_stream. */
    if (headers_sent && !stream_wu_sent && !do_read) {
      if (io_readable(io)) {
        do_read = 1;
      } else if (emit_wu(io, &sent, sid, raise) < 0) {
        if (!io_pending(io))
          return h2_fail(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "window", sent, last_id, sid, has_go,
                         rst_code, rst_on, terminal, NULL, block, &table);
        io->err = 0;
        do_read = 1;
      } else {
        stream_wu_sent = 1;
        continue;
      }
    }
    if (!do_read) continue;
    if (read_frame(io, &frame, &flen, max_frame) < 0) {
      int err = io->err ? io->err : MURO_CLIENT_ERR_CLOSED;
      int term = terminal;
      if (!sent) term = 0;
      return h2_fail(out, err, "reading frame", sent, last_id, sid, has_go, rst_code, rst_on, term, frame, block,
                     &table);
    }
    {
      h2_Verdict verd =
          h2_checkFramePhase(S(frame, flen), max_frame, h2_muro__tag_Role_roleClient, expect, phase);
      h2_Class cls = h2_classOf(verd);
      uint64_t ty = h2_hdrType(S(frame, 9));
      uint64_t flags = h2_hdrFlags(S(frame, 9));
      uint64_t fsid = h2_hdrSid(S(frame, 9));
      uint64_t plen = h2_hdrLen(S(frame, 9));
      const uint8_t *pay = frame + 9;
      if (cls == h2_muro__tag_Class_clsConn || cls == h2_muro__tag_Class_clsStream ||
          cls == h2_muro__tag_Class_clsMore) {
        return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "frame rejected", sent, last_id, sid, has_go, rst_code,
                       rst_on, terminal, frame, block, &table);
      }
      phase = h2_nextPhase(phase, ty, flags);
      expect = h2_nextExpect(ty, flags, fsid, expect);
      if (ty == h2_muro__tag_FrameType_ftSettings && !(flags & h2_flagAck())) {
        size_t o;
        got_settings = 1;
        for (o = 0; o + 6 <= (size_t)plen; o += 6) {
          unsigned id = ((unsigned)pay[o] << 8) | pay[o + 1];
          uint64_t val = h2_be32(pay[o + 2], pay[o + 3], pay[o + 4], pay[o + 5]);
          if (id == 4 && apply_initial(&peer_init, &send_stream, val, &wu_code) < 0) {
            return h2_flow_fail(io, &sent, 1, sid, wu_code, out, last_id, has_go, rst_code, rst_on, terminal,
                                frame, block, &table);
          }
          if (id == 5 && val >= 16384 && val <= 16777215) max_frame = val;
        }
      } else if (ty == h2_muro__tag_FrameType_ftPing && !(flags & h2_flagAck())) {
        if (plen == 8 &&
            write_frame(io, &sent, 0, 8, h2_muro__tag_FrameType_ftPing, h2_flagAck(), 0, pay) < 0) {
          return h2_fail(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "ping", sent, last_id, sid, has_go,
                         rst_code, rst_on, terminal, frame, block, &table);
        }
      } else if (ty == h2_muro__tag_FrameType_ftWindowUpdate && plen >= 4) {
        uint64_t inc = h2_be31(pay[0], pay[1], pay[2], pay[3]);
        if (fsid == 0) {
          if (apply_window(&send_conn, 0, inc, &wu_code, &wu_conn) < 0)
            return h2_flow_fail(io, &sent, wu_conn, sid, wu_code, out, last_id, has_go, rst_code, rst_on,
                                terminal, frame, block, &table);
        } else if (fsid == sid) {
          if (apply_window(&send_stream, sid, inc, &wu_code, &wu_conn) < 0)
            return h2_flow_fail(io, &sent, wu_conn, sid, wu_code, out, last_id, has_go, rst_code, rst_on,
                                terminal, frame, block, &table);
        } else {
          h2_signal_err(io, &sent, 1, sid, (uint64_t)h2_muro__tag_ErrCode_protocolError);
          return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "protocol", sent, last_id, sid, has_go, rst_code, rst_on,
                         terminal, frame, block, &table);
        }
      } else if (ty == h2_muro__tag_FrameType_ftGoaway && plen >= 8) {
        has_go = 1;
        last_id = h2_be31(pay[0], pay[1], pay[2], pay[3]);
        if (!terminal && sent && last_id < sid) {
          return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "goaway", sent, last_id, sid, 1, rst_code, rst_on, 0,
                         frame, block, &table);
        }
      } else if (ty == h2_muro__tag_FrameType_ftRstStream && plen >= 4 && fsid == sid) {
        rst_on = 1;
        rst_code = h2_be32(pay[0], pay[1], pay[2], pay[3]);
        apply_stream(&sst, h2_muro__tag_Event_evRecvRst, sid);
        peer_reset = 1;
      } else if (ty == h2_muro__tag_FrameType_ftHeaders || ty == h2_muro__tag_FrameType_ftContinuation) {
        size_t off = 0, pn = 0;
        int headers = ty == h2_muro__tag_FrameType_ftHeaders;
        if (headers) {
          if (block_open) {
            return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "header block", sent, last_id, sid, has_go, rst_code,
                           rst_on, terminal, frame, block, &table);
          }
          block_open = 1;
          block_es = (flags & h2_flagEndStream()) ? 1 : 0;
          block_sid = fsid;
          if (fsid == sid) {
            h2_Event ev = (flags & h2_flagEndStream()) ? h2_muro__tag_Event_evRecvHeadersEnd
                                                       : h2_muro__tag_Event_evRecvHeaders;
            if (apply_stream(&sst, ev, sid) < 0) {
              return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "stream state", sent, last_id, sid, has_go, rst_code,
                             rst_on, terminal, frame, block, &table);
            }
          }
        }
        if (payload_of(flags, pay, plen, headers, &off, &pn) < 0 ||
            verdict_bad_local(h2_checkHeaderBlockDefault(block_n, pn))) {
          return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "header block", sent, last_id, sid, has_go, rst_code,
                         rst_on, terminal, frame, block, &table);
        }
        if (pn > block_cap - block_n) {
          size_t nc = block_cap ? block_cap * 2 : 256;
          uint8_t *np;
          while (nc < block_n + pn) nc *= 2;
          if (nc > h2cl_maxHeaderBlock()) {
            return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "header block", sent, last_id, sid, has_go, rst_code,
                           rst_on, terminal, frame, block, &table);
          }
          np = (uint8_t *)realloc(block, nc);
          if (!np) {
            return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "out of memory", sent, last_id, sid, has_go, rst_code,
                           rst_on, terminal, frame, block, &table);
          }
          block = np;
          block_cap = nc;
        }
        if (pn) memcpy(block + block_n, pay + off, pn);
        block_n += pn;
        if (flags & h2_flagEndHeaders()) {
          if (block_sid == sid) {
            MuroHpackField fields[128];
            int fn = 0, status = 0, endst = block_es;
            int dec = muro_hpack_decode_response(&table, block, block_n, endst, fields, 128, &fn, &status);
            int hi;
            int bad_len = 0;
            if (dec != 0 || status < 100) {
              muro_hpack_fields_free(fields, fn);
              return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "response headers", sent, last_id, sid, has_go,
                             rst_code, rst_on, terminal, frame, block, &table);
            }
            if (status >= 200 || endst) {
              for (hi = 0; hi < fn; hi++) {
                if (add_hdr(out, fields[hi].name, fields[hi].nl, fields[hi].value, fields[hi].vl) < 0) {
                  muro_hpack_fields_free(fields, fn);
                  return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "out of memory", sent, last_id, sid, has_go,
                                 rst_code, rst_on, 1, frame, block, &table);
                }
                if (name_eq(fields[hi].name, fields[hi].nl, (const uint8_t *)"alt-svc", 7))
                  take_alts(out, S(fields[hi].value, fields[hi].vl));
              }
              out->status = status;
              terminal = 1;
              if (status == 204 || status == 304) no_body = 1;
              if (take_content_length(fields, fn, &has_len, &content_len) < 0) bad_len = 1;
            }
            muro_hpack_fields_free(fields, fn);
            if (bad_len) {
              return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "content-length", sent, last_id, sid, has_go,
                             rst_code, rst_on, terminal, frame, block, &table);
            }
            if (endst) {
              uint64_t fault = h2sem_finishStream(no_body ? 0 : has_len, content_len, got);
              if (fault) {
                h2_signal_err(io, &sent, 0, sid, h2sem_faultCode(fault));
                return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "content-length", sent, last_id, sid, has_go,
                               rst_code, rst_on, terminal, frame, block, &table);
              }
              body_complete = 1;
            }
          }
          block_n = 0;
          block_open = 0;
        }
      } else if (ty == h2_muro__tag_FrameType_ftData && fsid == sid) {
        size_t off = 0, pn = 0;
        int es = (flags & h2_flagEndStream()) ? 1 : 0;
        h2_Event ev = es ? h2_muro__tag_Event_evRecvDataEnd : h2_muro__tag_Event_evRecvData;
        h2sem_RecvAct ra;
        uint64_t rcls;
        uint64_t keep;
        if (payload_of(flags, pay, plen, 0, &off, &pn) < 0) {
          return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "response data", sent, last_id, sid, has_go, rst_code,
                         rst_on, terminal, frame, block, &table);
        }
        keep = (!no_body && pn > 0) ? 1 : 0;
        ra = h2sem_recvData(recv_conn, recv_stream, recv_held, plen, (uint64_t)pn, keep, (uint64_t)es);
        rcls = h2sem_ractClass(ra);
        if (rcls == h2sem_clsConnW() || rcls == h2sem_clsStreamW()) {
          return h2_flow_fail(io, &sent, rcls == h2sem_clsConnW(), sid, h2sem_ractCode(ra), out, last_id, has_go,
                              rst_code, rst_on, terminal, frame, block, &table);
        }
        if (no_body && pn > 0) {
          h2_signal_err(io, &sent, 0, sid, (uint64_t)h2_muro__tag_ErrCode_protocolError);
          return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "response data", sent, last_id, sid, has_go, rst_code,
                         rst_on, terminal, frame, block, &table);
        }
        recv_conn = h2sem_ractConn(ra);
        recv_stream = h2sem_ractStream(ra);
        recv_held = h2sem_ractHeld(ra);
        if (emit_recv_wu(io, &sent, sid, ra) < 0) {
          if (!io_pending(io))
            return h2_fail(out, io->err ? io->err : MURO_CLIENT_ERR_CLOSED, "window", sent, last_id, sid, has_go,
                           rst_code, rst_on, terminal, frame, block, &table);
          /* The DATA frame is in hand. A queued RST_STREAM decides the result. */
          io->err = 0;
        }
        if (!no_body) {
          h2sem_Body b = h2sem_dataStep(has_len, content_len, got, (uint64_t)pn);
          if (h2sem_bodyFault(b)) {
            h2_signal_err(io, &sent, 0, sid, h2sem_faultCode(h2sem_bodyFault(b)));
            return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "content-length", sent, last_id, sid, has_go, rst_code,
                           rst_on, terminal, frame, block, &table);
          }
          got = h2sem_bodyGot(b);
          if (pn && append_body(&out->body, &out->body_len, &body_cap, pay + off, pn) < 0) {
            return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "body too large", sent, last_id, sid, has_go, rst_code,
                           rst_on, terminal, frame, block, &table);
          }
        }
        if (apply_stream(&sst, ev, sid) < 0) {
          return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "response data", sent, last_id, sid, has_go, rst_code,
                         rst_on, terminal, frame, block, &table);
        }
        if (es) {
          uint64_t fault = h2sem_finishStream(no_body ? 0 : has_len, content_len, got);
          if (fault) {
            h2_signal_err(io, &sent, 0, sid, h2sem_faultCode(fault));
            return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "content-length", sent, last_id, sid, has_go, rst_code,
                           rst_on, terminal, frame, block, &table);
          }
          body_complete = 1;
        }
      }
      free(frame);
      if (has_go && !terminal && last_id < sid) {
        return h2_fail(out, MURO_CLIENT_ERR_PROTOCOL, "goaway", sent, last_id, sid, 1, rst_code, rst_on, 0, NULL,
                       block, &table);
      }
    }
  }
  free(block);
  muro_hpack_table_free(&table);
  if (!body_complete) {
    fail_out(out, MURO_CLIENT_ERR_PROTOCOL, rst_on ? "rst_stream" : "truncated body", sent, last_id, sid, has_go,
             rst_code, rst_on, terminal ? 1 : 0);
    return -1;
  }
  set_disp(out, sent, last_id, sid, has_go, rst_code, rst_on, terminal ? 1 : 0);
  out->error = 0;
  out->proto = 2;
  return 0;
}

/* Local wrapper so the H2 loop can name the check without a static clash. */
static int verdict_bad_local(h2_Verdict v) {
  h2_Class c = h2_classOf(v);
  return c != h2_muro__tag_Class_clsOk && c != h2_muro__tag_Class_clsIgnore;
}

static void clear_headers(MuroClientResponse *out) {
  size_t i;
  for (i = 0; i < out->header_count; i++) {
    free(out->header_names[i]);
    free(out->header_values[i]);
  }
  free(out->header_names);
  free(out->header_values);
  out->header_names = NULL;
  out->header_values = NULL;
  out->header_count = 0;
  free(out->body);
  out->body = NULL;
  out->body_len = 0;
  out->status = 0;
  out->alt_clear = 0;
  out->alt_count = 0;
  out->alt_proto[0] = 0;
  out->alt_port = 0;
}

static int open_fresh(Io *io, const MuroClientConfig *cfg, MuroClientResponse *out, npx_Route route,
                      const char *host, uint64_t port, int v6, uint64_t sch, const char *phost,
                      uint64_t pport, int *sent) {
  int verified = 0;
  if (route != npx_muro__tag_Route_rtDirect) {
    if (tcp_connect(io, phost, pport) < 0) {
      fail_out(out, io->err ? io->err : MURO_CLIENT_ERR_PROXY, "proxy connect", 0, 0, 0, 0, 0, 0, 0);
      io_close(io);
      return -1;
    }
  } else if (tcp_connect(io, host, port) < 0) {
    fail_out(out, io->err ? io->err : MURO_CLIENT_ERR_CONNECT, "connect", 0, 0, 0, 0, 0, 0, 0);
    io_close(io);
    return -1;
  }
  if (route == npx_muro__tag_Route_rtConnect) {
    char cauth[640];
    MuroClientResponse tun;
    memset(&tun, 0, sizeof tun);
    if (fmt_authority(cauth, sizeof cauth, host, v6, port) < 0 ||
        !creq_authorityOk(S(cauth, strlen(cauth)))) {
      fail_out(out, MURO_CLIENT_ERR_PROXY, "connect target", 0, 0, 0, 0, 0, 0, 0);
      io_close(io);
      return -1;
    }
    if (write_h1(io, sent, "CONNECT", cauth, creq_muro__tag_TargetKind_tkAuthority, cauth, NULL, 0, NULL,
                 0) < 0) {
      fail_out(out, io->err ? io->err : MURO_CLIENT_ERR_PROXY, "connect", 0, 0, 0, 0, 0, 0, 0);
      muro_client_response_free(&tun);
      io_close(io);
      return -1;
    }
    /* CONNECT bytes are not the origin request. */
    *sent = 0;
    if (read_h1(io, 2, &tun, 1, NULL) < 0 || tun.status < 200 || tun.status > 299) {
      fail_out(out, MURO_CLIENT_ERR_PROXY, "connect status", 0, 0, 0, 0, 0, 0, 0);
      muro_client_response_free(&tun);
      io_close(io);
      return -1;
    }
    muro_client_response_free(&tun);
  }
  if (sch == 2) {
    tlsn_SchemeK sk = tlsn_muro__tag_SchemeK_skHttps;
    if (tls_handshake(io, cfg, host, v6, sch, &verified) < 0) {
      int err = io->err ? io->err : MURO_CLIENT_ERR_TLS;
      if (!tlsn_maySend(sk, 0)) err = io->err == MURO_CLIENT_ERR_UNVERIFIED ? MURO_CLIENT_ERR_UNVERIFIED : err;
      fail_out(out, err, "tls", 0, 0, 0, 0, 0, 0, 0);
      out->verified = 0;
      io_close(io);
      return -1;
    }
    out->verified = verified;
  } else {
    if (!tlsn_maySend(tlsn_muro__tag_SchemeK_skHttp, 0)) {
      fail_out(out, MURO_CLIENT_ERR_UNVERIFIED, "scheme", 0, 0, 0, 0, 0, 0, 0);
      io_close(io);
      return -1;
    }
    out->verified = 1;
  }
  return 0;
}

static int do_round(const MuroClientConfig *cfg, MuroClientResponse *out, const char *method,
                    const char *url, const MuroClientHeader *hs, size_t nh, const uint8_t *body,
                    size_t blen, int64_t deadline) {
  char host[512], auth[576], target[CL_URL], absu[CL_URL], key[CL_POOL_KEY];
  uint64_t port = 0, sch = 0;
  int v6 = 0, allow_pool = 0, attempt;
  npx_Route route;
  uint8_t hit = 0;
  char phost[512];
  uint64_t pport = 0, psch = 0;
  int pv6 = 0, proxied = 0;
  creq_Meth meth;
  uint64_t rk;
  const char *scheme;
  phost[0] = 0;
  absu[0] = 0;
  if (host_of(url, host, sizeof host, &port, &sch, &v6) < 0 || (sch != 1 && sch != 2)) {
    fail_out(out, MURO_CLIENT_ERR_REQUEST, "url", 0, 0, 0, 0, 0, 0, 0);
    return -1;
  }
  if (fmt_host(auth, sizeof auth, host, v6, port, sch) < 0 || origin_target(url, target, sizeof target) < 0) {
    fail_out(out, MURO_CLIENT_ERR_REQUEST, "target", 0, 0, 0, 0, 0, 0, 0);
    return -1;
  }
  if (!creq_targetOk(creq_muro__tag_TargetKind_tkOrigin, S(target, strlen(target)))) {
    fail_out(out, MURO_CLIENT_ERR_REQUEST, "target", 0, 0, 0, 0, 0, 0, 0);
    return -1;
  }
  if (cfg->no_proxy && cfg->no_proxy[0]) hit = npx_hit(S(cfg->no_proxy, strlen(cfg->no_proxy)), S(host, strlen(host)), port);
  route = npx_choose((cfg->proxy && cfg->proxy[0]) ? 1 : 0, sch, hit);
  if (route == npx_muro__tag_Route_rtBad) {
    fail_out(out, MURO_CLIENT_ERR_PROXY, "proxy route", 0, 0, 0, 0, 0, 0, 0);
    return -1;
  }
  proxied = route != npx_muro__tag_Route_rtDirect;
  if (proxied && (host_of(cfg->proxy, phost, sizeof phost, &pport, &psch, &pv6) < 0 || psch != 1)) {
    fail_out(out, MURO_CLIENT_ERR_PROXY, "proxy url", 0, 0, 0, 0, 0, 0, 0);
    return -1;
  }
  if (route == npx_muro__tag_Route_rtForward) {
    scheme = sch == 2 ? "https" : "http";
    int nn = snprintf(absu, sizeof absu, "%s://%s%s", scheme, auth, target);
    if (nn < 0 || (size_t)nn >= sizeof absu || !creq_absoluteOk(S(absu, strlen(absu)))) {
      fail_out(out, MURO_CLIENT_ERR_REQUEST, "absolute-form", 0, 0, 0, 0, 0, 0, 0);
      return -1;
    }
  }
  (void)pv6;
  /* Cleartext prior-knowledge HTTP/2 must not take an HTTP/1.1 socket. */
  if (pool_key(key, sizeof key, sch, host, port, phost, pport, proxied, cfg->ca_file, cfg->ca_path) == 0 &&
      !(cfg->http2_prior && sch == 1))
    allow_pool = 1;
  meth = creq_methOf(S(method, strlen(method)));
  rk = creq_respKindWord(meth);
  scheme = sch == 2 ? "https" : "http";
  for (attempt = 0; attempt < 2; attempt++) {
    Io io;
    int from_pool = 0, sent = 0, use_h2 = 0, keep = 0, rc;
    io_init(&io, deadline);
    if (attempt == 0 && allow_pool && pool_take(key, &io)) {
      from_pool = 1;
      if (sch == 2) {
        if (!tlsn_maySend(tlsn_muro__tag_SchemeK_skHttps, 1)) {
          fail_out(out, MURO_CLIENT_ERR_UNVERIFIED, "tls", 0, 0, 0, 0, 0, 0, 0);
          out->verified = 0;
          io_close(&io);
          return -1;
        }
      } else if (!tlsn_maySend(tlsn_muro__tag_SchemeK_skHttp, 0)) {
        fail_out(out, MURO_CLIENT_ERR_UNVERIFIED, "scheme", 0, 0, 0, 0, 0, 0, 0);
        io_close(&io);
        return -1;
      }
      out->verified = 1;
    } else if (open_fresh(&io, cfg, out, route, host, port, v6, sch, phost, pport, &sent) < 0) {
      return -1;
    }
    sent = 0;
    use_h2 = io.ssl ? alpn_proto(io.ssl) == 2 : cfg->http2_prior;
    if (use_h2) {
      out->proto = 2;
      rc = h2_exchange(&io, out, method, scheme, auth, target, hs, nh, body, blen, (int)rk);
      keep = 0;
    } else {
      int wr;
      const char *tgt = route == npx_muro__tag_Route_rtForward ? absu : target;
      creq_TargetKind tk = route == npx_muro__tag_Route_rtForward ? creq_muro__tag_TargetKind_tkAbsolute
                                                                  : creq_muro__tag_TargetKind_tkOrigin;
      out->proto = 1;
      wr = write_h1(&io, &sent, method, tgt, tk, auth, hs, nh, body, blen);
      if (wr == -2) {
        fail_out(out, MURO_CLIENT_ERR_REQUEST, "request", sent, 0, 0, 0, 0, 0, 0);
        io_close(&io);
        return -1;
      }
      if (wr < 0) {
        fail_out(out, io.err ? io.err : MURO_CLIENT_ERR_CLOSED, "writing request", sent, 0, 0, 0, 0, 0, 0);
        rc = -1;
      } else if (read_h1(&io, (int)rk, out, sent, &keep) < 0) {
        rc = -1;
      } else {
        out->proto = 1;
        rc = 0;
      }
    }
    /* A pooled socket the peer closed before this request wrote a byte
       is not the answer. Open a new one. */
    if (rc < 0 && from_pool && !use_h2 && sent == 0 && out->error != MURO_CLIENT_ERR_REQUEST &&
        attempt == 0) {
      io_close(&io);
      continue;
    }
    if (rc == 0 && keep && allow_pool && !use_h2) pool_store(key, &io);
    else io_close(&io);
    return rc;
  }
  return -1;
}

void muro_client_config_init(MuroClientConfig *cfg) {
  memset(cfg, 0, sizeof *cfg);
  cfg->max_redirects = -1;
  cfg->timeout_ms = 5000;
}

void muro_client_response_free(MuroClientResponse *out) {
  if (!out) return;
  clear_headers(out);
  free(out->final_url);
  out->final_url = NULL;
  out->error_msg = NULL;
}

int muro_client_retry_allowed(int retry, int idempotent) {
  return h2cl_retryAllows(retry_tag(retry), idempotent ? 1 : 0) ? 1 : 0;
}

int muro_client_exchange(const MuroClientConfig *cfg, const MuroClientRequest *req,
                         MuroClientResponse *out) {
  MuroClientConfig local;
  MuroClientHeader hs[CL_HDRS];
  size_t nh = 0, i;
  char cur[CL_URL], next[CL_URL];
  const char *method;
  const uint8_t *body;
  size_t blen;
  int maxr, tmo, hops = 0;
  int64_t deadline;
  uint64_t methw;
  const char *orig_method;
  if (!out) return MURO_CLIENT_ERR_REQUEST;
  memset(out, 0, sizeof *out);
  signal(SIGPIPE, SIG_IGN);
  if (!cfg) {
    muro_client_config_init(&local);
    cfg = &local;
  }
  if (!req || !req->method || !req->url || req->header_count > CL_HDRS || (req->body_len && !req->body) ||
      req->body_len > CL_BODY) {
    fail_out(out, MURO_CLIENT_ERR_REQUEST, "request", 0, 0, 0, 0, 0, 0, 0);
    return out->error;
  }
  if (!creq_methodOk(S(req->method, strlen(req->method)))) {
    fail_out(out, MURO_CLIENT_ERR_REQUEST, "method", 0, 0, 0, 0, 0, 0, 0);
    return out->error;
  }
  for (i = 0; i < req->header_count; i++) {
    const char *name = req->headers[i].name;
    const char *val = req->headers[i].value ? req->headers[i].value : "";
    if (!name || !creq_callerHeaderOk(S(name, strlen(name))) || !creq_headerValueOk(S(val, strlen(val)))) {
      fail_out(out, MURO_CLIENT_ERR_REQUEST, "header", 0, 0, 0, 0, 0, 0, 0);
      return out->error;
    }
    hs[nh].name = name;
    hs[nh].value = val;
    nh++;
  }
  if (canonical(req->url, cur, sizeof cur) < 0) {
    fail_out(out, MURO_CLIENT_ERR_REQUEST, "url", 0, 0, 0, 0, 0, 0, 0);
    return out->error;
  }
  maxr = cfg->max_redirects < 0 ? (int)redir_defaultMaxHops() : cfg->max_redirects;
  tmo = cfg->timeout_ms <= 0 ? 5000 : cfg->timeout_ms;
  deadline = now_ms() + tmo;
  method = req->method;
  orig_method = req->method;
  body = req->body;
  blen = req->body_len;
  methw = creq_methWord(creq_methOf(S(method, strlen(method))));
  for (;;) {
    char loc[CL_URL];
    redir_HopRes hop;
    uint64_t from_sch = 0, to_sch = 0, from_port = 0, to_port = 0;
    char from_host[512], to_host[512];
    int from_v6 = 0, to_v6 = 0;
    int changed;
    size_t keep_n = 0, hi;
    MuroClientHeader kept[CL_HDRS];
    if (do_round(cfg, out, method, cur, hs, nh, body, blen, deadline) < 0) {
      out->final_url = strdup(cur);
      return out->error;
    }
    if (out->status < 300 || out->status > 308 || maxr == 0) break;
    loc[0] = 0;
    for (hi = 0; hi < out->header_count; hi++) {
      if (name_eq((const uint8_t *)out->header_names[hi], strlen(out->header_names[hi]),
                  (const uint8_t *)"location", 8)) {
        size_t vl = strlen(out->header_values[hi]);
        /* A value that does not fit is not a URL we can follow. */
        if (vl == 0 || vl >= sizeof loc) loc[0] = 0;
        else memcpy(loc, out->header_values[hi], vl + 1);
        break;
      }
    }
    if (!loc[0] || resolve_loc(cur, loc, next, sizeof next) < 0) break;
    if (host_of(cur, from_host, sizeof from_host, &from_port, &from_sch, &from_v6) < 0 ||
        host_of(next, to_host, sizeof to_host, &to_port, &to_sch, &to_v6) < 0)
      break;
    changed = !redir_originSame(from_sch, S(from_host, strlen(from_host)), from_port, to_sch,
                                S(to_host, strlen(to_host)), to_port);
    hop = redir_decide((uint64_t)hops, (uint64_t)maxr, (uint64_t)out->status, from_sch, to_sch,
                       changed ? 1 : 0, methw);
    if (redir_hopAct(hop) != redir_muro__tag_Hop_hopFollow) {
      if (redir_hopWhy(hop) == redir_muro__tag_Why_whyLimit && hops > 0) {
        out->error = MURO_CLIENT_ERR_REDIRECT;
        out->error_msg = "redirect limit";
      }
      break;
    }
    methw = redir_hopMeth(hop);
    method = meth_from(methw, orig_method);
    if (redir_hopDropBody(hop)) {
      body = NULL;
      blen = 0;
    }
    for (hi = 0; hi < nh; hi++) {
      if (redir_keepHeader(S(hs[hi].name, strlen(hs[hi].name)), changed ? 1 : 0,
                           redir_hopDropBody(hop) ? 1 : 0)) {
        kept[keep_n++] = hs[hi];
      }
    }
    for (hi = 0; hi < keep_n; hi++) hs[hi] = kept[hi];
    nh = keep_n;
    memcpy(cur, next, strlen(next) + 1);
    hops++;
    clear_headers(out);
    out->status = 0;
    out->error = 0;
    out->error_msg = NULL;
  }
  out->final_url = strdup(cur);
  if (!out->final_url) {
    out->error = MURO_CLIENT_ERR_PROTOCOL;
    out->error_msg = "out of memory";
  }
  return out->error;
}
