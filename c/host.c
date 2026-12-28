/* Socket adapter for one worker. Poll, kqueue, or epoll, the
   listen socket, worker processes, and the SCM_RIGHTS handoff live
   here. HTTP/1.1 (classify, admit, the handler, keep or close, the
   body limit, the idle deadline) is the step: c/step_book.c over the
   generated step slice by default, or the handwritten reference
   step in c/step.c. This file turns an
   accepted fd, arrived bytes, a finished write, a peer close, and
   the clock into step facts, then writes the span the step returns.
   That span points at the connection's own send buffer. One
   response is written from that pointer. Several HTTP/1.1 responses
   already produced from the bytes in hand are copied and written
   together. HTTP/2 framing is c/host_h2.c. A cleartext connection
   whose first bytes are the connection preface uses that engine.
   A plain-TCP request on the configured path with Upgrade: websocket
   leaves the step for c/host_ws.c. A TLS listener does not. */

#include "shim.h"
#include "conn.h"
#include "proto.h"
#include "muro_http.h"
#include "host_poll.h"
#include "host_render.h"
#include "host_date.h"
#include "host_stream.h"
#include "host_h2.h"
#include "host_ws.h"
#include "h2c.h"
#include "h2.h"
#include "router.h"
#include "step.h"
#include "host_gzip.h"
#include "host_timer.h"

#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
  IN_CAP = 65536,
  OUT_CAP = 69632,
  /* Per-worker free list cap for paired IN_CAP/OUT_CAP HTTP/1.1 buffers. */
  H1_BUF_POOL_MAX = 1024,
  /* Connection slots grow on demand in fixed-address chunks. */
  SLOT_CHUNK = 32,
  /* Cleartext connection: the preface is not decided yet. */
  APP_PROBE = 3,
  /* Plain TCP, after the upgrade request left the HTTP/1.1 step. */
  APP_WS = 4,
  /* After Close 1001, wait this long for the peer's Close. */
  WS_CLOSE_WAIT_MS = 2000
};

static volatile sig_atomic_t stop_flag;
static volatile sig_atomic_t draining_flag;
static volatile sig_atomic_t parent_stop;
static uint64_t drain_deadline_ms;

int host_io_should_stop(void) {
  if (!draining_flag) return 0;
  return host_poll_now_ms() >= drain_deadline_ms;
}

/* sa_flags stays 0 on these handlers. SA_RESTART would hide the
   EINTR that lets an accept loop or a wait notice the flag.
   kevent changes, sendmsg, and the handoff poll retry EINTR
   themselves.

   The flag alone is not enough. The handler can run after the
   loop has read the flag and before poll, epoll, or kevent
   blocks with no timer. The write makes that wait return. A
   full pipe already has a byte, so EAGAIN is fine. */
static volatile sig_atomic_t stop_wake = -1;
static volatile sig_atomic_t parent_wake = -1;

static void poke_fd(int fd) {
  int saved = errno;
  char b = 1;
  if (fd < 0) {
    errno = saved;
    return;
  }
  for (;;) {
    if (write(fd, &b, 1) < 0 && errno == EINTR) continue;
    break;
  }
  errno = saved;
}

static void drain_wake(int fd) {
  char buf[64];
  if (fd < 0) return;
  for (;;) {
    ssize_t n = read(fd, buf, sizeof buf);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return;
  }
}

static void on_signal(int sig) {
  (void)sig;
  stop_flag = 1;
  poke_fd((int)stop_wake);
}

static void parent_on_signal(int sig) {
  (void)sig;
  parent_stop = 1;
  poke_fd((int)parent_wake);
}

static void on_sigchld(int sig) {
  (void)sig;
  poke_fd((int)parent_wake);
}

static const char *cfg_name(const MuroHttpConfig *cfg) {
  if (cfg && cfg->name && cfg->name[0]) return cfg->name;
  return "muro-http";
}

typedef struct Slot {
  int fd;
  int idx; /* stable index in 0..max_conn-1; preserved across resets */
  int used;
  int want_read;
  int want_write;
  uint64_t deadline;
  uint64_t hdr_deadline;
  uint64_t write_deadline;
  int body_idle;
  struct HostIn hin;
  HttpStep step;
  const uint8_t *pend;
  size_t pend_len;
  int pend_interim; /* first byte of a 100 has not been written */
  int pend_cont; /* the parked span is 100 Continue, partial or not */
  void *xc; /* transport connection. NULL on plain TCP. */
  int rd_blocked; /* the transport read waits on a writable socket */
  int wr_blocked; /* the parked write waits on a readable socket */
  /* Bytes of a batch the socket has not taken yet. The step already
     counts them as written. They go out before anything else. */
  uint8_t *tail;
  size_t tail_len;
  size_t tail_off;
  int tail_close; /* close once the tail is out */
  int tail_rd; /* what the step asked for after the tail */
  int tail_wr;
  uint64_t tail_deadline;
  int app; /* 0 TLS handshake, 1 HTTP/1.1, 2 HTTP/2, 3 preface probe, 4 WebSocket */
  struct HostH2 *h2;
  WsConn *ws;
  /* Upgrade bytes parked until the HTTP/1.1 response in front of them
     has been written. Not part of the step's in_len. */
  uint8_t *ws_hold;
  size_t ws_hold_len;
  /* The peer closed while those bytes were still held. ws_enter
     applies it once, then clears it. */
  int ws_peer_eof;
  /* Idle timeout already queued Close 1001. The deadline is the
     close window and must not be pushed back by later I/O. */
  int ws_bye;
  struct Server *owner;
  /* A deferred response (MuroHttpResponse.delay_ms). hold_at is the
     monotonic millisecond the held span may leave, 0 when nothing is
     held. While it is set the host writes no byte of the held span
     and steps nothing on this connection. Bytes a batch already
     counted as written (the tail) predate the hold and still go out.
     hold_close is a closing status the step returned while held. */
  uint64_t hold_at;
  int hold_closing;
  uint8_t *hold_close;
  size_t hold_close_len;
  /* 1 when a later read returned 0, or the wait reported a hangup,
     in the same turn as bytes, or while a write was still parked.
     The bytes are stepped first so every complete request already
     in the recv buffer is served. PEER_CLOSED is delivered only
     after those writes finish; delivering it with the bytes would
     set keep 1 and drop the pipelined tail. */
  int peer_eof;
  uint64_t armed_slot_dl; /* deadline currently registered in sv->deadlines */
  uint8_t in_tls_pend;    /* 1 while idx is queued in sv->tls_pend */
  uint8_t probe_len;      /* buffered preface prefix on h2-only cleartext */
  uint8_t probe[24];
} Slot;

typedef struct H1BufNode {
  struct H1BufNode *next;
  uint8_t *out;
} H1BufNode;

_Static_assert(sizeof(H1BufNode) <= IN_CAP, "H1BufNode fits in IN_CAP");

typedef struct Server {
  HostPoll *pq;
  Slot **slot_chunks;
  int nchunks;  /* ceil(max_conn / SLOT_CHUNK) */
  int slot_cap; /* allocated slots, in 0..max_conn */
  /* fd_slot[fd] is the live slot. fd_linear means the map could not
     grow, and find_slot scans. Chunks never move, so these pointers
     stay valid until the slot is closed. */
  Slot **fd_slot;
  int fd_slot_cap;
  int fd_linear;
  int max_conn;
  int nconn;
  int listen_fd;
  int idle_ms;
  int fatal;
  size_t write_limit;
  int write_fail_after; /* 0 off; else fail hard once this many writes succeeded */
  int writes_ok;
  const char *write_log;
  size_t in_cap;
  uint64_t armed_deadline;
  uint64_t now_ms; /* monotonic ms sampled once per event batch (0 if stale) */
  /* Min-heap of slot_soonest_deadline(s) so arm_soonest is O(1). */
  HostTimers *deadlines;
  int deadlines_dirty;
  /* Slots that may still hold unread TLS read-ahead bytes. */
  int *tls_pend;
  int tls_pend_n;
  int tls_pend_cap;
  char name[32];
  char bind_host[16];
  MuroHttpHandler handler;
  void *user;
  uint64_t max_body;
  int h2_streams;
  int drain_ms;
  int draining;
  uint64_t drain_deadline;
  int stall_100;
  int channel; /* listen_fd carries SCM_RIGHTS, it is not a TCP listener */
  int ack_owed; /* SCM_RIGHTS receipts not yet acked to the parent */
  int wake_r; /* self-pipe. SIGINT/SIGTERM write the other end. */
  const MuroHttpTransport *xt; /* NULL is plain TCP */
  const char *ws_path; /* NULL, or ignored when xt is set: WebSocket off */
  MuroHttpWsHandler ws_on_message;
  void *ws_user;
  /* Positive. 0 is filled from the config default before serve. */
  int ws_max_message;
  /* Deferred-response deadlines, one per slot at most, so the count
     per worker is bounded by max_conn. */
  HostTimers *holds;
  /* Copied from the config. Workers fork after this struct is filled. */
  int h2_prior_only;
  MuroHttpHandler options_star;
  void *options_star_user;
  /* Per-worker LIFO free list of paired IN_CAP/OUT_CAP HTTP/1.1 buffers.
     Only exact (IN_CAP, OUT_CAP) buffers enter this list; smaller
     MURO_TEST_IN_CAP buffers bypass it. */
  H1BufNode *h1_free;
  int h1_free_n;
} Server;

/* The body reader re-enters this loop. NULL outside muro_http_serve. */
static Server *live_sv;
static int io_depth;
static int io_skip[8];
static unsigned long host_timer_ticks;

/* Extra fd the application asked this worker to poll. The static
   cache registers its inotify fd on the first request, which is
   after fork, so each worker has its own. This is not a connection
   and is not closed here. */
static int watch_extra_fd = -1;
static void (*watch_extra_fn)(void *);
static void *watch_extra_user;

/* 1 when this call armed the fd, 0 when this serve already watches
   the same fd and callback, -1 outside a serve or if the poll
   rejects the fd. A repeat in the same serve does not call epoll. */
int muro_http_watch_fd(int fd, void (*fn)(void *), void *user) {
  Server *sv = live_sv;
  if (!sv || !sv->pq || fd < 0 || !fn) return -1;
  if (watch_extra_fd == fd && watch_extra_fn == fn && watch_extra_user == user) return 0;
  /* Arm the new fd first. If the poll rejects it, the old fd stays
     watched and watch_extra_* is unchanged. */
  if (host_poll_watch(sv->pq, fd, 1, 0) < 0) return -1;
  if (watch_extra_fd >= 0 && watch_extra_fd != fd)
    (void)host_poll_watch(sv->pq, watch_extra_fd, 0, 0);
  watch_extra_fd = fd;
  watch_extra_fn = fn;
  watch_extra_user = user;
  return 1;
}

/* Drain the extra fd before sockets in this batch. The wait returns
   at most 256 events, so a full batch can hide the fd. A level
   triggered watch would then keep missing a queued event. A full
   batch drains too. */
static void take_extra_watch(const HostEv *evs, int n) {
  int i;
  if (watch_extra_fd < 0 || !watch_extra_fn || n <= 0) return;
  if (n >= 256) {
    watch_extra_fn(watch_extra_user);
    return;
  }
  for (i = 0; i < n; i++) {
    if (!evs[i].timer && evs[i].fd == watch_extra_fd) {
      watch_extra_fn(watch_extra_user);
      return;
    }
  }
}

static void clear_extra_watch(Server *sv) {
  if (watch_extra_fd >= 0 && sv && sv->pq) (void)host_poll_watch(sv->pq, watch_extra_fd, 0, 0);
  watch_extra_fd = -1;
  watch_extra_fn = NULL;
  watch_extra_user = NULL;
}

static int slice_in(const MuroHttpRequest *req, const uint8_t *p) {
  uintptr_t a;
  uintptr_t lo;
  if (!req || !req->buf || !p) return 0;
  a = (uintptr_t)p;
  lo = (uintptr_t)req->buf;
  return a >= lo && (size_t)(a - lo) <= req->buf_n;
}

/* A miss is the out-of-range empty. The C emitter turns that into the
   static empty, which does not point at this buffer. An empty value
   is a zero-length slice inside the buffer. */
static int header_present(const MuroHttpRequest *req, muro__slice v) {
  if (v.n == 0 && !slice_in(req, v.p)) return 0;
  return 1;
}

static MuroHttpSlice to_pub(muro__slice s) {
  MuroHttpSlice v;
  v.p = s.p;
  v.n = s.n;
  return v;
}

size_t muro_http_header_count(const MuroHttpRequest *req) {
  muro__slice buf;
  if (!req || !req->buf) return 0;
  buf.p = req->buf;
  buf.n = req->buf_n;
  return (size_t)headerCount(buf);
}

int muro_http_header_at(const MuroHttpRequest *req, size_t index, MuroHttpSlice *name,
                        MuroHttpSlice *value) {
  muro__slice buf;
  muro__slice n;
  muro__slice v;
  if (!req || !req->buf) return 0;
  buf.p = req->buf;
  buf.n = req->buf_n;
  n = headerName(buf, (uint64_t)index);
  if (!header_present(req, n)) return 0;
  v = headerValue(buf, (uint64_t)index);
  if (name) *name = to_pub(n);
  if (value) *value = to_pub(v);
  return 1;
}

/* Pure-function memo for findHeader(buf, name). Exact byte-for-byte
   key on (buf, name); stores the result offset inside buf (or miss).
   One process serves with one thread. */
enum { HF_MEMO_SLOTS = 16, HF_MEMO_BUF_MAX = 512, HF_MEMO_NAME_MAX = 64 };

typedef struct HfMemo {
  uint8_t used;
  uint8_t found;
  uint16_t bn;
  uint8_t nn;
  uint16_t voff;
  uint16_t vlen;
  uint8_t name[HF_MEMO_NAME_MAX];
  uint8_t buf[HF_MEMO_BUF_MAX];
} HfMemo;

static HfMemo g_hf_memo[HF_MEMO_SLOTS];

static unsigned hf_hash(const uint8_t *b, size_t bn, const uint8_t *nm, size_t nn) {
  uint32_t h = (uint32_t)bn * 2654435761u ^ (uint32_t)nn * 2246822519u;
  if (nn > 0)
    h ^= (uint32_t)nm[0] * 3266489917u ^ (uint32_t)nm[nn >> 1] * 668265263u ^
         (uint32_t)nm[nn - 1] * 374761393u;
  if (bn > 0)
    h ^= (uint32_t)b[0] * 16777619u ^ (uint32_t)b[bn >> 1] * 2654435761u ^
         (uint32_t)b[bn - 1] * 2246822519u;
  h ^= h >> 16;
  return h & (HF_MEMO_SLOTS - 1);
}

static inline int host_bytes_eq(const void *a, const void *b, size_t n) {
  const uint8_t *x = (const uint8_t *)a;
  const uint8_t *y = (const uint8_t *)b;
  while (n >= 8) {
    uint64_t u, v;
    memcpy(&u, x, 8);
    memcpy(&v, y, 8);
    if (u != v) return 0;
    x += 8;
    y += 8;
    n -= 8;
  }
  if (n >= 4) {
    uint32_t u, v;
    memcpy(&u, x, 4);
    memcpy(&v, y, 4);
    if (u != v) return 0;
    x += 4;
    y += 4;
    n -= 4;
  }
  while (n--) {
    if (*x++ != *y++) return 0;
  }
  return 1;
}

int muro_http_header_find(const MuroHttpRequest *req, const char *name, MuroHttpSlice *value) {
  muro__slice buf;
  muro__slice v;
  size_t nn;
  if (!req || !req->buf || !name) return 0;
  nn = strlen(name);
  if (req->buf_n <= HF_MEMO_BUF_MAX && nn <= HF_MEMO_NAME_MAX) {
    unsigned ix = hf_hash(req->buf, req->buf_n, (const uint8_t *)name, nn);
    HfMemo *m = &g_hf_memo[ix];
    if (m->used && m->bn == req->buf_n && m->nn == nn &&
        (nn == 0 || host_bytes_eq(m->name, name, nn)) &&
        (req->buf_n == 0 || host_bytes_eq(m->buf, req->buf, req->buf_n))) {
      if (!m->found) return 0;
      if (value) {
        value->p = req->buf + m->voff;
        value->n = m->vlen;
      }
      return 1;
    }
    buf.p = req->buf;
    buf.n = req->buf_n;
    v = findHeader(buf, muro__slice_of((const uint8_t *)name, nn));
    if (!header_present(req, v)) {
      m->used = 1;
      m->found = 0;
      m->bn = (uint16_t)req->buf_n;
      m->nn = (uint8_t)nn;
      if (nn) memcpy(m->name, name, nn);
      if (req->buf_n) memcpy(m->buf, req->buf, req->buf_n);
      return 0;
    }
    if (slice_in(req, v.p) && v.n <= req->buf_n) {
      m->used = 1;
      m->found = 1;
      m->bn = (uint16_t)req->buf_n;
      m->nn = (uint8_t)nn;
      m->voff = (uint16_t)(v.p - req->buf);
      m->vlen = (uint16_t)v.n;
      if (nn) memcpy(m->name, name, nn);
      if (req->buf_n) memcpy(m->buf, req->buf, req->buf_n);
    }
    if (value) *value = to_pub(v);
    return 1;
  }
  buf.p = req->buf;
  buf.n = req->buf_n;
  v = findHeader(buf, muro__slice_of((const uint8_t *)name, nn));
  if (!header_present(req, v)) return 0;
  if (value) *value = to_pub(v);
  return 1;
}

static int set_nb_cloexec(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  int fdfl;
  if (fl < 0) return -1;
  if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
  fdfl = fcntl(fd, F_GETFD, 0);
  if (fdfl < 0) return -1;
  return fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC);
}

static int set_int(int fd, int level, int opt, int value) {
  return setsockopt(fd, level, opt, &value, sizeof value);
}

/* Fixed-address slot lookup. Chunks are allocated sequentially on
   demand and never moved, so pointers held by the step, body reader,
   and handlers stay valid for the life of the worker. */
static Slot *slot_at(const Server *sv, int i) {
  assert(i >= 0 && i < sv->slot_cap);
  return &sv->slot_chunks[i / SLOT_CHUNK][i % SLOT_CHUNK];
}

static void slot_reset(Slot *s) {
  int idx = s->idx;
  memset(s, 0, sizeof *s);
  s->fd = -1;
  s->idx = idx;
}

/* Append the next chunk when every allocated slot is in use.
   Returns the first slot of the new chunk, or NULL at the cap or OOM. */
static Slot *slot_grow(Server *sv) {
  int c;
  int base;
  int len;
  int j;
  Slot *chunk;
  if (sv->slot_cap >= sv->max_conn) return NULL;
  assert(sv->slot_cap % SLOT_CHUNK == 0);
  c = sv->slot_cap / SLOT_CHUNK;
  assert(c >= 0 && c < sv->nchunks && sv->slot_chunks[c] == NULL);
  base = sv->slot_cap;
  len = sv->max_conn - base;
  if (len > SLOT_CHUNK) len = SLOT_CHUNK;
  chunk = calloc((size_t)len, sizeof(Slot));
  if (!chunk) return NULL;
  for (j = 0; j < len; j++) {
    chunk[j].fd = -1;
    chunk[j].idx = base + j;
  }
  sv->slot_chunks[c] = chunk;
  sv->slot_cap = base + len;
  return &chunk[0];
}

/* Plain TCP is read(2) and write(2) on the fd. A transport (TLS)
   maps its own retries to EAGAIN. */
static ssize_t slot_read(const Server *sv, Slot *s, uint8_t *p, size_t n) {
  if (s->xc) return sv->xt->read(s->xc, p, n);
  return read(s->fd, p, n);
}

static ssize_t slot_write(const Server *sv, Slot *s, const uint8_t *p, size_t n) {
  if (s->xc) return sv->xt->write(s->xc, p, n);
  return write(s->fd, p, n);
}

/* MURO_TEST_WRITE_LOG is a test hook. It records how many bytes each
   socket write accepted. It does not choose a response. */
static void note_write(const Server *sv, size_t n) {
  char line[32];
  int len;
  int fd;
  int saved;
  size_t off = 0;
  if (!sv->write_log) return;
  len = snprintf(line, sizeof line, "%zu\n", n);
  if (len <= 0) return;
  saved = errno;
  fd = open(sv->write_log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd >= 0) {
    while (off < (size_t)len) {
      ssize_t w = write(fd, line + off, (size_t)len - off);
      if (w < 0 && errno == EINTR) continue;
      if (w <= 0) break;
      off += (size_t)w;
    }
    close(fd);
  }
  errno = saved;
}

/* MURO_TEST_IN_CAP lowers the receive buffer under the image's
   malformed scan of the first headerLimit bytes (16384 at the default
   headerLimit in priv/muro/http/limits.muro). Absent, the cap is
   IN_CAP. A full buffer the image did not consume still closes with no
   status. */
static size_t env_in_cap(void) {
  const char *e = getenv("MURO_TEST_IN_CAP");
  char *end = NULL;
  unsigned long cap;
  if (!e || !*e) return (size_t)IN_CAP;
  errno = 0;
  cap = strtoul(e, &end, 10);
  if (errno || end == e || *end || cap < 128ul || cap > (unsigned long)IN_CAP) return (size_t)IN_CAP;
  return (size_t)cap;
}

static size_t env_write_limit(void) {
  const char *e = getenv("MURO_TEST_WRITE_LIMIT");
  char *end = NULL;
  unsigned long cap;
  if (!e || !*e) return 0;
  errno = 0;
  cap = strtoul(e, &end, 10);
  if (errno || end == e || *end || cap == 0 || cap > 1024ul * 1024ul) return 0;
  return (size_t)cap;
}

/* MURO_TEST_WRITE_FAIL_AFTER is how many successful socket writes
   happen before the next one fails hard. The failure repeats until
   that connection closes, then writes work again. 0 leaves writes
   alone. Sampled once at startup, like MURO_TEST_WRITE_LIMIT. */
static int env_write_fail_after(void) {
  const char *e = getenv("MURO_TEST_WRITE_FAIL_AFTER");
  char *end = NULL;
  unsigned long n;
  if (!e || !*e) return 0;
  errno = 0;
  n = strtoul(e, &end, 10);
  if (errno || end == e || *end || n == 0 || n > 1000000ul) return 0;
  return (int)n;
}

/* MURO_TEST_100_STALL is how many 20ms pauses happen before the
   first interim byte, and only while the socket has no further
   bytes queued. MURO_TEST_100_READY is a path created on the first
   pause, so a client can send the body after the headers were taken
   and before any interim byte. The slot keeps the same rendered
   bytes. Production leaves the counter at 0. */
static int env_stall_100(void) {
  const char *e = getenv("MURO_TEST_100_STALL");
  char *end = NULL;
  unsigned long n;
  if (!e || !*e) return 0;
  errno = 0;
  n = strtoul(e, &end, 10);
  if (errno || end == e || *end || n > 1000ul) return 0;
  return (int)n;
}

static int sync_listen(Server *sv) {
  int on;
  int err;
  if (sv->listen_fd < 0) return 0;
  on = sv->nconn < sv->max_conn;
  if (host_poll_watch(sv->pq, sv->listen_fd, on, sv->ack_owed > 0) < 0) {
    err = errno;
    fprintf(stderr, "%s: listen watch failed: %s\n", sv->name, strerror(err));
    sv->fatal = 1;
    return -1;
  }
  return 0;
}

static void close_slot(Server *sv, Slot *s);
static void status_before_close(Server *sv, Slot *s);
static void flush_peer_eof(Server *sv, Slot *s);
static void sync_slot_deadline(Server *sv, Slot *s);
static void tls_note_pending(Server *sv, Slot *s);

static uint64_t sv_now_ms(const Server *sv) {
  return (sv && sv->now_ms) ? sv->now_ms : host_poll_now_ms();
}

static void sync_watch(Server *sv, Slot *s) {
  int err;
  if (!s->used) return;
  /* A transport read can wait on a writable socket (rd_blocked) and
     a transport write on a readable one (wr_blocked). Arm what each
     waits for. A blocked write is not armed writable: the socket
     would report ready at once and the retry would spin. */
  int rd = s->want_read || s->wr_blocked;
  int wr = (s->want_write && !s->wr_blocked) || (s->rd_blocked && s->want_read);
  /* A held slot reads nothing and writes only an older tail. It
     watches for the peer going away (read interest 2, see
     c/host_poll.h), so a close cancels the hold. */
  if (s->hold_at) {
    int tail = s->tail_len > s->tail_off;
    rd = (tail && s->wr_blocked) ? 1 : 2;
    wr = tail && !s->wr_blocked;
  }
  if (host_poll_watch(sv->pq, s->fd, rd, wr) < 0) {
    err = errno;
    fprintf(stderr, "%s: watch %d failed: %s\n", sv->name, s->fd, strerror(err));
    close_slot(sv, s);
  }
}

static int h1_buf_pool_limit(const Server *sv) {
  if (!sv || sv->max_conn <= 0) return 0;
  return sv->max_conn < H1_BUF_POOL_MAX ? sv->max_conn : H1_BUF_POOL_MAX;
}

static int h1_buf_get(Server *sv, uint8_t **inb, uint8_t **outb) {
  if (sv && sv->in_cap == (size_t)IN_CAP && sv->h1_free) {
    uint8_t *p = (uint8_t *)sv->h1_free;
    H1BufNode node;
    memcpy(&node, p, sizeof node);
    sv->h1_free = node.next;
    sv->h1_free_n -= 1;
    *inb = p;
    *outb = node.out;
    return 0;
  }
  *inb = malloc(sv->in_cap);
  *outb = malloc((size_t)OUT_CAP);
  if (!*inb || !*outb) {
    free(*inb);
    free(*outb);
    *inb = NULL;
    *outb = NULL;
    return -1;
  }
  return 0;
}

static void h1_buf_put(Server *sv, uint8_t *inb, size_t in_cap, uint8_t *outb, size_t out_cap) {
  int lim;
  H1BufNode node;
  if (!inb || !outb) {
    free(inb);
    free(outb);
    return;
  }
  lim = h1_buf_pool_limit(sv);
  if (!sv || in_cap != (size_t)IN_CAP || out_cap != (size_t)OUT_CAP ||
      sv->in_cap != (size_t)IN_CAP || sv->h1_free_n >= lim) {
    free(inb);
    free(outb);
    return;
  }
  node.next = sv->h1_free;
  node.out = outb;
  memcpy(inb, &node, sizeof node);
  sv->h1_free = (H1BufNode *)inb;
  sv->h1_free_n += 1;
}

static void h1_buf_pool_free(Server *sv) {
  if (!sv) return;
  while (sv->h1_free) {
    uint8_t *p = (uint8_t *)sv->h1_free;
    H1BufNode node;
    memcpy(&node, p, sizeof node);
    sv->h1_free = node.next;
    free(node.out);
    free(p);
  }
  sv->h1_free_n = 0;
}

/* Release the HTTP/1.1 step session, body reader state, and its
   recv/send buffers. Safe to call more than once: called when a
   connection enters HTTP/2 or WebSocket and again from close_slot. */
static void release_h1_step(Server *sv, Slot *s) {
  uint8_t *inb;
  uint8_t *outb;
  size_t in_cap;
  size_t out_cap;
  if (!s->step.in && !s->step.out) return;
  inb = s->step.in;
  outb = s->step.out;
  in_cap = s->step.in_cap;
  out_cap = s->step.out_cap;
  muro_http_step_shutdown(&s->step);
  host_in_close(&s->hin);
  s->step.in = NULL;
  s->step.in_len = 0;
  s->step.in_cap = 0;
  s->step.out = NULL;
  s->step.out_cap = 0;
  s->step.out_len = 0;
  s->step.out_off = 0;
  h1_buf_put(sv, inb, in_cap, outb, out_cap);
}

static int fd_slot_grow(Server *sv, int fd) {
  int cap;
  Slot **n;
  int i;
  if (sv->fd_linear || fd < 0) return -1;
  if (fd < sv->fd_slot_cap) return 0;
  cap = sv->fd_slot_cap > 0 ? sv->fd_slot_cap : 64;
  while (cap <= fd) {
    if (cap > (1 << 22)) {
      sv->fd_linear = 1;
      return -1;
    }
    cap *= 2;
  }
  n = realloc(sv->fd_slot, (size_t)cap * sizeof *n);
  if (!n) {
    sv->fd_linear = 1;
    return -1;
  }
  for (i = sv->fd_slot_cap; i < cap; i++) n[i] = NULL;
  sv->fd_slot = n;
  sv->fd_slot_cap = cap;
  return 0;
}

static void fd_slot_set(Server *sv, int fd, Slot *s) {
  if (fd < 0 || fd_slot_grow(sv, fd) < 0) return;
  sv->fd_slot[fd] = s;
}

static void fd_slot_clear(Server *sv, int fd) {
  if (sv->fd_linear || !sv->fd_slot || fd < 0 || fd >= sv->fd_slot_cap) return;
  sv->fd_slot[fd] = NULL;
}

static void close_slot(Server *sv, Slot *s) {
  if (!s->used) return;
  /* The forced failure has done its job once this slot closes.
     A later connection must still be able to write. */
  if (sv->write_fail_after > 0 && sv->writes_ok >= sv->write_fail_after) sv->write_fail_after = 0;
  /* A held response must not leave before its time, so a held slot
     closes without a status. Its deadline is dropped. */
  if (s->hold_at) host_timers_drop(sv->holds, s->idx);
  if (s->armed_slot_dl && sv->deadlines) {
    host_timers_drop(sv->deadlines, s->idx);
    s->armed_slot_dl = 0;
  }
  /* An HTTP/2 or WebSocket socket must not receive an HTTP/1.1 status line. */
  if (s->app != 2 && s->app != APP_WS && !s->hold_at) status_before_close(sv, s);
  free(s->hold_close);
  s->hold_close = NULL;
  host_poll_watch(sv->pq, s->fd, 0, 0);
  /* Drop the body reader's copy first, then free the transport. */
  host_in_set_transport(&s->hin, NULL, NULL);
  if (s->xc) sv->xt->close(s->xc);
  s->xc = NULL;
  s->rd_blocked = 0;
  s->wr_blocked = 0;
  free(s->tail);
  s->tail = NULL;
  /* Unmap before close. A reused fd must not alias this slot. */
  fd_slot_clear(sv, s->fd);
  if (s->fd >= 0) {
    /* Half-close the write side and drain already-buffered unread bytes
       without blocking so a closing error response (400/413/GOAWAY) is
       not aborted by a kernel TCP RST on unread receive data. */
    uint8_t drain[4096];
    size_t drained = 0;
    (void)shutdown(s->fd, SHUT_WR);
    while (drained < 65536) {
      ssize_t r = recv(s->fd, drain, sizeof drain, MSG_DONTWAIT);
      if (r <= 0) break;
      drained += (size_t)r;
    }
    close(s->fd);
  }
  host_h2_free(s->h2);
  s->h2 = NULL;
  ws_conn_free(s->ws);
  free(s->ws);
  s->ws = NULL;
  free(s->ws_hold);
  s->ws_hold = NULL;
  release_h1_step(sv, s);
  slot_reset(s);
  if (sv->nconn > 0) sv->nconn -= 1;
  (void)sync_listen(sv);
}

/* h2-only cleartext listener, invalid preface. The HTTP/2 engine is
   not up yet, so the frame is written here. Last-stream is 0.
   Error code is PROTOCOL_ERROR (1). Best effort on a non-blocking
   socket, then close. app 2 keeps close_slot from appending an
   HTTP/1.1 status after the GOAWAY. */
static void probe_goaway(Server *sv, Slot *s) {
  uint8_t frame[17];
  uint8_t payload[8];
  uint64_t i;
  uint64_t ty = (uint64_t)h2_muro__tag_FrameType_ftGoaway;
  uint64_t code = (uint64_t)h2_muro__tag_ErrCode_protocolError;
  size_t off = 0;
  memset(payload, 0, sizeof payload);
  payload[4] = (uint8_t)((code >> 24) & 0xff);
  payload[5] = (uint8_t)((code >> 16) & 0xff);
  payload[6] = (uint8_t)((code >> 8) & 0xff);
  payload[7] = (uint8_t)(code & 0xff);
  for (i = 0; i < 9; i++) frame[i] = h2_encOctet(8, ty, 0, 0, i);
  memcpy(frame + 9, payload, 8);
  while (off < sizeof frame) {
    ssize_t w = slot_write(sv, s, frame + off, sizeof frame - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) break;
    off += (size_t)w;
  }
  s->app = 2;
  close_slot(sv, s);
}

/* Best-effort status before close. The fd is non-blocking. A short
   write is retried immediately. EAGAIN or EWOULDBLOCK returns
   without waiting: a poll or a sleep here would stall every other
   socket. The peer may miss this last status if its receive window
   is already full. */
static void write_status(Server *sv, Slot *s, const uint8_t *p, size_t n) {
  size_t off = 0;
  if (s->fd < 0 || !p || n == 0) return;
  while (off < n) {
    ssize_t w = slot_write(sv, s, p + off, n - off);
    if (w < 0 && errno == EINTR) continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (w <= 0) return;
    off += (size_t)w;
    note_write(sv, (size_t)w);
  }
}

/* owe is set when the handler committed a side effect. If no status
   byte has left the socket, send one before the fd is closed. A
   rendered buffer is that status. Otherwise the book supplies 500.
   The fd is non-blocking. write_status does not wait. */
static void status_before_close(Server *sv, Slot *s) {
  const uint8_t *msg = NULL;
  size_t n = 0;
  int log500 = 0;
  char date[30];
  if (s->fd < 0 || !s->step.in) return;
  host_date_fill(date);
  muro_http_step_close_status(&s->step, (const uint8_t *)date, 29, &msg, &n, &log500);
  if (log500) fprintf(stderr, "%s: committed write has no status; sending 500\n", sv->name);
  if (n > 0) write_status(sv, s, msg, n);
}

/* One create. The test process waits on this path before it sends
   the body, so the body cannot land in the same read as the headers. */
static void note_100_ready(void) {
  const char *path;
  int fd;
  static int done = 0;
  if (done) return;
  path = getenv("MURO_TEST_100_READY");
  if (!path || !path[0]) {
    done = 1;
    return;
  }
  fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  if (fd < 0) return;
  if (write(fd, "1\n", 2) < 0) {
    close(fd);
    return;
  }
  close(fd);
  done = 1;
}

static int sock_pending(int fd) {
  int pending = 0;
  if (ioctl(fd, FIONREAD, &pending) < 0 || pending <= 0) return 0;
  return 1;
}

/* The step returns a span. This writes it, or parks it when the
   socket cannot take more. A 100 Continue span can pause before the
   first byte when MURO_TEST_100_STALL is set and the socket has
   nothing queued. */
static void log_step(const Server *sv, const StepOut *out) {
  int i;
  for (i = 0; i < 2; i++) {
    int note = i == 0 ? out->note : out->note2;
    size_t n = i == 0 ? out->note_n : out->note_n2;
    if (note == MURO_STEP_NOTE_ADMIT)
      fprintf(stderr, "%s: admit refused phase %d ev %d\n", sv->name, out->note_phase, out->note_ev);
    else if (note == MURO_STEP_NOTE_TOO_BIG_COMMIT)
      fprintf(stderr, "%s: response is %zu bytes after commit; sending 500\n", sv->name, n);
    else if (note == MURO_STEP_NOTE_TOO_BIG)
      fprintf(stderr, "%s: response is %zu bytes\n", sv->name, n);
    else if (note == MURO_STEP_NOTE_HANDLER_500)
      fprintf(stderr, "%s: handler failed after a commit; sending 500\n", sv->name);
    else if (note == MURO_STEP_NOTE_FUEL)
      fprintf(stderr, "%s: pump fuel exhausted\n", sv->name);
    else if (note == MURO_STEP_NOTE_COVER)
      fprintf(stderr, "%s: step has no case for this fact; closing\n", sv->name);
    else if (note == MURO_STEP_NOTE_STUCK)
      fprintf(stderr, "%s: step invariant failed; closing\n", sv->name);
  }
}

/* 1 and *wrote set when the socket accepted one or more bytes, even
   when that is less than len. The caller reports MURO_STEP_WROTE for
   that count. 0 when no byte was accepted: EAGAIN, the first-byte
   stall, or the EINTR cap. The span stays outstanding. -1 on a hard
   write error. A signal retry stays here. */
static int emit_span(Server *sv, Slot *s, const uint8_t *p, size_t len, int interim, size_t *wrote) {
  int spins = 0;
  s->wr_blocked = 0;
  /* Stall only before the first interim byte, and only while the
     socket has nothing queued. A body already waiting clears the
     counter so the pause cannot land on a later 100. */
  if (interim && sv->stall_100 > 0) {
    struct timespec ts;
    note_100_ready();
    if (!sock_pending(s->fd)) {
      sv->stall_100 -= 1;
      s->want_read = 0;
      s->want_write = 1;
      ts.tv_sec = 0;
      ts.tv_nsec = 20000000L;
      while (nanosleep(&ts, &ts) < 0 && errno == EINTR) continue;
      return 0;
    }
    sv->stall_100 = 0;
  }
  if (sv->write_fail_after > 0 && sv->writes_ok >= sv->write_fail_after) return -1;
  while (spins < 64) {
    size_t chunk = len;
    ssize_t n;
    if (sv->write_limit > 0 && chunk > sv->write_limit) chunk = sv->write_limit;
    n = slot_write(sv, s, p, chunk);
    if (n < 0 && errno == EINTR) {
      spins += 1;
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      /* A TLS write can wait on a readable socket. The caller parks
         the span and sync_watch arms readable instead of writable. */
      if (s->xc) s->wr_blocked = sv->xt->write_wants_read(s->xc);
      /* Slow-read bound: if the socket accepts no bytes for a whole
         idle window, close the stalled writer. Any write progress
         clears this deadline below. */
      if (s->write_deadline == 0 && !s->hold_at)
        s->write_deadline = host_poll_now_ms() + (uint64_t)sv->idle_ms;
      return 0;
    }
    if (n <= 0) return -1;
    s->write_deadline = 0;
    *wrote = (size_t)n;
    sv->writes_ok += 1;
    note_write(sv, (size_t)n);
    return 1;
  }
  return 0;
}

/* One socket write can carry several HTTP/1.1 responses when the
   step says another request is already in the recv buffer. The send
   span is only valid until the next muro_http_step, and that call
   overwrites the send buffer, so the bytes are copied here. A single
   response (more == 0), 100 Continue, a pull, and a span bigger than
   BATCH_CAP stay on the direct emit_span path: no copy.

   Each handler runs once. The step is told MURO_STEP_WROTE for a span
   when the span is copied, so it can produce the next one. The host
   owns those copied bytes from then on. If the socket takes only part
   of the batch, the rest stays in the slot's tail buffer and is
   written first, in order, before the step is stepped again or the
   next socket read is taken. The step is never rewound. The last span
   of a batch whose write finished is told its real accepted count. */
enum { BATCH_CAP = 16384, BATCH_SPANS = 32, BATCH_RETURN = 0, BATCH_CONT = 1, BATCH_EMIT = 2 };

typedef struct BSpan {
  size_t len;
  int read_more;
  int interim;
  int cont;
  uint64_t wake_at;
} BSpan;

static int span_batchable(const StepOut *o) {
  return o && o->more && o->bytes && o->len > 0 && !o->interim && !o->cont && o->len <= (size_t)BATCH_CAP;
}

static void park_out_span(Slot *s, const StepOut *o) {
  s->want_read = o->read_more;
  s->want_write = 1;
  s->deadline = o->wake_at;
  s->pend = o->bytes;
  s->pend_len = o->len;
  s->pend_interim = o->interim;
  s->pend_cont = o->cont;
}

static void park_indexed(Slot *s, const BSpan *sp) {
  HttpStep *st = &s->step;
  const uint8_t *p = NULL;
  size_t n = 0;
  if (st->out && st->out_len > st->out_off) {
    p = st->out + st->out_off;
    n = st->out_len - st->out_off;
  }
  s->want_read = sp->read_more;
  s->want_write = 1;
  s->deadline = sp->wake_at;
  s->pend = p;
  s->pend_len = n;
  s->pend_interim = sp->interim;
  s->pend_cont = sp->cont;
}

static void clear_pend(Slot *s) {
  s->pend = NULL;
  s->pend_len = 0;
  s->pend_interim = 0;
  s->pend_cont = 0;
}

/* The step closed the connection while a response is held. Keep the
   closing status, if any, until the hold ends. Nothing is written
   now. */
static void hold_close_take(Server *sv, Slot *s, const StepOut *o) {
  s->hold_closing = 1;
  s->want_read = 0;
  s->want_write = 0;
  clear_pend(s);
  if (o->status_now && o->status && o->status_len && !s->hold_close) {
    s->hold_close = malloc(o->status_len);
    if (!s->hold_close) {
      close_slot(sv, s);
      return;
    }
    memcpy(s->hold_close, o->status, o->status_len);
    s->hold_close_len = o->status_len;
  }
}

static int step_wrote(Server *sv, Slot *s, StepIn *in, size_t n, StepOut *out) {
  int rc;
  in->kind = MURO_STEP_WROTE;
  in->n = n;
  in->deadline = s->deadline;
  rc = muro_http_step(&s->step, in, out);
  log_step(sv, out);
  return rc;
}

/* The step result after a short write of the last span of a batch.
   Park the span it still owes, or close, the same way drive does for
   one emit_span. */
static int after_write_step(Server *sv, Slot *s, int rc, const StepOut *o) {
  if (!s->used) return BATCH_RETURN;
  if (rc < 0) {
    close_slot(sv, s);
    return BATCH_RETURN;
  }
  if (o->close_conn) {
    if (s->hold_at) {
      hold_close_take(sv, s, o);
      return BATCH_RETURN;
    }
    if (o->status_now && o->status && o->status_len) write_status(sv, s, o->status, o->status_len);
    close_slot(sv, s);
    return BATCH_RETURN;
  }
  if (o->bytes && o->len) {
    park_out_span(s, o);
    return BATCH_RETURN;
  }
  s->want_read = o->read_more;
  s->want_write = o->write_more;
  s->deadline = o->wake_at;
  clear_pend(s);
  return BATCH_RETURN;
}

static int tail_owed(const Slot *s) { return s->tail_len > s->tail_off; }

/* Arm a non-resetting deadline while a request head, cleartext preface
   probe, or HTTP/2 frame/header-block is incomplete so a Slowloris
   trickle cannot extend the connection indefinitely. */
static void update_hdr_deadline(Server *sv, Slot *s) {
  if (!s->used || s->hold_at) return;
  if (s->app == 2) {
    if (s->h2 && host_h2_in_partial(s->h2)) {
      if (s->hdr_deadline == 0) s->hdr_deadline = sv_now_ms(sv) + (uint64_t)sv->idle_ms;
    } else {
      s->hdr_deadline = 0;
    }
    return;
  }
  if (s->app == APP_PROBE) {
    size_t plen = s->step.in ? muro_http_step_in_len(&s->step) : (size_t)s->probe_len;
    if (plen > 0) {
      if (s->hdr_deadline == 0) s->hdr_deadline = sv_now_ms(sv) + (uint64_t)sv->idle_ms;
    } else {
      s->hdr_deadline = 0;
    }
    return;
  }
  if (s->app == 1) {
    int phase = muro_http_step_phase(&s->step);
    if (phase == MURO_STEP_PH_READ && muro_http_step_in_len(&s->step) > 0 && !s->pend_len &&
        !tail_owed(s)) {
      if (s->hdr_deadline == 0) s->hdr_deadline = host_poll_now_ms() + (uint64_t)sv->idle_ms;
    } else {
      s->hdr_deadline = 0;
    }
    return;
  }
  s->hdr_deadline = 0;
}

/* The socket took part of a batch whose spans the step already
   counts as written. Keep the unwritten bytes here, with what the
   step asked for after them (d), and stop reading until they are out
   so no later response can overtake them. A close response's status
   rides at the end of the tail. */
static int park_tail(Server *sv, Slot *s, const uint8_t *p, size_t n, const StepOut *d) {
  size_t sn = 0;
  const uint8_t *st = NULL;
  uint8_t *buf;
  /* A held close keeps its status for the end of the hold. */
  if (d->close_conn && d->status_now && d->status && d->status_len && !s->hold_at) {
    st = d->status;
    sn = d->status_len;
  }
  /* A second park would overwrite the first tail and leak it.
     The host flushes or frees a tail before it batches again. */
  assert(s->tail == NULL && s->tail_len == 0);
  if (s->tail) {
    free(s->tail);
    s->tail = NULL;
    s->tail_len = 0;
    s->tail_off = 0;
  }
  buf = malloc(n + sn);
  if (!buf) {
    close_slot(sv, s);
    return BATCH_RETURN;
  }
  memcpy(buf, p, n);
  if (sn) memcpy(buf + n, st, sn);
  s->tail = buf;
  s->tail_len = n + sn;
  s->tail_off = 0;
  s->tail_close = d->close_conn && !s->hold_at;
  s->tail_rd = d->read_more;
  s->tail_wr = d->write_more;
  s->tail_deadline = d->wake_at;
  if (!d->close_conn && d->bytes && d->len) park_out_span(s, d);
  else clear_pend(s);
  if (d->close_conn && s->hold_at) {
    hold_close_take(sv, s, d);
    if (!s->used) return BATCH_RETURN;
  }
  s->want_read = 0;
  s->want_write = 1;
  s->deadline = host_poll_now_ms() + (uint64_t)sv->idle_ms;
  return BATCH_RETURN;
}

/* 1 when the tail is out, 0 when the socket wants more time (the
   slot waits to be writable), -1 when the slot was closed. */
static int tail_flush(Server *sv, Slot *s) {
  while (tail_owed(s)) {
    size_t wrote = 0;
    int er = emit_span(sv, s, s->tail + s->tail_off, s->tail_len - s->tail_off, 0, &wrote);
    if (er < 0) {
      close_slot(sv, s);
      return -1;
    }
    if (er == 0) {
      s->want_read = 0;
      s->want_write = 1;
      return 0;
    }
    s->tail_off += wrote;
    /* A slow reader that is still taking bytes is not idle. */
    s->deadline = host_poll_now_ms() + (uint64_t)sv->idle_ms;
  }
  free(s->tail);
  s->tail = NULL;
  s->tail_len = 0;
  s->tail_off = 0;
  return 1;
}

/* After the tail is out: close, or go on with what the step asked
   for. 1 when a parked span (s->pend) is next to write, 0 when the
   wants are set and nothing is owed, -1 when closed. */
static int tail_finish(Server *sv, Slot *s) {
  uint64_t now;
  if (s->tail_close) {
    close_slot(sv, s);
    return -1;
  }
  now = host_poll_now_ms();
  s->want_read = s->tail_rd;
  if (s->pend && s->pend_len) {
    s->want_write = 1;
    return 1;
  }
  s->want_write = s->tail_wr;
  if (!s->want_write) s->write_deadline = 0;
  s->deadline = s->tail_deadline;
  /* An absolute time from before a slow write is not a fresh window. */
  if (s->deadline && s->deadline < now + (uint64_t)sv->idle_ms) s->deadline = now + (uint64_t)sv->idle_ms;
  return 0;
}

/* Gather spans that are already determined by the bytes in hand,
   write them once, then account. *progressed is 1 when a batch was
   fully written and *out is a following span the caller can emit
   or batch again. BATCH_EMIT with *progressed 0 means *out is
   unchanged and the caller should emit it directly. */
static int batch_once(Server *sv, Slot *s, StepIn *in, StepOut *out, int *progressed) {
  uint8_t batch[BATCH_CAP];
  BSpan spans[BATCH_SPANS];
  StepOut held_out;
  StepOut final_out;
  StepOut stepped;
  const StepOut *disp;
  size_t batch_len = 0;
  size_t wrote = 0;
  int nspans = 0;
  int committed = 0;
  int held = 0;
  int have_final = 0;
  int er;
  int rc;
  if (progressed) *progressed = 0;
  memset(&held_out, 0, sizeof held_out);
  memset(&final_out, 0, sizeof final_out);
  for (;;) {
    int room;
    if (!s->used) return BATCH_RETURN;
    if (out->close_conn || !out->bytes || out->len == 0) {
      final_out = *out;
      have_final = 1;
      break;
    }
    /* A span bigger than the cap is not copied. Check it before the
       add so a huge len cannot wrap the remaining-room test. */
    room = !out->interim && !out->cont && out->len <= (size_t)BATCH_CAP &&
           batch_len + out->len <= (size_t)BATCH_CAP && nspans < BATCH_SPANS && !s->hold_at;
    if (!room) {
      if (nspans == 0) return BATCH_EMIT;
      held_out = *out;
      held = 1;
      break;
    }
    memcpy(batch + batch_len, out->bytes, out->len);
    spans[nspans].len = out->len;
    spans[nspans].read_more = out->read_more;
    spans[nspans].interim = out->interim;
    spans[nspans].cont = out->cont;
    spans[nspans].wake_at = out->wake_at;
    batch_len += out->len;
    nspans += 1;
    /* The last span in the batch stays outstanding so a close
       response is on the socket before the step drops the tail. */
    if (nspans >= BATCH_SPANS || !out->more) break;
    rc = step_wrote(sv, s, in, spans[nspans - 1].len, out);
    committed = nspans;
    if (!s->used) return BATCH_RETURN;
    if (rc < 0) {
      size_t w = 0;
      (void)emit_span(sv, s, batch, batch_len, 0, &w);
      close_slot(sv, s);
      return BATCH_RETURN;
    }
    if (out->close_conn || !out->bytes || !out->len) {
      final_out = *out;
      have_final = 1;
      break;
    }
    /* That step ran a handler that deferred its response. The span
       is not copied: drive parks it until the hold ends. */
    if (s->hold_at) {
      held_out = *out;
      held = 1;
      break;
    }
  }
  if (nspans == 0 || batch_len == 0) return BATCH_EMIT;
  wrote = 0;
  er = emit_span(sv, s, batch, batch_len, 0, &wrote);
  if (wrote == 0) {
    if (er < 0) {
      /* Spans the step already counts as written are lost with the
         socket. Only a batch of one span, still outstanding, can be
         handed back to the step as failed. */
      if (committed > 0 || spans[0].cont) {
        close_slot(sv, s);
        return BATCH_RETURN;
      }
      in->kind = MURO_STEP_WRITE_FAILED;
      in->n = 0;
      clear_pend(s);
      return BATCH_CONT;
    }
    if (committed == 0) {
      park_indexed(s, &spans[0]);
      return BATCH_RETURN;
    }
  } else if (wrote < batch_len && committed == 0) {
    /* One span, short write: the step parks the rest itself. */
    rc = step_wrote(sv, s, in, wrote, &stepped);
    return after_write_step(sv, s, rc, &stepped);
  }
  if (wrote < batch_len) {
    /* The step has been told WROTE for the first `committed` spans
       and will not see them again. If the last span is still
       outstanding, count it now too: its bytes are in the tail. */
    if (committed < nspans) {
      rc = step_wrote(sv, s, in, spans[nspans - 1].len, &stepped);
      if (!s->used) return BATCH_RETURN;
      if (rc < 0) {
        close_slot(sv, s);
        return BATCH_RETURN;
      }
      disp = &stepped;
    } else {
      disp = held ? &held_out : &final_out;
    }
    return park_tail(sv, s, batch + wrote, batch_len - wrote, disp);
  }
  clear_pend(s);
  if (held) {
    *out = held_out;
    if (progressed) *progressed = 1;
    return BATCH_EMIT;
  }
  if (have_final) {
    if (final_out.close_conn && s->hold_at) {
      hold_close_take(sv, s, &final_out);
      return BATCH_RETURN;
    }
    if (final_out.close_conn) {
      if (final_out.status_now && final_out.status && final_out.status_len)
        write_status(sv, s, final_out.status, final_out.status_len);
      close_slot(sv, s);
      return BATCH_RETURN;
    }
    s->want_read = final_out.read_more;
    s->want_write = final_out.write_more;
    s->deadline = final_out.wake_at;
    return BATCH_RETURN;
  }
  in->kind = MURO_STEP_WROTE;
  in->n = spans[nspans - 1].len;
  return BATCH_CONT;
}

static int write_batched(Server *sv, Slot *s, StepIn *in, StepOut *out) {
  int guard = 0;
  while (s->used && guard < 100000) {
    int progressed = 0;
    int br = batch_once(sv, s, in, out, &progressed);
    guard += 1;
    if (br != BATCH_EMIT) return br;
    /* A held span goes back to drive, which parks it. */
    if (!progressed || !span_batchable(out) || s->hold_at) return BATCH_EMIT;
  }
  if (s->used) {
    fprintf(stderr, "%s: pump fuel exhausted\n", sv->name);
    close_slot(sv, s);
  }
  return BATCH_RETURN;
}

static void drive(Server *sv, Slot *s, StepIn *in) {
  char date[30];
  int guard = 0;
  /* One clock sample for this turn. The idle deadline is armed from
     it. Refreshing it on every partial write would add a clock read
     to the keep-alive path. */
  host_date_fill(date);
  in->date = (const uint8_t *)date;
  in->date_n = 29;
  in->now_ms = host_poll_now_ms();
  while (s->used && guard < 1000000) {
    StepOut out;
    int rc;
    size_t wrote = 0;
    int er;
    guard += 1;
    in->deadline = s->deadline;
    rc = muro_http_step(&s->step, in, &out);
    log_step(sv, &out);
    if (rc < 0) {
      close_slot(sv, s);
      return;
    }
    if (out.close_conn) {
      if (s->hold_at) {
        hold_close_take(sv, s, &out);
        return;
      }
      if (out.status_now && out.status && out.status_len)
        write_status(sv, s, out.status, out.status_len);
      close_slot(sv, s);
      return;
    }
    if (out.bytes && out.len) {
      /* A deferred response: park the span unwritten. The step sees
         an outstanding write, the same as a full socket. */
      if (s->hold_at) {
        park_out_span(s, &out);
        return;
      }
      if (span_batchable(&out)) {
        int br = write_batched(sv, s, in, &out);
        if (br == BATCH_CONT) continue;
        if (br != BATCH_EMIT) return;
        if (!s->used) return;
        if (s->hold_at) {
          park_out_span(s, &out);
          return;
        }
      }
      er = emit_span(sv, s, out.bytes, out.len, out.interim, &wrote);
      if (er == 0) {
        s->want_read = out.read_more;
        s->want_write = 1;
        s->deadline = out.wake_at;
        s->pend = out.bytes;
        s->pend_len = out.len;
        s->pend_interim = out.interim;
        s->pend_cont = out.cont;
        return;
      }
      s->pend = NULL;
      s->pend_len = 0;
      s->pend_interim = 0;
      s->pend_cont = 0;
      if (er < 0) {
        /* Any byte of a 100, including after a short write. The
           pre-split pump closed on that failure and did not step
           evError, which would hold in READ and spin. */
        if (out.cont) {
          close_slot(sv, s);
          return;
        }
        in->kind = MURO_STEP_WRITE_FAILED;
        in->n = 0;
        continue;
      }
      in->kind = MURO_STEP_WROTE;
      in->n = wrote;
      continue;
    }
    s->want_read = out.read_more;
    s->want_write = out.write_more;
    if (!s->want_write) s->write_deadline = 0;
    s->deadline = out.wake_at;
    s->pend = NULL;
    s->pend_len = 0;
    s->pend_interim = 0;
    s->pend_cont = 0;
    return;
  }
  if (s->used) {
    fprintf(stderr, "%s: pump fuel exhausted\n", sv->name);
    close_slot(sv, s);
  }
}
static void h2_flush(Server *sv, Slot *s) {
  if (!s->h2) return;
  for (;;) {
    size_t n = 0;
    size_t wrote = 0;
    const uint8_t *p;
    int er;
    if (!s->used) return;
    p = host_h2_pending(s->h2, &n);
    if (!p || n == 0) {
      s->want_write = 0;
      s->write_deadline = 0;
      s->want_read = host_h2_want_read(s->h2);
      if (host_h2_closing(s->h2)) close_slot(sv, s);
      return;
    }
    er = emit_span(sv, s, p, n, 0, &wrote);
    if (er == 0) {
      s->want_write = 1;
      s->want_read = host_h2_want_read(s->h2);
      return;
    }
    if (er < 0) {
      close_slot(sv, s);
      return;
    }
    host_h2_consume(s->h2, wrote);
    if (!host_h2_closing(s->h2))
      s->deadline = sv_now_ms(sv) + (uint64_t)sv->idle_ms;
  }
}

/* 1 when this call answered OPTIONS *, 0 when it is not that
   request, -1 when the override handler failed. starCode in the
   router book is 1 unless the application set a handler. */
static int answer_star(Server *sv, const MuroHttpRequest *req, MuroHttpResponse *resp) {
  muro__slice allow;
  if (!req || !resp || !sv) return 0;
  if (req->target.n != 1 || !req->target.p || req->target.p[0] != '*') return 0;
  /* starAsk is the book's predicate: OPTIONS and a target of exactly *. */
  if (!rr_starAsk(muro__slice_of(req->method.p, req->method.n),
                  muro__slice_of(req->target.p, req->target.n)))
    return 0;
  if (rr_starCode(sv->options_star ? 1u : 0u) == 0) {
    if (!sv->options_star) return -1;
    return sv->options_star(req, resp, sv->options_star_user) < 0 ? -1 : 1;
  }
  allow = rr_starAllow();
  resp->status = (int)rr_starStatus();
  resp->reason = "No Content";
  resp->reason_len = 10;
  resp->headers = (const char *)allow.p;
  resp->headers_len = allow.n;
  resp->body = NULL;
  resp->body_len = 0;
  return 1;
}

/* The HTTP/1.1 handler the step calls. It runs the application
   handler with the application's user pointer. A response with
   delay_ms above 0 is rendered by the step as usual, and the host
   holds its bytes until delay_ms has passed: hold_at is one
   millisecond past now + delay_ms, because now is truncated to the
   millisecond. The step sees an outstanding write, the same as a
   socket that cannot take more, so no book state changes. Above
   MURO_HTTP_DELAY_MAX_MS the handler counts as failed.
   OPTIONS * is answered here, before the application, so every
   handler gets the book's response without a special case. */
static int h1_handler(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  Slot *s = user;
  Server *sv = s->owner;
  uint64_t at;
  int star;
  int rc;
  /* Headers are complete once the handler runs. Disarm hdr_deadline
     before a streamed body read can re-enter the poll loop. */
  s->hdr_deadline = 0;
  star = answer_star(sv, req, resp);
  if (star < 0) return -1;
  rc = star > 0 ? 0 : sv->handler(req, resp, sv->user);
  if (rc < 0 || resp->delay_ms == 0) return rc;
  if (resp->delay_ms > MURO_HTTP_DELAY_MAX_MS) {
    fprintf(stderr, "%s: delay_ms %u is above %u\n", sv->name, (unsigned)resp->delay_ms,
            (unsigned)MURO_HTTP_DELAY_MAX_MS);
    return -1;
  }
  {
    uint64_t now = host_poll_now_ms();
    uint64_t d = (uint64_t)resp->delay_ms;
    /* now + delay_ms + 1, saturating: the clock is truncated to the
       millisecond, and a wrap would fire at once. */
    if (now > UINT64_MAX - 1 - d) at = UINT64_MAX;
    else at = now + d + 1;
  }
  if (host_timers_push(sv->holds, s->idx, at) < 0) {
    fprintf(stderr, "%s: hold failed\n", sv->name);
    return -1;
  }
  s->hold_at = at;
  s->hold_closing = 0;
  return rc;
}

/* HTTP/2 streams do not defer yet. A deferred response is refused
   rather than sent early: the stream gets the handler-failure path
   (500 when owe_status is set, RST_STREAM otherwise).
   Trailers on resp are HTTP/2 only. host_h2 sends them as HEADERS
   with END_STREAM after DATA, or as the second HEADERS block when
   the body is empty. HTTP/1.1 leaves the field unsent. */
static int h2_handler(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  Server *sv = user;
  int star = answer_star(sv, req, resp);
  int rc;
  if (star < 0) return -1;
  rc = star > 0 ? 0 : sv->handler(req, resp, sv->user);
  if (rc >= 0 && resp->delay_ms > 0) {
    fprintf(stderr, "%s: HTTP/2 does not defer a response; refusing the stream\n", sv->name);
    return -1;
  }
  return rc;
}

/* Allocate (or pop from the per-worker free list) and bind the HTTP/1.1
   step buffers on demand so TLS ALPN h2 and h2c prior-knowledge
   connections never allocate 132 KiB of H1 buffers. */
static int init_h1_step(Server *sv, Slot *s) {
  uint8_t *inb = NULL;
  uint8_t *outb = NULL;
  StepIn in;
  if (s->step.in) return 0;
  if (h1_buf_get(sv, &inb, &outb) < 0) {
    fprintf(stderr, "%s: connection setup failed\n", sv->name);
    return -1;
  }
  muro_http_step_bind(&s->step, inb, sv->in_cap, outb, (size_t)OUT_CAP, &s->hin, &s->want_read,
                      &s->want_write, h1_handler, s, sv->max_body, sv->idle_ms);
  host_in_init(&s->hin, s->fd, sv->max_body);
  host_in_set_transport(&s->hin, sv->xt, s->xc);
  memset(&in, 0, sizeof in);
  in.kind = MURO_STEP_ACCEPTED;
  drive(sv, s, &in);
  return s->used ? 0 : -1;
}

/* 1 HTTP/1.1, 2 HTTP/2, 0 handshake still waiting, -1 failed. */
static int ensure_app(Server *sv, Slot *s) {
  int rc;
  if (s->app == 1 || s->app == 2 || s->app == APP_WS) return s->app;
  if (!s->xc || !sv->xt || !sv->xt->handshake) {
    s->app = 1;
    if (init_h1_step(sv, s) < 0) return -1;
    return 1;
  }
  rc = sv->xt->handshake(s->xc);
  if (rc == 0) {
    s->rd_blocked = sv->xt->read_wants_write(s->xc);
    s->want_read = 1;
    return 0;
  }
  if (rc < 0) return -1;
  if (sv->xt->alpn_h2 && sv->xt->alpn_h2(s->xc)) {
    s->h2 = host_h2_new(h2_handler, sv, sv->max_body, sv->h2_streams);
    if (!s->h2) return -1;
    s->app = 2;
    release_h1_step(sv, s);
    s->deadline = sv_now_ms(sv) + (uint64_t)sv->idle_ms;
    s->want_read = 1;
    return 2;
  }
  s->app = 1;
  if (init_h1_step(sv, s) < 0) return -1;
  return 1;
}

static void h2_readable(Server *sv, Slot *s, int hangup) {
  uint8_t buf[32768];
  uint64_t now = sv_now_ms(sv);
  int got = 0;
  int hit_eof = 0;
  h2_flush(sv, s);
  if (!s->used) return;
  host_h2_set_now(s->h2, now);
  while (host_h2_want_read(s->h2)) {
    ssize_t n = slot_read(sv, s, buf, sizeof buf);
    if (n > 0) {
      got = 1;
      if (host_h2_input(s->h2, buf, (size_t)n) < 0) {
        /* GOAWAY is queued. Stop reading and let h2_flush write it. */
        s->want_read = 0;
        break;
      }
      /* A short read drained the socket, or (TLS) the transport
         buffer: the level-triggered wait reports later bytes, so do
         not spend a read(2) on EAGAIN. */
      if ((size_t)n < sizeof buf && (!s->xc || !sv->xt->pending(s->xc))) break;
      continue;
    }
    if (n == 0) {
      hit_eof = 1;
      break;
    }
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
    close_slot(sv, s);
    return;
  }
  if (!s->used) return;
  if (s->xc) s->rd_blocked = sv->xt->read_wants_write(s->xc);
  if (hit_eof || hangup) host_h2_peer_closed(s->h2);
  if (got && !host_h2_closing(s->h2))
    s->deadline = now + (uint64_t)sv->idle_ms;
  h2_flush(sv, s);
  if (s->used) {
    update_hdr_deadline(sv, s);
    sync_watch(sv, s);
  }
}

static int ws_send_cb(void *ws, int op, const uint8_t *p, size_t n) {
  return ws_conn_send((WsConn *)ws, op, p, n);
}

static void ws_arm(Server *sv, Slot *s) {
  if (s->ws_bye) return;
  s->deadline = host_poll_now_ms() + (uint64_t)sv->idle_ms;
}

/* TLS has no WebSocket path. An empty path is off. */
static int ws_enabled(const Server *sv) { return sv->ws_path && sv->ws_path[0] && !sv->xt; }

/* A request boundary: nothing already accepted is waiting to be written. */
static int ws_http_quiet(const Slot *s) {
  int phase;
  if (s->app != 1 || s->hold_at || tail_owed(s) || s->pend || s->pend_len || s->want_write) return 0;
  phase = muro_http_step_phase(&s->step);
  return phase == MURO_STEP_PH_READ || phase == MURO_STEP_PH_IDLE;
}

static void ws_deliver(Server *sv, Slot *s) {
  if (!s->ws) return;
  for (;;) {
    WsMessage msg;
    if (ws_conn_next(s->ws, &msg) != 1) return;
    if (sv->ws_on_message) sv->ws_on_message(msg.op, msg.p, msg.n, ws_send_cb, s->ws, sv->ws_user);
  }
}

/* Write every queued byte. A short write parks like an HTTP/1.1 span:
   writable, and not readable, until the queue is gone. */
static void ws_flush(Server *sv, Slot *s) {
  if (!s->used || !s->ws) return;
  for (;;) {
    size_t n = 0;
    size_t wrote = 0;
    const uint8_t *p;
    int er;
    if (!s->used) return;
    p = ws_conn_out(s->ws, &n);
    if (!p || n == 0) {
      if (ws_conn_done(s->ws)) {
        close_slot(sv, s);
        return;
      }
      s->want_read = 1;
      s->want_write = 0;
      s->write_deadline = 0;
      return;
    }
    er = emit_span(sv, s, p, n, 0, &wrote);
    if (er == 0) {
      s->want_write = 1;
      s->want_read = 0;
      return;
    }
    if (er < 0) {
      close_slot(sv, s);
      return;
    }
    ws_conn_wrote(s->ws, wrote);
    ws_arm(sv, s);
  }
}

static void ws_pump(Server *sv, Slot *s) {
  ws_deliver(sv, s);
  if (s->used) ws_flush(sv, s);
}

/* 0 when s is a live WebSocket, -1 when it was closed. buf is copied. */
static int ws_enter(Server *sv, Slot *s, const uint8_t *buf, size_t n) {
  WsConn *c;
  int took;
  int peer_eof = s->ws_peer_eof;
  WsConfig wcfg;
  int cap;
  s->ws_peer_eof = 0;
  s->peer_eof = 0;
  c = calloc(1, sizeof *c);
  if (!c) {
    close_slot(sv, s);
    return -1;
  }
  ws_config_init(&wcfg);
  cap = sv->ws_max_message > 0 ? sv->ws_max_message : (64 << 20);
  wcfg.max_message = (size_t)cap;
  wcfg.max_frame = (uint64_t)cap;
  if (ws_conn_init(c, &wcfg) < 0) {
    free(c);
    close_slot(sv, s);
    return -1;
  }
  s->ws = c;
  s->app = APP_WS;
  s->hdr_deadline = 0;
  s->pend = NULL;
  s->pend_len = 0;
  s->pend_interim = 0;
  s->pend_cont = 0;
  s->want_write = 0;
  s->want_read = 1;
  /* Once upgraded, the connection speaks WebSocket exclusively; return
     the HTTP/1.1 step buffers to the worker free list immediately. */
  release_h1_step(sv, s);
  ws_arm(sv, s);
  if (n > 0) {
    took = ws_conn_input(c, buf, n);
    if (took < 0) {
      close_slot(sv, s);
      return -1;
    }
  }
  ws_pump(sv, s);
  if (s->used && peer_eof && s->ws) {
    ws_conn_eof(s->ws);
    ws_flush(sv, s);
  }
  return s->used ? 0 : -1;
}

static void ws_finish_hold(Server *sv, Slot *s) {
  uint8_t *hold;
  size_t n;
  if (!s->used || !s->ws_hold || s->app != 1 || !ws_http_quiet(s)) return;
  if (muro_http_step_in_len(&s->step) != 0) return;
  hold = s->ws_hold;
  n = s->ws_hold_len;
  s->ws_hold = NULL;
  s->ws_hold_len = 0;
  if (ws_enter(sv, s, hold, n) < 0) {
    free(hold);
    return;
  }
  free(hold);
}

/* Move a complete upgrade off the step buffer onto ws_hold.
   1 when the buffer held only that upgrade (in_len is now 0).
   0 when there is nothing to move, or a prefix request remains.
   -1 when the slot was closed.
   Quiet is not required. A response still going out must not see
   these bytes when it finishes and the step parses whatever is left. */
static int ws_snip(Server *sv, Slot *s) {
  uint8_t *p = NULL;
  size_t len = 0;
  size_t cap = 0;
  size_t off;
  uint8_t *hold;
  if (!s->used || !ws_enabled(sv) || s->app != 1 || s->ws_hold) return 0;
  muro_http_step_recv(&s->step, &p, &len, &cap);
  (void)cap;
  if (!p || len == 0) return 0;
  off = ws_upgrade_off(p, len, sv->ws_path);
  if (off >= len) return 0;
  hold = malloc(len - off);
  if (!hold) {
    close_slot(sv, s);
    return -1;
  }
  memcpy(hold, p + off, len - off);
  s->ws_hold = hold;
  s->ws_hold_len = len - off;
  muro_http_step_set_in_len(&s->step, off);
  return off == 0 ? 1 : 0;
}

/* Snip, then enter when the connection is quiet and nothing remains
   in front of the upgrade.
   1 when the caller must not feed BYTES to the step: the socket is a
   WebSocket now, or the buffer was only an upgrade and those bytes
   stay held until the response in front of them has left. */
static int ws_consider(Server *sv, Slot *s) {
  int only;
  if (!s->used) return 1;
  only = ws_snip(sv, s);
  if (!s->used) return 1;
  ws_finish_hold(sv, s);
  if (!s->used || s->app == APP_WS) return 1;
  return only ? 1 : 0;
}

static void ws_readable(Server *sv, Slot *s, int hangup) {
  uint8_t buf[65536];
  int got = 0;
  int hit_eof = 0;
  /* One readiness turn reads at most this many bytes, then yields.
     Level-triggered polling reports anything still queued, so one
     connection cannot hold the loop for a whole burst. */
  size_t budget = 256 * 1024;
  if (!s->ws) {
    close_slot(sv, s);
    return;
  }
  while (s->used && s->want_read && budget > 0) {
    size_t chunk = budget < sizeof buf ? budget : sizeof buf;
    ssize_t n = slot_read(sv, s, buf, chunk);
    int took;
    if (n > 0) {
      took = ws_conn_input(s->ws, buf, (size_t)n);
      got = 1;
      if (took < 0) {
        close_slot(sv, s);
        return;
      }
      /* Deliver before the next read. A run of tiny fragments is
         then consumed as it arrives, the same way the poll echo
         server runs its message loop after each input. Holding
         every frame until EAGAIN made both the scan and the
         buffers grow with the whole burst. */
      ws_deliver(sv, s);
      if (!s->used) return;
      /* A short take is a frame the engine already refused, or a
         request that filled its cap. The rest is not kept. */
      if ((size_t)took < (size_t)n) break;
      budget -= (size_t)n;
      continue;
    }
    if (n == 0) {
      hit_eof = 1;
      break;
    }
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
    close_slot(sv, s);
    return;
  }
  if (!s->used) return;
  /* Messages already buffered are delivered before peer EOF drops them. */
  ws_deliver(sv, s);
  if (!s->used) return;
  if (hit_eof || hangup) ws_conn_eof(s->ws);
  if (got) ws_arm(sv, s);
  ws_flush(sv, s);
  if (s->used) sync_watch(sv, s);
}

static void resume_write(Server *sv, Slot *s) {
  StepIn in;
  size_t wrote = 0;
  int rc;
  if (s->app == APP_WS) {
    ws_flush(sv, s);
    if (s->used) sync_watch(sv, s);
    return;
  }
  if (s->app == 2) {
    h2_flush(sv, s);
    if (s->used) {
      update_hdr_deadline(sv, s);
      sync_watch(sv, s);
    }
    return;
  }
  if (s->used && tail_owed(s)) {
    /* Bytes the step already counts as written go out first. */
    int fr = tail_flush(sv, s);
    if (fr == 1) fr = tail_finish(sv, s);
    if (fr <= 0) {
      if (s->used) {
        ws_consider(sv, s);
        if (s->used) flush_peer_eof(sv, s);
        if (s->used) update_hdr_deadline(sv, s);
        if (s->used) sync_watch(sv, s);
      }
      return;
    }
  }
  if (s->used && s->hold_at) {
    sync_watch(sv, s);
    return;
  }
  if (!s->used || !s->pend || s->pend_len == 0) {
    if (s->used) {
      ws_consider(sv, s);
      if (s->used) flush_peer_eof(sv, s);
      if (s->used) update_hdr_deadline(sv, s);
      if (s->used) sync_watch(sv, s);
    }
    return;
  }
  rc = emit_span(sv, s, s->pend, s->pend_len, s->pend_interim, &wrote);
  if (rc == 0) {
    s->want_write = 1;
    sync_watch(sv, s);
    return;
  }
  if (rc < 0 && s->pend_cont) {
    close_slot(sv, s);
    return;
  }
  memset(&in, 0, sizeof in);
  if (rc < 0) in.kind = MURO_STEP_WRITE_FAILED;
  else {
    in.kind = MURO_STEP_WROTE;
    in.n = wrote;
  }
  s->pend = NULL;
  s->pend_len = 0;
  s->pend_interim = 0;
  s->pend_cont = 0;
  /* Pull a pipelined upgrade out before the finished response lets
     the step parse whatever is still buffered. */
  if (ws_snip(sv, s) < 0 || !s->used) return;
  drive(sv, s, &in);
  if (s->used) {
    ws_consider(sv, s);
    if (s->used) flush_peer_eof(sv, s);
    if (s->used) update_hdr_deadline(sv, s);
    if (s->used) sync_watch(sv, s);
  }
}

/* The first 24 octets matched the preface. Feed the HTTP/2 engine
   from byte 0, including frames that arrived in this same read.
   The step does not see those bytes. */
static void promote_h2c(Server *sv, Slot *s, const uint8_t *buf, size_t len, int got, int hit_eof,
                        int hangup) {
  uint64_t now = sv_now_ms(sv);
  s->h2 = host_h2_new(h2_handler, sv, sv->max_body, sv->h2_streams);
  if (!s->h2) {
    close_slot(sv, s);
    return;
  }
  s->app = 2;
  s->hdr_deadline = 0;
  s->deadline = now + (uint64_t)sv->idle_ms;
  s->want_read = 1;
  host_h2_set_now(s->h2, now);
  if (len > 0 && host_h2_input(s->h2, buf, len) < 0) s->want_read = 0;
  /* host_h2_input consumed buf; drop the HTTP/1.1 buffers if any. */
  release_h1_step(sv, s);
  if (hit_eof || hangup) {
    host_h2_peer_closed(s->h2);
    if (got && !host_h2_closing(s->h2))
      s->deadline = now + (uint64_t)sv->idle_ms;
    h2_flush(sv, s);
    if (s->used) sync_watch(sv, s);
    return;
  }
  h2_readable(sv, s, 0);
}

/* Deliver a remembered peer half-close once every complete
   request from that read has been written. A parked write or a
   held response still owns the order of bytes on the wire. */
static void flush_peer_eof(Server *sv, Slot *s) {
  StepIn in;
  if (!s->used || !s->peer_eof) return;
  /* A pipelined upgrade holds the close as ws_peer_eof and applies
     it in ws_enter. Driving PEER_CLOSED here would drop that hold. */
  if (s->app == APP_WS) {
    s->peer_eof = 0;
    return;
  }
  if (s->ws_hold) return;
  if (s->hold_at) return;
  if (tail_owed(s) || (s->pend && s->pend_len)) return;
  memset(&in, 0, sizeof in);
  in.kind = MURO_STEP_PEER_CLOSED;
  s->peer_eof = 0;
  drive(sv, s, &in);
}

static void on_readable(Server *sv, Slot *s, int hangup) {
  uint8_t *p = NULL;
  size_t len = 0;
  size_t cap = 0;
  int got = 0;
  int hit_eof = 0;
  int fresh;
  int app;
  StepIn in;
  if (s->app == 0) {
    app = ensure_app(sv, s);
    if (app == 0) {
      sync_watch(sv, s);
      return;
    }
    if (app < 0) {
      close_slot(sv, s);
      return;
    }
  }
  if (s->app == APP_WS) {
    ws_readable(sv, s, hangup);
    return;
  }
  if (s->app == 2) {
    h2_readable(sv, s, hangup);
    return;
  }
  if (s->app == APP_PROBE && !s->step.in) {
    uint8_t pbuf[32768];
    size_t plen = s->probe_len;
    int dec;
    if (plen) memcpy(pbuf, s->probe, plen);
    while (plen < sizeof pbuf) {
      size_t want = sizeof pbuf - plen;
      ssize_t n = slot_read(sv, s, pbuf + plen, want);
      if (n > 0) {
        plen += (size_t)n;
        got = 1;
        if ((size_t)n < want) break;
        continue;
      }
      if (n == 0) {
        hit_eof = 1;
        break;
      }
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      close_slot(sv, s);
      return;
    }
    if (!got && !hit_eof && !hangup) return;
    dec = h2c_decide(pbuf, plen, hit_eof || hangup, 0, sv->h2_prior_only);
    if (dec == H2C_HTTP2) {
      s->probe_len = 0;
      promote_h2c(sv, s, pbuf, plen, got, hit_eof, hangup);
      return;
    }
    if (dec == H2C_ERR) {
      s->probe_len = 0;
      probe_goaway(sv, s);
      return;
    }
    if (dec == H2C_NEED && !hit_eof && !hangup && plen <= sizeof s->probe) {
      if (plen) memcpy(s->probe, pbuf, plen);
      s->probe_len = (uint8_t)plen;
      if (got) s->deadline = sv_now_ms(sv) + (uint64_t)sv->idle_ms;
      update_hdr_deadline(sv, s);
      if (s->used) sync_watch(sv, s);
      return;
    }
    probe_goaway(sv, s);
    return;
  }
  muro_http_step_recv(&s->step, &p, &len, &cap);
  fresh = len == 0;
  while (p && len < cap) {
    size_t want = cap - len;
    ssize_t n = slot_read(sv, s, p + len, want);
    if (n > 0) {
      len += (size_t)n;
      muro_http_step_set_in_len(&s->step, len);
      got = 1;
      /* A short nonblocking read drained the socket. Level-triggered
         wait reports bytes that arrive later. A TLS short read can
         still leave a later record in the transport (read-ahead), so
         keep reading while pending is set. A half-close the wait
         already reported is a FIN. One it has not flagged yet stays
         readable and arrives as its own event, so this path does not
         take another read just to tell FIN from EAGAIN. */
      if ((size_t)n < want && (!s->xc || !sv->xt->pending(s->xc))) break;
      continue;
    }
    if (n == 0) {
      hit_eof = 1;
      break;
    }
    if (errno == EINTR) continue;
    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
    close_slot(sv, s);
    return;
  }
  if (s->xc) {
    int blocked = sv->xt->read_wants_write(s->xc);
    if (blocked != s->rd_blocked) {
      s->rd_blocked = blocked;
      if (!got && !hit_eof && !hangup) sync_watch(sv, s);
    }
  }
  if (!got && !hit_eof && !hangup) {
    if (len >= cap) close_slot(sv, s);
    return;
  }
  if (s->app == APP_PROBE) {
    int dec = h2c_decide(p, len, hit_eof || hangup, 0, sv->h2_prior_only);
    if (dec == H2C_HTTP2) {
      promote_h2c(sv, s, p, len, got, hit_eof, hangup);
      return;
    }
    if (dec == H2C_ERR) {
      probe_goaway(sv, s);
      return;
    }
    /* A strict prefix stays here. Eighteen octets of the preface are
       also a finished HTTP/1.1 head, so the step must not see them
       yet. A later read appends in this same buffer. EOF or idle on
       a prefix is HTTP/1.1 on a shared listener and a connection
       error on an h2-only listener (that case already returned).
       The idle window matches a partial HTTP/1.1 read: the arrival
       arms now+idle. */
    if (dec == H2C_NEED && !hit_eof && !hangup) {
      if (got) s->deadline = host_poll_now_ms() + (uint64_t)sv->idle_ms;
      update_hdr_deadline(sv, s);
      if (s->used) sync_watch(sv, s);
      return;
    }
    s->app = 1;
  }
  if (s->app == 1) {
    int peer = hit_eof || hangup;
    /* A close that arrives with the upgrade has to survive until the
       response in front of it has left. The step handles a close on
       its own request, so drop the flag when nothing was held. */
    if (peer) s->ws_peer_eof = 1;
    if (ws_consider(sv, s)) {
      if (s->used) sync_watch(sv, s);
      return;
    }
    if (peer && s->used && !s->ws_hold) s->ws_peer_eof = 0;
  }
  s->deadline = 0;
  if (hit_eof || hangup) s->peer_eof = 1;
  memset(&in, 0, sizeof in);
  in.empty_before = fresh;
  /* Bytes already in the recv buffer are a BYTES fact even when this
     read also saw a half-close. PEER_CLOSED with those bytes would
     finish the first request with keep 1 and drop every complete
     request behind it. Remember the FIN and deliver it after the
     write of that batch, or at once when there were no bytes. */
  if (got) {
    in.kind = MURO_STEP_BYTES;
    drive(sv, s, &in);
  } else {
    in.kind = MURO_STEP_PEER_CLOSED;
    s->peer_eof = 0;
    drive(sv, s, &in);
  }
  if (s->used) {
    ws_consider(sv, s);
    if (s->used) flush_peer_eof(sv, s);
    if (s->used) update_hdr_deadline(sv, s);
    if (s->used) sync_watch(sv, s);
  }
}

static int fd_skipped(int fd);

/* One readiness event for one slot. A write parked on a readable
   socket (wr_blocked) resumes when the socket is readable; the
   transport then reads what it needs. A read parked on a writable
   socket (rd_blocked) runs again when the socket is writable. */
static void slot_event(Server *sv, Slot *s, const HostEv *ev) {
  /* A held slot watches for the peer going away and for room for an
     older tail. A FIN or a reset cancels the hold: the response is
     dropped with the connection, and nothing leaves early. */
  if (s->used && s->hold_at) {
    if (ev->hangup || ev->error) {
      close_slot(sv, s);
      return;
    }
    if (tail_owed(s) && (ev->writable || (s->wr_blocked && ev->readable))) {
      s->wr_blocked = 0;
      resume_write(sv, s);
    }
    if (s->used) sync_slot_deadline(sv, s);
    return;
  }
  if (s->used && s->wr_blocked) {
    if (ev->readable) {
      s->wr_blocked = 0;
      resume_write(sv, s);
    }
  } else if (s->used && ev->writable && s->want_write) {
    resume_write(sv, s);
  }
  if (s->used && ev->writable && s->rd_blocked && s->want_read && !ev->readable)
    on_readable(sv, s, 0);
  if (s->used && ev->readable && s->want_read) on_readable(sv, s, ev->hangup);
  else if (s->used && ev->hangup && s->want_read) on_readable(sv, s, 1);
  else if (s->used && ev->hangup && !ev->writable) close_slot(sv, s);
  if (s->used) {
    sync_slot_deadline(sv, s);
    tls_note_pending(sv, s);
  }
}


/* The hold has run out. Older tail bytes go first, then the held
   span, or the closing status the step returned while held. */
static void release_hold(Server *sv, Slot *s) {
  s->hold_at = 0;
  if (s->hold_closing) {
    s->hold_closing = 0;
    if (tail_owed(s)) {
      if (s->hold_close_len) {
        uint8_t *nb = realloc(s->tail, s->tail_len + s->hold_close_len);
        if (!nb) {
          close_slot(sv, s);
          return;
        }
        memcpy(nb + s->tail_len, s->hold_close, s->hold_close_len);
        s->tail = nb;
        s->tail_len += s->hold_close_len;
      }
      free(s->hold_close);
      s->hold_close = NULL;
      s->hold_close_len = 0;
      s->tail_close = 1;
      resume_write(sv, s);
      if (s->used) {
        sync_watch(sv, s);
        sync_slot_deadline(sv, s);
        tls_note_pending(sv, s);
      }
      return;
    }
    if (s->hold_close_len) write_status(sv, s, s->hold_close, s->hold_close_len);
    close_slot(sv, s);
    return;
  }
  s->want_write = 1;
  resume_write(sv, s);
  if (s->used) {
    sync_watch(sv, s);
    sync_slot_deadline(sv, s);
    tls_note_pending(sv, s);
  }
}

/* Every hold whose time has come. A handler that runs from here and
   defers again sets a deadline after now, so this ends. */
static void release_due(Server *sv, uint64_t now) {
  int id;
  while ((id = host_timers_pop_due(sv->holds, now)) >= 0) {
    Slot *s;
    if (id >= sv->slot_cap) continue;
    s = slot_at(sv, id);
    if (!s->used || !s->hold_at) continue;
    release_hold(sv, s);
  }
}

static void on_tick(Server *sv, Slot *s, uint64_t now) {
  int phase;
  StepIn in;
  int hdr_due;
  int idle_due;
  if (!s->used) return;
  if (s->write_deadline != 0 && s->write_deadline <= now) {
    if (!fd_skipped(s->fd) && (!s->hold_at || tail_owed(s))) {
      close_slot(sv, s);
      return;
    }
  }
  hdr_due = s->hdr_deadline != 0 && s->hdr_deadline <= now;
  idle_due = s->deadline != 0 && s->deadline <= now;
  if (!hdr_due && !idle_due) return;
  if (hdr_due && !idle_due) {
    if (s->hold_at) return;
    if (fd_skipped(s->fd)) {
      s->hdr_deadline = 0;
      return;
    }
    s->hdr_deadline = 0;
    if (s->app == 2) {
      s->deadline = 0;
      host_h2_idle(s->h2);
      h2_flush(sv, s);
      if (s->used) sync_watch(sv, s);
      return;
    }
    if (s->app == APP_PROBE) {
      s->deadline = now;
    } else if (s->app == 1) {
      phase = muro_http_step_phase(&s->step);
      if (phase != MURO_STEP_PH_READ) return;
      s->deadline = now;
    } else {
      return;
    }
  } else if (hdr_due) {
    s->hdr_deadline = 0;
  }
  /* The hold deadline is the timer heap. The step's own deadline
     waits until the held span is out. Unsent bytes from before the
     hold are still bounded by idle_ms. */
  if (s->hold_at) {
    if (tail_owed(s)) close_slot(sv, s);
    return;
  }
  /* The peer has not taken the rest of a batch in a whole idle
     window. The step is past those bytes and cannot be stepped. */
  if (tail_owed(s)) {
    close_slot(sv, s);
    return;
  }
  /* A socket on io_skip is inside muro_http_body_read. Do not step
     the image: the handler or the pull is still on the stack.
     Decide and write leave the book timer off, so a deadline there
     was armed by that wait. Read and idle arm the book timer too.
     Clearing the deadline without body_idle lets the next
     host_io_once arm a new window, and the wait never ends. Set
     body_idle in every phase. The wait returns and that caller
     closes. Do not close_slot here. */
  if (fd_skipped(s->fd)) {
    s->deadline = 0;
    s->body_idle = 1;
    return;
  }
  /* Same idle window as HTTP/1.1. An open socket gets Close 1001
     and a short wait for the peer's Close. The opening handshake
     has no Close to send, so that stall drops the TCP connection. */
  if (s->app == APP_WS) {
    static const char why[] = "idle timeout";
    if (s->ws && s->ws->state == WS_OPEN && !s->ws_bye) {
      s->ws_bye = 1;
      if (ws_conn_close(s->ws, WS_CLOSE_GOING_AWAY, why, sizeof why - 1) < 0) {
        close_slot(sv, s);
        return;
      }
      s->deadline = now + (uint64_t)WS_CLOSE_WAIT_MS;
      ws_flush(sv, s);
      if (s->used) sync_watch(sv, s);
      return;
    }
    close_slot(sv, s);
    return;
  }
  if (s->app == 2) {
    s->deadline = 0;
    host_h2_idle(s->h2);
    h2_flush(sv, s);
    if (s->used) sync_watch(sv, s);
    return;
  }
  if (s->app == 0) {
    close_slot(sv, s);
    return;
  }
  if (s->app == APP_PROBE && !s->step.in) {
    int dec = h2c_decide(s->probe, s->probe_len, 0, 1, sv->h2_prior_only);
    if (dec == H2C_HTTP2) {
      uint8_t tmp[24];
      size_t pn = s->probe_len;
      if (pn) memcpy(tmp, s->probe, pn);
      s->probe_len = 0;
      promote_h2c(sv, s, tmp, pn, 0, 0, 0);
      return;
    }
    probe_goaway(sv, s);
    return;
  }
  phase = muro_http_step_phase(&s->step);
  if (phase != MURO_STEP_PH_READ && phase != MURO_STEP_PH_IDLE) {
    s->deadline = 0;
    s->body_idle = 1;
    return;
  }
  /* Idle while the preface is still open. A full preface is HTTP/2
     even now. A prefix on a shared listener falls through as
     HTTP/1.1. A prefix on an h2-only listener is GOAWAY. */
  if (s->app == APP_PROBE) {
    uint8_t *bp = NULL;
    size_t blen = 0;
    size_t bcap = 0;
    int dec;
    muro_http_step_recv(&s->step, &bp, &blen, &bcap);
    (void)bcap;
    dec = h2c_decide(bp, blen, 0, 1, sv->h2_prior_only);
    if (dec == H2C_HTTP2) {
      promote_h2c(sv, s, bp, blen, 0, 0, 0);
      return;
    }
    if (dec == H2C_ERR) {
      probe_goaway(sv, s);
      return;
    }
    s->app = 1;
  }
  if (s->app == 1) {
    int skip = ws_consider(sv, s);
    if (!s->used) return;
    if (skip) {
      /* Enter armed a fresh deadline. A hold that is not quiet yet
         must not leave a deadline in the past and spin the timer. */
      if (s->app != APP_WS) s->deadline = 0;
      sync_watch(sv, s);
      return;
    }
  }
  s->deadline = 0;
  memset(&in, 0, sizeof in);
  in.kind = MURO_STEP_NOW;
  drive(sv, s, &in);
  if (s->used) {
    ws_consider(sv, s);
    if (s->used) sync_watch(sv, s);
  }
}

/* These servers do not call muro_http_body_read while the image is
   in read or idle. c/test_serve still runs this branch: a skipped
   fd, phase read or idle, deadline already due. Returns 0 when
   on_tick sets body_idle, clears the deadline, and leaves the slot
   open. A fall-through would step the image or close the slot. */
int host_test_skipped_tick(int phase) {
  Server sv;
  Slot s;
  int saved_depth;
  int saved_skip;
  int rc;
  saved_depth = io_depth;
  saved_skip = io_skip[0];
  memset(&sv, 0, sizeof sv);
  memset(&s, 0, sizeof s);
  sv.listen_fd = -1;
  s.used = 1;
  /* -1 is not a live socket. close(-1) does not drop a real fd
     if on_tick falls through into close_slot. */
  s.fd = -1;
  s.deadline = 1;
  muro_http_step_set_phase(&s.step, phase);
  io_skip[0] = s.fd;
  io_depth = 1;
  on_tick(&sv, &s, 2);
  rc = (s.used && s.body_idle == 1 && s.deadline == 0) ? 0 : -1;
  io_depth = saved_depth;
  io_skip[0] = saved_skip;
  return rc;
}

unsigned long host_test_timer_ticks(void) { return host_timer_ticks; }

/* A skipped fd inside muro_http_body_read has already finished headers.
   slot_soonest_deadline must ignore a stale hdr_deadline (and
   write_deadline), and on_tick must clear a stale hdr_deadline rather
   than leaving it in the past to re-arm 1 ms timers. */
static uint64_t slot_soonest_deadline(const Slot *s);

int host_test_skipped_hdr_deadline(void) {
  Server sv;
  Slot s;
  int saved_depth;
  int saved_skip;
  uint64_t soon;
  int rc;
  saved_depth = io_depth;
  saved_skip = io_skip[0];
  memset(&sv, 0, sizeof sv);
  memset(&s, 0, sizeof s);
  sv.listen_fd = -1;
  s.used = 1;
  s.fd = -1;
  s.app = 1;
  s.deadline = 5000;
  s.hdr_deadline = 1;
  s.write_deadline = 2;
  muro_http_step_set_phase(&s.step, MURO_STEP_PH_DECIDE);
  io_skip[0] = s.fd;
  io_depth = 1;
  soon = slot_soonest_deadline(&s);
  on_tick(&sv, &s, 10);
  rc = (soon == 5000 && s.used && s.hdr_deadline == 0 && s.body_idle == 0 && s.deadline == 5000)
           ? 0
           : -1;
  io_depth = saved_depth;
  io_skip[0] = saved_skip;
  return rc;
}

int host_test_h1_buf_pool(void) {
  Server sv;
  uint8_t *in1 = NULL, *out1 = NULL;
  uint8_t *in2 = NULL, *out2 = NULL;
  uint8_t *in3 = NULL, *out3 = NULL;
  int rc = 0;

  /* Reuse and cap enforcement with standard IN_CAP. */
  memset(&sv, 0, sizeof sv);
  sv.max_conn = 2;
  sv.in_cap = (size_t)IN_CAP;
  if (h1_buf_get(&sv, &in1, &out1) != 0 || !in1 || !out1) return -1;
  if (h1_buf_get(&sv, &in2, &out2) != 0 || !in2 || !out2) {
    free(in1);
    free(out1);
    return -1;
  }
  if (h1_buf_get(&sv, &in3, &out3) != 0 || !in3 || !out3) {
    free(in1);
    free(out1);
    free(in2);
    free(out2);
    return -1;
  }
  h1_buf_put(&sv, in1, (size_t)IN_CAP, out1, (size_t)OUT_CAP);
  h1_buf_put(&sv, in2, (size_t)IN_CAP, out2, (size_t)OUT_CAP);
  /* Cap is min(max_conn=2, H1_BUF_POOL_MAX); third pair must be freed, not pooled. */
  h1_buf_put(&sv, in3, (size_t)IN_CAP, out3, (size_t)OUT_CAP);
  if (sv.h1_free_n != 2) rc = -1;
  /* LIFO reuse: popping twice returns in2/out2 then in1/out1 without allocating. */
  {
    uint8_t *ri = NULL, *ro = NULL;
    if (h1_buf_get(&sv, &ri, &ro) != 0 || ri != in2 || ro != out2 || sv.h1_free_n != 1) rc = -1;
    h1_buf_put(&sv, ri, (size_t)IN_CAP, ro, (size_t)OUT_CAP);
  }
  h1_buf_pool_free(&sv);
  if (sv.h1_free != NULL || sv.h1_free_n != 0) rc = -1;

  /* MURO_TEST_IN_CAP smaller than IN_CAP must never enter the pool. */
  memset(&sv, 0, sizeof sv);
  sv.max_conn = 8;
  sv.in_cap = 512;
  in1 = out1 = NULL;
  if (h1_buf_get(&sv, &in1, &out1) != 0 || !in1 || !out1) return -1;
  h1_buf_put(&sv, in1, 512, out1, (size_t)OUT_CAP);
  if (sv.h1_free != NULL || sv.h1_free_n != 0) rc = -1;
  /* A mismatched buffer capacity passed while sv.in_cap == IN_CAP also bypasses. */
  sv.in_cap = (size_t)IN_CAP;
  in1 = malloc(512);
  out1 = malloc((size_t)OUT_CAP);
  if (!in1 || !out1) {
    free(in1);
    free(out1);
    return -1;
  }
  h1_buf_put(&sv, in1, 512, out1, (size_t)OUT_CAP);
  if (sv.h1_free != NULL || sv.h1_free_n != 0) rc = -1;
  h1_buf_pool_free(&sv);
  return rc;
}

static int take_conn(int lfd, struct sockaddr_in *peer, socklen_t *len) {
#if defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
  int fd = accept4(lfd, (struct sockaddr *)peer, len, SOCK_CLOEXEC | SOCK_NONBLOCK);
  if (fd >= 0 || errno != ENOSYS) return fd;
#endif
  return accept(lfd, (struct sockaddr *)peer, len);
}

/* 0 adopted, 1 skipped this fd, -1 stop accepting. Closes fd unless
   it was adopted. */
static int adopt_fd(Server *sv, int fd) {
  Slot *s = NULL;
  int i;
  if (set_nb_cloexec(fd) < 0) {
    close(fd);
    return 1;
  }
  if (set_int(fd, IPPROTO_TCP, TCP_NODELAY, 1) < 0) {
    close(fd);
    return 1;
  }
#ifdef SO_NOSIGPIPE
  if (set_int(fd, SOL_SOCKET, SO_NOSIGPIPE, 1) < 0) {
    close(fd);
    return 1;
  }
#endif
  for (i = 0; i < sv->slot_cap; i++) {
    Slot *cand = slot_at(sv, i);
    if (!cand->used) {
      s = cand;
      break;
    }
  }
  if (!s) {
    if (sv->slot_cap >= sv->max_conn) {
      close(fd);
      return -1;
    }
    s = slot_grow(sv);
    if (!s) {
      close(fd);
      fprintf(stderr, "%s: connection setup failed\n", sv->name);
      return -1;
    }
  }
  slot_reset(s);
  s->fd = fd;
  if (sv->xt) {
    s->xc = sv->xt->open(sv->xt, fd);
    if (!s->xc) {
      close(fd);
      slot_reset(s);
      fprintf(stderr, "%s: transport setup failed\n", sv->name);
      return 1;
    }
  }
  s->owner = sv;
  s->used = 1;
  sv->nconn += 1;
  fd_slot_set(sv, fd, s);
  /* TLS waits for ALPN before allocating HTTP/1.1 buffers; h2-only
     cleartext probes the 24-byte preface in Slot.probe and never
     allocates HTTP/1.1 buffers. */
  if (sv->xt && sv->xt->handshake) {
    s->app = 0;
    s->want_read = 1;
    s->deadline = sv_now_ms(sv) + (uint64_t)sv->idle_ms;
  } else if (sv->h2_prior_only) {
    s->app = APP_PROBE;
    s->probe_len = 0;
    s->want_read = 1;
    s->deadline = sv_now_ms(sv) + (uint64_t)sv->idle_ms;
  } else {
    s->app = APP_PROBE;
    if (init_h1_step(sv, s) < 0) {
      close_slot(sv, s);
      return -1;
    }
    ws_consider(sv, s);
    if (!s->used) return -1;
  }
  sync_watch(sv, s);
  sync_slot_deadline(sv, s);
  if (sv->fatal) return -1;
  return 0;
}

/* Close a complete SCM_RIGHTS fd that arrived in a truncated
   control buffer. A short header is not a socket to close. */
static void close_truncated_fds(struct msghdr *msg, char *cbuf, size_t cap) {
  struct cmsghdr *cmsg;
  unsigned char *base = (unsigned char *)cbuf;
  if (msg->msg_controllen > cap) return;
  for (cmsg = CMSG_FIRSTHDR(msg); cmsg; cmsg = CMSG_NXTHDR(msg, cmsg)) {
    unsigned char *hdr = (unsigned char *)cmsg;
    int passed = -1;
    size_t off;
    if (hdr < base) break;
    off = (size_t)(hdr - base);
    if (off + sizeof(struct cmsghdr) > msg->msg_controllen) break;
    if (cmsg->cmsg_len < CMSG_LEN(sizeof(int))) continue;
    if (off + cmsg->cmsg_len > msg->msg_controllen) continue;
    if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) continue;
    memcpy(&passed, CMSG_DATA(cmsg), sizeof passed);
    if (passed >= 0) close(passed);
  }
}

/* One SCM_RIGHTS message. 1 and *out set, 0 on a clean close, -1 on
   error. *out is -1 when the message carried no fd. MSG_CTRUNC is
   an error: it is not "no fd" and it is not a socket to adopt. */
static int recv_passed(int ch, int *out) {
  struct msghdr msg;
  struct iovec iov;
  char dummy = 0;
  char cbuf[CMSG_SPACE(sizeof(int))];
  struct cmsghdr *cmsg;
  ssize_t n;
  *out = -1;
  memset(&msg, 0, sizeof msg);
  memset(cbuf, 0, sizeof cbuf);
  iov.iov_base = &dummy;
  iov.iov_len = 1;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof cbuf;
  n = recvmsg(ch, &msg, 0);
  if (n < 0) return -1;
  if (n == 0) return 0;
  if (msg.msg_flags & MSG_CTRUNC) {
    close_truncated_fds(&msg, cbuf, sizeof cbuf);
    errno = EMSGSIZE;
    return -1;
  }
  for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
    if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
        cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
      memcpy(out, CMSG_DATA(cmsg), sizeof *out);
      break;
    }
  }
  return 1;
}

/* One byte per received fd. The parent keeps its own copy until
   these bytes arrive, so it must read them or the socketpair fills. */
static void flush_acks(Server *sv) {
  if (!sv->channel || sv->listen_fd < 0) return;
  while (sv->ack_owed > 0) {
    char buf[64];
    int n = sv->ack_owed > 64 ? 64 : sv->ack_owed;
    ssize_t w;
    memset(buf, 'a', (size_t)n);
    w = send(sv->listen_fd, buf, (size_t)n, 0);
    if (w < 0 && errno == EINTR) continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (w <= 0) {
      sv->ack_owed = 0;
      return;
    }
    sv->ack_owed -= (int)w;
  }
}

static void take_passed(Server *sv) {
  while (sv->nconn < sv->max_conn && !sv->fatal && sv->listen_fd >= 0) {
    int fd = -1;
    int rc = recv_passed(sv->listen_fd, &fd);
    if (rc < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      fprintf(stderr, "%s: recv fd: %s\n", sv->name, strerror(errno));
      break;
    }
    if (rc == 0) {
      int lfd = sv->listen_fd;
      sv->listen_fd = -1;
      if (sv->pq) (void)host_poll_watch(sv->pq, lfd, 0, 0);
      close(lfd);
      break;
    }
    if (fd < 0) continue;
    sv->ack_owed += 1;
    flush_acks(sv);
    if (adopt_fd(sv, fd) < 0) break;
  }
  (void)sync_listen(sv);
}

static void accept_some(Server *sv) {
  if (sv->listen_fd < 0) return;
  if (sv->channel) {
    flush_acks(sv);
    if (!sv->draining) take_passed(sv);
    else (void)sync_listen(sv);
    return;
  }
  if (sv->draining) return;
  while (sv->nconn < sv->max_conn && !sv->fatal) {
    struct sockaddr_in peer;
    socklen_t len = sizeof peer;
    int fd = take_conn(sv->listen_fd, &peer, &len);
    if (fd < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return;
      fprintf(stderr, "%s: accept: %s\n", sv->name, strerror(errno));
      return;
    }
    if (adopt_fd(sv, fd) < 0) return;
  }
  (void)sync_listen(sv);
}

static Slot *find_slot(Server *sv, int fd) {
  int i;
  if (fd < 0) return NULL;
  if (!sv->fd_linear && sv->fd_slot && fd < sv->fd_slot_cap) {
    Slot *s = sv->fd_slot[fd];
    if (!s) return NULL;
    if (s->used && s->fd == fd) return s;
  }
  for (i = 0; i < sv->slot_cap; i++) {
    Slot *s = slot_at(sv, i);
    if (s->used && s->fd == fd) return s;
  }
  return NULL;
}

static uint64_t slot_soonest_deadline(const Slot *s) {
  uint64_t d = 0;
  int skipped;
  if (!s->used) return 0;
  skipped = fd_skipped(s->fd);
  if (s->deadline != 0 && (!s->hold_at || tail_owed(s))) d = s->deadline;
  if (s->hdr_deadline != 0 && !s->hold_at && !skipped && (d == 0 || s->hdr_deadline < d))
    d = s->hdr_deadline;
  if (s->write_deadline != 0 && !skipped && (!s->hold_at || tail_owed(s)) &&
      (d == 0 || s->write_deadline < d))
    d = s->write_deadline;
  return d;
}

static void sync_slot_deadline(Server *sv, Slot *s) {
  uint64_t d;
  if (!sv || !sv->deadlines || !s) return;
  if (!s->used) {
    if (s->armed_slot_dl) {
      host_timers_drop(sv->deadlines, s->idx);
      s->armed_slot_dl = 0;
    }
    return;
  }
  d = slot_soonest_deadline(s);
  if (d == s->armed_slot_dl) return;
  if (d == 0) {
    host_timers_drop(sv->deadlines, s->idx);
    s->armed_slot_dl = 0;
    return;
  }
  if (host_timers_push(sv->deadlines, s->idx, d) < 0) {
    sv->deadlines_dirty = 1;
    return;
  }
  s->armed_slot_dl = d;
}

static void arm_soonest(Server *sv) {
  uint64_t soon = 0;
  uint64_t now;
  unsigned ms;
  int any = 0;
  if (io_depth == 0 && sv->deadlines && !sv->deadlines_dirty) {
    if (host_timers_count(sv->deadlines) > 0) {
      soon = host_timers_min(sv->deadlines);
      any = 1;
    }
  } else {
    int i;
    for (i = 0; i < sv->slot_cap; i++) {
      uint64_t d = slot_soonest_deadline(slot_at(sv, i));
      if (d == 0) continue;
      if (!any || d < soon) {
        soon = d;
        any = 1;
      }
    }
  }
  if (host_timers_count(sv->holds) > 0) {
    uint64_t h = host_timers_min(sv->holds);
    if (!any || h < soon) {
      soon = h;
      any = 1;
    }
  }
  if (sv->draining && sv->drain_deadline != 0 && (!any || sv->drain_deadline < soon)) {
    soon = sv->drain_deadline;
    any = 1;
  }
  if (!any) {
    if (sv->armed_deadline != 0) {
      host_poll_arm(sv->pq, 0);
      sv->armed_deadline = 0;
    }
    return;
  }
  if (soon == sv->armed_deadline) return;
  now = host_poll_now_ms();
  if (soon <= now) ms = 1;
  else if (soon - now > 86400000ull) ms = 86400000u;
  else ms = (unsigned)(soon - now);
  if (host_poll_arm(sv->pq, ms) < 0) {
    fprintf(stderr, "%s: timer: %s\n", sv->name, strerror(errno));
    return;
  }
  sv->armed_deadline = soon;
}

static int listen_on(const char *host, int port, int reuseport) {
#if defined(SOCK_CLOEXEC)
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
  int fd = socket(AF_INET, SOCK_STREAM, 0);
#endif
  struct sockaddr_in addr;
  if (fd < 0) return -1;
  if (set_int(fd, SOL_SOCKET, SO_REUSEADDR, 1) < 0) {
    close(fd);
    return -1;
  }
  if (reuseport) {
#ifdef SO_REUSEPORT
    if (set_int(fd, SOL_SOCKET, SO_REUSEPORT, 1) < 0) {
      close(fd);
      return -1;
    }
#else
    (void)reuseport;
    close(fd);
    errno = ENOTSUP;
    return -1;
#endif
  }
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
    close(fd);
    return -2;
  }
  if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
    close(fd);
    return -1;
  }
  /* The kernel clamps this to somaxconn. A busy handoff stops
     accept and this queue is the backpressure. */
  if (listen(fd, SOMAXCONN) < 0) {
    close(fd);
    return -1;
  }
  if (set_nb_cloexec(fd) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int bound_port(int fd) {
  struct sockaddr_in addr;
  socklen_t len = sizeof addr;
  if (getsockname(fd, (struct sockaddr *)&addr, &len) < 0) return -1;
  return (int)ntohs(addr.sin_port);
}

static int parse_i(const char *s, long lo, long hi, int *out) {
  char *end = NULL;
  long v;
  if (!s || !*s) return -1;
  errno = 0;
  v = strtol(s, &end, 10);
  if (errno || !end || *end || v < lo || v > hi) return -1;
  *out = (int)v;
  return 0;
}

void muro_http_config_init(MuroHttpConfig *cfg) {
  if (!cfg) return;
  memset(cfg, 0, sizeof *cfg);
  cfg->port = 8080;
  cfg->idle_ms = 5000;
  cfg->max_conn = 128;
  cfg->max_body = 8 * 1024 * 1024;
  cfg->drain_ms = 1000;
  cfg->workers = 1;
  cfg->h2_max_streams = HOST_H2_DEFAULT_STREAMS;
  cfg->gzip = 0;
  cfg->gzip_min_bytes = 256;
  cfg->gzip_level = 1;
  cfg->ws_path = NULL;
  cfg->ws_on_message = NULL;
  cfg->ws_user = NULL;
  cfg->ws_max_message = 64 << 20;
}

/* A request-target path: one slash, then no space, control byte, '?' or '#'. */
static int ws_path_ok(const char *p) {
  size_t n;
  size_t i;
  if (!p || !p[0]) return 0;
  n = strlen(p);
  if (n > 256 || p[0] != '/') return 0;
  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)p[i];
    if (c <= 0x20 || c == 0x7f || c == '?' || c == '#') return 0;
  }
  return 1;
}

void muro_http_config_usage(FILE *out, const MuroHttpConfig *cfg) {
  const char *name = cfg_name(cfg);
  if (!out) return;
  fprintf(out,
          "%s — HTTP/1.1\n"
          "\n"
          "  --bind HOST            IPv4 address. default 127.0.0.1\n"
          "  --port N               listen port (0 picks one). default 8080\n"
          "  --idle-ms N            idle tick. default 5000\n"
          "  --max-connections N    accept cap. default 128, max 65536\n"
          "  --max-body N           body cap in bytes. default 8388608\n"
          "  --drain-ms N           SIGINT/SIGTERM drain. default 1000\n"
          "  --workers N            processes. default 1, max 64\n"
          "  --h2-max-streams N     HTTP/2 concurrent streams. default 100, max 256\n"
          "  --wait NAME            poll, kqueue, or epoll. default is native\n"
          "  --tls-cert PEM         serve HTTPS with this certificate chain\n"
          "  --tls-key PEM          private key for --tls-cert\n"
          "  --gzip                 gzip a buffered response when the client accepts it\n"
          "  --gzip-min-bytes N     smallest body to gzip. default 256\n"
          "  --gzip-level N         gzip level, 1 through 9. default 1\n"
          "  --ws-path PATH         plain-TCP WebSocket path. default off\n"
          "  --ws-max-message N     WebSocket message cap in bytes. default 67108864\n"
          "  --h2-prior-only        cleartext is HTTP/2 prior knowledge only\n"
          "\n"
          "Environment, used when the flag is absent: MURO_HTTP_BIND,\n"
          "MURO_HTTP_PORT, MURO_HTTP_IDLE_MS, MURO_HTTP_MAX_CONNECTIONS,\n"
          "MURO_HTTP_MAX_BODY, MURO_HTTP_DRAIN_MS, MURO_HTTP_WORKERS,\n"
          "MURO_HTTP_H2_MAX_STREAMS, MURO_HTTP_WAIT, MURO_HTTP_TLS_CERT,\n"
          "MURO_HTTP_TLS_KEY, MURO_HTTP_GZIP, MURO_HTTP_GZIP_MIN_BYTES,\n"
          "MURO_HTTP_GZIP_LEVEL, MURO_HTTP_WS_PATH,\n"
          "MURO_HTTP_WS_MAX_MESSAGE, MURO_HTTP_H2_PRIOR_ONLY.\n"
          "Gzip is off unless --gzip or MURO_HTTP_GZIP=1 (0 or 1 only).\n"
          "br in Accept-Encoding is ignored. Gzip uses libdeflate when\n"
          "the binary is built with it, and zlib otherwise.\n"
          "HTTPS needs a -tls build (OpenSSL). It is TLS 1.2 or newer\n"
          "and ALPN http/1.1. Without the TLS flags the port is plain HTTP.\n"
          "A cleartext connection is HTTP/2 when its first bytes are the\n"
          "connection preface (prior knowledge, h2c). On a shared listener\n"
          "the first octet that breaks the preface prefix makes it HTTP/1.1\n"
          "on that same port. --h2-prior-only (or MURO_HTTP_H2_PRIOR_ONLY=1)\n"
          "does not speak HTTP/1.1: an invalid preface, or a preface prefix\n"
          "ended by EOF or the idle timeout, is a connection error of type\n"
          "PROTOCOL_ERROR (GOAWAY, then close). A preface prefix with the\n"
          "peer still open still waits. An HTTP/1.1 Upgrade to h2c is not\n"
          "used. OPTIONS * is answered 204 with Allow of the known methods,\n"
          "unless the application sets its own handler. That response does\n"
          "not close the connection.\n"
          "--ws-path names one request path on a plain-TCP listener.\n"
          "A request on that path with Upgrade: websocket is served by\n"
          "the WebSocket engine. Any other request, including that path\n"
          "without the upgrade, stays HTTP/1.1. A TLS listener ignores\n"
          "the path. An open WebSocket uses the same idle-ms window.\n"
          "When it expires the host sends Close 1001 (\"idle timeout\")\n"
          "and waits 2 seconds for the peer's Close before it drops the\n"
          "TCP connection. A stall before the opening handshake finishes\n"
          "drops the connection with no Close frame.\n"
          "--ws-max-message is the largest WebSocket message and the\n"
          "largest frame, in bytes. The default is 67108864. A value\n"
          "outside 1..2147483647 is rejected. A message over the cap is\n"
          "refused with Close 1009 before the payload is buffered.\n"
          "The default bind host is 127.0.0.1. One worker is one process.\n"
          "max-connections is per worker. SIGINT and SIGTERM stop\n"
          "accepting, finish an in-flight request, and close idle\n"
          "connections. Each worker drains itself. The process exits\n"
          "when the drain time is up.\n",
          name);
}

/* MURO_HTTP_GZIP is only "0" or "1". Anything else, including empty, is an error. */
static int take_env_bool(const MuroHttpConfig *cfg, const char *env, int *slot) {
  const char *v = getenv(env);
  if (!v) return 0;
  if (v[0] == '0' && v[1] == 0) {
    *slot = 0;
    return 0;
  }
  if (v[0] == '1' && v[1] == 0) {
    *slot = 1;
    return 0;
  }
  fprintf(stderr, "%s: bad %s\n", cfg_name(cfg), env);
  return -1;
}

static int take_env_i(const MuroHttpConfig *cfg, const char *env, long lo, long hi, int *slot) {
  const char *v = getenv(env);
  if (!v) return 0;
  if (parse_i(v, lo, hi, slot) < 0) {
    fprintf(stderr, "%s: bad %s\n", cfg_name(cfg), env);
    return -1;
  }
  return 0;
}

int muro_http_config_env(MuroHttpConfig *cfg) {
  const char *bind;
  if (!cfg) return -1;
  if (take_env_i(cfg, "MURO_HTTP_PORT", 0, 65535, &cfg->port) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_IDLE_MS", 1, 86400000, &cfg->idle_ms) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_MAX_CONNECTIONS", 1, MURO_HTTP_MAX_CONN, &cfg->max_conn) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_MAX_BODY", 0, 2147483647L, &cfg->max_body) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_DRAIN_MS", 0, 86400000L, &cfg->drain_ms) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_WORKERS", 1, 64, &cfg->workers) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_H2_MAX_STREAMS", 1, HOST_H2_MAX_STREAMS, &cfg->h2_max_streams) < 0)
    return -1;
  {
    const char *wait = getenv("MURO_HTTP_WAIT");
    if (wait && (!wait[0] || !host_poll_supported(wait))) {
      fprintf(stderr, "%s: bad MURO_HTTP_WAIT\n", cfg_name(cfg));
      return -1;
    }
  }
  {
    const char *cert = getenv("MURO_HTTP_TLS_CERT");
    const char *key = getenv("MURO_HTTP_TLS_KEY");
    if ((cert && !cert[0]) || (key && !key[0])) {
      fprintf(stderr, "%s: bad MURO_HTTP_TLS_CERT or MURO_HTTP_TLS_KEY\n", cfg_name(cfg));
      return -1;
    }
    if (cert) cfg->tls_cert = cert;
    if (key) cfg->tls_key = key;
  }
  if (take_env_bool(cfg, "MURO_HTTP_GZIP", &cfg->gzip) < 0) return -1;
  if (take_env_bool(cfg, "MURO_HTTP_H2_PRIOR_ONLY", &cfg->h2_prior_only) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_GZIP_MIN_BYTES", 0, 2147483647L, &cfg->gzip_min_bytes) < 0)
    return -1;
  if (take_env_i(cfg, "MURO_HTTP_GZIP_LEVEL", 1, 9, &cfg->gzip_level) < 0) return -1;
  if (take_env_i(cfg, "MURO_HTTP_WS_MAX_MESSAGE", 1, 2147483647L, &cfg->ws_max_message) < 0)
    return -1;
  {
    const char *ws = getenv("MURO_HTTP_WS_PATH");
    if (ws) {
      if (!ws_path_ok(ws)) {
        fprintf(stderr, "%s: bad MURO_HTTP_WS_PATH\n", cfg_name(cfg));
        return -1;
      }
      cfg->ws_path = ws;
    }
  }
  bind = getenv("MURO_HTTP_BIND");
  if (bind) {
    if (!bind[0]) {
      fprintf(stderr, "%s: bad MURO_HTTP_BIND\n", cfg_name(cfg));
      return -1;
    }
    cfg->bind_host = bind;
  }
  return 0;
}

int muro_http_config_arg(MuroHttpConfig *cfg, int *index, int argc, char **argv) {
  const char *a;
  const char *val;
  int *slot = NULL;
  long lo = 0;
  long hi = 0;
  if (!cfg || !index || !argv || *index < 0 || *index >= argc) return -1;
  a = argv[*index];
  if (!a) return -1;
  if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) return 2;
  if (strcmp(a, "--bind") == 0) {
    if (*index + 1 >= argc) {
      fprintf(stderr, "%s: --bind needs a value\n", cfg_name(cfg));
      return -1;
    }
    *index += 1;
    val = argv[*index];
    if (!val || !val[0]) {
      fprintf(stderr, "%s: bad --bind\n", cfg_name(cfg));
      return -1;
    }
    cfg->bind_host = val;
    return 1;
  }
  if (strcmp(a, "--tls-cert") == 0 || strcmp(a, "--tls-key") == 0) {
    if (*index + 1 >= argc) {
      fprintf(stderr, "%s: %s needs a value\n", cfg_name(cfg), a);
      return -1;
    }
    *index += 1;
    val = argv[*index];
    if (!val || !val[0]) {
      fprintf(stderr, "%s: bad %s\n", cfg_name(cfg), a);
      return -1;
    }
    if (strcmp(a, "--tls-cert") == 0) cfg->tls_cert = val;
    else cfg->tls_key = val;
    return 1;
  }
  if (strcmp(a, "--gzip") == 0) {
    cfg->gzip = 1;
    return 1;
  }
  if (strcmp(a, "--h2-prior-only") == 0) {
    cfg->h2_prior_only = 1;
    return 1;
  }
  if (strcmp(a, "--ws-path") == 0) {
    if (*index + 1 >= argc) {
      fprintf(stderr, "%s: --ws-path needs a value\n", cfg_name(cfg));
      return -1;
    }
    *index += 1;
    val = argv[*index];
    if (!ws_path_ok(val)) {
      fprintf(stderr, "%s: bad --ws-path\n", cfg_name(cfg));
      return -1;
    }
    cfg->ws_path = val;
    return 1;
  }
  if (strcmp(a, "--wait") == 0) {
    if (*index + 1 >= argc) {
      fprintf(stderr, "%s: --wait needs a value\n", cfg_name(cfg));
      return -1;
    }
    *index += 1;
    val = argv[*index];
    if (!val || !host_poll_supported(val)) {
      fprintf(stderr, "%s: bad --wait\n", cfg_name(cfg));
      return -1;
    }
    if (setenv("MURO_HTTP_WAIT", val, 1) != 0) return -1;
    return 1;
  }
  if (strcmp(a, "--port") == 0) {
    slot = &cfg->port;
    lo = 0;
    hi = 65535;
  } else if (strcmp(a, "--idle-ms") == 0) {
    slot = &cfg->idle_ms;
    lo = 1;
    hi = 86400000;
  } else if (strcmp(a, "--max-connections") == 0) {
    slot = &cfg->max_conn;
    lo = 1;
    hi = MURO_HTTP_MAX_CONN;
  } else if (strcmp(a, "--max-body") == 0) {
    slot = &cfg->max_body;
    lo = 0;
    hi = 2147483647L;
  } else if (strcmp(a, "--drain-ms") == 0) {
    slot = &cfg->drain_ms;
    lo = 0;
    hi = 86400000L;
  } else if (strcmp(a, "--workers") == 0) {
    slot = &cfg->workers;
    lo = 1;
    hi = 64;
  } else if (strcmp(a, "--h2-max-streams") == 0) {
    slot = &cfg->h2_max_streams;
    lo = 1;
    hi = HOST_H2_MAX_STREAMS;
  } else if (strcmp(a, "--gzip-min-bytes") == 0) {
    slot = &cfg->gzip_min_bytes;
    lo = 0;
    hi = 2147483647L;
  } else if (strcmp(a, "--gzip-level") == 0) {
    slot = &cfg->gzip_level;
    lo = 1;
    hi = 9;
  } else if (strcmp(a, "--ws-max-message") == 0) {
    slot = &cfg->ws_max_message;
    lo = 1;
    hi = 2147483647L;
  } else {
    return 0;
  }
  if (*index + 1 >= argc) {
    fprintf(stderr, "%s: %s needs a value\n", cfg_name(cfg), a);
    return -1;
  }
  *index += 1;
  val = argv[*index];
  if (parse_i(val, lo, hi, slot) < 0) {
    fprintf(stderr, "%s: bad %s %s\n", cfg_name(cfg), a, val ? val : "");
    return -1;
  }
  return 1;
}

int muro_http_config_parse(MuroHttpConfig *cfg, int argc, char **argv) {
  int i;
  if (!cfg) return -1;
  if (muro_http_config_env(cfg) < 0) return -1;
  for (i = 1; i < argc; i++) {
    int rc = muro_http_config_arg(cfg, &i, argc, argv);
    if (rc == 2) {
      muro_http_config_usage(stdout, cfg);
      return 1;
    }
    if (rc < 0) return -1;
    if (rc == 0) {
      fprintf(stderr, "%s: unknown argument %s\n", cfg_name(cfg), argv[i]);
      muro_http_config_usage(stderr, cfg);
      return -1;
    }
  }
  return 0;
}

static int slot_idle(Slot *s) {
  int phase;
  if (!s->used) return 0;
  /* An HTTP/2 connection has its own idle deadline. The HTTP/1.1
     read buffer stays empty, which would look idle here. */
  if (s->app == 2) return 0;
  /* Queued output or unread frames are still in flight. An open
     WebSocket with neither is idle, and drain closes it. */
  if (s->app == APP_WS) {
    size_t pending = 0;
    if (!s->ws) return 1;
    (void)ws_conn_out(s->ws, &pending);
    if (pending > 0) return 0;
    if (s->ws->rlen > s->ws->rpos) return 0;
    return 1;
  }
  /* The step is past bytes the socket has not taken yet. */
  if (tail_owed(s)) return 0;
  if (!s->step.in) return s->probe_len == 0 ? 1 : 0;
  phase = muro_http_step_phase(&s->step);
  if (phase == MURO_STEP_PH_IDLE) return 1;
  if (phase == MURO_STEP_PH_READ && muro_http_step_in_len(&s->step) == 0) return 1;
  return 0;
}

static void close_idles(Server *sv) {
  int i;
  int cap = sv->slot_cap;
  for (i = 0; i < cap; i++) {
    Slot *s = slot_at(sv, i);
    if (slot_idle(s)) close_slot(sv, s);
  }
}

static void begin_drain(Server *sv) {
  if (sv->draining) return;
  sv->draining = 1;
  draining_flag = 1;
  sv->drain_deadline = host_poll_now_ms() + (uint64_t)sv->drain_ms;
  drain_deadline_ms = sv->drain_deadline;
  if (sv->listen_fd >= 0) {
    int lfd = sv->listen_fd;
    sv->listen_fd = -1;
    if (sv->pq) (void)host_poll_watch(sv->pq, lfd, 0, 0);
    close(lfd);
  }
}

/* begin_drain is idempotent. While draining, close idle slots on
   every turn, including a turn that started inside a body read.
   The connection inside the handler is HANDLE, not idle. */
static void note_drain(Server *sv) {
  if (stop_flag) begin_drain(sv);
  if (sv->draining) close_idles(sv);
}

static int fd_skipped(int fd) {
  int i;
  for (i = 0; i < io_depth; i++) {
    if (io_skip[i] == fd) return 1;
  }
  return 0;
}

/* Decrypted TLS bytes can sit in the transport after the socket has
   drained: read-ahead may have taken several records in one read(2).
   The wait never reports those. Read them here, after each turn, for
   every slot that wants to read and is not waiting on a writable
   socket. Each on_readable takes bytes out of the transport or
   closes the slot (a full buffer the step did not consume). A slot
   whose last read was WANT_WRITE or WANT_READ is not pending, so
   this ends. Plain TCP never calls this. */
static void tls_note_pending(Server *sv, Slot *s) {
  if (!sv || !sv->xt || !s || !s->used || !s->xc || !s->want_read || s->hold_at || s->in_tls_pend)
    return;
  if (s->rd_blocked || sv->xt->read_wants_write(s->xc)) return;
  if (!sv->xt->pending(s->xc)) return;
  if (sv->tls_pend_n >= sv->tls_pend_cap) {
    int nc = sv->tls_pend_cap ? sv->tls_pend_cap * 2 : 32;
    int *np;
    if (nc > sv->max_conn) nc = sv->max_conn;
    if (sv->tls_pend_n >= nc) return;
    np = realloc(sv->tls_pend, (size_t)nc * sizeof *np);
    if (!np) return;
    sv->tls_pend = np;
    sv->tls_pend_cap = nc;
  }
  s->in_tls_pend = 1;
  sv->tls_pend[sv->tls_pend_n++] = s->idx;
}

static void read_pending(Server *sv) {
  int skipped[8];
  int nskip = 0;
  while (sv->tls_pend_n > 0 && !sv->fatal) {
    int idx = sv->tls_pend[--sv->tls_pend_n];
    Slot *s;
    if (idx < 0 || idx >= sv->slot_cap) continue;
    s = slot_at(sv, idx);
    if (!s->used || !s->xc || !s->want_read || s->hold_at) {
      s->in_tls_pend = 0;
      continue;
    }
    if (fd_skipped(s->fd)) {
      if (nskip < 8) skipped[nskip++] = idx;
      else s->in_tls_pend = 0;
      continue;
    }
    s->in_tls_pend = 0;
    if (s->rd_blocked || sv->xt->read_wants_write(s->xc)) continue;
    if (!sv->xt->pending(s->xc)) continue;
    on_readable(sv, s, 0);
    if (s->used) {
      sync_slot_deadline(sv, s);
      tls_note_pending(sv, s);
    }
  }
  while (nskip > 0 && sv->tls_pend_n < sv->tls_pend_cap) {
    sv->tls_pend[sv->tls_pend_n++] = skipped[--nskip];
  }
  while (nskip > 0) {
    Slot *s = slot_at(sv, skipped[--nskip]);
    s->in_tls_pend = 0;
  }
}

/* 1 when a transport read on this slot last returned EAGAIN waiting
   for a writable socket (TLS). Plain TCP has no transport: 0, with no
   further work. */
static int slot_read_wants_write(const Server *sv, const Slot *s) {
  return s && s->used && s->xc && sv->xt->read_wants_write(s->xc);
}

/* 1 when the socket is readable or hung up. 0 on timeout or EINTR.
   -1 when poll fails. want_out waits for writable instead of
   readable: a transport read that needs to send first. */
static int poll_one(int fd, int ms, int want_out) {
  struct pollfd pfd;
  int pr;
  pfd.fd = fd;
  pfd.events = want_out ? POLLOUT : POLLIN;
  pfd.revents = 0;
  pr = poll(&pfd, 1, ms);
  if (pr < 0 && errno == EINTR) return 0;
  if (pr < 0) return -1;
  if (pr > 0 && (pfd.revents & (POLLIN | POLLOUT | POLLHUP | POLLERR | POLLNVAL))) return 1;
  return 0;
}

/* One turn of the server poll from inside a body read. The watched
   fd is not dispatched: its handler is already on the stack, and a
   level-triggered read there would steal or spin. Other fds are
   accepted, read, and written. Depth past 8 waits on this fd only.
   SIGTERM arms the drain here, because the main loop is not polling. */
int host_io_once(int watch_fd) {
  Server *sv = live_sv;
  HostEv evs[256];
  Slot *body = NULL;
  int saved_rd = 0;
  int saved_wr = 0;
  int saved_rb = 0;
  int body_out = 0;
  int saw_body = 0;
  int n;
  int i;
  if (watch_fd < 0) return -1;
  if (!sv) {
    if (host_io_should_stop()) return -1;
    return poll_one(watch_fd, 200, 0);
  }
  note_drain(sv);
  if (sv->draining && (sv->nconn == 0 || host_poll_now_ms() >= sv->drain_deadline)) return -1;
  if (io_depth >= 8) {
    Slot *deep = find_slot(sv, watch_fd);
    int wait_ms = 200;
    uint64_t now = host_poll_now_ms();
    int rc;
    if (deep && deep->used) {
      uint64_t left;
      if (deep->deadline == 0) deep->deadline = now + (uint64_t)sv->idle_ms;
      if (deep->deadline <= now) {
        rc = poll_one(watch_fd, 0, slot_read_wants_write(sv, deep));
        if (rc > 0) return 0;
        if (rc < 0) return -1;
        deep->deadline = 0;
        deep->body_idle = 1;
        return -1;
      }
      left = deep->deadline - now;
      if (left > 86400000ull) left = 86400000ull;
      wait_ms = (int)left;
    }
    rc = poll_one(watch_fd, wait_ms, slot_read_wants_write(sv, deep));
    note_drain(sv);
    if (sv->draining && host_poll_now_ms() >= sv->drain_deadline) return -1;
    if (rc < 0) return -1;
    if (rc == 0 && deep && deep->used && deep->deadline != 0 &&
        host_poll_now_ms() >= deep->deadline) {
      deep->deadline = 0;
      deep->body_idle = 1;
      return -1;
    }
    return 0;
  }
  body = find_slot(sv, watch_fd);
  if (body) {
    uint64_t now = host_poll_now_ms();
    saved_rd = body->want_read;
    saved_wr = body->want_write;
    saved_rb = body->rd_blocked;
    /* POLLIN only, with one exception. A writable socket is level-
       triggered and would wake this wait on every turn while the
       handler is still reading the body. But a transport read that
       last returned EAGAIN for a writable socket (TLS needing to
       send before it can read) is not woken by input, so wait for
       writable exactly then. */
    body_out = slot_read_wants_write(sv, body);
    body->want_read = 1;
    body->want_write = 0;
    body->rd_blocked = body_out;
    sync_watch(sv, body);
    /* The book timer is off in decide and write. Arm the host idle
       deadline so a stalled body still expires. A byte of progress
       clears it. */
    body->body_idle = 0;
    if (body->deadline == 0) body->deadline = now + (uint64_t)sv->idle_ms;
  }
  io_skip[io_depth] = watch_fd;
  io_depth += 1;
  arm_soonest(sv);
  sv->now_ms = 0;
  n = host_poll_wait(sv->pq, evs, 256);
  sv->now_ms = host_poll_now_ms();
  if (body && body->used && body->fd == watch_fd) {
    body->want_read = saved_rd;
    body->want_write = saved_wr;
    body->rd_blocked = saved_rb;
    sync_watch(sv, body);
  }
  if (n < 0) {
    sv->now_ms = 0;
    io_depth -= 1;
    if (body && body->used && body->fd == watch_fd) sync_slot_deadline(sv, body);
    return -1;
  }
  note_drain(sv);
  take_extra_watch(evs, n);
  for (i = 0; i < n; i++) {
    Slot *s;
    if (body && evs[i].fd == watch_fd &&
        (evs[i].readable || evs[i].hangup || (body_out && evs[i].writable)))
      saw_body = 1;
    if (evs[i].timer) {
      uint64_t now = sv->now_ms;
      int cap;
      int k;
      host_timer_ticks += 1;
      sv->armed_deadline = 0;
      release_due(sv, now);
      /* Any slot added during on_tick has a fresh deadline past now. */
      cap = sv->slot_cap;
      for (k = 0; k < cap; k++) {
        Slot *tk = slot_at(sv, k);
        on_tick(sv, tk, now);
        if (tk->used) sync_slot_deadline(sv, tk);
      }
      continue;
    }
    if (fd_skipped(evs[i].fd)) continue;
    if (evs[i].fd == sv->wake_r) {
      drain_wake(sv->wake_r);
      continue;
    }
    if (sv->listen_fd >= 0 && evs[i].fd == sv->listen_fd) {
      accept_some(sv);
      continue;
    }
    s = find_slot(sv, evs[i].fd);
    if (!s) continue;
    if (evs[i].error && !evs[i].readable && !evs[i].writable) {
      close_slot(sv, s);
      continue;
    }
    slot_event(sv, s, &evs[i]);
  }
  if (sv->xt) read_pending(sv);
  sv->now_ms = 0;
  io_depth -= 1;
  if (body && body->used && body->fd == watch_fd) {
    sync_slot_deadline(sv, body);
    tls_note_pending(sv, body);
  }
  if (body && body->used && body->fd == watch_fd && body->body_idle && !saw_body) return -1;
  if (sv->draining && (sv->nconn == 0 || host_poll_now_ms() >= sv->drain_deadline)) return -1;
  return 0;
}

/* A body byte arrived. The next wait starts a new idle window. */
void host_io_progress(int fd) {
  Slot *s;
  if (!live_sv || fd < 0) return;
  s = find_slot(live_sv, fd);
  if (!s || !s->used) return;
  s->deadline = 0;
  s->body_idle = 0;
  sync_slot_deadline(live_sv, s);
}

static int serve_one(const MuroHttpConfig *cfg, MuroHttpHandler handler, void *user,
                     int existing_fd, int channel, int reuseport) {
  Server sv;
  struct sigaction sa;
  const char *bind;
  const char *name;
  int port = 0;
  int rc = 0;
  /* The flag parser already caps 1..MURO_HTTP_MAX_CONN. A caller that fills the
     struct directly gets the same refusal, before any allocation. */
  if (!cfg || !handler || cfg->port < 0 || cfg->port > 65535 || cfg->idle_ms < 1 ||
      cfg->max_conn < 1 || cfg->max_conn > MURO_HTTP_MAX_CONN || cfg->max_body < 0 || cfg->drain_ms < 0 ||
      cfg->h2_max_streams < 0 || cfg->h2_max_streams > HOST_H2_MAX_STREAMS ||
      cfg->ws_max_message < 0 || (cfg->h2_prior_only != 0 && cfg->h2_prior_only != 1))
    return -1;
  if (cfg->ws_path && !ws_path_ok(cfg->ws_path)) {
    fprintf(stderr, "%s: bad ws path\n", cfg_name(cfg));
    return -1;
  }
  stop_flag = 0;
  draining_flag = 0;
  drain_deadline_ms = 0;
  stop_wake = -1;
  io_depth = 0;
  host_timer_ticks = 0;
  live_sv = NULL;
  watch_extra_fd = -1;
  watch_extra_fn = NULL;
  watch_extra_user = NULL;
  memset(&sv, 0, sizeof sv);
  sv.listen_fd = -1;
  sv.wake_r = -1;
  sv.idle_ms = cfg->idle_ms;
  sv.max_conn = cfg->max_conn;
  sv.max_body = (uint64_t)cfg->max_body;
  sv.h2_streams = cfg->h2_max_streams;
  sv.drain_ms = cfg->drain_ms;
  sv.channel = channel;
  sv.in_cap = env_in_cap();
  sv.write_limit = env_write_limit();
  sv.write_fail_after = env_write_fail_after();
  sv.stall_100 = env_stall_100();
  sv.write_log = getenv("MURO_TEST_WRITE_LOG");
  sv.handler = handler;
  sv.user = user;
  sv.xt = cfg->transport;
  sv.ws_path = cfg->ws_path;
  sv.ws_on_message = cfg->ws_on_message;
  sv.ws_user = cfg->ws_user;
  sv.ws_max_message = cfg->ws_max_message > 0 ? cfg->ws_max_message : (64 << 20);
  sv.h2_prior_only = cfg->h2_prior_only;
  sv.options_star = cfg->options_star;
  sv.options_star_user = cfg->options_star_user;
  if (sv.write_log && !sv.write_log[0]) sv.write_log = NULL;
  name = cfg_name(cfg);
  snprintf(sv.name, sizeof sv.name, "%s", name);
  bind = (cfg->bind_host && cfg->bind_host[0]) ? cfg->bind_host : "127.0.0.1";
  if (strlen(bind) >= sizeof sv.bind_host) {
    fprintf(stderr, "%s: bad bind host\n", sv.name);
    return -2;
  }
  memcpy(sv.bind_host, bind, strlen(bind) + 1);
  {
    struct in_addr probe;
    if (inet_pton(AF_INET, sv.bind_host, &probe) != 1) {
      fprintf(stderr, "%s: bad bind host\n", sv.name);
      return -2;
    }
  }
  sv.nchunks = (cfg->max_conn + SLOT_CHUNK - 1) / SLOT_CHUNK;
  sv.slot_chunks = calloc((size_t)sv.nchunks, sizeof(Slot *));
  sv.slot_cap = 0;
  sv.holds = host_timers_open(cfg->max_conn);
  sv.deadlines = host_timers_open(cfg->max_conn);
  sv.pq = host_poll_open();
  if (!sv.slot_chunks || !sv.pq || !sv.holds || !sv.deadlines) {
    fprintf(stderr, "%s: setup failed\n", sv.name);
    rc = -1;
    goto out;
  }
  fprintf(stderr, "%s: wait %s\n", sv.name, host_poll_backend(sv.pq));
  if (existing_fd >= 0) {
    sv.listen_fd = existing_fd;
  } else {
    sv.listen_fd = listen_on(sv.bind_host, cfg->port, reuseport);
    if (sv.listen_fd == -2) {
      fprintf(stderr, "%s: bad bind host\n", sv.name);
      rc = -2;
      goto out;
    }
    if (sv.listen_fd < 0) {
      fprintf(stderr, "%s: listen %s:%d: %s\n", sv.name, sv.bind_host, cfg->port, strerror(errno));
      rc = -1;
      goto out;
    }
  }
  if (!channel) {
    port = bound_port(sv.listen_fd);
    if (port < 0) {
      fprintf(stderr, "%s: getsockname: %s\n", sv.name, strerror(errno));
      rc = -1;
      goto out;
    }
  }
  {
    int sp[2] = {-1, -1};
    if (pipe(sp) < 0 || set_nb_cloexec(sp[0]) < 0 || set_nb_cloexec(sp[1]) < 0 ||
        host_poll_watch(sv.pq, sp[0], 1, 0) < 0) {
      fprintf(stderr, "%s: wake: %s\n", sv.name, strerror(errno));
      if (sp[0] >= 0) close(sp[0]);
      if (sp[1] >= 0) close(sp[1]);
      rc = -1;
      goto out;
    }
    sv.wake_r = sp[0];
    stop_wake = sp[1];
  }
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  signal(SIGPIPE, SIG_IGN);
  {
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGINT);
    sigaddset(&unblock, SIGTERM);
    sigprocmask(SIG_UNBLOCK, &unblock, NULL);
  }
  if (sync_listen(&sv) < 0) {
    rc = -1;
    goto out;
  }
  if (host_gzip_install(cfg) < 0) {
    fprintf(stderr, "%s: gzip setup failed\n", sv.name);
    rc = -1;
    goto out;
  }
  if (!channel) {
    printf("listening %s %d\n", sv.bind_host, port);
    fflush(stdout);
  }
  live_sv = &sv;
  while (!sv.fatal) {
    HostEv evs[256];
    int n;
    int i;
    if (stop_flag) begin_drain(&sv);
    if (sv.draining) {
      close_idles(&sv);
      if (sv.nconn == 0 || host_poll_now_ms() >= sv.drain_deadline) break;
    }
    arm_soonest(&sv);
    sv.now_ms = 0;
    n = host_poll_wait(sv.pq, evs, 256);
    if (n < 0) {
      fprintf(stderr, "%s: wait: %s\n", sv.name, strerror(errno));
      rc = -1;
      break;
    }
    if (sv.fatal) break;
    sv.now_ms = host_poll_now_ms();
    if (stop_flag) begin_drain(&sv);
    take_extra_watch(evs, n);
    for (i = 0; i < n; i++) {
      Slot *s;
      if (sv.fatal) break;
      if (evs[i].timer) {
        uint64_t now = sv.now_ms;
        int cap;
        int k;
        host_timer_ticks += 1;
        sv.armed_deadline = 0;
        release_due(&sv, now);
        /* Any slot added during on_tick has a fresh deadline past now. */
        cap = sv.slot_cap;
        for (k = 0; k < cap; k++) {
          Slot *tk = slot_at(&sv, k);
          on_tick(&sv, tk, now);
          if (tk->used) sync_slot_deadline(&sv, tk);
        }
        continue;
      }
      if (evs[i].fd == sv.wake_r) {
        drain_wake(sv.wake_r);
        continue;
      }
      if (sv.listen_fd >= 0 && evs[i].fd == sv.listen_fd) {
        accept_some(&sv);
        continue;
      }
      s = find_slot(&sv, evs[i].fd);
      if (!s) continue;
      if (evs[i].error && !evs[i].readable && !evs[i].writable) {
        close_slot(&sv, s);
        continue;
      }
      slot_event(&sv, s, &evs[i]);
    }
    if (sv.xt && !sv.fatal) read_pending(&sv);
    sv.now_ms = 0;
    if (sv.draining) {
      close_idles(&sv);
      if (sv.nconn == 0 || host_poll_now_ms() >= sv.drain_deadline) break;
    }
    if (sv.fatal) {
      rc = -1;
      break;
    }
  }
  if (sv.fatal) rc = -1;
  live_sv = NULL;
out:
  clear_extra_watch(&sv);
  host_gzip_shutdown();
  {
    int wr = (int)stop_wake;
    stop_wake = -1;
    if (sv.wake_r >= 0) {
      int rd = sv.wake_r;
      sv.wake_r = -1;
      if (sv.pq) (void)host_poll_watch(sv.pq, rd, 0, 0);
      close(rd);
    }
    if (wr >= 0) close(wr);
  }
  if (sv.listen_fd >= 0) {
    int lfd = sv.listen_fd;
    sv.listen_fd = -1;
    if (sv.pq) (void)host_poll_watch(sv.pq, lfd, 0, 0);
    close(lfd);
  }
  if (sv.slot_chunks) {
    int i;
    for (i = 0; i < sv.slot_cap; i++) {
      Slot *s = slot_at(&sv, i);
      if (s->used) close_slot(&sv, s);
    }
  }
  h1_buf_pool_free(&sv);
  host_poll_close(sv.pq);
  host_timers_close(sv.holds);
  host_timers_close(sv.deadlines);
  free(sv.tls_pend);
  free(sv.fd_slot);
  if (sv.slot_chunks) {
    int c;
    for (c = 0; c < sv.nchunks; c++) free(sv.slot_chunks[c]);
    free(sv.slot_chunks);
  }
  return rc;
}

static void signal_pids(pid_t *pids, int n, int sig) {
  int i;
  for (i = 0; i < n; i++) {
    if (pids[i] > 0) kill(pids[i], sig);
  }
}

/* Blocking waitpid misses SIGTERM that arrives after the flag
   check and before the wait. The pipe is written from the
   SIGTERM handler and from SIGCHLD, so the parent wakes for
   either. Without the pipe, fall back to the blocking wait. */
static int reap_children(pid_t *pids, int n) {
  int sp[2] = {-1, -1};
  struct sigaction sa;
  struct sigaction old_chld;
  int left = 0;
  int i;
  int failed = 0;
  int signaled = 0;
  int have_wake = 0;
  memset(&old_chld, 0, sizeof old_chld);
  for (i = 0; i < n; i++) {
    if (pids[i] > 0) left += 1;
  }
  if (pipe(sp) == 0 && set_nb_cloexec(sp[0]) == 0 && set_nb_cloexec(sp[1]) == 0) {
    parent_wake = sp[1];
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_sigchld;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    if (sigaction(SIGCHLD, &sa, &old_chld) == 0) have_wake = 1;
  }
  if (!have_wake) {
    parent_wake = -1;
    if (sp[0] >= 0) close(sp[0]);
    if (sp[1] >= 0) close(sp[1]);
    sp[0] = -1;
    sp[1] = -1;
  }
  while (left > 0) {
    int status = 0;
    pid_t pid;
    if (parent_stop && !signaled) {
      signal_pids(pids, n, SIGTERM);
      signaled = 1;
    }
    pid = waitpid(-1, &status, have_wake ? WNOHANG : 0);
    if (pid < 0) {
      if (errno == EINTR) continue;
      failed = 1;
      break;
    }
    if (pid == 0) {
      struct pollfd pfd;
      pfd.fd = sp[0];
      pfd.events = POLLIN;
      if (poll(&pfd, 1, -1) < 0 && errno != EINTR) {
        failed = 1;
        break;
      }
      drain_wake(sp[0]);
      continue;
    }
    left -= 1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      failed = 1;
      if (!signaled) {
        signal_pids(pids, n, SIGTERM);
        signaled = 1;
      }
    }
  }
  parent_wake = -1;
  if (have_wake) (void)sigaction(SIGCHLD, &old_chld, NULL);
  if (sp[0] >= 0) close(sp[0]);
  if (sp[1] >= 0) close(sp[1]);
  return failed ? -1 : 0;
}

#if defined(__linux__)
static int serve_reuseport(const MuroHttpConfig *cfg, MuroHttpHandler handler, void *user) {
  pid_t pids[64];
  int n = cfg->workers;
  int i;
  sigset_t block;
  sigset_t old;
  struct sigaction sa;
  memset(pids, 0, sizeof pids);
  parent_stop = 0;
  sigemptyset(&block);
  sigaddset(&block, SIGINT);
  sigaddset(&block, SIGTERM);
  if (sigprocmask(SIG_BLOCK, &block, &old) < 0) return -1;
  fflush(stdout);
  fflush(stderr);
  for (i = 0; i < n; i++) {
    pid_t pid = fork();
    if (pid < 0) {
      fprintf(stderr, "%s: fork: %s\n", cfg_name(cfg), strerror(errno));
      signal_pids(pids, i, SIGTERM);
      parent_stop = 1;
      sigprocmask(SIG_SETMASK, &old, NULL);
      reap_children(pids, i);
      return -1;
    }
    if (pid == 0) {
      int rc = serve_one(cfg, handler, user, -1, 0, 1);
      _exit(rc == 0 ? 0 : 1);
    }
    pids[i] = pid;
  }
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = parent_on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  signal(SIGPIPE, SIG_IGN);
  sigprocmask(SIG_SETMASK, &old, NULL);
  fprintf(stderr, "%s: workers %d reuseport\n", cfg_name(cfg), n);
  return reap_children(pids, n);
}
#else
static int send_fd(int sock, int fd) {
  struct msghdr msg;
  struct iovec iov;
  char dummy = 'c';
  char cbuf[CMSG_SPACE(sizeof(int))];
  struct cmsghdr *cmsg;
  memset(&msg, 0, sizeof msg);
  memset(cbuf, 0, sizeof cbuf);
  iov.iov_base = &dummy;
  iov.iov_len = 1;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof cbuf;
  cmsg = CMSG_FIRSTHDR(&msg);
  if (!cmsg) return -1;
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cmsg), &fd, sizeof fd);
  for (;;) {
    if (sendmsg(sock, &msg, 0) < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    return 0;
  }
}

/* MURO_HTTP_TEST_HANDOFF_SNDBUF is a test seam. A small send
   buffer makes the handoff channel return EAGAIN after a few
   queued fds. Unset in production, where the socket keeps the
   system default. Values below 256 are ignored: one SCM_RIGHTS
   message has to fit or the parent would block forever. */
static void test_handoff_sndbuf(int fd) {
  const char *e = getenv("MURO_HTTP_TEST_HANDOFF_SNDBUF");
  char *end = NULL;
  long n;
  int sz;
  if (!e || !*e) return;
  errno = 0;
  n = strtol(e, &end, 10);
  if (errno || !end || *end || n < 256 || n > 1024L * 1024L) return;
  sz = (int)n;
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
}

/* In-flight SCM_RIGHTS the parent has not seen acked yet. The
   parent's copy stays open until the ack: closing it while the
   only other reference sits in the socketpair makes the client
   see EOF on this kernel. */
#define HANDOFF_FLIGHT 32

static void note_drop(const char *name, unsigned long *drops, const char *why) {
  *drops += 1;
  fprintf(stderr, "%s: handoff drop %lu: %s\n", name, *drops, why);
}

static void drop_inflight(const char *name, int *q, int nq, unsigned long *drops, const char *why) {
  int i;
  for (i = 0; i < nq; i++) {
    if (q[i] < 0) continue;
    note_drop(name, drops, why);
    close(q[i]);
    q[i] = -1;
  }
}

/* 1 if the caller should read again, 0 on EAGAIN, -1 if this
   channel is closed and its in-flight fds were dropped. */
static int drain_acks(const char *name, int w, int *parent_end, int flight[][HANDOFF_FLIGHT],
                      int *nflight, unsigned long *drops) {
  char buf[64];
  ssize_t n;
  int i;
  int ch = parent_end[w];
  int nq;
  if (ch < 0) return 0;
  nq = nflight[w];
  n = recv(ch, buf, sizeof buf, 0);
  if (n < 0) {
    if (errno == EINTR) return 1;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    fprintf(stderr, "%s: handoff worker %d: %s\n", name, w, strerror(errno));
    drop_inflight(name, flight[w], nq, drops, "channel");
    nflight[w] = 0;
    close(ch);
    parent_end[w] = -1;
    return -1;
  }
  if (n == 0 || n > nq) {
    if (n > nq) fprintf(stderr, "%s: handoff worker %d: ack\n", name, w);
    drop_inflight(name, flight[w], nq, drops, "channel");
    nflight[w] = 0;
    close(ch);
    parent_end[w] = -1;
    return -1;
  }
  for (i = 0; i < (int)n; i++) {
    close(flight[w][i]);
    flight[w][i] = -1;
  }
  nflight[w] = nq - (int)n;
  if (nflight[w] > 0)
    memmove(flight[w], flight[w] + n, (size_t)nflight[w] * sizeof flight[w][0]);
  return 1;
}

static void drain_all(const char *name, int *parent_end, int n, int flight[][HANDOFF_FLIGHT],
                      int *nflight, unsigned long *drops) {
  int w;
  for (w = 0; w < n; w++) {
    int rc;
    do {
      rc = drain_acks(name, w, parent_end, flight, nflight, drops);
    } while (rc > 0);
  }
}

/* Reap exited workers without blocking. A signalled or non-zero
   exit stops the pool the way the Linux reuseport parent does.
   A clean exit only removes that worker. 0 if the accept loop
   can continue, -1 if it must stop. */
static int reap_handoff(const char *name, pid_t *pids, int *parent_end, int n,
                        int flight[][HANDOFF_FLIGHT], int *nflight, int *failed,
                        unsigned long *drops) {
  for (;;) {
    int status = 0;
    int idx;
    int bad;
    pid_t pid = waitpid(-1, &status, WNOHANG);
    if (pid < 0) {
      if (errno == EINTR) continue;
      if (errno == ECHILD) return 0;
      fprintf(stderr, "%s: wait: %s\n", name, strerror(errno));
      *failed = 1;
      parent_stop = 1;
      return -1;
    }
    if (pid == 0) return 0;
    idx = -1;
    {
      int i;
      for (i = 0; i < n; i++) {
        if (pids[i] == pid) {
          idx = i;
          break;
        }
      }
    }
    if (idx >= 0) {
      int rc;
      pids[idx] = 0;
      do {
        rc = drain_acks(name, idx, parent_end, flight, nflight, drops);
      } while (rc > 0);
      if (parent_end[idx] >= 0) {
        drop_inflight(name, flight[idx], nflight[idx], drops, "worker exit");
        nflight[idx] = 0;
        close(parent_end[idx]);
        parent_end[idx] = -1;
      }
    }
    bad = !WIFEXITED(status) || WEXITSTATUS(status) != 0;
    if (!bad) continue;
    if (WIFSIGNALED(status)) {
      fprintf(stderr, "%s: worker %ld signal %d\n", name, (long)pid, WTERMSIG(status));
    } else {
      fprintf(stderr, "%s: worker %ld exit %d\n", name, (long)pid,
              WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    *failed = 1;
    parent_stop = 1;
    signal_pids(pids, n, SIGTERM);
    return -1;
  }
}

/* Hand c to a worker. On success the worker's flight queue owns c
   and this does not close it. -1 drops c. Busy workers are not a
   drop: this blocks until a channel has room, rescanning every
   worker after each wait. */
static int pass_conn(const char *name, int *parent_end, pid_t *pids, int n, int *rr, int c,
                     int flight[][HANDOFF_FLIGHT], int *nflight, int *failed,
                     unsigned long *drops) {
  for (;;) {
    int tries;
    int alive;
    struct pollfd pfds[64];
    int np;
    int pr;
    if (reap_handoff(name, pids, parent_end, n, flight, nflight, failed, drops) < 0 ||
        parent_stop) {
      note_drop(name, drops, "shutting down");
      close(c);
      return -1;
    }
    drain_all(name, parent_end, n, flight, nflight, drops);
    for (tries = 0; tries < n; tries++) {
      int w = (*rr + tries) % n;
      if (parent_end[w] < 0) continue;
      if (nflight[w] >= HANDOFF_FLIGHT) continue;
      if (send_fd(parent_end[w], c) == 0) {
        flight[w][nflight[w]] = c;
        nflight[w] += 1;
        *rr = (w + 1) % n;
        return 0;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
      fprintf(stderr, "%s: handoff worker %d: %s\n", name, w, strerror(errno));
      drop_inflight(name, flight[w], nflight[w], drops, "channel");
      nflight[w] = 0;
      close(parent_end[w]);
      parent_end[w] = -1;
    }
    np = 0;
    alive = 0;
    for (tries = 0; tries < n; tries++) {
      short ev = 0;
      if (parent_end[tries] < 0) continue;
      alive = 1;
      if (nflight[tries] < HANDOFF_FLIGHT) ev = (short)(ev | POLLOUT);
      if (nflight[tries] > 0) ev = (short)(ev | POLLIN);
      if (!ev) continue;
      pfds[np].fd = parent_end[tries];
      pfds[np].events = ev;
      pfds[np].revents = 0;
      np += 1;
    }
    if (!alive || np == 0) {
      note_drop(name, drops, "no workers");
      close(c);
      *failed = 1;
      parent_stop = 1;
      return -1;
    }
    pr = poll(pfds, (nfds_t)np, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      note_drop(name, drops, "poll");
      close(c);
      *failed = 1;
      parent_stop = 1;
      return -1;
    }
  }
}

static int serve_handoff(const MuroHttpConfig *cfg, MuroHttpHandler handler, void *user) {
  pid_t pids[64];
  int parent_end[64];
  int flight[64][HANDOFF_FLIGHT];
  int nflight[64];
  int n = cfg->workers;
  int lfd = -1;
  int i;
  int rr = 0;
  int failed = 0;
  unsigned long drops = 0;
  int port;
  sigset_t block;
  sigset_t old;
  struct sigaction sa;
  const char *name = cfg_name(cfg);
  const char *bind = (cfg->bind_host && cfg->bind_host[0]) ? cfg->bind_host : "127.0.0.1";
  for (i = 0; i < 64; i++) {
    int j;
    pids[i] = 0;
    parent_end[i] = -1;
    nflight[i] = 0;
    for (j = 0; j < HANDOFF_FLIGHT; j++) flight[i][j] = -1;
  }
  lfd = listen_on(bind, cfg->port, 0);
  if (lfd == -2) {
    fprintf(stderr, "%s: bad bind host\n", name);
    return -2;
  }
  if (lfd < 0) {
    fprintf(stderr, "%s: listen %s:%d: %s\n", name, bind, cfg->port, strerror(errno));
    return -1;
  }
  parent_stop = 0;
  sigemptyset(&block);
  sigaddset(&block, SIGINT);
  sigaddset(&block, SIGTERM);
  if (sigprocmask(SIG_BLOCK, &block, &old) < 0) {
    close(lfd);
    return -1;
  }
  fflush(stdout);
  fflush(stderr);
  for (i = 0; i < n; i++) {
    int sp[2] = {-1, -1};
    pid_t pid;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) < 0) {
      fprintf(stderr, "%s: socketpair: %s\n", name, strerror(errno));
      failed = 1;
      break;
    }
    if (set_nb_cloexec(sp[0]) < 0 || set_nb_cloexec(sp[1]) < 0) {
      fprintf(stderr, "%s: socketpair: %s\n", name, strerror(errno));
      close(sp[0]);
      close(sp[1]);
      failed = 1;
      break;
    }
    pid = fork();
    if (pid < 0) {
      fprintf(stderr, "%s: fork: %s\n", name, strerror(errno));
      close(sp[0]);
      close(sp[1]);
      failed = 1;
      break;
    }
    if (pid == 0) {
      int j;
      int rc;
      close(lfd);
      close(sp[0]);
      for (j = 0; j < i; j++) {
        if (parent_end[j] >= 0) close(parent_end[j]);
      }
      rc = serve_one(cfg, handler, user, sp[1], 1, 0);
      _exit(rc == 0 ? 0 : 1);
    }
    close(sp[1]);
    test_handoff_sndbuf(sp[0]);
    parent_end[i] = sp[0];
    pids[i] = pid;
  }
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = parent_on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  signal(SIGPIPE, SIG_IGN);
  sigprocmask(SIG_SETMASK, &old, NULL);
  if (failed) {
    parent_stop = 1;
    signal_pids(pids, n, SIGTERM);
    for (i = 0; i < n; i++) {
      if (parent_end[i] >= 0) close(parent_end[i]);
    }
    close(lfd);
    reap_children(pids, n);
    return -1;
  }
  port = bound_port(lfd);
  if (port < 0) {
    fprintf(stderr, "%s: getsockname: %s\n", name, strerror(errno));
    parent_stop = 1;
    signal_pids(pids, n, SIGTERM);
    for (i = 0; i < n; i++) {
      if (parent_end[i] >= 0) close(parent_end[i]);
    }
    close(lfd);
    reap_children(pids, n);
    return -1;
  }
  fprintf(stderr, "%s: workers %d handoff\n", name, n);
  printf("listening %s %d\n", bind, port);
  fflush(stdout);
  while (!parent_stop) {
    struct pollfd pfd;
    int pr;
    if (reap_handoff(name, pids, parent_end, n, flight, nflight, &failed, &drops) < 0) break;
    drain_all(name, parent_end, n, flight, nflight, &drops);
    pfd.fd = lfd;
    pfd.events = POLLIN;
    pr = poll(&pfd, 1, 200);
    if (pr < 0) {
      if (errno == EINTR) continue;
      failed = 1;
      break;
    }
    if (pr == 0) continue;
    while (!parent_stop) {
      struct sockaddr_in peer;
      socklen_t len = sizeof peer;
      int c;
      if (reap_handoff(name, pids, parent_end, n, flight, nflight, &failed, &drops) < 0) break;
      c = take_conn(lfd, &peer, &len);
      if (c < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        fprintf(stderr, "%s: accept: %s\n", name, strerror(errno));
        failed = 1;
        parent_stop = 1;
        break;
      }
      if (pass_conn(name, parent_end, pids, n, &rr, c, flight, nflight, &failed, &drops) < 0)
        break;
    }
  }
  parent_stop = 1;
  drain_all(name, parent_end, n, flight, nflight, &drops);
  signal_pids(pids, n, SIGTERM);
  for (i = 0; i < n; i++) {
    drop_inflight(name, flight[i], nflight[i], &drops, "shutting down");
    nflight[i] = 0;
    if (parent_end[i] >= 0) close(parent_end[i]);
  }
  close(lfd);
  if (reap_children(pids, n) < 0) failed = 1;
  fprintf(stderr, "%s: handoff drops %lu\n", name, drops);
  return failed ? -1 : 0;
}
#endif

int muro_http_serve(const MuroHttpConfig *cfg, MuroHttpHandler handler, void *user) {
  int workers;
  const char *bind;
  struct in_addr probe;
  if (!cfg || !handler || cfg->port < 0 || cfg->port > 65535 || cfg->idle_ms < 1 ||
      cfg->max_conn < 1 || cfg->max_conn > MURO_HTTP_MAX_CONN || cfg->max_body < 0 || cfg->drain_ms < 0 ||
      cfg->h2_max_streams < 0 || cfg->h2_max_streams > HOST_H2_MAX_STREAMS ||
      cfg->ws_max_message < 0 || (cfg->h2_prior_only != 0 && cfg->h2_prior_only != 1))
    return -1;
  if (cfg->ws_path && !ws_path_ok(cfg->ws_path)) {
    fprintf(stderr, "%s: bad ws path\n", cfg_name(cfg));
    return -1;
  }
  if ((cfg->tls_cert || cfg->tls_key) && !cfg->transport) {
    fprintf(stderr, "%s: --tls-cert and --tls-key need a -tls build (OpenSSL)\n", cfg_name(cfg));
    return -1;
  }
  workers = cfg->workers;
  if (workers < 1 || workers > 64) {
    fprintf(stderr, "%s: bad workers\n", cfg_name(cfg));
    return -1;
  }
  if (workers == 1) return serve_one(cfg, handler, user, -1, 0, 0);
  if (cfg->port == 0) {
    fprintf(stderr, "%s: workers need a fixed port\n", cfg_name(cfg));
    return -1;
  }
  bind = (cfg->bind_host && cfg->bind_host[0]) ? cfg->bind_host : "127.0.0.1";
  if (inet_pton(AF_INET, bind, &probe) != 1) {
    fprintf(stderr, "%s: bad bind host\n", cfg_name(cfg));
    return -2;
  }
#if defined(__linux__)
  return serve_reuseport(cfg, handler, user);
#else
  return serve_handoff(cfg, handler, user);
#endif
}
