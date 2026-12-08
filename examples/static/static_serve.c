/* Shared static handler for muro-static and muro-arena.
   GET and HEAD /static/<name> stream a regular file from the
   opened directory. Small files and their .br and .gz siblings
   are cached in the process. A hit pulls from those bytes. A
   larger file is pread into the host window. The host calls
   pull_end when it drops the pull. HEAD sends content_length and
   does not pull. There is no sendfile and no on-the-fly
   compression. A Range request is always the identity file. */

#include "muro_http.h"
#include "static_serve.h"
#include "static_cache.h"
#include "static_http.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/openat2.h>
#include <sys/syscall.h>
#endif

typedef struct StaticPull {
  int fd;
  uint64_t off;
  uint64_t left;
  const uint8_t *mem;
  void *hold;
  struct StaticPull *next;
} StaticPull;

static int dirfd_root = -1;
static StaticPull *pull_free;
static StaticCache *cache;
static char hdr_buf[1024];

static const char PLAIN[] = "Content-Type: text/plain; charset=utf-8\r\n"
                            "X-Content-Type-Options: nosniff\r\n";
static const char PLAIN_ALLOW[] = "Content-Type: text/plain; charset=utf-8\r\n"
                                  "X-Content-Type-Options: nosniff\r\n"
                                  "Allow: GET, HEAD, OPTIONS\r\n";
static const char ALLOW_ONLY[] = "Allow: GET, HEAD, OPTIONS\r\n"
                                 "X-Content-Type-Options: nosniff\r\n";

static int method_is(const MuroHttpRequest *req, const char *m) {
  size_t n = strlen(m);
  return req->method.n == n && req->method.p && memcmp(req->method.p, m, n) == 0;
}

static int reply_text(MuroHttpResponse *resp, int status, const char *reason, const char *headers,
                     const char *body) {
  resp->status = status;
  resp->reason = reason;
  resp->reason_len = strlen(reason);
  resp->headers = headers;
  resp->headers_len = strlen(headers);
  resp->body = body ? (const uint8_t *)body : NULL;
  resp->body_len = body ? strlen(body) : 0;
  return 0;
}

static uint64_t mtime_ns_of(const struct stat *st) {
#if defined(__APPLE__)
  return (uint64_t)st->st_mtimespec.tv_sec * 1000000000ull + (uint64_t)st->st_mtimespec.tv_nsec;
#else
  return (uint64_t)st->st_mtim.tv_sec * 1000000000ull + (uint64_t)st->st_mtim.tv_nsec;
#endif
}

static int open_walk(int dfd, const char *rel) {
  int cur = dfd;
  int owned = 0;
  const char *p = rel;
  while (*p) {
    char comp[256];
    size_t n = 0;
    int nxt;
    int last;
    while (*p && *p != '/') {
      if (n + 1 >= sizeof comp) {
        if (owned) close(cur);
        errno = ENAMETOOLONG;
        return -1;
      }
      comp[n++] = *p++;
    }
    comp[n] = 0;
    if (*p == '/') p++;
    last = *p == 0;
    if (n == 0) {
      if (owned) close(cur);
      errno = ENOENT;
      return -1;
    }
    nxt = openat(cur, comp,
                 last ? (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY)
                      : (O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY));
    if (owned) close(cur);
    if (nxt < 0) return -1;
    cur = nxt;
    owned = 1;
    if (last) return cur;
  }
  if (owned) close(cur);
  errno = ENOENT;
  return -1;
}

/* Open rel beneath dfd. Linux uses openat2 with RESOLVE_BENEATH,
   RESOLVE_NO_MAGICLINKS, and RESOLVE_NO_XDEV, so a symlink whose
   target stays inside the tree and on the same filesystem is
   followed, and one that leaves the tree or crosses a mount is
   rejected. MURO_HTTP_STATIC_OPENAT2=0, or ENOSYS/ENOTSUP, falls
   back to an O_NOFOLLOW walk, which rejects every symlink. The
   caller fstats the fd. On platforms without openat2 the walk is
   the only path. */
static int open_beneath(int dfd, const char *rel) {
#if defined(__linux__) && defined(SYS_openat2)
  struct open_how how;
  long fd;
  const char *e = getenv("MURO_HTTP_STATIC_OPENAT2");
  if (!(e && e[0] == '0' && e[1] == '\0')) {
    memset(&how, 0, sizeof how);
    how.flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    fd = syscall(SYS_openat2, dfd, rel, &how, sizeof how);
    if (fd >= 0) return (int)fd;
    if (errno != ENOSYS && errno != ENOTSUP) return -1;
  }
#endif
  return open_walk(dfd, rel);
}

static int open_regular(int dfd, const char *rel, struct stat *st) {
  int fd = open_beneath(dfd, rel);
  if (fd < 0) return -1;
  if (fstat(fd, st) < 0 || !S_ISREG(st->st_mode) || st->st_size < 0) {
    close(fd);
    errno = ENOENT;
    return -1;
  }
  return fd;
}

static void close_fd(int *fd) {
  if (*fd >= 0) close(*fd);
  *fd = -1;
}

static StaticPull *pull_alloc(void) {
  StaticPull *p = pull_free;
  if (p) pull_free = p->next;
  else p = calloc(1, sizeof *p);
  if (!p) return NULL;
  p->fd = -1;
  p->mem = NULL;
  p->hold = NULL;
  p->next = NULL;
  return p;
}

static void pull_end_cb(void *user) {
  StaticPull *p = user;
  if (!p) return;
  if (p->fd >= 0) close(p->fd);
  if (p->hold) static_cache_release(p->hold);
  p->fd = -1;
  p->mem = NULL;
  p->hold = NULL;
  p->off = 0;
  p->left = 0;
  p->next = pull_free;
  pull_free = p;
}

static int pull_file(uint8_t *dst, size_t cap, void *user) {
  StaticPull *p = user;
  size_t n;
  ssize_t r;
  if (!p) return -1;
  if (p->left == 0) return 0;
  n = cap;
  if ((uint64_t)n > p->left) n = (size_t)p->left;
  if (n == 0) return -1;
  if (p->mem) {
    memcpy(dst, p->mem + p->off, n);
    p->off += n;
    p->left -= n;
    return (int)n;
  }
  if (p->fd < 0) return -1;
  do {
    r = pread(p->fd, dst, n, (off_t)p->off);
  } while (r < 0 && errno == EINTR);
  if (r < 0) return -1;
  /* The file shrank under us. The host must close rather than pad. */
  if (r == 0) return -1;
  p->off += (uint64_t)r;
  p->left -= (uint64_t)r;
  return (int)r;
}

static void stat_from_blob(struct stat *st, const StaticBlob *b) {
  memset(st, 0, sizeof *st);
  st->st_mode = S_IFREG | 0644;
  st->st_dev = (dev_t)b->dev;
  st->st_ino = (ino_t)b->ino;
  st->st_size = (off_t)b->size;
  st->st_mtime = b->mtime_sec;
#if defined(__APPLE__)
  st->st_mtimespec.tv_sec = b->mtime_sec;
  st->st_mtimespec.tv_nsec = (long)(b->mtime_ns % 1000000000ull);
#else
  st->st_mtim.tv_sec = b->mtime_sec;
  st->st_mtim.tv_nsec = (long)(b->mtime_ns % 1000000000ull);
#endif
}

static void cache_watch_cb(void *user) {
  (void)user;
  if (cache) static_cache_poll(cache);
}

/* The inotify fd is armed on the worker poll. A repeat in the same
   serve does not call epoll and does not read the fd. The first arm
   drains events already queued, then find may trust a covered entry.
   Trust still restats at most once per second, so a change the watch
   does not report is seen within that second when the file's device,
   inode, mtime or size changes. If the poll cannot
   watch the fd, every request still drains it and find revalidates.
   If no inotify fd exists, every lookup revalidates. A replace that lands while one connection is being
   read is applied on the next return to the poll, before later
   sockets are served. */
static void cache_touch(void) {
  int fd;
  int rc;
  if (!cache) {
    if (static_cache_open(&cache, dirfd_root, (size_t)1 << 20, (size_t)32 << 20) < 0) cache = NULL;
  }
  if (!cache) return;
  fd = static_cache_inotify_fd(cache);
  if (fd < 0) {
    static_cache_set_trust_watch(cache, 0);
    static_cache_set_revalidate_ms(cache, 1000);
    return;
  }
  rc = muro_http_watch_fd(fd, cache_watch_cb, NULL);
  if (rc >= 0) {
    if (rc > 0) {
      static_cache_poll(cache);
      static_cache_set_trust_watch(cache, 1);
      static_cache_set_revalidate_ms(cache, 1000);
    }
    return;
  }
  static_cache_set_trust_watch(cache, 0);
  static_cache_poll(cache);
}

static int hdr_add(size_t *n, const char *s) {
  size_t m = strlen(s);
  if (*n + m >= sizeof hdr_buf) return -1;
  memcpy(hdr_buf + *n, s, m);
  *n += m;
  hdr_buf[*n] = 0;
  return 0;
}

static int hdr_fmt(size_t *n, const char *fmt, unsigned long long a, unsigned long long b,
                   unsigned long long c) {
  char line[160];
  int k = snprintf(line, sizeof line, fmt, a, b, c);
  if (k < 0 || (size_t)k >= sizeof line) return -1;
  return hdr_add(n, line);
}

static int build_file_headers(size_t *n, const char *rel, const struct stat *st, int coding, int vary,
                             int accept_ranges, const char *etag, const char *lm, uint64_t range_start,
                             uint64_t range_end, int ranged) {
  char line[192];
  int k;
  *n = 0;
  k = snprintf(line, sizeof line, "Content-Type: %s\r\n", static_content_type(rel));
  if (k < 0 || (size_t)k >= sizeof line || hdr_add(n, line) < 0) return -1;
  if (hdr_add(n, "X-Content-Type-Options: nosniff\r\n") < 0) return -1;
  if (accept_ranges && hdr_add(n, "Accept-Ranges: bytes\r\n") < 0) return -1;
  k = snprintf(line, sizeof line, "Last-Modified: %s\r\nETag: %s\r\n", lm, etag);
  if (k < 0 || (size_t)k >= sizeof line || hdr_add(n, line) < 0) return -1;
  if (vary && hdr_add(n, "Vary: Accept-Encoding\r\n") < 0) return -1;
  if (coding == ST_CODING_BR && hdr_add(n, "Content-Encoding: br\r\n") < 0) return -1;
  if (coding == ST_CODING_GZIP && hdr_add(n, "Content-Encoding: gzip\r\n") < 0) return -1;
  if (ranged && hdr_fmt(n, "Content-Range: bytes %llu-%llu/%llu\r\n", range_start, range_end,
                        (unsigned long long)st->st_size) < 0)
    return -1;
  return 0;
}

static int if_range_allows(const MuroHttpRequest *req, const char *etag, time_t file_sec) {
  MuroHttpSlice v;
  int star = 0;
  int valid = 0;
  time_t t;
  if (!muro_http_header_find(req, "if-range", &v) || !v.p || v.n == 0) return 1;
  if (v.p[0] == '"' || (v.n >= 2 && (v.p[0] == 'W' || v.p[0] == 'w') && v.p[1] == '/')) {
    if (!static_etag_match(v.p, v.n, etag, 0, &star, &valid) || !valid || star) return 0;
    return 1;
  }
  if (static_http_date_parse(v.p, v.n, &t) < 0) return 0;
  return t == file_sec;
}

/* 0 continue, 304, or 412. If-None-Match is present even when it
   does not match, and then If-Modified-Since is not consulted. */
static int cond_status(const MuroHttpRequest *req, const char *etag, time_t file_sec) {
  MuroHttpSlice v;
  int star = 0;
  int valid = 0;
  int match = 0;
  time_t t;
  if (muro_http_header_find(req, "if-match", &v)) {
    if (v.p && v.n) match = static_etag_match(v.p, v.n, etag, 0, &star, &valid);
    if (valid && !star && !match) return 412;
  } else if (muro_http_header_find(req, "if-unmodified-since", &v)) {
    if (v.p && static_http_date_parse(v.p, v.n, &t) == 0 && file_sec > t) return 412;
  }
  star = 0;
  valid = 0;
  match = 0;
  if (muro_http_header_find(req, "if-none-match", &v)) {
    if (v.p && v.n) match = static_etag_match(v.p, v.n, etag, 1, &star, &valid);
    if (valid && (star || match)) return 304;
    return 0;
  }
  if (muro_http_header_find(req, "if-modified-since", &v)) {
    time_t now;
    if (!v.p || static_http_date_parse(v.p, v.n, &t) < 0) return 0;
    now = time(NULL);
    if (t > now) return 0;
    if (file_sec <= t) return 304;
  }
  return 0;
}

static int open_variant(const char *rel, const char *suf, struct stat *st) {
  char path[PATH_MAX];
  size_t n = strlen(rel);
  size_t sn = strlen(suf);
  if (n + sn + 1 > sizeof path) return -1;
  memcpy(path, rel, n);
  memcpy(path + n, suf, sn + 1);
  return open_regular(dirfd_root, path, st);
}

/* Close any fds this request still owns and drop a cache hold that
   was not moved onto a pull. */
static void drop_held(int *fd, int *fd_br, int *fd_gz, int *held, void **hold) {
  close_fd(fd);
  close_fd(fd_br);
  close_fd(fd_gz);
  if (held && *held) {
    static_cache_release(hold ? *hold : NULL);
    *held = 0;
    if (hold) *hold = NULL;
  }
}

/* One StaticPull per response. HEAD and GET both set it so the host
   can send content_length. The host does not call pull for HEAD, and
   pull_end releases this slot. Concurrent streams do not share it. */
static int attach_pull(MuroHttpResponse *resp, int *fd, uint64_t start, uint64_t send_n,
                       const uint8_t *mem, int *held, void **hold) {
  StaticPull *slot = pull_alloc();
  if (!slot) return -1;
  slot->left = send_n;
  if (held && *held) {
    if (start > (uint64_t)SIZE_MAX) {
      pull_end_cb(slot);
      return -1;
    }
    slot->mem = mem ? mem + (size_t)start : NULL;
    slot->off = 0;
    slot->fd = -1;
    slot->hold = hold ? *hold : NULL;
    *held = 0;
    if (hold) *hold = NULL;
    close_fd(fd);
  } else {
    slot->fd = *fd;
    slot->off = start;
    *fd = -1;
  }
  resp->pull = pull_file;
  resp->pull_user = slot;
  resp->pull_end = pull_end_cb;
  resp->has_length = 1;
  resp->content_length = send_n;
  return 0;
}

int static_serve_on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user) {
  char rel[PATH_MAX];
  char etag[96];
  char lm[30];
  struct stat id_st;
  struct stat br_st;
  struct stat gz_st;
  struct stat *served;
  int pr;
  int fd = -1;
  int fd_br = -1;
  int fd_gz = -1;
  int have_br = 0;
  int have_gz = 0;
  int coding = ST_CODING_IDENTITY;
  int get;
  int have_range = 0;
  int vary;
  int cond;
  int rr = 0;
  int etag_n;
  size_t hdr_n = 0;
  uint64_t start = 0;
  uint64_t end = 0;
  uint64_t total;
  uint64_t send_n;
  time_t file_sec;
  MuroHttpSlice hv;
  StaticHit hit;
  int held = 0;
  int header_ae = 0;
  int br_q = -1, gzip_q = -1, id_q = -1, star_q = -1;
  int want_br = 0, want_gz = 0;
  const uint8_t *body_mem = NULL;
  (void)user;
  pr = static_safe_rel(req->path.p, req->path.n, rel, sizeof rel);
  if (pr == 400) return reply_text(resp, 400, "Bad Request", PLAIN, "bad request\n");
  if (pr != 0) return reply_text(resp, 404, "Not Found", PLAIN, "not found\n");
  if (method_is(req, "OPTIONS")) return reply_text(resp, 204, "No Content", ALLOW_ONLY, NULL);
  get = method_is(req, "GET");
  if (!get && !method_is(req, "HEAD"))
    return reply_text(resp, 405, "Method Not Allowed", PLAIN_ALLOW, "method\n");

  memset(&hit, 0, sizeof hit);
  if (muro_http_header_find(req, "accept-encoding", &hv) && hv.p &&
      static_parse_accept_encoding(hv.p, hv.n, &br_q, &gzip_q, &id_q, &star_q) == 0) {
    header_ae = 1;
    want_br = (br_q > 0) || (br_q < 0 && star_q > 0);
    want_gz = (gzip_q > 0) || (gzip_q < 0 && star_q > 0);
  }
  cache_touch();
  if (cache && static_cache_find_enc(cache, rel, want_br, want_gz, &hit)) {
    stat_from_blob(&id_st, &hit.id);
    have_br = hit.br.present;
    have_gz = hit.gz.present;
    if (have_br) stat_from_blob(&br_st, &hit.br);
    if (have_gz) stat_from_blob(&gz_st, &hit.gz);
    held = 1;
  } else {
    int stored = 0;
    fd = open_regular(dirfd_root, rel, &id_st);
    if (fd < 0) return reply_text(resp, 404, "Not Found", PLAIN, "not found\n");
    fd_br = open_variant(rel, ".br", &br_st);
    fd_gz = open_variant(rel, ".gz", &gz_st);
    have_br = fd_br >= 0;
    have_gz = fd_gz >= 0;
    if (cache)
      stored = static_cache_store(cache, rel, fd, &id_st, fd_br, have_br ? &br_st : NULL, fd_gz,
                                 have_gz ? &gz_st : NULL, &hit);
    if (stored < 0) {
      close_fd(&fd);
      close_fd(&fd_br);
      close_fd(&fd_gz);
      return reply_text(resp, 500, "Internal Server Error", PLAIN, "busy\n");
    }
    if (stored == 1) {
      close_fd(&fd);
      close_fd(&fd_br);
      close_fd(&fd_gz);
      held = 1;
    }
  }

  have_range = muro_http_header_find(req, "range", &hv) ? 1 : 0;
  /* A cache hit already records whether a sibling exists. A miss
     opens them above. A Range header still selects the identity
     bytes: offsets name that file, including when the range parser
     later ignores the field. */
  if (!have_range && header_ae) {
    coding = static_choose_coding(1, br_q, gzip_q, id_q, star_q, have_br, have_gz);
    if (coding == ST_CODING_NONE) {
      drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
      return reply_text(resp, 406, "Not Acceptable", PLAIN, "not acceptable\n");
    }
  }
  if (coding == ST_CODING_BR) {
    served = &br_st;
    if (held) body_mem = hit.br.p;
    else {
      close_fd(&fd);
      close_fd(&fd_gz);
      fd = fd_br;
      fd_br = -1;
    }
  } else if (coding == ST_CODING_GZIP) {
    served = &gz_st;
    if (held) body_mem = hit.gz.p;
    else {
      close_fd(&fd);
      close_fd(&fd_br);
      fd = fd_gz;
      fd_gz = -1;
    }
  } else {
    if (!held) {
      close_fd(&fd_br);
      close_fd(&fd_gz);
    }
    served = &id_st;
    coding = ST_CODING_IDENTITY;
    if (held) body_mem = hit.id.p;
  }
  vary = have_br || have_gz;
  total = (uint64_t)served->st_size;
  file_sec = served->st_mtime;
  if (static_http_date_format(file_sec, lm) < 0) {
    drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
    return reply_text(resp, 500, "Internal Server Error", PLAIN, "busy\n");
  }
  etag_n = static_etag_format((uint64_t)served->st_dev, (uint64_t)served->st_ino, total,
                             mtime_ns_of(served), coding, etag, sizeof etag);
  if (etag_n < 0) {
    drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
    return reply_text(resp, 500, "Internal Server Error", PLAIN, "busy\n");
  }
  cond = cond_status(req, etag, file_sec);
  if (cond == 412) {
    drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
    return reply_text(resp, 412, "Precondition Failed", PLAIN, "precondition failed\n");
  }
  if (cond == 304) {
    drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
    if (build_file_headers(&hdr_n, rel, served, coding, vary, coding == ST_CODING_IDENTITY, etag, lm, 0,
                           0, 0) < 0)
      return reply_text(resp, 500, "Internal Server Error", PLAIN, "busy\n");
    resp->status = 304;
    resp->reason = "Not Modified";
    resp->reason_len = 11;
    resp->headers = hdr_buf;
    resp->headers_len = hdr_n;
    return 0;
  }
  /* hv is the Range value only when have_range is still set. The
     Accept-Encoding lookup above replaces it otherwise. */
  if (have_range) {
    MuroHttpSlice range;
    if (!muro_http_header_find(req, "range", &range)) have_range = 0;
    else hv = range;
  }
  if (have_range && !if_range_allows(req, etag, file_sec)) have_range = 0;
  if (have_range) {
    rr = static_parse_range(hv.p, hv.n, total, &start, &end);
    if (rr == 2) {
      size_t n = 0;
      drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
      if (hdr_add(&n, PLAIN) < 0 || hdr_fmt(&n, "Content-Range: bytes */%llu\r\n", total, 0, 0) < 0)
        return reply_text(resp, 416, "Range Not Satisfiable", PLAIN, "range not satisfiable\n");
      return reply_text(resp, 416, "Range Not Satisfiable", hdr_buf, "range not satisfiable\n");
    }
  }
  if (rr == 1) {
    send_n = end - start + 1;
  } else {
    start = 0;
    send_n = total;
    rr = 0;
  }
  if (build_file_headers(&hdr_n, rel, served, coding, vary, coding == ST_CODING_IDENTITY, etag, lm,
                         start, rr == 1 ? end : 0, rr == 1) < 0) {
    drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
    return reply_text(resp, 500, "Internal Server Error", PLAIN, "busy\n");
  }
  resp->status = rr == 1 ? 206 : 200;
  resp->reason = rr == 1 ? "Partial Content" : "OK";
  resp->reason_len = strlen(resp->reason);
  resp->headers = hdr_buf;
  resp->headers_len = hdr_n;
  if (attach_pull(resp, &fd, start, send_n, body_mem, &held, &hit.hold) < 0) {
    drop_held(&fd, &fd_br, &fd_gz, &held, &hit.hold);
    return reply_text(resp, 500, "Internal Server Error", PLAIN, "busy\n");
  }
  return 0;
}

int static_serve_open(const char *dir, const char *name) {
  if (!name || !name[0]) name = "muro-static";
  static_serve_close();
  if (!dir || !dir[0]) {
    errno = ENOENT;
    fprintf(stderr, "%s: cannot open static dir: %s\n", name, strerror(errno));
    return -1;
  }
  dirfd_root = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dirfd_root < 0) {
    fprintf(stderr, "%s: cannot open static dir: %s\n", name, strerror(errno));
    return -1;
  }
  return 0;
}

void static_serve_close(void) {
  StaticPull *p;
  if (cache) {
    static_cache_close(cache);
    cache = NULL;
  }
  if (dirfd_root >= 0) close(dirfd_root);
  dirfd_root = -1;
  p = pull_free;
  pull_free = NULL;
  while (p) {
    StaticPull *n = p->next;
    free(p);
    p = n;
  }
}
