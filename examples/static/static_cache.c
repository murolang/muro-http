#include "static_cache.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/inotify.h>
#endif

#define CACHE_BUCKETS 128
#define CACHE_WATCHES 64

#if defined(__linux__)
#define CACHE_WATCH_MASK                                                                     \
  (IN_ATTRIB | IN_CLOSE_WRITE | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MODIFY |         \
   IN_MOVE_SELF | IN_MOVED_FROM | IN_MOVED_TO | IN_ONLYDIR)
#endif

typedef struct Entry Entry;

struct Entry {
  StaticCache *cache;
  char *rel;
  StaticBlob id, br, gz;
  size_t bytes;
  int refs;
  int stale;
  /* Directory watch covers this path, and the identity and any
     present sibling are regular files with one link, not symlinks.
     Set at store time. entry_fresh may skip fstatat only when the
     cache has been told to trust the watch. */
  int covered;
  /* Last identity check, monotonic milliseconds. A positive
     revalidation interval uses this for a covered watch and for a
     cache with no inotify fd. */
  uint64_t checked_ms;
  Entry *hash_next;
  Entry *lru_next;
  Entry *lru_prev;
};

typedef struct Watch {
  int wd;
  char *dir;
} Watch;

struct StaticCache {
  int dirfd;
  int infd;
  int stat_check;
  int trust_watch;
  int revalidate_ms;
  size_t max_file;
  size_t max_bytes;
  size_t used;
  Entry *bucket[CACHE_BUCKETS];
  Entry *lru_head;
  Entry *lru_tail;
  Watch watch[CACHE_WATCHES];
  int nwatch;
  unsigned watch_skipped;
};

static uint64_t mtime_ns_of(const struct stat *st) {
#if defined(__APPLE__)
  return (uint64_t)st->st_mtimespec.tv_sec * 1000000000ull + (uint64_t)st->st_mtimespec.tv_nsec;
#else
  return (uint64_t)st->st_mtim.tv_sec * 1000000000ull + (uint64_t)st->st_mtim.tv_nsec;
#endif
}

static unsigned hash_rel(const char *s) {
  unsigned h = 5381;
  while (*s) h = ((h << 5) + h) + (unsigned char)*s++;
  return h % CACHE_BUCKETS;
}

static void blob_clear(StaticBlob *b) { memset(b, 0, sizeof *b); }

static void hit_clear(StaticHit *hit) { memset(hit, 0, sizeof *hit); }

static void blob_from_stat(StaticBlob *b, const struct stat *st, uint8_t *p, size_t n) {
  blob_clear(b);
  b->present = 1;
  b->p = p;
  b->n = n;
  b->dev = (uint64_t)st->st_dev;
  b->ino = (uint64_t)st->st_ino;
  b->size = (uint64_t)st->st_size;
  b->mtime_ns = mtime_ns_of(st);
  b->mtime_sec = st->st_mtime;
}

static int read_all(int fd, size_t n, uint8_t **out) {
  uint8_t *b;
  size_t off = 0;
  if (n == 0) {
    *out = NULL;
    return 0;
  }
  b = malloc(n);
  if (!b) return -1;
  while (off < n) {
    ssize_t r = pread(fd, b + off, n - off, (off_t)off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) {
      free(b);
      return -1;
    }
    off += (size_t)r;
  }
  *out = b;
  return 0;
}

static void lru_unlink(StaticCache *c, Entry *e) {
  if (e->lru_prev) e->lru_prev->lru_next = e->lru_next;
  else c->lru_head = e->lru_next;
  if (e->lru_next) e->lru_next->lru_prev = e->lru_prev;
  else c->lru_tail = e->lru_prev;
  e->lru_next = NULL;
  e->lru_prev = NULL;
}

static void lru_push(StaticCache *c, Entry *e) {
  e->lru_prev = NULL;
  e->lru_next = c->lru_head;
  if (c->lru_head) c->lru_head->lru_prev = e;
  else c->lru_tail = e;
  c->lru_head = e;
}

static void hash_unlink(StaticCache *c, Entry *e) {
  unsigned h = hash_rel(e->rel);
  Entry **pp = &c->bucket[h];
  while (*pp) {
    if (*pp == e) {
      *pp = e->hash_next;
      e->hash_next = NULL;
      return;
    }
    pp = &(*pp)->hash_next;
  }
}

static Entry *hash_find(StaticCache *c, const char *rel) {
  Entry *e = c->bucket[hash_rel(rel)];
  while (e) {
    if (!e->stale && strcmp(e->rel, rel) == 0) return e;
    e = e->hash_next;
  }
  return NULL;
}

static void entry_free(Entry *e) {
  StaticCache *c = e->cache;
  if (c->used >= e->bytes) c->used -= e->bytes;
  else c->used = 0;
  free((void *)e->id.p);
  free((void *)e->br.p);
  free((void *)e->gz.p);
  free(e->rel);
  free(e);
}

static void entry_drop(StaticCache *c, Entry *e) {
  hash_unlink(c, e);
  lru_unlink(c, e);
  e->stale = 1;
  if (e->refs == 0) entry_free(e);
}

static void drop_all(StaticCache *c) {
  int i;
  for (i = 0; i < CACHE_BUCKETS; i++) {
    Entry *e = c->bucket[i];
    while (e) {
      Entry *next = e->hash_next;
      entry_drop(c, e);
      e = next;
    }
  }
}

#if defined(__linux__)
static void invalidate_rel(StaticCache *c, const char *rel) {
  Entry *e = hash_find(c, rel);
  if (e) entry_drop(c, e);
}

static void invalidate_prefix(StaticCache *c, const char *prefix) {
  size_t n = strlen(prefix);
  int i;
  for (i = 0; i < CACHE_BUCKETS; i++) {
    Entry *e = c->bucket[i];
    while (e) {
      Entry *next = e->hash_next;
      if (!e->stale &&
          (strcmp(e->rel, prefix) == 0 ||
           (strncmp(e->rel, prefix, n) == 0 && e->rel[n] == '/')))
        entry_drop(c, e);
      e = next;
    }
  }
}

/* IN_IGNORED already removed the kernel watch. Do not call
   inotify_rm_watch: that wd may have been reused. */
static void watch_drop_at(StaticCache *c, int i, int already_gone) {
  if (!already_gone && c->infd >= 0 && c->watch[i].wd >= 0)
    (void)inotify_rm_watch(c->infd, c->watch[i].wd);
  free(c->watch[i].dir);
  c->nwatch--;
  if (i < c->nwatch) c->watch[i] = c->watch[c->nwatch];
  c->watch[c->nwatch].wd = -1;
  c->watch[c->nwatch].dir = NULL;
}

static void watch_drop_wd(StaticCache *c, int wd, int already_gone) {
  int i;
  for (i = 0; i < c->nwatch; i++) {
    if (c->watch[i].wd == wd) {
      watch_drop_at(c, i, already_gone);
      return;
    }
  }
}

static void watch_note_skip(StaticCache *c) {
  c->watch_skipped++;
  if (c->watch_skipped == 1 || (c->watch_skipped % 16) == 0) {
    fprintf(stderr,
            "static-cache: directory watch cap %d reached, skipped watch %u%s\n",
            CACHE_WATCHES, c->watch_skipped,
            c->stat_check ? " (identity revalidation still on)" : ", not caching");
  }
}

static int ensure_watch(StaticCache *c, const char *dir) {
  int i, fd = -1, wd;
  char proc[64];
  char *copy;
  if (c->infd < 0) return 0;
  for (i = 0; i < c->nwatch; i++) {
    if (strcmp(c->watch[i].dir, dir) == 0) return 0;
  }
  if (c->nwatch >= CACHE_WATCHES) return -2;
  if (dir[0] == 0) {
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", c->dirfd);
  } else {
    fd = openat(c->dirfd, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
  }
  copy = strdup(dir);
  if (!copy) {
    if (fd >= 0) close(fd);
    return -1;
  }
  wd = inotify_add_watch(c->infd, proc, CACHE_WATCH_MASK);
  if (fd >= 0) close(fd);
  if (wd < 0) {
    free(copy);
    return -1;
  }
  c->watch[c->nwatch].wd = wd;
  c->watch[c->nwatch].dir = copy;
  c->nwatch++;
  return 0;
}

static int watch_parents(StaticCache *c, const char *rel) {
  const char *slash = rel;
  int rc = ensure_watch(c, "");
  if (rc < 0) return rc;
  while ((slash = strchr(slash, '/')) != NULL) {
    char dir[4096];
    size_t n = (size_t)(slash - rel);
    if (n == 0 || n >= sizeof dir) return -1;
    memcpy(dir, rel, n);
    dir[n] = 0;
    int wr = ensure_watch(c, dir);
    if (wr < 0) return wr;
    slash++;
  }
  return 0;
}

static const char *watch_dir(const StaticCache *c, int wd) {
  int i;
  for (i = 0; i < c->nwatch; i++) {
    if (c->watch[i].wd == wd) return c->watch[i].dir;
  }
  return NULL;
}

static void note_name(StaticCache *c, const char *dir, const char *name) {
  char rel[4096];
  size_t dn, nn;
  size_t n;
  if (!dir || !name || !name[0]) return;
  dn = strlen(dir);
  nn = strlen(name);
  if (dn == 0) {
    if (nn >= sizeof rel) return;
    memcpy(rel, name, nn + 1);
  } else {
    if (dn + 1 + nn >= sizeof rel) return;
    memcpy(rel, dir, dn);
    rel[dn] = '/';
    memcpy(rel + dn + 1, name, nn + 1);
  }
  invalidate_rel(c, rel);
  n = strlen(rel);
  if (n > 3 && (strcmp(rel + n - 3, ".br") == 0 || strcmp(rel + n - 3, ".gz") == 0)) {
    rel[n - 3] = 0;
    invalidate_rel(c, rel);
  }
}

static void watch_reset(StaticCache *c) {
  int i;
  for (i = 0; i < c->nwatch; i++) {
    if (c->infd >= 0 && c->watch[i].wd >= 0)
      (void)inotify_rm_watch(c->infd, c->watch[i].wd);
    free(c->watch[i].dir);
    c->watch[i].wd = -1;
    c->watch[i].dir = NULL;
  }
  c->nwatch = 0;
}

/* A wd that is no longer in the table is a no-op, including an
   IN_IGNORED for a watch already dropped in this read. */
static void apply_event(StaticCache *c, const struct inotify_event *ev, int *rearm_root,
                        int *overflowed) {
  const char *dir;
  if (ev->mask & IN_Q_OVERFLOW) {
    drop_all(c);
    watch_reset(c);
    *overflowed = 1;
    *rearm_root = 1;
    return;
  }
  dir = watch_dir(c, ev->wd);
  if (!dir) return;
  if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) {
    int wd = ev->wd;
    int ignored = (ev->mask & IN_IGNORED) != 0;
    int is_root = (dir[0] == 0);
    if (is_root) drop_all(c);
    else invalidate_prefix(c, dir);
    /* Free the slot so the next store can add a watch on the path
       that now lives at this name (a directory replace, for example).
       Do not re-arm here: a later IN_IGNORED in this buffer must not
       see a fresh root wd. */
    watch_drop_wd(c, wd, ignored);
    if (is_root) *rearm_root = 1;
    return;
  }
  /* A nameless event (IN_ATTRIB on the watched directory, often with
     IN_ISDIR) has no name field. Do not call strlen on ev->name. */
  if (ev->len == 0) return;
  if (ev->mask & IN_ISDIR) {
    char child[4096];
    size_t dn = strlen(dir);
    size_t nn = strlen(ev->name);
    if (dn == 0) {
      if (nn >= sizeof child) return;
      memcpy(child, ev->name, nn + 1);
    } else {
      if (dn + 1 + nn >= sizeof child) return;
      memcpy(child, dir, dn);
      child[dn] = '/';
      memcpy(child + dn + 1, ev->name, nn + 1);
    }
    invalidate_prefix(c, child);
    return;
  }
  note_name(c, dir, ev->name);
}

static void drain_inotify(StaticCache *c) {
  char buf[4096];
  if (c->infd < 0) return;
  for (;;) {
    ssize_t n = read(c->infd, buf, sizeof buf);
    if (n < 0) {
      if (errno == EINTR) continue;
      return;
    }
    if (n == 0) return;
  }
}

static void poll_inotify(StaticCache *c) {
  char buf[4096];
  int rearm_root = 0;
  int overflowed = 0;
  if (c->infd < 0) return;
  for (;;) {
    ssize_t n = read(c->infd, buf, sizeof buf);
    size_t off = 0;
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) break;
    while (off < (size_t)n) {
      struct inotify_event *ev;
      size_t step;
      if ((size_t)n - off < sizeof *ev) break;
      ev = (struct inotify_event *)(buf + off);
      step = sizeof *ev + ev->len;
      if (off + step > (size_t)n) break;
      apply_event(c, ev, &rearm_root, &overflowed);
      off += step;
    }
    /* After overflow, keep reading so IN_IGNORED from watch_reset is
       drained before a new root wd is allocated. */
    if (overflowed) continue;
    if (rearm_root) {
      (void)ensure_watch(c, "");
      rearm_root = 0;
    }
  }
  if (rearm_root) (void)ensure_watch(c, "");
}
#endif

/* Follow in-tree symlinks the same way the server opens the file, so
   a retarget or a hard-link replace is a miss even when a directory
   watch is still armed on the request path. */
static int same_file(int dirfd, const char *path, const StaticBlob *b) {
  struct stat st;
  int rc = fstatat(dirfd, path, &st, 0);
  if (!b->present) return !(rc == 0 && S_ISREG(st.st_mode));
  if (rc < 0 || !S_ISREG(st.st_mode)) return 0;
  if ((uint64_t)st.st_dev != b->dev || (uint64_t)st.st_ino != b->ino) return 0;
  if ((uint64_t)st.st_size != b->size) return 0;
  if (mtime_ns_of(&st) != b->mtime_ns) return 0;
  return 1;
}

static uint64_t mono_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int entry_stat_ok(StaticCache *c, Entry *e, int want_br, int want_gz) {
  char path[4096];
  size_t n;
  if (!same_file(c->dirfd, e->rel, &e->id)) return 0;
  n = strlen(e->rel);
  if (n + 4 >= sizeof path) return 0;
  memcpy(path, e->rel, n);
  if (want_br) {
    memcpy(path + n, ".br", 4);
    if (!same_file(c->dirfd, path, &e->br)) return 0;
  }
  if (want_gz) {
    memcpy(path + n, ".gz", 4);
    if (!same_file(c->dirfd, path, &e->gz)) return 0;
  }
  return 1;
}

/* 1 when now is still inside the last check's interval. *now_out is
   set whenever the interval is positive. */
static int interval_covers(StaticCache *c, Entry *e, uint64_t *now_out) {
  uint64_t now;
  if (c->revalidate_ms <= 0) return 0;
  now = mono_ms();
  if (now_out) *now_out = now;
  return e->checked_ms && now >= e->checked_ms &&
         now - e->checked_ms < (uint64_t)c->revalidate_ms;
}

static void stamp_check(Entry *e, uint64_t now) { e->checked_ms = now ? now : 1; }

static int revalidate_now(StaticCache *c, Entry *e, int want_br, int want_gz, uint64_t now) {
  if (!now) now = mono_ms();
  if (!entry_stat_ok(c, e, want_br, want_gz)) return 0;
  stamp_check(e, now);
  return 1;
}

static int entry_fresh(StaticCache *c, Entry *e, int want_br, int want_gz) {
  uint64_t now = 0;
  if (!c->stat_check) return 1;
  /* The serve path drains the watch before find. A covered entry has
     no symlink and no extra link, so a local replace shows up as an
     inotify event. Overflow drops the entry instead of leaving it
     covered. Interval 0 trusts that watch until the fd is drained.
     A positive interval also stats, at most once per interval, so a
     filesystem that delivers no event cannot stay stale forever. */
  if (c->trust_watch && e->covered && c->infd >= 0) {
    if (c->revalidate_ms <= 0) return 1;
    if (interval_covers(c, e, &now)) return 1;
    return revalidate_now(c, e, want_br, want_gz, now);
  }
  /* No watch can be armed. Stat at most once per interval so a slow
     path lookup is not paid on every request. */
  if (c->infd < 0 && c->revalidate_ms > 0) {
    if (interval_covers(c, e, &now)) return 1;
    return revalidate_now(c, e, want_br, want_gz, now);
  }
  return entry_stat_ok(c, e, want_br, want_gz);
}

static void touch(StaticCache *c, Entry *e) {
  if (c->lru_head == e) return;
  lru_unlink(c, e);
  lru_push(c, e);
}

static int fill_blob(int fd, const struct stat *st, size_t max_file, StaticBlob *b, size_t *bytes) {
  uint8_t *p = NULL;
  if (fd < 0 || !st) {
    blob_clear(b);
    return 0;
  }
  if (st->st_size < 0 || (uint64_t)st->st_size > (uint64_t)SIZE_MAX) return -1;
  if ((size_t)st->st_size > max_file) return 1;
  if (read_all(fd, (size_t)st->st_size, &p) < 0) return -1;
  blob_from_stat(b, st, p, (size_t)st->st_size);
  *bytes += (size_t)st->st_size;
  return 0;
}

static void evict_until(StaticCache *c, size_t need) {
  while (c->used + need > c->max_bytes) {
    Entry *e = c->lru_tail;
    while (e && e->refs != 0) e = e->lru_prev;
    if (!e) return;
    entry_drop(c, e);
  }
}

int static_cache_open(StaticCache **out, int dirfd, size_t max_file, size_t max_bytes) {
  StaticCache *c;
  if (!out || dirfd < 0 || max_file == 0 || max_bytes == 0) return -1;
  c = calloc(1, sizeof *c);
  if (!c) return -1;
  c->dirfd = dirfd;
  c->infd = -1;
  c->stat_check = 1;
  c->max_file = max_file;
  c->max_bytes = max_bytes;
#if defined(__linux__)
  c->infd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  if (c->infd >= 0) (void)ensure_watch(c, "");
#endif
  /* Directory watches evict early, but they are keyed by the request
     path. Revalidation compares the resolved file identity, so a
     symlink retarget or a hard-link replace is still a miss. Set
     MURO_HTTP_STATIC_STAT_CHECK=0 only to measure the watch path. */
  {
    const char *env = getenv("MURO_HTTP_STATIC_STAT_CHECK");
    if (env && env[0] == '0' && env[1] == 0) c->stat_check = 0;
    else if (env && env[0] == '1' && env[1] == 0) c->stat_check = 1;
  }
  *out = c;
  return 0;
}

void static_cache_close(StaticCache *c) {
  int i;
  if (!c) return;
  drop_all(c);
  for (i = 0; i < c->nwatch; i++) free(c->watch[i].dir);
  if (c->infd >= 0) close(c->infd);
  free(c);
}

void static_cache_poll(StaticCache *c) {
  if (!c) return;
#if defined(__linux__)
  poll_inotify(c);
#else
  (void)c;
#endif
}

int static_cache_inotify_fd(const StaticCache *c) {
  if (!c || c->infd < 0) return -1;
  return c->infd;
}

void static_cache_set_trust_watch(StaticCache *c, int on) {
  if (c) c->trust_watch = on ? 1 : 0;
}

void static_cache_set_revalidate_ms(StaticCache *c, int ms) {
  if (!c) return;
  c->revalidate_ms = ms > 0 ? ms : 0;
}

int static_cache_find_enc(StaticCache *c, const char *rel, int want_br, int want_gz,
                          StaticHit *hit) {
  Entry *e;
  if (hit) hit_clear(hit);
  if (!c || !rel || !hit) return 0;
  e = hash_find(c, rel);
  if (!e) return 0;
  if (!entry_fresh(c, e, want_br, want_gz)) {
    entry_drop(c, e);
    return 0;
  }
  e->refs++;
  touch(c, e);
  hit->id = e->id;
  hit->br = e->br;
  hit->gz = e->gz;
  hit->hold = e;
  return 1;
}

#if defined(__linux__)
/* The path itself, not a followed symlink. One link, so a rewrite
   through another directory name cannot change the inode quietly. */
static int plain_nlink1(int dirfd, const char *path) {
  struct stat st;
  if (fstatat(dirfd, path, &st, AT_SYMLINK_NOFOLLOW) < 0) return 0;
  return S_ISREG(st.st_mode) && st.st_nlink == 1;
}

static int sibling_plain(int dirfd, const char *rel, const char *suf, int fd) {
  char path[4096];
  size_t n;
  size_t sn;
  if (fd < 0) return 1;
  n = strlen(rel);
  sn = strlen(suf);
  if (n + sn + 1 > sizeof path) return 0;
  memcpy(path, rel, n);
  memcpy(path + n, suf, sn + 1);
  return plain_nlink1(dirfd, path);
}
#endif

int static_cache_store(StaticCache *c, const char *rel, int fd, const struct stat *id, int fd_br,
                       const struct stat *br, int fd_gz, const struct stat *gz, StaticHit *hit) {
  Entry *e;
  size_t bytes = 0;
  int rc;
  if (hit) hit_clear(hit);
  if (!c || !rel || !rel[0] || fd < 0 || !id || !hit) return -1;
  if (id->st_size < 0 || (uint64_t)id->st_size > c->max_file) return 0;
  if (fd_br >= 0 && br && (br->st_size < 0 || (uint64_t)br->st_size > c->max_file)) return 0;
  if (fd_gz >= 0 && gz && (gz->st_size < 0 || (uint64_t)gz->st_size > c->max_file)) return 0;
#if defined(__linux__)
  int parents_ok = 0;
  if (c->infd >= 0) {
    int wr = watch_parents(c, rel);
    if (wr == 0) parents_ok = 1;
    else if (wr == -2) {
      watch_note_skip(c);
      if (!c->stat_check) return 0;
    } else if (wr < 0 && !c->stat_check) {
      return 0;
    }
  }
#endif
  e = calloc(1, sizeof *e);
  if (!e) return -1;
  e->cache = c;
  e->rel = strdup(rel);
  if (!e->rel) {
    free(e);
    return -1;
  }
  rc = fill_blob(fd, id, c->max_file, &e->id, &bytes);
  if (rc == 0) rc = fill_blob(fd_br, br, c->max_file, &e->br, &bytes);
  if (rc == 0) rc = fill_blob(fd_gz, gz, c->max_file, &e->gz, &bytes);
  if (rc != 0) {
    free((void *)e->id.p);
    free((void *)e->br.p);
    free((void *)e->gz.p);
    free(e->rel);
    free(e);
    return rc < 0 ? -1 : 0;
  }
  e->bytes = bytes;
#if defined(__linux__)
  if (parents_ok && plain_nlink1(c->dirfd, rel) && sibling_plain(c->dirfd, rel, ".br", fd_br) &&
      sibling_plain(c->dirfd, rel, ".gz", fd_gz))
    e->covered = 1;
#endif
  /* Store just read the file. The interval, when set, starts here
     for a covered watch and for a cache with no inotify fd. */
  stamp_check(e, mono_ms());
  if (bytes > c->max_bytes) {
    free((void *)e->id.p);
    free((void *)e->br.p);
    free((void *)e->gz.p);
    free(e->rel);
    free(e);
    return 0;
  }
  evict_until(c, bytes);
  if (c->used + bytes > c->max_bytes) {
    free((void *)e->id.p);
    free((void *)e->br.p);
    free((void *)e->gz.p);
    free(e->rel);
    free(e);
    return 0;
  }
  {
    Entry *old = hash_find(c, rel);
    if (old) entry_drop(c, old);
  }
  e->refs = 1;
  e->hash_next = c->bucket[hash_rel(rel)];
  c->bucket[hash_rel(rel)] = e;
  lru_push(c, e);
  c->used += bytes;
  hit->id = e->id;
  hit->br = e->br;
  hit->gz = e->gz;
  hit->hold = e;
  return 1;
}

void static_cache_release(void *hold) {
  Entry *e = hold;
  if (!e) return;
  if (e->refs > 0) e->refs--;
  if (e->refs == 0 && e->stale) entry_free(e);
}

void static_cache_set_stat_check(StaticCache *c, int on) {
  if (c) c->stat_check = on ? 1 : 0;
}

int static_cache_stat_check(const StaticCache *c) {
  return c ? c->stat_check : 0;
}

unsigned static_cache_watch_skipped(const StaticCache *c) {
  return c ? c->watch_skipped : 0;
}

int static_cache_find(StaticCache *c, const char *rel, StaticHit *hit) {
  return static_cache_find_enc(c, rel, 1, 1, hit);
}

void static_cache_test_overflow(StaticCache *c) {
  if (!c) return;
  drop_all(c);
#if defined(__linux__)
  watch_reset(c);
  drain_inotify(c);
  (void)ensure_watch(c, "");
#endif
}

void static_cache_test_disable_inotify(StaticCache *c) {
  if (!c) return;
#if defined(__linux__)
  if (c->infd >= 0) close(c->infd);
  c->infd = -1;
#else
  (void)c;
#endif
}

void static_cache_test_nameless_attrib(StaticCache *c) {
#if defined(__linux__)
  struct inotify_event ev;
  int rearm_root = 0;
  int overflowed = 0;
  int i, wd = -1;
  if (!c || c->infd < 0) return;
  for (i = 0; i < c->nwatch; i++) {
    if (c->watch[i].dir && c->watch[i].dir[0] == 0) {
      wd = c->watch[i].wd;
      break;
    }
  }
  if (wd < 0) return;
  memset(&ev, 0, sizeof ev);
  ev.wd = wd;
  ev.mask = IN_ATTRIB | IN_ISDIR;
  ev.len = 0;
  apply_event(c, &ev, &rearm_root, &overflowed);
#else
  (void)c;
#endif
}
