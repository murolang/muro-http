/* Process-local static cache: hit, invalidation, size cap, budget. */

#include "static_cache.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static unsigned long checks;
static int failures;

#define CHECK(cond, ...)                                                  \
  do {                                                                    \
    checks++;                                                             \
    if (!(cond)) {                                                        \
      failures++;                                                         \
      if (failures <= 40) {                                               \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);              \
        fprintf(stderr, __VA_ARGS__);                                     \
        fputc('\n', stderr);                                              \
      }                                                                   \
    }                                                                     \
  } while (0)

static int write_at(int dfd, const char *name, const void *p, size_t n) {
  int fd = openat(dfd, name, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
  const char *b = p;
  size_t off = 0;
  if (fd < 0) return -1;
  while (off < n) {
    ssize_t w = write(fd, b + off, n - off);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) {
      close(fd);
      return -1;
    }
    off += (size_t)w;
  }
  if (close(fd) < 0) return -1;
  return 0;
}

static int open_reg(int dfd, const char *name, struct stat *st) {
  int fd = openat(dfd, name, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  if (fstat(fd, st) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void bump_mtime(int dfd, const char *name) {
  struct timespec ts[2];
  ts[0].tv_sec = 0;
  ts[0].tv_nsec = UTIME_OMIT;
  ts[1].tv_sec = time(NULL) + 5;
  ts[1].tv_nsec = 0;
  if (utimensat(dfd, name, ts, 0) < 0) {
    ts[1].tv_sec = time(NULL) + 2;
    (void)utimensat(dfd, name, ts, 0);
  }
}

/* After a write, Linux delivers the directory event to poll. Other
   platforms notice on the next find. Either way find then misses. */
static void expect_miss(StaticCache *c, const char *rel) {
  int i;
  for (i = 0; i < 50; i++) {
    StaticHit hit;
    static_cache_poll(c);
    if (!static_cache_find(c, rel, &hit)) return;
    static_cache_release(hit.hold);
    usleep(10000);
  }
  CHECK(0, "still cached after change: %s", rel);
}

static int store_pair(StaticCache *c, int dfd, const char *rel, StaticHit *hit) {
  struct stat id, br;
  int fd, fd_br;
  int rc;
  char sib[256];
  size_t n = strlen(rel);
  if (n + 4 >= sizeof sib) return -1;
  memcpy(sib, rel, n);
  memcpy(sib + n, ".br", 4);
  fd = open_reg(dfd, rel, &id);
  fd_br = open_reg(dfd, sib, &br);
  if (fd < 0) return -1;
  rc = static_cache_store(c, rel, fd, &id, fd_br, fd_br >= 0 ? &br : NULL, -1, NULL, hit);
  if (fd_br >= 0) close(fd_br);
  close(fd);
  return rc;
}

static void test_hit_and_invalidate(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(write_at(dfd, "a.txt", "hello", 5) == 0, "write a");
  CHECK(write_at(dfd, "a.txt.br", "H", 1) == 0, "write br");
  CHECK(store_pair(c, dfd, "a.txt", &hit) == 1, "store");
  CHECK(hit.id.present && hit.id.n == 5 && memcmp(hit.id.p, "hello", 5) == 0, "id bytes");
  CHECK(hit.br.present && hit.br.n == 1 && hit.br.p[0] == 'H', "br bytes");
  CHECK(!hit.gz.present, "no gz");
  static_cache_release(hit.hold);
  CHECK(static_cache_find(c, "a.txt", &hit) == 1, "find");
  CHECK(hit.id.n == 5 && memcmp(hit.id.p, "hello", 5) == 0, "find bytes");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "a.txt", "hello!", 6) == 0, "rewrite");
  bump_mtime(dfd, "a.txt");
  expect_miss(c, "a.txt");
  CHECK(store_pair(c, dfd, "a.txt", &hit) == 1, "store again");
  CHECK(hit.id.n == 6 && memcmp(hit.id.p, "hello!", 6) == 0, "new bytes");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "a.txt.br", "HH", 2) == 0, "rewrite br");
  bump_mtime(dfd, "a.txt.br");
  expect_miss(c, "a.txt");
  static_cache_close(c);
}

static void test_oversize(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  struct stat st;
  int fd;
  CHECK(write_at(dfd, "big.txt", "01234567", 8) == 0, "write big");
  CHECK(static_cache_open(&c, dfd, 4, 100) == 0, "open");
  fd = open_reg(dfd, "big.txt", &st);
  CHECK(fd >= 0, "open big");
  CHECK(static_cache_store(c, "big.txt", fd, &st, -1, NULL, -1, NULL, &hit) == 0, "oversize stored");
  CHECK(static_cache_find(c, "big.txt", &hit) == 0, "oversize find");
  close(fd);
  static_cache_close(c);
}

static void test_budget(int dfd) {
  StaticCache *c = NULL;
  StaticHit a, b;
  CHECK(write_at(dfd, "b1.txt", "aaaaa", 5) == 0, "b1");
  CHECK(write_at(dfd, "b2.txt", "bbbbb", 5) == 0, "b2");
  CHECK(static_cache_open(&c, dfd, 100, 8) == 0, "open");
  CHECK(store_pair(c, dfd, "b1.txt", &a) == 1, "store b1");
  CHECK(store_pair(c, dfd, "b2.txt", &b) == 0, "referenced b1 was evicted");
  CHECK(static_cache_find(c, "b1.txt", &b) == 1, "b1 still present");
  CHECK(b.id.n == 5 && memcmp(b.id.p, "aaaaa", 5) == 0, "b1 bytes");
  static_cache_release(b.hold);
  static_cache_release(a.hold);
  CHECK(store_pair(c, dfd, "b2.txt", &b) == 1, "store b2 after release");
  CHECK(static_cache_find(c, "b1.txt", &a) == 0, "unreferenced b1 stayed");
  CHECK(b.id.n == 5 && memcmp(b.id.p, "bbbbb", 5) == 0, "b2 bytes");
  static_cache_release(b.hold);
  static_cache_close(c);
}

static void test_held_blocks_budget(int dfd) {
  StaticCache *c = NULL;
  StaticHit a, b;
  CHECK(write_at(dfd, "c1.txt", "ccccc", 5) == 0, "c1");
  CHECK(write_at(dfd, "c2.txt", "ddddd", 5) == 0, "c2");
  CHECK(static_cache_open(&c, dfd, 100, 8) == 0, "open");
  CHECK(store_pair(c, dfd, "c1.txt", &a) == 1, "store c1");
  CHECK(write_at(dfd, "c1.txt", "CCCCC", 5) == 0, "rewrite c1");
  bump_mtime(dfd, "c1.txt");
  expect_miss(c, "c1.txt");
  CHECK(store_pair(c, dfd, "c2.txt", &b) == 0, "stale hold did not keep the budget");
  static_cache_release(a.hold);
  CHECK(store_pair(c, dfd, "c2.txt", &b) == 1, "store c2 after the hold dropped");
  CHECK(b.id.n == 5, "c2 len");
  static_cache_release(b.hold);
  static_cache_close(c);
}

static void test_nested(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(mkdirat(dfd, "sub", 0755) == 0 || errno == EEXIST, "mkdir");
  CHECK(write_at(dfd, "sub/n.txt", "nest", 4) == 0, "write nested");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "sub/n.txt", &hit) == 1, "store nested");
  CHECK(hit.id.n == 4 && memcmp(hit.id.p, "nest", 4) == 0, "nested bytes");
  static_cache_release(hit.hold);
  CHECK(static_cache_find(c, "sub/n.txt", &hit) == 1, "find nested");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "sub/n.txt", "NEST!", 5) == 0, "rewrite nested");
  bump_mtime(dfd, "sub/n.txt");
  expect_miss(c, "sub/n.txt");
  static_cache_close(c);
}

static void test_dir_replace(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(mkdirat(dfd, "sub", 0755) == 0 || errno == EEXIST, "mkdir sub");
  CHECK(write_at(dfd, "sub/n.txt", "old", 3) == 0, "write old");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "sub/n.txt", &hit) == 1, "store old");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "old", 3) == 0, "old bytes");
  static_cache_release(hit.hold);
  CHECK(mkdirat(dfd, "sub.new", 0755) == 0, "mkdir sub.new");
  CHECK(write_at(dfd, "sub.new/n.txt", "new", 3) == 0, "write new");
  CHECK(renameat(dfd, "sub", dfd, "sub.old") == 0, "rename sub");
  CHECK(renameat(dfd, "sub.new", dfd, "sub") == 0, "rename sub.new");
  expect_miss(c, "sub/n.txt");
  CHECK(store_pair(c, dfd, "sub/n.txt", &hit) == 1, "store after replace");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "new", 3) == 0, "new bytes");
  static_cache_release(hit.hold);
#if defined(__linux__)
  /* With the identity check off, a later rewrite is visible only if
     the watch on the new directory was added after the old one died. */
  static_cache_set_stat_check(c, 0);
  CHECK(write_at(dfd, "sub/n.txt", "NEW!", 4) == 0, "rewrite after re-watch");
  bump_mtime(dfd, "sub/n.txt");
  expect_miss(c, "sub/n.txt");
#endif
  static_cache_close(c);
  unlinkat(dfd, "sub/n.txt", 0);
  unlinkat(dfd, "sub", AT_REMOVEDIR);
  unlinkat(dfd, "sub.old/n.txt", 0);
  unlinkat(dfd, "sub.old", AT_REMOVEDIR);
}

static void test_symlink_retarget(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "t1.txt", "AAA", 3) == 0, "t1");
  CHECK(write_at(dfd, "t2.txt", "BBB", 3) == 0, "t2");
  CHECK(symlinkat("t1.txt", dfd, "link.txt") == 0, "symlink");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(static_cache_stat_check(c) == 1, "stat_check default");
  CHECK(store_pair(c, dfd, "link.txt", &hit) == 1, "store link");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "AAA", 3) == 0, "link AAA");
  static_cache_release(hit.hold);
  CHECK(unlinkat(dfd, "link.txt", 0) == 0, "unlink link");
  CHECK(symlinkat("t2.txt", dfd, "link.txt") == 0, "retarget");
  expect_miss(c, "link.txt");
  CHECK(store_pair(c, dfd, "link.txt", &hit) == 1, "store retarget");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "BBB", 3) == 0, "link BBB");
  static_cache_release(hit.hold);
  static_cache_close(c);
  unlinkat(dfd, "link.txt", 0);
  unlinkat(dfd, "t1.txt", 0);
  unlinkat(dfd, "t2.txt", 0);
}

static void test_hardlink_replace(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "h1.txt", "AAA", 3) == 0, "h1");
  CHECK(write_at(dfd, "h2.txt", "BBB", 3) == 0, "h2");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "h1.txt", &hit) == 1, "store h1");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "AAA", 3) == 0, "h1 AAA");
  static_cache_release(hit.hold);
  CHECK(unlinkat(dfd, "h1.txt", 0) == 0, "unlink h1");
  CHECK(linkat(dfd, "h2.txt", dfd, "h1.txt", 0) == 0, "link h2 to h1");
  expect_miss(c, "h1.txt");
  CHECK(store_pair(c, dfd, "h1.txt", &hit) == 1, "store replaced");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "BBB", 3) == 0, "h1 BBB");
  static_cache_release(hit.hold);
  static_cache_close(c);
  unlinkat(dfd, "h1.txt", 0);
  unlinkat(dfd, "h2.txt", 0);
}

static void test_symlink_target_unwatched(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(mkdirat(dfd, "away", 0755) == 0 || errno == EEXIST, "mkdir away");
  CHECK(write_at(dfd, "away/t.txt", "AAA", 3) == 0, "away t");
  CHECK(symlinkat("away/t.txt", dfd, "slink.txt") == 0, "slink");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(static_cache_stat_check(c) == 1, "stat_check");
  CHECK(store_pair(c, dfd, "slink.txt", &hit) == 1, "store slink");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "AAA", 3) == 0, "slink AAA");
  static_cache_release(hit.hold);
  /* Mutate the target in an unwatched directory. No poll. */
  CHECK(write_at(dfd, "away/t.txt", "BBBB", 4) == 0, "rewrite target");
  CHECK(static_cache_find(c, "slink.txt", &hit) == 0, "miss without poll");
  static_cache_close(c);
  unlinkat(dfd, "slink.txt", 0);
  unlinkat(dfd, "away/t.txt", 0);
  unlinkat(dfd, "away", AT_REMOVEDIR);
}

static void test_hardlink_target_unwatched(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(mkdirat(dfd, "away2", 0755) == 0 || errno == EEXIST, "mkdir away2");
  CHECK(write_at(dfd, "hl.txt", "AAA", 3) == 0, "hl");
  CHECK(linkat(dfd, "hl.txt", dfd, "away2/hl2.txt", 0) == 0, "second link");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(static_cache_stat_check(c) == 1, "stat_check");
  CHECK(store_pair(c, dfd, "hl.txt", &hit) == 1, "store hl");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "AAA", 3) == 0, "hl AAA");
  static_cache_release(hit.hold);
  /* Rewrite through the second link in an unwatched directory. No poll. */
  CHECK(write_at(dfd, "away2/hl2.txt", "BBBB", 4) == 0, "rewrite via link");
  CHECK(static_cache_find(c, "hl.txt", &hit) == 0, "miss without poll");
  static_cache_close(c);
  unlinkat(dfd, "hl.txt", 0);
  unlinkat(dfd, "away2/hl2.txt", 0);
  unlinkat(dfd, "away2", AT_REMOVEDIR);
}

static void test_find_enc_skips_sibling(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "enc.txt", "hello", 5) == 0, "enc");
  CHECK(write_at(dfd, "enc.txt.br", "H", 1) == 0, "enc br");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "enc.txt", &hit) == 1, "store enc");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "enc.txt.br", "HH", 2) == 0, "rewrite br");
  /* Identity unchanged and the client did not accept br: still a hit. */
  CHECK(static_cache_find_enc(c, "enc.txt", 0, 0, &hit) == 1, "hit skipping br");
  CHECK(hit.id.n == 5 && memcmp(hit.id.p, "hello", 5) == 0, "id bytes");
  static_cache_release(hit.hold);
  CHECK(static_cache_find(c, "enc.txt", &hit) == 0, "full find misses stale br");
  static_cache_close(c);
  unlinkat(dfd, "enc.txt", 0);
  unlinkat(dfd, "enc.txt.br", 0);
}

#if defined(__linux__)
static void test_overflow_dir_replace(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(mkdirat(dfd, "ov", 0755) == 0 || errno == EEXIST, "mkdir ov");
  CHECK(write_at(dfd, "ov/n.txt", "old", 3) == 0, "write old");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "ov/n.txt", &hit) == 1, "store old");
  static_cache_release(hit.hold);
  static_cache_test_overflow(c);
  CHECK(static_cache_find(c, "ov/n.txt", &hit) == 0, "overflow dropped entries");
  CHECK(store_pair(c, dfd, "ov/n.txt", &hit) == 1, "store after overflow");
  static_cache_release(hit.hold);
  static_cache_set_stat_check(c, 0);
  CHECK(mkdirat(dfd, "ov.new", 0755) == 0, "mkdir ov.new");
  CHECK(write_at(dfd, "ov.new/n.txt", "new", 3) == 0, "write new");
  CHECK(renameat(dfd, "ov", dfd, "ov.old") == 0, "rename ov");
  CHECK(renameat(dfd, "ov.new", dfd, "ov") == 0, "rename ov.new");
  expect_miss(c, "ov/n.txt");
  CHECK(store_pair(c, dfd, "ov/n.txt", &hit) == 1, "store replaced");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "new", 3) == 0, "new bytes");
  static_cache_release(hit.hold);
  static_cache_close(c);
  unlinkat(dfd, "ov/n.txt", 0);
  unlinkat(dfd, "ov", AT_REMOVEDIR);
  unlinkat(dfd, "ov.old/n.txt", 0);
  unlinkat(dfd, "ov.old", AT_REMOVEDIR);
}
#endif

static void test_nameless_attrib(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "keep.txt", "stay", 4) == 0, "write keep");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "keep.txt", &hit) == 1, "store keep");
  CHECK(hit.id.n == 4 && memcmp(hit.id.p, "stay", 4) == 0, "keep bytes");
  static_cache_release(hit.hold);
  static_cache_set_stat_check(c, 0);
  static_cache_test_nameless_attrib(c);
  CHECK(static_cache_find(c, "keep.txt", &hit) == 1, "still cached after nameless attrib");
  CHECK(hit.id.n == 4 && memcmp(hit.id.p, "stay", 4) == 0, "bytes after hook");
  static_cache_release(hit.hold);
  CHECK(fchmod(dfd, 0755) == 0, "fchmod watched dir");
  static_cache_poll(c);
  CHECK(static_cache_find(c, "keep.txt", &hit) == 1, "still cached after dir chmod");
  CHECK(hit.id.n == 4 && memcmp(hit.id.p, "stay", 4) == 0, "bytes after chmod");
  static_cache_release(hit.hold);
  static_cache_close(c);
  unlinkat(dfd, "keep.txt", 0);
}

static void test_forced_stat_check(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "s.txt", "old", 3) == 0, "write s");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  static_cache_set_stat_check(c, 1);
  CHECK(static_cache_stat_check(c) == 1, "forced on");
  CHECK(store_pair(c, dfd, "s.txt", &hit) == 1, "store");
  static_cache_release(hit.hold);
  /* Different size, no poll: the identity check must miss without a
     directory event. */
  CHECK(write_at(dfd, "s.txt", "newer", 5) == 0, "rewrite s");
  CHECK(static_cache_find(c, "s.txt", &hit) == 0, "miss without poll");
  static_cache_close(c);
  unlinkat(dfd, "s.txt", 0);
}

#if defined(__linux__)
static void test_watch_cap(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  int i;
  char dir[16], rel[32];
  CHECK(static_cache_open(&c, dfd, 1024, 256 * 1024) == 0, "open");
  for (i = 0; i < 80; i++) {
    int rc;
    snprintf(dir, sizeof dir, "w%02d", i);
    snprintf(rel, sizeof rel, "w%02d/f.txt", i);
    CHECK(mkdirat(dfd, dir, 0755) == 0 || errno == EEXIST, "mkdir %s", dir);
    CHECK(write_at(dfd, rel, "x", 1) == 0, "write %s", rel);
    rc = store_pair(c, dfd, rel, &hit);
    if (rc == 1) static_cache_release(hit.hold);
    else CHECK(rc == 0, "store %s rc %d", rel, rc);
  }
  CHECK(static_cache_watch_skipped(c) > 0, "cap not counted: %u",
        static_cache_watch_skipped(c));
  /* Identity check stays on, so a store past the cap still caches. */
  CHECK(store_pair(c, dfd, "w79/f.txt", &hit) == 1, "store past cap with stat_check");
  static_cache_release(hit.hold);
  static_cache_set_stat_check(c, 0);
  CHECK(store_pair(c, dfd, "w78/f.txt", &hit) == 0, "skip past cap without stat_check");
  static_cache_close(c);
  for (i = 0; i < 80; i++) {
    snprintf(rel, sizeof rel, "w%02d/f.txt", i);
    snprintf(dir, sizeof dir, "w%02d", i);
    unlinkat(dfd, rel, 0);
    unlinkat(dfd, dir, AT_REMOVEDIR);
  }
}
#endif

#if defined(__linux__)
static void test_trust_plain(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "cov.txt", "old", 3) == 0, "write cov");
  CHECK(write_at(dfd, "cov.txt.br", "B", 1) == 0, "write cov br");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "cov.txt", &hit) == 1, "store cov");
  static_cache_release(hit.hold);
  static_cache_set_trust_watch(c, 1);
  CHECK(write_at(dfd, "cov.txt", "newer", 5) == 0, "rewrite cov");
  CHECK(static_cache_find(c, "cov.txt", &hit) == 1, "trusted hit before poll");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "old", 3) == 0, "trusted bytes stay");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "cov.txt.br", "BB", 2) == 0, "rewrite cov br");
  CHECK(static_cache_find(c, "cov.txt", &hit) == 1, "trusted sibling before poll");
  CHECK(hit.br.n == 1 && hit.br.p[0] == 'B', "trusted sibling bytes");
  static_cache_release(hit.hold);
  static_cache_poll(c);
  CHECK(static_cache_find(c, "cov.txt", &hit) == 0, "poll drops the covered entry");
  static_cache_close(c);
  unlinkat(dfd, "cov.txt", 0);
  unlinkat(dfd, "cov.txt.br", 0);
}

static void test_trust_symlink(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "ts1.txt", "AAA", 3) == 0, "ts1");
  CHECK(write_at(dfd, "ts2.txt", "BBB", 3) == 0, "ts2");
  CHECK(symlinkat("ts1.txt", dfd, "tslink.txt") == 0, "tslink");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "tslink.txt", &hit) == 1, "store tslink");
  static_cache_release(hit.hold);
  static_cache_set_trust_watch(c, 1);
  CHECK(unlinkat(dfd, "tslink.txt", 0) == 0, "unlink tslink");
  CHECK(symlinkat("ts2.txt", dfd, "tslink.txt") == 0, "retarget tslink");
  CHECK(static_cache_find(c, "tslink.txt", &hit) == 0, "symlink still stats");
  static_cache_close(c);
  unlinkat(dfd, "tslink.txt", 0);
  unlinkat(dfd, "ts1.txt", 0);
  unlinkat(dfd, "ts2.txt", 0);
}

/* Covered, trust on, watch fd never drained. Inside the interval the
   stale bytes stay. Once the interval has passed, find drops the
   entry and a new store serves the replaced file. */
static void test_trust_revalidate_bound(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  int i;
  int missed = 0;
  CHECK(write_at(dfd, "bnd.txt", "old", 3) == 0, "write bnd");
  CHECK(write_at(dfd, "bnd.txt.br", "B", 1) == 0, "write bnd br");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  static_cache_set_trust_watch(c, 1);
  static_cache_set_revalidate_ms(c, 60000);
  CHECK(store_pair(c, dfd, "bnd.txt", &hit) == 1, "store bnd");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "bnd.txt", "newer", 5) == 0, "rewrite bnd");
  CHECK(static_cache_find(c, "bnd.txt", &hit) == 1, "inside the interval");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "old", 3) == 0, "interval keeps covered bytes");
  static_cache_release(hit.hold);
  static_cache_set_revalidate_ms(c, 20);
  for (i = 0; i < 10 && !missed; i++) {
    struct timespec req;
    req.tv_sec = 0;
    req.tv_nsec = 30L * 1000L * 1000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
    if (static_cache_find(c, "bnd.txt", &hit) == 0) missed = 1;
    else {
      CHECK(hit.id.n == 3, "still old before the interval");
      static_cache_release(hit.hold);
    }
  }
  CHECK(missed, "replace visible once the interval passes, watch not drained");
  CHECK(store_pair(c, dfd, "bnd.txt", &hit) == 1, "store fresh");
  CHECK(hit.id.n == 5 && memcmp(hit.id.p, "newer", 5) == 0, "fresh bytes");
  static_cache_release(hit.hold);
  static_cache_close(c);
  unlinkat(dfd, "bnd.txt", 0);
  unlinkat(dfd, "bnd.txt.br", 0);
}

static void test_trust_hardlink(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(mkdirat(dfd, "away3", 0755) == 0 || errno == EEXIST, "mkdir away3");
  CHECK(write_at(dfd, "th.txt", "AAA", 3) == 0, "th");
  CHECK(linkat(dfd, "th.txt", dfd, "away3/th2.txt", 0) == 0, "second link");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  CHECK(store_pair(c, dfd, "th.txt", &hit) == 1, "store th");
  static_cache_release(hit.hold);
  static_cache_set_trust_watch(c, 1);
  CHECK(write_at(dfd, "away3/th2.txt", "BBBB", 4) == 0, "rewrite via link");
  CHECK(static_cache_find(c, "th.txt", &hit) == 0, "nlink above 1 still stats");
  static_cache_close(c);
  unlinkat(dfd, "th.txt", 0);
  unlinkat(dfd, "away3/th2.txt", 0);
  unlinkat(dfd, "away3", AT_REMOVEDIR);
}
#endif

static void test_revalidate_interval(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "rv.txt", "old", 3) == 0, "write rv");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  static_cache_test_disable_inotify(c);
  static_cache_set_revalidate_ms(c, 60000);
  CHECK(store_pair(c, dfd, "rv.txt", &hit) == 1, "store rv");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "rv.txt", "newer", 5) == 0, "rewrite rv");
  CHECK(static_cache_find(c, "rv.txt", &hit) == 1, "inside the interval");
  CHECK(hit.id.n == 3 && memcmp(hit.id.p, "old", 3) == 0, "interval keeps bytes");
  static_cache_release(hit.hold);
  static_cache_set_revalidate_ms(c, 0);
  CHECK(static_cache_find(c, "rv.txt", &hit) == 0, "interval 0 stats");
  static_cache_close(c);
  unlinkat(dfd, "rv.txt", 0);
}

static void test_no_watch_stats_immediately(int dfd) {
  StaticCache *c = NULL;
  StaticHit hit;
  CHECK(write_at(dfd, "nw.txt", "old", 3) == 0, "write nw");
  CHECK(static_cache_open(&c, dfd, 1024, 4096) == 0, "open");
  static_cache_test_disable_inotify(c);
  CHECK(store_pair(c, dfd, "nw.txt", &hit) == 1, "store nw");
  static_cache_release(hit.hold);
  CHECK(write_at(dfd, "nw.txt", "newer", 5) == 0, "rewrite nw");
  CHECK(static_cache_find(c, "nw.txt", &hit) == 0, "default interval stats");
  static_cache_close(c);
  unlinkat(dfd, "nw.txt", 0);
}

static void rm_tree(int dfd) {
  unlinkat(dfd, "a.txt", 0);
  unlinkat(dfd, "a.txt.br", 0);
  unlinkat(dfd, "big.txt", 0);
  unlinkat(dfd, "b1.txt", 0);
  unlinkat(dfd, "b2.txt", 0);
  unlinkat(dfd, "c1.txt", 0);
  unlinkat(dfd, "c2.txt", 0);
  unlinkat(dfd, "sub/n.txt", 0);
  unlinkat(dfd, "sub", AT_REMOVEDIR);
}

int main(void) {
  const char *base = getenv("TMPDIR");
  char tmpl[512];
  char *dir;
  if (!base || !base[0]) base = "/tmp";
  if (snprintf(tmpl, sizeof tmpl, "%s/muro-static-cache-XXXXXX", base) >= (int)sizeof tmpl) {
    fprintf(stderr, "TMPDIR too long\n");
    return 1;
  }
  dir = mkdtemp(tmpl);
  int dfd;
  if (!dir) {
    perror("mkdtemp");
    return 1;
  }
  dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) {
    perror("open");
    return 1;
  }
  test_hit_and_invalidate(dfd);
  test_oversize(dfd);
  test_budget(dfd);
  test_held_blocks_budget(dfd);
  test_nested(dfd);
  test_dir_replace(dfd);
  test_symlink_retarget(dfd);
  test_hardlink_replace(dfd);
  test_symlink_target_unwatched(dfd);
  test_hardlink_target_unwatched(dfd);
  test_find_enc_skips_sibling(dfd);
  test_forced_stat_check(dfd);
  test_nameless_attrib(dfd);
  test_revalidate_interval(dfd);
  test_no_watch_stats_immediately(dfd);
#if defined(__linux__)
  test_watch_cap(dfd);
  test_overflow_dir_replace(dfd);
  test_trust_plain(dfd);
  test_trust_revalidate_bound(dfd);
  test_trust_symlink(dfd);
  test_trust_hardlink(dfd);
#endif
  rm_tree(dfd);
  close(dfd);
  rmdir(dir);
  if (failures) {
    fprintf(stderr, "%d failed, %lu checks\n", failures, checks);
    return 1;
  }
  printf("ok %lu checks\n", checks);
  return 0;
}
