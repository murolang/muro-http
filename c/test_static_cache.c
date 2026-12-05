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
  char tmpl[] = "/tmp/muro-static-cache-XXXXXX";
  char *dir = mkdtemp(tmpl);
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
