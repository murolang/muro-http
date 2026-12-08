#ifndef STATIC_CACHE_H
#define STATIC_CACHE_H

/* Process-local cache of small static files and their .br and .gz
   siblings. Each worker is a process, so the cache is not shared.
   A hit holds bytes until static_cache_release. The bytes are the
   cache's; the caller does not free them. A lookup revalidates the
   resolved file identity (device, inode, mtime, size) so a symlink
   retarget or a hard-link replace is a miss.
   static_cache_set_trust_watch skips that fstatat for an entry whose
   directory watch is armed and whose identity and present siblings
   are regular files with one link and are not symlinks, until
   static_cache_set_revalidate_ms says the check is due again.
   Interval 0, the default, skips the check for as long as the watch
   fd stays open. A positive interval revalidates a trusted entry at
   most once per interval. That check compares device, inode, mtime
   and size, so a change to one of them is seen within the interval
   even when the filesystem delivers no inotify event. A rewrite that
   keeps all four is not caught by it. Trust off, no inotify fd, a symlink,
   and a link count above 1 still revalidate on every lookup.
   Overflow drops every entry, so the next store decides coverage
   again. When no inotify fd can be opened, every lookup stats,
   whatever the interval. Linux also drops an
   entry when a directory watch sees the file, a sibling, or the
   directory itself change, and frees a watch that the kernel has
   dropped so a later store can add it again. A file larger than
   max_file is not stored. The total of stored bytes stays within
   max_bytes, and a referenced entry is not evicted. */

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <time.h>

typedef struct StaticCache StaticCache;

typedef struct StaticBlob {
  int present;
  const uint8_t *p;
  size_t n;
  uint64_t dev;
  uint64_t ino;
  uint64_t size;
  uint64_t mtime_ns;
  time_t mtime_sec;
} StaticBlob;

typedef struct StaticHit {
  StaticBlob id;
  StaticBlob br;
  StaticBlob gz;
  void *hold;
} StaticHit;

/* dirfd is borrowed for the life of the cache. 0 on success. */
int static_cache_open(StaticCache **out, int dirfd, size_t max_file, size_t max_bytes);
void static_cache_close(StaticCache *c);

/* Apply directory watches. A no-op where watches are unavailable. */
void static_cache_poll(StaticCache *c);

/* inotify fd, or -1 where watches are unavailable. The caller drains
   it by calling static_cache_poll. The cache does not close it
   except in static_cache_close. */
int static_cache_inotify_fd(const StaticCache *c);

/* When on, find skips fstatat for a covered entry until the
   revalidation interval elapses. Covered is fixed at store time.
   Default is off, so a caller that never drains the watch still
   revalidates. Interval 0 skips the stat while the watch fd is open. */
void static_cache_set_trust_watch(StaticCache *c, int on);

/* When ms is positive, find stats an entry at most once per ms.
   A covered entry with trust on is re-checked on that timer while
   the watch fd is open (device, inode, mtime and size only). 0, the default, skips that stat and
   trusts the watch alone. When this cache has no inotify fd, every
   lookup stats, whatever ms is. */
void static_cache_set_revalidate_ms(StaticCache *c, int ms);

/* 1 and a held hit, or 0. The caller releases a held hit.
   find checks the identity and both compressed siblings.
   find_enc skips a sibling fstatat the caller did not ask for. */
int static_cache_find(StaticCache *c, const char *rel, StaticHit *hit);
int static_cache_find_enc(StaticCache *c, const char *rel, int want_br, int want_gz,
                          StaticHit *hit);

/* Read the open files. Does not close them. 1 stored and *hit is
   held. 0 not stored (too large, or the byte budget is held by
   live responses). -1 a read failed. On 0 and -1, *hit is cleared. */
int static_cache_store(StaticCache *c, const char *rel, int fd, const struct stat *id,
                       int fd_br, const struct stat *br, int fd_gz, const struct stat *gz,
                       StaticHit *hit);

void static_cache_release(void *hold);


/* Default is on: find() revalidates the resolved identity (device,
   inode, mtime, size) with fstatat, following the same in-tree
   symlinks the server would open. 0 skips that check. */
void static_cache_set_stat_check(StaticCache *c, int on);
int static_cache_stat_check(const StaticCache *c);

/* Stores skipped because the directory-watch cap was reached. Zero
   when the cache has no inotify fd. */
unsigned static_cache_watch_skipped(const StaticCache *c);

/* Test hook: behave as if the inotify queue overflowed. */
void static_cache_test_overflow(StaticCache *c);

/* Test hook: a nameless IN_ATTRIB|IN_ISDIR on the root watch. */
void static_cache_test_nameless_attrib(StaticCache *c);

/* Test hook: close the inotify fd so later lookups take the
   revalidation interval. */
void static_cache_test_disable_inotify(StaticCache *c);

#endif
