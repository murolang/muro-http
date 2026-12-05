#ifndef STATIC_CACHE_H
#define STATIC_CACHE_H

/* Process-local cache of small static files and their .br and .gz
   siblings. Each worker is a process, so the cache is not shared.
   A hit holds bytes until static_cache_release. The bytes are the
   cache's; the caller does not free them. Linux drops an entry when
   the directory watch sees the file or a sibling change. Other
   platforms compare mtime, size, and inode on lookup. A file larger
   than max_file is not stored. The total of stored bytes stays within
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

/* 1 and a held hit, or 0. The caller releases a held hit. */
int static_cache_find(StaticCache *c, const char *rel, StaticHit *hit);

/* Read the open files. Does not close them. 1 stored and *hit is
   held. 0 not stored (too large, or the byte budget is held by
   live responses). -1 a read failed. On 0 and -1, *hit is cleared. */
int static_cache_store(StaticCache *c, const char *rel, int fd, const struct stat *id,
                       int fd_br, const struct stat *br, int fd_gz, const struct stat *gz,
                       StaticHit *hit);

void static_cache_release(void *hold);

#endif
