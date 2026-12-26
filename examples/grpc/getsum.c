/* Path match and SumRequest / SumReply codec for the unary example.
   priv/muro/grpc/grpc.muro does not know this service. */

#include "getsum.h"

#include <string.h>

static const uint8_t PATH[] = "/benchmark.BenchmarkService/GetSum";

int getsum_path(const uint8_t *p, size_t n) {
  return p && n == sizeof PATH - 1 && memcmp(p, PATH, n) == 0;
}

uint32_t getsum_add32(uint32_t a, uint32_t b) { return a + b; }

static int is_neg32(uint32_t v) { return v >= 2147483648u; }

static size_t pos_len(uint32_t v) {
  if (v < 128u) return 1;
  if (v < 16384u) return 2;
  if (v < 2097152u) return 3;
  if (v < 268435456u) return 4;
  return 5;
}

static size_t var_len(uint32_t v) { return is_neg32(v) ? 10 : pos_len(v); }

static uint8_t pos_byte(uint32_t v, size_t i) {
  size_t n = pos_len(v);
  uint32_t pow;
  uint32_t group;
  if (i >= n) return 0;
  pow = 1u << (7u * (unsigned)i);
  group = (v / pow) & 127u;
  if (i + 1 < n) group |= 128u;
  return (uint8_t)group;
}

static uint8_t neg_byte(uint32_t v, size_t i) {
  if (i == 0) return (uint8_t)((v & 127u) | 128u);
  if (i == 1) return (uint8_t)(((v / 128u) & 127u) | 128u);
  if (i == 2) return (uint8_t)(((v / 16384u) & 127u) | 128u);
  if (i == 3) return (uint8_t)(((v / 2097152u) & 127u) | 128u);
  if (i == 4) return (uint8_t)(((v / 268435456u) & 7u) | 248u);
  if (i < 9) return 255;
  if (i == 9) return 1;
  return 0;
}

static uint8_t var_byte(uint32_t v, size_t i) {
  if (i >= var_len(v)) return 0;
  if (is_neg32(v)) return neg_byte(v, i);
  return pos_byte(v, i);
}

size_t getsum_payload_len(uint32_t sum) { return 1 + var_len(sum); }

size_t getsum_payload_put(uint32_t sum, uint8_t *dst, size_t cap) {
  size_t n = getsum_payload_len(sum);
  size_t i;
  if (!dst || cap < n) return 0;
  dst[0] = 0x08;
  for (i = 1; i < n; i++) dst[i] = var_byte(sum, i - 1);
  return n;
}

/* Varint of at most 10 bytes. st 0 reading, 1 done, 2 fail.
   The 10th byte may only be 0 or 1. */
typedef struct Vr {
  int st;
  size_t i;
  uint64_t n;
} Vr;

static Vr var_at(const uint8_t *s, size_t len, size_t i) {
  static const uint64_t mul[10] = {1ull,
                                    128ull,
                                    16384ull,
                                    2097152ull,
                                    268435456ull,
                                    34359738368ull,
                                    4398046511104ull,
                                    562949953421312ull,
                                    72057594037927936ull,
                                    9223372036854775808ull};
  Vr v;
  int k;
  v.st = 0;
  v.i = i;
  v.n = 0;
  for (k = 0; k < 10; k++) {
    uint64_t b;
    int last = k == 9;
    if (v.st != 0) break;
    if (v.i >= len) {
      v.st = 2;
      break;
    }
    b = s[v.i];
    if (last) {
      if (b < 2) {
        v.st = 1;
        v.n += b * mul[k];
        v.i++;
      } else {
        v.st = 2;
      }
    } else if (b < 128) {
      v.st = 1;
      v.n += b * mul[k];
      v.i++;
    } else {
      v.n += (b & 127ull) * mul[k];
      v.i++;
    }
  }
  return v;
}

static int skip_by(size_t len, size_t i, uint64_t n, size_t *j) {
  if (i > len) return -1;
  if (n > (uint64_t)(len - i)) return -1;
  *j = i + (size_t)n;
  return 0;
}

int getsum_decode(const uint8_t *p, size_t n, uint32_t *a, uint32_t *b) {
  size_t i = 0;
  uint32_t aa = 0;
  uint32_t bb = 0;
  int f;
  if (!a || !b) return -1;
  if (n && !p) return -1;
  for (f = 0; f < 8; f++) {
    Vr tag;
    Vr val;
    uint64_t field;
    uint64_t wire;
    if (i >= n) {
      *a = aa;
      *b = bb;
      return 0;
    }
    tag = var_at(p, n, i);
    if (tag.st != 1) return -1;
    field = tag.n / 8ull;
    wire = tag.n & 7ull;
    if (field == 0) return -1;
    i = tag.i;
    if (field == 1 || field == 2) {
      if (wire != 0) return -1;
      val = var_at(p, n, i);
      if (val.st != 1) return -1;
      if (field == 1)
        aa = (uint32_t)val.n;
      else
        bb = (uint32_t)val.n;
      i = val.i;
    } else if (wire == 0) {
      val = var_at(p, n, i);
      if (val.st != 1) return -1;
      i = val.i;
    } else if (wire == 1) {
      if (skip_by(n, i, 8, &i) < 0) return -1;
    } else if (wire == 2) {
      val = var_at(p, n, i);
      if (val.st != 1) return -1;
      if (skip_by(n, val.i, val.n, &i) < 0) return -1;
    } else if (wire == 5) {
      if (skip_by(n, i, 4, &i) < 0) return -1;
    } else {
      return -1;
    }
  }
  if (i < n) return -1;
  *a = aa;
  *b = bb;
  return 0;
}
