#ifndef GETSUM_H
#define GETSUM_H

#include <stddef.h>
#include <stdint.h>

/* benchmark.BenchmarkService/GetSum, the example service that used
   to live in priv/muro/grpc/grpc.muro. The gRPC book validates the
   unary frame. This file matches the path and codes SumRequest and
   SumReply. a and b are field 1 and field 2, both int32. The sum
   wraps in the low 32 bits. A negative int32 is the 10-byte
   sign-extended varint. At most 8 protobuf fields are accepted.
   Unknown fields of wire types 0, 1, 2, and 5 are skipped. A
   duplicate field keeps the last value. */

/* 1 when p is exactly /benchmark.BenchmarkService/GetSum. */
int getsum_path(const uint8_t *p, size_t n);

/* 0 on one SumRequest, -1 when the payload is not. a and b receive
   the low 32 bits. A missing field is 0. */
int getsum_decode(const uint8_t *p, size_t n, uint32_t *a, uint32_t *b);

/* Low 32 bits of a + b. */
uint32_t getsum_add32(uint32_t a, uint32_t b);

/* SumReply payload: field 1, wire type 0, then the int32 varint.
   Not the 5-byte gRPC frame. The length is 2 through 11. */
size_t getsum_payload_len(uint32_t sum);

/* Writes that payload. Returns the length, or 0 when dst is too
   small or NULL. */
size_t getsum_payload_put(uint32_t sum, uint8_t *dst, size_t cap);

#endif
