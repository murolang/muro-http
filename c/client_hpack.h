#ifndef MURO_HTTP_CLIENT_HPACK_H
#define MURO_HTTP_CLIENT_HPACK_H

/* Client HPACK. Decoding calls hpack.muro, h2.muro header caps, and
   h2sem.muro in the response role. Huffman uses hpack_huffOctet into a
   caller buffer. hpack_huffDecode is not used: it allocates. */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MuroHpackEnt {
  uint8_t *name;
  uint8_t *value;
  size_t nl, vl, size;
} MuroHpackEnt;

typedef struct MuroHpackTable {
  MuroHpackEnt ent[128];
  uint64_t cap;
  uint64_t slots;
  uint64_t top;
  uint64_t count;
  uint64_t used;
  uint64_t limit;
} MuroHpackTable;

typedef struct MuroHpackField {
  uint8_t *name;
  uint8_t *value;
  size_t nl, vl;
} MuroHpackField;

void muro_hpack_table_init(MuroHpackTable *t, uint64_t cap);
void muro_hpack_table_free(MuroHpackTable *t);

/* 0 decoded, -1 a book fault, -2 the host could not allocate a copy.
   On failure *nout is 0 and no field is left allocated. The table may
   still have moved; the caller frees it. status_out is 0 when :status
   was absent. */
int muro_hpack_decode_response(MuroHpackTable *t, const uint8_t *blk, size_t n,
                               int end_stream, MuroHpackField *out, int cap, int *nout,
                               int *status_out);

void muro_hpack_fields_free(MuroHpackField *f, int n);

/* Request block. Static-table indexes when the value matches, otherwise
   a literal without indexing. 0 encoded, -1 the buffer is too small or
   a name is not encodable. */
int muro_hpack_encode_request(uint8_t *dst, size_t cap, size_t *used, const char *method,
                              const char *scheme, const char *authority, const char *path,
                              const char *const *names, const char *const *values, int nheaders);

#ifdef __cplusplus
}
#endif

#endif
