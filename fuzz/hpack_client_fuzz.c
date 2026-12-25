/* Clang libFuzzer harness for client-side HPACK decoding.

   The input is one header block. Decoding calls hpack.muro,
   h2.muro header caps, and h2sem.muro in the response role.
   Huffman goes through hpack_huffOctet. hpack_huffDecode is not
   called: it allocates.

   On every input, under ASan and UBSan:
     1. Book heap allocations stay at zero (muro_http_allocs).
     2. A failed decode leaves no field allocated.
     3. Host copies are freed before return. */

#include "client_hpack.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  MuroHpackTable table;
  MuroHpackField fields[64];
  int nout = 0, status = 0, rc;
  unsigned long before;
  if (size > 65536) size = 65536;
  before = muro_http_allocs();
  muro_hpack_table_init(&table, 4096);
  rc = muro_hpack_decode_response(&table, data, size, 1, fields, 64, &nout, &status);
  if (muro_http_allocs() != before) abort();
  if (rc != 0 && nout != 0) abort();
  if (nout < 0 || nout > 64) abort();
  muro_hpack_fields_free(fields, nout);
  muro_hpack_table_free(&table);
  if (muro_http_allocs() != before) abort();
  return 0;
}
