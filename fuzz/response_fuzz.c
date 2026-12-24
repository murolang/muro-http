/* Clang libFuzzer harness for priv/muro/http/response.muro
   (c/generated/response.{c,h}).

   Layout of one fuzz input:
     byte 0: bits 0..1 ReqKind (0 Normal, 1 HEAD, 2 CONNECT)
             bits 2..3 limit preset (tiny / small / medium / default)
             bits 4..5 chunk split size preset (1 / 3 / 17 / whole)
             bit 6:    direct chunk-only fuzz mode (skip head parse)
     bytes 1..N: wire bytes.

   Invariants checked on every input (under ASan + UBSan):
     1. Zero heap allocations (muro_http_allocs() == 0).
     2. parseHead prefix stability: rsOk at hend => re-parsing buf[0..hend]
        yields identical HeadRes; rsOk => 100 <= code <= 999, hend <= min(len, maxHeader),
        nfields <= maxFields, headerCount == nfields.
     3. Every slice returned by reasonView, headerName, headerValue, findHeader,
        and fixedBodyView lies within [buf, buf+len] (or empty).
     4. chunkNext incremental loop always terminates, satisfies
        (ckNeedMore => consumed == sliceLen), (ckData => dataLen > 0 &&
        dataOff + dataLen <= consumed <= sliceLen), and agrees with
        chunkScan on status, total decoded bytes, and consumed wire length. */

#include "response.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void die(void) { abort(); }

static int slice_in(muro__slice s, const uint8_t *base, size_t cap) {
  if (s.n == 0) return 1;
  if (!s.p || s.p < base) return 0;
  size_t off = (size_t)(s.p - base);
  return off <= cap && s.n <= cap - off;
}

static void fuzz_chunk(uint64_t ml, uint64_t mt, uint64_t mf, size_t step_sz,
                       const uint8_t *buf, size_t len) {
  resp_ChunkScanRes sr = resp_chunkScan(ml, mt, mf, muro__slice_of(buf, len));
  resp_ChunkStatus sst = resp_scanStatus(sr);
  uint64_t sused = resp_scanConsumed(sr);
  uint64_t stotal = resp_scanTotal(sr);
  if (sused > len) die();

  resp_Ck st = resp_chunkStart();
  size_t pos = 0;
  uint64_t got_total = 0;
  resp_ChunkStatus fst = resp_muro__tag_ChunkStatus_ckNeedMore;
  size_t guard = 0;

  while (pos < len) {
    size_t piece = step_sz == 0 ? (len - pos) : step_sz;
    if (piece > len - pos) piece = len - pos;
    size_t off = 0;
    while (off < piece) {
      if (++guard > len + 64) die();
      muro__slice cur = muro__slice_of(buf + pos + off, piece - off);
      resp_ChunkStep cs = resp_chunkNext(ml, mt, mf, st, cur);
      resp_ChunkStatus cst = resp_stepStatus(cs);
      uint64_t used = resp_stepConsumed(cs);
      uint64_t doff = resp_stepDataOff(cs);
      uint64_t dlen = resp_stepDataLen(cs);
      st = resp_stepNext(cs);
      if (used > piece - off) die();
      if (cst == resp_muro__tag_ChunkStatus_ckNeedMore) {
        if (used != piece - off) die();
        off += (size_t)used;
        fst = cst;
        break;
      } else if (cst == resp_muro__tag_ChunkStatus_ckData) {
        if (dlen == 0 || doff > used || dlen > used - doff) die();
        got_total += dlen;
        off += (size_t)used;
        fst = resp_muro__tag_ChunkStatus_ckNeedMore;
      } else {
        off += (size_t)used;
        pos += off;
        fst = cst;
        goto done;
      }
    }
    pos += off;
  }
done:
  if (fst != sst) die();
  if (resp_ckTotal(st) != stotal || got_total != stotal) die();
  if (sst == resp_muro__tag_ChunkStatus_ckDone && pos != sused) die();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  uint8_t cfg = data[0];
  const uint8_t *buf = data + 1;
  size_t len = size - 1;

  static const resp_ReqKind rks[4] = {
    resp_muro__tag_ReqKind_rkNormal,
    resp_muro__tag_ReqKind_rkHead,
    resp_muro__tag_ReqKind_rkConnect,
    resp_muro__tag_ReqKind_rkNormal
  };
  static const uint64_t mlines[4] = {16, 64, 256, 8192};
  static const uint64_t mhdrs[4] = {32, 128, 512, 16384};
  static const uint64_t mflds[4] = {2, 8, 32, 128};
  static const size_t splits[4] = {1, 3, 17, 0};

  resp_ReqKind rk = rks[cfg & 3];
  unsigned lp = (cfg >> 2) & 3;
  uint64_t ml = mlines[lp];
  uint64_t mh = mhdrs[lp];
  uint64_t mf = mflds[lp];
  size_t split = splits[(cfg >> 4) & 3];

  muro_http_reset();

  if (cfg & 64) {
    fuzz_chunk(ml, mh, mf, split, buf, len);
    if (muro_http_allocs() != 0) die();
    return 0;
  }

  muro__slice s = muro__slice_of(buf, len);
  resp_HeadRes hr = resp_parseHead(rk, ml, mh, mf, s);
  resp_RespStatus st = resp_headStatus(hr);

  if (st == resp_muro__tag_RespStatus_rsOk) {
    uint64_t hend = resp_headEnd(hr);
    uint64_t code = resp_headCode(hr);
    uint64_t nf = resp_headFieldCount(hr);
    if (code < 100 || code > 999) die();
    if (hend == 0 || hend > len || hend > mh) die();
    if (nf > mf) die();
    if (resp_headErr(hr) != resp_muro__tag_RespErr_reNone) die();

    /* Prefix stability: parsing exact header prefix gives identical result. */
    resp_HeadRes hr2 = resp_parseHead(rk, ml, mh, mf, muro__slice_of(buf, (size_t)hend));
    if (resp_headStatus(hr2) != st || resp_headCode(hr2) != code ||
        resp_headEnd(hr2) != hend || resp_headBodyMode(hr2) != resp_headBodyMode(hr) ||
        resp_headKeep(hr2) != resp_headKeep(hr) ||
        resp_headContentLength(hr2) != resp_headContentLength(hr) ||
        resp_headFieldCount(hr2) != nf)
      die();

    /* Header accessors & views stay in bounds. */
    if (!slice_in(resp_reasonView(s), buf, (size_t)hend)) die();
    if (resp_headerCount(s) != nf) die();
    for (uint64_t i = 0; i < nf; i++) {
      muro__slice nm = resp_headerName(s, i);
      muro__slice vl = resp_headerValue(s, i);
      if (nm.n == 0 || !slice_in(nm, buf, (size_t)hend) || !slice_in(vl, buf, (size_t)hend))
        die();
      if (!resp_hasHeader(s, nm)) die();
      muro__slice fv = resp_findHeader(s, nm);
      if (!slice_in(fv, buf, (size_t)hend)) die();
    }

    /* Fixed framing bounds. */
    uint64_t fend = resp_fixedFramedEnd(hr, s);
    if (fend > len) die();
    if (!slice_in(resp_fixedBodyView(hr, s), buf, len)) die();

    /* If chunked, exercise chunked decoder on body tail. */
    if (resp_headBodyMode(hr) == resp_muro__tag_BodyMode_bmChunked) {
      fuzz_chunk(ml, mh, mf, split, buf + hend, len - (size_t)hend);
    }
  } else if (st == resp_muro__tag_RespStatus_rsErr) {
    if (resp_headErr(hr) == resp_muro__tag_RespErr_reNone) die();
  }

  if (muro_http_allocs() != 0) die();
  return 0;
}
