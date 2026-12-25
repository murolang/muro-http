#include "client_hpack.h"

#include "h2.h"
#include "h2sem.h"
#include "hpack.h"

#include <stdlib.h>
#include <string.h>

static muro__slice slb(const uint8_t *p, size_t n) { return muro__slice_of(p, n); }

static int verdict_bad(h2_Verdict v) {
  h2_Class c = h2_classOf(v);
  return c != h2_muro__tag_Class_clsOk && c != h2_muro__tag_Class_clsIgnore;
}

static uint8_t *dup_bytes(const uint8_t *p, size_t n) {
  uint8_t *d = (uint8_t *)malloc(n ? n : 1);
  if (!d) return NULL;
  if (n) memcpy(d, p, n);
  return d;
}

static int name_is(const uint8_t *n, size_t nl, const char *s) {
  size_t i, m = strlen(s);
  if (nl != m) return 0;
  for (i = 0; i < nl; i++) {
    uint8_t c = n[i];
    if (c >= 'A' && c <= 'Z') c = (uint8_t)(c - 'A' + 'a');
    if (c != (uint8_t)s[i]) return 0;
  }
  return 1;
}

void muro_hpack_table_init(MuroHpackTable *t, uint64_t cap) {
  memset(t, 0, sizeof *t);
  t->limit = cap;
  t->cap = cap;
  t->slots = hpack_ringSlots(cap);
  if (t->slots > 128) t->slots = 128;
  t->top = t->slots ? t->slots - 1 : 0;
}

void muro_hpack_table_free(MuroHpackTable *t) {
  uint64_t i;
  if (!t) return;
  for (i = 0; i < 128; i++) {
    free(t->ent[i].name);
    free(t->ent[i].value);
  }
  memset(t, 0, sizeof *t);
}

void muro_hpack_fields_free(MuroHpackField *f, int n) {
  int i;
  if (!f) return;
  for (i = 0; i < n; i++) {
    free(f[i].name);
    free(f[i].value);
    f[i].name = NULL;
    f[i].value = NULL;
  }
}

/* Drop this field and every field already stored. nout stays 0. */
static int dec_fail(MuroHpackField *out, int nt, uint8_t *name, uint8_t *value, int rc) {
  free(name);
  free(value);
  muro_hpack_fields_free(out, nt);
  return rc;
}

static void dyn_evict(MuroHpackTable *d) {
  uint64_t o;
  if (!d->count || !d->slots) return;
  o = hpack_ringOldest(d->top, d->count, d->slots);
  d->used = hpack_evictOne(d->used, d->ent[o].size);
  free(d->ent[o].name);
  free(d->ent[o].value);
  memset(&d->ent[o], 0, sizeof d->ent[o]);
  d->count--;
}

static int dyn_add(MuroHpackTable *d, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl) {
  uint64_t e = hpack_entryOctets((uint64_t)nl, (uint64_t)vl);
  uint8_t *nn, *vv;
  MuroHpackEnt *x;
  if (!d->slots || !hpack_entryFits(e, d->cap)) {
    while (d->count > 0 && (hpack_mustEvict(d->used, e, d->cap) || !d->slots || d->count >= d->slots))
      dyn_evict(d);
    return 0;
  }
  nn = dup_bytes(n, nl);
  if (!nn) return -1;
  vv = dup_bytes(v, vl);
  if (!vv) {
    free(nn);
    return -1;
  }
  while (d->count > 0 && hpack_mustEvict(d->used, e, d->cap)) dyn_evict(d);
  while (d->count >= d->slots && d->count > 0) dyn_evict(d);
  if (!d->slots || d->count >= d->slots || !hpack_entryFits(e, d->cap)) {
    free(nn);
    free(vv);
    return 0;
  }
  d->top = hpack_ringNext(d->top, d->slots);
  x = &d->ent[d->top];
  free(x->name);
  free(x->value);
  x->name = nn;
  x->value = vv;
  x->nl = nl;
  x->vl = vl;
  x->size = e;
  d->count++;
  d->used += e;
  return 0;
}

static void dyn_set_cap(MuroHpackTable *d, uint64_t cap) {
  d->cap = cap;
  while (d->count > 0 && hpack_overCap(d->used, d->cap)) dyn_evict(d);
}

static int lookup_index(const MuroHpackTable *d, uint64_t idx, const uint8_t **np, size_t *nl,
                        const uint8_t **vp, size_t *vl) {
  if (hpack_staticValid(idx)) {
    muro__slice sn = hpack_staticName(idx);
    muro__slice sv = hpack_staticValue(idx);
    *np = sn.p;
    *nl = sn.n;
    *vp = sv.p;
    *vl = sv.n;
    return 0;
  }
  {
    uint64_t pos, slot;
    if (idx < 62 || !d->slots) return -1;
    pos = hpack_dynPos(idx);
    if (pos >= d->count) return -1;
    slot = hpack_ringSlot(d->top, pos, d->slots);
    *np = d->ent[slot].name;
    *nl = d->ent[slot].nl;
    *vp = d->ent[slot].value;
    *vl = d->ent[slot].vl;
    return 0;
  }
}

/* 0 decoded into *out / *out_n (malloc). -1 book fault, -2 alloc. */
static int dec_str(const uint8_t *b, uint64_t off, uint64_t len, uint64_t huff, uint8_t **out,
                   size_t *out_n) {
  if (off > (uint64_t)-1 - len) return -1;
  if (!huff) {
    if (off + len > (uint64_t)-1) return -1;
    *out = dup_bytes(b + off, (size_t)len);
    if (!*out) return -2;
    *out_n = (size_t)len;
    return 0;
  }
  if (len > h2_defaultMaxHeaderBlock() / 2) return -1;
  {
    size_t cap = (size_t)len * 2 + 1;
    uint8_t *p = (uint8_t *)malloc(cap);
    hpack_Hd st = hpack_hdStart();
    size_t t = 0;
    uint64_t i;
    if (!p) return -2;
    for (i = 0; i < len; i++) {
      uint64_t k;
      st = hpack_huffOctet(st, b[off + i]);
      k = hpack_hdCount(st);
      if (k >= 1) {
        if (t >= cap) {
          free(p);
          return -1;
        }
        p[t++] = (uint8_t)hpack_hdSym1(st);
      }
      if (k >= 2) {
        if (t >= cap) {
          free(p);
          return -1;
        }
        p[t++] = (uint8_t)hpack_hdSym2(st);
      }
    }
    if (hpack_huffEnd(st) != 0) {
      free(p);
      return -1;
    }
    *out = p;
    *out_n = t;
    return 0;
  }
}

static int status_of(const uint8_t *v, size_t n) {
  h2sem_Num num;
  if (!n || n > 16) return 0;
  num = h2sem_numOf(slb(v, n));
  if (!h2sem_numOk(num)) return 0;
  return (int)h2sem_numVal(num);
}

int muro_hpack_decode_response(MuroHpackTable *t, const uint8_t *blk, size_t n, int end_stream,
                               MuroHpackField *out, int cap, int *nout, int *status_out) {
  uint64_t off = 0;
  uint64_t nfields = 0;
  uint64_t uncomp = 0;
  uint64_t updates = 0;
  uint8_t seen = 0;
  int nt = 0;
  int status = 0;
  h2sem_Hs hs = h2sem_hsInit();
  muro__slice sl;
  if (nout) *nout = 0;
  if (status_out) *status_out = 0;
  if (!t || (!blk && n) || cap < 0) return -1;
  if (verdict_bad(h2_checkHeaderBlockDefault(0, (uint64_t)n))) return -1;
  sl = slb(blk ? blk : (const uint8_t *)"", n);
  while (off < n) {
    hpack_Fld f = hpack_parseField(sl, off, t->count, t->limit, seen);
    uint64_t st = hpack_fldSt(f);
    uint64_t rep, idx, next;
    const uint8_t *np = NULL;
    const uint8_t *vp = NULL;
    size_t nl = 0, vl = 0;
    uint8_t *name = NULL;
    uint8_t *value = NULL;
    int nrc, vrc;
    if (st) return dec_fail(out, nt, NULL, NULL, -1);
    rep = hpack_fldRep(f);
    idx = hpack_fldIdx(f);
    if (rep == 2) {
      updates += 1;
      if (verdict_bad(h2_checkTableUpdatesDefault(updates))) return dec_fail(out, nt, NULL, NULL, -1);
      dyn_set_cap(t, idx);
    } else {
      nfields += 1;
      if (verdict_bad(h2_checkHeaderFieldsDefault(nfields))) return dec_fail(out, nt, NULL, NULL, -1);
      if (rep == 0) {
        if (lookup_index(t, idx, &np, &nl, &vp, &vl) < 0) return dec_fail(out, nt, NULL, NULL, -1);
        if (verdict_bad(h2_checkHeaderListDefault(uncomp, (uint64_t)nl, (uint64_t)vl)))
          return dec_fail(out, nt, NULL, NULL, -1);
        uncomp = h2_hdrListNext(uncomp, (uint64_t)nl, (uint64_t)vl);
        name = dup_bytes(np, nl);
        value = dup_bytes(vp, vl);
        if (!name || !value) {
          free(name);
          free(value);
          muro_hpack_fields_free(out, nt);
          return -2;
        }
      } else {
        if (idx != 0) {
          if (lookup_index(t, idx, &np, &nl, &vp, &vl) < 0) return dec_fail(out, nt, NULL, NULL, -1);
          name = dup_bytes(np, nl);
          if (!name) {
            muro_hpack_fields_free(out, nt);
            return -2;
          }
        } else {
          nrc = dec_str(blk, hpack_fldNameOff(f), hpack_fldNameLen(f), hpack_fldNameHuff(f), &name,
                        &nl);
          if (nrc < 0) {
            muro_hpack_fields_free(out, nt);
            return nrc;
          }
        }
        vrc = dec_str(blk, hpack_fldValueOff(f), hpack_fldValueLen(f), hpack_fldValueHuff(f), &value,
                      &vl);
        if (vrc < 0) {
          free(name);
          muro_hpack_fields_free(out, nt);
          return vrc;
        }
        if (verdict_bad(h2_checkHeaderListDefault(uncomp, (uint64_t)nl, (uint64_t)vl))) {
          free(name);
          free(value);
          muro_hpack_fields_free(out, nt);
          return -1;
        }
        uncomp = h2_hdrListNext(uncomp, (uint64_t)nl, (uint64_t)vl);
        if (rep == 1) {
          if (dyn_add(t, name, nl, value, vl) < 0) {
            free(name);
            free(value);
            muro_hpack_fields_free(out, nt);
            return -2;
          }
        }
      }
      if (nt >= cap) {
        free(name);
        free(value);
        muro_hpack_fields_free(out, nt);
        return -1;
      }
      out[nt].name = name;
      out[nt].value = value;
      out[nt].nl = nl;
      out[nt].vl = vl;
      nt++;
      hs = h2sem_fieldStep(h2sem_muro__tag_Mode_mResponse, hs, slb(name, nl), slb(value, vl));
      if (name_is(name, nl, ":status")) status = status_of(value, vl);
    }
    seen = hpack_seenAfter(seen, f);
    next = hpack_fldNext(f);
    if (next <= off || next > n) {
      muro_hpack_fields_free(out, nt);
      return -1;
    }
    off = next;
  }
  hs = h2sem_blockEndWith(h2sem_muro__tag_Mode_mResponse, hs, end_stream ? 1 : 0);
  if (h2sem_hsFault(hs)) {
    muro_hpack_fields_free(out, nt);
    return -1;
  }
  if (nout) *nout = nt;
  if (status_out) *status_out = status;
  return 0;
}

static int enc_int(uint8_t *dst, size_t cap, size_t *u, uint64_t v, uint64_t nbits, uint64_t tag) {
  uint64_t len = hpack_intLen(v, nbits);
  uint64_t i;
  if (!len || len > 8 || *u + (size_t)len > cap) return -1;
  for (i = 0; i < len; i++) dst[*u + (size_t)i] = (uint8_t)hpack_intOctet(v, nbits, tag, i);
  *u += (size_t)len;
  return 0;
}

static int enc_raw(uint8_t *dst, size_t cap, size_t *u, const uint8_t *s, size_t n) {
  if (enc_int(dst, cap, u, (uint64_t)n, 7, 0) < 0) return -1;
  if (*u + n > cap) return -1;
  if (n) memcpy(dst + *u, s, n);
  *u += n;
  return 0;
}

static int enc_rep(uint8_t *dst, size_t cap, size_t *u, uint64_t rep, uint64_t idx) {
  hpack_Rep r = hpack_repOfCode(rep);
  return enc_int(dst, cap, u, idx, hpack_repPrefix(r), hpack_repTag(r));
}

static int enc_field(uint8_t *dst, size_t cap, size_t *u, const uint8_t *n, size_t nl,
                     const uint8_t *v, size_t vl) {
  uint64_t full = hpack_staticFull(slb(n, nl), slb(v, vl));
  uint64_t name_ix;
  if (full) return enc_rep(dst, cap, u, 0, full);
  name_ix = hpack_staticNameIx(slb(n, nl));
  if (enc_rep(dst, cap, u, 4, name_ix) < 0) return -1;
  if (!name_ix && enc_raw(dst, cap, u, n, nl) < 0) return -1;
  return enc_raw(dst, cap, u, v, vl);
}

static int lower_copy(const char *s, uint8_t *dst, size_t cap, size_t *n) {
  size_t i, m = strlen(s);
  if (m > cap) return -1;
  for (i = 0; i < m; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
    dst[i] = c;
  }
  *n = m;
  return 0;
}

int muro_hpack_encode_request(uint8_t *dst, size_t cap, size_t *used, const char *method,
                              const char *scheme, const char *authority, const char *path,
                              const char *const *names, const char *const *values, int nheaders) {
  uint8_t nb[256];
  size_t nl = 0;
  int i;
  size_t u = 0;
  if (!dst || !used || !method || !scheme || !authority || !path) return -1;
  /* Methods are case-sensitive. GET stays GET so the static table hits. */
  nl = strlen(method);
  if (nl > sizeof nb) return -1;
  memcpy(nb, method, nl);
  if (enc_field(dst, cap, &u, (const uint8_t *)":method", 7, nb, nl) < 0) return -1;
  if (lower_copy(scheme, nb, sizeof nb, &nl) < 0) return -1;
  if (enc_field(dst, cap, &u, (const uint8_t *)":scheme", 7, nb, nl) < 0) return -1;
  if (enc_field(dst, cap, &u, (const uint8_t *)":authority", 10, (const uint8_t *)authority,
                strlen(authority)) < 0)
    return -1;
  if (enc_field(dst, cap, &u, (const uint8_t *)":path", 5, (const uint8_t *)path, strlen(path)) < 0)
    return -1;
  for (i = 0; i < nheaders; i++) {
    if (!names || !names[i] || !values || !values[i]) return -1;
    if (lower_copy(names[i], nb, sizeof nb, &nl) < 0) return -1;
    if (enc_field(dst, cap, &u, nb, nl, (const uint8_t *)values[i], strlen(values[i])) < 0) return -1;
  }
  *used = u;
  return 0;
}
