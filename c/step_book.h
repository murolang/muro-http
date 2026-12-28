#ifndef MURO_HTTP_STEP_BOOK_H
#define MURO_HTTP_STEP_BOOK_H

/* Buffer and handler adapter over the generated step slice. This is
   the default HTTP/1.1 step: every server target links it. It is
   compiled with -DMURO_STEP_BOOK, which exports muro_http_step and
   the rest of the step API. Without the macro it exports only
   muro_book_step, for c/test_step_slice, which links it next to the
   handwritten reference step in c/step.c (the muro-hello-ref
   targets) and compares the two.

   cover 1 fails closed: close_conn, image closed, note
   MURO_BOOK_NOTE_COVER, no read or write interest, and no span.
   A later fact on that step stays shut. Note
   MURO_BOOK_NOTE_STUCK is an invariant failure, not a cover.
   The host logger prints both notes.
   There is no fallback into c/step.c.

   Accept begins the same Proto session c/step.c begins. Each later
   fact is proto_admit with the image phase, the classifier tag, and
   the reply bit the host passes. A refusal is note
   MURO_STEP_NOTE_ADMIT. cover 1 does not admit. */

#include "step.h"

enum { MURO_BOOK_NOTE_COVER = MURO_STEP_NOTE_COVER, MURO_BOOK_NOTE_STUCK = MURO_STEP_NOTE_STUCK };

typedef struct BookStep {
  int *read_more;
  int *write_more;
  uint8_t *in;
  size_t in_len;
  size_t in_cap;
  uint8_t *out;
  size_t out_cap;
  size_t out_len;
  size_t out_off;
  int rendered;
  int owe;
  int shut;
  int blind;
  int image;
  int is_head;
  int ver11;
  int resp_mode;
  int pull_until_end;
  MuroHttpPull pull;
  void *pull_user;
  MuroHttpPullEnd pull_end;
  uint64_t pull_left;
  Proto *proto;
  /* Image phase, half, and keep for proto_admit. The differential
     image is `image`. half and keep are the conn fields the host
     passes as close_after. */
  int img_phase;
  int img_half;
  int img_keep;
  int saw_status;
  int reply_on;
  int reply_bit;
  int reply_bad;
  int last_cover;
  /* 1 when prepare_in already reset and captured this buffer.
     consume clears it so a pipelined tail is captured again. */
  int captured;
  uint64_t bphase;
  uint64_t bcode;
  uint64_t bleft;
  uint64_t bkeep;
  uint64_t bhend;
  uint64_t bte;
  uint64_t bsawcl;
  uint64_t bcl;
  struct HostIn *hin;
  MuroHttpHandler handler;
  void *handler_user;
  uint64_t max_body;
  int idle_ms;
  uint8_t *spare;
  size_t spare_len;
  /* 100 Continue, the same bytes c/step.c keeps in HttpStep.cont.
     The book decides when the interim is owed. This buffer only
     renders that literal. */
  int sent_100;
  uint8_t cont[160];
  size_t cont_len;
  size_t cont_off;
} BookStep;

void muro_book_bind(BookStep *st, uint8_t *in, size_t in_cap, uint8_t *out, size_t out_cap,
                    struct HostIn *hin, int *read_more, int *write_more, MuroHttpHandler handler,
                    void *user, uint64_t max_body, int idle_ms);
void muro_book_shutdown(BookStep *st);
int muro_book_step(BookStep *st, const StepIn *in, StepOut *out);
int muro_book_phase(const BookStep *st);
size_t muro_book_in_len(const BookStep *st);
void muro_book_set_in_len(BookStep *st, size_t len);

#endif
