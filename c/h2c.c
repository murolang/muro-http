/* Cleartext opening. h2_checkPreface classifies the bytes.
   h2_clearOpen chooses the listener's next step from that class,
   whether the peer closed, whether the idle timer fired, and
   whether this listener is HTTP/2 prior knowledge only. */

#include "h2c.h"
#include "h2.h"

int h2c_decide(const uint8_t *p, size_t n, int peer_end, int idle, int h2_only) {
  h2_Preface pre = h2_checkPreface(muro__slice_of(p, n));
  h2_ListenPol pol = h2_only ? h2_muro__tag_ListenPol_polH2Only : h2_muro__tag_ListenPol_polShared;
  h2_OpenAct act = h2_clearOpen(pre, peer_end ? 1u : 0u, idle ? 1u : 0u, pol);
  if (act == h2_muro__tag_OpenAct_openWait) return H2C_NEED;
  if (act == h2_muro__tag_OpenAct_openHttp2) return H2C_HTTP2;
  if (act == h2_muro__tag_OpenAct_openH2Err) return H2C_ERR;
  return H2C_HTTP1;
}
