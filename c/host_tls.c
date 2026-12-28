/* OpenSSL transport for the host. One SSL_CTX per process, one SSL
   per accepted socket. Every call is non-blocking: SSL_ERROR_WANT_READ
   and SSL_ERROR_WANT_WRITE come back to the host as EAGAIN, and the
   host waits in its own epoll, kqueue, or poll. SSL_accept finishes
   the handshake before any application read, so ALPN is known before
   the first HTTP byte. A client that stalls in the handshake holds
   only its own slot and expires on the idle deadline. No cryptography
   lives here; libssl does all of it. */

#include "host_tls.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#if OPENSSL_VERSION_NUMBER < 0x10101000L
#error "c/host_tls.c needs OpenSSL 1.1.1 or newer"
#endif

typedef struct TlsConn {
  SSL *ssl;
  int fatal; /* SSL_ERROR_SSL or SSL_ERROR_SYSCALL: no close_notify */
  int read_wants_write; /* the last read returned WANT_WRITE */
  int write_wants_read; /* the last write returned WANT_READ */
  int starved; /* the last read returned WANT_READ: no whole record buffered */
} TlsConn;

static SSL_CTX *tls_ctx;
static char tls_name[32];

/* ALPN ids in wire form, in server preference order. "h2" is first
   for the HTTP/2-capable host. A client that offers only "http/1.1"
   stays on HTTP/1.1. A client that offers no ALPN never reaches the
   select callback. */
static const unsigned char alpn_h2_and_http11[] = {
    2, 'h', '2',
    8, 'h', 't', 't', 'p', '/', '1', '.', '1',
};

/* Echo and other HTTP/1.1-only servers: never advertise "h2". */
static const unsigned char alpn_http11_only[] = {
    8, 'h', 't', 't', 'p', '/', '1', '.', '1',
};

/* RFC 7301: a client that offers ALPN with no protocol in common
   gets no_application_protocol. A client that offers no ALPN at all
   never reaches this callback and is served HTTP/1.1. */
static int alpn_pick(const unsigned char *have, unsigned int have_n,
                     const unsigned char *in, unsigned int inlen,
                     const unsigned char **out, unsigned char *outlen) {
  unsigned char *sel = NULL;
  unsigned char sel_len = 0;
  if (SSL_select_next_proto(&sel, &sel_len, have, have_n, in, inlen) !=
      OPENSSL_NPN_NEGOTIATED)
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  *out = sel;
  *outlen = sel_len;
  return SSL_TLSEXT_ERR_OK;
}

static int alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg) {
  (void)ssl;
  (void)arg;
  return alpn_pick(alpn_h2_and_http11, sizeof alpn_h2_and_http11, in, inlen, out, outlen);
}

static int alpn_select_http11(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                              const unsigned char *in, unsigned int inlen, void *arg) {
  (void)ssl;
  (void)arg;
  return alpn_pick(alpn_http11_only, sizeof alpn_http11_only, in, inlen, out, outlen);
}

static void log_ssl(const char *what, const char *path) {
  unsigned long e = ERR_get_error();
  char buf[256];
  if (e) ERR_error_string_n(e, buf, sizeof buf);
  else snprintf(buf, sizeof buf, "%s", "unknown error");
  if (path) fprintf(stderr, "%s: tls: %s %s: %s\n", tls_name, what, path, buf);
  else fprintf(stderr, "%s: tls: %s: %s\n", tls_name, what, buf);
  ERR_clear_error();
}

/* EAGAIN for a retry the host waits on. Each direction records what
   it waits for: a read can wait on a writable socket and a write on
   a readable one (a handshake or key update in flight). The host
   arms the matching readiness for that direction. Anything else is a
   hard error: the host closes the slot. */
static ssize_t tls_fail(TlsConn *c, int rc, int writing) {
  int err = SSL_get_error(c->ssl, rc);
  int saved = errno;
  switch (err) {
  case SSL_ERROR_WANT_READ:
    if (writing) c->write_wants_read = 1;
    else {
      c->read_wants_write = 0;
      c->starved = 1;
    }
    errno = EAGAIN;
    return -1;
  case SSL_ERROR_WANT_WRITE:
    if (writing) c->write_wants_read = 0;
    else c->read_wants_write = 1;
    errno = EAGAIN;
    return -1;
  case SSL_ERROR_ZERO_RETURN:
    /* close_notify, or a bare EOF under SSL_OP_IGNORE_UNEXPECTED_EOF. */
    ERR_clear_error();
    if (writing) {
      errno = EPIPE;
      return -1;
    }
    return 0;
  case SSL_ERROR_SYSCALL:
    c->fatal = 1;
    ERR_clear_error();
    errno = saved ? saved : ECONNRESET;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) errno = ECONNRESET;
    return -1;
  default:
    /* SSL_ERROR_SSL: a failed handshake (plain HTTP on the TLS port,
       no common version or ALPN id, a bad record). libssl has
       already queued the alert. */
    c->fatal = 1;
    ERR_clear_error();
    errno = EPROTO;
    return -1;
  }
}

static void *tls_open(const MuroHttpTransport *t, int fd) {
  TlsConn *c;
  (void)t;
  if (!tls_ctx) return NULL;
  c = calloc(1, sizeof *c);
  if (!c) return NULL;
  c->ssl = SSL_new(tls_ctx);
  if (!c->ssl || SSL_set_fd(c->ssl, fd) != 1) {
    if (c->ssl) SSL_free(c->ssl);
    free(c);
    ERR_clear_error();
    return NULL;
  }
  SSL_set_accept_state(c->ssl);
  return c;
}

/* Hot path: tls_read and tls_write omit per-call ERR_clear_error().
   SSL_get_error(3) checks ERR_peek_error() before WANT_READ and
   WANT_WRITE, so the worker thread's OpenSSL error queue must stay
   empty between calls. Every error and teardown path in this file
   drains the queue; any other libssl or libcrypto caller running on
   the same thread (such as c/host_ws.c, c/client.c, or a custom
   handler) must call ERR_clear_error() before returning after an
   OpenSSL error. */
static ssize_t tls_read(void *conn, uint8_t *dst, size_t cap) {
  TlsConn *c = conn;
  size_t got = 0;
  int rc;
  if (c->fatal) {
    errno = ECONNRESET;
    return -1;
  }
  if (cap == 0) return 0;
  rc = SSL_read_ex(c->ssl, dst, cap, &got);
  if (rc == 1) {
    c->read_wants_write = 0;
    c->starved = 0;
    return (ssize_t)got;
  }
  return tls_fail(c, rc, 0);
}

static ssize_t tls_write(void *conn, const uint8_t *src, size_t n) {
  TlsConn *c = conn;
  size_t done = 0;
  if (c->fatal) {
    errno = EPIPE;
    return -1;
  }
  if (n == 0) return 0;
  while (done < n) {
    size_t put = 0;
    int rc = SSL_write_ex(c->ssl, src + done, n - done, &put);
    if (rc == 1) {
      c->write_wants_read = 0;
      if (put == 0) break;
      done += put;
      continue;
    }
    if (done > 0) {
      /* The accepted prefix must not be written again. The caller
         consumes it. WANT_* or a hard error applies to the rest. */
      (void)tls_fail(c, rc, 1);
      return (ssize_t)done;
    }
    return tls_fail(c, rc, 1);
  }
  if (done == 0) {
    errno = EAGAIN;
    return -1;
  }
  return (ssize_t)done;
}

/* Bytes already taken off the socket that the next read returns.
   Read-ahead lets libssl read several records per read(2), so a
   record can sit in its buffer with the socket drained:
   SSL_has_pending reports it. That includes a partial record, which
   the next read cannot return. Once a read has said WANT_READ
   (starved) the buffered bytes are not a whole record; once it has
   said WANT_WRITE (a KeyUpdate, for example) they cannot be
   decrypted until the socket is writable. In both cases only the
   wait helps, and pending must stay 0 or the host busy-spins.
   SSL_pending is decrypted leftover and is always readable. */
static int tls_pending(void *conn) {
  TlsConn *c = conn;
  if (c->fatal) return 0;
  if (c->starved || c->read_wants_write) return SSL_pending(c->ssl) > 0;
  return SSL_has_pending(c->ssl);
}

static int tls_read_wants_write(void *conn) {
  TlsConn *c = conn;
  return c->read_wants_write;
}

static int tls_write_wants_read(void *conn) {
  TlsConn *c = conn;
  return c->write_wants_read;
}

/* One non-blocking SSL_shutdown sends close_notify when the socket
   takes it. The host does not wait for the peer's reply. */
static void tls_close(void *conn) {
  TlsConn *c = conn;
  if (!c) return;
  if (!c->fatal && SSL_is_init_finished(c->ssl)) {
    ERR_clear_error();
    (void)SSL_shutdown(c->ssl);
  }
  ERR_clear_error();
  SSL_free(c->ssl);
  free(c);
}

static int tls_handshake(void *conn) {
  TlsConn *c = conn;
  int rc;
  if (!c || c->fatal) return -1;
  if (SSL_is_init_finished(c->ssl)) return 1;
  ERR_clear_error();
  rc = SSL_accept(c->ssl);
  if (rc == 1) {
    c->read_wants_write = 0;
    return 1;
  }
  (void)tls_fail(c, rc, 0);
  if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
  return -1;
}

static int tls_alpn_h2(void *conn) {
  const unsigned char *p = NULL;
  unsigned int n = 0;
  TlsConn *c = conn;
  if (!c || !c->ssl) return 0;
  SSL_get0_alpn_selected(c->ssl, &p, &n);
  return n == 2 && p && p[0] == 'h' && p[1] == '2';
}

static const MuroHttpTransport tls_transport = {
    tls_open,           tls_read,           tls_write, tls_pending,
    tls_read_wants_write, tls_write_wants_read, tls_close, NULL,
    tls_handshake,      tls_alpn_h2,
};

static int tls_attach(MuroHttpConfig *cfg, SSL_CTX_alpn_select_cb_func alpn) {
  SSL_CTX *ctx;
  const char *name;
  if (!cfg) return -1;
  name = (cfg->name && cfg->name[0]) ? cfg->name : "muro-http";
  snprintf(tls_name, sizeof tls_name, "%s", name);
  if (!cfg->tls_cert && !cfg->tls_key) return 0;
  if (!cfg->tls_cert || !cfg->tls_key) {
    fprintf(stderr, "%s: tls: --tls-cert and --tls-key go together\n", tls_name);
    return -1;
  }
  ctx = SSL_CTX_new(TLS_server_method());
  if (!ctx) {
    log_ssl("context", NULL);
    return -1;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
    log_ssl("minimum version", NULL);
    SSL_CTX_free(ctx);
    return -1;
  }
  SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION |
                               SSL_OP_CIPHER_SERVER_PREFERENCE
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
                               | SSL_OP_IGNORE_UNEXPECTED_EOF
#endif
  );
  /* A short write is reported like write(2). The step keeps the span
     parked, so a retry after WANT_WRITE sends the same bytes. Keep
     per-connection record buffers allocated across bursts rather than
     freeing and reallocating them on every drained read/write. */
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  /* One read(2) takes every record that has arrived, instead of a
     5-octet header read and a body read per record. tls_pending
     reports what stays buffered. */
  SSL_CTX_set_read_ahead(ctx, 1);
  /* TLS 1.3: AES-128-GCM first. AES-256-GCM and ChaCha20 stay
     available. Server preference is already set above. TLS 1.2
     keeps the OpenSSL default cipher list. */
  if (SSL_CTX_set_ciphersuites(
          ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") !=
      1) {
    log_ssl("ciphersuites", NULL);
    SSL_CTX_free(ctx);
    return -1;
  }
  if (SSL_CTX_use_certificate_chain_file(ctx, cfg->tls_cert) != 1) {
    log_ssl("cannot load certificate", cfg->tls_cert);
    SSL_CTX_free(ctx);
    return -1;
  }
  if (SSL_CTX_use_PrivateKey_file(ctx, cfg->tls_key, SSL_FILETYPE_PEM) != 1) {
    log_ssl("cannot load key", cfg->tls_key);
    SSL_CTX_free(ctx);
    return -1;
  }
  if (SSL_CTX_check_private_key(ctx) != 1) {
    log_ssl("key does not match certificate", cfg->tls_key);
    SSL_CTX_free(ctx);
    return -1;
  }
  SSL_CTX_set_alpn_select_cb(ctx, alpn, NULL);
#ifdef TLS1_3_VERSION
  /* Avoid emitting two post-handshake NewSessionTicket records on every
     new TLS 1.3 connection when stateless resumption is not configured. */
  (void)SSL_CTX_set_num_tickets(ctx, 0);
#endif
  ERR_clear_error();
  if (tls_ctx) SSL_CTX_free(tls_ctx);
  tls_ctx = ctx;
  cfg->transport = &tls_transport;
  return 0;
}

int muro_http_tls_attach(MuroHttpConfig *cfg) { return tls_attach(cfg, alpn_select); }

int muro_http_tls_attach_http11(MuroHttpConfig *cfg) {
  return tls_attach(cfg, alpn_select_http11);
}
