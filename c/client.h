#ifndef MURO_HTTP_CLIENT_H
#define MURO_HTTP_CLIENT_H

/* HTTP client host. The books decide request shape, redirect policy,
   proxy selection, TLS name checks, and HTTP/2 retry disposition.
   This host performs I/O and calls OpenSSL. It does not invent those
   rules. */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
  MURO_CLIENT_OK = 0,
  MURO_CLIENT_ERR_REQUEST = 1,
  MURO_CLIENT_ERR_CONNECT = 2,
  MURO_CLIENT_ERR_TLS = 3,
  MURO_CLIENT_ERR_UNVERIFIED = 4,
  MURO_CLIENT_ERR_PROTOCOL = 5,
  MURO_CLIENT_ERR_TIMEOUT = 6,
  MURO_CLIENT_ERR_REDIRECT = 7,
  MURO_CLIENT_ERR_PROXY = 8,
  MURO_CLIENT_ERR_CLOSED = 9
};

/* disposition and retry are the h2client.muro tags:
   Disposition: 0 unprocessed, 1 indeterminate, 2 processed.
   Retry: 0 any method, 1 only if the caller marked idempotent, 2 never.
   proto is 1 for HTTP/1.1 and 2 for HTTP/2. */

typedef struct MuroClientConfig {
  const char *ca_file;     /* PEM file, or NULL for the default CA paths */
  const char *ca_path;     /* optional CA directory */
  int max_redirects;       /* 0 follows none. Negative selects the book default (10). */
  int timeout_ms;          /* 0 selects 5000 */
  const char *no_proxy;    /* comma-separated NO_PROXY list, or NULL */
  const char *proxy;       /* "http://host:port", or NULL */
  int alpn_http11_only;    /* offer only http/1.1 */
  int http2_prior;         /* cleartext: write the HTTP/2 preface */
} MuroClientConfig;

typedef struct MuroClientHeader {
  const char *name;
  const char *value;
} MuroClientHeader;

typedef struct MuroClientRequest {
  const char *method;
  const char *url;
  const MuroClientHeader *headers;
  size_t header_count;
  const uint8_t *body;
  size_t body_len;
  int idempotent; /* caller flag for muro_client_retry_allowed */
} MuroClientRequest;

typedef struct MuroClientResponse {
  int error;
  const char *error_msg;
  int status;
  int proto;
  int verified; /* 1 after a TLS name check. Cleartext is 1 and has no certificate. */
  int disposition;
  int retry;
  char *final_url;
  uint8_t *body;
  size_t body_len;
  char **header_names;
  char **header_values;
  size_t header_count;
  int alt_clear;
  int alt_count;
  char alt_proto[40];
  int alt_port;
} MuroClientResponse;

void muro_client_config_init(MuroClientConfig *cfg);

/* Idle HTTP/1.1 connections the host may reuse. An http socket and an
   https socket do not share a slot. A proxied connection is keyed with
   its proxy as well as the origin. The CA file and CA directory are
   part of the key, so a different trust store does not reuse a socket.
   A missing CA and an empty string do not share a socket. */
#define MURO_CLIENT_POOL_MAX 8

/* 0 when an HTTP response was read (any status). A transport or policy
   failure returns the MURO_CLIENT_ERR_* code and still fills disposition
   and retry from the book. out is cleared on entry. A reusable HTTP/1.1
   connection stays in the idle pool instead of being closed. */
int muro_client_exchange(const MuroClientConfig *cfg, const MuroClientRequest *req,
                         MuroClientResponse *out);

void muro_client_response_free(MuroClientResponse *out);

/* Drop idle pooled connections. A request in progress is not affected. */
void muro_client_pool_flush(void);

/* Book retry decision. idempotent is the caller flag. */
int muro_client_retry_allowed(int retry, int idempotent);

#ifdef __cplusplus
}
#endif

#endif
