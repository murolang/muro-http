#ifndef STATIC_SERVE_H
#define STATIC_SERVE_H

#include "muro_http.h"

/* Open dir as the /static root. name is the log prefix. 0 ok, -1 and
   a line on stderr on failure. */
int static_serve_open(const char *dir, const char *name);
void static_serve_close(void);
int static_serve_on_req(const MuroHttpRequest *req, MuroHttpResponse *resp, void *user);

#endif
