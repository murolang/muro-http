/* Client books and a loopback host: plain and TLS, HTTP/1.1 and h2.
   usage: test_client HELLO_BIN HELLO_TLS_BIN */

#include "altsvc.h"
#include "client.h"
#include "client_hpack.h"
#include "creq.h"
#include "h2.h"
#include "h2client.h"
#include "proxy.h"
#include "redir.h"
#include "tlsauth.h"
#include "url.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;

static void expect(int cond, const char *msg) {
  if (cond) return;
  fprintf(stderr, "FAIL %s\n", msg);
  fails++;
}

static void expect_i(const char *msg, long got, long want) {
  if (got == want) return;
  fprintf(stderr, "FAIL %s got %ld want %ld\n", msg, got, want);
  fails++;
}

static muro__slice SL(const char *s) { return muro__slice_of((const uint8_t *)s, strlen(s)); }

static void books(void) {
  h2cl_Disposition d;
  h2cl_Retry ry;
  redir_HopRes hop;
  url_Url u;
  alts_ARes ar;
  muro__slice pre;
  unsigned long before = muro_http_allocs();

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 0, 3, 0, 7, 1, h2cl_muro__tag_Term_termNone);
  expect(d == h2cl_muro__tag_Disposition_dispUnprocessed, "refused unprocessed");
  expect(h2cl_retryOf(d) == h2cl_muro__tag_Retry_retryAny, "refused retry");

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 1, 3, 1, 0, 0, h2cl_muro__tag_Term_termNone);
  expect(d == h2cl_muro__tag_Disposition_dispUnprocessed, "goaway below");

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 3, 3, 1, 0, 0, h2cl_muro__tag_Term_termNone);
  expect(d == h2cl_muro__tag_Disposition_dispIndeterminate, "goaway equal");

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 5, 3, 1, 0, 0, h2cl_muro__tag_Term_termNone);
  expect(d == h2cl_muro__tag_Disposition_dispIndeterminate, "goaway above");

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 0, 3, 0, 2, 1, h2cl_muro__tag_Term_termNone);
  expect(d == h2cl_muro__tag_Disposition_dispIndeterminate, "internal rst");
  expect(h2cl_retryOf(d) == h2cl_muro__tag_Retry_retryIdempotent, "internal retry");

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 0, 3, 0, 8, 1, h2cl_muro__tag_Term_termNone);
  expect(d == h2cl_muro__tag_Disposition_dispIndeterminate, "cancel rst");

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 1, 3, 1, 7, 1, h2cl_muro__tag_Term_termResponse);
  expect(d == h2cl_muro__tag_Disposition_dispProcessed, "terminal wins");
  expect(h2cl_retryOf(d) == h2cl_muro__tag_Retry_retryNever, "terminal retry");

  d = h2cl_dispositionOf(h2cl_muro__tag_Wire_wpNone, 0, 3, 0, 7, 1, h2cl_muro__tag_Term_termResponse);
  expect(d == h2cl_muro__tag_Disposition_dispUnprocessed, "no bytes");

  ry = h2cl_retryOfWire(h2cl_muro__tag_Wire_wpSent, 0, 3, 0, 2, 1, h2cl_muro__tag_Term_termNone);
  expect(ry == h2cl_muro__tag_Retry_retryIdempotent, "retryOfWire");
  expect(h2cl_retryAllows(h2cl_muro__tag_Retry_retryAny, 0) == 1, "retry any");
  expect(h2cl_retryAllows(h2cl_muro__tag_Retry_retryIdempotent, 0) == 0, "retry needs idem");
  expect(h2cl_retryAllows(h2cl_muro__tag_Retry_retryIdempotent, 1) == 1, "retry idem");
  expect(h2cl_retryAllows(h2cl_muro__tag_Retry_retryNever, 1) == 0, "retry never");
  expect(muro_client_retry_allowed(0, 0) == 1, "host retry any");
  expect(muro_client_retry_allowed(1, 0) == 0, "host retry idem off");
  expect(muro_client_retry_allowed(1, 1) == 1, "host retry idem on");
  expect(muro_client_retry_allowed(2, 1) == 0, "host retry never");
  expect(h2cl_clientSidOk(1) == 1 && h2cl_clientSidOk(2) == 0, "client sid");
  expect(h2cl_nextClientSid(1) == 3, "next sid");
  pre = h2cl_clientPreface();
  expect(pre.n == 24 && pre.p && memcmp(pre.p, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0, "preface");
  expect(h2cl_settingsFrame().n == 45, "settings len");

  expect(creq_methodOk(SL("GET")) == 1, "method get");
  expect(creq_methodOk(SL("GET\r\nX: y")) == 0, "method cr");
  expect(creq_methodOk(SL("G T")) == 0, "method space");
  expect(creq_headerValueOk(SL("a\rb")) == 0, "value cr");
  expect(creq_headerValueOk(SL("ok")) == 1, "value ok");
  expect(creq_callerHeaderOk(SL("Host")) == 0, "caller host");
  expect(creq_callerHeaderOk(SL("X-Trace")) == 1, "caller trace");
  expect(creq_targetOk(creq_muro__tag_TargetKind_tkOrigin, SL("/x")) == 1, "origin");
  expect(creq_absoluteOk(SL("http://h/a")) == 1, "absolute");
  expect(creq_absoluteOk(SL("HTTP://h/a")) == 0, "absolute case");
  expect(creq_authorityOk(SL("127.0.0.1:443")) == 1, "authority");
  expect(creq_authorityOk(SL("127.0.0.1")) == 0, "authority noport");

  hop = redir_decide(0, 10, 302, 1, 1, 1, 2);
  expect(redir_hopAct(hop) == redir_muro__tag_Hop_hopFollow, "302 follow");
  expect(redir_hopMeth(hop) == 0, "302 get");
  expect(redir_hopDropBody(hop) == 1, "302 drop body");
  hop = redir_decide(0, 10, 307, 1, 1, 1, 2);
  expect(redir_hopMeth(hop) == 2, "307 post");
  expect(redir_hopDropBody(hop) == 0, "307 keep body");
  hop = redir_decide(0, 10, 301, 1, 1, 0, 1);
  expect(redir_hopMeth(hop) == 1, "301 head");
  hop = redir_decide(0, 10, 302, 2, 1, 1, 0);
  expect(redir_hopAct(hop) == redir_muro__tag_Hop_hopStop, "downgrade stop");
  expect(redir_hopWhy(hop) == redir_muro__tag_Why_whyDowngrade, "downgrade why");
  hop = redir_decide(10, 10, 302, 1, 1, 0, 0);
  expect(redir_hopWhy(hop) == redir_muro__tag_Why_whyLimit, "limit");
  expect(redir_defaultMaxHops() == 10, "default hops");
  expect(redir_keepHeader(SL("Authorization"), 1, 0) == 0, "drop auth");
  expect(redir_keepHeader(SL("Cookie"), 1, 0) == 0, "drop cookie");
  expect(redir_keepHeader(SL("Proxy-Authorization"), 1, 0) == 0, "drop proxy auth");
  expect(redir_keepHeader(SL("Authorization"), 0, 0) == 1, "keep auth same origin");
  expect(redir_keepHeader(SL("X-Trace"), 1, 0) == 1, "keep trace");
  expect(redir_originSame(1, SL("A.Example"), 80, 1, SL("a.example"), 80) == 1, "origin case");
  expect(redir_originSame(1, SL("a"), 80, 1, SL("b"), 80) == 0, "origin differ");

  expect(npx_hit(SL("127.0.0.0/8"), SL("127.0.0.1"), 80) == 1, "cidr hit");
  expect(npx_hit(SL("10.0.0.0/8"), SL("127.0.0.1"), 80) == 0, "cidr miss");
  expect(npx_hit(SL("*"), SL("example.com"), 80) == 1, "star");
  expect(npx_hit(SL(".example.com"), SL("example.com"), 443) == 1, "dot apex");
  expect(npx_hit(SL("*.example.com"), SL("www.example.com"), 80) == 1, "star suf");
  expect(npx_hit(SL("*.example.com"), SL("example.com"), 80) == 0, "star apex");
  expect(npx_hit(SL("example.com:80"), SL("example.com"), 80) == 1, "port hit");
  expect(npx_hit(SL("example.com:80"), SL("example.com"), 81) == 0, "port miss");
  expect(npx_hit(SL("::1/128"), SL("::1"), 443) == 1, "v6 cidr");
  expect(npx_hit(SL("2001:db8::/32"), SL("2001:db8::1"), 80) == 1, "db8");
  expect(npx_hit(SL("2001:db8::/32"), SL("::1"), 80) == 0, "db8 miss");
  expect(npx_choose(1, 2, 0) == npx_muro__tag_Route_rtConnect, "choose connect");
  expect(npx_choose(1, 1, 0) == npx_muro__tag_Route_rtForward, "choose forward");
  expect(npx_choose(1, 1, 1) == npx_muro__tag_Route_rtDirect, "choose hit");
  expect(npx_addrLo(npx_classify(SL("127.0.0.1"))) == 2130706433ull, "v4 lo");

  expect(tlsn_dnsMatch(SL("example.com"), SL("Example.COM")) == 1, "dns exact");
  expect(tlsn_dnsMatch(SL("*.example.com"), SL("a.example.com")) == 1, "dns wild");
  expect(tlsn_dnsMatch(SL("*.example.com"), SL("example.com")) == 0, "dns wild apex");
  expect(tlsn_dnsMatch(SL("*.example.com"), SL("a.b.example.com")) == 0, "dns wild multi");
  expect(tlsn_verify(tlsn_muro__tag_HostKind_hkV4, 1, 1, 1, 0) == tlsn_muro__tag_Verdict_tvOk, "v4 ok");
  expect(tlsn_verify(tlsn_muro__tag_HostKind_hkV4, 1, 1, 0, 1) == tlsn_muro__tag_Verdict_tvFail, "v4 cn ignored");
  expect(tlsn_verify(tlsn_muro__tag_HostKind_hkDns, 1, 0, 0, 1) == tlsn_muro__tag_Verdict_tvFail, "dns san ignores cn");
  expect(tlsn_verify(tlsn_muro__tag_HostKind_hkDns, 0, 0, 0, 1) == tlsn_muro__tag_Verdict_tvOk, "dns cn only");
  expect(tlsn_maySend(tlsn_muro__tag_SchemeK_skHttp, 0) == 1, "http send");
  expect(tlsn_maySend(tlsn_muro__tag_SchemeK_skHttps, 0) == 0, "https block");
  expect(tlsn_maySend(tlsn_muro__tag_SchemeK_skHttps, 1) == 1, "https send");

  u = url_parse(SL("http://user:pw@127.0.0.1:8080/a"));
  expect(url_urlOk(u) == 1 && url_urlSch(u) == 1 && url_urlPort(u) == 8080, "url parse");
  u = url_resolve(SL("http://127.0.0.1/dir/page"), SL("next"));
  expect(url_urlOk(u) == 1 && url_urlHow(u) == 4, "url relative");
  u = url_resolve(SL("https://Example.com/a"), SL("http://other/b"));
  expect(url_urlOk(u) == 1 && url_urlSch(u) == 1, "url absolute loc");

  ar = alts_parse(SL("h2=\":443\""));
  expect(alts_aresSt(ar) == 0 && alts_aresCount(ar) == 1, "alts one");
  expect(alts_altPort(alts_nth(SL("h2=\":443\""), 0)) == 443, "alts port");
  expect(alts_aresSt(alts_parse(SL("clear"))) == 1, "alts clear");
  expect(alts_aresSt(alts_parse(SL(""))) == 2, "alts empty");

  expect(muro_http_allocs() == before, "book allocs");
}

static int sendn(int fd, const void *p, size_t n) {
  const uint8_t *s = p;
  size_t off = 0;
  while (off < n) {
    ssize_t r = send(fd, s + off, n - off, MSG_NOSIGNAL);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    off += (size_t)r;
  }
  return 0;
}

static int send_str(int fd, const char *s) { return sendn(fd, s, strlen(s)); }

static int recvn(int fd, void *p, size_t n, int ms) {
  uint8_t *s = p;
  size_t off = 0;
  while (off < n) {
    struct pollfd pf;
    ssize_t r;
    pf.fd = fd;
    pf.events = POLLIN;
    if (poll(&pf, 1, ms) <= 0) return -1;
    r = recv(fd, s + off, n - off, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    off += (size_t)r;
  }
  return 0;
}

static int tcp_to(const char *host, int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  if (fd < 0) return -1;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, host, &a.sin_addr) != 1 || connect(fd, (struct sockaddr *)&a, sizeof a) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int listen_local(int *port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  int so = 1;
  struct sockaddr_in a;
  socklen_t n = sizeof a;
  if (fd < 0) return -1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &so, sizeof so);
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(0x7f000001);
  a.sin_port = 0;
  if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(fd, 16) < 0 ||
      getsockname(fd, (struct sockaddr *)&a, &n) < 0) {
    close(fd);
    return -1;
  }
  *port = ntohs(a.sin_port);
  return fd;
}

static int read_port_line(int fd) {
  char buf[128];
  size_t n = 0;
  const char *prefix = "listening 127.0.0.1 ";
  int port = -1;
  while (n + 1 < sizeof buf) {
    struct pollfd pf;
    ssize_t r;
    pf.fd = fd;
    pf.events = POLLIN;
    if (poll(&pf, 1, 4000) <= 0) return -1;
    r = read(fd, buf + n, sizeof buf - 1 - n);
    if (r <= 0) break;
    n += (size_t)r;
    buf[n] = 0;
    if (strchr(buf, '\n')) break;
  }
  if (n < strlen(prefix) || strncmp(buf, prefix, strlen(prefix)) != 0) return -1;
  if (sscanf(buf + strlen(prefix), "%d", &port) != 1 || port <= 0) return -1;
  return port;
}

static void clear_muro_env(void) {
  char *names[64];
  int n = 0, i;
  extern char **environ;
  for (i = 0; environ[i] && n < 64; i++) {
    if (strncmp(environ[i], "MURO_", 5) == 0) {
      char *eq = strchr(environ[i], '=');
      size_t L = eq ? (size_t)(eq - environ[i]) : strlen(environ[i]);
      names[n] = (char *)malloc(L + 1);
      if (!names[n]) continue;
      memcpy(names[n], environ[i], L);
      names[n][L] = 0;
      n++;
    }
  }
  for (i = 0; i < n; i++) {
    unsetenv(names[i]);
    free(names[i]);
  }
}

static void stop_pid(pid_t pid) {
  int st = 0, i;
  if (pid <= 0) return;
  kill(pid, SIGTERM);
  for (i = 0; i < 50; i++) {
    if (waitpid(pid, &st, WNOHANG) == pid) return;
    usleep(20000);
  }
  kill(pid, SIGKILL);
  waitpid(pid, &st, 0);
}

static pid_t start_hello(const char *bin, int *port, const char *cert, const char *key, const char *streams) {
  int sp[2];
  pid_t pid;
  if (pipe(sp) < 0) return -1;
  pid = fork();
  if (pid < 0) {
    close(sp[0]);
    close(sp[1]);
    return -1;
  }
  if (pid == 0) {
    char portbuf[] = "0";
    char *av[24];
    int ac = 0;
    if (dup2(sp[1], STDOUT_FILENO) < 0) _exit(127);
    close(sp[0]);
    close(sp[1]);
    clear_muro_env();
    signal(SIGPIPE, SIG_IGN);
    av[ac++] = "muro-hello";
    av[ac++] = "--bind";
    av[ac++] = "127.0.0.1";
    av[ac++] = "--port";
    av[ac++] = portbuf;
    av[ac++] = "--idle-ms";
    av[ac++] = "5000";
    av[ac++] = "--drain-ms";
    av[ac++] = "200";
    if (cert && key) {
      av[ac++] = "--tls-cert";
      av[ac++] = (char *)cert;
      av[ac++] = "--tls-key";
      av[ac++] = (char *)key;
    }
    if (streams) {
      av[ac++] = "--h2-max-streams";
      av[ac++] = (char *)streams;
    }
    av[ac] = NULL;
    execv(bin, av);
    _exit(127);
  }
  close(sp[1]);
  *port = read_port_line(sp[0]);
  close(sp[0]);
  if (*port < 0) {
    stop_pid(pid);
    return -1;
  }
  return pid;
}

enum { SRV_ECHO = 1, SRV_REDIR = 2, SRV_PATH = 3, SRV_PROXY = 4, SRV_LOOP = 5 };

static int read_http(int fd, char *buf, size_t cap, size_t *outn) {
  size_t n = 0;
  struct timeval tv;
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  while (n + 1 < cap) {
    char *end;
    ssize_t r = recv(fd, buf + n, cap - 1 - n, 0);
    long cl = -1;
    size_t head;
    if (r < 0 && (errno == EINTR)) continue;
    if (r <= 0) break;
    n += (size_t)r;
    buf[n] = 0;
    end = strstr(buf, "\r\n\r\n");
    if (!end) continue;
    head = (size_t)(end - buf) + 4;
    if (strstr(buf, "Content-Length:")) {
      const char *p = strstr(buf, "Content-Length:");
      if (p) cl = strtol(p + 15, NULL, 10);
    }
    if (cl < 0 || n >= head + (size_t)cl || n + 1 >= cap) break;
  }
  buf[n] = 0;
  *outn = n;
  return n ? 0 : -1;
}

static void reply_mem(int fd, const char *status, const char *extra, const void *body, size_t bl) {
  char hdr[512];
  int n = snprintf(hdr, sizeof hdr, "HTTP/1.1 %s\r\n%sContent-Length: %zu\r\nConnection: close\r\n\r\n", status,
                   extra ? extra : "", bl);
  if (n > 0) sendn(fd, hdr, (size_t)n);
  if (bl) sendn(fd, body, bl);
}

static void reply_text(int fd, const char *status, const char *extra, const char *body) {
  reply_mem(fd, status, extra, body, body ? strlen(body) : 0);
}

static void relay(int a, int b) {
  int alive_a = 1, alive_b = 1;
  while (alive_a || alive_b) {
    struct pollfd p[2];
    char buf[4096];
    ssize_t r;
    p[0].fd = a;
    p[0].events = alive_a ? POLLIN : 0;
    p[0].revents = 0;
    p[1].fd = b;
    p[1].events = alive_b ? POLLIN : 0;
    p[1].revents = 0;
    if (poll(p, 2, 4000) <= 0) break;
    if (alive_a && (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
      r = recv(a, buf, sizeof buf, 0);
      if (r <= 0) {
        alive_a = 0;
        shutdown(b, SHUT_WR);
      } else if (sendn(b, buf, (size_t)r) < 0) {
        break;
      }
    }
    if (alive_b && (p[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      r = recv(b, buf, sizeof buf, 0);
      if (r <= 0) {
        alive_b = 0;
        shutdown(a, SHUT_WR);
      } else if (sendn(a, buf, (size_t)r) < 0) {
        break;
      }
    }
  }
}

static void serve_one(int c, int kind, int echo_port, int self_port) {
  char req[8192];
  size_t n = 0;
  if (read_http(c, req, sizeof req, &n) < 0) return;
  if (kind == SRV_ECHO) {
    reply_mem(c, "200 OK", "", req, n < 4096 ? n : 4096);
    return;
  }
  if (kind == SRV_REDIR) {
    char extra[128];
    int st = strstr(req, " /keep ") ? 307 : 302;
    snprintf(extra, sizeof extra, "Location: http://127.0.0.1:%d/land\r\n", echo_port);
    reply_text(c, st == 307 ? "307 Temporary Redirect" : "302 Found", extra, "");
    return;
  }
  if (kind == SRV_LOOP) {
    char extra[128];
    snprintf(extra, sizeof extra, "Location: http://127.0.0.1:%d/x\r\n", self_port);
    reply_text(c, "302 Found", extra, "");
    return;
  }
  if (kind == SRV_PROXY) {
    if (strncmp(req, "CONNECT ", 8) == 0) {
      char host[256];
      char *sp = strchr(req + 8, ' ');
      char *col;
      int port, up;
      size_t hn;
      if (!sp) return;
      hn = (size_t)(sp - (req + 8));
      if (hn >= sizeof host) return;
      memcpy(host, req + 8, hn);
      host[hn] = 0;
      col = strrchr(host, ':');
      if (!col) return;
      port = atoi(col + 1);
      *col = 0;
      up = tcp_to(host, port);
      if (up < 0) return;
      send_str(c, "HTTP/1.1 200 Connection Established\r\n\r\n");
      relay(c, up);
      close(up);
      return;
    }
    {
      char *end = strstr(req, "\r\n");
      size_t ln = end ? (size_t)(end - req) : n;
      reply_mem(c, "200 OK", "", req, ln);
    }
    return;
  }
  if (strstr(req, " /dir/page ")) {
    reply_text(c, "302 Found", "Location: next\r\n", "");
    return;
  }
  if (strstr(req, " /dir/next ")) {
    reply_text(c, "200 OK", "", "landed\n");
    return;
  }
  if (strstr(req, " /a ")) {
    reply_text(c, "302 Found", "Location: /b\r\n", "");
    return;
  }
  if (strstr(req, " /b ")) {
    const char *p = strstr(req, "Authorization: ");
    char val[128];
    if (!p) {
      reply_text(c, "200 OK", "", "none");
      return;
    }
    p += 15;
    {
      const char *e = strstr(p, "\r\n");
      size_t L = e ? (size_t)(e - p) : strlen(p);
      if (L >= sizeof val) L = sizeof val - 1;
      memcpy(val, p, L);
      val[L] = 0;
    }
    reply_text(c, "200 OK", "", val);
    return;
  }
  if (strstr(req, " /head ")) {
    send_str(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n");
    return;
  }
  if (strstr(req, " /chunk ")) {
    send_str(c,
             "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    return;
  }
  if (strstr(req, " /close ")) {
    send_str(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbye\n");
    return;
  }
  if (strstr(req, " /cont ")) {
    send_str(c, "HTTP/1.1 100 Continue\r\n\r\n");
    reply_text(c, "200 OK", "", "go\n");
    return;
  }
  reply_text(c, "404 Not Found", "", "no\n");
}

static pid_t start_srv(int kind, int echo_port, int *port) {
  int sp[2];
  int lfd;
  pid_t pid;
  int self = 0;
  if (pipe(sp) < 0) return -1;
  lfd = listen_local(&self);
  if (lfd < 0) {
    close(sp[0]);
    close(sp[1]);
    return -1;
  }
  pid = fork();
  if (pid < 0) {
    close(lfd);
    close(sp[0]);
    close(sp[1]);
    return -1;
  }
  if (pid == 0) {
    char line[64];
    int n;
    signal(SIGPIPE, SIG_IGN);
    close(sp[0]);
    n = snprintf(line, sizeof line, "listening 127.0.0.1 %d\n", self);
    if (n > 0) {
      ssize_t w = write(sp[1], line, (size_t)n);
      (void)w;
    }
    close(sp[1]);
    for (;;) {
      int c = accept(lfd, NULL, NULL);
      if (c < 0) {
        if (errno == EINTR) continue;
        break;
      }
      serve_one(c, kind, echo_port, self);
      close(c);
    }
    _exit(0);
  }
  close(lfd);
  close(sp[1]);
  *port = read_port_line(sp[0]);
  close(sp[0]);
  if (*port < 0) {
    stop_pid(pid);
    return -1;
  }
  return pid;
}

static int xchg(MuroClientConfig *cfg, const char *method, const char *url, const MuroClientHeader *hs, size_t nh,
                const void *body, size_t bl, MuroClientResponse *out) {
  MuroClientRequest req;
  memset(&req, 0, sizeof req);
  memset(out, 0, sizeof *out);
  req.method = method;
  req.url = url;
  req.headers = hs;
  req.header_count = nh;
  req.body = body;
  req.body_len = bl;
  return muro_client_exchange(cfg, &req, out);
}

static int body_is(const MuroClientResponse *o, const char *s) {
  size_t n = strlen(s);
  return o->body && o->body_len == n && memcmp(o->body, s, n) == 0;
}

static int body_has(const MuroClientResponse *o, const char *s) {
  char tmp[8192];
  if (!o->body || o->body_len >= sizeof tmp) return 0;
  memcpy(tmp, o->body, o->body_len);
  tmp[o->body_len] = 0;
  return strstr(tmp, s) != NULL;
}

static void cfg_init(MuroClientConfig *cfg) {
  muro_client_config_init(cfg);
  cfg->timeout_ms = 8000;
}

static int putf(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if (!f) return -1;
  if (fputs(text, f) < 0) {
    fclose(f);
    return -1;
  }
  return fclose(f) == 0 ? 0 : -1;
}

static int gen_certs(char *dir) {
  char path[512], cmd[4096];
  snprintf(path, sizeof path, "%s/ca.cnf", dir);
  if (putf(path, "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=TestCA\n[v3]\n"
                 "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n") < 0)
    return -1;
  snprintf(cmd, sizeof cmd,
           "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 "
           "-config '%s/ca.cnf' -keyout '%s/ca.key' -out '%s/ca.pem' >/dev/null 2>&1",
           dir, dir, dir);
  if (system(cmd) != 0) return -1;
  snprintf(path, sizeof path, "%s/ip.ext", dir);
  if (putf(path, "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n") < 0) return -1;
  snprintf(path, sizeof path, "%s/badip.ext", dir);
  if (putf(path, "subjectAltName=IP:127.0.0.2\nbasicConstraints=CA:FALSE\n") < 0) return -1;
  snprintf(path, sizeof path, "%s/baddns.ext", dir);
  if (putf(path, "subjectAltName=DNS:example.test\nbasicConstraints=CA:FALSE\n") < 0) return -1;
  snprintf(cmd, sizeof cmd,
           "set -e; "
           "openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout '%s/ip.key' "
           "-out '%s/ip.csr' -subj /CN=localhost >/dev/null 2>&1; "
           "openssl x509 -req -in '%s/ip.csr' -CA '%s/ca.pem' -CAkey '%s/ca.key' -CAcreateserial -days 1 "
           "-extfile '%s/ip.ext' -out '%s/ip.pem' >/dev/null 2>&1; "
           "openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout '%s/badip.key' "
           "-out '%s/badip.csr' -subj /CN=other >/dev/null 2>&1; "
           "openssl x509 -req -in '%s/badip.csr' -CA '%s/ca.pem' -CAkey '%s/ca.key' -CAcreateserial -days 1 "
           "-extfile '%s/badip.ext' -out '%s/badip.pem' >/dev/null 2>&1; "
           "openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout '%s/baddns.key' "
           "-out '%s/baddns.csr' -subj /CN=example.test >/dev/null 2>&1; "
           "openssl x509 -req -in '%s/baddns.csr' -CA '%s/ca.pem' -CAkey '%s/ca.key' -CAcreateserial -days 1 "
           "-extfile '%s/baddns.ext' -out '%s/baddns.pem' >/dev/null 2>&1",
           dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir,
           dir);
  return system(cmd) == 0 ? 0 : -1;
}

static void join3(char *d, size_t cap, const char *dir, const char *name) {
  snprintf(d, cap, "%s/%s", dir, name);
}

static void test_refused(const char *hello) {
  pid_t pid;
  int port = 0, fd, i, saw = 0;
  uint8_t block[512], frame[1024], raw[2048];
  size_t used = 0;
  char auth[64];
  muro__slice pre, settings;
  pid = start_hello(hello, &port, NULL, NULL, "1");
  expect(pid > 0 && port > 0, "refused server");
  if (pid < 0 || port < 0) return;
  fd = tcp_to("127.0.0.1", port);
  expect(fd >= 0, "refused connect");
  if (fd < 0) {
    stop_pid(pid);
    return;
  }
  pre = h2cl_clientPreface();
  settings = h2cl_settingsFrame();
  expect(sendn(fd, pre.p, pre.n) == 0 && sendn(fd, settings.p, settings.n) == 0, "refused preface");
  for (i = 0; i < 6; i++) {
    uint64_t ty = 0, flags = 0, sid = 0, plen = 0;
    uint8_t *pay = NULL;
    if (recvn(fd, raw, 9, 3000) < 0) break;
    plen = h2_hdrLen(muro__slice_of(raw, 9));
    ty = h2_hdrType(muro__slice_of(raw, 9));
    flags = h2_hdrFlags(muro__slice_of(raw, 9));
    sid = h2_hdrSid(muro__slice_of(raw, 9));
    if (plen > sizeof raw - 9 || (plen && recvn(fd, raw + 9, (size_t)plen, 3000) < 0)) break;
    pay = raw + 9;
    (void)pay;
    (void)sid;
    if (ty == (uint64_t)h2_muro__tag_FrameType_ftSettings && (flags & h2_flagAck()) == 0) {
      uint64_t k;
      for (k = 0; k < 9; k++) frame[k] = h2_encOctet(0, (uint64_t)h2_muro__tag_FrameType_ftSettings, h2_flagAck(), 0, k);
      sendn(fd, frame, 9);
      saw = 1;
      break;
    }
  }
  expect(saw, "server settings");
  snprintf(auth, sizeof auth, "127.0.0.1:%d", port);
  expect(muro_hpack_encode_request(block, sizeof block, &used, "GET", "http", auth, "/", NULL, NULL, 0) == 0,
         "encode");
  if (used + 9 < sizeof frame) {
    uint64_t k;
    uint64_t fl = h2_flagEndHeaders();
    for (k = 0; k < 9; k++)
      frame[k] = h2_encOctet(used, (uint64_t)h2_muro__tag_FrameType_ftHeaders, fl, 1, k);
    memcpy(frame + 9, block, used);
    sendn(fd, frame, 9 + used);
    fl = h2_flagEndHeaders() | h2_flagEndStream();
    for (k = 0; k < 9; k++)
      frame[k] = h2_encOctet(used, (uint64_t)h2_muro__tag_FrameType_ftHeaders, fl, 3, k);
    memcpy(frame + 9, block, used);
    sendn(fd, frame, 9 + used);
  }
  saw = 0;
  for (i = 0; i < 12; i++) {
    uint64_t ty = 0, flags = 0, sid = 0, plen = 0, code = 0;
    if (recvn(fd, raw, 9, 3000) < 0) break;
    plen = h2_hdrLen(muro__slice_of(raw, 9));
    ty = h2_hdrType(muro__slice_of(raw, 9));
    flags = h2_hdrFlags(muro__slice_of(raw, 9));
    sid = h2_hdrSid(muro__slice_of(raw, 9));
    (void)flags;
    if (plen > sizeof raw - 9 || (plen && recvn(fd, raw + 9, (size_t)plen, 3000) < 0)) break;
    if (ty == (uint64_t)h2_muro__tag_FrameType_ftRstStream && sid == 3 && plen >= 4) {
      code = h2_be32(raw[9], raw[10], raw[11], raw[12]);
      expect_i("rst code", (long)code, 7);
      expect(h2cl_dispositionOf(h2cl_muro__tag_Wire_wpSent, 0, 3, 0, code, 1, h2cl_muro__tag_Term_termNone) ==
                 h2cl_muro__tag_Disposition_dispUnprocessed,
             "live refused disposition");
      saw = 1;
      break;
    }
  }
  expect(saw, "saw refused rst");
  close(fd);
  stop_pid(pid);
}

static void live(const char *hello, const char *hello_tls) {
  MuroClientConfig cfg;
  MuroClientResponse out;
  MuroClientHeader hs[4];
  pid_t hello_pid, echo_pid, redir_pid, path_pid, proxy_pid, loop_pid;
  int hello_port = 0, echo_port = 0, redir_port = 0, path_port = 0, proxy_port = 0, loop_port = 0;
  char url[256], proxy[64], ca[512];
  char dir[] = "/tmp/murocl-XXXXXX";
  int have_dir = 0;
  const uint8_t post_body[] = {'x', 'y', 'z'};
  const uint8_t abc[] = {'a', 'b', 'c'};

  cfg_init(&cfg);
  expect_i("bad method", xchg(&cfg, "GET\r\nX: y", "http://127.0.0.1:1/", NULL, 0, NULL, 0, &out),
           MURO_CLIENT_ERR_REQUEST);
  expect_i("bad method disp", out.disposition, 0);
  muro_client_response_free(&out);
  hs[0].name = "X-Bad";
  hs[0].value = "a\rb";
  expect_i("bad value", xchg(&cfg, "GET", "http://127.0.0.1:1/", hs, 1, NULL, 0, &out), MURO_CLIENT_ERR_REQUEST);
  expect_i("bad value disp", out.disposition, 0);
  muro_client_response_free(&out);

  hello_pid = start_hello(hello, &hello_port, NULL, NULL, NULL);
  expect(hello_pid > 0, "hello start");
  if (hello_pid > 0) {
    snprintf(url, sizeof url, "http://127.0.0.1:%d/", hello_port);
    expect_i("get", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect_i("get status", out.status, 200);
    expect_i("get proto", out.proto, 1);
    expect(body_is(&out, "hello\n"), "get body");
    expect_i("get disp", out.disposition, 2);
    expect_i("get retry", out.retry, 2);
    expect(out.verified == 1, "get verified");
    muro_client_response_free(&out);

    snprintf(url, sizeof url, "http://127.0.0.1:%d/echo", hello_port);
    expect_i("post", xchg(&cfg, "POST", url, NULL, 0, post_body, 3, &out), 0);
    expect(body_is(&out, "xyz"), "post echo");
    muro_client_response_free(&out);

    cfg.http2_prior = 1;
    snprintf(url, sizeof url, "http://127.0.0.1:%d/", hello_port);
    expect_i("h2c", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect_i("h2c proto", out.proto, 2);
    expect_i("h2c status", out.status, 200);
    expect(body_is(&out, "hello\n"), "h2c body");
    expect_i("h2c disp", out.disposition, 2);
    muro_client_response_free(&out);
    cfg.http2_prior = 0;
    stop_pid(hello_pid);
  }

  path_pid = start_srv(SRV_PATH, 0, &path_port);
  expect(path_pid > 0, "path server");
  if (path_pid > 0) {
    snprintf(url, sizeof url, "http://127.0.0.1:%d/chunk", path_port);
    expect_i("chunk", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_is(&out, "hello"), "chunk body");
    muro_client_response_free(&out);
    snprintf(url, sizeof url, "http://127.0.0.1:%d/close", path_port);
    expect_i("close", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_is(&out, "bye\n"), "close body");
    muro_client_response_free(&out);
    snprintf(url, sizeof url, "http://127.0.0.1:%d/head", path_port);
    expect_i("head", xchg(&cfg, "HEAD", url, NULL, 0, NULL, 0, &out), 0);
    expect_i("head status", out.status, 200);
    expect_i("head len", (long)out.body_len, 0);
    muro_client_response_free(&out);
    snprintf(url, sizeof url, "http://127.0.0.1:%d/cont", path_port);
    expect_i("cont", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect_i("cont status", out.status, 200);
    expect(body_is(&out, "go\n"), "cont body");
    muro_client_response_free(&out);
    snprintf(url, sizeof url, "http://127.0.0.1:%d/dir/page", path_port);
    expect_i("rel", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_is(&out, "landed\n"), "rel body");
    expect(out.final_url && strstr(out.final_url, "/dir/next"), "rel url");
    muro_client_response_free(&out);
    hs[0].name = "Authorization";
    hs[0].value = "secret";
    snprintf(url, sizeof url, "http://127.0.0.1:%d/a", path_port);
    expect_i("same", xchg(&cfg, "GET", url, hs, 1, NULL, 0, &out), 0);
    expect(body_is(&out, "secret"), "same origin auth");
    muro_client_response_free(&out);
    stop_pid(path_pid);
  }

  echo_pid = start_srv(SRV_ECHO, 0, &echo_port);
  redir_pid = echo_pid > 0 ? start_srv(SRV_REDIR, echo_port, &redir_port) : -1;
  expect(echo_pid > 0 && redir_pid > 0, "redir servers");
  if (echo_pid > 0 && redir_pid > 0) {
    snprintf(url, sizeof url, "http://user:pass@127.0.0.1:%d/switch", redir_port);
    hs[0].name = "Authorization";
    hs[0].value = "secret";
    hs[1].name = "Cookie";
    hs[1].value = "c=1";
    hs[2].name = "Proxy-Authorization";
    hs[2].value = "Basic eA==";
    hs[3].name = "X-Trace";
    hs[3].value = "keep";
    expect_i("302", xchg(&cfg, "POST", url, hs, 4, abc, 3, &out), 0);
    expect_i("302 status", out.status, 200);
    expect(body_has(&out, "GET "), "302 rewrote method");
    expect(!body_has(&out, "Authorization:"), "302 dropped auth");
    expect(!body_has(&out, "Cookie:"), "302 dropped cookie");
    expect(!body_has(&out, "Proxy-Authorization:"), "302 dropped proxy auth");
    expect(body_has(&out, "X-Trace: keep"), "302 kept trace");
    expect(!body_has(&out, "user:pass"), "302 no userinfo");
    expect(out.final_url && !strchr(out.final_url, '@'), "302 final url");
    muro_client_response_free(&out);

    snprintf(url, sizeof url, "http://127.0.0.1:%d/keep", redir_port);
    expect_i("307", xchg(&cfg, "POST", url, hs, 1, abc, 3, &out), 0);
    expect(body_has(&out, "POST "), "307 kept method");
    expect(body_has(&out, "abc"), "307 kept body");
    expect(!body_has(&out, "Authorization:"), "307 dropped auth");
    muro_client_response_free(&out);
  }
  if (redir_pid > 0) stop_pid(redir_pid);
  if (echo_pid > 0) stop_pid(echo_pid);

  loop_pid = start_srv(SRV_LOOP, 0, &loop_port);
  if (loop_pid > 0) {
    cfg.max_redirects = 1;
    snprintf(url, sizeof url, "http://127.0.0.1:%d/x", loop_port);
    expect_i("loop", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_REDIRECT);
    expect_i("loop status", out.status, 302);
    muro_client_response_free(&out);
    cfg.max_redirects = -1;
    stop_pid(loop_pid);
  }

  proxy_pid = start_srv(SRV_PROXY, 0, &proxy_port);
  hello_pid = start_hello(hello, &hello_port, NULL, NULL, NULL);
  expect(proxy_pid > 0 && hello_pid > 0, "proxy and hello");
  if (proxy_pid > 0 && hello_pid > 0) {
    snprintf(proxy, sizeof proxy, "http://127.0.0.1:%d", proxy_port);
    snprintf(url, sizeof url, "http://127.0.0.1:%d/", hello_port);
    cfg.proxy = proxy;
    cfg.no_proxy = "127.0.0.0/8";
    expect_i("noproxy", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_is(&out, "hello\n"), "noproxy direct");
    muro_client_response_free(&out);
    cfg.no_proxy = "10.0.0.0/8";
    expect_i("proxy", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_has(&out, "GET http://127.0.0.1:"), "proxy absolute");
    muro_client_response_free(&out);
    cfg.proxy = NULL;
    cfg.no_proxy = NULL;
  }
  if (hello_pid > 0) stop_pid(hello_pid);

  have_dir = mkdtemp(dir) != NULL;
  if (!have_dir) {
    expect(0, "mkdtemp");
  } else if (gen_certs(dir) != 0) {
    expect(0, "certs");
  } else {
    char ip_pem[512], ip_key[512], badip_pem[512], badip_key[512], dns_pem[512], dns_key[512];
    pid_t tp;
    int tp_port = 0;
    join3(ca, sizeof ca, dir, "ca.pem");
    join3(ip_pem, sizeof ip_pem, dir, "ip.pem");
    join3(ip_key, sizeof ip_key, dir, "ip.key");
    join3(badip_pem, sizeof badip_pem, dir, "badip.pem");
    join3(badip_key, sizeof badip_key, dir, "badip.key");
    join3(dns_pem, sizeof dns_pem, dir, "baddns.pem");
    join3(dns_key, sizeof dns_key, dir, "baddns.key");
    cfg.ca_file = ca;
    tp = start_hello(hello_tls, &tp_port, ip_pem, ip_key, NULL);
    expect(tp > 0, "tls hello");
    if (tp > 0) {
      snprintf(url, sizeof url, "https://127.0.0.1:%d/", tp_port);
      expect_i("ip match", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
      expect(out.verified == 1, "ip verified");
      expect_i("ip proto", out.proto, 2);
      expect(body_is(&out, "hello\n"), "ip body");
      muro_client_response_free(&out);
      cfg.alpn_http11_only = 1;
      expect_i("http11", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
      expect_i("http11 proto", out.proto, 1);
      expect(body_is(&out, "hello\n"), "http11 body");
      muro_client_response_free(&out);
      cfg.alpn_http11_only = 0;
      cfg.ca_file = NULL;
      expect_i("untrusted", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_TLS);
      expect_i("untrusted status", out.status, 0);
      expect_i("untrusted body", (long)out.body_len, 0);
      expect_i("untrusted disp", out.disposition, 0);
      muro_client_response_free(&out);
      cfg.ca_file = ca;
      stop_pid(tp);
    }
    tp = start_hello(hello_tls, &tp_port, badip_pem, badip_key, NULL);
    if (tp > 0) {
      snprintf(url, sizeof url, "https://127.0.0.1:%d/", tp_port);
      expect_i("ip mismatch", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_UNVERIFIED);
      expect_i("ip mismatch status", out.status, 0);
      expect_i("ip mismatch body", (long)out.body_len, 0);
      muro_client_response_free(&out);
      stop_pid(tp);
    } else {
      expect(0, "badip server");
    }
    tp = start_hello(hello_tls, &tp_port, dns_pem, dns_key, NULL);
    if (tp > 0) {
      snprintf(url, sizeof url, "https://localhost:%d/", tp_port);
      expect_i("dns mismatch", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_UNVERIFIED);
      expect_i("dns mismatch status", out.status, 0);
      muro_client_response_free(&out);
      stop_pid(tp);
    } else {
      expect(0, "baddns server");
    }
    if (proxy_pid > 0) {
      tp = start_hello(hello_tls, &tp_port, ip_pem, ip_key, NULL);
      if (tp > 0) {
        snprintf(proxy, sizeof proxy, "http://127.0.0.1:%d", proxy_port);
        snprintf(url, sizeof url, "https://127.0.0.1:%d/", tp_port);
        cfg.proxy = proxy;
        cfg.no_proxy = NULL;
        cfg.ca_file = ca;
        expect_i("connect", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
        expect(body_is(&out, "hello\n"), "connect body");
        expect(out.verified == 1, "connect verified");
        muro_client_response_free(&out);
        cfg.proxy = NULL;
        stop_pid(tp);
      }
    }
  }
  if (have_dir) {
    snprintf(url, sizeof url, "rm -rf '%s'", dir);
    if (system(url) != 0) expect(0, "cleanup");
  }
  if (proxy_pid > 0) stop_pid(proxy_pid);
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: test_client HELLO_BIN HELLO_TLS_BIN\n");
    return 2;
  }
  signal(SIGPIPE, SIG_IGN);
  books();
  live(argv[1], argv[2]);
  test_refused(argv[1]);
  if (fails) {
    fprintf(stderr, "%d failed\n", fails);
    return 1;
  }
  printf("ok\n");
  return 0;
}
