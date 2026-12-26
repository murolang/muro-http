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
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
  if (strstr(req, " /reset ")) {
    int one = 1, i, q = 0;
    struct linger lg;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    send_str(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial\n");
    for (i = 0; i < 50; i++) {
      q = 0;
      if (ioctl(c, TIOCOUTQ, &q) < 0 || q == 0) break;
      usleep(10000);
    }
    /* Let the client finish the headers and block in the body read. */
    usleep(150000);
    lg.l_onoff = 1;
    lg.l_linger = 0;
    setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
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

static void expect_msg(const char *what, const MuroClientResponse *o, const char *msg) {
  if (o->error_msg && msg && strcmp(o->error_msg, msg) == 0) return;
  fprintf(stderr, "FAIL %s msg %s\n", what, o->error_msg ? o->error_msg : "(null)");
  fails++;
}

enum {
  H2_WINDOW = 1,
  H2_RST_MID = 2,
  H2_LEN_SHORT = 3,
  H2_WU_OVER = 4,
  H2_GOAWAY = 5,
  H2_RST = 6,
  H2_HEAD = 7,
  H2_HEAD_DATA = 8,
  H2_204 = 9,
  H2_LONG_LOC = 10
};

enum { H2_BIG = 100000 };

static int h2_send_frame(int fd, uint64_t len, uint64_t ty, uint64_t flags, uint64_t sid, const uint8_t *p) {
  uint8_t hdr[9];
  uint64_t i;
  for (i = 0; i < 9; i++) hdr[i] = h2_encOctet(len, ty, flags, sid, i);
  if (sendn(fd, hdr, 9) < 0) return -1;
  if (len && p && sendn(fd, p, (size_t)len) < 0) return -1;
  return 0;
}

static int h2_recv_frame(int fd, uint8_t **out, size_t *outn) {
  uint8_t hdr[9];
  uint64_t n;
  uint8_t *f;
  if (recvn(fd, hdr, 9, 4000) < 0) return -1;
  n = h2_hdrLen(muro__slice_of(hdr, 9));
  if (n > 1024u * 1024u) return -1;
  f = (uint8_t *)malloc(9 + (size_t)n);
  if (!f) return -1;
  memcpy(f, hdr, 9);
  if (n && recvn(fd, f + 9, (size_t)n, 4000) < 0) {
    free(f);
    return -1;
  }
  *out = f;
  *outn = 9 + (size_t)n;
  return 0;
}

static void put_u31(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)((v >> 24) & 0x7f);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void allow_add(uint64_t *w, uint64_t inc) {
  if (inc > 0x7fffffffu - *w) *w = 0x7fffffffu;
  else *w += inc;
}

/* Indexed :status, then a literal content-length (static name 28) when clen is set. */
static size_t resp_block(uint8_t *dst, size_t cap, unsigned status_ix, const char *clen) {
  size_t n = 0, L;
  if (cap < 1 || status_ix < 1 || status_ix > 14) return 0;
  dst[n++] = (uint8_t)(0x80 | status_ix);
  if (!clen) return n;
  L = strlen(clen);
  if (L > 127 || n + 3 + L > cap) return 0;
  dst[n++] = 0x0f;
  dst[n++] = 13;
  dst[n++] = (uint8_t)L;
  memcpy(dst + n, clen, L);
  return n + L;
}

static int h2_send_block(int fd, const uint8_t *block, size_t n, int end_stream) {
  uint64_t fl = h2_flagEndHeaders();
  if (end_stream) fl |= h2_flagEndStream();
  return h2_send_frame(fd, n, (uint64_t)h2_muro__tag_FrameType_ftHeaders, fl, 1, block);
}

static int h2_send_data(int fd, const uint8_t *p, size_t n, uint64_t *allow_c, uint64_t *allow_s) {
  size_t off = 0;
  if (!n) return h2_send_frame(fd, 0, (uint64_t)h2_muro__tag_FrameType_ftData, h2_flagEndStream(), 1, NULL);
  while (off < n) {
    uint64_t room = *allow_c < *allow_s ? *allow_c : *allow_s;
    size_t chunk;
    int last;
    if (room > 16384) room = 16384;
    if (!room) {
      uint8_t *fr = NULL;
      size_t fn = 0;
      uint64_t ty, flags, sid, plen;
      if (h2_recv_frame(fd, &fr, &fn) < 0) return -1;
      ty = h2_hdrType(muro__slice_of(fr, 9));
      flags = h2_hdrFlags(muro__slice_of(fr, 9));
      sid = h2_hdrSid(muro__slice_of(fr, 9));
      plen = h2_hdrLen(muro__slice_of(fr, 9));
      if (ty == (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate && plen >= 4) {
        uint64_t inc = h2_be31(fr[9], fr[10], fr[11], fr[12]);
        if (sid == 0) allow_add(allow_c, inc);
        else if (sid == 1) allow_add(allow_s, inc);
      }
      (void)flags;
      free(fr);
      continue;
    }
    chunk = n - off;
    if ((uint64_t)chunk > room) chunk = (size_t)room;
    last = off + chunk == n;
    if (h2_send_frame(fd, chunk, (uint64_t)h2_muro__tag_FrameType_ftData, last ? h2_flagEndStream() : 0, 1,
                      p + off) < 0)
      return -1;
    *allow_c -= chunk;
    *allow_s -= chunk;
    off += chunk;
  }
  return 0;
}

static int h2_data_off(uint64_t flags, const uint8_t *p, uint64_t plen, size_t *off, size_t *n) {
  size_t o = 0, pad = 0;
  if (flags & h2_flagPadded()) {
    if (plen < 1) return -1;
    pad = p[0];
    o = 1;
  }
  if (o + pad > (size_t)plen) return -1;
  *off = o;
  *n = (size_t)plen - o - pad;
  return 0;
}

static void h2_serve(int fd, int mode, int arg) {
  uint8_t pre[24];
  uint8_t *req = NULL;
  size_t req_got = 0;
  int req_end = 0, saw_headers = 0, frames;
  uint64_t allow_c = 65535, allow_s = 65535;
  if (recvn(fd, pre, 24, 4000) < 0 || memcmp(pre, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) != 0) return;
  if (mode == H2_WINDOW) {
    uint8_t set[6] = {0x00, 0x04, 0x00, 0x00, 0x40, 0x00};
    req = (uint8_t *)malloc(H2_BIG);
    if (!req) return;
    if (h2_send_frame(fd, 6, (uint64_t)h2_muro__tag_FrameType_ftSettings, 0, 0, set) < 0) {
      free(req);
      return;
    }
  } else if (mode == H2_WU_OVER) {
    uint8_t blob[13 + 13];
    uint8_t wu[4];
    uint64_t i;
    put_u31(wu, 0x7fffffffu);
    for (i = 0; i < 9; i++)
      blob[i] = h2_encOctet(0, (uint64_t)h2_muro__tag_FrameType_ftSettings, 0, 0, i);
    for (i = 0; i < 9; i++)
      blob[9 + i] = h2_encOctet(4, (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate, 0, 0, i);
    memcpy(blob + 18, wu, 4);
    if (sendn(fd, blob, 22) < 0) return;
  } else if (h2_send_frame(fd, 0, (uint64_t)h2_muro__tag_FrameType_ftSettings, 0, 0, NULL) < 0) {
    return;
  }
  for (frames = 0; frames < 10000 && !req_end; frames++) {
    uint8_t *fr = NULL;
    size_t fn = 0, off = 0, pn = 0;
    uint64_t ty, flags, sid, plen;
    if (mode != H2_WINDOW && mode != H2_WU_OVER && saw_headers) break;
    if (h2_recv_frame(fd, &fr, &fn) < 0) break;
    ty = h2_hdrType(muro__slice_of(fr, 9));
    flags = h2_hdrFlags(muro__slice_of(fr, 9));
    sid = h2_hdrSid(muro__slice_of(fr, 9));
    plen = h2_hdrLen(muro__slice_of(fr, 9));
    if (ty == (uint64_t)h2_muro__tag_FrameType_ftSettings && (flags & h2_flagAck()) == 0) {
      (void)h2_send_frame(fd, 0, (uint64_t)h2_muro__tag_FrameType_ftSettings, h2_flagAck(), 0, NULL);
    } else if (ty == (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate && plen >= 4) {
      uint64_t inc = h2_be31(fr[9], fr[10], fr[11], fr[12]);
      if (sid == 0) allow_add(&allow_c, inc);
      else if (sid == 1) allow_add(&allow_s, inc);
    } else if (ty == (uint64_t)h2_muro__tag_FrameType_ftHeaders && sid == 1) {
      saw_headers = 1;
      if (flags & h2_flagEndStream()) req_end = 1;
    } else if (ty == (uint64_t)h2_muro__tag_FrameType_ftData && sid == 1) {
      if (h2_data_off(flags, fr + 9, plen, &off, &pn) == 0) {
        if (req && req_got < H2_BIG) {
          size_t take = pn;
          if (take > H2_BIG - req_got) take = H2_BIG - req_got;
          memcpy(req + req_got, fr + 9 + off, take);
        }
        req_got += pn;
      }
      if (mode == H2_WINDOW && plen) {
        uint8_t wu[4];
        put_u31(wu, plen);
        (void)h2_send_frame(fd, 4, (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate, 0, 0, wu);
        (void)h2_send_frame(fd, 4, (uint64_t)h2_muro__tag_FrameType_ftWindowUpdate, 0, 1, wu);
      }
      if (flags & h2_flagEndStream()) req_end = 1;
    }
    free(fr);
    if (mode == H2_WU_OVER) continue;
    if (mode != H2_WINDOW && saw_headers) break;
    if (mode == H2_WINDOW && req_end) break;
  }
  if (mode == H2_WINDOW && req && req_end && req_got >= H2_BIG) {
    uint8_t block[32];
    size_t bn = resp_block(block, sizeof block, 8, "100000");
    if (bn && h2_send_block(fd, block, bn, 0) == 0) (void)h2_send_data(fd, req, H2_BIG, &allow_c, &allow_s);
  } else if (mode == H2_RST_MID && saw_headers) {
    uint8_t block[32], rst[4];
    size_t bn = resp_block(block, sizeof block, 8, "100");
    const uint8_t ten[] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9'};
    put_u32(rst, 8);
    if (bn && h2_send_block(fd, block, bn, 0) == 0 &&
        h2_send_frame(fd, sizeof ten, (uint64_t)h2_muro__tag_FrameType_ftData, 0, 1, ten) == 0)
      (void)h2_send_frame(fd, 4, (uint64_t)h2_muro__tag_FrameType_ftRstStream, 0, 1, rst);
  } else if (mode == H2_LEN_SHORT && saw_headers) {
    uint8_t block[32];
    size_t bn = resp_block(block, sizeof block, 8, "5");
    const uint8_t hi[] = {'h', 'i'};
    if (bn && h2_send_block(fd, block, bn, 0) == 0)
      (void)h2_send_frame(fd, 2, (uint64_t)h2_muro__tag_FrameType_ftData, h2_flagEndStream(), 1, hi);
  } else if (mode == H2_GOAWAY && saw_headers) {
    uint8_t p[8];
    memset(p, 0, sizeof p);
    put_u31(p, (uint64_t)arg);
    (void)h2_send_frame(fd, 8, (uint64_t)h2_muro__tag_FrameType_ftGoaway, 0, 0, p);
  } else if (mode == H2_RST && saw_headers) {
    uint8_t p[4];
    put_u32(p, (uint64_t)arg);
    (void)h2_send_frame(fd, 4, (uint64_t)h2_muro__tag_FrameType_ftRstStream, 0, 1, p);
  } else if (mode == H2_HEAD && saw_headers) {
    uint8_t block[32];
    size_t bn = resp_block(block, sizeof block, 8, "5");
    if (bn) (void)h2_send_block(fd, block, bn, 1);
  } else if (mode == H2_HEAD_DATA && saw_headers) {
    uint8_t block[32];
    size_t bn = resp_block(block, sizeof block, 8, "1");
    if (bn && h2_send_block(fd, block, bn, 0) == 0)
      (void)h2_send_frame(fd, 1, (uint64_t)h2_muro__tag_FrameType_ftData, h2_flagEndStream(), 1,
                          (const uint8_t *)"x");
  } else if (mode == H2_204 && saw_headers) {
    uint8_t block[32];
    size_t bn = resp_block(block, sizeof block, 9, "4");
    if (bn) (void)h2_send_block(fd, block, bn, 1);
  } else if (mode == H2_LONG_LOC && saw_headers) {
    enum { LOC_N = 9001 };
    uint8_t *block = (uint8_t *)malloc(16 + LOC_N);
    size_t n = 0, rem;
    if (block) {
      block[n++] = 0x08;
      block[n++] = 0x03;
      block[n++] = '3';
      block[n++] = '0';
      block[n++] = '2';
      block[n++] = 0x0f;
      block[n++] = 31;
      block[n++] = 0x7f;
      rem = (size_t)LOC_N - 127;
      block[n++] = (uint8_t)((rem & 0x7f) | 0x80);
      block[n++] = (uint8_t)(rem >> 7);
      block[n++] = '/';
      memset(block + n, 'a', LOC_N - 1);
      n += LOC_N - 1;
      (void)h2_send_block(fd, block, n, 1);
      free(block);
    }
  }
  free(req);
}

/* Half-close, then drop bytes the client still sends. close() with unread
   data aborts the TCP connection and can discard the RST_STREAM just written. */
static void h2_close(int fd) {
  uint8_t buf[2048];
  struct pollfd p;
  int i;
  shutdown(fd, SHUT_WR);
  p.fd = fd;
  p.events = POLLIN;
  for (i = 0; i < 8; i++) {
    ssize_t n;
    int pr = poll(&p, 1, i == 0 ? 20 : 0);
    if (pr < 0 && errno == EINTR) {
      i--;
      continue;
    }
    if (pr <= 0) break;
    n = recv(fd, buf, sizeof buf, 0);
    if (n < 0 && errno == EINTR) {
      i--;
      continue;
    }
    if (n <= 0) break;
  }
  close(fd);
}

static pid_t start_h2(int mode, int arg, int *port) {
  int sp[2], lfd, self = 0;
  pid_t pid;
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
    int n, one = 1;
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
      setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
      h2_serve(c, mode, arg);
      h2_close(c);
      break;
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

static void h2_one(int mode, int arg, const char *name, const char *method, const void *body, size_t blen,
                   int want_err, int want_status, int want_disp, const char *want_msg, long want_blen) {
  int port = 0;
  pid_t pid = start_h2(mode, arg, &port);
  MuroClientConfig cfg;
  MuroClientResponse out;
  char url[64];
  expect(pid > 0 && port > 0, name);
  if (pid <= 0 || port <= 0) return;
  cfg_init(&cfg);
  cfg.http2_prior = 1;
  snprintf(url, sizeof url, "http://127.0.0.1:%d/x", port);
  expect_i(name, xchg(&cfg, method, url, NULL, 0, body, blen, &out), want_err);
  if (want_status >= 0) expect_i(name, out.status, want_status);
  expect_i(name, out.disposition, want_disp);
  if (want_msg) expect_msg(name, &out, want_msg);
  if (want_blen >= 0) expect_i(name, (long)out.body_len, want_blen);
  muro_client_response_free(&out);
  stop_pid(pid);
}

static void h2_peer_tests(void) {
  uint8_t *big = (uint8_t *)malloc(H2_BIG);
  size_t i;
  int port = 0;
  pid_t pid;
  MuroClientConfig cfg;
  MuroClientResponse out;
  char url[64];
  expect(big != NULL, "h2 window alloc");
  if (big) {
    for (i = 0; i < H2_BIG; i++) big[i] = (uint8_t)(i * 17u + 3u);
    pid = start_h2(H2_WINDOW, 0, &port);
    expect(pid > 0 && port > 0, "h2 window server");
    if (pid > 0 && port > 0) {
      cfg_init(&cfg);
      cfg.http2_prior = 1;
      snprintf(url, sizeof url, "http://127.0.0.1:%d/echo", port);
      expect_i("h2 window", xchg(&cfg, "POST", url, NULL, 0, big, H2_BIG, &out), 0);
      expect_i("h2 window status", out.status, 200);
      expect_i("h2 window proto", out.proto, 2);
      expect_i("h2 window disp", out.disposition, 2);
      expect_i("h2 window len", (long)out.body_len, H2_BIG);
      expect(out.body && memcmp(out.body, big, H2_BIG) == 0, "h2 window body");
      muro_client_response_free(&out);
      stop_pid(pid);
    }
    free(big);
  }
  h2_one(H2_RST_MID, 0, "h2 rst mid", "GET", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, 200, 2, "rst_stream", 10);
  h2_one(H2_LEN_SHORT, 0, "h2 len short", "GET", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, 200, 2, "content-length", 2);
  h2_one(H2_WU_OVER, 0, "h2 wu over", "GET", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, -1, 0, "flow control", -1);
  h2_one(H2_GOAWAY, 0, "h2 goaway below", "GET", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, -1, 0, "goaway", -1);
  h2_one(H2_GOAWAY, 1, "h2 goaway equal", "GET", NULL, 0, MURO_CLIENT_ERR_CLOSED, -1, 1, "reading frame", -1);
  h2_one(H2_GOAWAY, 5, "h2 goaway above", "GET", NULL, 0, MURO_CLIENT_ERR_CLOSED, -1, 1, "reading frame", -1);
  h2_one(H2_RST, 7, "h2 rst refused", "GET", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, -1, 0, "rst_stream", -1);
  h2_one(H2_RST, 2, "h2 rst internal", "GET", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, -1, 1, "rst_stream", -1);
  h2_one(H2_RST, 8, "h2 rst cancel", "GET", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, -1, 1, "rst_stream", -1);
  h2_one(H2_HEAD, 0, "h2 head", "HEAD", NULL, 0, 0, 200, 2, NULL, 0);
  h2_one(H2_HEAD_DATA, 0, "h2 head data", "HEAD", NULL, 0, MURO_CLIENT_ERR_PROTOCOL, 200, 2, "response data", -1);
  h2_one(H2_204, 0, "h2 204", "GET", NULL, 0, 0, 204, 2, NULL, 0);
  pid = start_h2(H2_LONG_LOC, 0, &port);
  expect(pid > 0 && port > 0, "h2 long loc server");
  if (pid > 0 && port > 0) {
    size_t hi;
    int saw = 0;
    cfg_init(&cfg);
    cfg.http2_prior = 1;
    snprintf(url, sizeof url, "http://127.0.0.1:%d/x", port);
    expect_i("h2 long loc", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect_i("h2 long loc status", out.status, 302);
    expect(out.final_url && strstr(out.final_url, "/x"), "h2 long loc url");
    for (hi = 0; hi < out.header_count; hi++) {
      if (out.header_names[hi] && out.header_values[hi] && strcmp(out.header_names[hi], "location") == 0 &&
          strlen(out.header_values[hi]) >= 8192)
        saw = 1;
    }
    expect(saw, "h2 long loc value");
    muro_client_response_free(&out);
    stop_pid(pid);
  }
}

enum { PK_KEEP = 1, PK_CLOSE = 2, PK_DELIM = 3, PK_HOLD = 4, PK_MIRROR = 5 };

typedef struct {
  pid_t pid;
  int port;
  int ev;
  int cmd;
  int acc, closed, bad, idle, dropped, plain;
} PSrv;

static void ev_byte(int fd, char b) {
  ssize_t w;
  if (fd < 0) return;
  do {
    w = write(fd, &b, 1);
  } while (w < 0 && errno == EINTR);
}

static int hdr_closes(const char *req) {
  return strstr(req, "Connection: close") != NULL || strstr(req, "connection: close") != NULL;
}

static int pool_read(int fd, char *buf, size_t cap, size_t *outn) {
  size_t n = 0;
  struct timeval tv;
  tv.tv_sec = 30;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  while (n + 1 < cap) {
    char *end;
    ssize_t r = recv(fd, buf + n, cap - 1 - n, 0);
    long cl = -1;
    size_t head;
    if (r < 0 && errno == EINTR) continue;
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

static void reply_keep(int fd, const char *status, const char *extra, const char *body) {
  char hdr[1024];
  size_t bl = body ? strlen(body) : 0;
  int n = snprintf(hdr, sizeof hdr, "HTTP/1.1 %s\r\n%sContent-Length: %zu\r\n\r\n", status, extra ? extra : "",
                   bl);
  if (n > 0) sendn(fd, hdr, (size_t)n);
  if (bl) sendn(fd, body, bl);
}

static void close_except(int a, int b, int c, int d) {
  int fd, max = (int)sysconf(_SC_OPEN_MAX);
  if (max < 32 || max > 4096) max = 4096;
  for (fd = 3; fd < max; fd++) {
    if (fd == a || fd == b || fd == c || fd == d) continue;
    close(fd);
  }
}

static void serve_pool_conn(int c, int mode, int self, const char *loc, int ev, int cmd) {
  char req[8192];
  size_t n = 0;
  if (mode == PK_HOLD) {
    if (pool_read(c, req, sizeof req, &n) < 0) {
      ev_byte(ev, 'C');
      close(c);
      return;
    }
    if (hdr_closes(req)) ev_byte(ev, 'X');
    reply_keep(c, "200 OK", "", "held");
    ev_byte(ev, 'I');
    {
      char b = 0;
      while (read(cmd, &b, 1) < 0 && errno == EINTR) {
      }
    }
    {
      struct linger lg;
      lg.l_onoff = 1;
      lg.l_linger = 0;
      setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    }
    close(c);
    ev_byte(ev, 'D');
    return;
  }
  for (;;) {
    const char *body;
    n = 0;
    if (pool_read(c, req, sizeof req, &n) < 0) {
      ev_byte(ev, 'C');
      close(c);
      return;
    }
    if (hdr_closes(req)) ev_byte(ev, 'X');
    if (mode == PK_MIRROR) {
      if (strncmp(req, "GET http://", 11) != 0) ev_byte(ev, 'O');
      reply_keep(c, "200 OK", "", "via-proxy\n");
      continue;
    }
    if (mode == PK_CLOSE) {
      send_str(c, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbye");
      close(c);
      return;
    }
    if (mode == PK_DELIM) {
      send_str(c, "HTTP/1.1 200 OK\r\n\r\nbye");
      close(c);
      return;
    }
    if (strstr(req, " /chunk ")) {
      send_str(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
      continue;
    }
    if (strstr(req, " /page ")) {
      char extra[160];
      snprintf(extra, sizeof extra, "Location: http://127.0.0.1:%d/next\r\n", self);
      reply_keep(c, "302 Found", extra, "");
      continue;
    }
    if (strstr(req, " /next ")) {
      reply_keep(c, "200 OK", "", "landed");
      continue;
    }
    if (strstr(req, " /go ") && loc) {
      char extra[320];
      snprintf(extra, sizeof extra, "Location: %s\r\n", loc);
      reply_keep(c, "302 Found", extra, "");
      continue;
    }
    body = "here";
    if (strstr(req, " /one ")) body = "one";
    else if (strstr(req, " /two ")) body = "two";
    else if (!strstr(req, " /plain ")) body = "no";
    reply_keep(c, body[0] == 'n' && body[1] == 'o' && body[2] == 0 ? "404 Not Found" : "200 OK", "", body);
  }
}

static void note_byte(PSrv *s, char b) {
  if (b == 'A') s->acc++;
  else if (b == 'C') s->closed++;
  else if (b == 'X') s->bad++;
  else if (b == 'I') s->idle++;
  else if (b == 'D') s->dropped++;
  else if (b == 'O') s->plain++;
}

static void collect(PSrv *s, int ms) {
  struct pollfd p;
  char buf[128];
  if (!s || s->ev < 0) return;
  p.fd = s->ev;
  p.events = POLLIN;
  if (poll(&p, 1, ms) <= 0) return;
  for (;;) {
    ssize_t n = read(s->ev, buf, sizeof buf);
    int i;
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return;
    for (i = 0; i < (int)n; i++) note_byte(s, buf[i]);
    p.events = POLLIN;
    if (poll(&p, 1, 0) <= 0) return;
  }
}

static void wait_ge(PSrv *s, int *field, int want, int ms) {
  int left = ms;
  while (*field < want && left > 0) {
    int slice = left > 20 ? 20 : left;
    collect(s, slice);
    left -= slice;
  }
}

static int start_pool(int mode, const char *loc, PSrv *s) {
  int pp[2], ev[2], cmd[2];
  int lfd, self = 0;
  pid_t pid;
  memset(s, 0, sizeof *s);
  s->pid = -1;
  s->ev = -1;
  s->cmd = -1;
  if (pipe(pp) < 0) return -1;
  if (pipe(ev) < 0) {
    close(pp[0]);
    close(pp[1]);
    return -1;
  }
  if (pipe(cmd) < 0) {
    close(pp[0]);
    close(pp[1]);
    close(ev[0]);
    close(ev[1]);
    return -1;
  }
  lfd = listen_local(&self);
  if (lfd < 0) {
    close(pp[0]);
    close(pp[1]);
    close(ev[0]);
    close(ev[1]);
    close(cmd[0]);
    close(cmd[1]);
    return -1;
  }
  pid = fork();
  if (pid < 0) {
    close(lfd);
    close(pp[0]);
    close(pp[1]);
    close(ev[0]);
    close(ev[1]);
    close(cmd[0]);
    close(cmd[1]);
    return -1;
  }
  if (pid == 0) {
    char line[64];
    int n;
    signal(SIGPIPE, SIG_IGN);
    close(pp[0]);
    close(ev[0]);
    close(cmd[1]);
    close_except(lfd, pp[1], ev[1], cmd[0]);
    n = snprintf(line, sizeof line, "listening 127.0.0.1 %d\n", self);
    if (n > 0) {
      ssize_t w = write(pp[1], line, (size_t)n);
      (void)w;
    }
    close(pp[1]);
    for (;;) {
      int c = accept(lfd, NULL, NULL);
      if (c < 0) {
        if (errno == EINTR) continue;
        break;
      }
      ev_byte(ev[1], 'A');
      serve_pool_conn(c, mode, self, loc, ev[1], cmd[0]);
    }
    _exit(0);
  }
  close(lfd);
  close(pp[1]);
  close(ev[1]);
  close(cmd[0]);
  s->port = read_port_line(pp[0]);
  close(pp[0]);
  if (s->port < 0) {
    close(ev[0]);
    close(cmd[1]);
    stop_pid(pid);
    return -1;
  }
  {
    int fl = fcntl(ev[0], F_GETFL, 0);
    if (fl >= 0) fcntl(ev[0], F_SETFL, fl | O_NONBLOCK);
  }
  s->pid = pid;
  s->ev = ev[0];
  s->cmd = cmd[1];
  return 0;
}

static void stop_psrv(PSrv *s) {
  if (!s) return;
  if (s->pid > 0) stop_pid(s->pid);
  if (s->ev >= 0) close(s->ev);
  if (s->cmd >= 0) close(s->cmd);
  s->pid = -1;
  s->ev = -1;
  s->cmd = -1;
}

static int pool_get(MuroClientConfig *cfg, int port, const char *path, MuroClientResponse *out) {
  char url[128];
  snprintf(url, sizeof url, "http://127.0.0.1:%d%s", port, path);
  return xchg(cfg, "GET", url, NULL, 0, NULL, 0, out);
}

static void pool_tests(void) {
  MuroClientConfig cfg;
  MuroClientResponse out;
  PSrv keep, closed, delim, chunk, same, origin, other, hold;
  PSrv many[MURO_CLIENT_POOL_MAX + 1];
  char loc[128];
  int i;
  cfg_init(&cfg);
  muro_client_pool_flush();
  memset(&keep, 0, sizeof keep);
  keep.pid = keep.ev = keep.cmd = -1;
  closed = delim = chunk = same = origin = other = hold = keep;

  if (start_pool(PK_KEEP, NULL, &keep) < 0) {
    expect(0, "pool keep start");
  } else {
    expect_i("reuse one", pool_get(&cfg, keep.port, "/one", &out), 0);
    expect(body_is(&out, "one"), "reuse one body");
    expect_i("reuse proto", out.proto, 1);
    muro_client_response_free(&out);
    expect_i("reuse two", pool_get(&cfg, keep.port, "/two", &out), 0);
    expect(body_is(&out, "two"), "reuse two body");
    muro_client_response_free(&out);
    collect(&keep, 200);
    expect_i("reuse accepts", keep.acc, 1);
    expect_i("reuse no close header", keep.bad, 0);
    expect_i("reuse still open", keep.closed, 0);
    stop_psrv(&keep);
  }

  muro_client_pool_flush();
  if (start_pool(PK_CLOSE, NULL, &closed) < 0) {
    expect(0, "pool close start");
  } else {
    expect_i("peer close 1", pool_get(&cfg, closed.port, "/one", &out), 0);
    expect(body_is(&out, "bye"), "peer close body");
    muro_client_response_free(&out);
    expect_i("peer close 2", pool_get(&cfg, closed.port, "/two", &out), 0);
    expect(body_is(&out, "bye"), "peer close body 2");
    muro_client_response_free(&out);
    collect(&closed, 200);
    expect_i("peer close accepts", closed.acc, 2);
    stop_psrv(&closed);
  }

  muro_client_pool_flush();
  if (start_pool(PK_DELIM, NULL, &delim) < 0) {
    expect(0, "pool delim start");
  } else {
    expect_i("delim 1", pool_get(&cfg, delim.port, "/one", &out), 0);
    expect(body_is(&out, "bye"), "delim body");
    muro_client_response_free(&out);
    expect_i("delim 2", pool_get(&cfg, delim.port, "/two", &out), 0);
    expect(body_is(&out, "bye"), "delim body 2");
    muro_client_response_free(&out);
    collect(&delim, 200);
    expect_i("delim accepts", delim.acc, 2);
    stop_psrv(&delim);
  }

  muro_client_pool_flush();
  if (start_pool(PK_KEEP, NULL, &chunk) < 0) {
    expect(0, "pool chunk start");
  } else {
    expect_i("chunk reuse 1", pool_get(&cfg, chunk.port, "/chunk", &out), 0);
    expect(body_is(&out, "hello"), "chunk reuse body");
    muro_client_response_free(&out);
    expect_i("chunk reuse 2", pool_get(&cfg, chunk.port, "/chunk", &out), 0);
    expect(body_is(&out, "hello"), "chunk reuse body 2");
    muro_client_response_free(&out);
    collect(&chunk, 200);
    expect_i("chunk accepts", chunk.acc, 1);
    expect_i("chunk no close header", chunk.bad, 0);
    stop_psrv(&chunk);
  }

  muro_client_pool_flush();
  if (start_pool(PK_KEEP, NULL, &same) < 0) {
    expect(0, "pool same start");
  } else {
    expect_i("same origin", pool_get(&cfg, same.port, "/page", &out), 0);
    expect(body_is(&out, "landed"), "same origin body");
    expect_i("same origin status", out.status, 200);
    muro_client_response_free(&out);
    collect(&same, 200);
    expect_i("same origin accepts", same.acc, 1);
    stop_psrv(&same);
  }

  muro_client_pool_flush();
  if (start_pool(PK_KEEP, NULL, &other) < 0) {
    expect(0, "pool other start");
  } else {
    snprintf(loc, sizeof loc, "http://127.0.0.1:%d/plain", other.port);
    if (start_pool(PK_KEEP, loc, &origin) < 0) {
      expect(0, "pool origin start");
    } else {
      expect_i("cross origin", pool_get(&cfg, origin.port, "/go", &out), 0);
      expect(body_is(&out, "here"), "cross origin body");
      muro_client_response_free(&out);
      expect_i("cross again origin", pool_get(&cfg, origin.port, "/plain", &out), 0);
      expect(body_is(&out, "here"), "cross again origin body");
      muro_client_response_free(&out);
      expect_i("cross again other", pool_get(&cfg, other.port, "/plain", &out), 0);
      expect(body_is(&out, "here"), "cross again other body");
      muro_client_response_free(&out);
      collect(&origin, 200);
      collect(&other, 200);
      expect_i("cross origin accepts", origin.acc, 1);
      expect_i("cross other accepts", other.acc, 1);
      stop_psrv(&origin);
    }
    stop_psrv(&other);
  }

  muro_client_pool_flush();
  if (start_pool(PK_HOLD, NULL, &hold) < 0) {
    expect(0, "pool hold start");
  } else {
    expect_i("stale first", pool_get(&cfg, hold.port, "/plain", &out), 0);
    expect(body_is(&out, "held"), "stale first body");
    muro_client_response_free(&out);
    wait_ge(&hold, &hold.idle, 1, 1000);
    expect_i("stale idle", hold.idle, 1);
    ev_byte(hold.cmd, 'D');
    wait_ge(&hold, &hold.dropped, 1, 1000);
    expect_i("stale dropped", hold.dropped, 1);
    usleep(50000);
    expect_i("stale second", pool_get(&cfg, hold.port, "/plain", &out), 0);
    expect(body_is(&out, "held"), "stale second body");
    muro_client_response_free(&out);
    collect(&hold, 200);
    expect_i("stale accepts", hold.acc, 2);
    stop_psrv(&hold);
  }

  muro_client_pool_flush();
  for (i = 0; i < MURO_CLIENT_POOL_MAX + 1; i++) {
    if (start_pool(PK_KEEP, NULL, &many[i]) < 0) {
      expect(0, "pool bound start");
      many[i].pid = -1;
    }
  }
  for (i = 0; i < MURO_CLIENT_POOL_MAX + 1; i++) {
    if (many[i].pid <= 0) continue;
    expect_i("bound get", pool_get(&cfg, many[i].port, "/plain", &out), 0);
    expect(body_is(&out, "here"), "bound body");
    muro_client_response_free(&out);
  }
  wait_ge(&many[0], &many[0].closed, 1, 1000);
  expect_i("bound evicted", many[0].closed, 1);
  for (i = 1; i < MURO_CLIENT_POOL_MAX + 1; i++) {
    if (many[i].pid <= 0) continue;
    collect(&many[i], 50);
    expect_i("bound kept", many[i].closed, 0);
  }
  if (many[0].pid > 0) {
    expect_i("bound replaced", pool_get(&cfg, many[0].port, "/plain", &out), 0);
    expect(body_is(&out, "here"), "bound replaced body");
    muro_client_response_free(&out);
    collect(&many[0], 200);
    expect_i("bound replaced accepts", many[0].acc, 2);
  }
  for (i = 0; i < MURO_CLIENT_POOL_MAX + 1; i++) stop_psrv(&many[i]);
  muro_client_pool_flush();
  {
    PSrv mirror;
    char purl[64], aurl[64], durl[160];
    if (start_pool(PK_MIRROR, NULL, &mirror) < 0) {
      expect(0, "alias proxy start");
    } else {
      snprintf(purl, sizeof purl, "http://127.0.0.1:%d", mirror.port);
      snprintf(aurl, sizeof aurl, "http://127.0.0.1:9/");
      snprintf(durl, sizeof durl, "http://127.0.0.1|9|127.0.0.1:%d/", mirror.port);
      cfg.proxy = purl;
      cfg.no_proxy = NULL;
      expect_i("alias via 1", xchg(&cfg, "GET", aurl, NULL, 0, NULL, 0, &out), 0);
      expect(body_is(&out, "via-proxy\n"), "alias via body");
      muro_client_response_free(&out);
      expect_i("alias via 2", xchg(&cfg, "GET", aurl, NULL, 0, NULL, 0, &out), 0);
      expect(body_is(&out, "via-proxy\n"), "alias via body 2");
      muro_client_response_free(&out);
      collect(&mirror, 200);
      expect_i("alias proxy accepts", mirror.acc, 1);
      expect_i("alias no origin form", mirror.plain, 0);
      cfg.proxy = NULL;
      expect_i("alias direct", xchg(&cfg, "GET", durl, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_CONNECT);
      muro_client_response_free(&out);
      collect(&mirror, 200);
      expect_i("alias accepts stay", mirror.acc, 1);
      expect_i("alias origin form stay", mirror.plain, 0);
      stop_psrv(&mirror);
    }
    cfg.proxy = NULL;
    cfg.no_proxy = NULL;
  }
  muro_client_pool_flush();
}

typedef struct {
  pid_t pid;
  int port;
  int ev;
  int acc, connects;
} TSrv;

static void serve_tunnel(int c, int ev) {
  char req[8192], host[256];
  char *sp, *col;
  size_t n = 0, hn;
  int port, up;
  ev_byte(ev, 'A');
  if (read_http(c, req, sizeof req, &n) < 0) return;
  if (strncmp(req, "CONNECT ", 8) != 0) return;
  ev_byte(ev, 'K');
  sp = strchr(req + 8, ' ');
  if (!sp) return;
  hn = (size_t)(sp - (req + 8));
  if (hn == 0 || hn >= sizeof host) return;
  memcpy(host, req + 8, hn);
  host[hn] = 0;
  col = strrchr(host, ':');
  if (!col || col == host) return;
  port = atoi(col + 1);
  *col = 0;
  if (port <= 0) return;
  up = tcp_to(host, port);
  if (up < 0) return;
  if (send_str(c, "HTTP/1.1 200 Connection Established\r\n\r\n") < 0) {
    close(up);
    return;
  }
  relay(c, up);
  close(up);
}

static void tunnel_loop(int lfd, int ev, int pp, int self) {
  char line[64];
  int n = snprintf(line, sizeof line, "listening 127.0.0.1 %d\n", self);
  if (n > 0) {
    ssize_t w = write(pp, line, (size_t)n);
    (void)w;
  }
  close(pp);
  for (;;) {
    int c = accept(lfd, NULL, NULL);
    pid_t kid;
    if (c < 0) {
      if (errno == EINTR) continue;
      break;
    }
    kid = fork();
    if (kid < 0) {
      close(c);
      continue;
    }
    if (kid == 0) {
      close(lfd);
      serve_tunnel(c, ev);
      close(c);
      _exit(0);
    }
    close(c);
  }
  _exit(0);
}

static void stop_group(pid_t pid) {
  int st = 0, i;
  if (pid <= 0) return;
  kill(-pid, SIGTERM);
  kill(pid, SIGTERM);
  for (i = 0; i < 50; i++) {
    if (waitpid(pid, &st, WNOHANG) == pid) return;
    usleep(20000);
  }
  kill(-pid, SIGKILL);
  kill(pid, SIGKILL);
  waitpid(pid, &st, 0);
}

static void note_tun(TSrv *s, char b) {
  if (b == 'A') s->acc++;
  else if (b == 'K') s->connects++;
}

static void collect_tun(TSrv *s, int ms) {
  struct pollfd p;
  char buf[128];
  if (!s || s->ev < 0) return;
  p.fd = s->ev;
  p.events = POLLIN;
  if (poll(&p, 1, ms) <= 0) return;
  for (;;) {
    ssize_t n = read(s->ev, buf, sizeof buf);
    int i;
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return;
    for (i = 0; i < (int)n; i++) note_tun(s, buf[i]);
    p.events = POLLIN;
    if (poll(&p, 1, 0) <= 0) return;
  }
}

static void stop_tsrv(TSrv *s) {
  if (!s) return;
  if (s->pid > 0) stop_group(s->pid);
  if (s->ev >= 0) close(s->ev);
  s->pid = -1;
  s->ev = -1;
}

static int start_tunnel(TSrv *s) {
  int pp[2], ev[2];
  int lfd, self = 0;
  pid_t pid;
  memset(s, 0, sizeof *s);
  s->pid = -1;
  s->ev = -1;
  s->port = -1;
  if (pipe(pp) < 0) return -1;
  if (pipe(ev) < 0) {
    close(pp[0]);
    close(pp[1]);
    return -1;
  }
  lfd = listen_local(&self);
  if (lfd < 0) {
    close(pp[0]);
    close(pp[1]);
    close(ev[0]);
    close(ev[1]);
    return -1;
  }
  pid = fork();
  if (pid < 0) {
    close(lfd);
    close(pp[0]);
    close(pp[1]);
    close(ev[0]);
    close(ev[1]);
    return -1;
  }
  if (pid == 0) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    if (setpgid(0, 0) < 0) _exit(1);
    close(pp[0]);
    close(ev[0]);
    close_except(lfd, pp[1], ev[1], -1);
    tunnel_loop(lfd, ev[1], pp[1], self);
    _exit(0);
  }
  setpgid(pid, pid);
  close(lfd);
  close(pp[1]);
  close(ev[1]);
  s->port = read_port_line(pp[0]);
  close(pp[0]);
  if (s->port < 0) {
    close(ev[0]);
    stop_group(pid);
    return -1;
  }
  {
    int fl = fcntl(ev[0], F_GETFL, 0);
    if (fl >= 0) fcntl(ev[0], F_SETFL, fl | O_NONBLOCK);
  }
  s->pid = pid;
  s->ev = ev[0];
  return 0;
}

/* Two proxied HTTPS requests must share one CONNECT. A missing CA and
   an empty CA string must not share a pooled socket, and a '|' on the
   boundary of the CA fields must not either. */
static void pool_proxy_key_tests(const char *hello_tls, const char *dir, const char *ca,
                                 const char *cert, const char *key) {
  MuroClientConfig cfg;
  MuroClientResponse out;
  TSrv proxy;
  pid_t tp;
  int tp_port = 0;
  char url[256], purl[64], cmd[768], cwd[4096];
  char hashed[512], linkp[576], piped[512], plain[512], dirc[512], dirbc[512];
  cfg_init(&cfg);
  cfg.alpn_http11_only = 1;
  cfg.ca_file = ca;
  cfg.ca_path = NULL;
  muro_client_pool_flush();
  tp = start_hello(hello_tls, &tp_port, cert, key, NULL);
  expect(tp > 0 && tp_port > 0, "pool tls origin");
  if (tp <= 0 || tp_port <= 0) return;
  snprintf(url, sizeof url, "https://127.0.0.1:%d/", tp_port);

  if (start_tunnel(&proxy) < 0) {
    expect(0, "tunnel proxy start");
  } else {
    snprintf(purl, sizeof purl, "http://127.0.0.1:%d", proxy.port);
    cfg.proxy = purl;
    expect_i("tunnel 1", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_is(&out, "hello\n"), "tunnel 1 body");
    expect_i("tunnel 1 proto", out.proto, 1);
    expect(out.verified == 1, "tunnel 1 verified");
    muro_client_response_free(&out);
    expect_i("tunnel 2", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_is(&out, "hello\n"), "tunnel 2 body");
    expect_i("tunnel 2 proto", out.proto, 1);
    muro_client_response_free(&out);
    collect_tun(&proxy, 200);
    expect_i("tunnel connects", proxy.connects, 1);
    expect_i("tunnel accepts", proxy.acc, 1);
    cfg.proxy = NULL;
    muro_client_pool_flush();
    stop_tsrv(&proxy);
  }

  muro_client_pool_flush();
  cfg.ca_file = ca;
  cfg.ca_path = NULL;
  expect_i("ca file keep", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
  expect(body_is(&out, "hello\n"), "ca file keep body");
  expect_i("ca file keep proto", out.proto, 1);
  muro_client_response_free(&out);
  cfg.ca_path = "";
  expect_i("ca path empty", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_TLS);
  muro_client_response_free(&out);

  join3(hashed, sizeof hashed, dir, "hashed");
  join3(linkp, sizeof linkp, hashed, "ca.pem");
  if (mkdir(hashed, 0700) != 0 || symlink(ca, linkp) != 0) {
    expect(0, "hashed ca dir");
  } else {
    snprintf(cmd, sizeof cmd, "openssl rehash '%s' >/dev/null 2>&1", hashed);
    if (system(cmd) != 0) {
      expect(0, "rehash");
    } else {
      muro_client_pool_flush();
      cfg.ca_file = NULL;
      cfg.ca_path = hashed;
      expect_i("ca dir keep", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
      expect(body_is(&out, "hello\n"), "ca dir keep body");
      muro_client_response_free(&out);
      cfg.ca_file = "";
      expect_i("ca file empty", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_TLS);
      muro_client_response_free(&out);
    }
  }

  join3(piped, sizeof piped, dir, "a|b");
  join3(plain, sizeof plain, dir, "a");
  join3(dirc, sizeof dirc, dir, "c");
  join3(dirbc, sizeof dirbc, dir, "b|c");
  if (symlink(ca, piped) != 0 || putf(plain, "not a certificate\n") != 0 || mkdir(dirc, 0700) != 0 ||
      mkdir(dirbc, 0700) != 0) {
    expect(0, "ca pipe files");
  } else if (!getcwd(cwd, sizeof cwd) || chdir(dir) != 0) {
    expect(0, "chdir ca pipe");
  } else {
    muro_client_pool_flush();
    cfg.ca_file = "a|b";
    cfg.ca_path = "c";
    expect_i("ca pipe keep", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), 0);
    expect(body_is(&out, "hello\n"), "ca pipe keep body");
    muro_client_response_free(&out);
    cfg.ca_file = "a";
    cfg.ca_path = "b|c";
    expect_i("ca pipe other", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_TLS);
    muro_client_response_free(&out);
    if (chdir(cwd) != 0) expect(0, "chdir back");
  }

  cfg.ca_file = NULL;
  cfg.ca_path = NULL;
  cfg.proxy = NULL;
  cfg.alpn_http11_only = 0;
  muro_client_pool_flush();
  stop_pid(tp);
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
    {
      size_t n = 200000, bi;
      uint8_t *b = (uint8_t *)malloc(n);
      expect(b != NULL, "h2 echo alloc");
      if (b) {
        for (bi = 0; bi < n; bi++) b[bi] = (uint8_t)(bi * 17u + 3u);
        snprintf(url, sizeof url, "http://127.0.0.1:%d/echo", hello_port);
        expect_i("h2 echo", xchg(&cfg, "POST", url, NULL, 0, b, n, &out), 0);
        expect_i("h2 echo status", out.status, 200);
        expect_i("h2 echo proto", out.proto, 2);
        expect_i("h2 echo len", (long)out.body_len, (long)n);
        expect(out.body && memcmp(out.body, b, n) == 0, "h2 echo body");
        muro_client_response_free(&out);
        free(b);
      }
    }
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
    snprintf(url, sizeof url, "http://127.0.0.1:%d/reset", path_port);
    expect_i("reset", xchg(&cfg, "GET", url, NULL, 0, NULL, 0, &out), MURO_CLIENT_ERR_CLOSED);
    expect_msg("reset msg", &out, "reading body");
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
    pool_proxy_key_tests(hello_tls, dir, ca, ip_pem, ip_key);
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
  pool_tests();
  live(argv[1], argv[2]);
  h2_peer_tests();
  test_refused(argv[1]);
  if (fails) {
    fprintf(stderr, "%d failed\n", fails);
    return 1;
  }
  printf("ok\n");
  return 0;
}
