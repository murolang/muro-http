defmodule MuroHttp.SecurityAuditTest do
  use ExUnit.Case, async: false

  alias MuroHttp.H2
  alias MuroHttp.H2sem
  alias MuroHttp.Hpack
  alias MuroHttp.Request

  describe "HTTP/1.1 smuggling and parser CVEs (MuroHttp.Request)" do
    test "CL.TE, TE.CL, and TE.TE obfuscations are rejected" do
      malformed = [
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked; q=1\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\x0b\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
      ]

      for req <- malformed do
        assert Request.statusOf(req) == :status_malformed, "expected malformed: #{inspect(req)}"
      end

      unimplemented = [
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"
      ]

      for req <- unimplemented do
        assert Request.statusOf(req) == :status_unimplemented,
               "expected unimplemented: #{inspect(req)}"
      end

      # Valid RFC 9110 OWS and mixed casing around chunked are accepted.
      for hdr <- [
            "Transfer-Encoding: \tchunked\t",
            "Transfer-Encoding:  chunked ",
            "Transfer-Encoding: ChUnKeD"
          ] do
        req = "POST / HTTP/1.1\r\nHost: t\r\n#{hdr}\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        assert Request.statusOf(req) == :status_ok
      end
    end

    test "duplicate, conflicting, comma-joined, signed, and overflowing Content-Length" do
      cases = [
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5, 5\r\n\r\nhello",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5, 6\r\n\r\nhello!",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: +5\r\n\r\nhello",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: -5\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: \r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 99999999999999999999\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: #{String.duplicate("0", 32)}5\r\n\r\nhello"
      ]

      for req <- cases do
        assert Request.statusOf(req) == :status_malformed, "expected malformed: #{inspect(req)}"
      end
    end

    test "bare CR/LF, obs-fold, whitespace before colon, and NUL/CTL octets" do
      cases = [
        "GET / HTTP/1.1\nHost: t\n\n",
        "GET / HTTP/1.1\r\nHost: t\n\r\n",
        "GET / HTTP/1.1\rHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: a\rb\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: 1\r\n cont\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: 1\r\n\tcont\r\n\r\n",
        "GET / HTTP/1.1\r\nHost : t\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length : 5\r\n\r\nhello",
        "GET /\x00 HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /\x7f HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX\x00A: 1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: a\x00b\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: a\x07b\r\n\r\n"
      ]

      for req <- cases do
        assert Request.statusOf(req) == :status_malformed, "expected malformed: #{inspect(req)}"
      end
    end

    test "chunk-size overflow, malformed extensions, and malformed trailers" do
      hdr = "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"

      bad = [
        "ffffffffffffffff0\r\n0\r\n\r\n",
        "+5\r\nhello\r\n0\r\n\r\n",
        "0x5\r\nhello\r\n0\r\n\r\n",
        "5;\r\nhello\r\n0\r\n\r\n",
        "5;a[=1\r\nhello\r\n0\r\n\r\n",
        "5;a=\"unterm\r\nhello\r\n0\r\n\r\n",
        "5;a=b\x00\r\nhello\r\n0\r\n\r\n",
        "5\r\nhello\r\n0\r\nNoColon\r\n\r\n",
        "5\r\nhello\r\n0\r\nX-A: 1\r\n fold\r\n\r\n"
      ]

      for body <- bad do
        assert Request.statusOf(hdr <> body) == :status_malformed,
               "expected malformed chunked: #{inspect(body)}"
      end

      assert Request.statusOf(hdr <> "0005;ext=1\r\nhello\r\n0\r\nX-Tr: ok\r\n\r\n") == :status_ok
    end

    test "request-target authority mismatches and RFC 9112 §3.2.2 Host precedence" do
      req = "GET http://real.example/path?q=1 HTTP/1.1\r\nHost: other.example\r\n\r\n"
      assert Request.statusOf(req) == :status_ok
      assert Request.findHeader(req, "host") == "real.example"
      assert Request.pathView(req) == "/path"
      assert Request.queryView(req) == "q=1"

      bad = [
        "GET http://real.example/ HTTP/1.1\r\n\r\n",
        "GET http://user@real.example/ HTTP/1.1\r\nHost: real.example\r\n\r\n",
        "GET http:/// HTTP/1.1\r\nHost: real.example\r\n\r\n",
        "GET http://real.example/#frag HTTP/1.1\r\nHost: real.example\r\n\r\n",
        "GET http://real.example:99999/ HTTP/1.1\r\nHost: real.example\r\n\r\n",
        "CONNECT http://real.example:443 HTTP/1.1\r\nHost: real.example:443\r\n\r\n",
        "CONNECT real.example:abc HTTP/1.1\r\nHost: real.example:abc\r\n\r\n"
      ]

      for r <- bad do
        assert Request.statusOf(r) == :status_malformed, "expected malformed: #{inspect(r)}"
      end

      # CONNECT is unimplemented (methodCode == 1 -> host returns 501 close).
      assert Request.methodCode(
               "CONNECT real.example:443 HTTP/1.1\r\nHost: real.example:443\r\n\r\n"
             ) ==
               1
    end

    test "production-server HTTP/1.1 quirks (legacy framing, Connection, Proxy-Connection, underscores)" do
      # Strict rejection of legacy framing quirks accepted by some servers.
      for req <- [
            "\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n",
            "GET  / HTTP/1.1\r\nHost: t\r\n\r\n",
            "GET / HTTP/1.1 \r\nHost: t\r\n\r\n",
            " GET / HTTP/1.1\r\nHost: t\r\n\r\n",
            "GET /\r\n\r\n"
          ] do
        assert Request.statusOf(req) == :status_malformed, "expected malformed: #{inspect(req)}"
      end

      # Connection token lists: close wins over keep-alive; Proxy-Connection ignored on HTTP/1.0.
      assert Request.keepOf("GET / HTTP/1.1\r\nHost: t\r\nConnection: keep-alive, close\r\n\r\n") ==
               :keep_no

      assert Request.keepOf("GET / HTTP/1.0\r\nConnection: foo, keep-alive\r\n\r\n") == :keep_yes
      assert Request.keepOf("GET / HTTP/1.0\r\nProxy-Connection: keep-alive\r\n\r\n") == :keep_no

      # Underscores in header names (RFC 9110 tchar) and trailing OWS are accepted cleanly.
      req = "GET / HTTP/1.1\r\nHost: t\r\nX_Custom: val   \t\r\n\r\n"
      assert Request.statusOf(req) == :status_ok
      assert Request.findHeader(req, "x_custom") == "val"
    end
  end

  describe "HTTP/2 protocol-legal DoS bounds and quirks (MuroHttp.H2 / Hpack / H2sem)" do
    test "modeled protocol bounds return clsOk at limit and clsConn ENHANCE_YOUR_CALM past limit" do
      assert H2.hdrBlockClassDefault(0, 65536) == :clsOk
      assert H2.hdrBlockClassDefault(0, 65537) == :clsConn
      assert H2.hdrBlockCodeDefault(0, 65537) == :enhanceYourCalm

      assert H2.hdrListClassDefault(0, 1, 65503) == :clsOk
      assert H2.hdrListClassDefault(0, 1, 65504) == :clsConn
      assert H2.hdrListCodeDefault(0, 1, 65504) == :enhanceYourCalm

      assert H2.hdrFieldsClassDefault(128) == :clsOk
      assert H2.hdrFieldsClassDefault(129) == :clsConn

      assert H2.contClassDefault(32) == :clsOk
      assert H2.contClassDefault(33) == :clsConn
      assert H2.contCodeDefault(33) == :enhanceYourCalm

      assert H2.tableUpdatesClassDefault(8) == :clsOk
      assert H2.tableUpdatesClassDefault(9) == :clsConn

      assert H2.settingsParamsClassDefault(384) == :clsOk
      assert H2.settingsParamsClassDefault(390) == :clsConn

      assert H2.settingsFramesClassDefault(64) == :clsOk
      assert H2.settingsFramesClassDefault(65) == :clsConn

      assert H2.pingFramesClassDefault(64) == :clsOk
      assert H2.pingFramesClassDefault(65) == :clsConn

      assert H2.peerResetsClassDefault(200) == :clsOk
      assert H2.peerResetsClassDefault(201) == :clsConn

      assert H2.serverResetsClassDefault(100) == :clsOk
      assert H2.serverResetsClassDefault(101) == :clsConn

      assert H2.priorityFramesClassDefault(128) == :clsOk
      assert H2.priorityFramesClassDefault(129) == :clsConn

      assert H2.emptyFramesClassDefault(32) == :clsOk
      assert H2.emptyFramesClassDefault(33) == :clsConn

      assert H2.smallWuClassDefault(256) == :clsOk
      assert H2.smallWuClassDefault(257) == :clsConn

      assert H2.controlFramesClassDefault(512) == :clsOk
      assert H2.controlFramesClassDefault(513) == :clsConn
    end

    test "HTTP/2 framing, HPACK, and flow-control security invariants" do
      # CONTINUATION interleaving: PING while expect == 1 is connection PROTOCOL_ERROR.
      ping = <<0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8>>
      assert H2.classAtExpect(ping, :roleServer, 1) == :clsConn
      assert H2.codeAtExpect(ping, :roleServer, 1) == :protocolError

      # Zero-increment WINDOW_UPDATE: conn PROTOCOL_ERROR on stream 0, stream PROTOCOL_ERROR on stream 1.
      wu0 = <<0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0>>
      wu1 = <<0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 0>>
      assert H2.classAtDefault(wu0, :roleServer) == :clsConn
      assert H2.codeAtDefault(wu0, :roleServer) == :protocolError
      assert H2.classAtDefault(wu1, :roleServer) == :clsStream
      assert H2.codeAtDefault(wu1, :roleServer) == :protocolError

      # Self-dependency PRIORITY is stream PROTOCOL_ERROR.
      prio_self = <<0, 0, 5, 2, 0, 0, 0, 0, 1, 0, 0, 0, 1, 16>>
      assert H2.classAtDefault(prio_self, :roleServer) == :clsStream
      assert H2.codeAtDefault(prio_self, :roleServer) == :protocolError

      # HPACK dynamic table cap clamps peer SETTINGS_HEADER_TABLE_SIZE at 4096.
      assert Hpack.encoderTableCap(65536) == 4096
      assert Hpack.encoderTableCap(0) == 0

      # Flow-control negative window when SETTINGS_INITIAL_WINDOW_SIZE shrinks
      # (represented as two's-complement U64 in BEAM: 2^64 - 64435).
      res = H2sem.initialUpdate(65535, 1000, 100)
      assert H2sem.winClass(res) == H2sem.clsOkW()
      assert H2sem.winValue(res) == Bitwise.band(-64435, 0xFFFFFFFFFFFFFFFF)
    end
  end
end
