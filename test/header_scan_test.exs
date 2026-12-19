defmodule MuroHttp.HeaderScanTest do
  use ExUnit.Case, async: false

  alias MuroHttp.Request

  describe "single-pass scan agrees with per-byte headSlow oracle" do
    test "every byte 0..255 in request line, header name, header value, and body" do
      for b <- 0..255 do
        req_line = <<"GET /a", b, "b HTTP/1.1\r\nHost: t\r\n\r\n">>
        assert_oracle(req_line, "req_line byte #{b}")

        name_start = <<"GET / HTTP/1.1\r\nHost: t\r\n", b, "Name: v\r\n\r\n">>
        assert_oracle(name_start, "name_start byte #{b}")

        name_mid = <<"GET / HTTP/1.1\r\nHost: t\r\nX", b, "A: v\r\n\r\n">>
        assert_oracle(name_mid, "name_mid byte #{b}")

        name_end = <<"GET / HTTP/1.1\r\nHost: t\r\nName", b, ": v\r\n\r\n">>
        assert_oracle(name_end, "name_end byte #{b}")

        val_start = <<"GET / HTTP/1.1\r\nHost: t\r\nX-A: ", b, "v\r\n\r\n">>
        assert_oracle(val_start, "val_start byte #{b}")

        val_mid = <<"GET / HTTP/1.1\r\nHost: t\r\nX-A: a", b, "b\r\n\r\n">>
        assert_oracle(val_mid, "val_mid byte #{b}")

        val_end = <<"GET / HTTP/1.1\r\nHost: t\r\nX-A: v", b, "\r\n\r\n">>
        assert_oracle(val_end, "val_end byte #{b}")

        body = <<"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\na", b, "c">>
        assert Request.headOk(body) == true, "body byte #{b} must not fail headOk"
        assert_oracle(body, "body byte #{b}")
      end
    end

    test "structural edge cases match headSlow" do
      cases = [
        "\r\n\r\n",
        "\r\r\n\r\n",
        "\n\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\r\n\r\n",
        "GET / HTTP/1.1\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\n\n\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\n\r\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nNoColon\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nNoColon\r\nX-A: \x00\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\n: empty\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-Empty:\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-Empty:\n\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-Tab:\tb\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-Obs: \x80\xff\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t:8080\r\nX-Colon: a:b:c\r\n\r\n",
        "GET http://h:80/a HTTP/1.1\r\nHost: h\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nContent-Length: abc\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: \r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: b\r:c\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: b\r\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX\rA: b\r\n\r\n",
        "GET /\r HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /caf\xc3\xa9 HTTP/1.1\r\nHost: t\r\n\r\n"
      ]

      for buf <- cases do
        assert_oracle(buf, inspect(buf))
      end
    end

    test "2,000 seeded random header blocks match headSlow" do
      rng = :rand.seed_s(:exsss, {106, 2026, 1219})
      alphabet = [?\r, ?\n, ?:, ?\s, ?\t, 0, 1, 127, 128, 255, ?a, ?A, ?0, ?-, ?/, ?;]

      Enum.reduce(1..2_000, rng, fn i, state ->
        {len, state} = :rand.uniform_s(48, state)

        {bytes, state} =
          Enum.reduce(1..len, {[], state}, fn _, {acc, st} ->
            {idx, st} = :rand.uniform_s(length(alphabet), st)
            {[Enum.at(alphabet, idx - 1) | acc], st}
          end)

        buf = IO.iodata_to_binary(bytes) <> "\r\n\r\n" <> "body\x00\n"
        assert_oracle(buf, "random ##{i}: #{inspect(buf)}")
        state
      end)
    end
  end

  describe "incremental cursor resume preserves header validation state" do
    test "every byte split offset matches full scan" do
      cases = [
        "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
        "POST /p HTTP/1.1\r\nHost: t:8080\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: b\x00\r\nY-B: c\r\n\r\n",
        "GET / HTTP/1.1\r\nX-A: b\x00\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\nX A: b\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\n: v\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-A: b\rc\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nNoColon\r\n\r\n",
        "GET /a\x00 HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /caf\xc3\xa9 HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nX-Tab:\tb\r\nX-Obs: \xff\r\n\r\n"
      ]

      for full <- cases do
        expected = Request.scan(full)
        expected_status = Request.statusOf(full)
        n = byte_size(full)

        for cut <- 0..n do
          pre = binary_part(full, 0, cut)
          st_pre = Request.scan(pre)

          resumed =
            Request.scanAt(
              Request.packCur(st_pre, cut),
              Request.packFl(st_pre),
              Request.scanCL(st_pre),
              full
            )

          assert resumed == expected, "cut=#{cut} full=#{inspect(full)}"
          assert Request.statusOfAt(0, resumed, full) == expected_status
        end
      end
    end
  end

  describe "single-pass scan invariant" do
    test "classify runs only one header-block scan pass" do
      req =
        "GET /api/v1/items?limit=20 HTTP/1.1\r\n" <>
          "Host: api.example.com\r\n" <>
          "User-Agent: Mozilla/5.0\r\n" <>
          "Accept: application/json\r\n" <>
          "Connection: keep-alive\r\n" <>
          "X-Request-Id: abc-123\r\n" <>
          "\r\n"

      # Warm up persistent_term patterns.
      assert Request.classify(req) == {:classified, :status_ok, :keep_yes}

      :erlang.trace_pattern({Request, :_, :_}, false, [:local, :call_count])
      :erlang.trace_pattern({Request, :_, :_}, true, [:local, :call_count])
      assert Request.classify(req) == {:classified, :status_ok, :keep_yes}

      {:call_count, scan_calls} = :erlang.trace_info({Request, :scan, 1}, :call_count)

      {:call_count, hot_pat_calls} =
        :erlang.trace_info({Request, :muro_hot_pat_0, 0}, :call_count)

      :erlang.trace_pattern({Request, :_, :_}, false, [:local, :call_count])

      assert scan_calls == 1
      assert hot_pat_calls == 1
      refute function_exported?(Request, :hdScan, 1)
    end
  end

  defp assert_oracle(buf, label) do
    if Request.headersDone(buf) do
      assert Request.headOk(buf) == Request.headSlow(buf), label
    else
      assert Request.headOk(buf) == true, label
    end
  end
end
