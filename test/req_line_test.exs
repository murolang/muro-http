defmodule MuroHttp.ReqLineTest do
  use ExUnit.Case, async: false

  alias MuroHttp.Request

  describe "parseReqLine agrees with standalone request-line views" do
    test "structural edge cases" do
      cases = [
        "",
        "\r",
        "\n",
        "\r\n",
        " ",
        "  ",
        "   ",
        " \r\n",
        "  \r\n",
        "GET",
        "GET\r",
        "GET\r\n",
        "GET ",
        "GET \r\n",
        "GET/feed\r\n",
        "GET/feed HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /health",
        "GET /health\r",
        "GET /health\r\n",
        "GET / ",
        "GET / \r",
        "GET / \r\n",
        "GET  HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /health HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /health HTTP/1.0\r\n\r\n",
        "GET /health HTTP/1.1\nHost: t\n\n",
        "GET /health HTTP/1.1extra\r\nHost: t\r\n\r\n",
        "GET /health HTTP/1.1 extra\r\nHost: t\r\n\r\n",
        "GET /health HTTP/1.1\r\r\nHost: t\r\n\r\n",
        "GET /health\r HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET http://h:80/a?x=1 HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET https://h/a HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET http:h HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET http://u@h/a HTTP/1.1\r\nHost: t\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET * HTTP/1.1\r\nHost: t\r\n\r\n",
        "CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
        "CONNECT http:80 HTTP/1.1\r\nHost: http:80\r\n\r\n",
        "CONNECT http://h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
        "HEAD /x HTTP/1.1\r\nHost: t\r\n\r\n",
        "TRACE /x HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET\x00 / HTTP/1.1\r\nHost: t\r\n\r\n"
      ]

      for buf <- cases do
        assert_req_line_matches(buf, inspect(buf))
      end
    end

    test "2,000 seeded random first lines match standalone views and reference oracle" do
      rng = :rand.seed_s(:exsss, {107, 2026, 1220})
      alphabet = [?\r, ?\n, ?\s, ?\t, ?/, ??, ?*, ?:, ?h, ?H, ?0, ?1, ?G, 0, 255]

      Enum.reduce(1..2_000, rng, fn i, state ->
        {len, state} = :rand.uniform_s(40, state)

        {bytes, state} =
          Enum.reduce(1..len, {[], state}, fn _, {acc, st} ->
            {idx, st} = :rand.uniform_s(length(alphabet), st)
            {[Enum.at(alphabet, idx - 1) | acc], st}
          end)

        buf = IO.iodata_to_binary(bytes)
        assert_req_line_matches(buf, "random ##{i}: #{inspect(buf)}")
        state
      end)
    end
  end

  describe "single request-line slice invariant" do
    test "classify slices the request line once on origin-form requests" do
      for req <- [
            "GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET /api/v1/items?limit=20 HTTP/1.1\r\n" <>
              "Host: api.example.com\r\n" <>
              "User-Agent: Mozilla/5.0\r\n" <>
              "Accept: application/json\r\n" <>
              "Connection: keep-alive\r\n" <>
              "\r\n",
            "POST /api/v1/posts HTTP/1.1\r\n" <>
              "Host: api.example.com\r\n" <>
              "Content-Length: 5\r\n" <>
              "\r\n" <>
              "hello"
          ] do
        # Warm up persistent_term patterns.
        assert {:classified, :status_ok, :keep_yes} = Request.classify(req)

        counts = trace_calls(fn -> Request.classify(req) end)

        assert Map.get(counts, {:dropCR, 1}, 0) == 1
        assert Map.get(counts, {:muro_baft, 2}, 0) == 0
        assert Map.get(counts, {:muro_btil, 2}, 0) <= 3
        assert Map.get(counts, {:muro_bpos, 3}, 0) < 60
        assert Map.get(counts, {:methodView, 1}, 0) == 0
        assert Map.get(counts, {:rawTarget, 1}, 0) == 0
        assert Map.get(counts, {:versionTok, 1}, 0) == 0
        assert Map.get(counts, {:versionView, 1}, 0) == 0
      end
    end

    test "classify slices the request line once on absolute-form requests" do
      req = "GET http://example.com/api/items?limit=20 HTTP/1.1\r\nHost: example.com\r\n\r\n"

      assert {:classified, :status_ok, :keep_yes} = Request.classify(req)
      counts = trace_calls(fn -> Request.classify(req) end)

      assert Map.get(counts, {:dropCR, 1}, 0) == 1
      assert Map.get(counts, {:muro_baft, 2}, 0) == 0
      assert Map.get(counts, {:muro_bpos, 3}, 0) < 200
      assert Map.get(counts, {:methodView, 1}, 0) == 0
      assert Map.get(counts, {:rawTarget, 1}, 0) == 0
      assert Map.get(counts, {:versionTok, 1}, 0) == 0
      assert Map.get(counts, {:versionView, 1}, 0) == 0
    end
  end

  defp assert_req_line_matches(buf, label) do
    rl = Request.parseReqLine(buf)

    assert Request.rlMeth(rl) == Request.methodView(buf), "meth #{label}"
    assert Request.rlTarget(rl) == Request.rawTarget(buf), "target #{label}"
    assert Request.rlVer(rl) == Request.versionTok(buf), "ver #{label}"
    assert Request.versionViewRl(rl) == Request.versionView(buf), "versionView #{label}"
    assert Request.missingSpaceRl(rl) == ref_missing_space(buf), "missingSpace #{label}"
    assert Request.missingSpace(buf) == ref_missing_space(buf), "missingSpace/1 #{label}"
    assert Request.versionOkRl(rl) == Request.versionOk(buf), "versionOk #{label}"
    assert Request.lineOkRl(rl) == Request.lineOk(buf), "lineOk #{label}"
    assert Request.keepDefaultRl(rl) == Request.keepDefault(buf), "keepDefault #{label}"
    assert Request.methodCodeRl(rl) == Request.methodCode(buf), "methodCode #{label}"
    assert Request.formBadRl(rl) == Request.formBad(buf), "formBad #{label}"
  end

  defp ref_missing_space(buf) do
    first =
      case :binary.split(buf, <<10>>) do
        [line | _] -> line
      end

    case :binary.split(first, <<32>>) do
      [_only] -> true
      [_m, rest] -> not String.contains?(rest, " ")
    end
  end

  defp trace_calls(fun) do
    :erlang.trace_pattern({Request, :_, :_}, false, [:local, :call_count])
    :erlang.trace_pattern({Request, :_, :_}, true, [:local, :call_count])
    _ = fun.()

    counts =
      for {f, a} <- Request.module_info(:functions),
          {:call_count, c} <- [:erlang.trace_info({Request, f, a}, :call_count)],
          is_integer(c) and c > 0,
          into: %{} do
        {{f, a}, c}
      end

    :erlang.trace_pattern({Request, :_, :_}, false, [:local, :call_count])
    counts
  end
end
