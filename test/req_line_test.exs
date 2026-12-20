defmodule MuroHttp.ReqLineTest do
  use ExUnit.Case, async: false

  alias MuroHttp.Request

  describe "parseReqLine agrees with standalone views and independent reference formulas" do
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
        "GET / HTTP/1.1",
        "GET / HTTP/1.1\r",
        "GET / HTTP/1.\r\n",
        "GET / HTTP/1.1extra\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1 extra\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\r\nHost: t\r\n\r\n",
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

    test "2,000 seeded random first lines match standalone views and independent references" do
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

    test "hostBadSt, keepOfSt, and reqBad match independent references" do
      cases = [
        "GET / HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        "GET / HTTP/1.0\r\n\r\n",
        "GET / HTTP/1.0\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.0\r\nHost: a\r\nHost: b\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
        "GET http://h/a HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET http://u@h/a HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET http:h HTTP/1.1\r\nHost: t\r\n\r\n",
        "CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
        "CONNECT http://h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
        "GET * HTTP/1.1\r\nHost: t\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n"
      ]

      for buf <- cases do
        st = Request.scan(buf)
        rl = Request.parseReqLine(buf)

        ref_host_bad = ref_host_bad(st, buf)
        ref_keep = ref_keep_of(st, buf)
        ref_req_bad = ref_req_bad(st, buf)

        assert Request.hostBadSt(st, buf) == ref_host_bad, "hostBadSt #{inspect(buf)}"
        assert Request.hostBadStRl(st, rl) == ref_host_bad, "hostBadStRl #{inspect(buf)}"
        assert Request.keepOfSt(st, buf) == ref_keep, "keepOfSt #{inspect(buf)}"
        assert Request.keepOfStRl(st, rl) == ref_keep, "keepOfStRl #{inspect(buf)}"
        assert Request.reqBad(st, buf) == ref_req_bad, "reqBad #{inspect(buf)}"
        assert Request.reqBadRl(st, rl) == ref_req_bad, "reqBadRl #{inspect(buf)}"
      end
    end
  end

  describe "single request-line slice invariant" do
    test "classify does not call standalone per-check re-slicing helpers" do
      reqs = [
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
          "hello",
        "GET http://example.com/api/items?limit=20 HTTP/1.1\r\nHost: example.com\r\n\r\n"
      ]

      for req <- reqs do
        assert {:classified, :status_ok, :keep_yes} = Request.classify(req)

        counts = trace_calls(fn -> Request.classify(req) end)

        for fun <- [
              :methodView,
              :rawTarget,
              :versionTok,
              :versionView,
              :lineOf,
              :missingSpace,
              :versionOk,
              :lineOk,
              :methodCode,
              :formBad
            ] do
          assert Map.get(counts, {fun, 1}, 0) == 0,
                 "expected #{fun}/1 not to be called during classify(#{inspect(req)})"
        end

        assert Map.get(counts, {:dropCR, 1}, 0) <= 1
      end
    end
  end

  defp assert_req_line_matches(buf, label) do
    rl = Request.parseReqLine(buf)

    # Fields match the untouched standalone view functions.
    assert Request.rlMeth(rl) == Request.methodView(buf), "meth #{label}"
    assert Request.rlTarget(rl) == Request.rawTarget(buf), "target #{label}"
    assert Request.rlVer(rl) == Request.versionTok(buf), "ver #{label}"

    # The 8-byte "HTTP/1.1" check on rlVer agrees with versionView on every input.
    ver = Request.rlVer(rl)
    ver11_from_rl = byte_size(ver) >= 8 and binary_part(ver, 0, 8) == "HTTP/1.1"
    ver11_from_view = Request.versionView(buf) == "HTTP/1.1"
    assert ver11_from_rl == ver11_from_view, "ver11 #{label}"

    # Predicates match independent reference formulas built from standalone views.
    ref_miss = ref_missing_space(buf)
    ref_vok = ref_version_ok(buf)
    ref_lok = ref_line_ok(buf)
    ref_kdef = ref_keep_default(buf)
    ref_mcode = ref_method_code(buf)
    ref_fbad = ref_form_bad(buf)

    assert Request.missingSpaceRl(rl) == ref_miss, "missingSpaceRl #{label}"
    assert Request.missingSpace(buf) == ref_miss, "missingSpace #{label}"
    assert Request.versionOkRl(rl) == ref_vok, "versionOkRl #{label}"
    assert Request.versionOk(buf) == ref_vok, "versionOk #{label}"
    assert Request.lineOkRl(rl) == ref_lok, "lineOkRl #{label}"
    assert Request.lineOk(buf) == ref_lok, "lineOk #{label}"
    assert Request.keepDefaultRl(rl) == ref_kdef, "keepDefaultRl #{label}"
    assert Request.keepDefault(buf) == ref_kdef, "keepDefault #{label}"
    assert Request.methodCodeRl(rl) == ref_mcode, "methodCodeRl #{label}"
    assert Request.methodCode(buf) == ref_mcode, "methodCode #{label}"
    assert Request.formBadRl(rl) == ref_fbad, "formBadRl #{label}"
    assert Request.formBad(buf) == ref_fbad, "formBad #{label}"
  end

  defp ref_missing_space(buf) do
    [first | _] = :binary.split(buf, <<10>>)

    case :binary.split(first, <<32>>) do
      [_only] -> true
      [_m, rest] -> not String.contains?(rest, " ")
    end
  end

  defp ref_version_ok(buf) do
    v = Request.versionTok(buf)
    v == "HTTP/1.1" or v == "HTTP/1.0"
  end

  defp ref_line_ok(buf) do
    Request.rawTarget(buf) != "" and not ref_missing_space(buf) and ref_version_ok(buf)
  end

  defp ref_keep_default(buf) do
    if Request.versionTok(buf) == "HTTP/1.0", do: :keep_no, else: :keep_yes
  end

  defp ref_method_code(buf) do
    m = Request.methodView(buf)
    t = Request.rawTarget(buf)

    cond do
      Request.methFold(m) == 2 -> 2
      t == "*" and m != "OPTIONS" -> 2
      Request.knownMethod(m) -> 0
      true -> 1
    end
  end

  defp ref_form_bad(buf) do
    m = Request.methodView(buf)
    t = Request.rawTarget(buf)

    if m == "CONNECT" do
      Request.absColon(t) != 0
    else
      Request.absBad(t) or Request.absNoAuth(t)
    end
  end

  defp ref_host_bad(st, buf) do
    if Request.versionTok(buf) == "HTTP/1.0" do
      Request.hostCountSt(st) == 2
    else
      Request.hostCountSt(st) != 1
    end
  end

  defp ref_keep_of(st, buf) do
    fl = Request.scanFl(st)

    if Bitwise.band(fl, 64) != 0 do
      if Bitwise.band(fl, 16) != 0, do: :keep_yes, else: :keep_no
    else
      ref_keep_default(buf)
    end
  end

  defp ref_req_bad(st, buf) do
    t = Request.rawTarget(buf)
    base = ref_method_code(buf) == 2 or Request.teBadSt(st) or ref_host_bad(st, buf)
    if Request.absLead(t), do: base or ref_form_bad(buf), else: base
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
