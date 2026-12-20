defmodule MuroHttp.TrimTest do
  use ExUnit.Case, async: false

  alias MuroHttp.Request

  describe "leadCount, trailEnd, and trimmed agree with slow folds and independent references" do
    test "structural edge cases" do
      cases = [
        "",
        " ",
        "\t",
        "\r",
        "a",
        "  ",
        " \t",
        "\t ",
        "\r ",
        " \r",
        " a",
        "\ta",
        "\ra",
        "a ",
        "a\t",
        "a\r",
        " a ",
        "\ta\t",
        "  a",
        " \ta",
        "   a",
        "  \t a \t\r ",
        " \t\r",
        "   ",
        "\t\t\t",
        " a b ",
        "  a  b  ",
        "api.example.com",
        " api.example.com",
        "  api.example.com  ",
        "\t100-continue\t",
        " \x00 ",
        " \xff "
      ]

      for buf <- cases do
        assert_trim_matches(buf, inspect(buf))
      end
    end

    test "every single byte 0..255 at positions 0, 1, 2, and tail" do
      for b <- 0..255 do
        assert_trim_matches(<<b>>, "single byte #{b}")
        assert_trim_matches(<<b, "x">>, "pos0 byte #{b}")
        assert_trim_matches(<<" ", b, "x">>, "pos1 byte #{b}")
        assert_trim_matches(<<"  ", b, "x">>, "pos2 byte #{b}")
        assert_trim_matches(<<"x", b>>, "tail byte #{b}")
        assert_trim_matches(<<" ", b, " ">>, "wrapped byte #{b}")
      end
    end

    test "2,000 seeded random header values match slow folds and independent references" do
      rng = :rand.seed_s(:exsss, {108, 2026, 1220})
      alphabet = [?\s, ?\t, ?\r, ?\n, ?a, ?Z, ?0, ?:, ?;, ?/, 0, 127, 255]

      Enum.reduce(1..2_000, rng, fn i, state ->
        {len, state} = :rand.uniform_s(36, state)

        {bytes, state} =
          Enum.reduce(1..len, {[], state}, fn _, {acc, st} ->
            {idx, st} = :rand.uniform_s(length(alphabet), st)
            {[Enum.at(alphabet, idx - 1) | acc], st}
          end)

        buf = IO.iodata_to_binary(bytes)
        assert_trim_matches(buf, "random ##{i}: #{inspect(buf)}")
        state
      end)
    end

    test "trimAt, trimN, headerName, headerValue, and findHeader match independent trimming" do
      buf =
        "GET / HTTP/1.1\r\n" <>
          "Host: example.com\r\n" <>
          "X-Empty:\r\n" <>
          "X-Sp:   padded value \t \r\n" <>
          "X-Tab:\tval\r\n" <>
          "X-NoSp:tight\r\n" <>
          "\r\n"

      assert Request.headerName(buf, 0) == "Host"
      assert Request.headerValue(buf, 0) == "example.com"
      assert Request.findHeader(buf, "x-empty") == ""
      assert Request.findHeader(buf, "x-sp") == "padded value"
      assert Request.findHeader(buf, "x-tab") == "val"
      assert Request.findHeader(buf, "x-nosp") == "tight"

      # Sub-slice offsets computed from the header lines so they cannot drift.
      for {prefix, raw_val, expected_trimmed} <- [
            {"Host:", " example.com", "example.com"},
            {"X-Empty:", "", ""},
            {"X-Sp:", "   padded value \t ", "padded value"},
            {"X-Tab:", "\tval", "val"},
            {"X-NoSp:", "tight", "tight"}
          ] do
        {p_at, p_len} = :binary.match(buf, prefix)
        at = p_at + p_len
        n = byte_size(raw_val)
        sub = binary_part(buf, at, n)
        assert sub == raw_val

        ref_l = ref_lead_count(sub)
        ref_n = ref_trail_end(binary_part(sub, ref_l, n - ref_l))
        got_at = Request.trimAt(buf, at, n)
        got_n = Request.trimN(buf, at, n)

        assert got_at == at + ref_l
        assert got_n == ref_n
        assert binary_part(buf, got_at, got_n) == expected_trimmed
      end
    end
  end

  describe "fast-path trimming invariant" do
    test "standard 0/1-space headers never enter leadCountSlow or trailEndSlow" do
      reqs = [
        "GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET /api/v1/items?limit=20 HTTP/1.1\r\n" <>
          "Host: api.example.com\r\n" <>
          "Connection: keep-alive\r\n" <>
          "Cookie: session=abc123; theme=dark\r\n" <>
          "\r\n",
        "POST /upload HTTP/1.1\r\n" <>
          "Host: api.example.com\r\n" <>
          "Expect: 100-continue\r\n" <>
          "Content-Length: 100\r\n" <>
          "\r\n" <>
          "hello",
        "POST /p HTTP/1.1\r\nHost:t\r\nContent-Length:5\r\n\r\nhello"
      ]

      for req <- reqs do
        _ = Request.classify(req)
        counts = trace_calls(fn -> Request.classify(req) end)

        assert Map.get(counts, {:leadCountSlow, 1}, 0) == 0,
               "expected leadCountSlow/1 not to run on #{inspect(req)}"

        assert Map.get(counts, {:trailEndSlow, 1}, 0) == 0,
               "expected trailEndSlow/1 not to run on #{inspect(req)}"
      end
    end

    test "findHeader and headerName avoid slow folds on standard headers" do
      req =
        "GET / HTTP/1.1\r\n" <>
          "Host: api.example.com\r\n" <>
          "Cookie: session=abc123def456; theme=dark\r\n" <>
          "\r\n"

      assert Request.findHeader(req, "cookie") == "session=abc123def456; theme=dark"
      find_counts = trace_calls(fn -> Request.findHeader(req, "cookie") end)
      assert Map.get(find_counts, {:leadCountSlow, 1}, 0) == 0
      assert Map.get(find_counts, {:trailEndSlow, 1}, 0) == 0

      assert Request.headerName(req, 1) == "Cookie"
      name_counts = trace_calls(fn -> Request.headerName(req, 1) end)
      assert Map.get(name_counts, {:leadCount, 1}, 0) == 0
      assert Map.get(name_counts, {:leadCountSlow, 1}, 0) == 0
      assert Map.get(name_counts, {:trailEnd, 1}, 0) == 0
      assert Map.get(name_counts, {:trailEndSlow, 1}, 0) == 0
    end
  end

  defp assert_trim_matches(buf, label) do
    ref_l = ref_lead_count(buf)
    ref_t = ref_trail_end(buf)
    ref_tr = ref_trimmed(buf)

    assert Request.leadCount(buf) == ref_l, "leadCount vs ref #{label}"
    assert Request.leadCount(buf) == Request.leadCountSlow(buf), "leadCount vs slow #{label}"
    assert Request.trailEnd(buf) == ref_t, "trailEnd vs ref #{label}"
    assert Request.trailEnd(buf) == Request.trailEndSlow(buf), "trailEnd vs slow #{label}"
    assert Request.trimmed(buf) == ref_tr, "trimmed vs ref #{label}"
  end

  defp ref_lead_count(<<b, rest::binary>>) when b in [32, 9], do: 1 + ref_lead_count(rest)
  defp ref_lead_count(_), do: 0

  defp ref_trail_end(bin) do
    do_ref_trail_end(bin, byte_size(bin))
  end

  defp do_ref_trail_end(_bin, 0), do: 0

  defp do_ref_trail_end(bin, n) do
    b = :binary.at(bin, n - 1)
    if b in [32, 9, 13], do: do_ref_trail_end(bin, n - 1), else: n
  end

  defp ref_trimmed(bin) do
    l = ref_lead_count(bin)
    tail = binary_part(bin, l, byte_size(bin) - l)
    binary_part(tail, 0, ref_trail_end(tail))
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
