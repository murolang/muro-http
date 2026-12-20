defmodule MuroHttp.DripTest do
  use ExUnit.Case, async: false

  alias MuroHttp.Request

  @cases [
    "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
    "GET / HTTP/1.1\r\nHost:\r\n\r\n",
    "GET / HTTP/1.0\r\nHost:\r\n\r\n",
    "GET http://h/a HTTP/1.1\r\nHost:\r\n\r\n",
    "OPTIONS * HTTP/1.1\r\nHost:\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
    "GET / HTTP/1.1\r\nHost:\r\nHost: b\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: a\r\nHost:\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\nContent-Length: 5\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nContent-Length: abc\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\n",
    "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello",
    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: abc\r\nContent-Length: 5\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nContent-Length: 5\r\nTransfer-Encoding: gzip\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nTransfer-Encoding: gzip\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\nConnection: keep-alive\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\nConnection: close\r\n\r\n",
    "POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nExpect: foo\r\nContent-Length: 4\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nExpect: foo\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nabcd",
    "POST / HTTP/1.1\r\nHost: h\r\nExpect: foo\r\nExpect: bar\r\nContent-Length: 4\r\n\r\nabcd",
    "GET / HTTP/1.1\r\nHost: h\r\nX-A: b\x00\r\nY-B: c\r\n\r\n",
    "GET / HTTP/1.1\r\nX A: b\r\nHost: h\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\nNoColon\r\nX-A: b\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\nX-A: b\r\n\r\n",
    "GET / HTTP/1.1\nHost: h\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: h\r\n\n\r\n",
    "GET / HTTP/1.1\r\nHost: h:8080\r\nX-Multi: a:b:c\r\n\r\n"
  ]

  describe "scanAt and scanTail match full scan across all splits and header interactions" do
    test "every single byte split 0..len matches Request.scan bit-for-bit" do
      for full <- @cases do
        want_st = Request.scan(full)
        want_status = Request.statusOf(full)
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

          assert resumed == want_st, "cut=#{cut} full=#{inspect(full)}"
          assert Request.statusOfAt(0, resumed, full) == want_status
        end
      end
    end

    test "multi-chunk dripping at varied chunk sizes matches Request.scan" do
      for full <- @cases, cs <- [1, 2, 3, 5, 7, 13, 64] do
        want_st = Request.scan(full)
        n = byte_size(full)

        prefixes =
          Stream.iterate(cs, &(&1 + cs))
          |> Enum.take_while(&(&1 < n))
          |> Kernel.++([n])
          |> Enum.map(&binary_part(full, 0, &1))

        {got_st, _, _, _} =
          Enum.reduce(prefixes, {nil, 0, 0, 0}, fn buf, {_st, cur, flw, cl} ->
            st = Request.scanAt(cur, flw, cl, buf)
            {st, Request.packCur(st, byte_size(buf)), Request.packFl(st), Request.scanCL(st)}
          end)

        assert got_st == want_st, "cs=#{cs} full=#{inspect(full)}"
      end
    end

    test "2,000 seeded random header sequences match full scan under random splits" do
      rng = :rand.seed_s(:exsss, {109, 2026, 1220})

      req_lines = [
        "GET / HTTP/1.1\r\n",
        "GET / HTTP/1.0\r\n",
        "POST /up HTTP/1.1\r\n",
        "OPTIONS * HTTP/1.1\r\n",
        "GET http://h/a HTTP/1.1\r\n",
        "GET / HTTP/1.1\n"
      ]

      hdr_pool = [
        "Host: example.com\r\n",
        "Host:\r\n",
        "Host: bad host\r\n",
        "Content-Length: 4\r\n",
        "Content-Length: 10\r\n",
        "Content-Length: abc\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Transfer-Encoding: gzip\r\n",
        "Connection: keep-alive\r\n",
        "Connection: close\r\n",
        "Expect: 100-continue\r\n",
        "Expect: foo\r\n",
        "X-Custom: val:with:colons\r\n",
        "X-Bad: a\x00b\r\n",
        "Bad Name: v\r\n",
        "NoColonLine\r\n",
        "X-Bare: v\n"
      ]

      Enum.reduce(1..2_000, rng, fn i, state ->
        {r_idx, state} = :rand.uniform_s(length(req_lines), state)
        {n_hdrs, state} = :rand.uniform_s(6, state)

        {hdrs, state} =
          Enum.reduce(1..n_hdrs, {[], state}, fn _, {acc, st} ->
            {h_idx, st} = :rand.uniform_s(length(hdr_pool), st)
            {[Enum.at(hdr_pool, h_idx - 1) | acc], st}
          end)

        full = Enum.at(req_lines, r_idx - 1) <> IO.iodata_to_binary(hdrs) <> "\r\nbody"
        n = byte_size(full)
        {cut1, state} = :rand.uniform_s(n, state)
        {cut2, state} = :rand.uniform_s(n, state)
        [a, b] = Enum.sort([cut1, cut2])

        want = Request.scan(full)

        # 3-chunk drip: 0..a, 0..b, 0..n
        pre1 = binary_part(full, 0, a)
        st1 = Request.scan(pre1)

        pre2 = binary_part(full, 0, b)

        st2 =
          Request.scanAt(Request.packCur(st1, a), Request.packFl(st1), Request.scanCL(st1), pre2)

        st3 =
          Request.scanAt(Request.packCur(st2, b), Request.packFl(st2), Request.scanCL(st2), full)

        assert st3 == want, "random ##{i} cuts=#{a},#{b} full=#{inspect(full)}"
        state
      end)
    end
  end

  describe "headerEndFor and incremental jump invariants" do
    test "headerEndFor matches headerEnd across every split before CRLF CRLF" do
      full = "POST /upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 4\r\n\r\nabcd"
      want = Request.headerEnd(full)
      assert want == byte_size(full) - 4

      # Known hend reuses hend directly without calling headerEnd/1.
      assert Request.headerEndFor(want, 0, full) == want
      # Fresh read with hend=0, cur=0 matches headerEnd.
      assert Request.headerEndFor(0, 0, full) == want
      # Past-slice hend or past-slice cursor falls back safely to headerEnd.
      assert Request.headerEndFor(byte_size(full) + 10, 0, full) == want
      full_cur = Request.packCur(Request.scan(full), byte_size(full))
      pre_small = binary_part(full, 0, 10)
      assert Request.headerEndFor(0, full_cur, pre_small) == byte_size(pre_small) + 1
      # scanTail with empty or past-end base returns st unchanged.
      st_small = Request.scan(pre_small)
      assert Request.scanTail(pre_small, byte_size(pre_small), st_small) == st_small
      assert Request.scanTail(pre_small, byte_size(pre_small) + 5, st_small) == st_small

      # Every prefix before CRLF CRLF completes (including splits inside \r\n\r\n).
      for cut <- 0..(want - 1) do
        pre = binary_part(full, 0, cut)
        st_pre = Request.scan(pre)
        cur = Request.packCur(st_pre, cut)

        assert Request.headerEndFor(0, cur, pre) == byte_size(pre) + 1
        assert Request.headerEndFor(0, cur, full) == want
      end
    end

    test "headerEndFor skips crlfFold on known hend and resumes from cursorDone - 3" do
      full =
        "GET / HTTP/1.1\r\nHost: example.com\r\nX-Pad: " <>
          String.duplicate("a", 512) <> "\r\n\r\n"

      want = Request.headerEnd(full)

      # Known hend: 0 calls to crlfFold/1 (O(1) reuse)
      counts_known = trace_counts(fn -> assert Request.headerEndFor(want, 0, full) == want end)
      assert Map.get(counts_known, {:crlfFold, 1}, 0) == 0

      # Behavioral boundary proof that headerEndFor resumes at done - 3:
      # Two CRLF CRLF markers: first ends at offset 14 (starts at 10), second ends at 28.
      # With cursorDone = 14 (back3 = 11 > 10), bytes 0..10 are not rescanned, so the
      # first marker is skipped and the second marker (28) is found.
      # With cursorDone = 13 (back3 = 10), the split marker starting at 10 IS found (14).
      two = "0123456789\r\n\r\n0123456789\r\n\r\n"
      assert Request.headerEnd(two) == 14
      st0 = Request.blank()
      cur14 = Request.packCur(st0, 14)
      cur13 = Request.packCur(st0, 13)
      assert Request.headerEndFor(0, cur14, two) == 28
      assert Request.headerEndFor(0, cur13, two) == 14

      # Live cursor runs crlfFold/1 exactly once (never twice via headerEndRel).
      counts_cur = trace_counts(fn -> assert Request.headerEndFor(0, cur14, two) == 28 end)
      assert Map.get(counts_cur, {:crlfFold, 1}, 0) == 1
    end

    test "scanTail jumps via scanHdrs without byte-by-byte folding across header values" do
      pre = "GET / HTTP/1.1\r\nHost: h\r\nX-Long: "
      mid = pre <> String.duplicate("a", 1024)
      full = mid <> "\r\nX-Next: " <> String.duplicate("b", 1024) <> "\r\nX-Last: ok\r\n\r\n"

      st_pre = Request.scan(pre)
      # Warm persistent_term pattern before counting
      _ = Request.scanTail(full, byte_size(pre), st_pre)

      # Partial chunk with no LF skips scanHdrs entirely
      counts_no_lf =
        trace_counts(fn ->
          assert Request.scanTail(mid, byte_size(pre), st_pre) == Request.scan(mid)
        end)

      assert Map.get(counts_no_lf, {:scanHdrs, 1}, 0) == 0
      assert Map.get(counts_no_lf, {:stepHdr, 4}, 0) == 0

      # Multi-header chunk calls scanHdrs once and only steps on hot bytes (':' and '\n')
      counts_multi =
        trace_counts(fn ->
          assert Request.scanTail(full, byte_size(pre), st_pre) == Request.scan(full)
        end)

      assert Map.get(counts_multi, {:scanHdrs, 1}, 0) == 1
      # Remaining suffix after X-Long line has: "X-Next: b*1024\r\n" (':' + '\n'),
      # "X-Last: ok\r\n" (':' + '\n'), "\r\n" ('\n') => 5 hot bytes, NOT 1,050+ bytes!
      assert Map.get(counts_multi, {:stepHdr, 4}, 0) == 5
    end
  end

  defp trace_counts(fun) do
    :erlang.trace_pattern({Request, :_, :_}, false, [:local, :call_count])
    :erlang.trace_pattern({Request, :_, :_}, true, [:local, :call_count])
    fun.()

    counts =
      for {f, a} <- Request.module_info(:functions) do
        {:call_count, c} = :erlang.trace_info({Request, f, a}, :call_count)
        {{f, a}, c}
      end
      |> Enum.filter(fn {_, c} -> is_integer(c) and c > 0 end)
      |> Map.new()

    :erlang.trace_pattern({Request, :_, :_}, false, [:local, :call_count])
    counts
  end
end
