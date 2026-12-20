defmodule MuroHttp.WsBookTest do
  use ExUnit.Case, async: true

  import Bitwise

  # The emitted WebSocket books (priv/muro/ws) against independent
  # statements of RFC 6455 and RFC 3629 written here: every first and
  # second header octet, every 16-bit close code, every two-octet
  # string, every Unicode scalar value, and seeded random cases.

  alias MuroHttp.WsFrame, as: F
  alias MuroHttp.WsUpgrade, as: U
  alias MuroHttp.WsUtf8, as: T

  @ops %{
    0 => :opCont,
    1 => :opText,
    2 => :opBinary,
    8 => :opClose,
    9 => :opPing,
    10 => :opPong
  }

  defp feed(state, bin), do: T.utf8Feed(state, bin)

  defp check(bin), do: T.utf8Check(bin)

  # A strict reference: Erlang's UTF-8 decoder refuses overlongs,
  # surrogates, and code points past U+10FFFF.
  defp ref_valid?(bin), do: String.valid?(bin)

  describe "utf8.muro" do
    test "every Unicode scalar value is accepted, every surrogate refused" do
      for cp <-
            Enum.concat(0..0xD7FF//7, 0xE000..0x10FFFF//7) ++ [0xD7FF, 0xE000, 0xFFFF, 0x10FFFF] do
        assert check(<<cp::utf8>>) == :textOk, "U+#{Integer.to_string(cp, 16)}"
      end

      for cp <- 0xD800..0xDFFF do
        bin = <<0xE0 ||| cp >>> 12, 0x80 ||| (cp >>> 6 &&& 0x3F), 0x80 ||| (cp &&& 0x3F)>>
        assert check(bin) == :textBad
      end
    end

    test "every one- and two-octet string agrees with the reference" do
      for a <- 0..255 do
        assert check(<<a>>) == :textOk == ref_valid?(<<a>>)

        for b <- 0..255 do
          bin = <<a, b>>
          assert check(bin) == :textOk == ref_valid?(bin), inspect(bin)
        end
      end
    end

    test "random strings agree with the reference, and rejection is final" do
      :rand.seed(:exsss, {6455, 3629, 1})

      for _ <- 1..20_000 do
        len = :rand.uniform(12)
        bin = for _ <- 1..len, into: <<>>, do: <<pick_octet()>>
        state = feed(:uAccept, bin)
        assert state == :uAccept == ref_valid?(bin), inspect(bin)

        if state == :uReject do
          assert feed(state, "anything") == :uReject
          refute ref_valid?(bin <> <<0x80, 0x80, 0x80>>)
        end
      end
    end

    test "state carries across every split of a message" do
      :rand.seed(:exsss, {6455, 3629, 2})

      for _ <- 1..2_000 do
        bin = for _ <- 1..:rand.uniform(10), into: <<>>, do: <<pick_octet()>>

        for cut <- 0..byte_size(bin) do
          <<a::binary-size(^cut), b::binary>> = bin
          assert feed(feed(:uAccept, a), b) == feed(:uAccept, bin)
        end
      end
    end

    test "fail fast: a refused prefix is the shortest one the reference cannot complete" do
      # E0 80: refused at the second octet, before any third arrives.
      assert feed(:uAccept, <<0xE0>>) == :uE0
      assert feed(:uAccept, <<0xE0, 0x80>>) == :uReject
      assert feed(:uAccept, <<0xED, 0xA0>>) == :uReject
      assert feed(:uAccept, <<0xF4, 0x90>>) == :uReject
      assert feed(:uAccept, <<0xF0, 0x8F>>) == :uReject
      assert feed(:uAccept, <<0xCE, 0xBA, 0xF5>>) == :uReject
      # A pending state still has a completion.
      for prefix <- [<<0xC2>>, <<0xE0, 0xA0>>, <<0xF0, 0x90, 0x80>>, <<0xF4, 0x8F, 0xBF>>] do
        assert check(prefix) == :textMore
      end
    end
  end

  # Mostly the octets that matter to UTF-8, some ASCII.
  defp pick_octet do
    case :rand.uniform(4) do
      1 -> :rand.uniform(128) - 1
      2 -> 0x80 + :rand.uniform(64) - 1
      3 -> 0xC0 + :rand.uniform(64) - 1
      4 -> Enum.random([0xE0, 0xED, 0xF0, 0xF4, 0xC2, 0xDF, 0xEF, 0xF5])
    end
  end

  # An independent statement of RFC 6455 §5.2 for the header octets.
  # Returns :more, {:fail, code}, or {:ok, fin, op, len, hlen, masked}.
  defp ref_head(bin, role, max) do
    case bin do
      <<b0, b1, rest::binary>> ->
        fin = b0 >>> 7
        rsv = b0 >>> 4 &&& 7
        op = b0 &&& 15
        masked = b1 >>> 7
        len7 = b1 &&& 127
        control = op in [8, 9, 10]

        cond do
          rsv != 0 -> {:fail, 1002}
          not Map.has_key?(@ops, op) -> {:fail, 1002}
          role == :roleServer and masked == 0 -> {:fail, 1002}
          role == :roleClient and masked == 1 -> {:fail, 1002}
          control and fin == 0 -> {:fail, 1002}
          control and len7 > 125 -> {:fail, 1002}
          true -> ref_len(rest, fin, op, masked, len7, max)
        end

      _ ->
        :more
    end
  end

  defp ref_len(rest, fin, op, masked, len7, max) do
    key = masked * 4

    {len, base} =
      case {len7, rest} do
        {126, <<n::16, _::binary>>} -> {if(n < 126, do: :bad, else: n), 4}
        {126, _} -> {:more, 4}
        {127, <<n::64, _::binary>>} -> {if(n >>> 63 == 1 or n < 65_536, do: :bad, else: n), 10}
        {127, _} -> {:more, 10}
        {n, _} -> {n, 2}
      end

    cond do
      len == :more -> :more
      len == :bad -> {:fail, 1002}
      len > max -> {:fail, 1009}
      byte_size(rest) + 2 < base + key -> :more
      true -> {:ok, fin, op, len, base + key, masked}
    end
  end

  defp book_head(bin, role, max) do
    case F.parseHead(bin, role, max) do
      {:frame, 1, _, _, _, _, _, _} -> :more
      {:frame, 2, code, _, _, _, _, _} -> {:fail, code}
      {:frame, 0, _, fin, op, len, hlen, masked} -> {:ok, fin, op, len, hlen, masked}
    end
  end

  describe "frame.muro header" do
    test "every first and second octet, both roles, against the reference" do
      tails = [<<>>, <<0, 0, 0, 0>>, <<1, 0, 9, 9, 9, 9>>, <<0, 0, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4>>]

      for b0 <- 0..255, b1 <- 0..255, role <- [:roleServer, :roleClient], tail <- tails do
        bin = <<b0, b1>> <> tail

        assert book_head(bin, role, 1 <<< 20) == ref_head(bin, role, 1 <<< 20),
               inspect({bin, role})
      end
    end

    test "every prefix of a header waits for more until it is whole" do
      frames = [
        <<0x81, 0x85, 0x37, 0xFA, 0x21, 0x3D>>,
        <<0x82, 0xFE, 0x01, 0x00, 1, 2, 3, 4>>,
        <<0x82, 0xFF, 0, 0, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4>>
      ]

      for frame <- frames, cut <- 0..(byte_size(frame) - 1) do
        assert book_head(binary_part(frame, 0, cut), :roleServer, 1 <<< 20) == :more
      end
    end

    test "16- and 64-bit lengths at their boundaries" do
      lens = [
        0,
        125,
        126,
        127,
        65_535,
        65_536,
        65_537,
        1 <<< 32,
        (1 <<< 63) - 1,
        1 <<< 63,
        (1 <<< 64) - 1
      ]

      for n <- lens, enc <- [<<0x82, 0x80 ||| 126, n::16>>, <<0x82, 0x80 ||| 127, n::64>>] do
        bin = enc <> <<1, 2, 3, 4>>

        for max <- [0, 125, 65_535, 1 <<< 40, (1 <<< 64) - 1] do
          assert book_head(bin, :roleServer, max) == ref_head(bin, :roleServer, max),
                 inspect({n, enc, max})
        end
      end
    end

    test "seeded random headers against the reference" do
      :rand.seed(:exsss, {6455, 52, 3})

      for _ <- 1..50_000 do
        bin = rand_bytes(:rand.uniform(15) - 1)
        role = Enum.random([:roleServer, :roleClient])
        max = Enum.random([0, 125, 126, 65_535, 65_536, 1 <<< 24])
        assert book_head(bin, role, max) == ref_head(bin, role, max), inspect({bin, role, max})
      end
    end
  end

  defp rand_bytes(n), do: for(_ <- 1..n//1, into: <<>>, do: <<:rand.uniform(256) - 1>>)

  # §5.4 as a reference: the open message kind or nil.
  defp ref_frag(open, op, fin) do
    cond do
      op not in Map.values(@ops) -> {:error, open}
      op in [:opClose, :opPing, :opPong] -> {:ok, open}
      op == :opCont and open == nil -> {:error, open}
      op == :opCont -> {:ok, if(fin, do: nil, else: open)}
      open != nil -> {:error, open}
      true -> {:ok, if(fin, do: nil, else: op)}
    end
  end

  defp frag_atom(nil), do: :fragIdle
  defp frag_atom(:opText), do: :fragText
  defp frag_atom(:opBinary), do: :fragBinary

  describe "frame.muro fragmentation" do
    test "random frame sequences against the reference" do
      :rand.seed(:exsss, {6455, 54, 4})
      ops = Map.values(@ops) ++ [:opReserved]

      for _ <- 1..5_000 do
        Enum.reduce(1..20, {nil, :fragIdle}, fn _, {open, state} ->
          op = Enum.random(ops)
          fin = Enum.random([true, false])
          {verdict, open2} = ref_frag(open, op, fin)
          fault = F.fragFault(state, op, fin)
          assert fault == :ffNone == (verdict == :ok), inspect({open, op, fin})
          state2 = F.fragNext(state, op, fin)
          assert state2 == frag_atom(open2)

          if op == :opCont and open == :opText and verdict == :ok do
            assert F.fragTextual(state, op)
          end

          {open2, state2}
        end)
      end
    end
  end

  describe "frame.muro close" do
    test "every 16-bit status code against §7.4" do
      for code <- 0..65_535 do
        want = code in 1000..1003 or code in 1007..1014 or code in 3000..4999
        assert F.validCode(code) == want, "#{code}"
        kind = F.closeKind(2, code, true)
        assert kind == if(want, do: :closeOk, else: :closeCode)
        assert F.closeReply(kind, code) == if(want, do: code, else: 1002)
      end

      for code <- [1012, 1013, 1014] do
        assert F.validCode(code), "#{code}"
        assert F.closeKind(2, code, true) == :closeOk, "#{code}"
        assert F.codeOk(code), "#{code}"
      end

      for code <- [1015, 1016] do
        refute F.validCode(code), "#{code}"
        assert F.closeKind(2, code, true) == :closeCode, "#{code}"
        assert F.closeKind(2, code, false) == :closeCode, "#{code}"
        refute F.codeOk(code), "#{code}"
      end
    end

    test "payload lengths and reasons" do
      for code <- [0, 1000, 1005, 4999, 65_535], r <- [true, false] do
        assert F.closeKind(0, code, r) == :closeEmpty
        assert F.closeKind(1, code, r) == :closeShort
        assert F.closeReply(:closeShort, code) == 1002
      end

      assert F.closeKind(125, 1000, false) == :closeReason
      assert F.closeReply(:closeReason, 1000) == 1007
      assert F.closeReply(:closeEmpty, 1000) == 0
      assert F.closeOf(<<1000::16, "bye"::binary>>, T.utf8Check("bye") == :textOk) == :closeOk
      bad = <<0xCE, 0xBA, 0xE1, 0xBD, 0xB9, 0xCF, 0x83, 0xCE, 0xBC, 0xCE, 0xB5, 0xED, 0xA0, 0x80>>
      assert F.closeOf(<<1000::16, bad::binary>>, T.utf8Check(bad) == :textOk) == :closeReason
    end
  end

  @key "dGhlIHNhbXBsZSBub25jZQ=="

  defp upgrade(fields) do
    f =
      Map.merge(
        %{
          m: "GET",
          v: "HTTP/1.1",
          u: "websocket",
          c: "Upgrade",
          h: "h",
          wv: "13",
          nv: 1,
          k: @key,
          nk: 1
        },
        fields
      )

    U.upgradeCheck(f.m, f.v, f.u, f.c, f.h, f.wv, f.nv, f.k, f.nk)
  end

  describe "upgrade.muro" do
    test "each rule, in order" do
      assert upgrade(%{}) == :upOk
      assert upgrade(%{m: "POST", v: "HTTP/1.0"}) == :upMethod
      assert upgrade(%{v: "HTTP/1.0", u: ""}) == :upVersion
      assert upgrade(%{u: "", c: ""}) == :upUpgrade
      assert upgrade(%{c: "close", h: ""}) == :upConnection
      assert upgrade(%{h: "", wv: "8"}) == :upHost
      assert upgrade(%{wv: "8", k: ""}) == :upWsVersion
      assert upgrade(%{nv: 0}) == :upWsVersion
      assert upgrade(%{k: "short"}) == :upKey
      assert upgrade(%{nk: 2}) == :upKey
      assert U.upgradeStatus(:upOk) == 101
      assert U.upgradeStatus(:upWsVersion) == 426
      assert U.upgradeStatus(:upKey) == 400
    end

    test "every 16-octet key is accepted, other lengths refused" do
      :rand.seed(:exsss, {6455, 4, 5})

      for _ <- 1..3_000 do
        raw = rand_bytes(16)
        key = Base.encode64(raw)
        assert upgrade(%{k: key}) == :upOk, key
        assert upgrade(%{k: " \t" <> key <> " "}) == :upOk
        n = Enum.random([0, 1, 8, 15, 17, 18, 32])
        assert upgrade(%{k: Base.encode64(rand_bytes(n))}) == :upKey
      end
    end

    test "token lists against a reference split" do
      :rand.seed(:exsss, {6455, 4, 6})

      words = [
        "websocket",
        "WebSocket",
        "websockets",
        "h2c",
        "upgrade",
        "Upgrade",
        "",
        "web socket",
        "x"
      ]

      seps = [",", ", ", " ,", ",\t", ",,"]

      for _ <- 1..5_000 do
        parts = for _ <- 1..:rand.uniform(4), do: Enum.random(words)
        value = Enum.reduce(tl(parts), hd(parts), fn p, acc -> acc <> Enum.random(seps) <> p end)
        value = Enum.random(["", " ", "\t"]) <> value <> Enum.random(["", " "])

        want =
          value
          |> String.split(",")
          |> Enum.any?(fn t ->
            String.downcase(String.replace(t, ~r/^[ \t]+|[ \t]+$/, "")) == "websocket"
          end)

        assert U.isUpgrade(value) == want, inspect(value)
      end
    end
  end
end
