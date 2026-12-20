defmodule MuroHttp.HeaderLimitRuntimeTest do
  use ExUnit.Case, async: false

  @moduletag timeout: 1_200_000

  @hl 32_768

  test "stepFactHl at 16384 agrees, and 32768 keeps the cap edges" do
    dir = Path.join(System.tmp_dir!(), "muro-hl-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf(dir) end)

    for name <- ~w(request.muro step.muro) do
      src = File.read!(Path.join("priv/muro/http", name))
      File.write!(Path.join(dir, name), strip_evidence(src, name))
    end

    File.cp!(Path.join("priv/muro/http", "limits.muro"), Path.join(dir, "limits.muro"))

    path = Path.join(dir, "edges.muro")
    File.write!(path, edges())

    {out, status} =
      System.cmd("mix", ["muro.check", "--fuel", "20000000", path], stderr_to_stdout: true)

    assert status == 0, out
  end

  defp edges do
    past = @hl + 1
    done_at = finished_header(@hl)
    done_past = finished_header(past)
    line = pad_to("GET / ", past, "a")
    tchar = String.duplicate("A", past)
    bad = pad_to("(", past, "a")
    sp = sp_at(past, 20_000)

    """
    import "step.muro"

    def hlDoneAt : run Slice :=
      #{muro_bytes(done_at)}

    def hlDonePast : run Slice :=
      #{muro_bytes(done_past)}

    def hlLine : run Slice :=
      #{muro_bytes(line)}

    def hlTchar : run Slice :=
      #{muro_bytes(tchar)}

    def hlBad : run Slice :=
      #{muro_bytes(bad)}

    def hlSp : run Slice :=
      #{muro_bytes(sp)}

    def rt-cap-agree : evidence {capCodeHl getBuf headerLimit ≡ capCode getBuf : U64} := refl

    def rt-step-agree : evidence {stepFactHl readSt factBytes getBuf max10 (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 0) headerLimit ≡ stepFact readSt factBytes getBuf max10 (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def rt-wide-short : evidence {stepFactHl readSt factBytes getBuf max10 (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 #{@hl}) ≡ stepFact readSt factBytes getBuf max10 (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def rt-done-len : evidence {sliceLen hlDoneAt ≡ toU64 #{@hl} : U64} := refl

    def rt-done-end : evidence {headerEnd hlDoneAt ≡ toU64 #{@hl} : U64} := refl

    def rt-done-at : evidence {stepFactHl readSt factBytes hlDoneAt maxBig (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 #{@hl}) ≡ reply (toU64 0) (toU64 #{@hl}) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def rt-const-still : evidence {step0 readSt factBytes hlDoneAt maxBig (toU64 0) (toU64 0) ≡ owe (toU64 431) (headerEnd hlDoneAt) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def rt-done-past : evidence {stepFactHl readSt factBytes hlDonePast maxBig (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 #{@hl}) ≡ owe (toU64 431) (headerEnd hlDonePast) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def rt-line-414 : evidence {capCodeHl hlLine (toU64 #{@hl}) ≡ toU64 414 : U64} := refl

    def rt-step-414 : evidence {stepFactHl readSt factBytes hlLine maxBig (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 0) (toU64 #{@hl}) ≡ owe (toU64 414) (toU64 0) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def rt-tchar-501 : evidence {capCodeHl hlTchar (toU64 #{@hl}) ≡ toU64 501 : U64} := refl

    def rt-bad-400 : evidence {capCodeHl hlBad (toU64 #{@hl}) ≡ toU64 400 : U64} := refl

    def rt-sp-window : evidence {capCodeHl hlSp (toU64 #{@hl}) ≡ toU64 414 : U64} := refl

    def rt-sp-const : evidence {capCode hlSp ≡ toU64 501 : U64} := refl

    def rt-empty : evidence {capCodeHl getBuf (toU64 0) ≡ toU64 501 : U64} := refl
    """
  end

  defp finished_header(n) do
    prefix = "GET / HTTP/1.1\r\nHost: t\r\nX-Pad: "
    suffix = "\r\n\r\n"
    block = pad_to(prefix, n - byte_size(suffix), "d") <> suffix

    if byte_size(block) != n do
      raise ArgumentError, "finished header is #{byte_size(block)} bytes, wanted #{n}"
    end

    block
  end

  defp pad_to(prefix, n, byte) do
    pad = n - byte_size(prefix)

    if pad < 0 do
      raise ArgumentError, "prefix is longer than #{n} bytes"
    end

    prefix <> String.duplicate(byte, pad)
  end

  defp sp_at(n, at) do
    head = String.duplicate("a", at)
    tail = String.duplicate("a", n - at - 1)
    head <> " " <> tail
  end

  defp strip_evidence(src, name) do
    kept =
      src
      |> String.split("\n")
      |> Enum.chunk_while(
        [],
        fn line, acc ->
          if acc != [] and line != "" and not String.match?(line, ~r/^\s/) do
            {:cont, Enum.reverse(acc), [line]}
          else
            {:cont, [line | acc]}
          end
        end,
        fn
          [] -> {:cont, []}
          acc -> {:cont, Enum.reverse(acc), []}
        end
      )
      |> Enum.reject(fn block ->
        flat = Enum.map_join(block, " ", &(&1 |> code() |> String.trim()))
        String.match?(flat, ~r/^def\s+\S+\s*:\s*evidence\b/)
      end)
      |> List.flatten()

    left = Enum.filter(kept, &String.match?(code(&1), ~r/\bevidence\b/))
    assert left == [], "evidence survives in #{name}: #{inspect(Enum.take(left, 3))}"
    Enum.join(kept, "\n")
  end

  defp code(line), do: line |> String.split("--", parts: 2) |> hd()

  defp muro_bytes(bin) do
    inner =
      bin
      |> String.replace("\\", "\\\\")
      |> String.replace("\"", "\\\"")
      |> String.replace("\r", "\\r")
      |> String.replace("\n", "\\n")

    "b\"" <> inner <> "\""
  end
end
