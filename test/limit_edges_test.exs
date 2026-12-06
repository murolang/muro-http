defmodule MuroHttp.LimitEdgesTest do
  use ExUnit.Case, async: false

  @moduletag timeout: 1_200_000

  test "4096 header and body limits keep the at and past edges" do
    dir = Path.join(System.tmp_dir!(), "muro-limits-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    for name <- ~w(request.muro step.muro) do
      src = File.read!(Path.join("priv/muro/http", name))

      File.write!(Path.join(dir, name), strip_evidence(src, name))
    end

    File.write!(Path.join(dir, "limits.muro"), """
    def headerLimit : run internal U64 :=
      toU64 4096

    def bodyLimit : run internal U64 :=
      toU64 4096
    """)

    File.write!(Path.join(dir, "edges.muro"), edges())
    path = Path.join(dir, "edges.muro")

    {out, status} =
      System.cmd("mix", ["muro.check", "--fuel", "5000000", path], stderr_to_stdout: true)

    assert status == 0, out
    File.rm_rf!(dir)
  end

  defp edges do
    hdr_at = "GET / " <> String.duplicate("a", 4090)
    hdr_past = hdr_at <> "a"
    hdr_431 = "GET / HTTP/1.1\r\n" <> String.duplicate("b", 4081)
    body_at = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 4096\r\n\r\n"
    body_past = "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 4097\r\n\r\n"

    """
    import "step.muro"

    def limHdrAt : run Slice :=
      #{muro_bytes(hdr_at)}

    def limHdrPast : run Slice :=
      #{muro_bytes(hdr_past)}

    def limHdr431 : run Slice :=
      #{muro_bytes(hdr_431)}

    def limBodyAt : run Slice :=
      #{muro_bytes(body_at)}

    def limBodyPast : run Slice :=
      #{muro_bytes(body_past)}

    def edge-header-at : evidence {u64lt headerLimit (toU64 4096) ≡ false : Bool} := refl

    def edge-header-past : evidence {u64lt headerLimit (toU64 4097) ≡ true : Bool} := refl

    def edge-body-at : evidence {gt16384 (toU64 4096) ≡ false : Bool} := refl

    def edge-body-past : evidence {gt16384 (toU64 4097) ≡ true : Bool} := refl

    def edge-hdr-len-at : evidence {statusOf limHdrAt ≡ status-need-more : Status} := refl

    def edge-hdr-len-past : evidence {statusOf limHdrPast ≡ status-malformed : Status} := refl

    def edge-cap-414 : evidence {capCode limHdrPast ≡ toU64 414 : U64} := refl

    def edge-cap-431 : evidence {capCode limHdr431 ≡ toU64 431 : U64} := refl

    def edge-take-at : evidence {streamTake limBodyAt ≡ toU64 0 : U64} := refl

    def edge-take-past : evidence {streamTake limBodyPast ≡ toU64 1 : U64} := refl

    def edge-status-body-at : evidence {statusOf limBodyAt ≡ status-need-more : Status} := refl

    def edge-status-body-past : evidence {statusOf limBodyPast ≡ status-ok : Status} := refl

    def edge-step-414 : evidence {step0 readSt factBytes limHdrPast maxBig (toU64 0) (toU64 0) ≡ owe (toU64 414) (toU64 0) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def edge-step-431 : evidence {step0 readSt factBytes limHdr431 maxBig (toU64 0) (toU64 0) ≡ owe (toU64 431) (toU64 0) (toU64 0) (toU64 0) (toU64 0) : Out} := refl
    """
  end

  # A top-level declaration is a line at column 0 plus the indented or
  # blank lines after it. An evidence declaration is dropped whole, even
  # when its statement or proof spans several lines, and the word
  # evidence must not survive in any code line.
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
