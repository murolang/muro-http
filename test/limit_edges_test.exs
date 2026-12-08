defmodule MuroHttp.LimitEdgesTest do
  use ExUnit.Case, async: false

  @moduletag timeout: 1_200_000

  test "4096 header and body limits keep the at and past edges" do
    check_limits(4096, 4096, equal_edges(4096, 4096))
  end

  test "4096 header and 8192 body limits keep finished headers and body edges apart" do
    check_limits(4096, 8192, mixed_edges(4096, 8192))
  end

  test "8192 header and 4096 body limits keep the body edges and the cap split" do
    check_limits(8192, 4096, mixed_edges(8192, 4096))
  end

  defp check_limits(header_limit, body_limit, edges) do
    dir = Path.join(System.tmp_dir!(), "muro-limits-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    for name <- ~w(request.muro step.muro) do
      src = File.read!(Path.join("priv/muro/http", name))

      File.write!(Path.join(dir, name), strip_evidence(src, name))
    end

    File.write!(Path.join(dir, "limits.muro"), """
    def headerLimit : run internal U64 :=
      toU64 #{header_limit}

    def bodyLimit : run internal U64 :=
      toU64 #{body_limit}
    """)

    path = Path.join(dir, "edges.muro")
    File.write!(path, edges)

    {out, status} =
      System.cmd("mix", ["muro.check", "--fuel", "5000000", path], stderr_to_stdout: true)

    assert status == 0, out
    File.rm_rf!(dir)
  end

  defp equal_edges(header_limit, body_limit) do
    past = header_limit + 1
    hdr_at = pad_to("GET / ", header_limit, "a")
    hdr_past = pad_to("GET / ", past, "a")
    hdr_431 = pad_to("GET / HTTP/1.1\r\n", past, "b")
    body_at = declared_body(body_limit)
    body_past = declared_body(body_limit + 1)
    done_at = finished_header(header_limit)
    done_past = finished_header(past)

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

    def limDoneAt : run Slice :=
      #{muro_bytes(done_at)}

    def limDonePast : run Slice :=
      #{muro_bytes(done_past)}

    def edge-header-at : evidence {u64lt headerLimit (toU64 #{header_limit}) ≡ false : Bool} := refl

    def edge-header-past : evidence {u64lt headerLimit (toU64 #{past}) ≡ true : Bool} := refl

    def edge-body-at : evidence {gt16384 (toU64 #{body_limit}) ≡ false : Bool} := refl

    def edge-body-past : evidence {gt16384 (toU64 #{body_limit + 1}) ≡ true : Bool} := refl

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

    def edge-done-len : evidence {sliceLen limDoneAt ≡ toU64 #{header_limit} : U64} := refl

    def edge-done-end : evidence {headerEnd limDoneAt ≡ toU64 #{header_limit} : U64} := refl

    def edge-done-headers : evidence {headersDone limDoneAt ≡ true : Bool} := refl

    def edge-done-at : evidence {statusOf limDoneAt ≡ status-ok : Status} := refl

    def edge-step-done-at : evidence {step0 readSt factBytes limDoneAt maxBig (toU64 0) (toU64 0) ≡ reply (toU64 0) (toU64 #{header_limit}) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def edge-done-past-len : evidence {sliceLen limDonePast ≡ toU64 #{past} : U64} := refl

    def edge-done-past : evidence {statusOf limDonePast ≡ status-malformed : Status} := refl

    def edge-cap-done-past : evidence {capCode limDonePast ≡ toU64 431 : U64} := refl

    def edge-step-done-past : evidence {step0 readSt factBytes limDonePast maxBig (toU64 0) (toU64 0) ≡ owe (toU64 431) (headerEnd limDonePast) (toU64 0) (toU64 0) (toU64 0) : Out} := refl
    """
  end

  defp mixed_edges(header_limit, body_limit) do
    past_header = header_limit + 1
    body_past = body_limit + 1
    done_at = finished_header(header_limit)
    done_past = finished_header(past_header)

    """
    import "step.muro"

    def mixDoneAt : run Slice :=
      #{muro_bytes(done_at)}

    def mixDonePast : run Slice :=
      #{muro_bytes(done_past)}

    def mixBodyPastHeader : run Slice :=
      #{muro_bytes(declared_body(past_header))}

    def mixBodyAt : run Slice :=
      #{muro_bytes(declared_body(body_limit))}

    def mixBodyPast : run Slice :=
      #{muro_bytes(declared_body(body_past))}

    def mixHdr400 : run Slice :=
      #{muro_bytes(pad_to("(", past_header, "a"))}

    def mixHdr501 : run Slice :=
      #{muro_bytes(String.duplicate("A", past_header))}

    def mixCkAt : run Slice :=
      #{muro_bytes(chunked_tail(body_limit))}

    def mixCkPast : run Slice :=
      #{muro_bytes(chunked_tail(body_past))}

    def mixed-done-len : evidence {sliceLen mixDoneAt ≡ toU64 #{header_limit} : U64} := refl

    def mixed-done-end : evidence {headerEnd mixDoneAt ≡ toU64 #{header_limit} : U64} := refl

    def mixed-done-headers : evidence {headersDone mixDoneAt ≡ true : Bool} := refl

    def mixed-done-at : evidence {statusOf mixDoneAt ≡ status-ok : Status} := refl

    def mixed-done-past : evidence {statusOf mixDonePast ≡ status-malformed : Status} := refl

    def mixed-step-done-at : evidence {step0 readSt factBytes mixDoneAt maxBig (toU64 0) (toU64 0) ≡ reply (toU64 0) (toU64 #{header_limit}) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def mixed-step-done-past : evidence {step0 readSt factBytes mixDonePast maxBig (toU64 0) (toU64 0) ≡ owe (toU64 431) (headerEnd mixDonePast) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def mixed-cap-done-past : evidence {capCode mixDonePast ≡ toU64 431 : U64} := refl

    def mixed-hdr-body-order : evidence {u64lt #{order_lhs(header_limit, body_limit)} #{order_rhs(header_limit, body_limit)} ≡ true : Bool} := refl

    def mixed-body-past-header : evidence {gt16384 (toU64 #{past_header}) ≡ #{if past_header > body_limit, do: "true", else: "false"} : Bool} := refl

    def mixed-take-past-header : evidence {streamTake mixBodyPastHeader ≡ toU64 #{if past_header > body_limit, do: 1, else: 0} : U64} := refl

    def mixed-take-body-at : evidence {streamTake mixBodyAt ≡ toU64 0 : U64} := refl

    def mixed-take-body-past : evidence {streamTake mixBodyPast ≡ toU64 1 : U64} := refl

    def mixed-status-past-header : evidence {statusOf mixBodyPastHeader ≡ #{body_status(past_header, body_limit)} : Status} := refl

    def mixed-step-past-header : evidence {step0 readSt factBytes mixBodyPastHeader maxBig (toU64 0) (toU64 0) ≡ #{body_step("mixBodyPastHeader", past_header, body_limit)} : Out} := refl

    def mixed-status-body-at : evidence {statusOf mixBodyAt ≡ status-need-more : Status} := refl

    def mixed-step-body-at : evidence {step0 readSt factBytes mixBodyAt maxBig (toU64 0) (toU64 0) ≡ moreEnd (headerEnd mixBodyAt) (toU64 0) (toU64 1) (toU64 #{body_limit}) : Out} := refl

    def mixed-status-body-past : evidence {statusOf mixBodyPast ≡ status-ok : Status} := refl

    def mixed-step-body-past : evidence {step0 readSt factBytes mixBodyPast maxBig (toU64 0) (toU64 0) ≡ reply (toU64 0) (headerEnd mixBodyPast) (toU64 0) (toU64 1) (toU64 #{body_past}) : Out} := refl

    def mixed-cap-400 : evidence {capCode mixHdr400 ≡ toU64 400 : U64} := refl

    def mixed-cap-501 : evidence {capCode mixHdr501 ≡ toU64 501 : U64} := refl

    def mixed-status-400 : evidence {statusOf mixHdr400 ≡ status-malformed : Status} := refl

    def mixed-status-501 : evidence {statusOf mixHdr501 ≡ status-malformed : Status} := refl

    def mixed-step-400 : evidence {step0 readSt factBytes mixHdr400 maxBig (toU64 0) (toU64 0) ≡ owe (toU64 400) (toU64 0) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def mixed-step-501 : evidence {step0 readSt factBytes mixHdr501 maxBig (toU64 0) (toU64 0) ≡ owe (toU64 501) (toU64 0) (toU64 0) (toU64 0) (toU64 0) : Out} := refl

    def mixed-ck-at-len : evidence {tailLen mixCkAt ≡ toU64 #{body_limit} : U64} := refl

    def mixed-ck-past-len : evidence {tailLen mixCkPast ≡ toU64 #{body_past} : U64} := refl

    def mixed-ck-at-status : evidence {statusOf mixCkAt ≡ status-need-more : Status} := refl

    def mixed-ck-past-status : evidence {statusOf mixCkPast ≡ status-ok : Status} := refl

    def mixed-ck-at-take : evidence {streamTake mixCkAt ≡ toU64 0 : U64} := refl

    def mixed-ck-past-take : evidence {streamTake mixCkPast ≡ toU64 1 : U64} := refl

    def mixed-ck-at-step : evidence {step0 readSt factBytes mixCkAt maxBig (toU64 0) (toU64 0) ≡ moreEnd (headerEnd mixCkAt) (toU64 1) (toU64 0) (toU64 0) : Out} := refl

    def mixed-ck-past-step : evidence {step0 readSt factBytes mixCkPast maxBig (toU64 0) (toU64 0) ≡ reply (toU64 0) (headerEnd mixCkPast) (toU64 1) (toU64 0) (toU64 0) : Out} := refl
    """
  end

  # The two limits are independent, so the mixed cases state whichever
  # order the chosen pair has.
  defp order_lhs(header_limit, body_limit) do
    if header_limit < body_limit, do: "headerLimit", else: "bodyLimit"
  end

  defp order_rhs(header_limit, body_limit) do
    if header_limit < body_limit, do: "bodyLimit", else: "headerLimit"
  end

  # A declared Content-Length of cl bytes with no body bytes yet is
  # streamed (status-ok, the handler reply) when cl is past bodyLimit,
  # and waits for the body (status-need-more, moreEnd) otherwise.
  defp body_status(cl, body_limit) do
    if cl > body_limit, do: "status-ok", else: "status-need-more"
  end

  defp body_step(name, cl, body_limit) do
    if cl > body_limit do
      "reply (toU64 0) (headerEnd #{name}) (toU64 0) (toU64 1) (toU64 #{cl})"
    else
      "moreEnd (headerEnd #{name}) (toU64 0) (toU64 1) (toU64 #{cl})"
    end
  end

  # Chunked headers, then an unfinished chunk (size 8000 in hex, no
  # last chunk) padded so the bytes after the header block are n.
  defp chunked_tail(n) do
    header = "POST /p HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
    size_line = "8000\r\n"
    header <> size_line <> String.duplicate("a", n - byte_size(size_line))
  end

  # GET line, Host, X-Pad, and the closing blank line. The pad fills
  # the rest so the finished block is exactly n bytes.
  defp finished_header(n) do
    prefix = "GET / HTTP/1.1\r\nHost: t\r\nX-Pad: "
    suffix = "\r\n\r\n"
    block = pad_to(prefix, n - byte_size(suffix), "d") <> suffix

    if byte_size(block) != n do
      raise ArgumentError, "finished header is #{byte_size(block)} bytes, wanted #{n}"
    end

    block
  end

  defp declared_body(len) do
    "POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: #{len}\r\n\r\n"
  end

  defp pad_to(prefix, n, byte) do
    pad = n - byte_size(prefix)

    if pad < 0 do
      raise ArgumentError, "prefix is longer than #{n} bytes"
    end

    prefix <> String.duplicate(byte, pad)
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
