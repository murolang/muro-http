defmodule MuroHttp.ClientTest do
  use ExUnit.Case, async: false

  import Bitwise

  alias MuroHttp.{Client, H2, H2Client}

  test "a request the book rejects is unprocessed" do
    assert {:error, resp} =
             Client.exchange(%{}, method: "GET\r\nX: y", url: "http://127.0.0.1:1/")

    assert resp.error == :request
    assert resp.disposition == :dispUnprocessed
    assert resp.retry == :retryAny
    assert Client.retry_allowed?(resp.retry, false)
    assert Client.retry_allowed?(resp.retry, true)
  end

  test "http/1.1 response is processed and a drop after send is indeterminate" do
    port =
      start_tcp(fn sock ->
        {:ok, raw} = read_req(sock)

        cond do
          String.contains?(raw, " /drop ") ->
            :ok

          String.contains?(raw, " /chunk ") ->
            :gen_tcp.send(
              sock,
              "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            )

          String.contains?(raw, " /close ") ->
            :gen_tcp.send(sock, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbye\n")

          String.contains?(raw, " /cont ") ->
            :gen_tcp.send(sock, "HTTP/1.1 100 Continue\r\n\r\n")
            reply(sock, "200 OK", [], "go\n")

          true ->
            reply(sock, "200 OK", [], "hello\n")
        end
      end)

    assert {:ok, resp} = Client.exchange(%{}, method: "GET", url: "http://127.0.0.1:#{port}/")
    assert resp.status == 200
    assert resp.proto == 1
    assert resp.body == "hello\n"
    assert resp.verified == true
    assert resp.disposition == :dispProcessed
    assert resp.retry == :retryNever
    refute Client.retry_allowed?(resp.retry, true)

    assert {:ok, chunk} =
             Client.exchange(%{}, method: "GET", url: "http://127.0.0.1:#{port}/chunk")

    assert chunk.body == "hello"
    assert chunk.disposition == :dispProcessed

    assert {:ok, closed} =
             Client.exchange(%{}, method: "GET", url: "http://127.0.0.1:#{port}/close")

    assert closed.body == "bye\n"

    assert {:ok, cont} = Client.exchange(%{}, method: "GET", url: "http://127.0.0.1:#{port}/cont")
    assert cont.status == 200
    assert cont.body == "go\n"

    assert {:error, dropped} =
             Client.exchange(%{}, method: "GET", url: "http://127.0.0.1:#{port}/drop")

    assert dropped.error == :closed
    assert dropped.disposition == :dispIndeterminate
    assert dropped.retry == :retryIdempotent
    refute Client.retry_allowed?(dropped.retry, false)
    assert Client.retry_allowed?(dropped.retry, true)
  end

  test "cross-origin redirects strip credentials and 307 keeps the method" do
    echo =
      start_tcp(fn sock ->
        {:ok, raw} = read_req(sock)
        reply(sock, "200 OK", [], raw)
      end)

    redir =
      start_tcp(fn sock ->
        {:ok, raw} = read_req(sock)

        cond do
          String.contains?(raw, " /keep ") ->
            reply(
              sock,
              "307 Temporary Redirect",
              ["Location: http://127.0.0.1:#{echo}/land\r\n"],
              ""
            )

          String.contains?(raw, " /a ") ->
            reply(sock, "302 Found", ["Location: /b\r\n"], "")

          String.contains?(raw, " /b ") ->
            body =
              case Regex.run(~r/authorization: ([^\r]+)/i, raw) do
                [_, value] -> value
                _ -> "none"
              end

            reply(sock, "200 OK", [], body)

          true ->
            reply(sock, "302 Found", ["Location: http://127.0.0.1:#{echo}/land\r\n"], "")
        end
      end)

    headers = [
      {"Authorization", "secret"},
      {"Cookie", "c=1"},
      {"Proxy-Authorization", "Basic eA=="},
      {"X-Trace", "keep"}
    ]

    assert {:ok, moved} =
             Client.exchange(%{},
               method: "POST",
               url: "http://user:pass@127.0.0.1:#{redir}/switch",
               headers: headers,
               body: "abc"
             )

    assert moved.status == 200
    assert moved.body =~ "GET "
    refute moved.body =~ "Authorization:"
    refute moved.body =~ "Cookie:"
    refute moved.body =~ "Proxy-Authorization:"
    assert moved.body =~ "X-Trace: keep"
    refute moved.body =~ "user:pass"
    refute moved.body =~ "abc"
    assert moved.final_url =~ "/land"
    refute moved.final_url =~ "@"
    assert moved.disposition == :dispProcessed

    assert {:ok, kept} =
             Client.exchange(%{},
               method: "POST",
               url: "http://127.0.0.1:#{redir}/keep",
               headers: [{"Authorization", "secret"}],
               body: "abc"
             )

    assert kept.body =~ "POST "
    assert kept.body =~ "abc"
    refute kept.body =~ "Authorization:"

    assert {:ok, same} =
             Client.exchange(%{},
               method: "GET",
               url: "http://127.0.0.1:#{redir}/a",
               headers: [{"Authorization", "secret"}]
             )

    assert same.body == "secret"
    assert same.final_url =~ "/b"
  end

  test "redirect limit is the book stop" do
    port =
      start_tcp(fn sock ->
        _ = read_req(sock)
        reply(sock, "302 Found", ["Location: /x\r\n"], "")
      end)

    assert {:error, resp} =
             Client.exchange([max_redirects: 1], method: "GET", url: "http://127.0.0.1:#{port}/x")

    assert resp.error == :redirect
    assert resp.status == 302
    assert resp.disposition == :dispProcessed
    assert resp.retry == :retryNever
  end

  test "http/2 goaway and refused_stream set the book retry disposition" do
    ok = start_h2(:ok, 0)
    assert {:ok, good} = h2_get(ok)
    assert good.status == 200
    assert good.proto == 2
    assert good.body == "hi"
    assert good.disposition == :dispProcessed
    assert good.retry == :retryNever
    refute Client.retry_allowed?(good.retry, true)

    below = start_h2(:goaway, 0)
    assert {:error, low} = h2_get(below)
    assert low.error == :protocol
    assert low.error_msg == "goaway"
    assert low.disposition == :dispUnprocessed
    assert low.retry == :retryAny
    assert Client.retry_allowed?(low.retry, false)
    assert low.disposition == H2Client.dispositionOf(:wpSent, 0, 1, true, 0, false, :termNone)

    equal = start_h2(:goaway, 1)
    assert {:error, mid} = h2_get(equal)
    assert mid.error == :closed
    assert mid.disposition == :dispIndeterminate
    assert mid.retry == :retryIdempotent
    refute Client.retry_allowed?(mid.retry, false)
    assert Client.retry_allowed?(mid.retry, true)
    assert mid.disposition == H2Client.dispositionOf(:wpSent, 1, 1, true, 0, false, :termNone)

    above = start_h2(:goaway, 5)
    assert {:error, high} = h2_get(above)
    assert high.error == :closed
    assert high.disposition == :dispIndeterminate
    assert high.retry == :retryIdempotent

    refused = start_h2(:rst, H2Client.codeRefused())
    assert {:error, rst} = h2_get(refused)
    assert rst.error == :protocol
    assert rst.error_msg == "rst_stream"
    assert rst.disposition == :dispUnprocessed
    assert rst.retry == :retryAny
    assert Client.retry_allowed?(rst.retry, false)

    assert rst.disposition ==
             H2Client.dispositionOf(:wpSent, 0, 1, false, H2Client.codeRefused(), true, :termNone)

    cancel = start_h2(:rst, H2Client.codeCancel())
    assert {:error, other} = h2_get(cancel)
    assert other.error == :protocol
    assert other.disposition == :dispIndeterminate
    assert other.retry == :retryIdempotent
    refute Client.retry_allowed?(other.retry, false)
    assert Client.retry_allowed?(other.retry, 1)
  end

  test "cleartext prior knowledge against muro-hello when the binary is built" do
    bin = Path.expand("c/muro-hello")

    if File.regular?(bin) do
      {port, stop} = start_hello(bin)

      try do
        assert {:ok, h1} = Client.exchange(%{}, method: "GET", url: "http://127.0.0.1:#{port}/")
        assert h1.status == 200
        assert h1.proto == 1
        assert h1.body == "hello\n"
        assert h1.disposition == :dispProcessed

        assert {:ok, h2} =
                 Client.exchange([http2_prior: true],
                   method: "GET",
                   url: "http://127.0.0.1:#{port}/"
                 )

        assert h2.status == 200
        assert h2.proto == 2
        assert h2.body == "hello\n"
        assert h2.disposition == :dispProcessed
        assert h2.retry == :retryNever
      after
        stop.()
      end
    end
  end

  describe "http/1.1 keep-alive pool" do
    setup do
      MuroHttp.Client.Pool.flush()
      flush_msgs()
      :ok
    end

    test "two requests reuse one connection" do
      s = start_pool(:keep)
      tag = s.tag
      assert {:ok, one} = get_path(s.port, "/one")
      assert one.body == "one"
      assert one.proto == 1
      assert {:ok, two} = get_path(s.port, "/two")
      assert two.body == "two"
      assert_receive {:accept, ^tag}, 1_000
      refute_received {:accept, ^tag}
      refute_received {:saw_close, ^tag}
      refute_received {:peer_closed, ^tag}
    end

    test "a server connection close opens a new connection" do
      s = start_pool(:close)
      tag = s.tag
      assert {:ok, a} = get_path(s.port, "/one")
      assert a.body == "bye"
      assert {:ok, b} = get_path(s.port, "/two")
      assert b.body == "bye"
      assert_receive {:accept, ^tag}, 1_000
      assert_receive {:accept, ^tag}, 1_000
      refute_received {:accept, ^tag}
    end

    test "a close-delimited response is not returned to the pool" do
      s = start_pool(:delim)
      tag = s.tag
      assert {:ok, a} = get_path(s.port, "/one")
      assert a.body == "bye"
      assert {:ok, b} = get_path(s.port, "/two")
      assert b.body == "bye"
      assert_receive {:accept, ^tag}, 1_000
      assert_receive {:accept, ^tag}, 1_000
      refute_received {:accept, ^tag}
    end

    test "a chunked response is reused" do
      s = start_pool(:keep)
      tag = s.tag
      assert {:ok, a} = get_path(s.port, "/chunk")
      assert a.body == "hello"
      assert {:ok, b} = get_path(s.port, "/chunk")
      assert b.body == "hello"
      assert_receive {:accept, ^tag}, 1_000
      refute_received {:accept, ^tag}
      refute_received {:saw_close, ^tag}
    end

    test "a same-origin redirect reuses the connection" do
      s = start_pool(:keep)
      tag = s.tag
      assert {:ok, resp} = get_path(s.port, "/page")
      assert resp.status == 200
      assert resp.body == "landed"
      assert_receive {:accept, ^tag}, 1_000
      refute_received {:accept, ^tag}
    end

    test "a redirect to another origin does not reuse the first socket" do
      other = start_pool(:keep)
      origin = start_pool(:keep, "http://127.0.0.1:#{other.port}/plain")
      origin_tag = origin.tag
      other_tag = other.tag
      assert {:ok, moved} = get_path(origin.port, "/go")
      assert moved.body == "here"
      assert {:ok, again_o} = get_path(origin.port, "/plain")
      assert again_o.body == "here"
      assert {:ok, again_t} = get_path(other.port, "/plain")
      assert again_t.body == "here"
      assert_receive {:accept, ^origin_tag}, 1_000
      refute_received {:accept, ^origin_tag}
      assert_receive {:accept, ^other_tag}, 1_000
      refute_received {:accept, ^other_tag}
    end

    test "an idle socket closed by the peer is replaced" do
      s = start_pool(:hold)
      tag = s.tag
      assert {:ok, first} = get_path(s.port, "/plain")
      assert first.body == "held"
      assert_receive {:accept, ^tag}, 1_000
      assert_receive {:idle, ^tag}, 1_000
      send(s.pid, :drop)
      assert_receive {:dropped, ^tag}, 1_000
      Process.sleep(50)
      assert {:ok, second} = get_path(s.port, "/plain")
      assert second.body == "held"
      assert_receive {:accept, ^tag}, 1_000
    end

    test "the pool does not grow without a bound" do
      n = MuroHttp.Client.Pool.max_idle() + 1
      servers = Enum.map(1..n, fn _ -> start_pool(:keep) end)
      first = hd(servers)
      first_tag = first.tag

      Enum.each(servers, fn s ->
        tag = s.tag
        assert {:ok, resp} = get_path(s.port, "/plain")
        assert resp.body == "here"
        assert_receive {:accept, ^tag}, 1_000
      end)

      assert_receive {:peer_closed, ^first_tag}, 1_000

      Enum.each(tl(servers), fn s ->
        tag = s.tag
        refute_received {:peer_closed, ^tag}
      end)

      assert {:ok, again} = get_path(first.port, "/plain")
      assert again.body == "here"
      assert_receive {:accept, ^first_tag}, 1_000
    end
  end

  defp h2_get(port) do
    Client.exchange([http2_prior: true, timeout_ms: 3000],
      method: "GET",
      url: "http://127.0.0.1:#{port}/"
    )
  end

  defp flush_msgs do
    receive do
      _ -> flush_msgs()
    after
      0 -> :ok
    end
  end

  defp get_path(port, path) do
    Client.exchange(%{}, method: "GET", url: "http://127.0.0.1:#{port}#{path}")
  end

  defp start_pool(mode, loc \\ nil) do
    parent = self()
    tag = make_ref()

    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, packet: :raw, active: false, reuseaddr: true, nodelay: true])

    {:ok, port} = :inet.port(listen)
    pid = spawn_link(fn -> pool_accept(listen, parent, tag, port, mode, loc) end)

    on_exit(fn ->
      :gen_tcp.close(listen)
      Process.exit(pid, :kill)
    end)

    %{port: port, pid: pid, tag: tag}
  end

  defp pool_accept(listen, parent, tag, port, mode, loc) do
    case :gen_tcp.accept(listen, 1_000) do
      {:ok, sock} ->
        send(parent, {:accept, tag})
        pool_conn(sock, parent, tag, port, mode, loc)
        _ = :gen_tcp.close(sock)
        pool_accept(listen, parent, tag, port, mode, loc)

      {:error, :timeout} ->
        pool_accept(listen, parent, tag, port, mode, loc)

      {:error, :closed} ->
        :ok

      {:error, _} ->
        :ok
    end
  end

  defp pool_conn(sock, parent, tag, port, mode, loc) do
    case read_req(sock, <<>>, 30_000) do
      {:ok, raw} ->
        if String.contains?(String.downcase(raw), "connection: close") do
          send(parent, {:saw_close, tag})
        end

        case mode do
          :close ->
            :gen_tcp.send(
              sock,
              "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbye"
            )

          :delim ->
            :gen_tcp.send(sock, "HTTP/1.1 200 OK\r\n\r\nbye")
            :gen_tcp.close(sock)

          :hold ->
            reply_keep(sock, "200 OK", "", "held")
            send(parent, {:idle, tag})

            receive do
              :drop -> :ok
            after
              5_000 -> :ok
            end

            _ = :inet.setopts(sock, linger: {true, 0})
            :gen_tcp.close(sock)
            send(parent, {:dropped, tag})

          :keep ->
            reply_for(sock, raw, port, loc)
            pool_conn(sock, parent, tag, port, mode, loc)
        end

      _ ->
        send(parent, {:peer_closed, tag})
    end
  end

  defp reply_for(sock, raw, port, loc) do
    cond do
      String.contains?(raw, " /one ") ->
        reply_keep(sock, "200 OK", "", "one")

      String.contains?(raw, " /two ") ->
        reply_keep(sock, "200 OK", "", "two")

      String.contains?(raw, " /chunk ") ->
        :gen_tcp.send(
          sock,
          "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        )

      String.contains?(raw, " /page ") ->
        reply_keep(sock, "302 Found", "Location: http://127.0.0.1:#{port}/next\r\n", "")

      String.contains?(raw, " /next ") ->
        reply_keep(sock, "200 OK", "", "landed")

      String.contains?(raw, " /go ") and is_binary(loc) ->
        reply_keep(sock, "302 Found", "Location: #{loc}\r\n", "")

      String.contains?(raw, " /plain ") ->
        reply_keep(sock, "200 OK", "", "here")

      true ->
        reply_keep(sock, "404 Not Found", "", "no")
    end
  end

  defp reply_keep(sock, status, extra, body) do
    :gen_tcp.send(sock, [
      "HTTP/1.1 ",
      status,
      "\r\n",
      extra,
      "Content-Length: ",
      Integer.to_string(byte_size(body)),
      "\r\n\r\n",
      body
    ])
  end

  defp start_tcp(handler) do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, packet: :raw, active: false, reuseaddr: true, nodelay: true])

    {:ok, port} = :inet.port(listen)
    pid = spawn_link(fn -> accept_loop(listen, handler) end)

    on_exit(fn ->
      :gen_tcp.close(listen)
      Process.exit(pid, :kill)
    end)

    port
  end

  defp accept_loop(listen, handler) do
    case :gen_tcp.accept(listen, 1000) do
      {:ok, sock} ->
        handler.(sock)
        :gen_tcp.close(sock)
        accept_loop(listen, handler)

      {:error, :timeout} ->
        accept_loop(listen, handler)

      {:error, :closed} ->
        :ok

      {:error, _} ->
        :ok
    end
  end

  defp read_req(sock, acc \\ <<>>, timeout \\ 2000) do
    if request_complete?(acc) do
      {:ok, acc}
    else
      case :gen_tcp.recv(sock, 0, timeout) do
        {:ok, bin} -> read_req(sock, acc <> bin, timeout)
        other -> other
      end
    end
  end

  defp request_complete?(bin) do
    case :binary.split(bin, "\r\n\r\n") do
      [head, rest] -> byte_size(rest) >= content_length(head)
      _ -> false
    end
  end

  defp content_length(head) do
    case Regex.run(~r/content-length:\s*(\d+)/i, head) do
      [_, n] -> String.to_integer(n)
      _ -> 0
    end
  end

  defp reply(sock, status, extra, body) do
    :gen_tcp.send(sock, [
      "HTTP/1.1 ",
      status,
      "\r\n",
      extra,
      "Content-Length: ",
      Integer.to_string(byte_size(body)),
      "\r\n",
      "Connection: close\r\n\r\n",
      body
    ])
  end

  defp start_h2(mode, arg) do
    start_tcp(fn sock ->
      send_frame(sock, 0, 4, 0, 0, <<>>)
      _ = read_until_headers(sock, <<>>, 0)

      case mode do
        :ok ->
          send_frame(sock, 1, 1, H2.flagEndHeaders(), 1, <<0x88>>)
          send_frame(sock, 2, 0, H2.flagEndStream(), 1, "hi")

        :goaway ->
          send_frame(sock, 8, 7, 0, 0, u31(arg) <> <<0, 0, 0, 0>>)

        :rst ->
          send_frame(sock, 4, 3, 0, 1, u32(arg))
      end

      drain(sock)
    end)
  end

  defp drain(sock) do
    case :gen_tcp.recv(sock, 0, 100) do
      {:ok, _} -> drain(sock)
      _ -> :ok
    end
  end

  defp read_until_headers(_sock, acc, spins) when spins > 8, do: acc

  defp read_until_headers(sock, acc, spins) do
    if client_headers?(acc) do
      acc
    else
      case :gen_tcp.recv(sock, 0, 1000) do
        {:ok, bin} -> read_until_headers(sock, acc <> bin, spins)
        _ -> read_until_headers(sock, acc, spins + 1)
      end
    end
  end

  defp client_headers?(<<"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", rest::binary>>),
    do: frame_is_headers?(rest)

  defp client_headers?(_), do: false

  defp frame_is_headers?(bin) when byte_size(bin) < 9, do: false

  defp frame_is_headers?(<<len::24, type, _flags, _sid::32, rest::binary>>) do
    if byte_size(rest) < len do
      false
    else
      <<_pay::binary-size(^len), more::binary>> = rest
      type == 1 or frame_is_headers?(more)
    end
  end

  defp send_frame(sock, len, ty, flags, sid, payload) do
    hdr = for i <- 0..8, into: <<>>, do: <<H2.encOctet(len, ty, flags, sid, i)>>
    :gen_tcp.send(sock, [hdr, payload])
  end

  defp u31(v) do
    <<band(bsr(v, 24), 0x7F), band(bsr(v, 16), 0xFF), band(bsr(v, 8), 0xFF), band(v, 0xFF)>>
  end

  defp u32(v) do
    <<band(bsr(v, 24), 0xFF), band(bsr(v, 16), 0xFF), band(bsr(v, 8), 0xFF), band(v, 0xFF)>>
  end

  defp start_hello(bin) do
    port =
      Port.open({:spawn_executable, bin}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: ["--bind", "127.0.0.1", "--port", "0", "--idle-ms", "2000", "--drain-ms", "200"]
      ])

    nport = await_listen(port, "")
    stop = fn -> Port.close(port) end
    {nport, stop}
  end

  defp await_listen(port, acc) do
    receive do
      {^port, {:data, bin}} ->
        acc = acc <> bin

        case Regex.run(~r/listening\s+\S+\s+(\d+)/, acc) do
          [_, n] -> String.to_integer(n)
          _ -> await_listen(port, acc)
        end

      {^port, {:exit_status, _}} ->
        flunk("muro-hello exited before listening")
    after
      5000 -> flunk("muro-hello did not print a port")
    end
  end
end
