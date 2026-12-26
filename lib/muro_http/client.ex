defmodule MuroHttp.Client do
  @moduledoc """
  HTTP client host. The books decide request shape, redirect policy,
  proxy selection, TLS name checks, and HTTP/2 retry disposition.
  This module performs sockets, `:ssl`, and I/O.

  `exchange/2` returns `{:ok, response}` when an HTTP response was
  read, including a 3xx that was not followed. Any other result is
  `{:error, response}`. `disposition` and `retry` come from
  `MuroHttp.H2Client` in both cases. Pass `retry` to
  `retry_allowed?/2` with the caller idempotent flag. The exchange
  does not read that flag and does not map a socket error onto a
  retry class.

  The calling process owns the socket while a request is in flight
  (`active: false`). HTTP/1.1 does not send `Connection`. A response
  framed by `Content-Length` or chunked encoding returns to an idle
  pool of at most 8 connections when the response book says to keep
  the socket. The pool key is scheme, host, and port, plus the proxy
  when one is used, and the CA file and directory. Cleartext HTTP/2
  is selected with `http2_prior` and is not pooled. TLS offers ALPN
  `h2` and `http/1.1`.
  """

  import Bitwise

  alias MuroHttp.Client.{Conn, Hpack, Pool}
  alias MuroHttp.Response, as: Resp
  alias MuroHttp.{Altsvc, Creq, H2, H2Client, H2sem, Proxy, Redir, TlsAuth, Url}

  defmodule Config do
    @moduledoc false
    defstruct ca_file: nil,
              ca_path: nil,
              max_redirects: -1,
              timeout_ms: 5000,
              no_proxy: nil,
              proxy: nil,
              alpn_http11_only: false,
              http2_prior: false
  end

  defmodule Response do
    @moduledoc false
    defstruct error: nil,
              error_msg: nil,
              status: 0,
              proto: 0,
              verified: false,
              disposition: :dispUnprocessed,
              retry: :retryAny,
              final_url: nil,
              body: <<>>,
              headers: [],
              alt_clear: false,
              alt_count: 0,
              alt_proto: "",
              alt_port: 0
  end

  @cl_url 8192
  @cl_hdr 16_384 + 1
  @cl_body 8 * 1024 * 1024
  @cl_hdrs 64
  @methods ~w(GET HEAD POST PUT PATCH DELETE OPTIONS CONNECT)

  @ft_data 0
  @ft_headers 1
  @ft_rst 3
  @ft_settings 4
  @ft_ping 6
  @ft_goaway 7
  @ft_window 8
  @ft_cont 9

  def config(opts \\ [])
  def config(%Config{} = cfg), do: cfg
  def config(nil), do: %Config{}
  def config(opts) when is_list(opts), do: struct!(Config, opts)
  def config(opts) when is_map(opts), do: struct!(Config, Map.to_list(opts))

  @doc """
  Book retry decision. `idempotent` is the caller flag: `true` or `1`
  allows `retryIdempotent`. `retryAny` ignores the flag. `retryNever`
  refuses it.
  """
  def retry_allowed?(retry, idempotent) do
    H2Client.retryAllows(retry, idempotent == true or idempotent == 1)
  end

  @doc """
  Perform one request, following redirects the book allows.

  `request` is a map or keyword list with `:method`, `:url`, optional
  `:headers` (`{name, value}` pairs), and optional `:body`.
  """
  def exchange(%Config{} = cfg, req), do: run(cfg, req)
  def exchange(nil, req), do: run(%Config{}, req)
  def exchange(cfg, req), do: run(config(cfg), req)

  defp run(cfg, req) do
    method = req_field(req, :method)
    url = req_field(req, :url)
    headers = req_field(req, :headers) || []
    body = req_field(req, :body)

    cond do
      not is_binary(method) or not is_binary(url) or not is_list(headers) ->
        {:error, blank_fail("request")}

      length(headers) > @cl_hdrs ->
        {:error, blank_fail("request")}

      true ->
        case to_body(body) do
          :error ->
            {:error, blank_fail("request")}

          {:ok, body} when byte_size(body) > @cl_body ->
            {:error, blank_fail("request")}

          {:ok, body} ->
            start_exchange(cfg, method, url, headers, body)
        end
    end
  end

  defp start_exchange(cfg, method, url, headers, body) do
    cond do
      not Creq.methodOk(method) ->
        {:error, blank_fail("method")}

      true ->
        case normalize_headers(headers) do
          :error ->
            {:error, blank_fail("header")}

          {:ok, headers} ->
            case canonical(url) do
              :error ->
                {:error, blank_fail("url")}

              {:ok, cur} ->
                maxr =
                  if cfg.max_redirects < 0, do: Redir.defaultMaxHops(), else: cfg.max_redirects

                tmo = if cfg.timeout_ms <= 0, do: 5000, else: cfg.timeout_ms
                deadline = System.monotonic_time(:millisecond) + tmo
                methw = Creq.methWord(Creq.methOf(method))

                redirect_loop(
                  cfg,
                  %Response{},
                  method,
                  method,
                  cur,
                  headers,
                  body,
                  methw,
                  0,
                  maxr,
                  deadline
                )
            end
        end
    end
  end

  defp redirect_loop(cfg, resp, method, orig, url, headers, body, methw, hops, maxr, deadline) do
    case do_round(cfg, resp, method, url, headers, body, deadline) do
      {:error, resp} ->
        {:error, %{resp | final_url: url}}

      {:ok, resp} ->
        if resp.status < 300 or resp.status > 308 or maxr == 0 do
          {:ok, %{resp | final_url: url}}
        else
          follow(cfg, resp, method, orig, url, headers, body, methw, hops, maxr, deadline)
        end
    end
  end

  defp follow(cfg, resp, _method, orig, url, headers, body, methw, hops, maxr, deadline) do
    loc = location_of(resp.headers)

    cond do
      loc == nil or loc == "" or byte_size(loc) >= @cl_url ->
        {:ok, %{resp | final_url: url}}

      true ->
        case resolve_loc(url, loc) do
          :error ->
            {:ok, %{resp | final_url: url}}

          {:ok, next} ->
            case {host_of(url), host_of(next)} do
              {{:ok, fh, fp, fs, _fv}, {:ok, th, tp, ts, _tv}} ->
                changed = not Redir.originSame(fs, fh, fp, ts, th, tp)
                hop = Redir.decide(hops, maxr, resp.status, fs, ts, changed, methw)

                if Redir.hopAct(hop) != :hopFollow do
                  stop_hop(resp, hop, hops, url)
                else
                  methw = Redir.hopMeth(hop)
                  method = meth_from(methw, orig)
                  drop = Redir.hopDropBody(hop)
                  body = if drop, do: <<>>, else: body

                  headers =
                    Enum.filter(headers, fn {name, _} -> Redir.keepHeader(name, changed, drop) end)

                  redirect_loop(
                    cfg,
                    %Response{},
                    method,
                    orig,
                    next,
                    headers,
                    body,
                    methw,
                    hops + 1,
                    maxr,
                    deadline
                  )
                end

              _ ->
                {:ok, %{resp | final_url: url}}
            end
        end
    end
  end

  defp stop_hop(resp, hop, hops, url) do
    resp =
      if Redir.hopWhy(hop) == :whyLimit and hops > 0 do
        %{resp | error: :redirect, error_msg: "redirect limit", final_url: url}
      else
        %{resp | final_url: url}
      end

    if resp.error == nil, do: {:ok, resp}, else: {:error, resp}
  end

  defp do_round(cfg, resp, method, url, headers, body, deadline) do
    case host_of(url) do
      :error ->
        {:error, fail_out(resp, :request, "url", false, 0, 0, false, 0, false, false)}

      {:ok, _host, _port, sch, _v6} when sch != 1 and sch != 2 ->
        {:error, fail_out(resp, :request, "url", false, 0, 0, false, 0, false, false)}

      {:ok, host, port, sch, v6} ->
        with {:ok, auth} <- fmt_host(host, v6, port, sch),
             {:ok, target} <- origin_target(url),
             true <- Creq.targetOk(:tkOrigin, target) do
          open_and_exchange(
            cfg,
            resp,
            method,
            host,
            port,
            sch,
            v6,
            auth,
            target,
            headers,
            body,
            deadline
          )
        else
          _ -> {:error, fail_out(resp, :request, "target", false, 0, 0, false, 0, false, false)}
        end
    end
  end

  defp open_and_exchange(
         cfg,
         resp,
         method,
         host,
         port,
         sch,
         v6,
         auth,
         target,
         headers,
         body,
         deadline
       ) do
    has_proxy = is_binary(cfg.proxy) and cfg.proxy != ""

    hit =
      if is_binary(cfg.no_proxy) and cfg.no_proxy != "" do
        Proxy.hit(cfg.no_proxy, host, port) == true
      else
        false
      end

    route = Proxy.choose(has_proxy, sch, hit)

    if route == :rtBad do
      {:error, fail_out(resp, :proxy, "proxy route", false, 0, 0, false, 0, false, false)}
    else
      connect_round(
        cfg,
        resp,
        route,
        method,
        host,
        port,
        sch,
        v6,
        auth,
        target,
        headers,
        body,
        deadline
      )
    end
  end

  defp connect_round(
         cfg,
         resp,
         route,
         method,
         host,
         port,
         sch,
         v6,
         auth,
         target,
         headers,
         body,
         deadline
       ) do
    proxied = route != :rtDirect

    proxy =
      if proxied do
        case host_of(cfg.proxy) do
          {:ok, phost, pport, 1, _pv6} -> {:ok, phost, pport}
          _ -> :error
        end
      else
        {:ok, nil, 0}
      end

    case proxy do
      :error ->
        {:error, fail_out(resp, :proxy, "proxy url", false, 0, 0, false, 0, false, false)}

      {:ok, phost, pport} ->
        # Cleartext prior-knowledge HTTP/2 must not take an HTTP/1.1 socket.
        allow_pool = not (cfg.http2_prior == true and sch == 1)
        key = pool_key(sch, host, port, phost, pport, cfg)

        run_conn(
          cfg,
          resp,
          route,
          method,
          host,
          port,
          sch,
          v6,
          auth,
          target,
          headers,
          body,
          deadline,
          key,
          allow_pool,
          phost,
          pport,
          true
        )
    end
  end

  defp run_conn(
         cfg,
         resp,
         route,
         method,
         host,
         port,
         sch,
         v6,
         auth,
         target,
         headers,
         body,
         deadline,
         key,
         allow_pool,
         phost,
         pport,
         take_pool
       ) do
    {conn, from_pool, open_err} =
      cond do
        take_pool and allow_pool ->
          case Pool.checkout(key) do
            {:ok, conn} ->
              {Conn.adopt(conn, deadline), true, nil}

            :empty ->
              open_fresh(route, host, port, deadline, phost, pport)
          end

        true ->
          open_fresh(route, host, port, deadline, phost, pport)
      end

    case open_err do
      {err, msg, _fallback} ->
        {:error, fail_out(resp, err, msg, false, 0, 0, false, 0, false, false)}

      nil ->
        try do
          {result, conn} =
            exchange_on(
              conn,
              from_pool,
              cfg,
              resp,
              route,
              method,
              host,
              port,
              sch,
              v6,
              auth,
              target,
              headers,
              body
            )

          maybe_retry(
            result,
            conn,
            from_pool,
            cfg,
            resp,
            route,
            method,
            host,
            port,
            sch,
            v6,
            auth,
            target,
            headers,
            body,
            deadline,
            key,
            allow_pool,
            phost,
            pport
          )
        catch
          kind, reason ->
            Conn.close(conn)
            :erlang.raise(kind, reason, __STACKTRACE__)
        end
    end
  end

  defp maybe_retry(
         {:error, bad} = result,
         conn,
         true,
         cfg,
         resp,
         route,
         method,
         host,
         port,
         sch,
         v6,
         auth,
         target,
         headers,
         body,
         deadline,
         key,
         allow_pool,
         phost,
         pport
       ) do
    if bad.disposition == :dispUnprocessed and bad.error in [:closed, :timeout, :tls] do
      Conn.close(conn)

      run_conn(
        cfg,
        resp,
        route,
        method,
        host,
        port,
        sch,
        v6,
        auth,
        target,
        headers,
        body,
        deadline,
        key,
        allow_pool,
        phost,
        pport,
        false
      )
    else
      release(conn, key, allow_pool)
      result
    end
  end

  defp maybe_retry(
         result,
         conn,
         _from_pool,
         _cfg,
         _resp,
         _route,
         _method,
         _host,
         _port,
         _sch,
         _v6,
         _auth,
         _target,
         _headers,
         _body,
         _deadline,
         key,
         allow_pool,
         _phost,
         _pport
       ) do
    release(conn, key, allow_pool)
    result
  end

  defp release(conn, key, allow_pool) do
    if allow_pool and conn.reuse, do: Pool.checkin(key, conn), else: Conn.close(conn)
  end

  defp open_fresh(:rtDirect, host, port, deadline, _phost, _pport) do
    case Conn.connect(host, port, deadline) do
      {:ok, conn} -> {conn, false, nil}
      {:error, err} -> {nil, false, {err, "connect", :connect}}
    end
  end

  defp open_fresh(_route, _host, _port, deadline, phost, pport) do
    case Conn.connect(phost, pport, deadline) do
      {:ok, conn} -> {conn, false, nil}
      {:error, err} -> {nil, false, {err, "proxy connect", :proxy}}
    end
  end

  defp pool_key(sch, host, port, nil, _pport, cfg) do
    {:h1, sch, String.downcase(host), port, :direct, cfg.ca_file || "", cfg.ca_path || ""}
  end

  defp pool_key(sch, host, port, phost, pport, cfg) do
    {:h1, sch, String.downcase(host), port, {String.downcase(phost), pport}, cfg.ca_file || "",
     cfg.ca_path || ""}
  end

  defp exchange_on(
         conn,
         from_pool,
         cfg,
         resp,
         route,
         method,
         host,
         port,
         sch,
         v6,
         auth,
         target,
         headers,
         body
       ) do
    # A socket checked out of the pool already finished CONNECT and TLS.
    # A retry after that socket fails opens a fresh one and runs both.
    tunnel =
      if from_pool do
        {:ok, conn}
      else
        maybe_connect_tunnel(conn, route, host, v6, port)
      end

    case tunnel do
      {:error, resp} ->
        {{:error, resp}, conn}

      {:ok, conn} ->
        case request_target(route, sch, auth, target) do
          {:error, resp} ->
            {{:error, resp}, conn}

          {:ok, tgt, tk} ->
            case maybe_tls(conn, cfg, resp, host, sch) do
              {:error, conn, resp} ->
                {{:error, resp}, conn}

              {:ok, conn, resp} ->
                case speak(conn, cfg, resp, method, sch, auth, tgt, tk, headers, body) do
                  {:ok, conn, resp} -> {{:ok, resp}, conn}
                  {:error, conn, resp} -> {{:error, resp}, conn}
                end
            end
        end
    end
  end

  defp maybe_connect_tunnel(conn, :rtConnect, host, v6, port) do
    with {:ok, cauth} <- fmt_authority(host, v6, port),
         true <- Creq.authorityOk(cauth) do
      case write_h1(conn, false, "CONNECT", cauth, :tkAuthority, cauth, [], <<>>) do
        {:request, _conn, _sent} ->
          {:error,
           fail_out(%Response{}, :proxy, "connect target", false, 0, 0, false, 0, false, false)}

        {:io, _conn, _sent, err} ->
          {:error, fail_out(%Response{}, err, "connect", false, 0, 0, false, 0, false, false)}

        {:ok, conn, _sent} ->
          case read_h1(conn, :rkConnect, %Response{}, true) do
            {:ok, conn, tun} when tun.status >= 200 and tun.status <= 299 ->
              {:ok, conn}

            _ ->
              {:error,
               fail_out(
                 %Response{},
                 :proxy,
                 "connect status",
                 false,
                 0,
                 0,
                 false,
                 0,
                 false,
                 false
               )}
          end
      end
    else
      _ ->
        {:error,
         fail_out(%Response{}, :proxy, "connect target", false, 0, 0, false, 0, false, false)}
    end
  end

  defp maybe_connect_tunnel(conn, _route, _host, _v6, _port), do: {:ok, conn}

  defp request_target(:rtForward, sch, auth, target) do
    scheme = if sch == 2, do: "https", else: "http"
    abs = scheme <> "://" <> auth <> target

    if byte_size(abs) < @cl_url and Creq.absoluteOk(abs) do
      {:ok, abs, :tkAbsolute}
    else
      {:error,
       fail_out(%Response{}, :request, "absolute-form", false, 0, 0, false, 0, false, false)}
    end
  end

  defp request_target(_route, _sch, _auth, target), do: {:ok, target, :tkOrigin}

  # A pooled TLS socket already finished the handshake and the name check.
  defp maybe_tls(%Conn{mod: :ssl} = conn, _cfg, resp, _host, 2) do
    if TlsAuth.maySend(:skHttps, true) do
      {:ok, conn, %{resp | verified: true}}
    else
      {:error, conn,
       fail_out(
         %{resp | verified: false},
         :unverified,
         "tls",
         false,
         0,
         0,
         false,
         0,
         false,
         false
       )}
    end
  end

  defp maybe_tls(conn, cfg, resp, host, 2) do
    case tls_opts(cfg, host) do
      :error ->
        {:error,
         fail_out(%{resp | verified: false}, :tls, "tls", false, 0, 0, false, 0, false, false)}

      {:ok, opts} ->
        case Conn.upgrade_tls(conn, opts) do
          {:error, conn, err} ->
            {:error, conn,
             fail_out(
               %{resp | verified: false},
               err,
               "tls",
               false,
               0,
               0,
               false,
               0,
               false,
               false
             )}

          {:ok, conn} ->
            if tls_verified?(conn, host) and TlsAuth.maySend(:skHttps, true) do
              {:ok, conn, %{resp | verified: true}}
            else
              {:error, conn,
               fail_out(
                 %{resp | verified: false},
                 :unverified,
                 "tls",
                 false,
                 0,
                 0,
                 false,
                 0,
                 false,
                 false
               )}
            end
        end
    end
  end

  defp maybe_tls(conn, _cfg, resp, _host, sch) do
    sk = if sch == 1, do: :skHttp, else: :skOther

    if TlsAuth.maySend(sk, false) do
      {:ok, conn, %{resp | verified: true}}
    else
      {:error, conn, fail_out(resp, :unverified, "scheme", false, 0, 0, false, 0, false, false)}
    end
  end

  defp speak(conn, cfg, resp, method, sch, auth, target, tk, headers, body) do
    use_h2 = if conn.mod == :ssl, do: alpn_h2?(conn), else: cfg.http2_prior == true
    resp = %{resp | proto: if(use_h2, do: 2, else: 1)}

    if use_h2 do
      scheme = if sch == 2, do: "https", else: "http"
      rk = req_kind(Creq.respKindWord(Creq.methOf(method)))
      h2_exchange(conn, resp, method, scheme, auth, target, headers, body, rk)
    else
      h1_exchange(
        conn,
        resp,
        method,
        target,
        tk,
        auth,
        headers,
        body,
        Creq.respKindWord(Creq.methOf(method))
      )
    end
  end

  defp h1_exchange(conn, resp, method, target, tk, auth, headers, body, rk_word) do
    case write_h1(conn, false, method, target, tk, auth, headers, body) do
      {:request, conn, sent} ->
        {:error, conn, fail_out(resp, :request, "request", sent, 0, 0, false, 0, false, false)}

      {:io, conn, sent, err} ->
        {:error, conn, fail_out(resp, err, "writing request", sent, 0, 0, false, 0, false, false)}

      {:ok, conn, sent} ->
        case read_h1(conn, req_kind(rk_word), resp, sent) do
          {:ok, conn, resp} -> {:ok, conn, %{resp | proto: 1}}
          {:error, conn, resp} -> {:error, conn, %{resp | proto: 1}}
        end
    end
  end

  defp write_h1(conn, sent, method, target, tk, hosthdr, headers, body) do
    plan = Creq.bodyPlan(body != <<>>, false, false, false)

    cond do
      not Creq.methodOk(method) or not Creq.targetOk(tk, target) or plan == :bpReject ->
        {:request, conn, sent}

      true ->
        pieces = ["#{method} #{target} HTTP/1.1\r\nHost: #{hosthdr}\r\n"]

        pieces =
          if body != <<>> or plan == :bpLength do
            width = Creq.clWidth(byte_size(body))

            if width == 0 or width >= 32 do
              :bad
            else
              digits =
                for i <- 0..(width - 1), into: <<>>, do: <<Creq.clDigit(byte_size(body), i)>>

              pieces ++ ["Content-Length: ", digits, "\r\n"]
            end
          else
            pieces
          end

        case pieces do
          :bad ->
            {:request, conn, sent}

          pieces ->
            case header_pieces(pieces, headers) do
              :error ->
                {:request, conn, sent}

              pieces ->
                # HTTP/1.1 persistence is the default. creq rejects a caller
                # Connection header, so the host does not emit one.
                pieces = pieces ++ ["\r\n", body]
                write_pieces(conn, sent, pieces)
            end
        end
    end
  end

  defp header_pieces(pieces, []), do: pieces

  defp header_pieces(pieces, [{name, value} | rest]) do
    value = value || ""

    if Creq.callerHeaderOk(name) and Creq.headerValueOk(value) do
      header_pieces(pieces ++ [name, ": ", value, "\r\n"], rest)
    else
      :error
    end
  end

  defp write_pieces(conn, sent, []), do: {:ok, conn, sent}

  defp write_pieces(conn, sent, [bin | rest]) do
    bin = if is_binary(bin), do: bin, else: IO.iodata_to_binary(bin)

    if bin == "" do
      write_pieces(conn, sent, rest)
    else
      case Conn.write(conn, bin) do
        {:ok, conn} -> write_pieces(conn, true, rest)
        {:error, conn, err} -> {:io, conn, sent, err}
      end
    end
  end

  defp read_h1(conn, rk, resp, sent), do: read_head(conn, <<>>, 0, rk, resp, sent)

  defp read_head(conn, buf, infos, rk, resp, sent) do
    parsed =
      if buf == <<>> do
        {:rsNeedMore, nil}
      else
        hr = Resp.parseHeadDefault(rk, buf)
        {Resp.headStatus(hr), hr}
      end

    case parsed do
      {:rsErr, _} ->
        {:error, conn,
         fail_out(resp, :protocol, "response head rejected", sent, 0, 0, false, 0, false, false)}

      {:rsOk, hr} ->
        code = Resp.headCode(hr)

        if code >= 100 and code < 200 and code != 101 and infos < 8 do
          end_at = Resp.headEnd(hr)

          if end_at > byte_size(buf) do
            {:error, conn,
             fail_out(
               resp,
               :protocol,
               "informational overrun",
               sent,
               0,
               0,
               false,
               0,
               false,
               false
             )}
          else
            rest = binary_part(buf, end_at, byte_size(buf) - end_at)
            read_head(conn, rest, infos + 1, rk, resp, sent)
          end
        else
          finish_head(conn, buf, hr, resp, sent)
        end

      _ ->
        if byte_size(buf) >= @cl_hdr do
          {:error, conn,
           fail_out(
             resp,
             :protocol,
             "response headers too large",
             sent,
             0,
             0,
             false,
             0,
             false,
             false
           )}
        else
          case Conn.read_some(conn) do
            {:ok, conn, bin} ->
              {conn, buf} = take_room(conn, buf, bin, @cl_hdr)
              read_head(conn, buf, infos, rk, resp, sent)

            :eof ->
              {:error, conn,
               fail_out(
                 resp,
                 :closed,
                 "connection closed before headers",
                 sent,
                 0,
                 0,
                 false,
                 0,
                 false,
                 false
               )}

            {:error, conn, err} ->
              {:error, conn,
               fail_out(resp, err, "reading response", sent, 0, 0, false, 0, false, false)}
          end
        end
    end
  end

  defp finish_head(conn, buf, hr, resp, sent) do
    code = Resp.headCode(hr)
    resp = %{resp | status: code}

    case copy_h1_headers(resp, buf, Resp.headFieldCount(hr)) do
      :error ->
        {:error, conn,
         fail_out(resp, :protocol, "out of memory", sent, 0, 0, false, 0, false, true)}

      resp ->
        resp = take_alts(resp, Resp.findHeader(buf, "alt-svc"))
        conn = Conn.arm_reuse(conn, Resp.headKeep(hr) == :kKeep)
        read_body(conn, buf, hr, resp, sent)
    end
  end

  defp copy_h1_headers(resp, buf, count) do
    Enum.reduce_while(0..max(count - 1, -1)//1, resp, fn i, resp ->
      if i < 0 do
        {:halt, resp}
      else
        case add_hdr(resp, Resp.headerName(buf, i), Resp.headerValue(buf, i)) do
          :error -> {:halt, :error}
          resp -> {:cont, resp}
        end
      end
    end)
  end

  defp read_body(conn, buf, hr, resp, sent) do
    mode = Resp.headBodyMode(hr)
    end_at = Resp.headEnd(hr)

    cond do
      mode == :bmNone ->
        if end_at > byte_size(buf) do
          {:error, conn, fail_out(resp, :protocol, "pushback", sent, 0, 0, false, 0, false, true)}
        else
          conn = Conn.pushback(conn, binary_part(buf, end_at, byte_size(buf) - end_at))
          {:ok, Conn.commit_reuse(conn), done_h1(resp, sent)}
        end

      mode == :bmLength ->
        read_length_body(conn, buf, hr, end_at, resp, sent)

      mode == :bmChunked ->
        if end_at > byte_size(buf) do
          {:error, conn,
           fail_out(resp, :protocol, "chunk offset", sent, 0, 0, false, 0, false, true)}
        else
          read_chunks(
            conn,
            buf,
            end_at,
            max(byte_size(buf), 2048),
            Resp.chunkStart(),
            resp,
            sent,
            false
          )
        end

      true ->
        read_close_body(conn, buf, end_at, resp, sent)
    end
  end

  defp read_length_body(conn, buf, hr, end_at, resp, sent) do
    cl = Resp.headContentLength(hr)
    has = Resp.headHasContentLength(hr)

    cond do
      not has or cl > @cl_body or end_at > byte_size(buf) ->
        {:error, conn,
         fail_out(resp, :protocol, "content-length", sent, 0, 0, false, 0, false, true)}

      true ->
        have = binary_part(buf, end_at, byte_size(buf) - end_at)

        {have, conn} =
          if byte_size(have) > cl do
            <<keep::binary-size(^cl), extra::binary>> = have
            {keep, Conn.pushback(conn, extra)}
          else
            {have, conn}
          end

        fill_length(conn, have, cl, resp, sent)
    end
  end

  defp fill_length(conn, have, cl, resp, sent) do
    if byte_size(have) >= cl do
      {:ok, Conn.commit_reuse(conn), done_h1(%{resp | body: have}, sent)}
    else
      case Conn.read_some(conn) do
        {:ok, conn, bin} ->
          need = cl - byte_size(have)

          {take, rest} =
            if byte_size(bin) > need do
              <<t::binary-size(^need), r::binary>> = bin
              {t, r}
            else
              {bin, <<>>}
            end

          fill_length(Conn.pushback(conn, rest), have <> take, cl, resp, sent)

        :eof ->
          {:error, conn,
           fail_out(
             %{resp | body: have},
             :closed,
             "body short",
             sent,
             0,
             0,
             false,
             0,
             false,
             true
           )}

        {:error, conn, err} ->
          {:error, conn,
           fail_out(%{resp | body: have}, err, "reading body", sent, 0, 0, false, 0, false, true)}
      end
    end
  end

  defp read_chunks(conn, buf, pos, cap, ck, resp, sent, grew) do
    cond do
      Resp.ckIsDone(ck) ->
        finish_chunks(conn, buf, pos, resp, sent)

      Resp.ckIsBad(ck) ->
        {:error, conn,
         fail_out(resp, :protocol, "chunked body", sent, 0, 0, false, 0, false, true)}

      pos >= byte_size(buf) ->
        case read_more(conn, buf, cap, resp, sent) do
          {:ok, conn, buf, cap} -> read_chunks(conn, buf, pos, cap, ck, resp, sent, true)
          {:error, conn, resp} -> {:error, conn, resp}
        end

      true ->
        cs = Resp.chunkNextDefault(ck, binary_part(buf, pos, byte_size(buf) - pos))
        cst = Resp.stepStatus(cs)
        used = Resp.stepConsumed(cs)

        cond do
          used > byte_size(buf) - pos ->
            {:error, conn,
             fail_out(resp, :protocol, "chunk consumed", sent, 0, 0, false, 0, false, true)}

          cst == :ckBad ->
            {:error, conn,
             fail_out(resp, :protocol, "chunked body", sent, 0, 0, false, 0, false, true)}

          cst == :ckNeedMore and used == 0 and not grew ->
            {:error, conn,
             fail_out(resp, :protocol, "chunked body", sent, 0, 0, false, 0, false, true)}

          true ->
            {resp, bad?} =
              if cst == :ckData do
                doff = Resp.stepDataOff(cs)
                dlen = Resp.stepDataLen(cs)

                if doff > used or dlen > used - doff do
                  {resp, true}
                else
                  case append_body(resp, binary_part(buf, pos + doff, dlen)) do
                    :error -> {resp, true}
                    {:ok, resp} -> {resp, false}
                  end
                end
              else
                {resp, false}
              end

            if bad? do
              {:error, conn,
               fail_out(resp, :protocol, "chunk data", sent, 0, 0, false, 0, false, true)}
            else
              ck = Resp.stepNext(cs)

              if cst == :ckDone do
                finish_chunks(conn, buf, pos + used, resp, sent)
              else
                read_chunks(conn, buf, pos + used, cap, ck, resp, sent, false)
              end
            end
        end
    end
  end

  defp read_more(conn, buf, cap, resp, sent) do
    cap =
      if cap < byte_size(buf) + 1024 do
        min(max(cap * 2, 2048), @cl_hdr + @cl_body)
      else
        cap
      end

    if cap <= byte_size(buf) do
      {:error, conn,
       fail_out(resp, :protocol, "chunked too large", sent, 0, 0, false, 0, false, true)}
    else
      case Conn.read_some(conn) do
        {:ok, conn, bin} ->
          {conn, buf} = take_room(conn, buf, bin, cap)
          {:ok, conn, buf, cap}

        :eof ->
          {:error, conn,
           fail_out(resp, :closed, "chunked read", sent, 0, 0, false, 0, false, true)}

        {:error, conn, err} ->
          {:error, conn, fail_out(resp, err, "chunked read", sent, 0, 0, false, 0, false, true)}
      end
    end
  end

  defp finish_chunks(conn, buf, pos, resp, sent) do
    conn =
      if pos < byte_size(buf) do
        Conn.pushback(conn, binary_part(buf, pos, byte_size(buf) - pos))
      else
        conn
      end

    {:ok, Conn.commit_reuse(conn), done_h1(resp, sent)}
  end

  defp read_close_body(conn, buf, end_at, resp, sent) do
    if end_at > byte_size(buf) do
      {:error, conn, fail_out(resp, :protocol, "close offset", sent, 0, 0, false, 0, false, true)}
    else
      case append_body(resp, binary_part(buf, end_at, byte_size(buf) - end_at)) do
        :error ->
          {:error, conn,
           fail_out(resp, :protocol, "body too large", sent, 0, 0, false, 0, false, true)}

        {:ok, resp} ->
          close_loop(conn, resp, sent)
      end
    end
  end

  defp close_loop(conn, resp, sent) do
    case Conn.read_some(conn) do
      :eof ->
        {:ok, Conn.commit_reuse(conn), done_h1(resp, sent)}

      {:error, conn, err} ->
        {:error, conn, fail_out(resp, err, "reading body", sent, 0, 0, false, 0, false, true)}

      {:ok, conn, bin} ->
        case append_body(resp, bin) do
          :error ->
            {:error, conn,
             fail_out(resp, :protocol, "body too large", sent, 0, 0, false, 0, false, true)}

          {:ok, resp} ->
            close_loop(conn, resp, sent)
        end
    end
  end

  defp done_h1(resp, sent) do
    resp = set_disp(resp, sent, 0, 0, false, 0, false, true)
    %{resp | error: nil, error_msg: nil}
  end

  defp h2_exchange(conn, resp, method, scheme, authority, path, headers, body, rk) do
    sid = 1

    if not H2Client.clientSidOk(sid) do
      {:error, conn,
       fail_out(resp, :protocol, "stream id", false, 0, sid, false, 0, false, false)}
    else
      window = H2sem.defaultWindow()
      raise = H2sem.recvConnRaise(@cl_body)

      with {:ok, conn} <- Conn.write(conn, H2Client.clientPreface()),
           {:ok, conn} <- Conn.write(conn, H2Client.settingsFrame()),
           {:ok, conn, recv_conn} <- open_recv_window(conn, resp, window, raise, sid) do
        case Hpack.encode_request(method, scheme, authority, path, headers) do
          :error ->
            {:error, conn,
             fail_out(resp, :request, "hpack encode", false, 0, sid, false, 0, false, false)}

          {:ok, enc} ->
            s = %{
              resp: resp,
              sent: false,
              sid: sid,
              phase: :cpNeedSettings,
              sst: :ssIdle,
              expect: 0,
              max_frame: H2Client.maxFrameSize(),
              send_conn: window,
              send_stream: window,
              peer_init: H2sem.defaultWindowWord(),
              recv_conn: recv_conn,
              recv_stream: window,
              recv_held: 0,
              raise: raise,
              got_settings: false,
              acked: false,
              has_go: false,
              rst_on: false,
              terminal: false,
              headers_sent: false,
              stream_raised: false,
              stream_wu_sent: raise == 0,
              peer_reset: false,
              no_body: rk == :rkHead,
              last_id: 0,
              rst_code: 0,
              has_len: 0,
              content_len: 0,
              got: 0,
              body_off: 0,
              body: body,
              body_complete: false,
              block: <<>>,
              block_open: false,
              block_es: false,
              block_sid: 0,
              table: Hpack.table_init(H2Client.headerTableSize()),
              enc: enc
            }

            h2_loop(conn, s)
        end
      else
        {:error, conn, err} when is_atom(err) ->
          {:error, conn, fail_out(resp, err, "preface", false, 0, sid, false, 0, false, false)}

        {:error, conn, resp} ->
          {:error, conn, resp}
      end
    end
  end

  defp open_recv_window(conn, _resp, window, raise, _sid) when raise == 0, do: {:ok, conn, window}

  defp open_recv_window(conn, resp, window, raise, sid) do
    case apply_window(window, 0, raise) do
      {:error, code, is_conn} ->
        {conn, _sent} = signal_err(conn, false, sid, is_conn, code)

        {:error, conn,
         fail_out(resp, :protocol, "flow control", false, 0, sid, false, 0, false, false)}

      {:ok, recv_conn} ->
        case emit_wu(conn, false, 0, raise) do
          {:ok, conn, _sent} ->
            {:ok, conn, recv_conn}

          {:error, conn, err, _sent} ->
            {:error, conn, fail_out(resp, err, "window", false, 0, sid, false, 0, false, false)}
        end
    end
  end

  defp h2_loop(conn, %{body_complete: done, peer_reset: reset} = s) when done or reset,
    do: h2_finish(conn, s)

  defp h2_loop(conn, s) do
    case h2_ack(conn, s) do
      {:error, _, _} = err -> err
      {:ok, conn, s} -> h2_turn(conn, s)
    end
  end

  defp h2_ack(conn, %{got_settings: true, acked: false} = s) do
    case write_frame(conn, s.sent, false, 0, @ft_settings, H2.flagAck(), 0, <<>>) do
      {:ok, conn, sent} ->
        {:ok, conn, %{s | acked: true, sent: sent}}

      {:error, conn, err, sent} ->
        h2_fail(conn, %{s | sent: sent}, err, "settings ack")
    end
  end

  defp h2_ack(conn, s), do: {:ok, conn, s}

  defp h2_turn(conn, s) do
    {readable, conn} = Conn.readable?(conn)
    do_read = not s.got_settings or not s.acked or readable

    cond do
      do_read ->
        h2_read(conn, s)

      not s.headers_sent ->
        h2_send_headers(conn, s)

      s.body_off < byte_size(s.body) and s.stream_wu_sent ->
        h2_send_data(conn, s)

      s.stream_wu_sent ->
        h2_read(conn, s)

      true ->
        h2_send_stream_wu(conn, s)
    end
  end

  defp h2_send_headers(conn, s) do
    fl =
      if s.body == <<>>,
        do: bor(H2.flagEndHeaders(), H2.flagEndStream()),
        else: H2.flagEndHeaders()

    ev = if s.body == <<>>, do: :evSendHeadersEnd, else: :evSendHeaders
    enc_n = byte_size(s.enc)

    cond do
      enc_n > s.max_frame ->
        h2_fail(conn, s, :protocol, "request headers")

      true ->
        case apply_stream(s.sst, ev, s.sid) do
          :error ->
            h2_fail(conn, s, :protocol, "request headers")

          {:ok, sst} ->
            case write_frame(conn, s.sent, true, enc_n, @ft_headers, fl, s.sid, s.enc) do
              {:error, conn, err, sent} ->
                h2_fail(conn, %{s | sent: sent}, err, "request headers")

              {:ok, conn, sent} ->
                s = %{s | sent: sent, sst: sst, headers_sent: true}

                case raise_stream_window(conn, s) do
                  {:error, _, _} = err ->
                    err

                  {:ok, conn, s} ->
                    if s.stream_wu_sent, do: h2_loop(conn, s), else: h2_send_stream_wu(conn, s)
                end
            end
        end
    end
  end

  defp raise_stream_window(conn, s) do
    if s.stream_raised or s.raise == 0 do
      {:ok, conn, s}
    else
      case apply_window(s.recv_stream, s.sid, s.raise) do
        {:ok, recv_stream} -> {:ok, conn, %{s | recv_stream: recv_stream, stream_raised: true}}
        {:error, code, is_conn} -> h2_flow_fail(conn, s, is_conn, code)
      end
    end
  end

  defp h2_send_stream_wu(conn, s) do
    {readable, conn} = Conn.readable?(conn)

    if readable do
      h2_read(conn, s)
    else
      case emit_wu(conn, s.sent, s.sid, s.raise) do
        {:ok, conn, sent} ->
          h2_loop(conn, %{s | sent: sent, stream_wu_sent: true})

        {:error, conn, err, sent} ->
          s = %{s | sent: sent}
          {pending, conn} = Conn.pending?(conn)

          if pending do
            h2_read(Conn.clear_err(conn), s)
          else
            h2_fail(conn, s, err, "window")
          end
      end
    end
  end

  defp h2_send_data(conn, s) do
    room = H2sem.sendable(s.send_conn, s.send_stream, s.max_frame)
    remain = byte_size(s.body) - s.body_off

    if room > 0 do
      room = min(room, remain)
      last = s.body_off + room == byte_size(s.body)
      acct = H2sem.dataSend(s.send_conn, s.send_stream, s.max_frame, room)

      if H2sem.acctClass(acct) != H2sem.clsOkW() do
        h2_fail(conn, %{s | sent: true}, :protocol, "send window")
      else
        ev = if last, do: :evSendDataEnd, else: :evSendData
        flags = if last, do: H2.flagEndStream(), else: 0
        piece = binary_part(s.body, s.body_off, room)

        case apply_stream(s.sst, ev, s.sid) do
          :error ->
            h2_fail(conn, %{s | sent: true}, :protocol, "request body")

          {:ok, sst} ->
            case write_frame(conn, true, true, room, @ft_data, flags, s.sid, piece) do
              {:error, conn, err, sent} ->
                h2_fail(conn, %{s | sent: sent, sst: sst}, err, "request body")

              {:ok, conn, sent} ->
                s = %{
                  s
                  | sent: sent,
                    sst: sst,
                    send_conn: H2sem.acctConn(acct),
                    send_stream: H2sem.acctStream(acct),
                    body_off: s.body_off + room
                }

                h2_loop(conn, s)
            end
        end
      end
    else
      h2_read(conn, s)
    end
  end

  defp h2_read(conn, s) do
    case read_frame(conn, s.max_frame) do
      {:ok, conn, frame} ->
        h2_frame(conn, s, frame)

      {:error, conn, err} ->
        term = if s.sent, do: s.terminal, else: false
        h2_fail(conn, s, err, "reading frame", term)
    end
  end

  defp read_frame(conn, max_frame) do
    case Conn.read_exact(conn, 9) do
      {:error, conn, err} ->
        {:error, conn, err}

      {:ok, conn, hdr} ->
        n = H2.hdrLen(hdr)

        cond do
          n > max_frame ->
            {:error, %{conn | err: :protocol}, :protocol}

          n == 0 ->
            {:ok, conn, hdr}

          true ->
            case Conn.read_exact(conn, n) do
              {:ok, conn, pay} -> {:ok, conn, hdr <> pay}
              {:error, conn, err} -> {:error, conn, err}
            end
        end
    end
  end

  defp h2_frame(conn, s, frame) do
    verd = H2.checkFramePhase(frame, s.max_frame, :roleClient, s.expect, s.phase)
    cls = H2.classOf(verd)
    hdr = binary_part(frame, 0, 9)
    pay = binary_part(frame, 9, byte_size(frame) - 9)
    ty = H2.hdrType(hdr)
    flags = H2.hdrFlags(hdr)
    fsid = H2.hdrSid(hdr)
    plen = H2.hdrLen(hdr)

    if cls in [:clsConn, :clsStream, :clsMore] do
      h2_fail(conn, s, :protocol, "frame rejected")
    else
      s = %{
        s
        | phase: H2.nextPhase(s.phase, ty, flags),
          expect: H2.nextExpect(ty, flags, fsid, s.expect)
      }

      case h2_dispatch(conn, s, ty, flags, fsid, pay, plen) do
        {:error, _, _} = err ->
          err

        {:ok, conn, s} ->
          if s.has_go and not s.terminal and s.last_id < s.sid do
            h2_fail(conn, s, :protocol, "goaway", false)
          else
            h2_loop(conn, s)
          end
      end
    end
  end

  defp h2_dispatch(conn, s, @ft_settings, flags, _fsid, pay, plen) do
    if flagged?(flags, H2.flagAck()) do
      {:ok, conn, s}
    else
      parse_settings(conn, %{s | got_settings: true}, pay, plen, 0)
    end
  end

  defp h2_dispatch(conn, s, @ft_ping, flags, _fsid, pay, plen) do
    if not flagged?(flags, H2.flagAck()) and plen == 8 do
      case write_frame(conn, s.sent, false, 8, @ft_ping, H2.flagAck(), 0, pay) do
        {:ok, conn, sent} -> {:ok, conn, %{s | sent: sent}}
        {:error, conn, err, sent} -> h2_fail(conn, %{s | sent: sent}, err, "ping")
      end
    else
      {:ok, conn, s}
    end
  end

  defp h2_dispatch(conn, s, @ft_window, _flags, fsid, pay, plen) when plen >= 4 do
    <<a, b, c, d, _::binary>> = pay
    inc = H2.be31(a, b, c, d)

    cond do
      fsid == 0 ->
        case apply_window(s.send_conn, 0, inc) do
          {:ok, win} -> {:ok, conn, %{s | send_conn: win}}
          {:error, code, is_conn} -> h2_flow_fail(conn, s, is_conn, code)
        end

      fsid == s.sid ->
        case apply_window(s.send_stream, s.sid, inc) do
          {:ok, win} -> {:ok, conn, %{s | send_stream: win}}
          {:error, code, is_conn} -> h2_flow_fail(conn, s, is_conn, code)
        end

      true ->
        {conn, sent} = signal_err(conn, s.sent, s.sid, true, H2.codeProtocol())
        h2_fail(conn, %{s | sent: sent}, :protocol, "protocol")
    end
  end

  defp h2_dispatch(conn, s, @ft_goaway, _flags, _fsid, pay, plen) when plen >= 8 do
    <<a, b, c, d, _::binary>> = pay
    last = H2.be31(a, b, c, d)
    s = %{s | has_go: true, last_id: last}

    if not s.terminal and s.sent and last < s.sid do
      h2_fail(conn, s, :protocol, "goaway", false)
    else
      {:ok, conn, s}
    end
  end

  defp h2_dispatch(conn, s, @ft_rst, _flags, fsid, pay, plen) when plen >= 4 and fsid == s.sid do
    <<a, b, c, d, _::binary>> = pay
    code = H2.be32(a, b, c, d)

    sst =
      case apply_stream(s.sst, :evRecvRst, s.sid) do
        {:ok, sst} -> sst
        :error -> s.sst
      end

    {:ok, conn, %{s | rst_on: true, rst_code: code, peer_reset: true, sst: sst}}
  end

  defp h2_dispatch(conn, s, ty, flags, fsid, pay, plen) when ty in [@ft_headers, @ft_cont] do
    h2_header_frame(conn, s, ty, flags, fsid, pay, plen)
  end

  defp h2_dispatch(conn, s, @ft_data, flags, fsid, pay, plen) when fsid == s.sid do
    h2_data_frame(conn, s, flags, pay, plen)
  end

  defp h2_dispatch(conn, s, _ty, _flags, _fsid, _pay, _plen), do: {:ok, conn, s}

  defp parse_settings(conn, s, _pay, plen, o) when o + 6 > plen, do: {:ok, conn, s}

  defp parse_settings(conn, s, pay, plen, o) do
    <<id::16, val::32>> = binary_part(pay, o, 6)

    cond do
      id == 4 ->
        case apply_initial(s.peer_init, s.send_stream, val) do
          {:ok, peer_init, send_stream} ->
            parse_settings(
              conn,
              %{s | peer_init: peer_init, send_stream: send_stream},
              pay,
              plen,
              o + 6
            )

          {:error, code} ->
            h2_flow_fail(conn, s, true, code)
        end

      id == 5 and val >= 16_384 and val <= 16_777_215 ->
        parse_settings(conn, %{s | max_frame: val}, pay, plen, o + 6)

      true ->
        parse_settings(conn, s, pay, plen, o + 6)
    end
  end

  defp h2_header_frame(conn, s, ty, flags, fsid, pay, plen) do
    headers = ty == @ft_headers

    cond do
      headers and s.block_open ->
        h2_fail(conn, s, :protocol, "header block")

      true ->
        s =
          if headers do
            %{
              s
              | block_open: true,
                block_es: flagged?(flags, H2.flagEndStream()),
                block_sid: fsid
            }
          else
            s
          end

        stepped =
          if headers and fsid == s.sid do
            ev = if s.block_es, do: :evRecvHeadersEnd, else: :evRecvHeaders
            apply_stream(s.sst, ev, s.sid)
          else
            {:ok, s.sst}
          end

        case stepped do
          :error ->
            h2_fail(conn, s, :protocol, "stream state")

          {:ok, sst} ->
            s = %{s | sst: sst}

            case payload_of(flags, pay, plen, headers) do
              :error ->
                h2_fail(conn, s, :protocol, "header block")

              {:ok, off, pn} ->
                if verdict_bad?(H2.checkHeaderBlockDefault(byte_size(s.block), pn)) or
                     byte_size(s.block) + pn > H2Client.maxHeaderBlock() do
                  h2_fail(conn, s, :protocol, "header block")
                else
                  block = s.block <> binary_part(pay, off, pn)
                  s = %{s | block: block}

                  if flagged?(flags, H2.flagEndHeaders()) do
                    h2_end_headers(conn, s)
                  else
                    {:ok, conn, s}
                  end
                end
            end
        end
    end
  end

  defp h2_end_headers(conn, s) do
    if s.block_sid != s.sid do
      {:ok, conn, %{s | block: <<>>, block_open: false}}
    else
      case Hpack.decode_response(s.table, s.block, s.block_es) do
        :error ->
          h2_fail(conn, s, :protocol, "response headers")

        {:ok, table, _fields, status} when status < 100 ->
          h2_fail(conn, %{s | table: table}, :protocol, "response headers")

        {:ok, table, fields, status} ->
          s = %{s | table: table}

          decided =
            if status >= 200 or s.block_es,
              do: accept_headers(s, fields, status),
              else: {:skip, s}

          case decided do
            {:bad_len, s} ->
              h2_fail(conn, %{s | terminal: true}, :protocol, "content-length")

            {:nomem, s} ->
              h2_fail(conn, %{s | terminal: true}, :protocol, "out of memory")

            {:skip, s} ->
              {:ok, conn, %{s | block: <<>>, block_open: false}}

            {:ok, s} ->
              s = %{s | block: <<>>, block_open: false}
              if s.block_es, do: finish_h2_stream(conn, s), else: {:ok, conn, s}
          end
      end
    end
  end

  defp accept_headers(s, fields, status) do
    resp =
      Enum.reduce_while(fields, s.resp, fn {name, value}, resp ->
        case add_hdr(resp, name, value) do
          :error -> {:halt, :nomem}
          resp -> {:cont, if(name_eq?(name, "alt-svc"), do: take_alts(resp, value), else: resp)}
        end
      end)

    if resp == :nomem do
      {:nomem, s}
    else
      no_body = s.no_body or status == 204 or status == 304

      case take_content_length(fields) do
        :error ->
          {:bad_len, %{s | resp: %{resp | status: status}, terminal: true, no_body: no_body}}

        {:ok, has, len} ->
          {:ok,
           %{
             s
             | resp: %{resp | status: status},
               terminal: true,
               no_body: no_body,
               has_len: has,
               content_len: len
           }}
      end
    end
  end

  defp finish_h2_stream(conn, s) do
    has = if s.no_body, do: 0, else: s.has_len
    fault = H2sem.finishStream(has, s.content_len, s.got)

    if fault != 0 do
      {conn, sent} = signal_err(conn, s.sent, s.sid, false, H2sem.faultCode(fault))
      h2_fail(conn, %{s | sent: sent}, :protocol, "content-length")
    else
      {:ok, conn, %{s | body_complete: true}}
    end
  end

  defp h2_data_frame(conn, s, flags, pay, plen) do
    es = flagged?(flags, H2.flagEndStream())

    case payload_of(flags, pay, plen, false) do
      :error ->
        h2_fail(conn, s, :protocol, "response data")

      {:ok, off, pn} ->
        keep = if not s.no_body and pn > 0, do: 1, else: 0
        es_i = if es, do: 1, else: 0
        ra = H2sem.recvData(s.recv_conn, s.recv_stream, s.recv_held, plen, pn, keep, es_i)
        rcls = H2sem.ractClass(ra)

        cond do
          rcls == H2sem.clsConnW() or rcls == H2sem.clsStreamW() ->
            h2_flow_fail(conn, s, rcls == H2sem.clsConnW(), H2sem.ractCode(ra))

          s.no_body and pn > 0 ->
            {conn, sent} = signal_err(conn, s.sent, s.sid, false, H2.codeProtocol())
            h2_fail(conn, %{s | sent: sent}, :protocol, "response data")

          true ->
            s = %{
              s
              | recv_conn: H2sem.ractConn(ra),
                recv_stream: H2sem.ractStream(ra),
                recv_held: H2sem.ractHeld(ra)
            }

            case emit_recv_wu(conn, s, ra) do
              {:ok, conn, s} ->
                take_data(conn, s, pay, off, pn, es)

              {:error, conn, s, err} ->
                {pending, conn} = Conn.pending?(conn)

                if pending do
                  take_data(Conn.clear_err(conn), s, pay, off, pn, es)
                else
                  h2_fail(conn, s, err, "window")
                end
            end
        end
    end
  end

  defp take_data(conn, s, pay, off, pn, es) do
    ev = if es, do: :evRecvDataEnd, else: :evRecvData

    stepped =
      if s.no_body do
        {:ok, s}
      else
        b = H2sem.dataStep(s.has_len, s.content_len, s.got, pn)

        if H2sem.bodyFault(b) != 0 do
          {:fault, H2sem.faultCode(H2sem.bodyFault(b))}
        else
          piece = if pn == 0, do: <<>>, else: binary_part(pay, off, pn)

          case append_body(s.resp, piece) do
            :error -> :too_big
            {:ok, resp} -> {:ok, %{s | resp: resp, got: H2sem.bodyGot(b)}}
          end
        end
      end

    case stepped do
      {:fault, code} ->
        {conn, sent} = signal_err(conn, s.sent, s.sid, false, code)
        h2_fail(conn, %{s | sent: sent}, :protocol, "content-length")

      :too_big ->
        h2_fail(conn, s, :protocol, "body too large")

      {:ok, s} ->
        case apply_stream(s.sst, ev, s.sid) do
          :error ->
            h2_fail(conn, s, :protocol, "response data")

          {:ok, sst} ->
            s = %{s | sst: sst}
            if es, do: finish_h2_stream(conn, s), else: {:ok, conn, s}
        end
    end
  end

  defp emit_recv_wu(conn, s, ra) do
    case emit_wu(conn, s.sent, 0, H2sem.ractConnWu(ra)) do
      {:error, conn, err, sent} ->
        {:error, conn, %{s | sent: sent}, err}

      {:ok, conn, sent} ->
        case emit_wu(conn, sent, s.sid, H2sem.ractStreamWu(ra)) do
          {:error, conn, err, sent} -> {:error, conn, %{s | sent: sent}, err}
          {:ok, conn, sent} -> {:ok, conn, %{s | sent: sent}}
        end
    end
  end

  defp h2_finish(conn, s) do
    if not s.body_complete do
      msg = if s.rst_on, do: "rst_stream", else: "truncated body"
      h2_fail(conn, s, :protocol, msg)
    else
      resp =
        set_disp(s.resp, s.sent, s.last_id, s.sid, s.has_go, s.rst_code, s.rst_on, s.terminal)

      {:ok, conn, %{resp | error: nil, error_msg: nil, proto: 2}}
    end
  end

  defp h2_fail(conn, s, err, msg, terminal \\ :keep) do
    term = if terminal == :keep, do: s.terminal, else: terminal

    resp =
      fail_out(s.resp, err, msg, s.sent, s.last_id, s.sid, s.has_go, s.rst_code, s.rst_on, term)

    {:error, conn, resp}
  end

  defp h2_flow_fail(conn, s, is_conn, code) do
    {conn, sent} = signal_err(conn, s.sent, s.sid, is_conn, code)
    h2_fail(conn, %{s | sent: sent}, :protocol, "flow control")
  end

  defp apply_window(win, sid, incr) do
    r = H2sem.windowUpdate(sid, win, incr)

    if H2sem.winClass(r) == H2sem.clsOkW() do
      {:ok, H2sem.winValue(r)}
    else
      {:error, H2sem.winCode(r), H2sem.winClass(r) == H2sem.clsConnW()}
    end
  end

  defp apply_initial(peer_init, stream, val) do
    r = H2sem.initialUpdate(peer_init, val, stream)

    if H2sem.winClass(r) != H2sem.clsOkW() do
      {:error, H2sem.winCode(r)}
    else
      {:ok, val, H2sem.winValue(r)}
    end
  end

  defp emit_wu(conn, sent, _sid, incr) when incr == 0, do: {:ok, conn, sent}

  defp emit_wu(conn, sent, sid, incr) do
    write_frame(conn, sent, false, 4, @ft_window, 0, sid, wu_bytes(incr))
  end

  defp wu_bytes(incr) do
    <<band(bsr(incr, 24), 0x7F), band(bsr(incr, 16), 0xFF), band(bsr(incr, 8), 0xFF),
      band(incr, 0xFF)>>
  end

  defp write_frame(conn, sent, is_req, len, ty, flags, sid, payload) do
    hdr = for i <- 0..8, into: <<>>, do: <<H2.encOctet(len, ty, flags, sid, i)>>

    case Conn.write(conn, hdr) do
      {:error, conn, err} ->
        {:error, conn, err, sent}

      {:ok, conn} ->
        sent = if is_req, do: true, else: sent
        payload = payload || <<>>

        if len > 0 and payload != <<>> do
          piece = if byte_size(payload) == len, do: payload, else: binary_part(payload, 0, len)

          case Conn.write(conn, piece) do
            {:ok, conn} -> {:ok, conn, sent}
            {:error, conn, err} -> {:error, conn, err, sent}
          end
        else
          {:ok, conn, sent}
        end
    end
  end

  defp signal_err(conn, sent, sid, true, code) do
    p =
      <<band(bsr(sid, 24), 0x7F), band(bsr(sid, 16), 0xFF), band(bsr(sid, 8), 0xFF),
        band(sid, 0xFF), band(bsr(code, 24), 0xFF), band(bsr(code, 16), 0xFF),
        band(bsr(code, 8), 0xFF), band(code, 0xFF)>>

    case write_frame(conn, sent, false, 8, @ft_goaway, 0, 0, p) do
      {:ok, conn, sent} -> {conn, sent}
      {:error, conn, _err, sent} -> {conn, sent}
    end
  end

  defp signal_err(conn, sent, sid, false, code) do
    p =
      <<band(bsr(code, 24), 0xFF), band(bsr(code, 16), 0xFF), band(bsr(code, 8), 0xFF),
        band(code, 0xFF)>>

    case write_frame(conn, sent, false, 4, @ft_rst, 0, sid, p) do
      {:ok, conn, sent} -> {conn, sent}
      {:error, conn, _err, sent} -> {conn, sent}
    end
  end

  defp apply_stream(sst, ev, sid) do
    if H2.faultSid(sst, ev, :roleClient, sid) != :fNone do
      :error
    else
      {:ok, H2.nextSid(sst, ev, :roleClient, sid)}
    end
  end

  defp payload_of(flags, pay, plen, headers?) do
    padded = flagged?(flags, H2.flagPadded())

    cond do
      padded and plen < 1 ->
        :error

      true ->
        {o, pad} = if padded, do: {:binary.at(pay, 0) |> then(fn p -> {1, p} end)}, else: {0, 0}

        o =
          if headers? and flagged?(flags, H2.flagPriority()) do
            o + H2.prioNeed(H2.flagPriority())
          else
            o
          end

        if o + pad > plen, do: :error, else: {:ok, o, plen - o - pad}
    end
  end

  defp take_content_length(fields) do
    Enum.reduce_while(fields, {:ok, 0, 0}, fn {name, value}, {:ok, has, len} ->
      if name_eq?(name, "content-length") do
        num = H2sem.numOf(value)

        if H2sem.numOk(num) == 0 do
          {:halt, :error}
        else
          {:cont, {:ok, 1, H2sem.numVal(num)}}
        end
      else
        {:cont, {:ok, has, len}}
      end
    end)
  end

  defp tls_opts(cfg, host) do
    alpn = if cfg.alpn_http11_only, do: ["http/1.1"], else: ["h2", "http/1.1"]

    base = [
      verify: :verify_peer,
      versions: [:"tlsv1.2", :"tlsv1.3"],
      alpn_advertised_protocols: alpn,
      customize_hostname_check: [match_fun: fn _cert, _event -> true end],
      active: false,
      server_name_indication: sni_of(host)
    ]

    case ca_opts(cfg) do
      :error -> :error
      {:ok, extra} -> {:ok, base ++ extra}
    end
  end

  defp ca_opts(cfg) do
    file = present(cfg.ca_file)
    path = present(cfg.ca_path)

    cond do
      file == nil and path == nil ->
        {:ok, [cacerts: :public_key.cacerts_get()]}

      true ->
        extra = if file, do: [cacertfile: file], else: []

        case load_ca_dir(path) do
          :error -> :error
          [] -> {:ok, extra}
          certs -> {:ok, extra ++ [cacerts: certs]}
        end
    end
  end

  defp load_ca_dir(nil), do: []

  defp load_ca_dir(path) do
    case File.ls(path) do
      {:ok, names} ->
        Enum.reduce_while(names, [], fn name, acc ->
          full = Path.join(path, name)
          lower = String.downcase(name)

          if File.regular?(full) and String.ends_with?(lower, [".pem", ".crt", ".cer"]) do
            case decode_pems(File.read(full)) do
              :error -> {:halt, :error}
              bins -> {:cont, acc ++ bins}
            end
          else
            {:cont, acc}
          end
        end)

      _ ->
        :error
    end
  end

  defp decode_pems({:ok, pem}) do
    pem
    |> :public_key.pem_decode()
    |> Enum.flat_map(fn
      {:Certificate, der, _} -> [der]
      _ -> []
    end)
  end

  defp decode_pems(_), do: :error

  defp sni_of(host) do
    if Proxy.addrKind(Proxy.classify(host)) == 1 do
      sni = strip_one_dot(host)
      if sni == "", do: :disable, else: String.to_charlist(sni)
    else
      :disable
    end
  end

  defp strip_one_dot(host) do
    if String.ends_with?(host, "."), do: binary_part(host, 0, byte_size(host) - 1), else: host
  end

  defp tls_verified?(conn, host) do
    case :ssl.peercert(conn.sock) do
      {:ok, der} -> cert_names_ok?(der, host)
      _ -> false
    end
  end

  defp cert_names_ok?(der, host) do
    host_addr = Proxy.classify(host)
    kind = tls_kind(Proxy.addrKind(host_addr))
    {saw_dns, dns_ok, ip_ok, cn_ok} = scan_cert(der, host, host_addr)
    TlsAuth.verify(kind, saw_dns, dns_ok, ip_ok, cn_ok) == :tvOk
  end

  defp scan_cert(der, host, host_addr) do
    {:OTPCertificate, tbs, _, _} = :public_key.pkix_decode_cert(der, :otp)
    {:OTPTBSCertificate, _, _, _, _, _, subject, _, _, _, exts} = tbs
    exts = if exts == :asn1_NOVALUE, do: [], else: exts

    {saw, dns_ok, ip_ok} =
      Enum.reduce(exts, {false, false, false}, &fold_ext(&1, &2, host, host_addr))

    cn_ok = if saw, do: false, else: cn_matches?(subject, host)
    {saw, dns_ok, ip_ok, cn_ok}
  end

  defp fold_ext({:Extension, {2, 5, 29, 17}, _, sans}, acc, host, host_addr) when is_list(sans) do
    Enum.reduce(sans, acc, &fold_san(&1, &2, host, host_addr))
  end

  defp fold_ext(_, acc, _host, _host_addr), do: acc

  defp fold_san({:dNSName, name}, {_saw, dns_ok, ip_ok}, host, _host_addr) do
    raw = latin1(name)
    dns_ok = dns_ok or (raw != "" and TlsAuth.dnsMatch(raw, host))
    {true, dns_ok, ip_ok}
  end

  defp fold_san({:iPAddress, raw}, {saw, dns_ok, ip_ok}, _host, host_addr) when is_binary(raw) do
    ip_ok =
      ip_ok or
        case ip_text(raw) do
          {:ok, text} ->
            san = Proxy.classify(text)

            Proxy.addrEq(
              Proxy.addrKind(host_addr),
              Proxy.addrHi(host_addr),
              Proxy.addrLo(host_addr),
              san
            )

          :error ->
            false
        end

    {saw, dns_ok, ip_ok}
  end

  defp fold_san(_, acc, _host, _host_addr), do: acc

  defp cn_matches?(subject, host) do
    case first_cn(subject) do
      nil -> false
      cn when byte_size(cn) > 0 -> TlsAuth.dnsMatch(cn, host)
      _ -> false
    end
  end

  defp first_cn({:rdnSequence, rdns}) do
    Enum.find_value(rdns, fn attrs ->
      Enum.find_value(List.wrap(attrs), fn
        {:AttributeTypeAndValue, {2, 5, 4, 3}, value} ->
          cn = dn_string(value)
          if byte_size(cn) > 255, do: binary_part(cn, 0, 255), else: cn

        _ ->
          nil
      end)
    end)
  end

  defp first_cn(_), do: nil

  defp dn_string({_tag, value}), do: dn_string(value)
  defp dn_string(value) when is_binary(value), do: value
  defp dn_string(value) when is_list(value), do: latin1(value)
  defp dn_string(_), do: ""

  defp latin1(list) when is_list(list) do
    case :unicode.characters_to_binary(list, :latin1) do
      bin when is_binary(bin) -> bin
      _ -> ""
    end
  end

  defp latin1(bin) when is_binary(bin), do: bin
  defp latin1(_), do: ""

  defp ip_text(<<a, b, c, d>>), do: {:ok, "#{a}.#{b}.#{c}.#{d}"}

  defp ip_text(<<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>) do
    {:ok, Enum.map_join([a, b, c, d, e, f, g, h], ":", &Integer.to_string(&1, 16))}
  end

  defp ip_text(_), do: :error

  defp tls_kind(1), do: :hkDns
  defp tls_kind(2), do: :hkV4
  defp tls_kind(3), do: :hkV6
  defp tls_kind(_), do: :hkBad

  defp alpn_h2?(conn) do
    case :ssl.negotiated_protocol(conn.sock) do
      {:ok, "h2"} -> true
      _ -> false
    end
  end

  defp canonical(input) do
    u = Url.parse(input)
    format_url(input, input, u)
  end

  defp resolve_loc(base, loc) do
    u = Url.resolve(base, loc)

    if not Url.urlOk(u) do
      :error
    else
      if Url.urlHow(u) == 1 do
        src = if Url.urlWhich(u) == 0, do: loc, else: base
        format_url(src, src, u)
      else
        format_url(base, loc, u)
      end
    end
  end

  defp format_url(base, loc, u) do
    sch = if Url.urlOk(u), do: Url.urlSch(u), else: 0

    if sch != 1 and sch != 2 do
      :error
    else
      how = Url.urlHow(u)
      which = Url.urlWhich(u)

      {osrc, path_base, path_loc} =
        if how == 1 do
          src = if which == 0, do: loc, else: base
          {src, src, src}
        else
          {base, base, loc}
        end

      with {:ok, host} <- span(osrc, Url.urlHost0(u), Url.urlHost1(u)),
           true <- host != "" and byte_size(host) < 512,
           {:ok, path} <- build_path(path_base, path_loc, u) do
        assemble_url(sch, host, Url.urlPort(u), Url.urlV6(u) != 0, path)
      else
        _ -> :error
      end
    end
  end

  defp assemble_url(sch, host, port, v6, path) do
    scheme = if sch == 2, do: "https", else: "http"
    defport = if sch == 2, do: 443, else: 80

    url =
      cond do
        v6 and port != defport -> "#{scheme}://[#{host}]:#{port}#{path}"
        v6 -> "#{scheme}://[#{host}]#{path}"
        port != defport -> "#{scheme}://#{host}:#{port}#{path}"
        true -> "#{scheme}://#{host}#{path}"
      end

    if byte_size(url) < @cl_url, do: {:ok, url}, else: :error
  end

  defp build_path(base, loc, u) do
    how = Url.urlHow(u)
    cap = @cl_url

    built =
      cond do
        how == 1 or how == 2 ->
          src =
            if how == 1 and Url.urlWhich(u) != 0, do: base, else: if(how == 1, do: loc, else: loc)

          src = if how == 2, do: loc, else: src

          with {:ok, slice} <- span(src, Url.urlA0(u), Url.urlA1(u)),
               {:ok, io} <- put_slash([], Url.urlSlash(u) != 0, cap),
               {:ok, io} <- app(io, cap, slice) do
            {:ok, io}
          end

        how == 3 ->
          with {:ok, a} <- span(base, Url.urlA0(u), Url.urlA1(u)),
               {:ok, b} <- span(loc, Url.urlB0(u), Url.urlB1(u)),
               {:ok, io} <- put_slash([], Url.urlSlash(u) != 0, cap),
               {:ok, io} <- app(io, cap, a),
               {:ok, io} <- app(io, cap, b) do
            {:ok, io}
          end

        how == 4 ->
          with {:ok, a} <- span(base, Url.urlA0(u), Url.urlA1(u)),
               {:ok, b} <- span(loc, Url.urlB0(u), Url.urlB1(u)),
               {:ok, segs} <- push_path([], a),
               {:ok, segs} <- push_path(segs, b),
               {:ok, io} <- app([], cap, "/"),
               {:ok, io} <- write_segs(io, cap, Enum.reverse(segs), true),
               {:ok, io} <- append_query(io, cap, base, loc, u) do
            {:ok, io}
          end

        true ->
          :error
      end

    case built do
      {:ok, io} ->
        bin = IO.iodata_to_binary(io)
        bin = if bin == "", do: "/", else: bin
        if bin != "" and :binary.first(bin) == ?/, do: {:ok, bin}, else: :error

      _ ->
        :error
    end
  end

  defp write_segs(io, _cap, [], _first), do: {:ok, io}

  defp write_segs(io, cap, [seg | rest], first) do
    with {:ok, io} <- if(first, do: {:ok, io}, else: app(io, cap, "/")),
         {:ok, io} <- app(io, cap, seg) do
      write_segs(io, cap, rest, false)
    end
  end

  defp append_query(io, cap, base, loc, u) do
    q = Url.urlQsrc(u)

    cond do
      q == 1 -> with {:ok, c} <- span(base, Url.urlC0(u), Url.urlC1(u)), do: app(io, cap, c)
      q == 2 -> with {:ok, c} <- span(loc, Url.urlC0(u), Url.urlC1(u)), do: app(io, cap, c)
      true -> {:ok, io}
    end
  end

  defp push_path(stack, bin) do
    parts = :binary.split(bin, "/", [:global])

    Enum.reduce_while(parts, {:ok, stack}, fn seg, {:ok, stack} ->
      stack = push_seg(stack, seg)
      if length(stack) > 128, do: {:halt, :error}, else: {:cont, {:ok, stack}}
    end)
  end

  defp push_seg(stack, seg) do
    case Url.segKind(seg) do
      2 -> if stack == [], do: [], else: tl(stack)
      3 -> [seg | stack]
      _ -> stack
    end
  end

  defp put_slash(io, false, _cap), do: {:ok, io}
  defp put_slash(io, true, cap), do: app(io, cap, "/")

  defp app(io, cap, bin) do
    n = IO.iodata_length(io)
    k = byte_size(bin)
    if k > cap - n - 1, do: :error, else: {:ok, [io, bin]}
  end

  defp host_of(url) do
    u = Url.parse(url)

    if not Url.urlOk(u) do
      :error
    else
      case span(url, Url.urlHost0(u), Url.urlHost1(u)) do
        {:ok, host} when host != "" and byte_size(host) < 512 ->
          {:ok, host, Url.urlPort(u), Url.urlSch(u), Url.urlV6(u) != 0}

        _ ->
          :error
      end
    end
  end

  defp origin_target(url) do
    u = Url.parse(url)
    if Url.urlOk(u), do: build_path(url, url, u), else: :error
  end

  defp fmt_host(host, v6, port, sch) do
    defp = if sch == 2, do: 443, else: 80

    bin =
      cond do
        v6 and port != defp -> "[#{host}]:#{port}"
        v6 -> "[#{host}]"
        port != defp -> "#{host}:#{port}"
        true -> host
      end

    if byte_size(bin) < 576, do: {:ok, bin}, else: :error
  end

  defp fmt_authority(host, v6, port) do
    bin = if v6, do: "[#{host}]:#{port}", else: "#{host}:#{port}"
    if byte_size(bin) < 640, do: {:ok, bin}, else: :error
  end

  defp span(src, a, b) when is_integer(a) and is_integer(b) do
    if b >= a and b <= byte_size(src), do: {:ok, binary_part(src, a, b - a)}, else: :error
  end

  defp span(_, _, _), do: :error

  defp meth_from(w, _orig) when is_integer(w) and w >= 0 and w <= 7, do: Enum.at(@methods, w)
  defp meth_from(_w, orig), do: orig

  defp req_kind(1), do: :rkHead
  defp req_kind(2), do: :rkConnect
  defp req_kind(_), do: :rkNormal

  defp location_of(headers) do
    Enum.find_value(headers, fn {name, value} -> if name_eq?(name, "location"), do: value end)
  end

  defp normalize_headers(list) do
    Enum.reduce_while(list, {:ok, []}, fn pair, {:ok, acc} ->
      case pair do
        {name, value} ->
          name = to_string_bin(name)
          value = to_string_bin(value || "")

          if is_binary(name) and Creq.callerHeaderOk(name) and Creq.headerValueOk(value) do
            {:cont, {:ok, [{name, value} | acc]}}
          else
            {:halt, :error}
          end

        _ ->
          {:halt, :error}
      end
    end)
    |> case do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      :error -> :error
    end
  end

  defp to_string_bin(bin) when is_binary(bin), do: bin
  defp to_string_bin(n) when is_atom(n), do: Atom.to_string(n)
  defp to_string_bin(_), do: nil

  defp to_body(nil), do: {:ok, <<>>}
  defp to_body(bin) when is_binary(bin), do: {:ok, bin}

  defp to_body(list) when is_list(list) do
    try do
      {:ok, IO.iodata_to_binary(list)}
    rescue
      ArgumentError -> :error
    end
  end

  defp to_body(_), do: :error

  defp req_field(req, key) when is_map(req), do: Map.get(req, key)
  defp req_field(req, key) when is_list(req), do: Keyword.get(req, key)
  defp req_field(_, _), do: nil

  defp blank_fail(msg),
    do: fail_out(%Response{}, :request, msg, false, 0, 0, false, 0, false, false)

  defp fail_out(resp, err, msg, sent, last_id, sid, has_go, rst, rst_on, terminal) do
    resp = set_disp(resp, sent, last_id, sid, has_go, rst, rst_on, terminal)
    %{resp | error: err, error_msg: msg}
  end

  defp set_disp(resp, sent, last_id, sid, has_go, rst, rst_on, terminal) do
    wire = if sent, do: :wpSent, else: :wpNone
    term = if terminal, do: :termResponse, else: :termNone
    disp = H2Client.dispositionOf(wire, last_id, sid, has_go == true, rst, rst_on == true, term)
    %{resp | disposition: disp, retry: H2Client.retryOf(disp)}
  end

  defp add_hdr(%{headers: hs} = resp, name, value) do
    if length(hs) > 1024, do: :error, else: %{resp | headers: hs ++ [{name, value}]}
  end

  defp append_body(resp, bin) when byte_size(bin) == 0, do: {:ok, resp}

  defp append_body(resp, bin) do
    if byte_size(bin) > @cl_body - byte_size(resp.body) do
      :error
    else
      {:ok, %{resp | body: resp.body <> bin}}
    end
  end

  defp take_alts(resp, raw) when not is_binary(raw) or byte_size(raw) == 0, do: resp

  defp take_alts(resp, raw) do
    ar = Altsvc.parse(raw)

    cond do
      Altsvc.aresSt(ar) == 1 ->
        %{resp | alt_clear: true}

      Altsvc.aresSt(ar) != 0 ->
        resp

      true ->
        count = Altsvc.aresCount(ar)
        resp = %{resp | alt_count: count}

        if count < 1 do
          resp
        else
          alt = Altsvc.nth(raw, 0)

          if Altsvc.altOk(alt) == 0 do
            resp
          else
            p0 = Altsvc.altP0(alt)
            p1 = Altsvc.altP1(alt)

            if p1 < p0 or p1 > byte_size(raw) or p1 - p0 >= 40 do
              resp
            else
              %{resp | alt_proto: binary_part(raw, p0, p1 - p0), alt_port: Altsvc.altPort(alt)}
            end
          end
        end
    end
  end

  defp take_room(conn, buf, bin, cap) do
    room = cap - byte_size(buf)

    if room <= 0 do
      {Conn.pushback(conn, bin), buf}
    else
      if byte_size(bin) > room do
        <<take::binary-size(^room), rest::binary>> = bin
        {Conn.pushback(conn, rest), buf <> take}
      else
        {conn, buf <> bin}
      end
    end
  end

  defp name_eq?(name, want) do
    byte_size(name) == byte_size(want) and down(name) == want
  end

  defp down(bin) do
    for <<c <- bin>>, into: <<>> do
      if c >= ?A and c <= ?Z, do: <<c + 32>>, else: <<c>>
    end
  end

  defp flagged?(flags, bit), do: band(flags, bit) != 0

  defp verdict_bad?(verdict) do
    cls = H2.classOf(verdict)
    cls != :clsOk and cls != :clsIgnore
  end

  defp present(value) when is_binary(value) and value != "", do: value
  defp present(_), do: nil
end
