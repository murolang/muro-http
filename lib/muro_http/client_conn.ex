defmodule MuroHttp.Client.Conn do
  @moduledoc false

  # TCP and TLS byte pipe for one exchange. The calling process owns the
  # socket. Reads are passive. Bytes read past a frame or a response head
  # are pushed back and served before the next socket read.

  defstruct mod: :gen_tcp,
            sock: nil,
            deadline: 0,
            push: <<>>,
            err: nil,
            reuse: false,
            want_reuse: false

  def connect(host, port, deadline) do
    _ = Application.ensure_all_started(:ssl)
    _ = Application.ensure_all_started(:public_key)
    left = left_ms(deadline)

    if left <= 0 do
      {:error, :timeout}
    else
      case tcp_connect(host, port, left) do
        {:ok, sock} ->
          _ = :inet.setopts(sock, send_timeout: left, send_timeout_close: true)
          {:ok, %__MODULE__{mod: :gen_tcp, sock: sock, deadline: deadline}}

        {:error, :timeout} ->
          {:error, :timeout}

        {:error, _} ->
          {:error, :connect}
      end
    end
  end

  def upgrade_tls(%__MODULE__{mod: :gen_tcp, sock: sock} = conn, opts) do
    left = left_ms(conn.deadline)

    if left <= 0 do
      {:error, %{conn | err: :timeout}, :timeout}
    else
      case :ssl.connect(sock, opts, left) do
        {:ok, ssock} ->
          {:ok, %{conn | mod: :ssl, sock: ssock, err: nil}}

        {:error, :timeout} ->
          {:error, %{conn | err: :timeout}, :timeout}

        {:error, _} ->
          {:error, %{conn | err: :tls}, :tls}
      end
    end
  end

  def close(%__MODULE__{sock: nil} = conn), do: conn

  def close(%__MODULE__{mod: :ssl, sock: sock} = conn) do
    _ = :ssl.close(sock)
    %{conn | sock: nil}
  end

  def close(%__MODULE__{sock: sock} = conn) do
    _ = :gen_tcp.close(sock)
    %{conn | sock: nil}
  end

  def clear_err(conn), do: %{conn | err: nil}

  # A checked-out socket serves this deadline. Reuse is decided again
  # after the response, not carried over from the previous request.
  def adopt(conn, deadline) do
    %{conn | deadline: deadline, err: nil, reuse: false, want_reuse: false}
  end

  def arm_reuse(conn, true), do: %{conn | want_reuse: true, reuse: false}
  def arm_reuse(conn, _), do: %{conn | want_reuse: false, reuse: false}

  def commit_reuse(%__MODULE__{want_reuse: true, push: <<>>} = conn), do: %{conn | reuse: true}
  def commit_reuse(conn), do: %{conn | reuse: false}

  def transfer(%__MODULE__{sock: nil}, _pid), do: :error
  def transfer(%__MODULE__{mod: :ssl, sock: sock}, pid), do: :ssl.controlling_process(sock, pid)
  def transfer(%__MODULE__{sock: sock}, pid), do: :gen_tcp.controlling_process(sock, pid)

  def read_some(%__MODULE__{push: push} = conn) when byte_size(push) > 0 do
    {:ok, %{conn | push: <<>>}, push}
  end

  def read_some(conn) do
    left = left_ms(conn.deadline)

    if left <= 0 do
      {:error, %{conn | err: :timeout}, :timeout}
    else
      case conn.mod.recv(conn.sock, 0, left) do
        {:ok, bin} when byte_size(bin) > 0 -> {:ok, conn, bin}
        {:ok, _} -> :eof
        {:error, :closed} -> :eof
        {:error, :timeout} -> {:error, %{conn | err: :timeout}, :timeout}
        {:error, _} -> {:error, put_transport_err(conn), transport_err(conn)}
      end
    end
  end

  def read_exact(conn, n) when n <= 0, do: {:ok, conn, <<>>}

  def read_exact(conn, n), do: read_exact(conn, n, [])

  def write(conn, bin) when is_list(bin), do: write(conn, IO.iodata_to_binary(bin))

  def write(conn, bin) when byte_size(bin) == 0, do: {:ok, conn}

  def write(conn, bin) do
    left = left_ms(conn.deadline)

    if left <= 0 do
      {:error, %{conn | err: :timeout}, :timeout}
    else
      _ = set_send_timeout(conn, left)

      case conn.mod.send(conn.sock, bin) do
        :ok ->
          {:ok, conn}

        {:error, :timeout} ->
          {:error, %{conn | err: :timeout}, :timeout}

        {:error, _} ->
          {:error, put_transport_err(conn), transport_err(conn)}
      end
    end
  end

  def pushback(conn, bin) when byte_size(bin) == 0, do: conn
  def pushback(conn, bin), do: %{conn | push: conn.push <> bin}

  # :data when a byte is already queued, :closed when the peer has hung up,
  # :idle when a zero wait sees nothing.
  def probe(%__MODULE__{push: push} = conn) when byte_size(push) > 0, do: {:data, conn}

  def probe(conn) do
    case conn.mod.recv(conn.sock, 0, 0) do
      {:ok, bin} when byte_size(bin) > 0 -> {:data, %{conn | push: bin}}
      {:ok, _} -> {:data, conn}
      {:error, :timeout} -> {:idle, conn}
      {:error, :closed} -> {:closed, conn}
      {:error, _} -> {:closed, conn}
    end
  end

  def readable?(conn) do
    case probe(conn) do
      {:idle, conn} -> {false, conn}
      {_, conn} -> {true, conn}
    end
  end

  def pending?(conn) do
    case probe(conn) do
      {:data, conn} -> {true, conn}
      {_, conn} -> {false, conn}
    end
  end

  defp read_exact(conn, 0, acc), do: {:ok, conn, IO.iodata_to_binary(Enum.reverse(acc))}

  defp read_exact(conn, n, acc) do
    case read_some(conn) do
      {:ok, conn, bin} ->
        got = byte_size(bin)

        if got <= n do
          read_exact(conn, n - got, [bin | acc])
        else
          <<take::binary-size(^n), rest::binary>> = bin
          {:ok, pushback(conn, rest), IO.iodata_to_binary(Enum.reverse([take | acc]))}
        end

      :eof ->
        {:error, %{conn | err: :closed}, :closed}

      {:error, conn, err} ->
        {:error, conn, err}
    end
  end

  defp tcp_connect(host, port, timeout) do
    opts = [:binary, active: false, packet: :raw, nodelay: true]

    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, ip} ->
        family = if tuple_size(ip) == 8, do: :inet6, else: :inet
        :gen_tcp.connect(ip, port, [family | opts], timeout)

      _ ->
        charlist = String.to_charlist(host)

        case :gen_tcp.connect(charlist, port, [:inet | opts], timeout) do
          {:ok, sock} -> {:ok, sock}
          {:error, :timeout} -> {:error, :timeout}
          _ -> :gen_tcp.connect(charlist, port, [:inet6 | opts], timeout)
        end
    end
  end

  defp set_send_timeout(%__MODULE__{mod: :gen_tcp, sock: sock}, left) do
    :inet.setopts(sock, send_timeout: left, send_timeout_close: true)
  end

  defp set_send_timeout(%__MODULE__{mod: :ssl, sock: sock}, left) do
    :ssl.setopts(sock, send_timeout: left, send_timeout_close: true)
  end

  defp transport_err(%__MODULE__{mod: :ssl}), do: :tls
  defp transport_err(_conn), do: :closed

  defp put_transport_err(conn), do: %{conn | err: transport_err(conn)}

  defp left_ms(deadline) do
    max(deadline - System.monotonic_time(:millisecond), 0)
  end
end

defmodule MuroHttp.Client.Pool do
  @moduledoc false

  # Idle HTTP/1.1 sockets. The key is scheme, host, port, the proxy
  # authority when the request is proxied, and the CA file and directory.
  # Newest is first. The oldest is dropped when the pool is full. The
  # pool process owns idle sockets.

  use GenServer

  alias MuroHttp.Client.Conn

  @max 8

  def max_idle, do: @max

  def flush do
    GenServer.call(ensure(), :flush)
  end

  def checkout(key) do
    GenServer.call(ensure(), {:checkout, key})
  end

  def checkin(_key, %Conn{sock: nil}), do: :ok

  def checkin(key, %Conn{reuse: true, push: <<>>} = conn) do
    pid = ensure()

    case Conn.transfer(conn, pid) do
      :ok ->
        try do
          GenServer.call(pid, {:checkin, key, %{conn | err: nil}})
        catch
          :exit, _ ->
            Conn.close(conn)
            :ok
        end

      _ ->
        Conn.close(conn)
        :ok
    end
  end

  def checkin(_key, conn) do
    Conn.close(conn)
    :ok
  end

  def ensure do
    case Process.whereis(__MODULE__) do
      pid when is_pid(pid) ->
        pid

      nil ->
        case GenServer.start(__MODULE__, [], name: __MODULE__) do
          {:ok, pid} -> pid
          {:error, {:already_started, pid}} -> pid
        end
    end
  end

  @impl true
  def init(_), do: {:ok, []}

  @impl true
  def handle_call(:flush, _from, slots) do
    Enum.each(slots, fn {_key, conn} -> Conn.close(conn) end)
    {:reply, :ok, []}
  end

  def handle_call({:checkout, key}, {caller, _}, slots) do
    take_live(slots, key, caller)
  end

  def handle_call({:checkin, key, conn}, _from, slots) do
    case idle_socket(conn) do
      {:ok, conn} ->
        slots = if length(slots) >= @max, do: drop_oldest(slots), else: slots
        {:reply, :ok, [{key, conn} | slots]}

      :drop ->
        {:reply, :ok, slots}
    end
  end

  defp take_live(slots, key, caller) do
    case take_slot(slots, key) do
      :empty ->
        {:reply, :empty, slots}

      {conn, rest} ->
        case idle_socket(conn) do
          {:ok, conn} ->
            conn = %{conn | reuse: false, want_reuse: false}

            case Conn.transfer(conn, caller) do
              :ok ->
                {:reply, {:ok, conn}, rest}

              _ ->
                Conn.close(conn)
                take_live(rest, key, caller)
            end

          :drop ->
            take_live(rest, key, caller)
        end
    end
  end

  defp take_slot(slots, key), do: take_slot(slots, key, [])

  defp take_slot([{key, conn} | rest], key, skipped), do: {conn, Enum.reverse(skipped, rest)}

  defp take_slot([other | rest], key, skipped), do: take_slot(rest, key, [other | skipped])

  defp take_slot([], _key, _skipped), do: :empty

  defp drop_oldest(slots) do
    {leading, [{_key, conn}]} = Enum.split(slots, length(slots) - 1)
    _ = Conn.close(conn)
    leading
  end

  # :ok when a zero-wait read sees nothing. A close or unexpected bytes
  # are discarded so the caller can open a new socket.
  defp idle_socket(conn) do
    case Conn.probe(conn) do
      {:idle, conn} ->
        {:ok, conn}

      {_other, conn} ->
        Conn.close(conn)
        :drop
    end
  end
end
