defmodule MuroHttp.Client.Hpack do
  @moduledoc false

  # Request and response header blocks. Encoding and decoding call
  # hpack.muro, the h2 header caps, and h2sem in the response role.
  # Huffman uses huffOctet into a caller buffer.

  alias MuroHttp.{H2, H2sem, Hpack}

  def table_init(cap) do
    slots = Hpack.ringSlots(cap)
    slots = if slots > 128, do: 128, else: slots

    %{
      cap: cap,
      limit: cap,
      slots: slots,
      top: if(slots > 0, do: slots - 1, else: 0),
      count: 0,
      used: 0,
      ent: %{}
    }
  end

  def encode_request(method, scheme, authority, path, headers) do
    dst = []

    with {:ok, dst} <- enc_field(dst, ":method", method),
         {:ok, dst} <- enc_field(dst, ":scheme", scheme),
         {:ok, dst} <- enc_field(dst, ":authority", authority),
         {:ok, dst} <- enc_field(dst, ":path", path),
         {:ok, dst} <- enc_headers(dst, headers) do
      {:ok, IO.iodata_to_binary(dst)}
    end
  end

  def decode_response(table, block, end_stream?) do
    n = byte_size(block)

    if verdict_bad?(H2.checkHeaderBlockDefault(0, n)) do
      :error
    else
      walk(table, block, 0, n, 0, 0, 0, false, H2sem.hsInit(), [], 0, end_stream?)
    end
  end

  defp enc_headers(dst, []), do: {:ok, dst}

  defp enc_headers(dst, [{name, value} | rest]) do
    with {:ok, dst} <- enc_field(dst, down(name), value), do: enc_headers(dst, rest)
  end

  defp enc_field(dst, name, value) do
    full = Hpack.staticFull(name, value)

    if full != 0 do
      enc_rep(dst, 0, full)
    else
      name_ix = Hpack.staticNameIx(name)

      with {:ok, dst} <- enc_rep(dst, 4, name_ix),
           {:ok, dst} <- if(name_ix == 0, do: enc_raw(dst, name), else: {:ok, dst}),
           do: enc_raw(dst, value)
    end
  end

  defp enc_rep(dst, rep, idx) do
    r = Hpack.repOfCode(rep)
    enc_int(dst, idx, Hpack.repPrefix(r), Hpack.repTag(r))
  end

  defp enc_raw(dst, bin) do
    with {:ok, dst} <- enc_int(dst, byte_size(bin), 7, 0) do
      {:ok, [dst, bin]}
    end
  end

  defp enc_int(dst, v, nbits, tag) do
    len = Hpack.intLen(v, nbits)

    if len == 0 or len > 8 do
      :error
    else
      bytes = for i <- 0..(len - 1), do: Hpack.intOctet(v, nbits, tag, i)
      {:ok, [dst, bytes]}
    end
  end

  defp walk(
         table,
         _block,
         off,
         n,
         _fields,
         _uncomp,
         _updates,
         _seen,
         hs,
         acc,
         status,
         end_stream?
       )
       when off >= n do
    hs = H2sem.blockEndWith(:mResponse, hs, end_stream?)

    if H2sem.hsFault(hs) == 0 do
      {:ok, table, Enum.reverse(acc), status}
    else
      :error
    end
  end

  defp walk(table, block, off, n, nfields, uncomp, updates, seen, hs, acc, status, end_stream?) do
    f = Hpack.parseField(block, off, table.count, table.limit, seen)

    if Hpack.fldSt(f) != 0 do
      :error
    else
      rep = Hpack.fldRep(f)
      idx = Hpack.fldIdx(f)
      next = Hpack.fldNext(f)

      stepped =
        if rep == 2 do
          updates = updates + 1

          if verdict_bad?(H2.checkTableUpdatesDefault(updates)) do
            :error
          else
            {:update, set_cap(table, idx), updates}
          end
        else
          take_field(table, block, f, rep, idx, nfields, uncomp)
        end

      case stepped do
        :error ->
          :error

        {:update, table, updates} ->
          advance(
            table,
            block,
            f,
            next,
            n,
            off,
            nfields,
            uncomp,
            updates,
            seen,
            hs,
            acc,
            status,
            end_stream?
          )

        {:field, table, name, value, nfields, uncomp} ->
          hs = H2sem.fieldStep(:mResponse, hs, name, value)
          status = if name_is?(name, ":status"), do: status_of(value), else: status

          advance(
            table,
            block,
            f,
            next,
            n,
            off,
            nfields,
            uncomp,
            updates,
            seen,
            hs,
            [{name, value} | acc],
            status,
            end_stream?
          )
      end
    end
  end

  defp advance(
         table,
         block,
         f,
         next,
         n,
         off,
         nfields,
         uncomp,
         updates,
         seen,
         hs,
         acc,
         status,
         end_stream?
       ) do
    if next <= off or next > n do
      :error
    else
      walk(
        table,
        block,
        next,
        n,
        nfields,
        uncomp,
        updates,
        Hpack.seenAfter(seen, f),
        hs,
        acc,
        status,
        end_stream?
      )
    end
  end

  defp take_field(table, block, f, rep, idx, nfields, uncomp) do
    nfields = nfields + 1

    if verdict_bad?(H2.checkHeaderFieldsDefault(nfields)) do
      :error
    else
      got =
        if rep == 0 do
          lookup(table, idx)
        else
          literal(table, block, f, idx)
        end

      case got do
        :error ->
          :error

        {:ok, name, value, table} ->
          nl = byte_size(name)
          vl = byte_size(value)

          if verdict_bad?(H2.checkHeaderListDefault(uncomp, nl, vl)) do
            :error
          else
            {:field, table, name, value, nfields, H2.hdrListNext(uncomp, nl, vl)}
          end
      end
    end
  end

  defp literal(table, block, f, idx) do
    with {:ok, name, table} <- literal_name(table, block, f, idx),
         {:ok, value} <-
           dec_str(block, Hpack.fldValueOff(f), Hpack.fldValueLen(f), Hpack.fldValueHuff(f)) do
      table = if Hpack.fldRep(f) == 1, do: dyn_add(table, name, value), else: table
      {:ok, name, value, table}
    end
  end

  defp literal_name(table, _block, _f, idx) when idx != 0 do
    case lookup(table, idx) do
      {:ok, name, _value, table} -> {:ok, name, table}
      :error -> :error
    end
  end

  defp literal_name(table, block, f, 0) do
    case dec_str(block, Hpack.fldNameOff(f), Hpack.fldNameLen(f), Hpack.fldNameHuff(f)) do
      {:ok, name} -> {:ok, name, table}
      :error -> :error
    end
  end

  defp lookup(table, idx) do
    if Hpack.staticValid(idx) do
      {:ok, Hpack.staticName(idx), Hpack.staticValue(idx), table}
    else
      if idx < 62 or table.slots == 0 do
        :error
      else
        pos = Hpack.dynPos(idx)

        if pos >= table.count do
          :error
        else
          slot = Hpack.ringSlot(table.top, pos, table.slots)

          case Map.get(table.ent, slot) do
            {name, value, _size} -> {:ok, name, value, table}
            nil -> :error
          end
        end
      end
    end
  end

  defp dyn_add(table, name, value) do
    e = Hpack.entryOctets(byte_size(name), byte_size(value))
    table = evict_until(table, e)

    if table.slots == 0 or table.count >= table.slots or not Hpack.entryFits(e, table.cap) do
      table
    else
      top = Hpack.ringNext(table.top, table.slots)

      %{
        table
        | top: top,
          count: table.count + 1,
          used: table.used + e,
          ent: Map.put(table.ent, top, {name, value, e})
      }
    end
  end

  defp evict_until(table, e) do
    cond do
      table.count > 0 and
          (Hpack.mustEvict(table.used, e, table.cap) or not Hpack.entryFits(e, table.cap) or
             table.count >= table.slots) ->
        evict_until(evict_one(table), e)

      true ->
        table
    end
  end

  defp evict_one(%{count: 0} = table), do: table

  defp evict_one(table) do
    o = Hpack.ringOldest(table.top, table.count, table.slots)

    size =
      case Map.get(table.ent, o),
        do: (
          {_, _, s} -> s
          _ -> 0
        )

    %{
      table
      | used: Hpack.evictOne(table.used, size),
        count: table.count - 1,
        ent: Map.delete(table.ent, o)
    }
  end

  defp set_cap(table, cap) do
    table = %{table | cap: cap}
    shrink(table)
  end

  defp shrink(table) do
    if table.count > 0 and Hpack.overCap(table.used, table.cap) do
      shrink(evict_one(table))
    else
      table
    end
  end

  defp dec_str(block, off, len, huff) do
    cond do
      off < 0 or len < 0 or off + len > byte_size(block) ->
        :error

      huff == 0 or huff == false ->
        {:ok, binary_part(block, off, len)}

      len > div(H2.defaultMaxHeaderBlock(), 2) ->
        :error

      true ->
        huff_decode(block, off, len)
    end
  end

  defp huff_decode(block, off, len) do
    cap = len * 2 + 1
    {st, out} = huff_octets(Hpack.hdStart(), block, off, len, [], 0, cap)

    if st == :error or Hpack.huffEnd(st) != 0 do
      :error
    else
      {:ok, IO.iodata_to_binary(Enum.reverse(out))}
    end
  end

  defp huff_octets(st, _block, _off, 0, out, _t, _cap), do: {st, out}

  defp huff_octets(st, block, off, len, out, t, cap) do
    <<b>> = binary_part(block, off, 1)
    st = Hpack.huffOctet(st, b)
    k = Hpack.hdCount(st)

    {out, t} =
      cond do
        k >= 2 ->
          {[Hpack.hdSym2(st), Hpack.hdSym1(st) | out], t + 2}

        k >= 1 ->
          {[Hpack.hdSym1(st) | out], t + 1}

        true ->
          {out, t}
      end

    if t > cap do
      {:error, out}
    else
      huff_octets(st, block, off + 1, len - 1, out, t, cap)
    end
  end

  defp status_of(value) do
    if value == "" or byte_size(value) > 16 do
      0
    else
      num = H2sem.numOf(value)
      if H2sem.numOk(num) == 1, do: H2sem.numVal(num), else: 0
    end
  end

  defp verdict_bad?(verdict) do
    cls = H2.classOf(verdict)
    cls != :clsOk and cls != :clsIgnore
  end

  defp name_is?(name, want), do: down(name) == want

  defp down(bin) do
    for <<c <- bin>>, into: <<>> do
      if c >= ?A and c <= ?Z, do: <<c + 32>>, else: <<c>>
    end
  end
end
