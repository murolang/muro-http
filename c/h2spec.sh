#!/bin/sh
# Run h2spec (https://github.com/summerwind/h2spec): the default suite,
# then --strict. Without --cleartext each binary is a TLS server and
# h2spec connects with --tls. With --cleartext the binary is plain
# HTTP and h2spec uses prior knowledge.
#
# A shared cleartext listener treats a preface that does not match as
# HTTP/1.1, so h2spec 3.5.2 (invalid connection preface, which expects
# GOAWAY) is the one allowed failure on that listener. A listener
# started with --h2-prior-only must not treat 3.5.2 as allowed: an
# invalid preface is GOAWAY PROTOCOL_ERROR. Every other case must pass.
#
# usage: c/h2spec.sh [--cleartext] BIN...
# H2SPEC names the h2spec binary (default: h2spec on PATH).
# H2SPEC_TIMEOUT is the per-case timeout in seconds (default 2).
set -eu

H2SPEC=${H2SPEC:-h2spec}
H2SPEC_TIMEOUT=${H2SPEC_TIMEOUT:-2}
clear=0
if [ "${1:-}" = "--cleartext" ]; then
  clear=1
  shift
fi

if ! command -v "$H2SPEC" >/dev/null 2>&1; then
  echo "h2spec: $H2SPEC not found; install h2spec 2.6.0 or set H2SPEC" >&2
  exit 1
fi
if [ "$#" -eq 0 ]; then
  echo "usage: $0 [--cleartext] BIN..." >&2
  exit 2
fi

dir=$(mktemp -d)
pid=
cleanup() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [ "$clear" -eq 0 ]; then
  if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
    -keyout "$dir/server.key" -out "$dir/server.pem" >"$dir/openssl.out" 2>&1; then
    echo "h2spec: openssl failed to make a test certificate" >&2
    cat "$dir/openssl.out" >&2
    exit 1
  fi
fi

# 0 when the report's only failure is the invalid connection preface.
preface_only_fail() {
  out=$1
  bad=
  grep -q ' 1 failed$' "$out" || return 1
  grep -q 'Sends invalid connection preface' "$out" || return 1
  bad=$(grep '×' "$out" | grep -v 'Sends invalid connection preface' || true)
  [ -z "$bad" ]
}

status=0
kind=tls
if [ "$clear" -eq 1 ]; then
  kind=cleartext
fi
for bin in "$@"; do
  : >"$dir/srv.out"
  # MURO_* variables are test hooks; the server runs without them.
  if [ "$clear" -eq 0 ]; then
    env $(env | sed -n 's/^\(MURO_[A-Za-z0-9_]*\)=.*/-u \1/p') \
      "$bin" --bind 127.0.0.1 --port 0 --idle-ms 5000 \
      --tls-cert "$dir/server.pem" --tls-key "$dir/server.key" \
      >"$dir/srv.out" 2>"$dir/srv.err" &
  else
    env $(env | sed -n 's/^\(MURO_[A-Za-z0-9_]*\)=.*/-u \1/p') \
      "$bin" --bind 127.0.0.1 --port 0 --idle-ms 5000 \
      >"$dir/srv.out" 2>"$dir/srv.err" &
  fi
  pid=$!
  port=
  i=0
  while [ "$i" -lt 100 ]; do
    port=$(sed -n 's/^listening .* \([0-9][0-9]*\)$/\1/p' "$dir/srv.out")
    [ -n "$port" ] && break
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.05
    i=$((i + 1))
  done
  if [ -z "$port" ]; then
    echo "h2spec: $bin did not print a listening port" >&2
    cat "$dir/srv.err" >&2
    exit 1
  fi
  for mode in "" "--strict"; do
    label="$kind $bin${mode:+ $mode}"
    tlsflags=
    if [ "$clear" -eq 0 ]; then
      tlsflags="--tls --insecure"
    fi
    # tlsflags and mode are empty or one flag word each.
    if "$H2SPEC" $tlsflags $mode -h 127.0.0.1 -p "$port" \
         -o "$H2SPEC_TIMEOUT" >"$dir/out.txt" 2>&1 \
       && grep -q ' 0 failed$' "$dir/out.txt"; then
      echo "h2spec $label: $(grep ' tests, ' "$dir/out.txt" | tail -n 1)"
    elif [ "$clear" -eq 1 ] && preface_only_fail "$dir/out.txt"; then
      echo "h2spec $label: $(grep ' tests, ' "$dir/out.txt" | tail -n 1)"
      echo "h2spec $label: invalid connection preface stays HTTP/1.1"
    else
      cat "$dir/out.txt"
      echo "h2spec $label: FAILED" >&2
      status=1
    fi
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pid=
done
exit "$status"
