#!/bin/sh
# curl --http2-prior-knowledge against the JSON example, plus HTTP/1.1
# on that same cleartext port. Skips when curl cannot speak h2c.
#
# usage: c/test_h2c_curl.sh [JSON_BIN [DATASET]]
set -eu

bin=${1:-c/muro-json}
dataset=${2:-examples/json/dataset.json}

if ! command -v curl >/dev/null 2>&1; then
  echo "skip: curl not found"
  exit 0
fi
if ! curl --help all 2>/dev/null | grep -q -- '--http2-prior-knowledge'; then
  echo "skip: curl has no --http2-prior-knowledge"
  exit 0
fi
if ! curl -V | grep -q nghttp2; then
  echo "skip: curl is not built with nghttp2"
  exit 0
fi

dir=$(mktemp -d)
pid=
cleanup() {
  if [ -n "${pid:-}" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
  echo "h2c-curl: $*" >&2
  if [ -s "$dir/srv.err" ]; then
    cat "$dir/srv.err" >&2
  fi
  exit 1
}

: >"$dir/srv.out"
env $(env | sed -n 's/^\(MURO_[A-Za-z0-9_]*\)=.*/-u \1/p') \
  "$bin" --bind 127.0.0.1 --port 0 --dataset "$dataset" \
  >"$dir/srv.out" 2>"$dir/srv.err" &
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
[ -n "$port" ] || fail "server did not listen"

check() {
  mode=$1
  path=$2
  want_status=$3
  want_file=$4
  : >"$dir/hdr"
  if ! curl -sS --max-time 5 -D "$dir/hdr" -o "$dir/body" $mode \
    "http://127.0.0.1:${port}${path}"; then
    fail "curl $mode $path"
  fi
  first=$(head -n 1 "$dir/hdr" | tr -d '\r')
  case "$first" in
    "$want_status"*) ;;
    *) fail "$path status $first" ;;
  esac
  if ! cmp -s "$dir/body" "$want_file"; then
    fail "$path body mismatch"
  fi
}

printf '2' >"$dir/sum2"
printf '42' >"$dir/sum42"
printf 'bad\n' >"$dir/bad"
check --http2-prior-knowledge '/baseline2?a=1&b=1' 'HTTP/2 200' "$dir/sum2"
check --http1.1 '/baseline2?a=40&b=2' 'HTTP/1.1 200' "$dir/sum42"
check --http2-prior-knowledge '/baseline2?a=1' 'HTTP/2 400' "$dir/bad"

# /json/1?m=3 is the official first item. The total is price * quantity * m.
: >"$dir/hdr"
if ! curl -sS --max-time 5 -D "$dir/hdr" -o "$dir/body" --http2-prior-knowledge \
  "http://127.0.0.1:${port}/json/1?m=3"; then
  fail "curl json"
fi
first=$(head -n 1 "$dir/hdr" | tr -d '\r')
case "$first" in
  "HTTP/2 200"*) ;;
  *) fail "json status $first" ;;
esac
grep -q 14760 "$dir/body" || fail "json body missing total"

: >"$dir/hdr"
if ! curl -sS --max-time 5 -D "$dir/hdr" -o "$dir/body" --http1.1 \
  "http://127.0.0.1:${port}/json/1?m=3"; then
  fail "curl json http1"
fi
first=$(head -n 1 "$dir/hdr" | tr -d '\r')
case "$first" in
  "HTTP/1.1 200"*) ;;
  *) fail "json http1 status $first" ;;
esac
grep -q 14760 "$dir/body" || fail "json http1 body"

echo "h2c-curl: ok"
