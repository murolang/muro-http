#!/usr/bin/env bash
# Run the Autobahn|Testsuite WebSocket fuzzing client
# (https://github.com/crossbario/autobahn-testsuite) against
# c/muro-ws-echo and summarise the results. `make c-ws-autobahn`.
#
#   bash c/ws_autobahn.sh c/muro-ws-echo                       # docker
#   WSTEST=/path/to/wstest bash c/ws_autobahn.sh c/muro-ws-echo  # local wstest
#   AUTOBAHN_CASES='["1.*","2.*"]' bash c/ws_autobahn.sh c/muro-ws-echo
#   bash c/ws_autobahn.sh c/muro-json --path /ws -- --dataset examples/json/dataset.json
#
# --path is appended to the ws:// URL (include the leading slash).
# Arguments after -- are passed to the server.
#
# Cases 12.* and 13.* (permessage-deflate) are excluded: no extension
# is negotiated. The full report is left in $AUTOBAHN_OUT (default
# c/autobahn-out). Exits non-zero unless every case's behaviour and close
# behaviour is OK or INFORMATIONAL.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-c/muro-ws-echo}"
if [[ $# -gt 0 ]]; then
  shift
fi
WS_PATH=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --path)
      if [[ $# -lt 2 || -z "${2:-}" ]]; then
        echo "autobahn: --path needs a value" >&2
        exit 1
      fi
      WS_PATH="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    *)
      echo "autobahn: unknown argument $1" >&2
      exit 1
      ;;
  esac
done
SERVER="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
OUT="${AUTOBAHN_OUT:-$ROOT/c/autobahn-out}"
IMAGE="${AUTOBAHN_IMAGE:-crossbario/autobahn-testsuite:25.10.1}"
CASES="${AUTOBAHN_CASES:-[\"*\"]}"
EXCLUDE="${AUTOBAHN_EXCLUDE:-[\"12.*\", \"13.*\"]}"
WSTEST="${WSTEST:-}"

if [[ -z "$WSTEST" ]] && ! docker info >/dev/null 2>&1; then
  echo "autobahn: docker is not usable by this user (try sudo-less docker, or set WSTEST to a local wstest)" >&2
  exit 1
fi


rm -rf "$OUT"
mkdir -p "$OUT/reports"
pid=""
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# On Docker Desktop, --network host is the Linux VM, not this
# machine, so the client cannot use 127.0.0.1. Listen on every
# interface and point wstest at host.docker.internal. A local
# wstest, and docker with a real host network, keep 127.0.0.1.
BIND=127.0.0.1
URL_HOST=127.0.0.1
# 1: --network host (Linux). 0: Docker Desktop, reach this machine
# through host.docker.internal. A flag, not an array, so bash 3.2
# under `set -u` can expand it.
DOCKER_HOST_NET=1
if [[ -z "$WSTEST" && "$(uname -s)" == Darwin ]]; then
  BIND=0.0.0.0
  URL_HOST=host.docker.internal
  DOCKER_HOST_NET=0
fi

"$SERVER" --bind "$BIND" --port 0 "$@" >"$OUT/server.out" 2>"$OUT/server.err" &
pid=$!
port=""
for _ in $(seq 1 200); do
  port="$(sed -n 's/^listening .* \([0-9][0-9]*\)$/\1/p' "$OUT/server.out")"
  [[ -n "$port" ]] && break
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.05
done
if [[ -z "$port" ]]; then
  echo "autobahn: server did not start" >&2
  cat "$OUT/server.err" >&2
  exit 1
fi

cat >"$OUT/fuzzingclient.json" <<JSON
{
  "outdir": "./reports",
  "servers": [{ "agent": "muro-http", "url": "ws://${URL_HOST}:${port}${WS_PATH}" }],
  "cases": ${CASES},
  "exclude-cases": ${EXCLUDE},
  "exclude-agent-cases": {}
}
JSON

echo "autobahn: server on port $port path ${WS_PATH:-/}; running fuzzingclient..."
if [[ -n "$WSTEST" ]]; then
  (cd "$OUT" && "$WSTEST" -m fuzzingclient -s fuzzingclient.json >"$OUT/wstest.log" 2>&1)
else
  if [[ "$DOCKER_HOST_NET" == 1 ]]; then
    docker run --rm --network host \
      -v "$OUT:/work" -w /work \
      "$IMAGE" wstest -m fuzzingclient -s fuzzingclient.json >"$OUT/wstest.log" 2>&1
  else
    docker run --rm \
      -v "$OUT:/work" -w /work \
      "$IMAGE" wstest -m fuzzingclient -s fuzzingclient.json >"$OUT/wstest.log" 2>&1
  fi
fi

python3 - "$OUT/reports/index.json" "$OUT/wstest.log" <<'PY'
import collections, json, re, sys
idx_path, log_path = sys.argv[1], sys.argv[2]
idx = json.load(open(idx_path))
bad = 0
if not idx or not any(idx.values()):
    print("autobahn: no results (see wstest.log)", file=sys.stderr)
    sys.exit(1)
log = open(log_path, errors="replace").read()
fails = re.findall(r"^Connection to .* failed.*$", log, re.M)
planned = None
m = re.search(r"^Cases = (\[.*\])\s*$", log, re.M)
if m:
    try:
        planned = json.loads(m.group(1).replace("'", '"'))
    except json.JSONDecodeError:
        planned = None
for agent, cases in idx.items():
    counts = collections.Counter(c["behavior"] for c in cases.values())
    close = collections.Counter(c["behaviorClose"] for c in cases.values())
    total = len(cases)
    print(f"autobahn {agent}: {total} cases")
    print("  behavior:      " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    print("  close:         " + ", ".join(f"{k} {v}" for k, v in sorted(close.items())))
    def key(c):
        return tuple(int(x) for x in c.split("."))
    for cid in sorted(cases, key=key):
        c = cases[cid]
        # Only OK and INFORMATIONAL are a pass. FAILED, UNIMPLEMENTED,
        # UNCLEAN, and NON-STRICT all fail the run.
        allowed = ("OK", "INFORMATIONAL")
        if c["behavior"] not in allowed or c["behaviorClose"] not in allowed:
            bad += 1
            print(f"  {cid}: behavior={c['behavior']} close={c['behaviorClose']}")
    passed = sum(1 for c in cases.values()
                 if c["behavior"] in ("OK", "INFORMATIONAL")
                 and c["behaviorClose"] in ("OK", "INFORMATIONAL"))
    print(f"  passed {passed}/{total}, failed {total - passed}")
    if planned is not None and total < len(planned):
        missing = [c for c in planned if c not in cases]
        print(f"  incomplete: {total} of {len(planned)} planned cases", file=sys.stderr)
        if missing:
            extra = "..." if len(missing) > 20 else ""
            print("  missing: " + ", ".join(missing[:20]) + extra, file=sys.stderr)
        bad += 1
if fails:
    for line in fails:
        print("autobahn: " + line, file=sys.stderr)
    bad += 1
sys.exit(1 if bad else 0)
PY
