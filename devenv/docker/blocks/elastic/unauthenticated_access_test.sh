#!/usr/bin/env bash
# Spec for the local Elasticsearch blocks.
#
# These checks fail while devenv/docker/blocks/elastic publishes Elasticsearch
# with security disabled. They pass once that block rejects unauthenticated
# index and cluster-settings calls and publishes port 9200 only on loopback.
#
# devenv/docker/blocks/elasticstack sets the same security flag, but its
# CLI_JAVA_OPTS value stops elasticsearch 8.5.0 before the process listens.
# This script does not start that block.
#
# The heap override exists so the node can start in a small environment. It
# does not set xpack.security.enabled; that value comes from the block.

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FAILURES=0

if docker info >/dev/null 2>&1; then
  DOCKER=(docker)
elif sudo docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
else
  echo "FAIL: docker is not available" >&2
  exit 1
fi

fail() {
  echo "FAIL: $*" >&2
  FAILURES=$((FAILURES + 1))
}

pass() {
  echo "PASS: $*"
}

cleanup() {
  if [[ -n "${COMPOSE_FILE:-}" && -f "${COMPOSE_FILE}" ]]; then
    (cd "$ROOT" && "${DOCKER[@]}" compose -f "$COMPOSE_FILE" -f "$HEAP_OVERRIDE" down -v --remove-orphans >/dev/null 2>&1) || true
  fi
  rm -f "$HEAP_OVERRIDE"
}
HEAP_OVERRIDE="$(mktemp)"
trap cleanup EXIT

write_heap_override() {
  local service="$1"
  cat >"$HEAP_OVERRIDE" <<EOF
services:
  ${service}:
    environment:
      - "ES_JAVA_OPTS=-Xms512m -Xmx512m"
    mem_limit: 2g
EOF
}

# Host addresses docker published for TCP 9200.
published_addresses() {
  ss -ltnH 'sport = :9200' | awk '{print $4}'
}

assert_loopback_only() {
  local addrs
  addrs="$(published_addresses || true)"
  if [[ -z "$addrs" ]]; then
    fail "$1: port 9200 is not listening"
    return
  fi
  local addr ok=0
  while read -r addr; do
    [[ -z "$addr" ]] && continue
    case "$addr" in
      127.0.0.1:9200 | \[::1\]:9200) ok=1 ;;
      *) fail "$1: port 9200 is published on $addr" ;;
    esac
  done <<<"$addrs"
  if [[ "$ok" -eq 1 ]]; then
    local bad=0
    while read -r addr; do
      [[ -z "$addr" ]] && continue
      case "$addr" in
        127.0.0.1:9200 | \[::1\]:9200) ;;
        *) bad=1 ;;
      esac
    done <<<"$addrs"
    if [[ "$bad" -eq 0 ]]; then
      pass "$1: port 9200 is loopback-only"
    fi
  fi
}

assert_unreachable_off_loopback() {
  local ip
  ip="$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)"
  if [[ -z "$ip" ]]; then
    echo "SKIP: $1: no non-loopback IPv4 address"
    return
  fi
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://${ip}:9200/" || true)"
  if [[ "$code" == "000" ]]; then
    pass "$1: http://${ip}:9200 is not reachable"
  else
    fail "$1: http://${ip}:9200 responded with HTTP ${code}"
  fi
}

http_code() {
  local method="$1" url="$2" body_file="$3" data="${4:-}"
  if [[ -n "$data" ]]; then
    curl -s -o "$body_file" -w '%{http_code}' --max-time 10 -X "$method" -H 'content-type: application/json' "$url" -d "$data" || true
  else
    curl -s -o "$body_file" -w '%{http_code}' --max-time 10 -X "$method" "$url" || true
  fi
}

assert_rejected() {
  local label="$1" code="$2"
  if [[ "$code" == "401" || "$code" == "403" ]]; then
    pass "$label (HTTP ${code})"
  else
    fail "$label returned HTTP ${code}, want 401 or 403"
  fi
}

settings_keep_attacker_value() {
  local body="$1"
  python3 - "$body" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    raw = fh.read()
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    sys.exit(0)
value = (
    data.get("transient", {})
    .get("cluster", {})
    .get("routing", {})
    .get("allocation", {})
    .get("enable")
)
sys.exit(1 if value == "primaries" else 0)
PY
}

document_was_written() {
  local body="$1"
  python3 - "$body" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    raw = fh.read()
try:
    data = json.loads(raw)
except json.JSONDecodeError:
    sys.exit(0)
source = data.get("_source") or {}
sys.exit(1 if source.get("marker") == "unauth-probe" else 0)
PY
}

wait_until_http() {
  local url="$1"
  local i code
  for i in $(seq 1 90); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$url" || true)"
    if [[ "$code" == "200" || "$code" == "401" || "$code" == "403" ]]; then
      echo "$code"
      return 0
    fi
    sleep 2
  done
  echo "000"
  return 1
}

check_block() {
  local block="$1" service="$2"
  echo "=== ${block} (${service}) ==="
  (cd "$ROOT" && ./create_docker_compose.sh "$block")
  COMPOSE_FILE="${ROOT}/docker-compose.yaml"
  write_heap_override "$service"
  (cd "$ROOT" && "${DOCKER[@]}" compose -f "$COMPOSE_FILE" -f "$HEAP_OVERRIDE" down -v --remove-orphans >/dev/null 2>&1) || true
  if ! (cd "$ROOT" && "${DOCKER[@]}" compose -f "$COMPOSE_FILE" -f "$HEAP_OVERRIDE" up -d "$service"); then
    fail "${block}: docker compose up ${service} failed"
    return
  fi

  local ready
  if ! ready="$(wait_until_http http://127.0.0.1:9200/)"; then
    fail "${block}: Elasticsearch did not accept HTTP on port 9200 (last status ${ready})"
    (cd "$ROOT" && "${DOCKER[@]}" compose -f "$COMPOSE_FILE" -f "$HEAP_OVERRIDE" down -v --remove-orphans >/dev/null 2>&1) || true
    return
  fi

  assert_loopback_only "$block"
  assert_unreachable_off_loopback "$block"

  local body code
  body="$(mktemp)"

  code="$(http_code GET "http://127.0.0.1:9200/_cat/indices" "$body")"
  assert_rejected "${block}: list indices" "$code"

  code="$(http_code PUT "http://127.0.0.1:9200/unauth-probe/_doc/1" "$body" '{"marker":"unauth-probe"}')"
  assert_rejected "${block}: write document" "$code"

  code="$(http_code GET "http://127.0.0.1:9200/unauth-probe/_doc/1" "$body")"
  assert_rejected "${block}: read document" "$code"
  if document_was_written "$body"; then
    pass "${block}: document write is not readable"
  else
    fail "${block}: document write became readable"
  fi

  code="$(http_code POST "http://127.0.0.1:9200/unauth-probe/_search" "$body" '{"query":{"match_all":{}}}')"
  assert_rejected "${block}: search index" "$code"

  code="$(http_code PUT "http://127.0.0.1:9200/_cluster/settings" "$body" '{"transient":{"cluster.routing.allocation.enable":"primaries"}}')"
  assert_rejected "${block}: change cluster settings" "$code"

  code="$(http_code GET "http://127.0.0.1:9200/_cluster/settings" "$body")"
  assert_rejected "${block}: read cluster settings" "$code"
  if settings_keep_attacker_value "$body"; then
    pass "${block}: cluster setting was not changed"
  else
    fail "${block}: cluster setting changed before the request was refused"
  fi

  code="$(http_code DELETE "http://127.0.0.1:9200/unauth-probe" "$body")"
  assert_rejected "${block}: delete index" "$code"

  rm -f "$body"
  (cd "$ROOT" && "${DOCKER[@]}" compose -f "$COMPOSE_FILE" -f "$HEAP_OVERRIDE" down -v --remove-orphans >/dev/null 2>&1) || true
}

check_block elastic elastic

if [[ "$FAILURES" -ne 0 ]]; then
  echo "${FAILURES} check(s) failed"
  exit 1
fi
echo "all checks passed"
