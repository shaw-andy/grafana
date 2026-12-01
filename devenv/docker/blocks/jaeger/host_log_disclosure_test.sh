#!/usr/bin/env bash
# Fails while the Jaeger devenv block is running as create_docker_compose.sh
# starts it and an unauthenticated client can read a host log line from the
# published Loki port. Passes once that line is no longer available.
#
# The Loki service in this block sets the loki logging driver. Docker refuses
# to create that container until the driver plugin is installed, which is the
# precondition noted in the compose file. This test installs the plugin when
# it is missing, then starts the block the same way `make devenv sources=jaeger`
# does: create_docker_compose.sh, then `docker compose up -d --build`.
#
# Requires Docker and permission to write a file under /var/log.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
DEVENV="${ROOT}/devenv"
COMPOSE_FILE="${DEVENV}/docker-compose.yaml"

if docker compose version >/dev/null 2>&1; then
	COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
	COMPOSE=(docker-compose)
else
	echo "docker compose is not available" >&2
	exit 2
fi

if ! docker info >/dev/null 2>&1; then
	if sudo docker info >/dev/null 2>&1; then
		COMPOSE=(sudo "${COMPOSE[@]}")
		DOCKER=(sudo docker)
	else
		echo "docker daemon is not reachable" >&2
		exit 2
	fi
else
	DOCKER=(docker)
fi

MARKER="cursor-hostlog-${RANDOM}${RANDOM}"
MARKER_FILE="/var/log/${MARKER}.log"
LINE="host-log-marker-${MARKER}"
QUERY="{job=\"varlogs\"} |= \"${LINE}\""
BODY="$(mktemp)"

cleanup() {
	if [[ -f "${COMPOSE_FILE}" ]]; then
		(cd "${DEVENV}" && "${COMPOSE[@]}" down --remove-orphans) >/dev/null 2>&1 || true
	fi
	sudo rm -f "${MARKER_FILE}"
	rm -f "${BODY}"
}
trap cleanup EXIT

if ! "${DOCKER[@]}" plugin inspect loki >/dev/null 2>&1; then
	"${DOCKER[@]}" plugin install grafana/loki-docker-driver:latest --alias loki --grant-all-permissions
fi

# Root-owned and mode 600, so the scrape is not limited to world-readable files.
echo "${LINE}" | sudo tee "${MARKER_FILE}" >/dev/null
sudo chown root:root "${MARKER_FILE}"
sudo chmod 600 "${MARKER_FILE}"

# Stop a previous project before regenerating the compose file. The generator
# deletes that file, and compose down needs it to select the project.
if [[ -f "${COMPOSE_FILE}" ]]; then
	(cd "${DEVENV}" && "${COMPOSE[@]}" down --remove-orphans)
fi
(cd "${DEVENV}" && ./create_docker_compose.sh jaeger)
(cd "${DEVENV}" && "${COMPOSE[@]}" up -d --build loki promtail)

NONLOOPBACK="$(ip -4 -o addr show scope global | awk '
	{
		split($4, a, "/")
		ip = a[1]
		iface = $2
		if (iface ~ /^(docker|br-)/) next
		if (ip ~ /^127\./) next
		if (ip ~ /^172\.1[78]\./) next
		print ip
		exit
	}
')"
if [[ -z "${NONLOOPBACK}" ]]; then
	echo "no non-loopback address to query" >&2
	exit 2
fi

START="$(($(date +%s) - 3600))000000000"
deadline=$((SECONDS + 45))
while ((SECONDS < deadline)); do
	END="$(date +%s)000000000"
	code="$(
		curl -sS -G --max-time 5 -o "${BODY}" -w '%{http_code}' \
			"http://${NONLOOPBACK}:3100/loki/api/v1/query_range" \
			--data-urlencode "query=${QUERY}" \
			--data-urlencode "start=${START}" \
			--data-urlencode "end=${END}" \
			2>/dev/null || true
	)"
	if [[ "${code}" == "200" ]] && grep -q "${LINE}" "${BODY}"; then
		echo "unauthenticated query to ${NONLOOPBACK}:3100 returned the host log line from ${MARKER_FILE}" >&2
		exit 1
	fi
	sleep 2
done

if ! (cd "${DEVENV}" && "${COMPOSE[@]}" ps --status running --services | grep -qx loki); then
	echo "loki did not stay running, so the query result is inconclusive" >&2
	exit 2
fi

echo "host log line was not returned without credentials from ${NONLOOPBACK}:3100"
exit 0
