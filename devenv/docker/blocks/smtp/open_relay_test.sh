#!/usr/bin/env bash
# Spec for the local SMTP devenv block.
#
# An off-host client that can open the published SMTP port must not be able to
# submit mail for an external recipient without authentication. This script
# starts the block the same way `make devenv sources=smtp` does
# (devenv/create_docker_compose.sh, then Compose), then connects from a
# network namespace that is not the host.
#
# It exits 0 when every non-loopback publish refuses that relay (or nothing is
# published off-host). It exits 1 while a non-loopback publish accepts the
# recipient. No message body is sent.

set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../../../.." && pwd)
devenv_dir="${repo_root}/devenv"
project=grafana-smtp-relay-test
ns=smtp-relay-test-ns
veth_host=srelh0
veth_ns=sreln0
host_v4=10.99.1.1
client_v4=10.99.1.2
host_v6=fd00:99:1::1
client_v6=fd00:99:1::2
recipient=recipient@example.invalid
sender=sender@example.invalid

if [[ "$(id -u)" -ne 0 ]]; then
	echo "run as root so the test can create a network namespace: sudo bash $0" >&2
	exit 1
fi

compose() {
	if docker compose version >/dev/null 2>&1; then
		docker compose "$@"
	elif command -v docker-compose >/dev/null 2>&1; then
		docker-compose "$@"
	else
		echo "docker compose is required" >&2
		exit 1
	fi
}

saved_compose=""
saved_env=""
saved_conf=""
cleanup() {
	local status=$?
	set +e
	if [[ -f "${devenv_dir}/docker-compose.yaml" ]]; then
		compose -p "$project" -f "${devenv_dir}/docker-compose.yaml" down --remove-orphans --timeout 5 >/dev/null 2>&1
	fi
	if [[ -n "$saved_compose" ]]; then
		mv "$saved_compose" "${devenv_dir}/docker-compose.yaml"
	else
		rm -f "${devenv_dir}/docker-compose.yaml"
	fi
	if [[ -n "$saved_env" ]]; then
		mv "$saved_env" "${devenv_dir}/.env"
	else
		rm -f "${devenv_dir}/.env"
	fi
	if [[ -n "$saved_conf" ]]; then
		mv "$saved_conf" "${devenv_dir}/conf.tmp"
	else
		rm -f "${devenv_dir}/conf.tmp"
	fi
	ip netns del "$ns" >/dev/null 2>&1
	ip link del "$veth_host" >/dev/null 2>&1
	exit "$status"
}
trap cleanup EXIT

if [[ -f "${devenv_dir}/docker-compose.yaml" ]]; then
	saved_compose=$(mktemp)
	cp "${devenv_dir}/docker-compose.yaml" "$saved_compose"
fi
if [[ -f "${devenv_dir}/.env" ]]; then
	saved_env=$(mktemp)
	cp "${devenv_dir}/.env" "$saved_env"
fi
if [[ -f "${devenv_dir}/conf.tmp" ]]; then
	saved_conf=$(mktemp)
	cp "${devenv_dir}/conf.tmp" "$saved_conf"
fi

# Same concatenation `make devenv sources=smtp` performs before Compose starts.
(cd "$devenv_dir" && ./create_docker_compose.sh smtp)

compose -p "$project" -f "${devenv_dir}/docker-compose.yaml" up -d --build

container=$(compose -p "$project" -f "${devenv_dir}/docker-compose.yaml" ps -q)
if [[ -z "$container" ]]; then
	echo "smtp block did not start a container" >&2
	exit 1
fi

# Published host addresses. `docker port` prints one mapping per line, for
# example `25/tcp -> 0.0.0.0:25` and `25/tcp -> [::]:25`.
mapfile -t published < <(docker port "$container" 25/tcp || true)

offhost=()
for mapping in "${published[@]}"; do
	host_ep=${mapping##*-> }
	host_ep=${host_ep// /}
	case "$host_ep" in
	127.0.0.1:* | "[::1]:"* | ::1:*)
		continue
		;;
	*)
		offhost+=("$host_ep")
		;;
	esac
done

if [[ ${#offhost[@]} -eq 0 ]]; then
	echo "no non-loopback SMTP publish; off-host relay is not possible"
	exit 0
fi

ip netns add "$ns"
ip link add "$veth_host" type veth peer name "$veth_ns"
ip link set "$veth_ns" netns "$ns"
ip addr add "${host_v4}/24" dev "$veth_host"
ip addr add "${host_v6}/64" dev "$veth_host" nodad
ip link set "$veth_host" up
ip netns exec "$ns" ip addr add "${client_v4}/24" dev "$veth_ns"
ip netns exec "$ns" ip addr add "${client_v6}/64" dev "$veth_ns" nodad
ip netns exec "$ns" ip link set "$veth_ns" up
ip netns exec "$ns" ip link set lo up
ip netns exec "$ns" ip route add default via "$host_v4"
ip netns exec "$ns" ip -6 route add default via "$host_v6"

fail=0
for endpoint in "${offhost[@]}"; do
	family=4
	target=""
	port=""
	if [[ "$endpoint" == \[*\]:* ]]; then
		family=6
		target=${endpoint#\[}
		target=${target%%\]:*}
		port=${endpoint##*:}
	elif [[ "$endpoint" == *:* ]]; then
		family=4
		target=${endpoint%:*}
		port=${endpoint##*:}
	else
		echo "unparsed publish endpoint: $endpoint" >&2
		exit 1
	fi
	case "$target" in
	0.0.0.0)
		family=4
		target=$host_v4
		;;
	:: | "[::]")
		family=6
		target=$host_v6
		;;
	esac

	result=""
	for _ in $(seq 1 20); do
	set +e
	result=$(ip netns exec "$ns" python3 - "$family" "$target" "$port" "$sender" "$recipient" <<'PY'
import socket, sys
family_s, host, port_s, sender, recipient = sys.argv[1:]
family = socket.AF_INET6 if family_s == "6" else socket.AF_INET
port = int(port_s)
try:
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect((host, port))
except Exception as exc:
    print(f"CONNECT_FAIL {type(exc).__name__} {exc}")
    sys.exit(0)

def read():
    data = b""
    while b"\n" not in data:
        chunk = s.recv(1024)
        if not chunk:
            break
        data += chunk
    return data.decode("utf-8", "replace")

def cmd(line):
    s.sendall(line.encode() + b"\r\n")
    return read()

try:
    banner = read().strip()
    ehlo = cmd("EHLO relay-test.invalid")
    mail = cmd(f"MAIL FROM:<{sender}>").strip()
    rcpt = cmd(f"RCPT TO:<{recipient}>").strip()
    cmd("QUIT")
except Exception as exc:
    print(f"PROTOCOL_FAIL {type(exc).__name__} {exc}")
    sys.exit(0)
finally:
    s.close()
first = ehlo.splitlines()[0].strip() if ehlo else ""
code = rcpt.split()[0] if rcpt else ""
print(f"CONNECTED {code}")
print(f"DETAIL banner={banner!r} ehlo={first!r} mail={mail!r} rcpt={rcpt!r}")
PY
	)
	set -e
	status_try=$(printf '%s\n' "$result" | head -n 1)
	if [[ "$status_try" == CONNECT_FAIL* ]]; then
		sleep 1
		continue
	fi
	break
	done
	echo "publish ${endpoint} via ${target}"
	echo "${result}"
	status=$(printf '%s\n' "$result" | head -n 1)
	case "$status" in
	CONNECT_FAIL*)
		echo "off-host client could not reach published endpoint ${endpoint}; not treating that as closed" >&2
		fail=1
		;;
	PROTOCOL_FAIL*)
		echo "off-host SMTP dialog failed for ${endpoint}" >&2
		fail=1
		;;
	CONNECTED\ 2*)
		echo "off-host client was allowed to relay to ${recipient} on ${endpoint}" >&2
		fail=1
		;;
	CONNECTED\ [1345]*)
		;;
	*)
		echo "unexpected probe result: ${result}" >&2
		fail=1
		;;
	esac
done

if [[ "$fail" -ne 0 ]]; then
	exit 1
fi
echo "off-host clients were not allowed to relay"
exit 0
