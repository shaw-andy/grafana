#!/usr/bin/env bash
#
# Generates the basic-auth credentials for the Prometheus devenv block.
#
# Usage: render-auth.sh [output-dir]   (default: ./runtime next to this script)
#
# Writes into the output directory, which must stay out of git:
#   auth.env         PROMETHEUS_USERNAME / PROMETHEUS_PASSWORD for you and for Grafana provisioning
#   web.yml          Prometheus web config holding only the bcrypt hash
#   scrape_password  password file used by the self-scrape job in prometheus.yml
#
# An existing auth.env is reused so the credentials stay stable across restarts.
# Delete it to rotate them.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out_dir="${1:-${script_dir}/runtime}"

umask 077
mkdir -p "${out_dir}"

auth_env="${out_dir}/auth.env"
# Must match the self-scrape job's basic_auth username in prometheus.yml.
username="admin"
secret=""

if [ -f "${auth_env}" ]; then
    secret="$(sed -n 's/^PROMETHEUS_PASSWORD=//p' "${auth_env}" | head -n 1)"
fi

if ! [[ "${secret}" =~ ^[0-9a-f]{48}$ ]]; then
    secret="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
fi

if ! [[ "${secret}" =~ ^[0-9a-f]{48}$ ]]; then
    echo "render-auth.sh: could not generate a password from /dev/urandom" >&2
    exit 1
fi

hash="$(cd "${script_dir}" && printf '%s\n' "${secret}" | go run ./bcrypt_hash.go)"

printf 'PROMETHEUS_USERNAME=%s\nPROMETHEUS_PASSWORD=%s\n' "${username}" "${secret}" > "${auth_env}.tmp"
mv "${auth_env}.tmp" "${auth_env}"

printf '%s' "${secret}" > "${out_dir}/scrape_password.tmp"
mv "${out_dir}/scrape_password.tmp" "${out_dir}/scrape_password"

printf "basic_auth_users:\n  %s: '%s'\n" "${username}" "${hash}" > "${out_dir}/web.yml.tmp"
mv "${out_dir}/web.yml.tmp" "${out_dir}/web.yml"

echo "Prometheus basic-auth credentials are in ${auth_env}"
echo "Load them before starting Grafana so the gdev-prometheus data sources can authenticate:"
echo "    set -a; . ${auth_env}; set +a"
