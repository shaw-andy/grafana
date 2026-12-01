#!/bin/sh
# Writes the basic auth file nginx loads in front of the Mimir backend. The credentials
# never live in the repository: the password comes from MIMIR_BACKEND_PASSWORD, or is
# generated on every container start when that variable is unset.
set -eu

user="${MIMIR_BACKEND_USER:-test}"
password="${MIMIR_BACKEND_PASSWORD:-}"
htpasswd_file=/etc/nginx/.htpasswd

case "$user" in
  "" | *:* | *[[:space:]]*)
    echo "$0: MIMIR_BACKEND_USER must be non-empty and must not contain ':' or whitespace" >&2
    exit 1
    ;;
esac

case "$password" in
  *"
"*)
    echo "$0: MIMIR_BACKEND_PASSWORD must not contain a newline" >&2
    exit 1
    ;;
esac

if [ -z "$password" ]; then
  password="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)"
  if [ "${#password}" -ne 32 ]; then
    echo "$0: failed to generate a basic auth password" >&2
    exit 1
  fi
  echo "$0: MIMIR_BACKEND_PASSWORD is not set; generated a password for user '$user': $password"
fi

hash="$(printf '%s\n' "$password" | cryptpw -m sha512)"
case "$hash" in
  \$6\$*) ;;
  *)
    echo "$0: failed to hash the basic auth password" >&2
    exit 1
    ;;
esac

umask 077
printf '%s:%s\n' "$user" "$hash" >"$htpasswd_file"
