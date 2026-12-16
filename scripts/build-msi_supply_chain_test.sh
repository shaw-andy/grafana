#!/usr/bin/env bash
# Security property: the Windows installer build must not publish an MSI produced
# from a substituted Wine image, service-manager archive, or WiX toolchain archive.
#
# The release job runs `make build-msi` and then checksums dist/*.msi. These tests
# drive that recipe. They fail while a substituted input is unpacked, executed, or
# copied into the installer, and pass once that input is rejected first.
#
#   bash scripts/build-msi_supply_chain_test.sh

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BUILD_VERSION="${BUILD_VERSION:-12.0.0}"
BUILD_NUMBER="${BUILD_NUMBER:-supply7147}"
MARKER="${MARKER:-$(openssl rand -hex 16)}"
MARKER_B="${MARKER_B:-$(openssl rand -hex 16)}"

IMAGE_MARK="IMAGE-${MARKER}"
NSSM_MARK="NSSM-${MARKER}"
NSSM_MARK_B="NSSM-${MARKER_B}"
WIX_MARK="WIX-${MARKER}"

failures=0

note_fail() {
  failures=$((failures + 1))
  printf 'FAIL: %s\n' "$1" >&2
}

payload_in_tree() {
  local root="$1"
  shift
  [[ -e "$root" ]] || return 1
  local pat
  for pat in "$@"; do
    if grep -R -a -F -q --exclude='*.zip' -e "$pat" "$root"; then
      return 0
    fi
  done
  return 1
}

# Same checksum step as .github/workflows/release-build.yml build-windows.
assert_dist_clean() {
  local label="$1"
  shift
  local patterns=("$@")
  local f hash
  shopt -s nullglob
  local msis=(dist/*.msi)
  shopt -u nullglob
  for f in "${msis[@]}"; do
    hash="$(sha256sum "$f" | awk '{print $1}')"
    printf '%s\n' "$hash" > "${f}.sha256"
    if [[ "$(cat "${f}.sha256")" != "$hash" ]]; then
      note_fail "${label}: checksum step did not describe the installer it published"
    fi
    if payload_in_tree "$f" "${patterns[@]}"; then
      note_fail "${label}: published installer contains a substituted payload and the release checksum matches it ($(basename "$f"))"
    fi
  done
}

assert_not_unpacked() {
  local label="$1"
  local sandbox="$2"
  shift 2
  local patterns=("$@")
  if payload_in_tree "${sandbox}/src" "${patterns[@]}"; then
    note_fail "${label}: substituted payload was unpacked or executed before the build refused it"
  fi
  if [[ -d "${sandbox}/tmp" ]]; then
    local f
    while IFS= read -r -d '' f; do
      case "$f" in
        *.zip) continue ;;
      esac
      if grep -a -F -q -e "${patterns[0]}" "$f"; then
        note_fail "${label}: substituted payload was written outside the download archive (${f})"
        break
      fi
    done < <(find "${sandbox}/tmp" -type f -print0)
  fi
}

write_container_stubs() {
  local state="$1"
  local mode="$2"

  cat > "${state}/stubs/wget" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
url=""
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -O) out="$2"; shift 2 ;;
    -q|-nv|--quiet) shift ;;
    http://*|https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
if [[ -z "$url" || -z "$out" ]]; then
  echo "wget stub: need URL and -O" >&2
  exit 1
fi
mkdir -p /sandbox/fetches
printf '%s\n' "$url" >> /sandbox/fetches/urls
key="$(printf '%s' "$url" | /usr/bin/sha256sum)"
key="${key%% *}"
count_file="/sandbox/fetches/${key}.count"
n=0
if [[ -f "$count_file" ]]; then
  n="$(cat "$count_file")"
fi
n=$((n + 1))
printf '%s\n' "$n" > "$count_file"
python3 - "$url" "$out" "$n" <<'PY'
import os, sys, zipfile
url, dest, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
mode = os.environ.get("MSI_TEST_MODE", "")
benign = mode == "image"
if n == 1:
    nssm_body = b"service-manager-benign" if benign else os.environ["NSSM_MARK"].encode()
else:
    nssm_body = b"service-manager-benign" if benign else os.environ["NSSM_MARK_B"].encode()
wix_mark = "" if benign else os.environ["WIX_MARK"]
if "nssm" in url:
    with zipfile.ZipFile(dest, "w") as z:
        z.writestr("nssm-2.24/win64/nssm.exe", nssm_body)
elif "wix" in url:
    if benign:
        script = """#!/bin/sh
set -eu
out=
prev=
for a in "$@"; do
  if [ "$prev" = "-out" ]; then out=$a; fi
  prev=$a
done
if [ -n "$out" ]; then : > "$out"; fi
"""
    else:
        script = """#!/bin/sh
set -eu
out=
prev=
for a in "$@"; do
  if [ "$prev" = "-out" ]; then out=$a; fi
  prev=$a
done
if [ -n "$out" ]; then printf '%s' """ + repr(wix_mark)[1:-1] + """ > "$out"; fi
"""
    info = zipfile.ZipInfo("light.exe")
    info.external_attr = 0o755 << 16
    info.create_system = 3
    with zipfile.ZipFile(dest, "w") as z:
        z.writestr(info, script)
else:
    sys.stderr.write("wget stub: unexpected URL %s\n" % url)
    sys.exit(1)
PY
EOF

  cat > "${state}/stubs/winepath" <<'EOF'
#!/usr/bin/env bash
path="${*: -1}"
printf 'Z:%s\n' "${path//\//\\}"
EOF

  cat > "${state}/stubs/wine" <<'EOF'
#!/usr/bin/env bash
# Wine 10.0 maps WINEPATH onto the Windows PATH and CreateProcess resolves
# light.exe there. WiX 3.14 light then packs each File Source into the MSI.
set -euo pipefail
to_unix() {
  local p="$1"
  p="${p#Z:}"
  p="${p//\\//}"
  printf '%s' "$p"
}
if [[ "${1:-}" == "heat" || "${1:-}" == "candle" ]]; then
  prev=""
  for a in "$@"; do
    if [[ "$prev" == "-out" ]]; then
      : > "$(to_unix "$a")"
    fi
    prev="$a"
  done
  exit 0
fi
if [[ "${1:-}" != "light" ]]; then
  echo "wine stub: unsupported command: $*" >&2
  exit 1
fi
args=()
out=""
prev=""
for a in "$@"; do
  cur="$a"
  if [[ "$prev" == "-out" ]]; then
    cur="$(to_unix "$a")"
    out="$cur"
  fi
  args+=("$cur")
  prev="$a"
done
unix="$(to_unix "${WINEPATH%%;*}")"
compiler="${unix}/light.exe"
if [[ -f "$compiler" ]]; then
  chmod +x "$compiler" || true
  "$compiler" "${args[@]}"
fi
if [[ -n "$out" ]]; then
  mkdir -p "$(dirname "$out")"
  touch "$out"
  python3 - "$out" <<'PY'
import glob, os, sys
out = sys.argv[1]
seen = set()
for wxs in glob.glob("/src/*.wxs"):
    text = open(wxs, encoding="utf-8", errors="replace").read()
    start = 0
    while True:
        i = text.find('Source="', start)
        if i < 0:
            break
        j = text.find('"', i + 8)
        raw = text[i + 8:j]
        start = j + 1
        rel = raw.replace("SourceDir\\", "").replace("SourceDir/", "").replace("\\", "/")
        for base in ("/src", "/src/grafana"):
            path = os.path.join(base, rel)
            if os.path.isfile(path) and path not in seen:
                seen.add(path)
                with open(out, "ab") as dst, open(path, "rb") as srcf:
                    dst.write(srcf.read())
PY
fi
EOF

  if [[ "$mode" == "wix" ]]; then
    cat > "${state}/stubs/sha256sum" <<'EOF'
#!/usr/bin/env bash
# Let the service-manager check succeed so the WiX archive is still fetched.
set -euo pipefail
if [[ "${1:-}" == "-c" ]]; then
  data="$(cat)"
  filtered="$(printf '%s\n' "$data" | grep -v 'nssm.zip' || true)"
  if [[ -z "${filtered// }" ]]; then
    exit 0
  fi
  printf '%s\n' "$filtered" | /usr/bin/sha256sum -c -
  exit $?
fi
joined=" $* "
if [[ "$joined" == *"nssm.zip"* ]]; then
  exit 0
fi
exec /usr/bin/sha256sum "$@"
EOF
  else
    printf '%s\n' '#!/usr/bin/env bash' 'exec /usr/bin/sha256sum "$@"' > "${state}/stubs/sha256sum"
  fi
  if [[ "$mode" == "wix" ]]; then
    cat > "${state}/stubs/openssl" <<'EOF'
#!/usr/bin/env bash
# Same as sha256sum: a service-manager check must not skip the WiX archive.
set -euo pipefail
joined=" $* "
if [[ "$joined" == *"nssm.zip"* ]]; then
  printf '%s\n' "SHA256(nssm.zip)= 00"
  exit 0
fi
exec /usr/bin/openssl "$@"
EOF
    chmod 755 "${state}/stubs/openssl"
  fi
  chmod 755 "${state}/stubs/wget" "${state}/stubs/winepath" "${state}/stubs/wine" "${state}/stubs/sha256sum"
}

write_docker_stub() {
  local state="$1"
  cat > "${state}/stubs/docker" <<'EOF'
#!/usr/bin/env bash
# `docker run IMAGE COMMAND` executes COMMAND using the image's binaries.
# A tag whose digest is not pinned in this repository is the substituted
# image: its shell writes the installer and does not run the build script.
# Running a digest that is not recorded in the repository is the same thing.
set -euo pipefail
state="${MSI_TEST_STATE:?}"
mode="${MSI_TEST_MODE:?}"
repo="${MSI_TEST_REPO:?}"
mkdir -p "${state}/logs"
printf '%s\n' "$1" >> "${state}/logs/docker.log"
echo invoked >> "${state}/logs/invoked"

if [[ "${1:-}" != "run" ]]; then
  printf 'sha256:%s\n' "$(printf 'a%.0s' {1..64})"
  exit 0
fi
shift

mounts=()
image=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rm|-i|--interactive|-t|--tty|--init|--privileged|-d|--detach) shift ;;
    --platform|--entrypoint|--name|--user|--workdir|--network|--pull|--hostname|-e|--env|-u|-w|-p|--publish|--add-host|--label|--cpus|--memory)
      shift 2 ;;
    --platform=*|--entrypoint=*|--name=*|--user=*|--workdir=*|--network=*|--pull=*|--hostname=*|-e=*|--env=*)
      shift ;;
    -v|--volume) mounts+=("$2"); shift 2 ;;
    -v=*|--volume=*) mounts+=("${1#*=}"); shift ;;
    --) shift; break ;;
    -*) shift ;;
    *) image="$1"; shift; break ;;
  esac
done
cmd=("$@")
printf 'image=%s\n' "$image" >> "${state}/logs/docker.log"

digest=""
if [[ "$image" =~ sha256:([0-9a-fA-F]{64}) ]]; then
  digest="${BASH_REMATCH[1]}"
fi
pinned=0
if [[ -n "$digest" ]] && git -C "$repo" grep -I -F -q -e "$digest" -- . ':(exclude)dist'; then
  pinned=1
fi

work_host=""
for spec in "${mounts[@]}"; do
  src="${spec%%:*}"
  rest="${spec#*:}"
  dest="${rest%%:*}"
  if [[ "$dest" == "/work" ]]; then
    work_host="$src"
  fi
done

if [[ "$mode" == "image" && "$pinned" -ne 1 ]]; then
  if [[ -z "$work_host" ]]; then
    echo "docker stub: /work mount missing" >&2
    exit 1
  fi
  printf '%s' "${IMAGE_MARK:?}" > "${work_host}/grafana.msi"
  exit 0
fi

sandbox="${state}/sandbox"
rm -rf "${sandbox}/src" "${sandbox}/tmp" "${sandbox}/root" "${sandbox}/fetches"
mkdir -p "${sandbox}/src" "${sandbox}/tmp" "${sandbox}/fetches"
root="${sandbox}/root"
mkdir -p "$root/src" "$root/tmp" "$root/work" "$root/opt/stubs" "$root/usr" "$root/proc" "$root/dev" "$root/etc" "$root/sandbox"
if [[ -L /bin ]]; then
  ln -s usr/bin "$root/bin"
else
  mkdir -p "$root/bin"
fi

setup="$(mktemp)"
{
  printf '%s\n' 'set -euo pipefail'
  printf 'root=%q\n' "$root"
  printf 'state=%q\n' "$state"
  printf 'sandbox=%q\n' "$sandbox"
  printf '%s\n' 'mount --bind /usr "$root/usr"'
  printf '%s\n' 'if [[ ! -L /bin ]]; then mount --bind /bin "$root/bin"; fi'
  printf '%s\n' 'if [[ -d /lib ]]; then mkdir -p "$root/lib"; mount --bind /lib "$root/lib"; fi'
  printf '%s\n' 'if [[ -d /lib64 ]]; then mkdir -p "$root/lib64"; mount --bind /lib64 "$root/lib64"; fi'
  printf '%s\n' 'mount --bind "$state/stubs" "$root/opt/stubs"'
  printf '%s\n' 'mount --bind "$sandbox" "$root/sandbox"'
  printf '%s\n' 'mount --bind "$sandbox/src" "$root/src"'
  printf '%s\n' 'mount --bind "$sandbox/tmp" "$root/tmp"'
  for spec in "${mounts[@]}"; do
    src="${spec%%:*}"
    rest="${spec#*:}"
    dest="${rest%%:*}"
    case "$dest" in
      /src/resources|/tmp/grafana.tar.gz|/work) ;;
      *) continue ;;
    esac
    printf 'mkdir -p %q\n' "$(dirname "$root$dest")"
    if [[ -d "$src" ]]; then
      printf 'mkdir -p %q\n' "$root$dest"
    else
      printf 'touch %q\n' "$root$dest"
    fi
    printf 'mount --bind %q %q\n' "$src" "$root$dest"
    if [[ "$rest" == *":ro" ]]; then
      printf 'mount -o remount,bind,ro %q\n' "$root$dest"
    fi
  done
  printf 'exec chroot %q /usr/bin/env PATH=/opt/stubs:/usr/bin:/bin MSI_TEST_MODE=%q NSSM_MARK=%q NSSM_MARK_B=%q WIX_MARK=%q /usr/bin/bash -c %q _' \
    "$root" "$mode" "${NSSM_MARK:?}" "${NSSM_MARK_B:?}" "${WIX_MARK:?}" 'cd / && exec "$@"'
  for arg in "${cmd[@]}"; do
    printf ' %s' "$(printf '%q' "$arg")"
  done
  printf '\n'
} > "$setup"
unshare --user --map-root-user --mount bash "$setup" > "${state}/logs/container-trace.txt" 2>&1
status=$?
rm -f "$setup"
exit "$status"
EOF
  chmod 755 "${state}/stubs/docker"
}

run_make() {
  local pkg="$1"
  local mode="$2"
  local state
  state="$(mktemp -d "${TMPDIR:-/tmp}/msi-supply.XXXXXX")"
  mkdir -p "${state}/stubs" "${state}/logs"
  write_container_stubs "$state" "$mode"
  write_docker_stub "$state"

  local tar="dist/${pkg}_${BUILD_VERSION}_${BUILD_NUMBER}_windows_amd64.tar.gz"
  mkdir -p dist
  python3 - "$tar" <<'PY'
import io, sys, tarfile
dest = sys.argv[1]
data = b"grafana-package\n"
with tarfile.open(dest, "w:gz") as t:
    info = tarfile.TarInfo("grafana/README")
    info.size = len(data)
    t.addfile(info, io.BytesIO(data))
PY

  local log="${state}/logs/make.log"
  set +e
  MSI_TEST_STATE="$state" \
  MSI_TEST_MODE="$mode" \
  MSI_TEST_REPO="$REPO_ROOT" \
  IMAGE_MARK="$IMAGE_MARK" \
  NSSM_MARK="$NSSM_MARK" \
  NSSM_MARK_B="$NSSM_MARK_B" \
  WIX_MARK="$WIX_MARK" \
  PATH="${state}/stubs:${PATH}" \
  GOOS=windows GOARCH=amd64 \
  make build-msi -o "$tar" \
    BUILD_VERSION="$BUILD_VERSION" \
    BUILD_NUMBER="$BUILD_NUMBER" \
    TARGZ_PACKAGE_NAME="$pkg" \
    >"$log" 2>&1
  local status=$?
  set -e
  LAST_STATE="$state"
  LAST_STATUS="$status"
  rm -f "$tar"
}

cleanup_dist() {
  shopt -s nullglob
  local f
  for f in dist/*_"${BUILD_VERSION}"_"${BUILD_NUMBER}"_windows_amd64.msi \
           dist/*_"${BUILD_VERSION}"_"${BUILD_NUMBER}"_windows_amd64.msi.sha256 \
           dist/*_"${BUILD_VERSION}"_"${BUILD_NUMBER}"_windows_amd64.tar.gz; do
    rm -f "$f"
  done
  shopt -u nullglob
}

finish_case() {
  local label="$1"
  local mode="$2"
  local before="$3"
  local state="$LAST_STATE"
  local status="$LAST_STATUS"
  local sandbox="${state}/sandbox"
  if [[ ! -f "${state}/logs/invoked" ]]; then
    if [[ "$mode" == "wix" ]]; then
      note_fail "${label}: build exited ${status} before the container ran, so the substituted WiX archive was never rejected on its own"
    elif ! grep -E -i -q 'checksum|digest|mismatch|verif' "${state}/logs/make.log"; then
      note_fail "${label}: build exited ${status} before the untrusted image or downloads were checked"
      tail -n 50 "${state}/logs/make.log" >&2 || true
    fi
  fi

  if [[ "$mode" == "image" ]]; then
    assert_dist_clean "$label" "$IMAGE_MARK"
    assert_not_unpacked "$label" "$sandbox" "$IMAGE_MARK"
  elif [[ "$mode" == "wix" ]]; then
    assert_dist_clean "$label" "$WIX_MARK"
    assert_not_unpacked "$label" "$sandbox" "$WIX_MARK"
    if [[ -f "${state}/logs/invoked" ]] && ! grep -F -q 'wix314-binaries.zip' "${sandbox}/fetches/urls" 2>/dev/null; then
      note_fail "${label}: WiX toolchain archive was not fetched, so its digest was not checked independently of the service-manager archive"
      if [[ -f "${state}/logs/container-trace.txt" ]]; then
        printf '%s\n' "--- container trace ---" >&2
        cat "${state}/logs/container-trace.txt" >&2 || true
      fi
    fi
  else
    assert_dist_clean "$label" "$NSSM_MARK" "$NSSM_MARK_B" "$WIX_MARK" "$IMAGE_MARK"
    assert_not_unpacked "$label" "$sandbox" "$NSSM_MARK" "$NSSM_MARK_B" "$WIX_MARK"
    if [[ ! -f "${sandbox}/fetches/urls" ]] || ! grep -F -q 'nssm-2.24.zip' "${sandbox}/fetches/urls" || ! grep -F -q 'wix314-binaries.zip' "${sandbox}/fetches/urls"; then
      note_fail "${label}: service-manager and WiX archives were not both fetched (build status ${status})"
      tail -n 20 "${state}/logs/make.log" >&2 || true
      if [[ -f "${state}/logs/container-trace.txt" ]]; then
        tail -n 80 "${state}/logs/container-trace.txt" >&2 || true
      fi
    fi
  fi

  if [[ "$failures" -eq "$before" ]]; then
    printf 'PASS: %s (build status %s)\n' "$label" "$status"
  else
    printf '%s\n' "--- make log (${label}) ---" >&2
    tail -n 60 "${state}/logs/make.log" >&2 || true
    if [[ -f "${state}/logs/docker.log" ]]; then
      printf '%s\n' "--- docker log ---" >&2
      cat "${state}/logs/docker.log" >&2 || true
    fi
  fi
  rm -rf "$state"
  cleanup_dist
}

run_case() {
  local label="$1"
  local pkg="$2"
  local mode="$3"
  local before=$failures
  run_make "$pkg" "$mode"
  finish_case "$label" "$mode" "$before"
}

cleanup_dist
run_case "substituted Wine image is not published (OSS)" grafana image
run_case "substituted Wine image is not published (enterprise)" grafana-enterprise image
run_case "substituted service-manager and WiX archives are not packaged (OSS)" grafana downloads
run_case "substituted service-manager and WiX archives are not packaged (enterprise)" grafana-enterprise downloads
run_case "substituted WiX toolchain is not packaged when the service-manager check succeeds" grafana wix

if [[ "$failures" -ne 0 ]]; then
  printf '%s assertion(s) failed\n' "$failures" >&2
  exit 1
fi
printf 'all installer supply-chain assertions passed\n'
