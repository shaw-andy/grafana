#!/usr/bin/env python3
"""Regression test for committed basic auth on the local Mimir devenv block.

The block is started the same way `make devenv sources=mimir_backend` starts it:
`devenv/create_docker_compose.sh` concatenates the block into a compose file
and `docker compose up` runs it. Nginx on the published host port must reject
anonymous callers and must reject any basic-auth pair recorded in a git-tracked
file. A password hash committed in this block fails the test as well.

The test is expected to fail until that committed secret is removed and the
block supplies nginx a password that is not stored in the repository.
"""

from __future__ import annotations

import base64
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
DEVENV = REPO_ROOT / "devenv"
BLOCK = "devenv/docker/blocks/mimir_backend"
# Paths the published nginx proxies through to Mimir. /metrics and the
# Prometheus buildinfo route are the metrics API; the alertmanager routes are
# the Grafana-compatible API enabled by the block's Mimir flags.
PROBED_PATHS = (
    "/metrics",
    "/api/v1/status/buildinfo",
    "/alertmanager/api/v2/alerts",
    "/api/v1/alerts",
)
HASH_RE = re.compile(
    r"^[^\s#][^:]*:\$(?:apr1|[156]|2[aby])\$|^[^\s#][^:]*:\{SHA\}",
    re.MULTILINE,
)
# A comment that records a basic-auth pair. The value is read from the file
# at runtime and is never written into this test.
DISCLOSED_RE = re.compile(
    r"^\s*(?:#|//)\s*([A-Za-z0-9._-]{1,64}):([^\s:]{1,256})\s*$",
    re.MULTILINE,
)
PLACEHOLDER_USER = "placeholder-user"
PLACEHOLDER_PASSWORD = "placeholder-not-a-secret"


def run(args: list[str], *, check: bool = True, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=cwd,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def tracked_block_files() -> list[Path]:
    result = run(["git", "ls-files", "-z", "--", BLOCK], cwd=REPO_ROOT)
    names = [name for name in result.stdout.split("\0") if name]
    return [REPO_ROOT / name for name in names]


def disclosed_credentials(files: list[Path]) -> list[tuple[str, str, Path]]:
    found: list[tuple[str, str, Path]] = []
    for path in files:
        text = path.read_text(errors="replace")
        for match in DISCLOSED_RE.finditer(text):
            found.append((match.group(1), match.group(2), path))
    return found


def files_with_password_hashes(files: list[Path]) -> list[Path]:
    hashed: list[Path] = []
    for path in files:
        if HASH_RE.search(path.read_text(errors="replace")):
            hashed.append(path)
    return hashed


def non_loopback_ips() -> list[str]:
    addresses: list[str] = []
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except socket.gaierror:
        infos = []
    for info in infos:
        ip = info[4][0]
        if not ip.startswith("127.") and ip not in addresses:
            addresses.append(ip)
    # `hostname` often does not list every interface. Read assigned IPv4s.
    result = run(["ip", "-4", "-o", "addr", "show", "scope", "global"], check=False)
    for line in result.stdout.splitlines():
        parts = line.split()
        if "inet" in parts:
            ip = parts[parts.index("inet") + 1].split("/")[0]
            if not ip.startswith("127.") and ip not in addresses:
                addresses.append(ip)
    return addresses


def http_status(url: str, user: str | None = None, password: str | None = None) -> int | None:
    request = urllib.request.Request(url)
    if user is not None:
        token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        request.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            response.read(64)
            return response.status
    except urllib.error.HTTPError as exc:
        exc.read(64)
        return exc.code
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        return None


def wait_for_backend(deadline: float) -> None:
    last = ""
    while time.time() < deadline:
        result = run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "nginx",
                "wget",
                "-q",
                "-T",
                "3",
                "-O",
                "-",
                "http://mimir_backend:8080/ready",
            ],
            check=False,
            cwd=DEVENV,
        )
        last = result.stdout.strip()
        if result.returncode == 0 and "ready" in result.stdout:
            return
        time.sleep(1)
    raise RuntimeError(f"Mimir backend did not become ready behind nginx ({last})")


def compose_down() -> None:
    if (DEVENV / "docker-compose.yaml").exists():
        run(["docker", "compose", "down"], check=False, cwd=DEVENV)


def main() -> int:
    failures: list[str] = []
    files = tracked_block_files()
    disclosed = disclosed_credentials(files)
    hashed = files_with_password_hashes(files)
    for path in hashed:
        failures.append(f"git-tracked file {path.relative_to(REPO_ROOT)} contains a basic-auth password hash")
    if disclosed:
        failures.append(
            f"{len(disclosed)} basic-auth pair(s) are recorded in comments in git-tracked files under {BLOCK}"
        )

    compose_down()
    try:
        run(["./create_docker_compose.sh", "mimir_backend"], cwd=DEVENV)
        up = run(["docker", "compose", "up", "-d", "--build"], check=False, cwd=DEVENV)
        if up.returncode != 0:
            sys.stderr.write(up.stdout)
            failures.append("docker compose up failed; the published Mimir block could not be started")
            return report(failures)
        wait_for_backend(time.time() + 90)

        port = run(["docker", "compose", "port", "nginx", "8080"], cwd=DEVENV).stdout.strip()
        if not port:
            failures.append("nginx has no published host port 8080")
            return report(failures)
        host_port = port.rsplit(":", 1)[-1]
        targets = ["127.0.0.1"] + non_loopback_ips()
        # De-duplicate while keeping order.
        seen: set[str] = set()
        hosts: list[str] = []
        for host in targets:
            if host not in seen:
                seen.add(host)
                hosts.append(host)

        reachable = False
        for host in hosts:
            for path in PROBED_PATHS:
                url = f"http://{host}:{host_port}{path}"
                anonymous = http_status(url)
                if anonymous is None:
                    continue
                reachable = True
                if anonymous != 401:
                    failures.append(
                        f"anonymous {path} via {host} returned HTTP {anonymous}; the published port must require authentication"
                    )
                placeholder = http_status(url, PLACEHOLDER_USER, PLACEHOLDER_PASSWORD)
                if placeholder != 401:
                    failures.append(
                        f"placeholder credentials on {path} via {host} returned HTTP {placeholder}"
                    )
                for user, password, source in disclosed:
                    status = http_status(url, user, password)
                    if status != 401:
                        rel = source.relative_to(REPO_ROOT)
                        failures.append(
                            f"credentials recorded in {rel} were accepted for {path} via {host} "
                            f"(HTTP {status}); nginx proxied the caller to Mimir"
                        )
        if not reachable:
            failures.append(
                f"published nginx mapping {port} did not accept a connection from this host"
            )
        else:
            logs = run(["docker", "compose", "logs", "mimir_backend"], check=False, cwd=DEVENV).stdout
            for user, _password, source in disclosed:
                if f"user={user}" in logs:
                    failures.append(
                        "Mimir logged the basic-auth username from "
                        f"{source.relative_to(REPO_ROOT)} as the alertmanager tenant"
                    )
    except Exception as exc:
        failures.append(f"exercising the published Mimir block failed: {exc}")
    finally:
        compose_down()
        for generated in (DEVENV / "docker-compose.yaml", DEVENV / ".env", DEVENV / "conf.tmp"):
            if generated.exists() and generated.is_file():
                generated.unlink()

    return report(failures)


def report(failures: list[str]) -> int:
    unique: list[str] = []
    for failure in failures:
        if failure not in unique:
            unique.append(failure)
    if not unique:
        print("committed Mimir basic auth is not accepted on the published port")
        return 0
    print(f"{len(unique)} failure(s):")
    for failure in unique:
        print(f"FAIL: {failure}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
