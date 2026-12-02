#!/usr/bin/env python3
"""Fail while the frontend-service stack exposes collected logs on Alloy's published port.

The documented `make frontend-service` path loads devenv/frontend-service/configs/alloy,
starts Alloy with the command in docker-compose.yaml, and publishes the ports from
the Tiltfile. This test runs that Alloy service and a container whose stdout is
collected by loki.source.docker. A second container, with no credentials, connects
to the published host port on a non-loopback address and opens every live-debugging
stream the UI lists.

The test exits 0 only when that client cannot read collected log lines. It exits 1
while the current configuration still serves them. Prometheus remote-write, scrape,
and the OpenTelemetry receivers in this config are included when they advertise
live debugging; their streams carry metrics and traces through the same server.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
COMPOSE = ROOT / "docker-compose.yaml"
TILT = ROOT / "Tiltfile"
NAME = "grafana-fs-log-access"
DOCKER_MARKER = "DOCKER_LOG_MARKER"
FARO_MARKER = "FARO_LOG_MARKER"
RELOAD_MARKER = 'msg="reload requested via /-/reload endpoint"'
# Components that implement live debugging and can emit collected telemetry
# even when the component list cannot be read from the attacker.
KNOWN_DEBUG_COMPONENTS = [
    "loki.relabel.publish_logs",
    "loki.relabel.faro_logs",
    "loki.relabel.alloy",
    "prometheus.remote_write.tilt_prom",
    "prometheus.relabel.publish_metrics",
    "prometheus.scrape.grafana_dev",
    "prometheus.scrape.alloy",
    "discovery.docker.tilt",
    "discovery.relabel.tilt",
    "otelcol.processor.transform.publish_traces",
    "otelcol.receiver.otlp.grafana_dev",
]


class Fail(Exception):
    pass


class Closed(Exception):
    """The off-loopback client was refused before any log body was returned."""


def docker_bin():
    docker = shutil.which("docker")
    if not docker:
        raise Fail("docker is not installed")
    if subprocess.run([docker, "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        return [docker]
    if subprocess.run(["sudo", docker, "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
        return ["sudo", docker]
    raise Fail("docker is installed but the daemon is not reachable")


def run(cmd, check=True, timeout=180):
    completed = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    if check and completed.returncode != 0:
        raise Fail(f"command failed ({completed.returncode}): {' '.join(cmd)}\n{completed.stdout}")
    return completed


def parse_alloy_service(text):
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line == "  alloy:")
    block = []
    for line in lines[start + 1 :]:
        if re.match(r"^  \S", line):
            break
        block.append(line)
    image = None
    command = []
    volumes = []
    section = None
    for raw in block:
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        if stripped.startswith("    ") and not stripped.startswith("      ") and stripped.strip().endswith(":"):
            section = stripped.strip()[:-1]
            continue
        item = stripped.strip()
        if section == "command" and item.startswith("- "):
            command.append(item[2:].strip().strip("\"'"))
        elif section == "volumes" and item.startswith("- "):
            volumes.append(item[2:].strip().strip("\"'"))
        elif section is None and item.startswith("image:"):
            image = item.split(":", 1)[1].strip()
    if not image or not command:
        raise Fail(f"could not parse the alloy service from {COMPOSE}")
    return image, command, volumes


def parse_published_ports(text):
    base_match = re.search(r"base_port\s*=\s*int\(os\.environ\.get\('PORT',\s*'(\d+)'\)\)", text)
    if not base_match:
        raise Fail("Tiltfile no longer sets base_port from PORT")
    base = int(os.environ["PORT"]) if os.environ.get("PORT") else int(base_match.group(1))
    names = {"base_port": base}
    for name, expr in re.findall(r"^(port_\w+)\s*=\s*([^#\n]+)", text, re.M):
        expr = expr.strip()
        if expr == "base_port":
            names[name] = base
        else:
            added = re.fullmatch(r"base_port\s*\+\s*(\d+)", expr)
            if not added:
                raise Fail(f"cannot interpret Tiltfile assignment {name} = {expr}")
            names[name] = base + int(added.group(1))
    block = re.search(r"'alloy'\s*:\s*\{.*?'ports'\s*:\s*\[(.*?)\]", text, re.S)
    if not block:
        return []
    specs = []
    for line in block.group(1).splitlines():
        line = line.strip().rstrip(",")
        formatted = re.fullmatch(r"'([^']*)'\s*%\s*(port_\w+)", line)
        if formatted:
            specs.append(formatted.group(1) % names[formatted.group(2)])
            continue
        literal = re.fullmatch(r"'([^']*)'", line)
        if literal:
            specs.append(literal.group(1))
    return specs


def host_port_for(spec, container_port):
    """Return (bind_ip, host_port) for a compose-style port spec, or None."""
    parts = spec.split(":")
    if len(parts) == 2:
        host, container = parts
        bind = "0.0.0.0"
    elif len(parts) == 3:
        bind, host, container = parts
    else:
        raise Fail(f"unrecognized alloy port spec {spec!r}")
    container = container.split("/")[0]
    if container != str(container_port):
        return None
    return bind, int(host)


def bash_http(docker, container, host, port, path, seconds):
    script = f"""
exec 3<>/dev/tcp/{host}/{port} || exit 7
printf 'GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n' >&3
timeout {seconds} cat <&3 || true
"""
    completed = run(docker + ["exec", container, "bash", "-c", script], check=False, timeout=seconds + 30)
    if completed.returncode == 7:
        raise Closed("connection refused")
    if completed.returncode not in (0, 124):
        raise Fail(f"HTTP probe failed: {completed.stdout}")
    return completed.stdout


def status_of(response):
    line = response.splitlines()[0] if response else ""
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d+)", line)
    return int(match.group(1)) if match else None


def http_body(response):
    """Return the entity body, joining chunked encoding when Alloy uses it."""
    normalized = response.replace("\r\n", "\n")
    head, sep, body = normalized.partition("\n\n")
    if not sep:
        return response
    if "transfer-encoding: chunked" not in head.lower():
        return body
    data = body
    parts = []
    while data:
        size_line, sep, data = data.partition("\n")
        if not sep:
            break
        size_token = size_line.split(";", 1)[0].strip()
        if not size_token:
            break
        try:
            size = int(size_token, 16)
        except ValueError:
            parts.append(data)
            break
        if size == 0:
            break
        parts.append(data[:size])
        data = data[size:]
        if data.startswith("\n"):
            data = data[1:]
    return "".join(parts)


def wait_ready(docker, container):
    deadline = time.time() + 60
    last = ""
    while time.time() < deadline:
        completed = run(
            docker
            + [
                "exec",
                container,
                "bash",
                "-c",
                "exec 3<>/dev/tcp/127.0.0.1/12345 || exit 7; "
                "printf 'GET /-/ready HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3; "
                "timeout 3 cat <&3 || true",
            ],
            check=False,
            timeout=15,
        )
        last = completed.stdout
        if "Alloy is ready" in completed.stdout or "HTTP/1.1 200" in completed.stdout:
            return
        time.sleep(1)
    raise Fail(f"Alloy did not become ready inside the container:\n{last}")


def wait_for_marker_target(docker, container):
    deadline = time.time() + 45
    while time.time() < deadline:
        try:
            body = bash_http(docker, container, "127.0.0.1", 12345, "/api/v0/web/components/loki.source.docker.default", 5)
        except Closed:
            time.sleep(1)
            continue
        if DOCKER_MARKER and NAME + "-marker" in body:
            return True
        time.sleep(1)
    return False


def main():
    os.environ.setdefault("PORT", "28100")
    docker = docker_bin()
    image, command, volumes = parse_alloy_service(COMPOSE.read_text())
    port_specs = parse_published_ports(TILT.read_text())
    ui_binding = None
    for spec in port_specs:
        parsed = host_port_for(spec, 12345)
        if parsed:
            ui_binding = parsed
    print(f"image: {image}")
    print(f"command: {command}")
    print(f"published ports: {port_specs}")

    names = [f"{NAME}-alloy", f"{NAME}-marker", f"{NAME}-attacker"]
    for name in names:
        run(docker + ["rm", "-f", name], check=False)

    run(docker + ["pull", image], timeout=300)
    try:
        marker = docker + [
            "run",
            "-d",
            "--name",
            f"{NAME}-marker",
            "--label",
            "alloy.logs=true",
            "--entrypoint",
            "bash",
            image,
            "-c",
            f"while true; do echo {DOCKER_MARKER}; sleep 1; done",
        ]
        run(marker)

        alloy = [docker[0], *docker[1:], "run", "-d", "--name", f"{NAME}-alloy"]
        for volume in volumes:
            source, _, target = volume.partition(":")
            if source.startswith("."):
                source = str((ROOT / source).resolve())
            elif source == "alloy-data":
                source = f"{NAME}-data"
            rest = target
            alloy.extend(["-v", f"{source}:{rest}"])
        for spec in port_specs:
            alloy.extend(["-p", spec])
        alloy.append(image)
        alloy.extend(command)
        run(alloy)
        wait_ready(docker, f"{NAME}-alloy")
        found = wait_for_marker_target(docker, f"{NAME}-alloy")
        if not found:
            print("docker log target was not visible from inside Alloy before the attacker connected")

        if ui_binding is None:
            print("Tiltfile does not publish Alloy's HTTP port; off-loopback client has no published entry point")
            return

        gateway = run(
            docker + ["network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"]
        ).stdout.strip()
        if gateway in ("", "127.0.0.1"):
            raise Fail(f"bridge gateway is not a non-loopback address: {gateway!r}")
        run(
            docker
            + [
                "run",
                "-d",
                "--name",
                f"{NAME}-attacker",
                "--network",
                "bridge",
                "--entrypoint",
                "bash",
                image,
                "-c",
                "sleep infinity",
            ]
        )

        bind_ip, host_port = ui_binding
        # Ask the running daemon where the port actually landed. A spec of
        # HOST:CONTAINER is published on every interface; an explicit loopback
        # bind is not reachable through the bridge gateway.
        published = run(docker + ["port", f"{NAME}-alloy", "12345"], check=False).stdout
        print(f"docker port 12345:\n{published.strip()}")
        if bind_ip not in ("0.0.0.0", "::", "") and "0.0.0.0" not in published and "[::]" not in published:
            try:
                bash_http(docker, f"{NAME}-attacker", gateway, host_port, "/-/ready", 3)
            except Closed:
                print(f"published port is bound to {bind_ip}, and {gateway}:{host_port} refused the connection")
                return
            raise Fail(f"loopback publish {bind_ip}:{host_port} still accepted a connection from {gateway}")

        try:
            listing = bash_http(
                docker, f"{NAME}-attacker", gateway, host_port, "/api/v0/web/components", 8
            )
        except Closed as exc:
            print(f"off-loopback client could not open the published port: {exc}")
            return
        code = status_of(listing)
        if code in (401, 403):
            print(f"off-loopback client was rejected with HTTP {code}")
            return
        if code != 200:
            raise Fail(f"component list returned unexpected status {code}: {listing[:400]}")
        try:
            components = json.loads(http_body(listing))
        except json.JSONDecodeError as exc:
            raise Fail(f"component list was not JSON ({exc}): {listing[:500]!r}") from exc
        debug_ids = [item["localID"] for item in components if item.get("liveDebuggingEnabled")]
        if not debug_ids:
            debug_ids = list(KNOWN_DEBUG_COMPONENTS)

        alloy_ip = run(
            docker + ["inspect", "-f", "{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"{NAME}-alloy"]
        ).stdout.strip()
        faro_body = json.dumps(
            {
                "traces": {"resourceSpans": []},
                "logs": [
                    {
                        "message": FARO_MARKER,
                        "level": "info",
                        "timestamp": "2021-09-30T10:46:17.680Z",
                    }
                ],
                "exceptions": [],
                "measurements": [],
                "meta": {},
            }
        ).encode()

        leaks = []
        for component_id in debug_ids:
            path = f"/api/v0/web/debug/{component_id}?sampleProb=1"
            holder = {}

            def read(path=path):
                try:
                    holder["body"] = bash_http(docker, f"{NAME}-attacker", gateway, host_port, path, 6)
                except Closed as exc:
                    holder["closed"] = exc

            thread = threading.Thread(target=read)
            thread.start()
            time.sleep(0.4)
            if component_id == "loki.relabel.faro_logs":
                request = urllib.request.Request(
                    f"http://{alloy_ip}:12347/collect",
                    data=faro_body,
                    headers={"Content-Type": "application/json"},
                )
                try:
                    urllib.request.urlopen(request, timeout=5).close()
                except (urllib.error.URLError, TimeoutError, socket.timeout) as exc:
                    print(f"faro collect from the stack network failed: {exc}")
            if component_id == "loki.relabel.alloy":
                run(
                    docker
                    + [
                        "exec",
                        f"{NAME}-alloy",
                        "bash",
                        "-c",
                        "exec 3<>/dev/tcp/127.0.0.1/12345 && "
                        "printf 'GET /-/reload HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && "
                        "timeout 5 cat <&3 || true",
                    ],
                    check=False,
                    timeout=15,
                )
            thread.join()
            if "closed" in holder:
                continue
            body = holder.get("body", "")
            status = status_of(body)
            decoded = http_body(body)
            leaked_markers = [
                marker for marker in (DOCKER_MARKER, FARO_MARKER, RELOAD_MARKER) if marker in body or marker in decoded
            ]
            if leaked_markers or status == 200:
                leaks.append(
                    f"{component_id} status={status} markers={leaked_markers} body={decoded[:240]!r}"
                )

        if leaks:
            raise Fail("off-loopback client read live-debugging output without credentials:\n" + "\n".join(leaks))
        print("off-loopback client received no live-debugging log stream")
    finally:
        for name in names:
            run(docker + ["rm", "-f", name], check=False)
        run(docker + ["volume", "rm", "-f", f"{NAME}-data"], check=False)


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    try:
        main()
    except Fail as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
    except Closed as exc:
        print(f"closed: {exc}")
