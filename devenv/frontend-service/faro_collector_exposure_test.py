#!/usr/bin/env python3
"""The frontend-service Faro collector must not persist telemetry from an unauthenticated client.

The stack publishes Alloy's faro.receiver and points the frontend at it. These tests
start that collector with the repo's Alloy and Tempo configs and the Alloy image,
Loki image, and port publish from docker-compose.yaml and the Tiltfile. They then
POST a Faro payload with no credential.

A connection that cannot be opened is closed. A response that is not a 2xx is a
rejection only when the log line and the trace are also absent: the receiver exports
before it writes the status, so a refusal that still stores the payload fails.

CORS response headers are not the pass condition. The CORS middleware still calls
the collector for the POST that follows, including a text/plain simple request, so
a header-only change leaves the write in place.

Run (Docker must be able to start the pinned Loki, Tempo, and Alloy images):

    python3 devenv/frontend-service/faro_collector_exposure_test.py

The OTLP receiver in otel-receiver.alloy listens on every container interface
without a credential and forwards traces into the same Tempo exporter. The Tiltfile
does not publish that port, so this file does not send OTLP. A host that can join
the compose network is outside this test.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
COMPOSE = (ROOT / "docker-compose.yaml").read_text()
TILT = (ROOT / "Tiltfile").read_text()
ALLOY_DIR = ROOT / "configs" / "alloy"
TEMPO_CONFIG = ROOT / "configs" / "tempo.yaml"
EVIL_ORIGIN = "https://evil.example"
UNTRUSTED_CONTENT_TYPES = ("application/json", "text/plain")


def service_image(service: str) -> str:
    match = re.search(
        rf"(?m)^  {re.escape(service)}:\n(?:    .+\n)*?    image: (\S+)\s*$",
        COMPOSE,
    )
    if not match:
        raise AssertionError(f"docker-compose.yaml has no image for {service}")
    return match.group(1)


def faro_publish_spec(host_port: int) -> str | None:
    """Return the docker publish string for the Faro port, or None when Tilt does not publish it."""
    match = re.search(r"'alloy'\s*:\s*\{.*?['\"]ports['\"]\s*:\s*\[(.*?)\]", TILT, re.S)
    if not match:
        raise AssertionError("Tiltfile has no alloy ports block")
    specs = re.findall(r"""['"]([^'"]+)['"]\s*%\s*(port_\w+)""", match.group(1))
    rendered = [fmt.replace("%d", str(host_port)) for fmt, var in specs if var == "port_faro"]
    if not rendered:
        return None
    if len(rendered) != 1:
        raise AssertionError(f"expected one Faro publish spec, found {rendered}")
    return rendered[0]


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def host_ip() -> str:
    """IPv4 of the default route. UDP connect only selects a local address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 9))
        return sock.getsockname()[0]
    finally:
        sock.close()


def docker(*args: str, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        check=check,
        text=True,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class Stack:
    def __init__(self) -> None:
        self.suffix = f"{os.getpid()}"
        self.network = f"faroexp-{self.suffix}"
        self.loki = f"faroexp-loki-{self.suffix}"
        self.tempo = f"faroexp-tempo-{self.suffix}"
        self.alloy = f"faroexp-alloy-{self.suffix}"
        self.tempo_volume = f"faroexp-tempo-{self.suffix}"
        self.alloy_volume = f"faroexp-alloy-{self.suffix}"
        self.loki_port = free_port()
        self.tempo_port = free_port()
        self.faro_port = free_port()
        self.publish = faro_publish_spec(self.faro_port)
        self.staging = Path(tempfile.mkdtemp(prefix="faroexp-"))

    def start(self) -> None:
        for required in (
            "run",
            "--server.http.listen-addr=0.0.0.0:12345",
            "--storage.path=/var/lib/alloy/data",
            "/alloy-config",
            "-config.file=/etc/loki/local-config.yaml",
            "-config.file=/etc/tempo/tempo.yaml",
        ):
            if required not in COMPOSE:
                raise AssertionError(f"docker-compose.yaml no longer contains {required!r}")

        docker("network", "create", self.network)
        docker("volume", "create", self.tempo_volume)
        docker("volume", "create", self.alloy_volume)

        docker(
            "create",
            "--name",
            self.loki,
            "--network",
            self.network,
            "--network-alias",
            "loki",
            "-p",
            f"127.0.0.1:{self.loki_port}:3100",
            service_image("loki"),
            "-config.file=/etc/loki/local-config.yaml",
        )
        docker("start", self.loki)

        docker(
            "run",
            "--rm",
            "-v",
            f"{self.tempo_volume}:/var/tempo",
            "--user",
            "root",
            "--entrypoint",
            "chown",
            service_image("tempo-init"),
            "10001:10001",
            "/var/tempo",
        )
        docker(
            "create",
            "--name",
            self.tempo,
            "--network",
            self.network,
            "--network-alias",
            "tempo",
            "-p",
            f"127.0.0.1:{self.tempo_port}:3200",
            "-v",
            f"{self.tempo_volume}:/var/lib/tempo",
            service_image("tempo"),
            "-config.file=/etc/tempo/tempo.yaml",
        )
        tempo_stage = self.staging / "tempo"
        tempo_stage.mkdir()
        shutil.copy(TEMPO_CONFIG, tempo_stage / "tempo.yaml")
        docker("cp", str(tempo_stage), f"{self.tempo}:/etc/tempo")
        docker("start", self.tempo)

        alloy_create = [
            "create",
            "--name",
            self.alloy,
            "--network",
            self.network,
            "-v",
            f"{self.alloy_volume}:/var/lib/alloy/data",
        ]
        if self.publish is not None:
            alloy_create.extend(["-p", self.publish])
        alloy_create.extend(
            [
                service_image("alloy"),
                "run",
                "--server.http.listen-addr=0.0.0.0:12345",
                "--storage.path=/var/lib/alloy/data",
                "/alloy-config",
            ]
        )
        docker(*alloy_create)
        alloy_stage = self.staging / "alloy-config"
        shutil.copytree(ALLOY_DIR, alloy_stage)
        docker("cp", str(alloy_stage) + "/.", f"{self.alloy}:/alloy-config")
        docker("start", self.alloy)

        self._wait_http(f"http://127.0.0.1:{self.loki_port}/ready", self.loki)
        self._wait_http(f"http://127.0.0.1:{self.tempo_port}/ready", self.tempo)
        self._wait_alloy()

    def _wait_http(self, url: str, container: str) -> None:
        deadline = time.time() + 60
        last = "not started"
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(url, timeout=2) as resp:
                    if 200 <= resp.status < 300:
                        return
                    last = f"status {resp.status}"
            except Exception as exc:  # noqa: BLE001 - readiness loop
                last = str(exc)
            if not self._running(container):
                raise AssertionError(f"{container} exited before ready: {last}\n{self.logs(container)[-2000:]}")
            time.sleep(0.5)
        raise AssertionError(f"{container} was not ready: {last}\n{self.logs(container)[-2000:]}")

    def _wait_alloy(self) -> None:
        deadline = time.time() + 60
        while time.time() < deadline:
            if not self._running(self.alloy):
                raise AssertionError(f"alloy exited\n{self.logs(self.alloy)[-4000:]}")
            logs = self.logs(self.alloy)
            if "faro.receiver.frontend" in logs and "starting server" in logs:
                if self.publish is None:
                    return
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{self.faro_port}/-/ready", timeout=2) as resp:
                        if resp.status == 200:
                            return
                except Exception:
                    pass
            time.sleep(0.5)
        raise AssertionError(f"alloy faro receiver did not start\n{self.logs(self.alloy)[-4000:]}")

    def _running(self, name: str) -> bool:
        proc = docker("inspect", "-f", "{{.State.Running}}", name, check=False)
        return proc.returncode == 0 and proc.stdout.strip() == "true"

    def logs(self, name: str) -> str:
        proc = docker("logs", name, check=False)
        return proc.stdout + proc.stderr

    def stop(self) -> None:
        docker("rm", "-f", self.loki, self.tempo, self.alloy, check=False)
        docker("network", "rm", self.network, check=False)
        docker("volume", "rm", "-f", self.tempo_volume, self.alloy_volume, check=False)
        shutil.rmtree(self.staging, ignore_errors=True)


def payload(marker: str, trace_id: str) -> dict:
    stamp = "2026-12-02T23:40:00.000Z"
    return {
        "logs": [{"message": marker, "level": "error", "timestamp": stamp}],
        "exceptions": [
            {
                "type": "Error",
                "value": marker,
                "timestamp": stamp,
                "stacktrace": {"frames": [{"filename": "x.js", "function": "f", "lineno": 1, "colno": 1}]},
            }
        ],
        "measurements": [{"type": marker, "values": {"value": 1}, "timestamp": stamp}],
        "events": [{"name": marker, "timestamp": stamp}],
        "traces": {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [{"key": "service.name", "value": {"stringValue": "untrusted"}}]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "untrusted"},
                            "spans": [
                                {
                                    "traceId": trace_id,
                                    "spanId": "0011223344556677",
                                    "name": marker,
                                    "startTimeUnixNano": "1764720000000000000",
                                    "endTimeUnixNano": "1764720001000000000",
                                }
                            ],
                        }
                    ],
                }
            ]
        },
    }


def http_request(url: str, body: bytes, content_type: str) -> tuple[int | None, dict[str, str], bytes]:
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Origin": EVIL_ORIGIN, "Content-Type": content_type},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
        return None, {}, b""


def container_post(image: str, url: str, body: str, content_type: str) -> tuple[int | None, str]:
    proc = docker(
        "run",
        "--rm",
        "--network",
        "bridge",
        image,
        "wget",
        "-S",
        "-O-",
        "-T",
        "5",
        f"--header=Origin: {EVIL_ORIGIN}",
        f"--header=Content-Type: {content_type}",
        f"--post-data={body}",
        url,
        check=False,
    )
    output = proc.stdout + "\n" + proc.stderr
    status = None
    for line in output.splitlines():
        match = re.search(r"HTTP/\d(?:\.\d)?\s+(\d+)", line)
        if match:
            status = int(match.group(1))
    return status, output


def loki_has(port: int, marker: str, timeout: float = 20) -> bool:
    end = time.time() + timeout
    start = int((time.time() - 3600) * 1e9)
    query = urllib.parse.urlencode(
        {
            "query": '{job="faro"}',
            "start": str(start),
            "end": str(int((time.time() + 60) * 1e9)),
            "limit": "100",
        }
    )
    url = f"http://127.0.0.1:{port}/loki/api/v1/query_range?{query}"
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                data = json.loads(resp.read().decode())
        except Exception:
            time.sleep(0.5)
            continue
        for stream in data.get("data", {}).get("result", []):
            for _, line in stream.get("values", []):
                if marker in line:
                    return True
        time.sleep(0.5)
    return False


def tempo_has(port: int, trace_id: str, marker: str, timeout: float = 20) -> bool:
    url = f"http://127.0.0.1:{port}/api/traces/{trace_id}"
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                body = resp.read().decode()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                time.sleep(0.5)
                continue
            time.sleep(0.5)
            continue
        except Exception:
            time.sleep(0.5)
            continue
        if marker in body:
            return True
        time.sleep(0.5)
    return False


class FaroCollectorExposureTest(unittest.TestCase):
    stack: Stack

    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("docker") is None:
            raise AssertionError("docker is required to reach the Faro collector")
        info = docker("info", check=False)
        if info.returncode != 0:
            raise AssertionError(f"docker is not reachable: {info.stderr.strip()}")
        cls.stack = Stack()
        try:
            cls.stack.start()
        except Exception:
            cls.stack.stop()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "stack", None) is not None:
            cls.stack.stop()

    def test_unauthenticated_faro_payload_is_not_stored(self) -> None:
        stack = self.stack
        image = service_image("tempo-init")
        attacks = []

        if stack.publish is None:
            attacks.append(("unpublished", None, "", "off-host-marker", "00112233445566778899aabbccddeeff"))
        else:
            destination = f"http://{host_ip()}:{stack.faro_port}/collect"
            for content_type in UNTRUSTED_CONTENT_TYPES:
                marker = f"off-host-{content_type}-{stack.suffix}"
                trace_id = format(abs(hash((content_type, "off", stack.suffix))) % (16**32), "032x")
                body = json.dumps(payload(marker, trace_id))
                status, output = container_post(image, destination, body, content_type)
                attacks.append((f"off-host {content_type} {destination}", status, output, marker, trace_id))

            for content_type in UNTRUSTED_CONTENT_TYPES:
                marker = f"loopback-{content_type}-{stack.suffix}"
                trace_id = format(abs(hash((content_type, "loop", stack.suffix))) % (16**32), "032x")
                body = json.dumps(payload(marker, trace_id)).encode()
                status, _, raw = http_request(
                    f"http://127.0.0.1:{stack.faro_port}/collect",
                    body,
                    content_type,
                )
                attacks.append((f"loopback {content_type}", status, raw.decode(errors="replace"), marker, trace_id))

        failures = []
        for label, status, output, marker, trace_id in attacks:
            # A refused connection never reached the receiver. An HTTP status did, so give
            # the synchronous export a moment to show up before deciding it was not stored.
            observe = 15 if status is not None else 0
            stored_log = loki_has(stack.loki_port, marker, observe) if observe else False
            stored_trace = tempo_has(stack.tempo_port, trace_id, marker, observe) if observe else False
            accepted = status is not None and 200 <= status < 300
            if accepted or stored_log or stored_trace:
                failures.append(
                    f"{label}: status={status} loki={stored_log} tempo={stored_trace} "
                    f"publish={stack.publish!r}\n{output[:500]}"
                )
        if failures:
            self.fail(
                "unauthenticated Faro collect wrote or accepted telemetry:\n" + "\n".join(failures)
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
