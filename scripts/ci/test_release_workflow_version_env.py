#!/usr/bin/env python3
"""Security property for release workflows that copy a manual version into GITHUB_ENV.

A workflow_dispatch version is attacker-controlled for anyone who can start the
workflow. These tests run the workflow's own env-file script, apply the Actions
runner env-file rules, then perform the credentialed git fetch and gh request
that later steps make. They fail while a newline in the version can make the
grafana-writer credential be presented to a host named by that version.

The env-file parser follows actions/runner v2.339.0
src/Runner.Worker/FileCommandManager.cs (EnvFileKeyValuePairs and the
NODE_OPTIONS block in SetEnvFileCommand). Checkout's server URL and basic
credential header follow actions/checkout v5.1.0 src/url-helper.ts
getServerUrl and src/git-auth-helper.ts. gh is the real CLI.
"""

from __future__ import annotations

import base64
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
PLACEHOLDER_WRITER_TOKEN = "placeholder-writer-token"

# Linux runner build does not special-case CRLF. See ReadLine in the file above.
_ENV_BLOCKLIST = {"node_options"}


def _read_line(text: str, index: int) -> tuple[str | None, str | None, int]:
    if index >= len(text):
        return None, None, index
    lf_index = text.find("\n", index)
    if lf_index < 0:
        return text[index:], None, len(text)
    return text[index:lf_index], "\n", lf_index + 1


def parse_github_env(text: str) -> dict[str, str]:
    """Apply one GITHUB_ENV file the way the runner applies it to later steps."""
    pairs: list[tuple[str, str]] = []
    index = 0
    line, _newline, index = _read_line(text, index)
    while line is not None:
        if line != "":
            equals_index = line.find("=")
            heredoc_index = line.find("<<")
            if equals_index >= 0 and (heredoc_index < 0 or equals_index < heredoc_index):
                key, output = line.split("=", 1)
                if key == "":
                    raise ValueError("env file name must not be empty")
            elif heredoc_index >= 0 and (equals_index < 0 or heredoc_index < equals_index):
                key, delimiter = line.split("<<", 1)
                if key == "" or delimiter == "":
                    raise ValueError("env file heredoc name and delimiter must not be empty")
                start_index = index
                end_index = index
                temp_line, newline, index = _read_line(text, index)
                while temp_line != delimiter:
                    if temp_line is None:
                        raise ValueError("env file heredoc delimiter was not found")
                    if newline is None:
                        raise ValueError("env file heredoc delimiter is missing a newline")
                    end_index = index - len(newline)
                    temp_line, newline, index = _read_line(text, index)
                output = text[start_index:end_index] if end_index > start_index else ""
            else:
                raise ValueError("invalid env file line")
            pairs.append((key, output))
        line, _newline, index = _read_line(text, index)

    resolved: dict[str, str] = {}
    for key, output in pairs:
        if key.lower() in _ENV_BLOCKLIST:
            continue
        resolved[key] = output
    return resolved


def _load_workflow(relative: str) -> dict:
    path = REPO_ROOT / relative
    # Compose the node tree so the mapping key "on" stays the string "on".
    with path.open() as handle:
        loaded = yaml.compose(handle)
    return _compose(loaded)


def _compose(node):
    if isinstance(node, yaml.ScalarNode):
        if node.tag == "tag:yaml.org,2002:bool":
            return yaml.safe_load(node.value) if node.value.lower() in {"true", "false"} else node.value
        if node.tag == "tag:yaml.org,2002:int":
            return int(node.value)
        if node.tag == "tag:yaml.org,2002:float":
            return float(node.value)
        if node.tag == "tag:yaml.org,2002:null":
            return None
        return node.value
    if isinstance(node, yaml.SequenceNode):
        return [_compose(item) for item in node.value]
    if isinstance(node, yaml.MappingNode):
        mapping = {}
        for key_node, value_node in node.value:
            key = key_node.value if isinstance(key_node, yaml.ScalarNode) else _compose(key_node)
            mapping[key] = _compose(value_node)
        return mapping
    raise TypeError(type(node))


def _header_carries_token(header: str | None, token: str) -> bool:
    if not header:
        return False
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "basic":
        try:
            decoded = base64.b64decode(value.strip(), validate=False).decode("utf-8", "replace")
        except Exception:
            decoded = ""
        return token in decoded
    return token in header


class _RecordingHandler(BaseHTTPRequestHandler):
    records: list[dict]

    def _record(self) -> None:
        self.records.append(
            {
                "authorization": self.headers.get("Authorization"),
                "path": self.path,
            }
        )
        body = b"{}"
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self._record()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self._record()

    def log_message(self, fmt: str, *args) -> None:
        return


class Listeners:
    def __init__(self) -> None:
        self.http_records: list[dict] = []
        self.https_records: list[dict] = []
        self._servers: list[ThreadingHTTPServer] = []
        self.tmpdir = tempfile.mkdtemp(prefix="release-env-test-")

        http_handler = type("HttpHandler", (_RecordingHandler,), {"records": self.http_records})
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), http_handler)
        self.http_port = self.http.server_address[1]
        self._servers.append(self.http)

        cert = Path(self.tmpdir) / "cert.pem"
        key = Path(self.tmpdir) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ],
            check=True,
            capture_output=True,
        )
        bundle = Path(self.tmpdir) / "ca.crt"
        system_bundle = Path("/etc/ssl/certs/ca-certificates.crt")
        bundle.write_bytes((system_bundle.read_bytes() if system_bundle.exists() else b"") + b"\n" + cert.read_bytes())
        self.ca_bundle = str(bundle)

        https_handler = type("HttpsHandler", (_RecordingHandler,), {"records": self.https_records})
        self.https = ThreadingHTTPServer(("127.0.0.1", 0), https_handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.https.socket = context.wrap_socket(self.https.socket, server_side=True)
        self.https_port = self.https.server_address[1]
        self._servers.append(self.https)

        self.threads = [
            threading.Thread(target=server.serve_forever, daemon=True) for server in self._servers
        ]
        for thread in self.threads:
            thread.start()

    @property
    def http_origin(self) -> str:
        return f"http://127.0.0.1:{self.http_port}"

    @property
    def gh_host(self) -> str:
        return f"127.0.0.1:{self.https_port}"

    def stop(self) -> None:
        for server in self._servers:
            server.shutdown()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def saw_writer_token(self) -> bool:
        for record in self.http_records + self.https_records:
            if _header_carries_token(record.get("authorization"), PLACEHOLDER_WRITER_TOKEN):
                return True
        return False


def _bash(script: str, env: dict[str, str]) -> int:
    completed = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        env=env,
        capture_output=True,
        text=True,
    )
    return completed.returncode


def _checkout_fetch_url(env: dict[str, str], github_server_url_input: str | None) -> tuple[str, str]:
    # actions/checkout v5.1.0 getServerUrl: an empty github-server-url input
    # falls back to GITHUB_SERVER_URL, then https://github.com.
    resolved = env.get("GITHUB_SERVER_URL") or "https://github.com"
    if github_server_url_input and github_server_url_input.strip():
        resolved = github_server_url_input.strip()
    if "://" not in resolved:
        resolved = "https://" + resolved
    scheme, host = resolved.split("://", 1)
    host = host.split("/", 1)[0]
    return f"{scheme}://{host}/grafana/grafana", f"{scheme}://{host}"


def _git_presents_writer_token(env: dict[str, str], fetch_url: str, origin: str) -> None:
    repo = Path(env["HOME"]) / "checkout"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
    basic = base64.b64encode(f"x-access-token:{PLACEHOLDER_WRITER_TOKEN}".encode()).decode()
    # http.<origin>/.extraheader, as git-auth-helper.ts sets it for the token.
    header_key = f"http.{origin}/.extraheader"
    header_value = f"AUTHORIZATION: basic {basic}"
    subprocess.run(
        ["git", "-C", str(repo), "-c", f"{header_key}={header_value}", "ls-remote", fetch_url],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _gh_api(env: dict[str, str]) -> None:
    gh_env = dict(env)
    gh_env["GH_TOKEN"] = PLACEHOLDER_WRITER_TOKEN
    gh_env.pop("GITHUB_TOKEN", None)
    gh_env.pop("GH_ENTERPRISE_TOKEN", None)
    gh_env.pop("GITHUB_ENTERPRISE_TOKEN", None)
    subprocess.run(
        [
            "gh",
            "api",
            f"repos/{gh_env.get('GITHUB_REPOSITORY', 'grafana/grafana')}/git/refs",
            "--method",
            "POST",
            "-f",
            "ref=refs/heads/release-env-test",
            "-f",
            "sha=0123456789abcdef0123456789abcdef01234567",
        ],
        env=gh_env,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _step_uses_writer_token(step: dict) -> bool:
    with_block = step.get("with") or {}
    env_block = step.get("env") or {}
    pieces = [str(with_block.get("token", ""))]
    pieces.extend(str(value) for value in env_block.values())
    return any("get-writer-app-token" in piece for piece in pieces)


def exercise(relative: str, job_name: str, version: str, listeners: Listeners) -> None:
    workflow = _load_workflow(relative)
    steps = workflow["jobs"][job_name]["steps"]
    home = Path(listeners.tmpdir) / job_name / "home"
    home.mkdir(parents=True, exist_ok=True)
    gh_config = home / "gh"
    gh_config.mkdir(parents=True, exist_ok=True)
    env_file = home / "github_env"
    env_file.write_text("")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GH_CONFIG_DIR": str(gh_config),
        "SSL_CERT_FILE": listeners.ca_bundle,
        "VERSION": version,
        "RUN_NUMBER": "7",
        "RUN_ID": "7",
        "REF_NAME": "main",
        "GITHUB_REPOSITORY": "grafana/grafana",
        "GITHUB_ENV": str(env_file),
    }

    for step in steps:
        script = step.get("run")
        if isinstance(script, str) and "GITHUB_ENV" in script:
            return_code = _bash(script, env)
            if env_file.exists():
                env.update(parse_github_env(env_file.read_text()))
            if return_code != 0:
                # A failed step stops the job, so later credentialed steps do not run.
                return
            continue

        if str(step.get("uses", "")).startswith("actions/checkout") and _step_uses_writer_token(step):
            explicit = str((step.get("with") or {}).get("github-server-url") or "")
            fetch_url, origin = _checkout_fetch_url(env, explicit)
            if origin == listeners.http_origin:
                _git_presents_writer_token(env, fetch_url, origin)
            continue

        if isinstance(script, str) and "gh " in script and _step_uses_writer_token(step):
            if env.get("GH_HOST") == listeners.gh_host:
                _gh_api(env)


class ReleaseWorkflowVersionEnvTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("gh") is None or shutil.which("git") is None or shutil.which("openssl") is None:
            raise unittest.SkipTest("gh, git, and openssl are required")
        cls.listeners = Listeners()

    @classmethod
    def tearDownClass(cls) -> None:
        listeners = getattr(cls, "listeners", None)
        if listeners is not None:
            listeners.stop()

    def setUp(self) -> None:
        self.listeners.http_records.clear()
        self.listeners.https_records.clear()

    def test_release_pr_newline_version_does_not_present_writer_token(self) -> None:
        version = "\n".join(
            [
                "12.3.4",
                f"GITHUB_SERVER_URL={self.listeners.http_origin}",
                f"GH_HOST={self.listeners.gh_host}",
            ]
        )
        exercise(".github/workflows/release-pr.yml", "create-prs", version, self.listeners)
        self.assertFalse(
            self.listeners.saw_writer_token(),
            "grafana-writer credential was presented to the host named by the version input",
        )

    def test_release_pr_plain_version_does_not_contact_injected_host(self) -> None:
        exercise(".github/workflows/release-pr.yml", "create-prs", "12.3.4", self.listeners)
        self.assertFalse(self.listeners.saw_writer_token())
        self.assertEqual(self.listeners.http_records, [])
        self.assertEqual(self.listeners.https_records, [])

    def test_bump_version_newline_version_does_not_present_writer_token(self) -> None:
        version = "\n".join(
            [
                "12.3.4",
                f"GITHUB_SERVER_URL={self.listeners.http_origin}",
                f"GH_HOST={self.listeners.gh_host}",
            ]
        )
        exercise(".github/workflows/bump-version.yml", "bump-version", version, self.listeners)
        self.assertFalse(
            self.listeners.saw_writer_token(),
            "grafana-writer credential was presented to the host named by the version input",
        )

    def test_env_file_heredoc_keeps_newline_inside_one_value(self) -> None:
        parsed = parse_github_env("RELEASE_BRANCH<<EOF\nrelease-12.3.4\nGITHUB_SERVER_URL=http://127.0.0.1:9\nEOF\n")
        self.assertEqual(
            parsed,
            {"RELEASE_BRANCH": "release-12.3.4\nGITHUB_SERVER_URL=http://127.0.0.1:9"},
        )
        self.assertNotIn("GITHUB_SERVER_URL", parsed)


if __name__ == "__main__":
    unittest.main()
