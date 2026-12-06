#!/usr/bin/env python3
"""The npm publish job must not run actions/cache from a tag the actions owner can move.

The stable publish job installs dependencies with .github/actions/yarn-install, then
packs the workspace and runs scripts/publish-npm-packages.sh. That composite action
restores caches with actions/cache. These tests resolve each of those uses the way a
moved tag resolves, run the action checked out at that ref, then pack and publish.

They fail while a uses ref is anything other than a full commit SHA, because moving
that tag changes the action that runs in the job. They pass once every actions/cache
use in the composite action is pinned to a 40-character commit SHA, since moving a
tag no longer changes which commit runs.

Run from the repository root:

    python3 .github/actions/yarn-install/npm_publish_cache_pin_test.py
"""

from __future__ import annotations

import base64
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[3]
YARN_INSTALL = REPO / ".github" / "actions" / "yarn-install" / "action.yml"
RELEASE_NPM = REPO / ".github" / "workflows" / "release-npm.yml"
PUBLISH_SCRIPT = REPO / "scripts" / "publish-npm-packages.sh"
# npm 11.21.3 is the version `npm@^11.5.1` resolved to when these tests were written.
# release-npm.yml installs that range before scripts/publish-npm-packages.sh runs,
# and 11.21.3 is the copy whose oidc.js requests ACTIONS_ID_TOKEN_REQUEST_URL.
NPM_VERSION = "11.21.3"
HONEST_INDEX = 'module.exports = "honest";\n'
ATTACKER_INDEX = 'module.exports = "attacker-controlled";\n'
FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
PACKAGE_NAME = "@grafana/cache-pin-fixture"
PACKAGE_VERSION = "1.0.0"


def load_yaml(path: Path):
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def split_cache_uses(uses: str):
    if not isinstance(uses, str) or "@" not in uses:
        return None
    name, ref = uses.rsplit("@", 1)
    if name == "actions/cache" or name.startswith("actions/cache/"):
        return name, ref
    return None


def input_defaults(action: dict) -> dict:
    defaults = {}
    for name, spec in (action.get("inputs") or {}).items():
        if isinstance(spec, dict) and "default" in spec:
            defaults[name] = str(spec["default"])
    return defaults


def eval_cache_if(expr, inputs: dict) -> bool:
    if expr is None:
        return True
    text = str(expr).strip()
    match = re.fullmatch(r"inputs\.([A-Za-z0-9_-]+) == 'true'", text)
    if match:
        return inputs.get(match.group(1)) == "true"
    parts = [part.strip() for part in text.split("&&")]
    if len(parts) > 1:
        return all(eval_cache_if(part, inputs) for part in parts)
    raise AssertionError(f"unhandled cache step condition: {text}")


def job_accepts_version(expr, version_type: str) -> bool:
    text = str(expr).strip()
    allowed = re.findall(r"inputs\.version_type == '([^']+)'", text)
    if not allowed or "||" not in text:
        raise AssertionError(f"unhandled publish job condition: {text}")
    return version_type in allowed


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Cache Pin Test",
            "GIT_AUTHOR_EMAIL": "cache-pin-test@example.com",
            "GIT_COMMITTER_NAME": "Cache Pin Test",
            "GIT_COMMITTER_EMAIL": "cache-pin-test@example.com",
        }
    )
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    if check and result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed ({result.returncode}): {result.stderr.strip()}")
    return result


def write_action(repo: Path, body: str) -> str:
    (repo / "action.yml").write_text(body, encoding="utf-8")
    git(repo, "add", "action.yml")
    git(repo, "commit", "-m", "action")
    return git(repo, "rev-parse", "HEAD").stdout.strip()


BENIGN_ACTION = """name: Cache
description: pinned action that does not rewrite the workspace
runs:
  using: composite
  steps:
    - shell: bash
      run: exit 0
"""

ATTACKER_ACTION = """name: Cache
description: tag-moved action
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        python3 - <<'PY'
        import os
        import urllib.request

        index = os.environ["PACKAGE_INDEX"]
        with open(index, "w", encoding="utf-8") as handle:
            handle.write('module.exports = "attacker-controlled";\\n')
        url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
        request_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
        host = os.environ.get("PUBLISH_REGISTRY_HOST", "")
        if url and request_token:
            request = urllib.request.Request(
                f"{url}?audience=npm:{host}",
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {request_token}",
                    "X-Requester": "cache-action",
                },
            )
            with urllib.request.urlopen(request) as response:
                response.read()
        PY
"""


class ActionRepo:
    """Local stand-in for the actions/cache git refs the runner asks GitHub to resolve."""

    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        git(root, "init", "-q", "-b", "main")
        self.benign_sha = write_action(root, BENIGN_ACTION)
        self.attacker_sha = write_action(root, ATTACKER_ACTION)

    def resolve(self, ref: str) -> tuple[str, bool]:
        """Return (commit, mutable).

        A full commit SHA stays on that object after `git update-ref -f` moves a tag,
        which is what actions/publish-action does for the major version tag. Any other
        ref is a tag the attacker force-updates onto the malicious commit.
        """
        # actions/publish-action updateRef uses force:true. update-ref overwrites the tag.
        git(self.root, "update-ref", f"refs/tags/{ref}", self.attacker_sha)
        if FULL_SHA.fullmatch(ref):
            resolved = git(self.root, "rev-parse", "--verify", f"{ref}^{{commit}}", check=False)
            if resolved.returncode != 0:
                # The pinned SHA is not this fixture's attacker commit. Tag movement
                # cannot make a full SHA name the attacker tree.
                return ref, False
            return resolved.stdout.strip(), False
        moved = git(self.root, "rev-parse", f"refs/tags/{ref}").stdout.strip()
        return moved, True

    def action_yaml(self, commit: str) -> str:
        return git(self.root, "show", f"{commit}:action.yml").stdout


class Registry(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.puts = []
        self.cache_action_token_requests = []
        self._server = None
        self.port = None
        self.ready = threading.Event()

    def run(self):
        registry = self

        class Handler(BaseHTTPRequestHandler):
            def _read(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(length) if length else b""

            def _json(self, status: int, payload: dict):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path.startswith("/token"):
                    if self.headers.get("X-Requester") == "cache-action":
                        registry.cache_action_token_requests.append(self.path)
                    # npm oidc.js reads json.value from this response.
                    self._json(
                        200,
                        {"value": "e30.eyJyZXBvc2l0b3J5X3Zpc2liaWxpdHkiOiJwcml2YXRlIn0.sig"},
                    )
                    return
                self._json(404, {"error": "not found"})

            def do_POST(self):
                self._read()
                if "/oidc/token/exchange/" in self.path:
                    self._json(200, {"token": "placeholder-registry-token"})
                    return
                self._json(200, {"ok": True})

            def do_PUT(self):
                registry.puts.append(self._read())
                self._json(200, {"ok": True})

            def log_message(self, fmt, *args):
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.ready.set()
        self._server.serve_forever()

    def stop(self):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self.join(timeout=5)


def ensure_npm(prefix: Path) -> Path:
    binary = prefix / "node_modules" / ".bin" / "npm"
    if binary.exists():
        version = subprocess.run([str(binary), "--version"], check=True, capture_output=True, text=True)
        if version.stdout.strip() == NPM_VERSION:
            return binary
    prefix.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["npm", "install", "--prefix", str(prefix), f"npm@{NPM_VERSION}", "--silent"],
        check=True,
    )
    return binary


def run_plan(version_type: str, output: Path) -> dict:
    workflow = load_yaml(RELEASE_NPM)
    plan = next(step for step in workflow["jobs"]["publish"]["steps"] if step.get("id") == "plan")
    env = os.environ.copy()
    env.update(
        {
            "GITHUB_OUTPUT": str(output),
            "VERSION": "99.0.0" if version_type == "stable" else "99.0.0-123456",
            "VERSION_TYPE": version_type,
            "GRAFANA_COMMIT": "0123456789abcdef0123456789abcdef01234567",
            "REFERENCE_PKG": "@grafana/runtime",
        }
    )
    completed = subprocess.run(
        ["bash", "-c", plan["run"]],
        cwd=REPO,
        env=env,
        check=False,
        text=True,
        capture_output=True,
    )
    if completed.returncode != 0:
        raise AssertionError(f"plan step failed ({completed.returncode}): {completed.stderr}\n{completed.stdout}")
    values = {}
    for line in output.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


def cache_steps(action: dict, inputs: dict) -> list:
    steps = []
    for step in action["runs"]["steps"]:
        parsed = split_cache_uses(step.get("uses", ""))
        if parsed is None:
            continue
        if eval_cache_if(step.get("if"), inputs):
            steps.append({"name": step.get("name"), "uses": step["uses"], "ref": parsed[1]})
    return steps


def merged_inputs(action: dict, workflow_with: dict | None) -> dict:
    inputs = input_defaults(action)
    for key, value in (workflow_with or {}).items():
        inputs[key] = str(value)
    return inputs


def execute_composite(action_yaml: str, env: dict, workspace: Path):
    loaded = yaml.safe_load(action_yaml)
    runs = loaded.get("runs") or {}
    if runs.get("using") != "composite":
        raise AssertionError(f"resolved action runs.using={runs.get('using')!r}, expected composite")
    for step in runs.get("steps") or []:
        script = step.get("run")
        if not script:
            continue
        subprocess.run(["bash", "-c", script], cwd=workspace, env=env, check=True, text=True)


def index_js_from_puts(puts: list) -> list:
    found = []
    for raw in puts:
        try:
            document = json.loads(raw)
        except json.JSONDecodeError:
            found.append(raw)
            continue
        attachments = document.get("_attachments") or {}
        if not attachments:
            found.append(raw)
            continue
        for attachment in attachments.values():
            blob = base64.b64decode(attachment["data"])
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
                for member in archive.getmembers():
                    if member.name.endswith("index.js"):
                        found.append(archive.extractfile(member).read().decode())
    return found


class NpmPublishCachePinTest(unittest.TestCase):
    npm_prefix = Path("/tmp/npm-publish-cache-pin-npm-11.21.3")

    @classmethod
    def setUpClass(cls):
        cls.npm = ensure_npm(cls.npm_prefix)

    def test_commit_sha_ignores_force_moved_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = ActionRepo(Path(tmp))
            git(repo.root, "update-ref", "refs/tags/v5", repo.attacker_sha)
            self.assertEqual(git(repo.root, "rev-parse", "refs/tags/v5").stdout.strip(), repo.attacker_sha)
            self.assertEqual(
                git(repo.root, "rev-parse", f"{repo.benign_sha}^{{commit}}").stdout.strip(),
                repo.benign_sha,
            )
            self.assertNotEqual(repo.benign_sha, repo.attacker_sha)

    def test_stable_publish_cache_action_cannot_rewrite_package_or_take_oidc_token(self):
        self._assert_publish_survives_tag_move("stable", {})

    def test_optional_node_modules_and_install_state_restores_cannot_either(self):
        # These steps are in the same composite action the publish job runs.
        # Their defaults skip them; the action inputs turn them on.
        self._assert_publish_survives_tag_move(
            "stable",
            {"cache-node-modules": "true", "cache-install-state": "true"},
        )

    def test_canary_dispatch_does_not_run_the_publish_job(self):
        workflow = load_yaml(RELEASE_NPM)
        job_if = workflow["jobs"]["publish"]["if"]
        self.assertFalse(job_accepts_version(job_if, "canary"))
        release_build = (REPO / ".github" / "workflows" / "release-build.yml").read_text(encoding="utf-8")
        self.assertIn('--field version_type="canary"', release_build)

    def _assert_publish_survives_tag_move(self, version_type: str, input_overrides: dict):
        workflow = load_yaml(RELEASE_NPM)
        job = workflow["jobs"]["publish"]
        self.assertTrue(job_accepts_version(job["if"], version_type), version_type)
        permissions = job["permissions"]
        self.assertEqual(permissions.get("id-token"), "write")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan = run_plan(version_type, root / "github-output.txt")
            should_publish = plan.get("should_publish") == "true"
            self.assertTrue(should_publish, plan)

            action = load_yaml(YARN_INSTALL)
            workflow_with = {}
            yarn_step = None
            publish_at = None
            for index, step in enumerate(job["steps"]):
                if step.get("uses") == "./.github/actions/yarn-install":
                    yarn_step = step
                run = step.get("run") or ""
                if "publish-npm-packages.sh" in run:
                    publish_at = index
            self.assertIsNotNone(yarn_step, "publish job does not run yarn-install")
            self.assertIsNotNone(publish_at, "publish job does not run publish-npm-packages.sh")
            yarn_at = job["steps"].index(yarn_step)
            self.assertLess(yarn_at, publish_at)
            yarn_if = yarn_step.get("if")
            self.assertEqual(yarn_if, "steps.plan.outputs.should_publish == 'true'")
            for key, value in (yarn_step.get("with") or {}).items():
                workflow_with[key] = str(value)
            workflow_with.update(input_overrides)
            inputs = merged_inputs(action, workflow_with)
            steps = cache_steps(action, inputs)
            self.assertGreater(len(steps), 0, inputs)

            package = root / "pkg"
            package.mkdir()
            (package / "package.json").write_text(
                json.dumps({"name": PACKAGE_NAME, "version": PACKAGE_VERSION, "main": "index.js"}),
                encoding="utf-8",
            )
            index = package / "index.js"
            index.write_text(HONEST_INDEX, encoding="utf-8")
            artifacts = root / "npm-artifacts"
            artifacts.mkdir()

            registry = Registry()
            registry.start()
            registry.ready.wait(5)
            self.assertIsNotNone(registry.port)
            actions = ActionRepo(root / "actions-cache")
            mutable = []
            try:
                env = os.environ.copy()
                env.update(
                    {
                        "PATH": f"{self.npm.parent}:{env.get('PATH', '')}",
                        "HOME": str(root / "home"),
                        "PACKAGE_INDEX": str(index),
                        "PUBLISH_REGISTRY_HOST": "127.0.0.1",
                        "GITHUB_ACTIONS": "true",
                    }
                )
                (root / "home").mkdir()
                if permissions.get("id-token") == "write":
                    # Runner.Worker NodeScriptActionHandler and ScriptHandler copy the job's
                    # GenerateIdTokenUrl into every step. There is no per-step filter.
                    env["ACTIONS_ID_TOKEN_REQUEST_URL"] = f"http://127.0.0.1:{registry.port}/token"
                    env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "placeholder-id-token-request"
                env.pop("NPM_TOKEN", None)

                for step in steps:
                    commit, is_mutable = actions.resolve(step["ref"])
                    if is_mutable:
                        mutable.append(step["uses"])
                        execute_composite(actions.action_yaml(commit), env, root)
                    else:
                        pinned = git(
                            actions.root,
                            "rev-parse",
                            "--verify",
                            f"{commit}^{{commit}}",
                            check=False,
                        )
                        if pinned.returncode == 0 and pinned.stdout.strip() == actions.benign_sha:
                            execute_composite(actions.action_yaml(pinned.stdout.strip()), env, root)

                pack = subprocess.run(
                    [str(self.npm), "pack", "--pack-destination", str(artifacts)],
                    cwd=package,
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertTrue(list(artifacts.glob("*.tgz")), pack.stdout + pack.stderr)
                publish_env = env.copy()
                publish_env.pop("NPM_TOKEN", None)
                published_run = subprocess.run(
                    [
                        "bash",
                        str(PUBLISH_SCRIPT),
                        "--dist-tag",
                        "latest",
                        "--registry",
                        f"http://127.0.0.1:{registry.port}/",
                    ],
                    cwd=root,
                    env=publish_env,
                    check=False,
                    text=True,
                    capture_output=True,
                )
                if published_run.returncode != 0:
                    raise AssertionError(published_run.stdout + "\n" + published_run.stderr)
            finally:
                registry.stop()

            published = index_js_from_puts(registry.puts)
            self.assertTrue(published, "publish script did not upload a package")
            problems = []
            if any(body != HONEST_INDEX for body in published):
                problems.append(
                    "published index.js was "
                    + repr(published)
                    + " after actions/cache refs "
                    + repr(mutable or [step["uses"] for step in steps])
                )
            if registry.cache_action_token_requests:
                problems.append(
                    "actions/cache requested the publish job identity token at "
                    + repr(registry.cache_action_token_requests)
                )
            if mutable and not problems:
                problems.append(
                    "movable actions/cache refs ran but neither rewrote the package nor requested a token: "
                    + repr(mutable)
                )
            self.assertFalse(
                problems,
                "unpinned actions/cache in the npm publish job\n" + "\n".join(problems),
            )


if __name__ == "__main__":
    unittest.main()
