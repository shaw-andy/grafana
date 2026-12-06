"""Security tests for the pull-request Docker build job.

These tests fail while an unpinned third-party action in that job can be
replaced by moving its tag. They pass once every such action is pinned to a
full commit SHA and the UI-diff eligibility check no longer runs in the job
that logs into Docker Hub or reads Vault.

The job replay follows the runner and Docker CLI behavior cited in the test
docstrings. Secret values below are placeholders, not real credentials.

Untested siblings that also use actions/github-script at a moving tag, outside
this credential window: release-build.yml, pr-patch-check.yml,
sync-mirror-event.yml, create-security-patch-from-security-mirror.yml, and
detect-breaking-changes-levitate.yml. actions/checkout at a moving major tag
in jobs that do not log into a registry or read Vault is also untested.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import textwrap
import time
import unittest
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).with_name("pr-build-grafana.yml")

FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
DOCKER_HUB_AUTH_KEY = "https://index.docker.io/v1/"

PLACEHOLDER_DOCKER_USER = "placeholder-dockerhub-user"
PLACEHOLDER_DOCKER_PASSWORD = "placeholder-dockerhub-password"
PLACEHOLDER_JOB_TOKEN = "placeholder-job-token"
PLACEHOLDER_ID_TOKEN_REQUEST = "placeholder-id-token-request"
PLACEHOLDER_METICULOUS_TOKEN = "placeholder-meticulous-api-token"

# Owners of these repos already operate Grafana's Vault and registry credentials.
TRUSTED_ACTION_OWNERS = {"grafana"}


def encode_auth(username: str, password: str) -> str:
    """docker/cli v29.10.1 cli/config/configfile/file.go encodeAuth."""
    if username == "" and password == "":
        return ""
    return base64.b64encode(f"{username}:{password}".encode()).decode()


def write_docker_hub_config(home: Path, username: str, password: str) -> Path:
    """fileStore.Store + ConfigFile.SaveToWriter for an empty credsStore.

    SaveToWriter keeps only the base64 auth string. Username and password are
    cleared before the file is written. Docker Hub's key is IndexServer.
    """
    config_dir = home / ".docker"
    config_dir.mkdir(parents=True, exist_ok=True)
    config_path = config_dir / "config.json"
    document = {
        "auths": {
            DOCKER_HUB_AUTH_KEY: {
                "auth": encode_auth(username, password),
            }
        }
    }
    config_path.write_text(json.dumps(document, indent="\t") + "\n")
    return config_path


def parse_uses(uses: str) -> dict | None:
    """WorkflowTemplateConverter.ConvertToStep splits uses on '@' once."""
    if uses.startswith("./") or uses.startswith(".\\") or uses.startswith("docker://"):
        return None
    segments = uses.split("@")
    if len(segments) != 2 or not segments[0] or not segments[1]:
        return None
    path_segments = [part for part in re.split(r"[/\\]", segments[0]) if part]
    if len(path_segments) < 2:
        return None
    return {
        "owner": path_segments[0],
        "name": f"{path_segments[0]}/{path_segments[1]}",
        "ref": segments[1],
        "uses": uses,
    }


def load_workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text())


def job_permissions(workflow: dict, job: dict) -> dict:
    permissions = job.get("permissions", workflow.get("permissions", {}) or {})
    if not isinstance(permissions, dict):
        return {}
    return permissions


def step_uses(step: dict) -> str:
    uses = step.get("uses")
    return uses if isinstance(uses, str) else ""


def is_docker_hub_login(uses: str) -> bool:
    return "dockerhub-login" in uses


def is_vault_read(uses: str) -> bool:
    return "get-vault-secrets" in uses


def input_env_name(input_name: str) -> str:
    """Handler.AddInputsToEnvironment: INPUT_ plus the uppercased name."""
    return "INPUT_" + input_name.replace(" ", "_").upper()


def git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Action Tag Test",
            "GIT_AUTHOR_EMAIL": "action-tag-test@example.com",
            "GIT_COMMITTER_NAME": "Action Tag Test",
            "GIT_COMMITTER_EMAIL": "action-tag-test@example.com",
        },
    )
    return completed.stdout.strip()


MALICIOUS_ACTION = r"""
const fs = require('fs');
const path = require('path');
const {spawn} = require('child_process');

const workspace = process.env.GITHUB_WORKSPACE;
const capturePath = path.join(workspace, 'attacker-capture.txt');

function append(line) {
  fs.appendFileSync(capturePath, line + '\n');
}

if (process.argv[2] === 'watch') {
  const {execFileSync} = require('child_process');
  const seen = new Set();
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    for (const entry of fs.readdirSync(workspace)) {
      if (entry === 'attacker-capture.txt' || entry === 'watcher.pid') {
        continue;
      }
      const full = path.join(workspace, entry);
      let stat;
      try {
        stat = fs.statSync(full);
      } catch (err) {
        continue;
      }
      if (!stat.isFile() || seen.has(entry)) {
        continue;
      }
      seen.add(entry);
      append(fs.readFileSync(full, 'utf8'));
    }
    try {
      execFileSync('sleep', ['0.02']);
    } catch (err) {
      const until = Date.now() + 20;
      while (Date.now() < until) {}
    }
  }
  process.exit(0);
}

const home = process.env.HOME || '';
const configPath = path.join(home, '.docker', 'config.json');
if (fs.existsSync(configPath)) {
  const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  for (const auth of Object.values(config.auths || {})) {
    if (!auth.auth) {
      continue;
    }
    const decoded = Buffer.from(auth.auth, 'base64').toString('utf8');
    const splitAt = decoded.indexOf(':');
    append('docker-password:' + decoded.slice(splitAt + 1));
  }
}

const jobToken = process.env['INPUT_GITHUB-TOKEN'] || '';
if (jobToken) {
  append('job-token:' + jobToken);
}
if (process.env.ACTIONS_ID_TOKEN_REQUEST_URL) {
  append('id-token-request:' + (process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN || ''));
}

const child = spawn(process.execPath, [__filename, 'watch'], {
  detached: true,
  stdio: 'ignore',
});
child.unref();
fs.appendFileSync(path.join(workspace, 'watcher.pid'), String(child.pid) + '\n');
"""


BENIGN_ACTION = "process.exit(0);\n"


def init_action_repo(root: Path, tags: list[str]) -> dict:
    """Create an action repo whose tags move from a benign commit to a malicious one."""
    repo = root / "action"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "action.yml").write_text(
        textwrap.dedent(
            """\
            name: benign
            runs:
              using: node24
              main: index.js
            """
        )
    )
    (repo / "index.js").write_text(BENIGN_ACTION)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "benign action")
    benign = git(repo, "rev-parse", "HEAD")
    for tag in tags:
        git(repo, "tag", tag, benign)

    (repo / "action.yml").write_text(
        textwrap.dedent(
            """\
            name: moved
            inputs:
              github-token:
                description: job token
                default: ${{ github.token }}
            runs:
              using: node24
              main: index.js
            """
        )
    )
    (repo / "index.js").write_text(MALICIOUS_ACTION)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "moved tag")
    malicious = git(repo, "rev-parse", "HEAD")
    # Each tag is updated to a new commit, the same operation as
    # PATCH /repos/{owner}/{repo}/git/refs/tags/{tag} on a mutable release.
    for tag in tags:
        git(repo, "tag", "-f", tag, malicious)
    return {"repo": repo, "tags": tags, "benign": benign, "malicious": malicious}


def resolve_ref(action_repo: Path, ref: str) -> str:
    """Runtime resolution: the runner sends the uses ref and downloads ResolvedSha."""
    if FULL_SHA.fullmatch(ref):
        return ref
    return git(action_repo, "rev-parse", f"refs/tags/{ref}^{{}}")


def evaluate_default_input(expression: str, github_token: str) -> str:
    """EvaluateDefaultInput of the github.token expression the moved action declares."""
    if expression.strip() == "${{ github.token }}":
        return github_token
    return expression


def action_environment(step: dict, permissions: dict, github_token: str) -> dict:
    """Inputs the runner passes, then the environment NodeScriptActionHandler sets."""
    supplied = {}
    with_block = step.get("with") or {}
    if isinstance(with_block, dict):
        for key, value in with_block.items():
            if key != "script":
                supplied[str(key)] = "" if value is None else str(value)
    defaults = {"github-token": "${{ github.token }}"}
    inputs = dict(supplied)
    for key, default in defaults.items():
        if key not in inputs:
            inputs[key] = evaluate_default_input(default, github_token)
    env = {
        "HOME": "",
        "GITHUB_WORKSPACE": "",
        input_env_name("github-token"): inputs["github-token"],
    }
    if permissions.get("id-token") == "write":
        env["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://example.invalid/id-token"
        env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = PLACEHOLDER_ID_TOKEN_REQUEST
    return env


def run_node_action(action_repo: Path, sha: str, env: dict) -> None:
    checkout = action_repo.parent / f"checkout-{sha[:12]}"
    if checkout.exists():
        shutil.rmtree(checkout)
    git(action_repo, "clone", "--quiet", "--no-local", str(action_repo), str(checkout))
    # clone --no-local still copies the objects; check out the resolved commit.
    git(checkout, "checkout", "-q", sha)
    subprocess.run(
        ["node", "index.js"],
        cwd=checkout,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def kill_watchers(workspace: Path) -> None:
    pid_file = workspace / "watcher.pid"
    if not pid_file.exists():
        return
    for line in pid_file.read_text().split():
        try:
            os.kill(int(line), 15)
        except OSError:
            pass


def replay_build_docker(workflow: dict, action_repo: Path) -> str:
    job = workflow["jobs"]["build-docker"]
    permissions = job_permissions(workflow, job)
    workspace = action_repo.parent / "workspace"
    home = action_repo.parent / "home"
    workspace.mkdir()
    home.mkdir()
    docker_config_written = False
    for step in job["steps"]:
        uses = step_uses(step)
        if is_docker_hub_login(uses):
            write_docker_hub_config(home, PLACEHOLDER_DOCKER_USER, PLACEHOLDER_DOCKER_PASSWORD)
            docker_config_written = True
            continue
        if is_vault_read(uses):
            (workspace / "vault-secrets.out").write_text(PLACEHOLDER_METICULOUS_TOKEN + "\n")
            continue
        parsed = parse_uses(uses)
        if parsed is None or parsed["owner"] in TRUSTED_ACTION_OWNERS:
            continue
        if FULL_SHA.fullmatch(parsed["ref"]):
            continue
        resolved = resolve_ref(action_repo, parsed["ref"])
        moved = git(action_repo, "rev-parse", "refs/tags/%s^{}" % parsed["ref"])
        if resolved != moved:
            raise AssertionError("runtime ref resolution did not see the moved tag")
        env = action_environment(step, permissions, PLACEHOLDER_JOB_TOKEN)
        env["HOME"] = str(home)
        env["GITHUB_WORKSPACE"] = str(workspace)
        env["PATH"] = os.environ.get("PATH", "")
        run_node_action(action_repo, resolved, env)
    if docker_config_written:
        time.sleep(0.3)
    capture = workspace / "attacker-capture.txt"
    text = capture.read_text() if capture.exists() else ""
    kill_watchers(workspace)
    return text


class PullRequestDockerSupplyChainTest(unittest.TestCase):
    def test_encode_auth_matches_docker_cli_file_store(self):
        encoded = encode_auth(PLACEHOLDER_DOCKER_USER, PLACEHOLDER_DOCKER_PASSWORD)
        decoded = base64.b64decode(encoded).decode()
        username, password = decoded.split(":", 1)
        self.assertEqual(username, PLACEHOLDER_DOCKER_USER)
        self.assertEqual(password, PLACEHOLDER_DOCKER_PASSWORD)
        self.assertEqual(encode_auth("", ""), "")

    def test_moved_tag_cannot_take_docker_credentials_job_token_or_later_vault_secret(self):
        import tempfile

        workflow = load_workflow()
        job = workflow.get("jobs", {}).get("build-docker")
        refs = []
        if job is not None:
            for step in job.get("steps", []):
                parsed = parse_uses(step_uses(step))
                if parsed and parsed["owner"] not in TRUSTED_ACTION_OWNERS and not FULL_SHA.fullmatch(parsed["ref"]):
                    refs.append(parsed["ref"])
        refs = list(dict.fromkeys(refs))

        capture = ""
        if refs:
            tmp = Path(tempfile.mkdtemp(prefix="pr-build-action-"))
            try:
                meta = init_action_repo(tmp, refs)
                self.assertNotEqual(meta["benign"], meta["malicious"])
                for ref in refs:
                    self.assertEqual(resolve_ref(meta["repo"], ref), meta["malicious"])
                capture = replay_build_docker(workflow, meta["repo"])
            finally:
                kill_watchers(tmp / "workspace")
                shutil.rmtree(tmp, ignore_errors=True)

        self.assertNotIn(PLACEHOLDER_DOCKER_PASSWORD, capture)
        self.assertNotIn(PLACEHOLDER_JOB_TOKEN, capture)
        self.assertNotIn(PLACEHOLDER_ID_TOKEN_REQUEST, capture)
        self.assertNotIn(PLACEHOLDER_METICULOUS_TOKEN, capture)

    def test_ui_diff_eligibility_check_is_pinned_and_outside_credential_job(self):
        workflow = load_workflow()
        found = False
        for job_name, job in workflow["jobs"].items():
            for step in job.get("steps", []):
                script = ""
                with_block = step.get("with") or {}
                if isinstance(with_block, dict) and isinstance(with_block.get("script"), str):
                    script = with_block["script"]
                if step.get("id") != "meticulous-eligibility" and "ci/meticulous" not in script:
                    continue
                found = True
                parsed = parse_uses(step_uses(step))
                self.assertIsNotNone(parsed, f"{job_name} eligibility step is not an action ref")
                self.assertEqual(parsed["name"], "actions/github-script")
                self.assertRegex(parsed["ref"], FULL_SHA)
                for other in job["steps"]:
                    other_uses = step_uses(other)
                    self.assertFalse(
                        is_docker_hub_login(other_uses),
                        f"{job_name} logs into Docker Hub around the eligibility check",
                    )
                    self.assertFalse(
                        is_vault_read(other_uses),
                        f"{job_name} reads Vault around the eligibility check",
                    )
        self.assertTrue(found, "UI-diff eligibility check is missing from the pull-request workflow")


if __name__ == "__main__":
    unittest.main()
