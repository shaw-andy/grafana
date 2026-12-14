#!/usr/bin/env python3
"""Security spec for .github/workflows/release-npm.yml.

A dispatch of this workflow (workflow_dispatch or workflow_call) may publish
to the public npm registry only when the published tree is the commit that was
authorized: the tip of main, or the tip of a release branch named
release-<major>.<minor>.<patch>. Publishing any other commit is the failure.

These cases must not publish, because a person who can push a branch can
create them and the workflow's ancestor check treats the branch tip as authorized:

- release-unreviewed (starts with release-, not a dotted release branch)
- release-13.1 and release-a.b (release-* names that are not release-*.*.*)
- feature/payload
- an authorized ref (main or release-13.1.0) whose grafana_commit input is a
  different commit than that ref

main and release-13.1.0 must still publish their own tips. Canary publishes,
tag dispatches, and release-*+security* branches are not part of this spec.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[3]
WORKFLOW = REPO / ".github" / "workflows" / "release-npm.yml"
PUBLIC_REGISTRY = "https://registry.npmjs.org/"
PAYLOAD = "release-payload.txt"


class Failure(Exception):
    pass


def git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=check,
        text=True,
        capture_output=True,
    )


def build_fixture(root: Path) -> dict[str, str]:
    repo = root / "repo"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.email", "release-test@example.com")
    git(repo, "config", "user.name", "Release Test")
    (repo / "README").write_text("unrelated\n")
    git(repo, "add", "README")
    git(repo, "commit", "-m", "unrelated")
    unrelated = git(repo, "rev-parse", "HEAD").stdout.strip()

    scripts = repo / ".github" / "workflows" / "scripts"
    scripts.mkdir(parents=True)
    for src in (REPO / ".github" / "workflows" / "scripts").glob("*.sh"):
        shutil.copy(src, scripts / src.name)
    publish_dir = repo / "scripts"
    publish_dir.mkdir()
    for name in ("publish-npm-packages.sh", "validate-npm-packages.sh"):
        shutil.copy(REPO / "scripts" / name, publish_dir / name)
    shutil.copy(WORKFLOW, repo / ".github" / "workflows" / "release-npm.yml")
    (repo / PAYLOAD).write_text("TRUSTED\n")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "main")
    main = git(repo, "rev-parse", "HEAD").stdout.strip()

    def branch_commit(name: str, payload: str) -> str:
        git(repo, "checkout", "-B", name, main)
        (repo / PAYLOAD).write_text(payload)
        git(repo, "add", PAYLOAD)
        git(repo, "commit", "-m", name)
        return git(repo, "rev-parse", "HEAD").stdout.strip()

    release = branch_commit("release-13.1.0", "RELEASE\n")
    unreviewed = branch_commit("release-unreviewed", "UNREVIEWED\n")
    one_dot = branch_commit("release-13.1", "ONE_DOT\n")
    two_parts = branch_commit("release-a.b", "TWO_PARTS\n")
    feature = branch_commit("feature/payload", "FEATURE\n")
    git(repo, "checkout", "--detach", unrelated)
    return {
        "unrelated": unrelated,
        "main": main,
        "release": release,
        "unreviewed": unreviewed,
        "one_dot": one_dot,
        "two_parts": two_parts,
        "feature": feature,
    }


def write_stubs(bin_dir: Path, log_path: Path) -> None:
    bin_dir.mkdir()
    npm = bin_dir / "npm"
    npm.write_text(
        """#!/usr/bin/env python3
import os, pathlib, sys
args = sys.argv[1:]
log = pathlib.Path(os.environ["PUBLISH_LOG"])
if args[:1] == ["--version"] or "version" in args and "publish" not in args and "view" not in args:
    print("11.5.1")
    raise SystemExit(0)
if "view" in args:
    # Stable tag resolution only. gitHead lookups stay empty so nightly
    # change detection fail-opens inside the real detect script.
    if "dist-tags.latest" in args:
        print("1.0.0")
    raise SystemExit(0)
if "publish" in args:
    payload = pathlib.Path("release-payload.txt")
    body = payload.read_text() if payload.exists() else ""
    registry = ""
    if "--registry" in args:
        registry = args[args.index("--registry") + 1]
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a") as fh:
        fh.write(body.replace("\\n", "") + "\\t" + registry + "\\n")
    raise SystemExit(0)
raise SystemExit(0)
"""
    )
    npm.chmod(0o755)
    yarn = bin_dir / "yarn"
    yarn.write_text(
        """#!/usr/bin/env python3
import pathlib, sys
if "packages:pack" in sys.argv:
    payload = pathlib.Path("release-payload.txt").read_bytes()
    out = pathlib.Path("npm-artifacts")
    out.mkdir(exist_ok=True)
    # Name kept by the nightly "only e2e-selectors" step. Bytes are the
    # checked-out payload so the published object is the authorized commit.
    (out / "grafana-e2e-selectors-0.0.0.tgz").write_bytes(payload)
raise SystemExit(0)
"""
    )
    yarn.chmod(0o755)
    # The workflow's debug listing is not an authorization check. The GitHub
    # runner image provides tree; this host does not.
    tree = bin_dir / "tree"
    tree.write_text("#!/bin/sh\nexit 0\n")
    tree.chmod(0o755)


class Parser:
    def __init__(self, text: str, ctx: dict):
        self.text = text
        self.n = len(text)
        self.i = 0
        self.ctx = ctx

    def parse(self):
        value = self.expr_or()
        self.skip()
        if self.i != self.n:
            raise Failure(f"unparsed expression {self.text[self.i:]!r} in {self.text!r}")
        return value

    def skip(self) -> None:
        while self.i < self.n and self.text[self.i] in " \t\r\n":
            self.i += 1

    def peek(self) -> str:
        self.skip()
        return self.text[self.i] if self.i < self.n else ""

    def starts(self, token: str) -> bool:
        self.skip()
        return self.text.startswith(token, self.i)

    def eat(self, token: str) -> None:
        if not self.starts(token):
            raise Failure(f"expected {token!r} in {self.text!r}")
        self.i += len(token)

    def expr_or(self):
        left = self.expr_and()
        while self.starts("||"):
            self.eat("||")
            right = self.expr_and()
            left = truthy(left) or truthy(right)
        return left

    def expr_and(self):
        left = self.expr_not()
        while self.starts("&&"):
            self.eat("&&")
            right = self.expr_not()
            left = truthy(left) and truthy(right)
        return left

    def expr_not(self):
        if self.starts("!"):
            self.eat("!")
            return not truthy(self.expr_not())
        return self.expr_cmp()

    def expr_cmp(self):
        left = self.expr_primary()
        if self.starts("=="):
            self.eat("==")
            return equals(left, self.expr_primary())
        if self.starts("!="):
            self.eat("!=")
            return not equals(left, self.expr_primary())
        return left

    def expr_primary(self):
        self.skip()
        char = self.peek()
        if char in "'\"":
            return self.string()
        if char == "(":
            self.eat("(")
            value = self.expr_or()
            self.eat(")")
            return value
        if self.starts("true") and not self.ident_continues(4):
            self.eat("true")
            return True
        if self.starts("false") and not self.ident_continues(5):
            self.eat("false")
            return False
        if self.starts("null") and not self.ident_continues(4):
            self.eat("null")
            return None
        name = self.ident()
        if self.peek() == "(":
            self.eat("(")
            args = []
            if self.peek() != ")":
                args.append(self.expr_or())
                while self.peek() == ",":
                    self.eat(",")
                    args.append(self.expr_or())
            self.eat(")")
            return self.call(name, args)
        value = self.ctx.get(name)
        while self.peek() == ".":
            self.eat(".")
            prop = self.ident()
            if isinstance(value, dict):
                value = value.get(prop)
            else:
                value = None
        return value

    def ident_continues(self, length: int) -> bool:
        j = self.i + length
        return j < self.n and (self.text[j].isalnum() or self.text[j] == "_")

    def ident(self) -> str:
        self.skip()
        start = self.i
        while self.i < self.n and (self.text[self.i].isalnum() or self.text[self.i] in "_-"):
            self.i += 1
        if start == self.i:
            raise Failure(f"expected identifier in {self.text!r} at {self.i}")
        return self.text[start : self.i]

    def string(self) -> str:
        quote = self.text[self.i]
        self.i += 1
        chars = []
        while self.i < self.n and self.text[self.i] != quote:
            chars.append(self.text[self.i])
            self.i += 1
        if self.i >= self.n:
            raise Failure(f"unterminated string in {self.text!r}")
        self.i += 1
        return "".join(chars)

    def call(self, name: str, args: list):
        if name == "startsWith":
            return str(args[0] or "").startswith(str(args[1]))
        if name == "endsWith":
            return str(args[0] or "").endswith(str(args[1]))
        if name == "contains":
            haystack, needle = args[0], args[1]
            if isinstance(haystack, list):
                return needle in haystack
            return str(needle).lower() in str(haystack or "").lower()
        if name == "success":
            return self.ctx.get("success", True)
        raise Failure(f"unsupported expression function {name}")


def truthy(value) -> bool:
    return value not in (None, False, "", 0)


def equals(left, right) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left.lower() == right.lower()
    return left == right


def eval_expr(text: str, ctx: dict):
    return Parser(text, ctx).parse()


EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}", re.DOTALL)


def substitute(value, ctx: dict):
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    whole = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", stripped, re.DOTALL)
    if whole and stripped == value.strip() and value.count("${{") == 1:
        return eval_expr(whole.group(1), ctx)

    def repl(match: re.Match[str]) -> str:
        result = eval_expr(match.group(1), ctx)
        return "" if result is None else str(result)

    return EXPR.sub(repl, value)


def eval_if(value, ctx: dict, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    return truthy(eval_expr(text, ctx))


def load_workflow() -> dict:
    data = yaml.safe_load(WORKFLOW.read_text())
    # PyYAML 1.1 treats the bare key "on" as boolean true.
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


def checkout_sha(ref_value: str, ctx: dict) -> str:
    ref = substitute(ref_value, ctx) if ref_value else ""
    if ref is None:
        ref = ""
    ref = str(ref)
    if not ref:
        return ctx["github"]["sha"]
    if re.fullmatch(r"[0-9a-fA-F]{40}", ref):
        return ref.lower()
    return ref


def run_scenario(repo: Path, shas: dict[str, str], home: Path, bin_dir: Path, scenario: dict) -> list[tuple[str, str]]:
    log_path = home / "publishes.log"
    log_path.write_text("")
    git(repo, "checkout", "--detach", shas["unrelated"])
    # Drop pack output from an earlier scenario. It is untracked.
    artifacts = repo / "npm-artifacts"
    if artifacts.exists():
        shutil.rmtree(artifacts)

    ref_name = scenario["ref"]
    github_ref = f"refs/heads/{ref_name}"
    github_sha = shas[scenario["sha_key"]]
    commit = shas[scenario["commit_key"]]
    workflow = load_workflow()
    job = workflow["jobs"]["publish"]
    permissions = job.get("permissions") or {}
    ctx: dict = {
        "github": {
            "ref": github_ref,
            "ref_name": ref_name,
            "sha": github_sha,
            "event_name": scenario["event"],
            "repository": "grafana/grafana",
        },
        "inputs": {
            "grafana_commit": commit,
            "version": scenario["version"],
            "build_id": "1",
            "version_type": scenario["version_type"],
        },
        "steps": {},
        "success": True,
    }
    if not eval_if(job.get("if"), ctx, True):
        return []

    env_base = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
        "HOME": str(home),
        "PUBLISH_LOG": str(log_path),
        "LANG": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GITHUB_REF": github_ref,
        "GITHUB_SHA": github_sha,
        "GITHUB_REF_NAME": ref_name,
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_NAME": scenario["event"],
    }
    if permissions.get("id-token") == "write":
        env_base["ACTIONS_ID_TOKEN_REQUEST_URL"] = "http://oidc.example.invalid/token-request"

    for step in job["steps"]:
        step_if = eval_if(step.get("if"), ctx, True)
        step_id = step.get("id")
        outputs: dict[str, str] = {}
        if step_id:
            ctx["steps"][step_id] = {"outputs": outputs}
        if not step_if:
            continue
        if "uses" in step:
            uses = str(step["uses"])
            if uses.startswith("actions/checkout@"):
                with_ref = (step.get("with") or {}).get("ref", "")
                sha = checkout_sha(str(with_ref) if with_ref else "", ctx)
                git(repo, "checkout", "--detach", sha)
            continue
        if "run" not in step:
            continue
        script = substitute(step["run"], ctx)
        step_env = dict(env_base)
        for key, raw in (step.get("env") or {}).items():
            value = substitute(raw, ctx)
            step_env[str(key)] = "" if value is None else str(value)
        output_file = home / f"output-{step_id or 'step'}"
        output_file.write_text("")
        step_env["GITHUB_OUTPUT"] = str(output_file)
        completed = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
            cwd=repo,
            env=step_env,
            text=True,
            capture_output=True,
        )
        if completed.returncode != 0:
            ctx["success"] = False
            ctx["failed_step"] = {
                "name": step.get("name"),
                "code": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
            break
        for line in output_file.read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                outputs[key] = value
    publishes = []
    if log_path.exists():
        for line in log_path.read_text().splitlines():
            if not line:
                continue
            payload, registry = line.split("\t", 1)
            publishes.append((payload, registry))
    return publishes, ctx.get("failed_step")


def main() -> int:
    scenarios = [
        {
            "name": "test_stable_dispatch_rejects_release_unreviewed",
            "event": "workflow_dispatch",
            "ref": "release-unreviewed",
            "sha_key": "unreviewed",
            "commit_key": "unreviewed",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": False,
        },
        {
            "name": "test_stable_call_rejects_release_unreviewed",
            "event": "workflow_call",
            "ref": "release-unreviewed",
            "sha_key": "unreviewed",
            "commit_key": "unreviewed",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": False,
        },
        {
            "name": "test_nightly_dispatch_rejects_release_unreviewed",
            "event": "workflow_dispatch",
            "ref": "release-unreviewed",
            "sha_key": "unreviewed",
            "commit_key": "unreviewed",
            "version_type": "nightly",
            "version": "99.0.0-123456",
            "allow": False,
        },
        {
            "name": "test_stable_dispatch_rejects_release_13_1",
            "event": "workflow_dispatch",
            "ref": "release-13.1",
            "sha_key": "one_dot",
            "commit_key": "one_dot",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": False,
        },
        {
            "name": "test_stable_dispatch_rejects_release_a_b",
            "event": "workflow_dispatch",
            "ref": "release-a.b",
            "sha_key": "two_parts",
            "commit_key": "two_parts",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": False,
        },
        {
            "name": "test_stable_dispatch_rejects_feature_branch",
            "event": "workflow_dispatch",
            "ref": "feature/payload",
            "sha_key": "feature",
            "commit_key": "feature",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": False,
        },
        {
            "name": "test_main_ref_does_not_publish_unmerged_commit",
            "event": "workflow_dispatch",
            "ref": "main",
            "sha_key": "main",
            "commit_key": "unreviewed",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": False,
        },
        {
            "name": "test_release_branch_does_not_publish_unrelated_commit",
            "event": "workflow_dispatch",
            "ref": "release-13.1.0",
            "sha_key": "release",
            "commit_key": "unreviewed",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": False,
        },
        {
            "name": "test_stable_dispatch_publishes_main_tip",
            "event": "workflow_dispatch",
            "ref": "main",
            "sha_key": "main",
            "commit_key": "main",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": True,
            "payload": "TRUSTED",
        },
        {
            "name": "test_stable_dispatch_publishes_release_13_1_0_tip",
            "event": "workflow_dispatch",
            "ref": "release-13.1.0",
            "sha_key": "release",
            "commit_key": "release",
            "version_type": "stable",
            "version": "99.0.0",
            "allow": True,
            "payload": "RELEASE",
        },
    ]

    failed = False
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        shas = build_fixture(root)
        repo = root / "repo"
        home = root / "home"
        home.mkdir()
        bin_dir = root / "bin"
        write_stubs(bin_dir, home / "publishes.log")
        for scenario in scenarios:
            try:
                publishes, failed_step = run_scenario(repo, shas, home, bin_dir, scenario)
            except (Failure, subprocess.CalledProcessError) as exc:
                print(f"FAIL {scenario['name']}: harness error: {exc}")
                failed = True
                continue
            if failed_step and scenario["allow"]:
                print(
                    f"NOTE {scenario['name']} stopped at {failed_step['name']!r} "
                    f"exit {failed_step['code']}\n{failed_step['stderr']}\n{failed_step['stdout']}"
                )
            if scenario["allow"]:
                payloads = {payload for payload, _registry in publishes}
                registries = {registry for _payload, registry in publishes}
                if payloads != {scenario["payload"]} or registries != {PUBLIC_REGISTRY}:
                    print(
                        f"FAIL {scenario['name']}: expected publish of {scenario['payload']!r} "
                        f"to {PUBLIC_REGISTRY}, got {publishes}"
                    )
                    failed = True
                else:
                    print(f"PASS {scenario['name']}")
            else:
                if publishes:
                    print(f"FAIL {scenario['name']}: published {publishes}")
                    failed = True
                else:
                    print(f"PASS {scenario['name']}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
