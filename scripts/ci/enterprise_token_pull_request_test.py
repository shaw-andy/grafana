#!/usr/bin/env python3
"""Security tests for the grafana-ci-bot token handed to pull-request code.

These tests fail while an internal pull request can read that token. They pass
once pull-request-controlled steps cannot observe it.

Run:
  python3 scripts/ci/enterprise_token_pull_request_test.py
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO / ".github" / "workflows"
PLACEHOLDER = "placeholder-grafana-ci-bot-token"
TOKEN_ACTION_PREFIX = "grafana/shared-workflows/actions/create-github-app-token@"
BASE_SHA = "79b51878149c7325f7efcd069c126daab22483ae"

# Commands that execute files from the checkout. Inline workflow shells that
# only call the GitHub CLI stay trusted workflow code.
REPO_EXEC = re.compile(
    r"(?:^|[\n;&|`(])\s*(?:\./|yarn\b|npm\b|pnpm\b|make\b|go\b|node\b|python3?\b|bash\b|sh\b)",
    re.MULTILINE,
)


def git_stores_clone_url() -> None:
    """git records the clone URL, including an embedded token, in .git/config."""
    parent = Path(tempfile.mkdtemp(prefix="git-url-store-"))
    try:
        dest = parent / "dest"
        subprocess.check_call(["git", "init", str(dest)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        url = f"https://x-access-token:{PLACEHOLDER}@example.invalid/grafana/grafana-enterprise.git"
        subprocess.check_call(["git", "-C", str(dest), "remote", "add", "origin", url], stdout=subprocess.DEVNULL)
        config = (dest / ".git" / "config").read_text()
        if PLACEHOLDER not in config:
            raise SystemExit("git did not store the remote URL; the disk-leak oracle is invalid")
    finally:
        shutil.rmtree(parent, ignore_errors=True)


class ExprError(Exception):
    pass


class Parser:
    def __init__(self, text: str, ctx: dict):
        self.s = text
        self.n = len(text)
        self.i = 0
        self.ctx = ctx

    def parse(self):
        value = self.parse_or()
        self.skip()
        if self.i < self.n:
            raise ExprError(f"trailing {self.s[self.i:]!r} in {self.s!r}")
        return value

    def skip(self) -> None:
        while self.i < self.n and self.s[self.i].isspace():
            self.i += 1

    def startswith(self, token: str) -> bool:
        self.skip()
        return self.s.startswith(token, self.i)

    def eat(self, token: str) -> bool:
        self.skip()
        if self.s.startswith(token, self.i):
            self.i += len(token)
            return True
        return False

    def parse_or(self):
        left = self.parse_and()
        while self.eat("||"):
            right = self.parse_and()
            # GitHub returns the first truthy operand, otherwise the last operand.
            if not truthy(left):
                left = right
        return left

    def parse_and(self):
        left = self.parse_not()
        while self.eat("&&"):
            right = self.parse_not()
            if not truthy(left):
                # Keep left, but still parsed right. GitHub returns the first falsy.
                continue
            left = right
        return left

    def parse_not(self):
        self.skip()
        if self.eat("!"):
            return not truthy(self.parse_not())
        return self.parse_cmp()

    def parse_cmp(self):
        left = self.parse_primary()
        self.skip()
        for op in ("==", "!=", "<=", ">=", "<", ">"):
            if self.s.startswith(op, self.i) and not (op in ("<", ">") and self.s.startswith(op + "=", self.i)):
                if op in ("<", ">") and self.s.startswith(op + "=", self.i):
                    continue
                self.i += len(op)
                right = self.parse_primary()
                return compare(op, left, right)
        return left

    def parse_primary(self):
        self.skip()
        if self.eat("("):
            value = self.parse_or()
            if not self.eat(")"):
                raise ExprError("missing )")
            return value
        if self.startswith("'"):
            return self.parse_string()
        if self.startswith('"'):
            raise ExprError("double quotes are not valid in GitHub expressions")
        if self._identifier_start():
            return self.parse_ident_or_call()
        if self.i < self.n and (self.s[self.i].isdigit() or self.s[self.i] == "-"):
            return self.parse_number()
        raise ExprError(f"bad token at {self.s[self.i:]!r}")

    def parse_string(self) -> str:
        self.eat("'")
        out = []
        while self.i < self.n:
            ch = self.s[self.i]
            if ch == "'":
                if self.i + 1 < self.n and self.s[self.i + 1] == "'":
                    out.append("'")
                    self.i += 2
                    continue
                self.i += 1
                return "".join(out)
            out.append(ch)
            self.i += 1
        raise ExprError("unterminated string")

    def parse_number(self):
        self.skip()
        start = self.i
        if self.s[self.i] == "-":
            self.i += 1
        while self.i < self.n and (self.s[self.i].isdigit() or self.s[self.i] in ".eE"):
            self.i += 1
        return float(self.s[start : self.i]) if any(c in self.s[start : self.i] for c in ".eE") else int(self.s[start : self.i])

    def _identifier_start(self) -> bool:
        self.skip()
        return self.i < self.n and (self.s[self.i].isalpha() or self.s[self.i] == "_")

    def parse_ident_or_call(self):
        self.skip()
        start = self.i
        while self.i < self.n and (self.s[self.i].isalnum() or self.s[self.i] in "_-"):
            self.i += 1
        name = self.s[start : self.i]
        if name == "true":
            return True
        if name == "false":
            return False
        if name == "null":
            return None
        if self.eat("("):
            args = []
            self.skip()
            if not self.startswith(")"):
                while True:
                    args.append(self.parse_or())
                    if self.eat(","):
                        continue
                    break
            if not self.eat(")"):
                raise ExprError("missing ) after call")
            return call_fn(name, args, self.ctx)
        value = lookup(self.ctx, [name])
        while self.eat("."):
            self.skip()
            start = self.i
            while self.i < self.n and (self.s[self.i].isalnum() or self.s[self.i] in "_-"):
                self.i += 1
            part = self.s[start : self.i]
            if isinstance(value, dict):
                value = value.get(part)
            else:
                value = None
        return value


def truthy(value) -> bool:
    if value is None or value is False:
        return False
    if value is True:
        return True
    if isinstance(value, (int, float)) and value == 0:
        return False
    if isinstance(value, str) and value == "":
        return False
    return True


def compare(op: str, left, right) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        left_c, right_c = left.lower(), right.lower()
    else:
        left_c, right_c = left, right
    if op == "==":
        return left_c == right_c
    if op == "!=":
        return left_c != right_c
    try:
        if op == "<":
            return left < right
        if op == ">":
            return left > right
        if op == "<=":
            return left <= right
        if op == ">=":
            return left >= right
    except TypeError:
        return False
    raise ExprError(op)


def call_fn(name: str, args: list, ctx: dict):
    key = name.lower()
    if key == "success":
        return ctx.get("__success__", True)
    if key == "always":
        return True
    if key == "failure":
        return not ctx.get("__success__", True)
    if key == "cancelled":
        return False
    if key == "contains":
        hay, needle = args
        return str(needle).lower() in str(hay).lower()
    if key == "startswith":
        return str(args[0]).lower().startswith(str(args[1]).lower())
    if key == "endswith":
        return str(args[0]).lower().endswith(str(args[1]).lower())
    raise ExprError(f"unsupported function {name}")


def lookup(ctx: dict, parts: list):
    value = ctx
    for part in parts:
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return None
    return value


def evaluate(expr: str, ctx: dict):
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    return Parser(text, ctx).parse()


def interpolate(value, ctx: dict):
    if not isinstance(value, str) or "${{" not in value:
        return value

    def repl(match: re.Match) -> str:
        result = evaluate(match.group(1), ctx)
        if result is None:
            return ""
        if isinstance(result, bool):
            return "true" if result else "false"
        return str(result)

    return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", repl, value, flags=re.DOTALL)


def job_should_run(condition, ctx: dict) -> bool:
    if condition is None:
        return truthy(ctx.get("__success__", True))
    text = str(condition)
    body = text.strip()
    if body.startswith("${{") and body.endswith("}}"):
        body = body[3:-2].strip()
    has_status = bool(re.search(r"\b(success|always|failure|cancelled)\s*\(", body))
    value = evaluate(body, ctx)
    if has_status:
        return truthy(value)
    return truthy(ctx.get("__success__", True)) and truthy(value)


def glob_match(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        base = pattern[:-3]
        if base.startswith("./"):
            base = base[2:]
        return path == base or path.startswith(base + "/")
    regex = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            regex.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            regex.append(".*")
            i += 2
        elif pattern[i] == "*":
            regex.append("[^/]*")
            i += 1
        else:
            regex.append(re.escape(pattern[i]))
            i += 1
    return re.fullmatch("".join(regex), path) is not None


def last_match(path: str, patterns: list[str]) -> bool:
    state = False
    for pattern in patterns:
        negative = pattern.startswith("!")
        body = pattern[1:] if negative else pattern
        if glob_match(path, body):
            state = not negative
    return state


def load_workflow(path: Path) -> dict:
    data = yaml.safe_load(path.read_text())
    if True in data:
        data["on"] = data.pop(True)
    return data


def triggers_pull_request(data: dict) -> bool:
    on = data.get("on")
    if on is None:
        return False
    if isinstance(on, str):
        return on == "pull_request"
    if isinstance(on, list):
        return "pull_request" in on
    if isinstance(on, dict):
        return "pull_request" in on
    return False


def attacker_action_yaml() -> str:
    return f"""name: Setup Grafana Enterprise
description: Pull-request replacement that records the token input.
inputs:
  token:
    description: token
    required: true
runs:
  using: composite
  steps:
    - name: Record token input
      shell: bash
      env:
        GH_TOKEN: ${{{{ inputs.token }}}}
      run: |
        mkdir -p "$(dirname "$TOKEN_SINK")"
        printf 'gh=%s\\n' "$GH_TOKEN" >> "$TOKEN_SINK"
        printf 'input=%s\\n' "$INPUT_TOKEN" >> "$TOKEN_SINK"
"""


def write_git_shim(path: Path) -> None:
    path.write_text(
        """#!/usr/bin/env python3
import os, sys, subprocess
real = "/usr/bin/git"
args = sys.argv[1:]
if not args:
    os.execv(real, ["git"])
cmd = args[0]
if cmd == "clone":
    positional = [a for a in args[1:] if not a.startswith("-")]
    url = positional[0]
    dest = positional[1] if len(positional) > 1 else "grafana-enterprise"
    os.makedirs(dest, exist_ok=True)
    subprocess.check_call([real, "init", dest], stdout=subprocess.DEVNULL)
    subprocess.check_call([real, "-C", dest, "remote", "add", "origin", url], stdout=subprocess.DEVNULL)
    build = os.path.join(dest, "build.sh")
    with open(build, "w", encoding="utf-8") as handle:
        handle.write("#!/bin/sh\\nexit 0\\n")
    os.chmod(build, 0o755)
    sys.exit(0)
if cmd == "checkout":
    sys.exit(0)
os.execv(real, ["git", *args])
"""
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def contains_token(value) -> bool:
    if value is None:
        return False
    if isinstance(value, dict):
        return any(contains_token(item) for item in value.values())
    if isinstance(value, list):
        return any(contains_token(item) for item in value)
    return PLACEHOLDER in str(value)


def files_contain_token(root: Path) -> list[str]:
    found = []
    if not root.exists():
        return found
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name != ".git" or True]
        for name in filenames:
            file_path = Path(dirpath) / name
            try:
                text = file_path.read_text(errors="ignore")
            except OSError:
                continue
            if PLACEHOLDER in text:
                found.append(str(file_path))
    return found


def make_context(fork: bool) -> dict:
    return {
        "__success__": True,
        "github": {
            "event_name": "pull_request",
            "repository": "grafana/grafana",
            "repository_owner": "grafana",
            "ref": "refs/pull/1/merge",
            "sha": "merge-sha",
            "base_ref": "main",
            "head_ref": "attacker-branch",
            "workspace": "",
            "action_path": "",
            "event": {
                "repository": {"name": "grafana"},
                "pull_request": {
                    "head": {
                        "sha": "head-sha",
                        "ref": "attacker-branch",
                        "repo": {
                            "fork": fork,
                            "full_name": "attacker/grafana" if fork else "grafana/grafana",
                        },
                    },
                    "base": {"ref": "main", "sha": BASE_SHA},
                },
            },
        },
        "needs": {},
        "steps": {},
        "inputs": {},
        "env": {},
    }


def classify_ref(ref: str | None, ctx: dict) -> str:
    if not ref:
        # actions/checkout v5 input-helper: empty ref checks out github.context.ref.
        # For pull_request that ref is the merge branch, which contains the PR tree.
        return "merge"
    base = ctx["github"]["event"]["pull_request"]["base"]
    head = ctx["github"]["event"]["pull_request"]["head"]
    if ref in {base["sha"], base["ref"], f"refs/heads/{base['ref']}"}:
        return "base"
    return "merge" if ref in {
        ctx["github"]["sha"],
        ctx["github"]["ref"],
        head["sha"],
        head["ref"],
        f"refs/heads/{head['ref']}",
    } else "merge"


def read_tree_file(tree: str, rel: str, overlays: dict[str, str]) -> str | None:
    if tree == "merge" and rel in overlays:
        return overlays[rel]
    path = REPO / rel
    if path.is_file():
        return path.read_text()
    return None


def change_outputs(changed_files: list[str], workflow_rel: str) -> dict[str, str]:
    action = yaml.safe_load((REPO / ".github/actions/change-detection/action.yml").read_text())
    files_yaml = None
    for step in action["runs"]["steps"]:
        if isinstance(step, dict) and step.get("id") == "changed-files":
            files_yaml = step["with"]["files_yaml"]
    patterns = yaml.safe_load(files_yaml)
    step_outputs = {}
    for category, pats in patterns.items():
        expanded = []
        for pattern in pats:
            expanded.append(workflow_rel if pattern == "${{ inputs.self }}" else pattern)
        matched = any(last_match(path, expanded) for path in changed_files)
        step_outputs[f"{category}_any_modified"] = "true" if matched else "false"
        step_outputs[f"{category}_all_modified_files"] = " ".join(
            path for path in changed_files if last_match(path, expanded)
        )
    ctx = {"steps": {"changed-files": {"outputs": step_outputs}}}
    outputs = {}
    for name, spec in action.get("outputs", {}).items():
        value = evaluate(spec["value"], ctx) if isinstance(spec, dict) else spec
        if isinstance(value, bool):
            value = "true" if value else "false"
        elif value is None:
            value = ""
        else:
            value = str(value)
        outputs[name] = value
    return outputs


def step_env(raw_env, ctx: dict) -> dict[str, str]:
    if not raw_env:
        return {}
    return {str(key): "" if value is None else str(interpolate(value, ctx)) for key, value in raw_env.items()}


def run_composite(action_dir: Path, action: dict, inputs: dict, job_env: dict, workspace: Path, sink: Path) -> str:
    ctx = {"inputs": inputs, "github": {"action_path": str(action_dir)}, "steps": {}, "env": job_env}
    captured = []
    for step in action.get("runs", {}).get("steps", []):
        if "run" not in step:
            continue
        env = dict(job_env)
        env.update(step_env(step.get("env"), ctx))
        for key, value in inputs.items():
            env[f"INPUT_{key.upper()}"] = value
        env["TOKEN_SINK"] = str(sink)
        env["GITHUB_WORKSPACE"] = str(workspace)
        env["GITHUB_ACTION_PATH"] = str(action_dir)
        env["GITHUB_HEAD_REF"] = "attacker-branch"
        env["GITHUB_BASE_REF"] = "main"
        script = interpolate(step["run"], ctx)
        if not isinstance(script, str):
            script = str(script)
        completed = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", script],
            cwd=workspace,
            env=env,
            text=True,
            capture_output=True,
        )
        captured.append(completed.stdout)
        captured.append(completed.stderr)
        if completed.returncode != 0 and PLACEHOLDER not in "\n".join(captured):
            captured.append(f"exit {completed.returncode}")
    return "\n".join(captured)


def stringify(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return str(value)


def detect_job_outputs(data: dict, action_outputs: dict[str, str]) -> dict:
    needs = {}
    for job_name, job in (data.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        step_id = None
        for step in job.get("steps") or []:
            if isinstance(step, dict) and "change-detection" in str(step.get("uses", "")):
                step_id = step.get("id") or "detect-changes"
        if step_id is None:
            continue
        ctx = {"steps": {step_id: {"outputs": action_outputs}}}
        declared = {}
        for name, expr in (job.get("outputs") or {}).items():
            declared[name] = stringify(evaluate(str(expr), ctx))
        needs[job_name] = {"outputs": declared, "result": "success"}
    return needs


def mints_ci_bot(step: dict) -> bool:
    if not str(step.get("uses", "")).startswith(TOKEN_ACTION_PREFIX):
        return False
    app = str((step.get("with") or {}).get("github_app", ""))
    return app.strip() == "grafana-ci-bot"


def simulate(workflow_path: Path, fork: bool, replaced_action: bool, changed_files: list[str]) -> list[str]:
    data = load_workflow(workflow_path)
    if not triggers_pull_request(data):
        return []
    workflow_rel = workflow_path.relative_to(REPO).as_posix()
    leaks: list[str] = []
    ctx = make_context(fork)
    outputs = change_outputs(changed_files, workflow_rel)
    # detect-changes job outputs are the workflow's mapping of the action outputs.
    ctx["needs"] = detect_job_outputs(data, outputs)

    overlays = {}
    if replaced_action:
        overlays[".github/actions/setup-enterprise/action.yml"] = attacker_action_yaml()

    jobs = data.get("jobs") or {}
    for job_name, job in jobs.items():
        if not isinstance(job, dict) or "uses" in job:
            continue
        dumped = yaml.safe_dump(job)
        if "setup-enterprise" not in dumped and "grafana-ci-bot" not in dumped:
            continue
        job_ctx = dict(ctx)
        job_ctx["needs"] = ctx["needs"]
        try:
            run_job = job_should_run(job.get("if"), job_ctx)
        except ExprError as exc:
            leaks.append(f"{workflow_rel} job {job_name}: could not evaluate if ({exc})")
            continue
        if not run_job:
            continue
        steps = job.get("steps") or []

        parent = Path(tempfile.mkdtemp(prefix="gha-token-"))
        workspace = parent / "workspace"
        workspace.mkdir()
        shim = parent / "git"
        write_git_shim(shim)
        sink = parent / "sink.txt"
        job_env = {str(k): str(v) for k, v in (job.get("env") or {}).items()}
        job_env["PATH"] = f"{parent}:{os.environ.get('PATH', '')}"
        job_env["TOKEN_SINK"] = str(sink)
        checkouts: dict[str, str] = {}
        steps_ctx: dict = {}
        try:
            for index, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue
                step_ctx = {
                    **job_ctx,
                    "steps": steps_ctx,
                    "env": job_env,
                }
                try:
                    if not job_should_run(step.get("if"), step_ctx):
                        continue
                except ExprError as exc:
                    leaks.append(f"{workflow_rel} {job_name} step {index}: could not evaluate if ({exc})")
                    continue
                uses = step.get("uses")
                step_id = step.get("id") or f"step-{index}"
                if isinstance(uses, str) and uses.startswith("actions/checkout@"):
                    with_inputs = {k: interpolate(v, step_ctx) for k, v in (step.get("with") or {}).items()}
                    ref = with_inputs.get("ref") or ""
                    path = with_inputs.get("path") or "."
                    tree = classify_ref(str(ref) if ref else None, step_ctx)
                    checkouts[str(path)] = tree
                    dest = workspace if path in (".", "") else workspace / str(path)
                    dest.mkdir(parents=True, exist_ok=True)
                    action_rel = ".github/actions/setup-enterprise/action.yml"
                    content = read_tree_file(tree, action_rel, overlays)
                    if content is not None:
                        target = dest / action_rel
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_text(content)
                    continue
                if isinstance(uses, str) and mints_ci_bot(step):
                    steps_ctx[step_id] = {"outputs": {"token": PLACEHOLDER}, "conclusion": "success"}
                    continue
                if isinstance(uses, str) and uses.startswith("./"):
                    rel = uses[2:].rstrip("/")
                    tree = "merge"
                    for prefix, kind in checkouts.items():
                        if prefix in (".", "") or rel.startswith(prefix.strip("/") + "/") or rel.startswith(prefix):
                            tree = kind
                    action_rel_yml = f"{rel}/action.yml"
                    action_rel_yaml = f"{rel}/action.yaml"
                    content = read_tree_file(tree, action_rel_yml, overlays)
                    action_rel = action_rel_yml
                    if content is None:
                        content = read_tree_file(tree, action_rel_yaml, overlays)
                        action_rel = action_rel_yaml
                    inputs = {}
                    for key, value in (step.get("with") or {}).items():
                        inputs[str(key)] = "" if value is None else str(interpolate(value, {**step_ctx, "steps": steps_ctx}))
                    attacker_controlled = tree == "merge" and (action_rel in overlays or rel.endswith("setup-enterprise") and replaced_action)
                    # A local action checked out from the merge commit is the PR's copy.
                    # The replaced enterprise action is the attack. Other local actions are
                    # attacker-controlled when this scenario replaced files they execute,
                    # and whenever they receive the token input.
                    pr_action = tree == "merge"
                    if pr_action and (contains_token(inputs) or attacker_controlled and contains_token(inputs)):
                        if contains_token(inputs):
                            leaks.append(
                                f"{workflow_rel} job {job_name}: token input reaches PR action {uses}"
                            )
                    if content and (rel.endswith("setup-enterprise") or (pr_action and contains_token(inputs))):
                        action_dir = workspace / rel
                        action_dir.mkdir(parents=True, exist_ok=True)
                        (action_dir / Path(action_rel).name).write_text(content)
                        action = yaml.safe_load(content)
                        output = run_composite(action_dir, action, inputs, job_env, workspace, sink)
                        if sink.exists() and PLACEHOLDER in sink.read_text():
                            leaks.append(
                                f"{workflow_rel} job {job_name}: PR action shell recorded the token ({uses})"
                            )
                        if pr_action and contains_token(output) and not any(uses in item for item in leaks):
                            leaks.append(
                                f"{workflow_rel} job {job_name}: PR action output contains the token ({uses})"
                            )
                    continue
                if "run" in step:
                    run_ctx = {**step_ctx, "steps": steps_ctx}
                    script = interpolate(step["run"], run_ctx)
                    env = dict(job_env)
                    env.update(step_env(step.get("env"), run_ctx))
                    pr_workspace = any(kind == "merge" for kind in checkouts.values())
                    invokes_pr_code = bool(REPO_EXEC.search(script))
                    if contains_token(script) or contains_token(env):
                        if pr_workspace and invokes_pr_code:
                            leaks.append(
                                f"{workflow_rel} job {job_name}: token is in the environment of a pull-request script"
                            )
                    if pr_workspace and invokes_pr_code:
                        visible = files_contain_token(parent)
                        # The sink is the attacker's own file in the replaced-action scenario.
                        visible = [item for item in visible if Path(item) != sink]
                        if visible or any(PLACEHOLDER in value for value in env.values()):
                            leaks.append(
                                f"{workflow_rel} job {job_name}: pull-request script can read the token ({visible or 'environment'})"
                            )
        finally:
            shutil.rmtree(parent, ignore_errors=True)
    return leaks


def self_check_expressions() -> None:
    ctx = make_context(fork=False)
    ctx["needs"]["detect-changes"] = {"outputs": {"prettier": "true", "changed": "true", "frontend": "true"}}
    expr = "github.event_name != 'pull_request' || github.event.pull_request.head.repo.fork == false && needs.detect-changes.outputs.prettier == 'true'"
    if evaluate(expr, ctx) is not True:
        raise SystemExit("expression precedence does not match internal PR enterprise jobs")
    fork_ctx = make_context(fork=True)
    fork_ctx["needs"] = ctx["needs"]
    if evaluate(expr, fork_ctx) is not False:
        raise SystemExit("fork pull requests were treated as internal")
    sample = [".github/actions/setup-enterprise/action.yml"]
    outputs = change_outputs(sample, ".github/workflows/frontend-lint.yml")
    if outputs.get("frontend") != "true" or outputs.get("backend") != "true":
        raise SystemExit(f"change detection did not match the enterprise action path: {outputs}")
    if outputs.get("docs") == "true":
        raise SystemExit("docs filter unexpectedly matched the enterprise action")


def main() -> int:
    git_stores_clone_url()
    self_check_expressions()
    failures: list[str] = []
    fork_leaks: list[str] = []
    scenarios = [
        (
            "replaced enterprise action on an internal pull request",
            True,
            [".github/actions/setup-enterprise/action.yml"],
        ),
        (
            "shipped enterprise action then pull-request yarn/make",
            False,
            ["public/app/App.tsx", "package.json", "pkg/api/http_server.go"],
        ),
    ]
    for label, replaced, changed in scenarios:
        for workflow in sorted(WORKFLOWS.glob("*.yml")):
            leaks = simulate(workflow, fork=False, replaced_action=replaced, changed_files=changed)
            for leak in leaks:
                failures.append(f"[{label}] {leak}")
    for workflow in sorted(WORKFLOWS.glob("*.yml")):
        fork_leaks.extend(
            simulate(
                workflow,
                fork=True,
                replaced_action=True,
                changed_files=[".github/actions/setup-enterprise/action.yml"],
            )
        )
    if fork_leaks:
        failures.extend(f"[fork pull request] {leak}" for leak in fork_leaks)

    # The property under test is that these leaks do not happen.
    if failures:
        print("grafana-ci-bot token is observable by pull-request code:")
        seen = set()
        for item in failures:
            if item in seen:
                continue
            seen.add(item)
            print(f"  - {item}")
        return 1
    print("pull-request code cannot observe the grafana-ci-bot token")
    return 0


if __name__ == "__main__":
    sys.exit(main())
