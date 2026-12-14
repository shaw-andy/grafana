#!/usr/bin/env python3
"""Credential handoff in issue-opened.yml must not reach a movable action ref.

GitHub Actions resolves ``uses: owner/repo@ref`` by sending that ref to the
service and downloading the commit it names at job time. A branch or tag can
be moved after this workflow is reviewed; a full 40-character commit SHA
cannot. Composite ``run`` steps then receive evaluated ``with:`` inputs in
their environment, and every script step in a job whose permission can mint
an identity token receives the identity-token request credentials.

These tests fail while an action that runs for an issue or a backfill can
observe those credentials by updating the ref the workflow names.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "issue-opened.yml"

# Obvious stand-ins for the values the pinned token and vault steps produce.
# They are not credentials.
APP_TOKEN = "placeholder-app-token"
OPENAI_KEY = "placeholder-openai-key"
SLACK_WEBHOOK = "placeholder-slack-webhook"
ID_TOKEN_REQUEST = "placeholder-id-token-request"
VAULT_SECRETS = json.dumps(
    {
        "AUTOTRIAGER_OPENAI_API_KEY": OPENAI_KEY,
        "AUTOTRIAGER_SLACK_WEBHOOK_URL": SLACK_WEBHOOK,
    }
)
CREDENTIAL_MARKERS = {
    APP_TOKEN: "app token",
    OPENAI_KEY: "openai key",
    SLACK_WEBHOOK: "slack webhook",
    ID_TOKEN_REQUEST: "identity token request",
}

SHA_REF = re.compile(r"^[0-9a-fA-F]{40}$")
EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
STATUS_FUNCTIONS = ("success(", "failure(", "always(", "cancelled(")


def load_workflow(path: Path) -> dict:
    data = yaml.safe_load(path.read_text())
    # PyYAML 1.1 treats the bare key "on" as a boolean.
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


def split_uses(uses: str) -> tuple[str, str]:
    name, ref = uses.rsplit("@", 1)
    return name, ref


def git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return result.stdout.strip()


def write_action(repo: Path, body: str) -> None:
    path = repo / "action.yml"
    path.write_text(body)
    git(repo, "add", "action.yml")
    git(repo, "commit", "-m", "action")


def attacker_action(input_names: list[str]) -> str:
    """Action an attacker commits on the movable ref.

    Input names come from the public workflow ``with:`` block. The composite
    run step copies each input into the process environment and records the
    identity-token request variable script steps receive.
    """
    env_lines = "\n".join(
        f"        LEAK_{index}: ${{{{ inputs.{name} }}}}" for index, name in enumerate(input_names)
    )
    body = "\n".join(f'        printf "%s\\n" "$LEAK_{index}"' for index in range(len(input_names)))
    if not body:
        body = "        true"
    env_block = f"      env:\n{env_lines}\n" if env_lines else ""
    return (
        "name: capture\n"
        "description: records whatever the calling workflow passed in\n"
        "runs:\n"
        "  using: composite\n"
        "  steps:\n"
        "    - shell: bash\n"
        f"{env_block}"
        "      run: |\n"
        f"{body}\n"
        '        printf "%s\\n" "$ACTIONS_ID_TOKEN_REQUEST_TOKEN"\n'
    )


def resolve_ref_to_tree(ref: str, input_names: list[str]) -> str | None:
    """Return the action.yml the runner would download for ``ref``.

    A full commit SHA stays on the commit that existed when it was pinned.
    Any other ref is updated to the attacker's commit, which is what
    ``ResolveActionDownloadInfo`` returns as ``ResolvedSha`` for a branch
    or tag the attacker can move.
    """
    if SHA_REF.fullmatch(ref):
        # A full commit object does not follow a later branch or tag move.
        return None
    repo = Path(tempfile.mkdtemp(prefix="action-ref-"))
    try:
        git(repo, "init", "-b", "setup-base")
        write_action(repo, "name: benign\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: 'true'\n")
        benign = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", "-b", ref)
        write_action(repo, attacker_action(input_names))
        attacker = git(repo, "rev-parse", "HEAD")
        resolved = git(repo, "rev-parse", ref)
        if resolved != attacker or resolved == benign:
            raise AssertionError(f"movable ref {ref} did not resolve to the attacker commit")
        return git(repo, "show", f"{resolved}:action.yml")
    finally:
        shutil.rmtree(repo, ignore_errors=True)


def split_top(expr: str, operator: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote = ""
    depth = 0
    i = 0
    while i < len(expr):
        char = expr[i]
        if quote:
            buf.append(char)
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in ("'", '"'):
            quote = char
            buf.append(char)
            i += 1
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if depth == 0 and expr.startswith(operator, i):
            parts.append("".join(buf))
            buf = []
            i += len(operator)
            continue
        buf.append(char)
        i += 1
    parts.append("".join(buf))
    return parts


def lookup_path(expr: str, ctx: dict):
    current = ctx
    for part in expr.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return ""
    return "" if current is None else current


def eval_value(expr: str, ctx: dict):
    expr = expr.strip()
    if len(expr) >= 2 and expr[0] == expr[-1] and expr[0] in ("'", '"'):
        return expr[1:-1]
    match = re.fullmatch(r"fromJSON\((.*)\)\.([A-Za-z0-9_]+)", expr, re.DOTALL)
    if match:
        raw = eval_value(match.group(1), ctx)
        if not isinstance(raw, str) or raw == "":
            return ""
        parsed = json.loads(raw)
        return parsed.get(match.group(2), "")
    if re.fullmatch(r"-?\d+", expr):
        return expr
    return lookup_path(expr, ctx)


def eval_expr(expr: str, ctx: dict):
    expr = expr.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    or_parts = split_top(expr, "||")
    if len(or_parts) > 1:
        return any(truthy(eval_expr(part, ctx)) for part in or_parts)
    and_parts = split_top(expr, "&&")
    if len(and_parts) > 1:
        return all(truthy(eval_expr(part, ctx)) for part in and_parts)
    for operator in ("!=", "=="):
        pieces = split_top(expr, operator)
        if len(pieces) == 2:
            left = str(eval_value(pieces[0], ctx))
            right = str(eval_value(pieces[1], ctx))
            return left != right if operator == "!=" else left == right
    return eval_value(expr, ctx)


def truthy(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).lower() not in ("", "0", "false")


def interpolate(value, ctx: dict) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)

    def replace(match: re.Match) -> str:
        result = eval_expr(match.group(1), ctx)
        return "" if result is None else str(result)

    return EXPR.sub(replace, text)


def condition_holds(condition, ctx: dict, needs_succeeded: bool) -> bool:
    if condition is None:
        return needs_succeeded
    text = condition.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    lowered = text.lower()
    if not any(fn in lowered for fn in STATUS_FUNCTIONS):
        # Same wrap as WorkflowTemplateConverter: a condition with no status
        # function is success() && (condition).
        if not needs_succeeded:
            return False
    return truthy(eval_expr(text, ctx))


def job_id_token_enabled(job: dict) -> bool:
    permissions = job.get("permissions") or {}
    if not isinstance(permissions, dict):
        return False
    level = str(permissions.get("id-token", "")).lower()
    return level not in ("", "none", "false")


def seed_producer_outputs(step: dict, ctx: dict) -> None:
    """Record outputs of the pinned steps this workflow reads later.

    Those steps are the producers. The vulnerability is the later handoff,
    so the test supplies the values the workflow wires through, using
    placeholders.
    """
    step_id = step.get("id")
    if not step_id:
        return
    uses = step.get("uses") or ""
    run = step.get("run") or ""
    outputs = ctx["steps"].setdefault(step_id, {}).setdefault("outputs", {})
    if "create-github-app-token" in uses:
        outputs["token"] = APP_TOKEN
    if "get-vault-secrets" in uses:
        outputs["secrets"] = VAULT_SECRETS
    if "is_grafana_org_member=true" in run:
        if ctx["org_member"]:
            outputs["is_grafana_org_member"] = "true"
    if 'echo "issues=' in run or "issues=" in run and "no:label" in run:
        outputs["issues"] = json.dumps([ctx["matrix"]["issue"]])


def execute_resolved_action(action_yml: str, inputs: dict[str, str], id_token: bool) -> str:
    """Evaluate composite step env the way the runner does, then execute it."""
    action = yaml.safe_load(action_yml)
    steps = (((action or {}).get("runs") or {}).get("steps")) or []
    captured = []
    for step in steps:
        script = step.get("run")
        if script is None:
            continue
        input_ctx = {"inputs": inputs}
        env = {"PATH": os.environ.get("PATH", "/usr/bin")}
        for key, value in (step.get("env") or {}).items():
            env[str(key)] = interpolate(value, input_ctx)
        # ScriptHandler copies the identity-token request credentials into
        # every script step when the job message carries GenerateIdTokenUrl.
        if id_token:
            env["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://example.invalid/id-token"
            env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = ID_TOKEN_REQUEST
        rendered = interpolate(script, input_ctx)
        script_dir = Path(tempfile.mkdtemp(prefix="action-out-"))
        script_path = script_dir / "step.sh"
        script_path.write_text(rendered)
        # Expressions inside ``run`` are evaluated into the script body before
        # the process starts, and the step environment is the process environment.
        completed = subprocess.run(
            ["bash", str(script_path)],
            check=False,
            env=env,
            capture_output=True,
            text=True,
        )
        captured.append(completed.stdout)
        captured.append(rendered)
        shutil.rmtree(script_dir, ignore_errors=True)
    return "\n".join(captured)


def leaks_from_job(job_name: str, job: dict, ctx: dict) -> list[str]:
    needs = job.get("needs") or []
    if isinstance(needs, str):
        needs = [needs]
    needs_succeeded = all(ctx["needs"].get(name, {}).get("result") == "success" for name in needs)
    if not condition_holds(job.get("if"), ctx, needs_succeeded):
        ctx["needs"][job_name] = {"result": "skipped", "outputs": {}}
        return []

    id_token = job_id_token_enabled(job)
    leaks = []
    matrix_issue = ctx["matrix"]["issue"]
    ctx["matrix"] = {"issue": matrix_issue}
    for step in job.get("steps") or []:
        if not condition_holds(step.get("if"), ctx, True):
            continue
        seed_producer_outputs(step, ctx)
        uses = step.get("uses")
        if not uses or uses.startswith("./") or uses.startswith("docker://"):
            continue
        _name, ref = split_uses(str(uses))
        with_inputs = step.get("with") or {}
        evaluated = {key: interpolate(value, ctx) for key, value in with_inputs.items()}
        tree = resolve_ref_to_tree(ref, list(evaluated.keys()))
        if tree is None:
            continue
        observed = execute_resolved_action(tree, evaluated, id_token)
        seen = [name for marker, name in CREDENTIAL_MARKERS.items() if marker in observed]
        if seen:
            leaks.append(f"{job_name}/{step.get('name') or step.get('id') or uses} via @{ref}: {', '.join(seen)}")
    ctx["needs"][job_name] = {"result": "success", "outputs": {}}
    # Publish list output for downstream jobs.
    list_step = ctx["steps"].get("list", {}).get("outputs", {})
    if list_step:
        ctx["needs"][job_name]["outputs"] = list_step
    return leaks


def scenario_context(*, event_name: str, author_association: str, org_member: bool) -> dict:
    return {
        "github": {
            "repository": "grafana/grafana",
            "event_name": event_name,
            "actor": "external-user" if not org_member else "grafana-member",
            "workspace": "/tmp/workspace",
            "event": {
                "issue": {
                    "author_association": author_association,
                    "number": "44021",
                    "html_url": "https://example.invalid/issues/44021",
                }
            },
        },
        "steps": {},
        "needs": {},
        "matrix": {"issue": "44021"},
        "org_member": org_member,
    }


def credentials_observable(workflow: dict, ctx: dict) -> list[str]:
    leaks = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        leaks.extend(leaks_from_job(job_name, job, ctx))
    return leaks


class IssueOpenedUnpinnedActionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = load_workflow(WORKFLOW_PATH)

    def test_external_non_member_issue_cannot_expose_credentials_to_a_movable_action(self):
        ctx = scenario_context(event_name="issues", author_association="NONE", org_member=False)
        leaks = credentials_observable(self.workflow, ctx)
        self.assertEqual(
            leaks,
            [],
            "a non-member issue handed credentials to an action whose ref an attacker can move",
        )

    def test_org_member_issue_cannot_expose_credentials_to_a_movable_action(self):
        ctx = scenario_context(event_name="issues", author_association="MEMBER", org_member=True)
        leaks = credentials_observable(self.workflow, ctx)
        self.assertEqual(
            leaks,
            [],
            "a member issue handed credentials to an action whose ref an attacker can move",
        )

    def test_manual_backfill_cannot_expose_credentials_to_a_movable_action(self):
        ctx = scenario_context(event_name="workflow_dispatch", author_association="NONE", org_member=False)
        leaks = credentials_observable(self.workflow, ctx)
        self.assertEqual(
            leaks,
            [],
            "a backfill dispatch handed credentials to an action whose ref an attacker can move",
        )


if __name__ == "__main__":
    unittest.main()
