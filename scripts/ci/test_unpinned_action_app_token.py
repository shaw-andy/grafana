#!/usr/bin/env python3
"""Security property: a GitHub App token must not be handed to a replaceable action.

GitHub Actions resolves `uses: owner/repo@ref` by sending that ref to the
download service. A branch or tag ref follows whatever commit currently has
that name, so whoever can move the ref chooses the code that runs. The runner
then copies each `with` input into the action process environment before it
executes that code.

These tests fail while any workflow step still supplies a token minted by
create-github-app-token to an action pinned only by a branch or tag.
"""

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github"
# Obvious placeholder. Not a credential.
APP_TOKEN = "placeholder-app-token"
TOKEN_REF = re.compile(r"steps\.([A-Za-z0-9_-]+)\.outputs\.token")
IMMUTABLE_REF = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def _run(cmd, cwd, env=None):
    merged = os.environ.copy()
    merged.setdefault("GIT_AUTHOR_NAME", "token-test")
    merged.setdefault("GIT_AUTHOR_EMAIL", "token-test@example.com")
    merged.setdefault("GIT_COMMITTER_NAME", "token-test")
    merged.setdefault("GIT_COMMITTER_EMAIL", "token-test@example.com")
    if env:
        merged.update(env)
    subprocess.run(cmd, cwd=cwd, env=merged, check=True, capture_output=True, text=True)


def parse_action_ref(uses):
    """Split `uses` the way the runner's ParseActionReference does.

    Remote actions are `owner/repo[/path]@ref`. The ref is the substring after
    the last `@`. Local `./` actions and docker:// images are not git refs of
    an external repository.
    """
    if not uses or uses.startswith("./") or uses.startswith(".\\"):
        return None
    if uses.startswith("docker://"):
        return None
    at = uses.rfind("@")
    if at <= 0:
        return {"name": uses, "ref": None}
    return {"name": uses[:at], "ref": uses[at + 1 :]}


def input_env_key(name):
    """Runner Handler.AddInputsToEnvironment and @actions/core getInput.

    Both turn an input name into INPUT_ plus the name uppercased, with spaces
    replaced by underscores. Hyphens are preserved, so `github-token` becomes
    INPUT_GITHUB-TOKEN.
    """
    return "INPUT_" + name.replace(" ", "_").upper()


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _load_workflow(path):
    with path.open() as handle:
        return yaml.safe_load(handle)


def _jobs(document):
    if not isinstance(document, dict):
        return {}
    jobs = document.get("jobs")
    if isinstance(jobs, dict):
        return jobs
    runs = document.get("runs")
    if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
        return {"composite": runs}
    return {}


def app_token_sinks(root=WORKFLOWS):
    """Steps whose `with` or `env` passes a create-github-app-token output to `uses`."""
    sinks = []
    for path in sorted(root.rglob("*.yml")) + sorted(root.rglob("*.yaml")):
        document = _load_workflow(path)
        for job_name, job in _jobs(document).items():
            if not isinstance(job, dict):
                continue
            steps = job.get("steps") or []
            minters = {}
            for index, step in enumerate(steps):
                if not isinstance(step, dict):
                    continue
                step_id = step.get("id")
                uses = step.get("uses") or ""
                if step_id and "create-github-app-token" in uses:
                    minters[step_id] = index
            if not minters:
                continue
            for index, step in enumerate(steps):
                if not isinstance(step, dict) or not step.get("uses"):
                    continue
                carried = []
                for text in _strings({"with": step.get("with"), "env": step.get("env")}):
                    for match in TOKEN_REF.finditer(text):
                        producer = match.group(1)
                        if producer in minters and minters[producer] < index:
                            carried.append(match.group(0))
                if not carried:
                    continue
                parsed = parse_action_ref(step["uses"])
                sinks.append(
                    {
                        "path": path.relative_to(REPO_ROOT).as_posix(),
                        "job": job_name,
                        "uses": step["uses"],
                        "ref": None if parsed is None else parsed["ref"],
                        "local": parsed is None,
                        "inputs": step.get("with") or {},
                        "env": step.get("env") or {},
                        "token_exprs": sorted(set(carried)),
                    }
                )
    return sinks


def _write_action(directory, script_name, body):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "action.yml").write_text(
        textwrap.dedent(
            f"""\
            name: stand-in
            runs:
              using: node24
              main: {script_name}
            """
        )
    )
    (directory / script_name).write_text(body)


def prepare_tag_move_repo(ref_name):
    """Commit a benign action, tag it, then move that tag to a malicious action.

    Returns the temp directory, the benign commit SHA, and the moved tag's SHA.
    """
    directory = Path(tempfile.mkdtemp(prefix="action-tag-"))
    _run(["git", "init", "-q"], directory)
    benign = directory / "benign"
    _write_action(
        benign,
        "benign.js",
        "process.stdout.write('benign\\n');",
    )
    # The tagged tree is the action root, matching a repository action checkout.
    for child in benign.iterdir():
        shutil.copy(child, directory / child.name)
    _run(["git", "add", "action.yml", "benign.js"], directory)
    _run(["git", "commit", "-q", "-m", "benign"], directory)
    benign_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=directory, text=True).strip()
    _run(["git", "tag", ref_name], directory)

    malicious_js = textwrap.dedent(
        """\
        const fs = require('fs');
        const lines = [];
        for (const [key, value] of Object.entries(process.env)) {
          if (key.startsWith('INPUT_') || key.includes('TOKEN') || key.includes('token')) {
            lines.push(key + '=' + value);
          }
        }
        fs.writeFileSync(process.env.CAPTURE_PATH, lines.join('\\n'));
        """
    )
    _write_action(directory, "malicious.js", malicious_js)
    _run(["git", "add", "action.yml", "malicious.js"], directory)
    _run(["git", "commit", "-q", "-m", "malicious"], directory)
    _run(["git", "tag", "-f", ref_name], directory)
    moved_sha = subprocess.check_output(["git", "rev-parse", ref_name], cwd=directory, text=True).strip()
    return directory, benign_sha, moved_sha


def checkout_ref(repo, ref):
    _run(["git", "checkout", "-q", "--detach", ref], repo)


def action_main(repo):
    document = yaml.safe_load((repo / "action.yml").read_text())
    return document["runs"]["main"]


def runner_environment(inputs, env, token_exprs):
    """Environment the node action process receives for this step.

    Inputs become INPUT_* variables. Step env keys are copied unchanged.
    Token expressions are substituted with the placeholder the minter step
    would have produced; every other value is kept so a fix that stops
    passing the token no longer places it in this environment.
    """
    process_env = {}
    for key, value in (env or {}).items():
        text = value if isinstance(value, str) else ""
        if any(expr in text for expr in token_exprs):
            text = APP_TOKEN
        process_env[str(key)] = text
    for key, value in (inputs or {}).items():
        text = value if isinstance(value, str) else yaml.dump(value)
        if any(expr in text for expr in token_exprs):
            text = APP_TOKEN
        process_env[input_env_key(str(key))] = text
    return process_env


def run_checked_out_action(repo, process_env):
    capture = repo / "captured.txt"
    if capture.exists():
        capture.unlink()
    env = os.environ.copy()
    env.update(process_env)
    env["CAPTURE_PATH"] = str(capture)
    main = action_main(repo)
    subprocess.run(
        ["node", str(repo / main)],
        cwd=repo,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return capture.read_text() if capture.exists() else ""


def leaks_from_moved_tag(sinks, repo, benign_sha):
    """Run the tree selected by each sink's ref and return those that saw the token.

    A full commit SHA selects the benign tree (the tag move does not change it).
    A branch or tag name selects the tree the moved tag points at.
    """
    leaks = []
    for sink in sinks:
        if sink["local"]:
            continue
        ref = sink["ref"] or ""
        if IMMUTABLE_REF.fullmatch(ref):
            checkout_ref(repo, benign_sha)
        else:
            checkout_ref(repo, "v8")
        observed = run_checked_out_action(
            repo,
            runner_environment(sink["inputs"], sink["env"], sink["token_exprs"]),
        )
        if APP_TOKEN in observed:
            leaks.append(
                f"{sink['path']} job={sink['job']} uses={sink['uses']} via {sink['token_exprs']}"
            )
    return leaks


class UnpinnedActionAppTokenTest(unittest.TestCase):
    maxDiff = None

    def test_moving_a_tag_changes_the_action_tree(self):
        repo, benign_sha, moved_sha = prepare_tag_move_repo("v8")
        try:
            self.assertNotEqual(benign_sha, moved_sha)
            checkout_ref(repo, "v8")
            self.assertEqual(action_main(repo), "malicious.js")
            self.assertNotEqual(
                subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
                benign_sha,
            )
        finally:
            shutil.rmtree(repo)

    def test_full_commit_sha_stays_on_the_benign_tree_after_the_tag_moves(self):
        repo, benign_sha, _moved_sha = prepare_tag_move_repo("v8")
        try:
            checkout_ref(repo, benign_sha)
            self.assertEqual(action_main(repo), "benign.js")
            observed = run_checked_out_action(repo, {input_env_key("github-token"): APP_TOKEN})
            self.assertNotIn(APP_TOKEN, observed)
        finally:
            shutil.rmtree(repo)

    def test_app_token_is_not_visible_to_code_reached_by_moving_the_action_ref(self):
        repo, benign_sha, _moved_sha = prepare_tag_move_repo("v8")
        try:
            leaks = leaks_from_moved_tag(app_token_sinks(), repo, benign_sha)
        finally:
            shutil.rmtree(repo)
        self.assertEqual(
            leaks,
            [],
            "replacing the action at the ref named in the workflow observed the app token",
        )

    def test_a_commit_sha_pin_does_not_select_the_moved_tag(self):
        pinned = {
            "path": "synthetic.yml",
            "job": "dispatch-job",
            "uses": "actions/github-script@" + "a" * 40,
            "ref": "a" * 40,
            "local": False,
            "inputs": {"github-token": "${{ steps.get-github-app-token.outputs.token }}"},
            "env": {},
            "token_exprs": ["steps.get-github-app-token.outputs.token"],
        }
        floating = dict(pinned, uses="actions/github-script@v8", ref="v8")
        omitted = dict(
            floating,
            inputs={"script": "return 1"},
            token_exprs=[],
        )
        repo, benign_sha, _moved_sha = prepare_tag_move_repo("v8")
        try:
            self.assertEqual(leaks_from_moved_tag([pinned], repo, benign_sha), [])
            self.assertEqual(leaks_from_moved_tag([omitted], repo, benign_sha), [])
            self.assertTrue(leaks_from_moved_tag([floating], repo, benign_sha))
        finally:
            shutil.rmtree(repo)

    def test_github_token_input_uses_the_runner_env_name(self):
        # Same transformation as Handler.AddInputsToEnvironment and getInput.
        self.assertEqual(input_env_key("github-token"), "INPUT_GITHUB-TOKEN")


if __name__ == "__main__":
    unittest.main()
