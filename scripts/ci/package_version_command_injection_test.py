#!/usr/bin/env python3
"""Pull-request Docker builds must not execute a package.json version.

The version field is chosen by the pull request author. These workflows read it
and pass it into GNU make. The test feeds a version that is shell syntax and
fails if that syntax runs a command.

This file is expected to fail while that behavior is still present.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PACKAGE_JSON = REPO / "package.json"
BUILD_GO = REPO / ".github/actions/build-go/action.yml"
BUILD_TARGZ = REPO / ".github/actions/build-targz/action.yml"
VARIANTS = REPO / ".github/workflows/build-docker-variants.yml"
PR_BUILD = REPO / ".github/workflows/pr-build-grafana.yml"

# actions/runner ScriptHandlerHelpers default bash arguments.
BASH = ["/bin/bash", "--noprofile", "--norc", "-e", "-o", "pipefail"]
BUILD_NUMBER = "123456789"

# Expressions that are not the pull request version. They are fixed by the
# workflow file on the base branch; the runner's format() inserts these strings
# into the step before bash starts.
FIXED_EXPRESSIONS = {
    "inputs.os": "linux",
    "inputs.arch": "amd64",
    "inputs.arm": "",
    "inputs.arch-tag": "amd64",
    "inputs.tag-prefix": "",
    "inputs.build-number": BUILD_NUMBER,
    "inputs.commit": "",
    "github.run_id": BUILD_NUMBER,
    "matrix.tag-suffix": "",
    "matrix.slim": "false",
    "matrix.variant": "alpine",
    "matrix.artifact-glob": "dist/*.docker.tar.gz",
    "matrix.artifact-name-prefix": "artifacts-docker",
    "inputs.name": "linux-amd64",
    "inputs.frontend-artifact": "pr-frontend",
    "inputs.backend-artifact": "pr-backend",
}

VERSION_EXPRESSIONS = {
    "inputs.version",
    "inputs.build-version",
    "needs.setup.outputs.version",
    "steps.version.outputs.value",
    "steps.build.outputs.version",
    "needs.build-backend.outputs.version",
    "needs.build-source-targz.outputs.version",
}


def parse_github_output(text: str) -> dict[str, str]:
    """Parse a GITHUB_OUTPUT file the way the runner's EnvFileKeyValuePairs does.

    actions/runner src/Runner.Worker/FileCommandManager.cs, EnvFileKeyValuePairs,
    at 59540b3eb0fc69115cf94026fb3e68786b49af02. A single-line NAME=VALUE keeps
    everything after the first '='. A NAME<<DELIM block keeps the bytes up to
    the matching delimiter line.
    """
    result: dict[str, str] = {}
    index = 0
    length = len(text)

    def read_line(idx: int) -> tuple[str | None, str | None, int]:
        if idx >= length:
            return None, None, idx
        lf = text.find("\n", idx)
        if lf < 0:
            return text[idx:], None, length
        return text[idx:lf], "\n", lf + 1

    line, newline, index = read_line(index)
    while line is not None:
        if line != "":
            equals = line.find("=")
            heredoc = line.find("<<")
            if equals >= 0 and (heredoc < 0 or equals < heredoc):
                key, value = line.split("=", 1)
                if key == "":
                    raise RuntimeError(f"invalid output line {line!r}")
                result[key] = value
            elif heredoc >= 0 and (equals < 0 or heredoc < equals):
                key, delimiter = line.split("<<", 1)
                if key == "" or delimiter == "":
                    raise RuntimeError(f"invalid output delimiter {line!r}")
                start = index
                end = index
                temp, nl, index = read_line(index)
                while temp != delimiter:
                    if temp is None or nl is None:
                        raise RuntimeError(f"unterminated output value for {key}")
                    end = index - len(nl)
                    temp, nl, index = read_line(index)
                result[key] = text[start:end] if end > start else ""
            else:
                raise RuntimeError(f"invalid output line {line!r}")
        line, newline, index = read_line(index)
    return result


def extract_run_steps(path: Path) -> list[tuple[dict[str, str], str]]:
    """Return each step's env mapping and run script.

    Env may be written above or below `run` in the same list item. `run` is
    either a block scalar (`run: |`) or a single-line script.
    """
    lines = path.read_text().splitlines()
    steps: list[tuple[dict[str, str], str]] = []
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)-\s+\S", lines[index])
        if not match:
            index += 1
            continue
        dash_indent = len(match.group(1))
        block = [lines[index]]
        index += 1
        while index < len(lines):
            line = lines[index]
            if line.strip() == "":
                block.append(line)
                index += 1
                continue
            leading = len(line) - len(line.lstrip(" "))
            if leading <= dash_indent:
                break
            block.append(line)
            index += 1
        parsed = _parse_step(block)
        if parsed is not None:
            steps.append(parsed)
    return steps


def _parse_step(block: list[str]) -> tuple[dict[str, str], str] | None:
    key_indent = None
    for line in block[1:]:
        if line.strip():
            key_indent = len(line) - len(line.lstrip(" "))
            break
    if key_indent is None:
        return None
    script = None
    env: dict[str, str] = {}
    index = 0
    while index < len(block):
        stripped = block[index].lstrip(" ")
        leading = len(block[index]) - len(stripped)
        if leading != key_indent or not stripped:
            index += 1
            continue
        if stripped.startswith("run:"):
            rest = stripped[len("run:") :].strip()
            if rest in {"|", ">", "|-", ">-", "|+", ">+"}:
                index += 1
                body: list[str] = []
                while index < len(block):
                    line = block[index]
                    if line.strip() == "":
                        body.append("")
                        index += 1
                        continue
                    if len(line) - len(line.lstrip(" ")) <= key_indent:
                        break
                    body.append(line)
                    index += 1
                indents = [len(item) - len(item.lstrip(" ")) for item in body if item.strip()]
                cut = min(indents) if indents else 0
                script = "\n".join(item[cut:] if item.strip() else "" for item in body)
                continue
            script = rest
            index += 1
            continue
        if stripped == "env:" or stripped.startswith("env:"):
            index += 1
            while index < len(block):
                line = block[index]
                if line.strip() == "":
                    index += 1
                    continue
                if len(line) - len(line.lstrip(" ")) <= key_indent:
                    break
                name, separator, value = line.strip().partition(":")
                if separator:
                    env[name.strip()] = value.strip()
                index += 1
            continue
        index += 1
    if script is None:
        return None
    return env, script


def step_with(path: Path, anchor: str) -> tuple[dict[str, str], str]:
    matches = [(env, script) for env, script in extract_run_steps(path) if anchor in script]
    if len(matches) != 1:
        raise RuntimeError(f"{path} has {len(matches)} run steps containing {anchor!r}")
    return matches[0]


def resolve_token(expression: str, version: str, make_target: str) -> str:
    expression = expression.strip()
    if expression in VERSION_EXPRESSIONS:
        return version
    if expression == "matrix.make-target":
        return make_target
    if expression not in FIXED_EXPRESSIONS:
        raise RuntimeError(f"unhandled workflow expression {expression!r}")
    return FIXED_EXPRESSIONS[expression]


def splice(text: str, version: str, make_target: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return resolve_token(match.group(1), version, make_target)

    return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", replace, text)


def resolve_env(raw_env: dict[str, str], version: str, make_target: str) -> dict[str, str]:
    resolved = {}
    for key, value in raw_env.items():
        quoted = value
        if len(quoted) >= 2 and quoted[0] == quoted[-1] and quoted[0] in {"'", '"'}:
            quoted = quoted[1:-1]
        match = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", quoted)
        if match:
            resolved[key] = resolve_token(match.group(1), version, make_target)
        else:
            resolved[key] = splice(quoted, version, make_target)
    return resolved


def run_bash(script: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # --dry-run is not part of the workflow. GNU make still expands $(shell)
    # while reading the Makefile; recipe lines are replayed afterwards so a
    # backtick left in a recipe is not skipped.
    run_env = os.environ.copy()
    run_env.update(env)
    run_env["MAKEFLAGS"] = "--dry-run"
    output_to_delete = None
    if "GITHUB_OUTPUT" not in run_env:
        handle = tempfile.NamedTemporaryFile("w", delete=False)
        handle.close()
        run_env["GITHUB_OUTPUT"] = handle.name
        output_to_delete = handle.name
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as handle:
        handle.write(script)
        script_path = handle.name
    try:
        return subprocess.run(
            [*BASH, script_path],
            cwd=cwd,
            env=run_env,
            text=True,
            capture_output=True,
            timeout=90,
            check=False,
        )
    finally:
        os.unlink(script_path)
        if output_to_delete:
            os.unlink(output_to_delete)


def replay_recipe_lines(dry_run: str, marker: str, cwd: Path) -> None:
    """Run make's printed recipe lines with /bin/sh, make's recipe shell.

    docker, go, and the other build tools are stubbed so the replay does not
    compile Grafana. The stub is entered only after /bin/sh expands the line,
    which is when backticks and command substitutions in the recipe run.
    """
    logical: list[str] = []
    pending = ""
    for line in dry_run.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        pending += stripped
        logical.append(pending)
        pending = ""
    if pending:
        logical.append(pending)

    stub = Path(tempfile.mkdtemp(prefix="version-injection-stub-"))
    try:
        for name in ("go", "docker", "bash", "git", "yarn", "node", "npm", "python3"):
            program = stub / name
            program.write_text("#!/bin/sh\nexit 0\n")
            program.chmod(0o755)
        replay_env = os.environ.copy()
        replay_env.pop("MAKEFLAGS", None)
        replay_env["PATH"] = f"{stub}{os.pathsep}{replay_env.get('PATH', '')}"
        for line in logical:
            if marker not in line:
                continue
            subprocess.run(
                ["/bin/sh", "-c", line],
                cwd=cwd,
                env=replay_env,
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )
    finally:
        shutil.rmtree(stub, ignore_errors=True)


def variant_targets() -> list[str]:
    text = VARIANTS.read_text()
    targets = re.findall(r"(?m)^[ ]+make-target:\s*(\S+)\s*$", text)
    if not targets:
        raise RuntimeError("no make-target entries in build-docker-variants.yml")
    # One job per target. slim only changes a make argument, not the script.
    seen: list[str] = []
    for target in targets:
        if target not in seen:
            seen.append(target)
    return seen


def write_version(payload: str) -> bytes:
    original = PACKAGE_JSON.read_bytes()
    document = json.loads(original)
    document["version"] = payload
    PACKAGE_JSON.write_text(json.dumps(document) + "\n")
    return original


def output_from(step_file: Path, anchor: str, version: str, key: str, make_target: str) -> str:
    raw_env, script = step_with(step_file, anchor)
    output_file = tempfile.NamedTemporaryFile("w", delete=False)
    output_file.close()
    env = resolve_env(raw_env, version, make_target)
    env["GITHUB_OUTPUT"] = output_file.name
    # An omitted build-version input is an empty string, so the action reads
    # package.json. Callers that already resolved a version pass it here.
    if anchor.startswith("ver=$(") and "INPUT_VERSION" not in env:
        env["INPUT_VERSION"] = ""
    script = splice(script, version, make_target)
    completed = run_bash(script, env, REPO)
    text = Path(output_file.name).read_text()
    os.unlink(output_file.name)
    if completed.returncode != 0 and key not in parse_github_output(text or ""):
        raise Rejected(completed.stderr)
    parsed = parse_github_output(text)
    if key not in parsed:
        raise RuntimeError(
            f"{step_file} did not set {key}.\nstdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return parsed[key]


class Rejected(Exception):
    pass


def run_make_step(step_file: Path, anchor: str, version: str, make_target: str, marker: str) -> str:
    raw_env, script = step_with(step_file, anchor)
    env = resolve_env(raw_env, version, make_target)
    script = splice(script, version, make_target)
    # The variant script selects its target from the matrix expression.
    if "${{" in script:
        raise RuntimeError(f"unspliced expression left in {step_file}:\n{script}")
    completed = run_bash(script, env, REPO)
    if os.path.exists(marker):
        return completed.stdout
    replay_recipe_lines(completed.stdout, marker, REPO)
    return completed.stdout


def evaluate(name: str, payload: str, drive) -> str | None:
    marker_dir = tempfile.mkdtemp(prefix="version-injection-")
    marker = str(Path(marker_dir) / "pwned")
    payload = payload.replace("MARKER", marker)
    original = write_version(payload)
    version_file = REPO / "VERSION"
    version_existed = version_file.exists()
    try:
        try:
            drive(payload, marker)
        except Rejected:
            if os.path.exists(marker):
                return f"{name}: command ran before the workflow rejected the version"
            return None
        if os.path.exists(marker):
            return f"{name}: version {payload!r} executed a command"
        return None
    finally:
        PACKAGE_JSON.write_bytes(original)
        if not version_existed and version_file.exists():
            version_file.unlink()
        shutil.rmtree(marker_dir, ignore_errors=True)


def main() -> int:
    failures: list[str] = []

    def pr_test_docker_version(payload: str, _marker: str) -> str:
        # build-backend omits build-version, so the action reads package.json.
        return output_from(
            BUILD_GO,
            "ver=$(jq -r '.version' package.json",
            "",
            "value",
            "build-go",
        )

    def pr_build_version(payload: str, _marker: str) -> str:
        # The setup job writes VERSION, and the next step publishes that file.
        # Neither step invokes make; the image job consumes the published string.
        raw_env, script = step_with(PR_BUILD, "jq -r .version package.json | sed -s")
        completed = run_bash(splice(script, payload, "build-docker"), resolve_env(raw_env, payload, "build-docker"), REPO)
        if completed.returncode != 0:
            raise Rejected(completed.stderr)
        return output_from(
            PR_BUILD,
            'echo "version=$(cat VERSION)"',
            payload,
            "version",
            "build-docker",
        )

    shell_payload = "$(shell touch MARKER)"
    nested_payload = "$(shell printf '%s' '$(shell touch MARKER)')"
    backtick_payload = "`touch MARKER`"

    cases = []

    def add_make(name: str, payload: str, version_of, step_file: Path, anchor: str, make_target: str) -> None:
        def drive(payload_text: str, marker: str) -> None:
            version = version_of(payload_text, marker)
            if os.path.exists(marker):
                return
            run_make_step(step_file, anchor, version, make_target, marker)

        cases.append((name, payload, drive))

    for make_target in ["build-go", *variant_targets(), "build-targz"]:
        if make_target == "build-go":
            step_file, anchor = BUILD_GO, "make build-go"
        elif make_target == "build-targz":
            step_file, anchor = BUILD_TARGZ, "make build-targz"
        else:
            step_file, anchor = VARIANTS, "make ${{ matrix.make-target }}"
        add_make(
            f"pr-test-docker {make_target} $(shell)",
            shell_payload,
            pr_test_docker_version,
            step_file,
            anchor,
            make_target,
        )

    add_make(
        "pr-test-docker build-docker nested $(shell)",
        nested_payload,
        pr_test_docker_version,
        VARIANTS,
        "make ${{ matrix.make-target }}",
        "build-docker",
    )
    add_make(
        "pr-build-grafana build-docker $(shell)",
        shell_payload,
        pr_build_version,
        PR_BUILD,
        'DOCKER_TAG="grafana/grafana-image-tags:${TAG_VERSION}-amd64"',
        "build-docker",
    )

    for label, step_file, anchor, make_target in (
        ("build-go", BUILD_GO, "make build-go", "build-go"),
        ("build-targz", BUILD_TARGZ, "make build-targz", "build-targz"),
        ("variant build-docker", VARIANTS, "make ${{ matrix.make-target }}", "build-docker"),
        (
            "pr-build-grafana",
            PR_BUILD,
            'DOCKER_TAG="grafana/grafana-image-tags:${TAG_VERSION}-amd64"',
            "build-docker",
        ),
    ):
        version_of = pr_build_version if label == "pr-build-grafana" else pr_test_docker_version
        add_make(
            f"{label} backtick recipe",
            backtick_payload,
            version_of,
            step_file,
            anchor,
            make_target,
        )

    # Same-repo image job passes the setup output into build-go as build-version.
    def drive_input_version(payload_text: str, marker: str) -> None:
        version = pr_build_version(payload_text, marker)
        if os.path.exists(marker):
            return
        # The action takes the explicit version branch and echoes it unquoted.
        # Non-empty build-version takes the explicit branch of the same step.
        echoed = output_from(
            BUILD_GO,
            "ver=$(jq -r '.version' package.json",
            version,
            "value",
            "build-go",
        )
        if os.path.exists(marker):
            return
        run_make_step(
            BUILD_GO,
            "make build-go",
            echoed,
            "build-go",
            marker,
        )

    cases.append(("pr-build-grafana build-go input version", shell_payload, drive_input_version))

    for name, payload, drive in cases:
        failure = evaluate(name, payload, drive)
        if failure:
            failures.append(failure)
            print(f"FAIL {failure}")
        else:
            print(f"PASS {name}")

    if failures:
        print(f"\n{len(failures)} case(s) executed a command from package.json version")
        return 1
    print("\npackage.json version was not executed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
