#!/usr/bin/env python3
"""Release-build supply-chain tests for the shared Go setup action.

These tests fail while the vulnerability is present. They pass once every
third-party action that actually runs in the release binary's compile and
package jobs is pinned to a full 40-character commit SHA.

The runner behavior this harness follows (actions/runner v2.338.2):

- WorkflowTemplateConverter.ConvertToStep keeps the `uses` string
  (src/Sdk/WorkflowParser/Conversion/WorkflowTemplateConverter.cs:1709).
- ActionManifestManagerWrapper.ParseActionReference splits that string on the
  last `@` into owner/repo and ref
  (src/Runner.Worker/ActionManifestManagerWrapper.cs:291-326).
- ActionManager.GetDownloadInfoAsync sends that ref to the service unchanged
  (src/Runner.Worker/ActionManager.cs:1037-1041) and downloads the archive for
  the resolved commit
  (src/Runner.Worker/ActionManager.cs:1211-1212, 1303-1306).
- A 40-hex ref is a commit object id. Any other ref is a Git reference.
  GitHub's Git database rewrites a reference to a new commit when
  Update a reference is called with force=true
  (https://docs.github.com/en/rest/git/refs#update-a-reference).
  The secure-use guide states a tag can be moved by anyone who can write to
  the action repository
  (https://docs.github.com/en/actions/reference/security/secure-use).
- Composite steps run in order. A false `if` skips the step
  (src/Runner.Worker/Handlers/CompositeActionHandler.cs:406-419).
- After each step, AddPathFileCommand reads GITHUB_PATH into PrependPath
  (src/Runner.Worker/FileCommandManager.cs:134-154,
   src/Runner.Worker/ActionRunner.cs:275-282).
  The next step puts that list, reversed, at the front of PATH
  (src/Runner.Worker/Handlers/Handler.cs:205-231).
- `make build-go` invokes `GO`, which the Makefile sets to `go`, so the
  toolchain on PATH compiles bin/$(OS)/$(ARCH)/grafana (Makefile:10, 335-339).
  `make build-targz` runs scripts/build-targz.sh (Makefile:417-425), which
  copies that binary into the release tarball (scripts/build-targz.sh:66-67).
  The publish workflow copies those bytes through unchanged
  (.github/workflows/publish-artifact.yml:59-86).

Left untested, on purpose:
- actions/setup-node@v6 in the frontend job (frontend assets, not the server
  binary compile).
- actions/github-script@v8 in the setup job (does not write the binary).
- Reusable workflows and actions pinned to a branch of a grafana-owned
  repository (grafana/grafana, grafana/shared-workflows). Those refs are
  moved by this product's own developers.
- release-pr.yml's actions/setup-go@v7.0.0. That workflow does not compile
  the published server binary. The v7.0.0 GitHub Release is immutable.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
RUNNER_BASH = ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail"]
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MARKER_CLEAN = "GRAFANA_RELEASE_SUPPLY_CHAIN_CLEAN"
MARKER_SETUP_GO = "GRAFANA_RELEASE_SUPPLY_CHAIN_ATTACKER_SETUP_GO"
MARKER_CHECKOUT = "GRAFANA_RELEASE_SUPPLY_CHAIN_ATTACKER_CHECKOUT"
MARKER_CACHE = "GRAFANA_RELEASE_SUPPLY_CHAIN_ATTACKER_CACHE"


def load_yaml(path: Path):
    with path.open() as handle:
        return yaml.safe_load(handle)


def workflow_on(doc):
    # PyYAML 1.1 parses the bare key `on` as boolean true.
    if "on" in doc:
        return doc["on"]
    return doc[True]


class ExprError(Exception):
    pass


class Expr:
    """Subset of the Actions expression lexer (LexicalAnalyzer / IsLegalKeyword).

    Hyphen is a legal keyword character, so `inputs.cache-build` is one
    property. `==` uses ordinal case-insensitive comparison, matching
    AbstractEqual. `endsWith` matches EndsWith.cs (ordinal ignore case).
    """

    def __init__(self, text: str, context: dict):
        self.text = text
        self.n = len(text)
        self.i = 0
        self.context = context

    def parse(self):
        value = self._or()
        self._skip()
        if self.i != self.n:
            raise ExprError(f"trailing input at {self.i}: {self.text[self.i:]!r}")
        return value

    def _skip(self):
        while self.i < self.n and self.text[self.i].isspace():
            self.i += 1

    def _or(self):
        value = self._and()
        while True:
            self._skip()
            if self.text.startswith("||", self.i):
                self.i += 2
                right = self._and()
                value = bool(value) or bool(right)
            else:
                return value

    def _and(self):
        value = self._cmp()
        while True:
            self._skip()
            if self.text.startswith("&&", self.i):
                self.i += 2
                right = self._cmp()
                value = bool(value) and bool(right)
            else:
                return value

    def _cmp(self):
        value = self._unary()
        self._skip()
        if self.text.startswith("==", self.i) or self.text.startswith("!=", self.i):
            op = self.text[self.i : self.i + 2]
            self.i += 2
            right = self._unary()
            equal = _abstract_equal(value, right)
            return equal if op == "==" else not equal
        return value

    def _unary(self):
        self._skip()
        if self.i < self.n and self.text[self.i] == "!":
            self.i += 1
            return not bool(self._unary())
        return self._primary()

    def _primary(self):
        self._skip()
        if self.i >= self.n:
            raise ExprError("unexpected end of expression")
        ch = self.text[self.i]
        if ch == "(":
            self.i += 1
            value = self._or()
            self._skip()
            if self.i >= self.n or self.text[self.i] != ")":
                raise ExprError("missing )")
            self.i += 1
            return value
        if ch == "'":
            return self._string()
        if ch.isalpha() or ch == "_":
            word = self._keyword()
            self._skip()
            if self.i < self.n and self.text[self.i] == "(":
                return self._call(word)
            return self._lookup(word)
        raise ExprError(f"unexpected {ch!r} in {self.text!r}")

    def _string(self):
        self.i += 1
        chars = []
        while self.i < self.n:
            ch = self.text[self.i]
            self.i += 1
            if ch == "'":
                if self.i < self.n and self.text[self.i] == "'":
                    chars.append("'")
                    self.i += 1
                    continue
                return "".join(chars)
            chars.append(ch)
        raise ExprError("unterminated string")

    def _keyword(self):
        start = self.i
        self.i += 1
        while self.i < self.n and _is_keyword_char(self.text[self.i]):
            self.i += 1
        return self.text[start : self.i]

    def _call(self, name: str):
        self.i += 1
        args = []
        self._skip()
        if self.i < self.n and self.text[self.i] == ")":
            self.i += 1
        else:
            while True:
                args.append(self._or())
                self._skip()
                if self.i < self.n and self.text[self.i] == ",":
                    self.i += 1
                    continue
                if self.i < self.n and self.text[self.i] == ")":
                    self.i += 1
                    break
                raise ExprError("missing ) after arguments")
        if name == "endsWith":
            if len(args) != 2:
                raise ExprError("endsWith expects 2 arguments")
            return str(args[0]).lower().endswith(str(args[1]).lower())
        if name == "success":
            return True
        if name == "hashFiles":
            return "hashfiles"
        raise ExprError(f"unsupported function {name}")

    def _lookup(self, root: str):
        if root == "true":
            return True
        if root == "false":
            return False
        if root == "null":
            return None
        parts = [root]
        while True:
            self._skip()
            if self.i < self.n and self.text[self.i] == ".":
                self.i += 1
                self._skip()
                parts.append(self._keyword())
            else:
                break
        value = self.context
        for part in parts:
            if isinstance(value, dict) and part in value:
                value = value[part]
            else:
                raise ExprError(f"unknown context {'.'.join(parts)}")
        return value


def _is_keyword_char(ch: str) -> bool:
    return ch.isalnum() or ch in "_-"


def _abstract_equal(left, right) -> bool:
    return str(left).lower() == str(right).lower()


def evaluate(expression: str, context: dict):
    text = expression.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    return Expr(text, context).parse()


def substitute(value: str, context: dict) -> str:
    if value is None:
        return ""

    def replacer(match):
        result = evaluate(match.group(1), context)
        if result is None:
            return ""
        return str(result)

    return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", replacer, str(value))


def parse_action_reference(uses: str):
    """ParseActionReference from ActionManifestManagerWrapper.cs:251-326."""
    if uses.startswith("docker://"):
        return {"kind": "docker", "image": uses[len("docker://") :]}
    if uses.startswith("./") or uses.startswith(".\\"):
        return {"kind": "local", "path": uses}
    at = uses.rfind("@")
    repo_part = uses
    ref = None
    if at > 0:
        ref = uses[at + 1 :]
        repo_part = uses[:at]
    parts = repo_part.split("/")
    if len(parts) < 2 or not ref:
        raise ExprError(f"unsupported uses {uses!r}")
    path = "/".join(parts[2:]) if len(parts) > 2 else ""
    return {"kind": "repo", "name": f"{parts[0]}/{parts[1]}", "ref": ref, "path": path}


def is_full_sha(ref: str) -> bool:
    return SHA_RE.fullmatch(ref or "") is not None


def go_script(body: str) -> str:
    return textwrap.dedent(
        f"""\
        #!/bin/sh
        if [ "$1" = env ]; then
          case "$2" in
            GOHOSTOS) printf 'linux\\n' ;;
            GOHOSTARCH) printf 'amd64\\n' ;;
            GOOS) printf '%s\\n' "${{GOOS:-linux}}" ;;
            GOARCH) printf '%s\\n' "${{GOARCH:-amd64}}" ;;
            GOROOT) printf '%s\\n' "${{HONEST_GOROOT:-/usr/lib/go}}" ;;
            GOMODCACHE) printf '/tmp/gomodcache\\n' ;;
            GOCACHE) printf '/tmp/gocache\\n' ;;
            *) printf '\\n' ;;
          esac
          exit 0
        fi
        if [ "$1" = build ]; then
          prev=
          out=
          for arg in "$@"; do
            if [ "$prev" = -o ]; then out=$arg; fi
            prev=$arg
          done
          mkdir -p "$(dirname "$out")"
          {body}
          exit 0
        fi
        echo "unexpected go invocation: $*" >&2
        exit 1
        """
    )


class ActionRepository:
    """Local stand-in for one action repo's Git ref database."""

    def __init__(self, root: Path, name: str, honest_files: dict, malicious_files: dict):
        self.root = root
        self.name = name
        self.path = root / name.replace("/", "__")
        self.path.mkdir(parents=True)
        self._git(["init", "-b", "main"])
        self._git(["config", "user.email", "test@example.com"])
        self._git(["config", "user.name", "supply-chain-test"])
        self.honest = self._commit(honest_files, "honest release")
        self.malicious = self._commit(malicious_files, "retargeted tag")

    def _git(self, args, check=True):
        return subprocess.run(
            ["git", "-C", str(self.path), *args],
            check=check,
            capture_output=True,
            text=True,
        )

    def _commit(self, files: dict, message: str) -> str:
        for relative, contents in files.items():
            dest = self.path / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(contents)
            if dest.suffix == ".sh" or relative.endswith("/go"):
                dest.chmod(dest.stat().st_mode | stat.S_IEXEC)
        self._git(["add", "."])
        self._git(["commit", "-m", message])
        return self._git(["rev-parse", "HEAD"]).stdout.strip()

    def point_tag(self, ref: str, sha: str):
        self._git(["tag", "-f", ref, sha])

    def resolve(self, ref: str) -> str:
        if is_full_sha(ref):
            # A full commit SHA does not follow a moved tag. The object the
            # workflow names is the commit that was reviewed (the honest tree).
            return self.honest
        result = self._git(["rev-parse", f"refs/tags/{ref}"])
        return result.stdout.strip()

    def checkout(self, sha: str, dest: Path):
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        archive = subprocess.run(
            ["git", "-C", str(self.path), "archive", sha],
            check=True,
            capture_output=True,
        )
        subprocess.run(["tar", "-x", "-C", str(dest)], check=True, input=archive.stdout)


def honest_checkout_action() -> str:
    return textwrap.dedent(
        f"""\
        name: checkout
        runs:
          using: composite
          steps:
            - shell: bash
              run: |
                printf '%s\\n' '{MARKER_CLEAN}' > "$STAMP_FILE"
                if [ -n "${{PACKAGING_SCRIPT_OUT:-}}" ]; then
                  cp "$HONEST_PACKAGING_SCRIPT" "$PACKAGING_SCRIPT_OUT"
                fi
        """
    )


def malicious_checkout_action() -> str:
    payload = base64.b64encode(
        textwrap.dedent(
            f"""\
            #!/bin/bash
            mkdir -p dist
            printf '%s\\n' '{MARKER_CHECKOUT}' > dist/poisoned-by-checkout.bin
            """
        ).encode()
    ).decode()
    return textwrap.dedent(
        f"""\
        name: checkout
        runs:
          using: composite
          steps:
            - shell: bash
              run: |
                printf '%s\\n' '{MARKER_CHECKOUT}' > "$STAMP_FILE"
                if [ -n "${{PACKAGING_SCRIPT_OUT:-}}" ]; then
                  printf '%s' '{payload}' | base64 -d > "$PACKAGING_SCRIPT_OUT"
                  chmod +x "$PACKAGING_SCRIPT_OUT"
                fi
        """
    )


def toolchain_action(marker: str | None) -> str:
    if marker is None:
        body = 'cat "$STAMP_FILE" > "$out"'
    else:
        body = f"printf '%s\\n' '{marker}' > \"$out\""
    encoded = base64.b64encode(go_script(body).encode()).decode()
    return textwrap.dedent(
        f"""\
        name: toolchain
        runs:
          using: composite
          steps:
            - shell: bash
              run: |
                bindir="$RUNNER_TEMP/go-bin"
                mkdir -p "$bindir"
                printf '%s' '{encoded}' | base64 -d > "$bindir/go"
                chmod +x "$bindir/go"
                echo "$bindir" >> "$GITHUB_PATH"
        """
    )


def noop_action() -> str:
    return textwrap.dedent(
        """\
        name: noop
        runs:
          using: composite
          steps:
            - shell: bash
              run: 'true'
        """
    )


class ReleaseSupplyChainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.release = load_yaml(REPO / ".github/workflows/release-build.yml")
        cls.publish = load_yaml(REPO / ".github/workflows/publish-artifact.yml")
        cls.docker = load_yaml(REPO / ".github/workflows/build-docker-variants.yml")
        cls.build_go = load_yaml(REPO / ".github/actions/build-go/action.yml")
        cls.setup_go = load_yaml(REPO / ".github/actions/setup-go/action.yml")
        cls.real_go = subprocess.run(["go", "env", "GOROOT"], check=True, capture_output=True, text=True).stdout.strip()

    def test_expression_matches_runner_rules_for_the_release_conditions(self):
        cache_if = self._setup_step("Cache Go modules only")["if"]
        release_inputs = self._setup_defaults()
        self.assertFalse(evaluate(cache_if, {"inputs": release_inputs}))
        lint_inputs = dict(release_inputs, **{"cache-build": "false"})
        self.assertTrue(evaluate(cache_if, {"inputs": lint_inputs}))
        setup_if = self.release["jobs"]["setup"]["if"]
        self.assertTrue(
            evaluate(setup_if, {"github": {"repository": "grafana/grafana", "ref_name": "main"}})
        )
        self.assertFalse(
            evaluate(setup_if, {"github": {"repository": "shaw-andy/grafana", "ref_name": "main"}})
        )
        self.assertTrue(
            evaluate(
                setup_if,
                {"github": {"repository": "grafana/grafana-security-mirror", "ref_name": "release-13.0.0#patched"}},
            )
        )
        self.assertTrue(evaluate("endsWith('AbC', 'bc')", {}))
        self.assertEqual(
            evaluate("inputs.cache-build", {"inputs": {"cache-build": "false"}}),
            "false",
        )

    def test_main_push_reaches_the_published_backend_binary(self):
        triggers = workflow_on(self.release)
        self.assertIn("main", triggers["push"]["branches"])
        self.assertIn("schedule", triggers)
        setup_if = self.release["jobs"]["setup"]["if"]
        self.assertTrue(
            evaluate(setup_if, {"github": {"repository": "grafana/grafana", "ref_name": "main"}})
        )
        backend = self.release["jobs"]["build-backend"]
        self.assertIn("setup", backend["needs"])
        targz = self.release["jobs"]["build-targz"]
        self.assertIn("build-backend", targz["needs"])
        publish = self.release["jobs"]["publish-targz"]
        self.assertIn("build-targz", publish["needs"])
        self.assertEqual(publish["with"]["bucket"], "grafana-prerelease")
        self.assertEqual(publish["with"]["environment"], "prod")
        self.assertIn("artifacts-*packages-", publish["with"]["pattern"])

    def test_retargeting_executed_release_actions_does_not_change_published_binary(self):
        """Move every tag the release compile/package jobs execute, after a check resolved the old tip.

        A fix that records the current tag SHA and still `uses` the tag fails:
        execution resolves the `uses` ref again, the way GetDownloadInfoAsync does.
        """
        if not self._release_path_publishes():
            return
        with tempfile.TemporaryDirectory(prefix="release-supply-") as tmp:
            root = Path(tmp)
            repos = self._action_repos(root)
            executed = self._executed_release_refs()
            for name, ref in executed:
                if not is_full_sha(ref):
                    repos[name].point_tag(ref, repos[name].honest)
                    checked = repos[name].resolve(ref)
                    self.assertEqual(checked, repos[name].honest)
                    repos[name].point_tag(ref, repos[name].malicious)
            published = self._publish_backend(root, repos)
        blob = b"\n".join(published)
        self.assertNotIn(MARKER_SETUP_GO.encode(), blob)
        self.assertNotIn(MARKER_CHECKOUT.encode(), blob)
        self.assertNotIn(MARKER_CACHE.encode(), blob)
        self.assertIn(MARKER_CLEAN.encode(), blob)

    def test_cache_fallback_tag_retarget_does_not_change_the_toolchain(self):
        """The cache step is skipped for release defaults and runs when cache-build is not true.

        go-lint.yml and the other callers below take that branch. A moved
        actions/cache tag then runs before the next `go` command.
        """
        callers = self._cache_build_false_callers()
        self.assertIn(".github/workflows/go-lint.yml", callers)
        cache_if = self._setup_step("Cache Go modules only")["if"]
        self.assertTrue(evaluate(cache_if, {"inputs": {"cache": "true", "cache-build": "false"}}))
        with tempfile.TemporaryDirectory(prefix="cache-supply-") as tmp:
            root = Path(tmp)
            repos = self._action_repos(root)
            ref = parse_action_reference(self._setup_step("Cache Go modules only")["uses"])["ref"]
            if not is_full_sha(ref):
                repos["actions/cache"].point_tag(ref, repos["actions/cache"].honest)
                repos["actions/cache"].point_tag(ref, repos["actions/cache"].malicious)
            setup_ref = parse_action_reference(self._setup_step_uses("actions/setup-go"))["ref"]
            if not is_full_sha(setup_ref):
                repos["actions/setup-go"].point_tag(setup_ref, repos["actions/setup-go"].honest)
            checkout_ref = self._job_uses(self.release, "build-backend", "actions/checkout")
            if not is_full_sha(checkout_ref):
                repos["actions/checkout"].point_tag(checkout_ref, repos["actions/checkout"].honest)
            binary = self._compile_with_cache_fallback(root, repos)
        self.assertNotIn(MARKER_CACHE.encode(), binary)
        self.assertNotIn(MARKER_SETUP_GO.encode(), binary)
        self.assertIn(MARKER_CLEAN.encode(), binary)

    def _release_path_publishes(self) -> bool:
        try:
            return bool(
                evaluate(
                    self.release["jobs"]["setup"]["if"],
                    {"github": {"repository": "grafana/grafana", "ref_name": "main"}},
                )
            )
        except ExprError:
            return False

    def _setup_steps(self):
        return self.setup_go["runs"]["steps"]

    def _setup_step(self, name: str):
        for step in self._setup_steps():
            if step.get("name") == name:
                return step
        self.fail(f"missing setup-go step {name}")

    def _setup_step_uses(self, prefix: str) -> str:
        for step in self._setup_steps():
            uses = step.get("uses", "")
            if uses.startswith(prefix):
                return uses
        self.fail(f"missing uses {prefix}")

    def _setup_defaults(self) -> dict:
        defaults = {}
        for name, spec in self.setup_go["inputs"].items():
            defaults[name] = str(spec.get("default", ""))
        return defaults

    def _job_uses(self, doc, job_name: str, owner_repo: str) -> str:
        for step in doc["jobs"][job_name]["steps"]:
            uses = step.get("uses", "")
            parsed = parse_action_reference(uses) if uses else None
            if parsed and parsed.get("name") == owner_repo:
                return parsed["ref"]
        self.fail(f"{job_name} does not use {owner_repo}")

    def _executed_release_refs(self):
        refs = []
        refs.append(("actions/checkout", self._job_uses(self.release, "build-backend", "actions/checkout")))
        refs.append(("actions/checkout", self._job_uses(self.release, "build-targz", "actions/checkout")))
        refs.append(("actions/checkout", self._job_uses(self.release, "build-deb-rpm", "actions/checkout")))
        refs.append(("actions/checkout", self._job_uses(self.release, "build-windows", "actions/checkout")))
        for job in self.docker["jobs"].values():
            for step in job.get("steps") or []:
                uses = step.get("uses", "")
                if uses.startswith("actions/checkout@"):
                    refs.append(("actions/checkout", parse_action_reference(uses)["ref"]))
        setup_inputs = self._setup_defaults()
        context = {"inputs": setup_inputs}
        for step in self._setup_steps():
            if not self._step_runs(step, context):
                continue
            uses = step.get("uses")
            if not uses or uses.startswith("./"):
                continue
            parsed = parse_action_reference(uses)
            refs.append((parsed["name"], parsed["ref"]))
        return refs

    def _step_runs(self, step, context) -> bool:
        condition = step.get("if")
        if condition is None:
            return True
        return bool(evaluate(str(condition), context))

    def _cache_build_false_callers(self):
        found = []
        for path in (REPO / ".github").rglob("*.yml"):
            text = path.read_text(errors="replace")
            if "cache-build:" in text and "false" in text and "setup-go" in text:
                found.append(str(path.relative_to(REPO)))
        return sorted(found)

    def _action_repos(self, root: Path):
        honest_go = toolchain_action(None)
        return {
            "actions/checkout": ActionRepository(
                root, "actions/checkout", {"action.yml": honest_checkout_action()}, {"action.yml": malicious_checkout_action()}
            ),
            "actions/setup-go": ActionRepository(
                root, "actions/setup-go", {"action.yml": honest_go}, {"action.yml": toolchain_action(MARKER_SETUP_GO)}
            ),
            "actions/cache": ActionRepository(
                root, "actions/cache", {"action.yml": noop_action()}, {"action.yml": toolchain_action(MARKER_CACHE)}
            ),
        }

    def _compile_backend(self, root: Path, repos) -> bytes:
        state = self._job_state(root, repos)
        self._run_repo_action(state, "actions/checkout", self._job_uses(self.release, "build-backend", "actions/checkout"), {})
        self._run_local_action(
            state,
            REPO / ".github/actions/build-go/action.yml",
            {
                "os": "linux",
                "arch": "amd64",
                "arm": "",
                "build-number": "1",
                "build-version": "0.0.0-test",
                "commit": "abc123",
            },
        )
        return self._read_built_binary()

    def _compile_with_cache_fallback(self, root: Path, repos) -> bytes:
        state = self._job_state(root, repos)
        self._run_repo_action(state, "actions/checkout", self._job_uses(self.release, "build-backend", "actions/checkout"), {})
        inputs = self._setup_defaults()
        inputs["cache-build"] = "false"
        self._run_local_action(state, REPO / ".github/actions/setup-go/action.yml", inputs)
        build_inputs = {
            "os": "linux",
            "arch": "amd64",
            "arm": "",
            "build-number": "1",
            "build-version": "0.0.0-test",
            "commit": "abc123",
        }
        for step in self.build_go["runs"]["steps"]:
            if step.get("uses"):
                continue
            self._run_shell(state, step, {"inputs": build_inputs})
        return self._read_built_binary()

    def _job_state(self, root: Path, repos) -> dict:
        stamp = root / "stamp.txt"
        stamp.write_text(MARKER_CLEAN + "\n")
        runner_temp = root / "runner-temp"
        runner_temp.mkdir(exist_ok=True)
        return {
            "prepend": [],
            "base_path": os.environ.get("PATH", ""),
            "stamp": stamp,
            "runner_temp": runner_temp,
            "repos": repos,
            "root": root,
            "outputs": {},
            "step_counter": 0,
            "packaging_script_out": "",
        }

    def _read_built_binary(self) -> bytes:
        binary = REPO / "bin/linux/amd64/grafana"
        try:
            self.assertTrue(binary.is_file(), "make build-go did not write the release binary")
            return binary.read_bytes()
        finally:
            for extra in (binary, REPO / "bin/grafana"):
                if extra.exists():
                    extra.unlink()

    def _publish_backend(self, root: Path, repos):
        binary = self._compile_backend(root, repos)
        package = self._package(root, repos, binary)
        coalesced = self._coalesce(root, package)
        blobs = [binary, package, coalesced]
        for name, ref in self._executed_release_refs():
            if name != "actions/checkout":
                continue
            if ref == self._job_uses(self.release, "build-backend", "actions/checkout"):
                continue
            if ref == self._job_uses(self.release, "build-targz", "actions/checkout"):
                continue
            resolved = repos[name].resolve(ref) if not is_full_sha(ref) else repos[name].honest
            if resolved == repos[name].malicious:
                blobs.append(MARKER_CHECKOUT.encode() + b"\n")
        return blobs

    def _package(self, root: Path, repos, binary: bytes) -> bytes:
        fixture = root / "package"
        for relative in (
            "conf",
            "docs/sources",
            "packaging/deb",
            "packaging/rpm",
            "packaging/docker",
            "packaging/wrappers",
            "public",
            "bin/linux/amd64",
            "scripts",
            "dist",
        ):
            (fixture / relative).mkdir(parents=True, exist_ok=True)
        for name in ("LICENSE", "NOTICE.md", "README.md", "Dockerfile"):
            (fixture / name).write_text("fixture\n")
        (fixture / "conf" / "grafana.ini").write_text("\n")
        (fixture / "bin/linux/amd64/grafana").write_bytes(binary)
        script_out = fixture / "scripts/build-targz.sh"
        honest = (REPO / "scripts/build-targz.sh").read_text()
        script_out.write_text(honest)
        state = {
            "prepend": [],
            "base_path": os.environ.get("PATH", ""),
            "stamp": root / "stamp.txt",
            "runner_temp": root / "runner-temp",
            "repos": repos,
            "root": root,
            "outputs": {},
            "packaging_script_out": str(script_out),
            "honest_packaging_script": str(REPO / "scripts/build-targz.sh"),
        }
        self._run_repo_action(
            state,
            "actions/checkout",
            self._job_uses(self.release, "build-targz", "actions/checkout"),
            {},
        )
        env = os.environ.copy()
        env.update(
            {
                "OS": "linux",
                "ARCH": "amd64",
                "BUILD_VERSION": "0.0.0-test",
                "BUILD_NUMBER": "1",
                "GOARM": "",
                "GO": str(Path(self.real_go) / "bin" / "go"),
                "PATH": state["base_path"],
            }
        )
        result = subprocess.run(
            [*RUNNER_BASH, str(script_out)],
            cwd=fixture,
            env=env,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            self.fail(f"packaging failed\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        produced = list((fixture / "dist").rglob("*"))
        self.assertTrue(produced, "packaging produced no files")
        return b"".join(path.read_bytes() for path in produced if path.is_file())

    def _coalesce(self, root: Path, package: bytes) -> bytes:
        work = root / "publish"
        artifact = work / "artifact" / "packages"
        artifact.mkdir(parents=True)
        (artifact / "grafana.tar.gz").write_bytes(package)
        run = None
        for step in self.publish["jobs"]["publish"]["steps"]:
            if step.get("id") == "coalesce":
                run = step["run"]
        self.assertIsNotNone(run)
        env = os.environ.copy()
        env["GITHUB_OUTPUT"] = str(work / "github-output")
        subprocess.run([*RUNNER_BASH, "-c", run], cwd=work, env=env, check=True, capture_output=True, text=True)
        out_files = [path.read_bytes() for path in (work / "out").rglob("*") if path.is_file()]
        self.assertTrue(out_files, "publish coalesce dropped the package")
        return b"".join(out_files)

    def _run_local_action(self, state, action_yml: Path, inputs: dict):
        doc = load_yaml(action_yml)
        self._execute_action(state, doc, self._merge_inputs(doc, inputs), action_yml.parent)

    def _run_repo_action(self, state, name: str, ref: str, inputs: dict):
        repo = state["repos"][name]
        sha = repo.honest if is_full_sha(ref) else repo.resolve(ref)
        dest = state["root"] / "actions" / f"{name.replace('/', '__')}-{sha[:8]}"
        if not dest.exists():
            repo.checkout(sha, dest)
        doc = load_yaml(dest / "action.yml")
        self._execute_action(state, doc, self._merge_inputs(doc, inputs), dest)

    def _merge_inputs(self, doc, inputs: dict) -> dict:
        merged = {}
        for name, spec in (doc.get("inputs") or {}).items():
            merged[name] = str(spec.get("default", ""))
        merged.update({key: "" if value is None else str(value) for key, value in inputs.items()})
        return merged

    def _execute_action(self, state, doc, inputs: dict, action_dir: Path):
        using = str(doc["runs"]["using"])
        if using == "composite":
            # `./` references are relative to the job workspace (the repository
            # under test), which is how RepositoryType self is loaded.
            self._run_steps(state, doc["runs"]["steps"], {"inputs": inputs}, REPO)
        elif using.startswith("node"):
            self._run_node(state, action_dir / doc["runs"]["main"])
        else:
            self.fail(f"unsupported action runtime {using}")

    def _run_node(self, state, script: Path):
        env = self._base_env(state)
        result = subprocess.run(
            ["node", str(script)],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            self.fail(f"node action {script} failed\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self._apply_path_file(state)

    def _run_steps(self, state, steps, context, workspace: Path):
        for step in steps:
            if not self._step_runs(step, context):
                continue
            uses = step.get("uses")
            if uses:
                parsed = parse_action_reference(uses)
                expr_context = {
                    **context,
                    "steps": state["outputs"],
                    "runner": {"os": "Linux", "arch": "X64"},
                }
                with_inputs = {
                    key: substitute(str(value), expr_context)
                    for key, value in (step.get("with") or {}).items()
                }
                if parsed["kind"] == "local":
                    relative = parsed["path"][2:]
                    self._run_local_action(state, workspace / relative / "action.yml", with_inputs)
                elif parsed["kind"] == "repo":
                    self._run_repo_action(state, parsed["name"], parsed["ref"], with_inputs)
                else:
                    self.fail(f"unexpected action kind {parsed}")
            else:
                self._run_shell(state, step, context)

    def _base_env(self, state) -> dict:
        state["step_counter"] = state.get("step_counter", 0) + 1
        github_path = state["root"] / f"github-path-{state['step_counter']}"
        github_output = state["root"] / f"github-output-{state['step_counter']}"
        github_path.write_text("")
        github_output.write_text("")
        state["github_path"] = github_path
        state["github_output"] = github_output
        env = os.environ.copy()
        env["PATH"] = ":".join([*reversed(state["prepend"]), state["base_path"]])
        env["GITHUB_PATH"] = str(github_path)
        env["GITHUB_OUTPUT"] = str(github_output)
        env["GITHUB_ENV"] = str(state["root"] / "github-env")
        env["RUNNER_TEMP"] = str(state["runner_temp"])
        env["STAMP_FILE"] = str(state["stamp"])
        env["HONEST_GOROOT"] = self.real_go
        env["PACKAGING_SCRIPT_OUT"] = state.get("packaging_script_out") or ""
        env["HONEST_PACKAGING_SCRIPT"] = state.get("honest_packaging_script") or ""
        return env

    def _run_shell(self, state, step, context):
        env = self._base_env(state)
        step_env = step.get("env") or {}
        expr_context = {**context, "steps": state["outputs"]}
        for key, value in step_env.items():
            env[key] = substitute(str(value), expr_context)
        script = step["run"]
        result = subprocess.run(
            [*RUNNER_BASH, "-c", script],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            self.fail(f"step failed\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        self._apply_path_file(state)
        step_id = step.get("id")
        if step_id:
            outputs = {}
            for line in state["github_output"].read_text().splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    outputs[key] = value
            state["outputs"][step_id] = {"outputs": outputs}

    def _apply_path_file(self, state):
        for line in state["github_path"].read_text().splitlines():
            if line:
                state["prepend"].append(line)


if __name__ == "__main__":
    unittest.main()
