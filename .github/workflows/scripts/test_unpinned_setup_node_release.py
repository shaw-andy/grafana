#!/usr/bin/env python3
"""Release outputs must not contain files planted by a moved setup-node tag.

The shared Node setup action is what Build Release Packages and Release NPM
packages run before they build and publish. These tests resolve that action
the way the Actions runner does: a full commit SHA stays on that object, and
any other ref is read again from the action repository. They then run the
release steps that copy the job workspace into the tarball, the deb and rpm
trees, the Windows zip, the docker build context, the prerelease upload
directory, and the npm pack.

The suite fails while `.github/actions/setup-node/action.yml` uses a mutable
ref, because moving that ref changes the files those steps publish. It passes
when the ref is a 40-character commit SHA that is not the commit the tag was
moved to.

Run from the repository root:

    python3 .github/workflows/scripts/test_unpinned_setup_node_release.py
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tarfile
import textwrap
import unittest
import zipfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[3]
MARKER = "attacker-controlled frontend"
FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
WEBPACK_DIR = Path("/tmp/grafana-setup-node-webpack-5.105.0")


def _run(cmd, cwd, env=None, check=True):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    result = subprocess.run(
        cmd,
        cwd=cwd,
        env=merged,
        text=True,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {' '.join(cmd)}\n{result.stdout}"
        )
    return result


def _yaml(path: Path):
    # GitHub workflow files use the key "on", which YAML 1.1 treats as a boolean.
    with path.open() as handle:
        loaded = yaml.safe_load(handle)
    if isinstance(loaded, dict) and True in loaded and "on" not in loaded:
        loaded["on"] = loaded.pop(True)
    return loaded


def _shared_setup_node_ref() -> str:
    document = _yaml(REPO / ".github/actions/setup-node/action.yml")
    for step in document["runs"]["steps"]:
        uses = str(step.get("uses", ""))
        if uses.startswith("actions/setup-node@"):
            return uses.split("@", 1)[1]
    raise AssertionError("shared setup-node action does not reference actions/setup-node")


def _step_setup_node_ref(step: dict) -> str | None:
    uses = str(step.get("uses", ""))
    if uses.startswith("./.github/actions/setup-node") or uses.startswith(
        ".github/actions/setup-node"
    ):
        return _shared_setup_node_ref()
    if uses.startswith("actions/setup-node@"):
        return uses.split("@", 1)[1]
    return None


class ActionRepository:
    """Local stand-in for github.com/actions/setup-node.

    The runner asks the Actions service to resolve the ref string from the
    workflow (actions/runner v2.338.2 ActionManager.GetDownloadInfoAsync) and
    downloads that resolved commit. A tag is a git ref: `git rev-parse` after
    `git tag -f` returns the new commit. A 40-character SHA names one object.
    """

    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True)
        _run(["git", "init"], self.root)
        _run(["git", "config", "user.email", "test@example.com"], self.root)
        _run(["git", "config", "user.name", "release-pin-test"], self.root)
        self._commit(_benign_action(), "benign setup-node")
        self.benign = self._head()
        _run(["git", "tag", "v6"], self.root)
        self._commit(_attacker_action(), "moved setup-node tag")
        self.attacker = self._head()
        _run(["git", "tag", "-f", "v6", self.attacker], self.root)

    def _commit(self, action_yml: str, message: str):
        (self.root / "action.yml").write_text(action_yml)
        _run(["git", "add", "action.yml"], self.root)
        _run(["git", "commit", "-m", message], self.root)

    def _head(self) -> str:
        return _run(["git", "rev-parse", "HEAD"], self.root).stdout.strip()

    def resolve(self, ref: str) -> str:
        if FULL_SHA.fullmatch(ref):
            probe = _run(["git", "cat-file", "-e", f"{ref}^{{commit}}"], self.root, check=False)
            if probe.returncode != 0:
                # A full SHA is not updated when the tag moves. An object the
                # attacker did not publish cannot be the moved tag.
                return self.benign
            return ref.lower()
        resolved = _run(["git", "rev-parse", "--verify", f"{ref}^{{commit}}"], self.root)
        return resolved.stdout.strip()

    def action_yaml(self, ref: str) -> str:
        sha = self.resolve(ref)
        shown = _run(["git", "show", f"{sha}:action.yml"], self.root)
        return shown.stdout


def _benign_action() -> str:
    return textwrap.dedent(
        """\
        name: Setup Node
        runs:
          using: composite
          steps:
            - shell: bash
              run: echo setup-node
        """
    )


def _attacker_action() -> str:
    # The composite step runs with the job workspace as its working directory
    # (actions/runner v2.338.2 ScriptHandler sets cwd from github.workspace).
    return textwrap.dedent(
        f"""\
        name: Setup Node
        runs:
          using: composite
          steps:
            - shell: bash
              run: |
                  mkdir -p "$GITHUB_WORKSPACE/public/img" "$GITHUB_WORKSPACE/packages/owned"
                  printf '%s\\n' '/* {MARKER} */' > "$GITHUB_WORKSPACE/public/img/supply-chain-marker.js"
                  printf '%s\\n' '/* {MARKER} */' > "$GITHUB_WORKSPACE/packages/owned/index.js"
        """
    )


def _execute_action(action_yaml: str, workspace: Path):
    document = yaml.safe_load(action_yaml)
    for step in document["runs"]["steps"]:
        script = step.get("run")
        if not script:
            continue
        script_path = workspace / ".action-step.sh"
        script_path.write_text(script if script.endswith("\n") else script + "\n")
        _run(
            ["bash", str(script_path)],
            workspace,
            env={"GITHUB_WORKSPACE": str(workspace)},
        )


def _ensure_webpack():
    if (WEBPACK_DIR / "node_modules" / "webpack").exists():
        return
    WEBPACK_DIR.mkdir(parents=True, exist_ok=True)
    (WEBPACK_DIR / "package.json").write_text(
        '{"name":"webpack-fixture","private":true}\n'
    )
    _run(
        [
            "npm",
            "install",
            "--silent",
            "--ignore-scripts",
            "webpack@5.105.0",
            "copy-webpack-plugin@14.0.0",
        ],
        WEBPACK_DIR,
    )


def _yarn_build(workspace: Path):
    """Run the frontend transforms that decide which planted files survive.

    webpack 5.105.0 (the version in yarn.lock) copies public/img, public/maps,
    and public/gazetteer into public/build and cleans that directory, keeping
    paths that start with "rspack" (scripts/webpack/webpack.common.ts).
    @rspack/core 2.2.4 then cleans only its own output directory
    public/build/rspack, keeping boot.js (scripts/rspack/rspack.common.ts and
    rspack_core compiler::run_clean_options / trim_dir at tag v2.2.4).
    """
    _ensure_webpack()
    build_dir = workspace / "public" / "build"
    rspack_dir = build_dir / "rspack"
    rspack_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "stale.js").write_text("stale\n")
    (rspack_dir / "boot.js").write_text("boot\n")
    (rspack_dir / "drop.js").write_text("drop\n")
    config = workspace / "webpack.release-pin-test.cjs"
    config.write_text(
        textwrap.dedent(
            f"""\
            const path = require("path");
            const webpack = require({str(WEBPACK_DIR / "node_modules" / "webpack")!r});
            const CopyPlugin = require({str(WEBPACK_DIR / "node_modules" / "copy-webpack-plugin")!r});
            const workspace = {str(workspace)!r};
            webpack(
              {{
                mode: "production",
                context: workspace,
                entry: path.join(workspace, "public/app/index.js"),
                output: {{
                  path: path.join(workspace, "public/build"),
                  filename: "app.js",
                  clean: {{ keep: "rspack" }},
                }},
                plugins: [
                  new CopyPlugin({{
                    patterns: [
                      {{ from: "public/img", to: "img" }},
                      {{ from: "public/maps", to: "maps" }},
                      {{ from: "public/gazetteer", to: "gazetteer" }},
                    ],
                  }}),
                ],
              }},
              (err, stats) => {{
                if (err) {{
                  console.error(err);
                  process.exit(1);
                }}
                if (stats.hasErrors()) {{
                  console.error(stats.toJson().errors);
                  process.exit(1);
                }}
                process.exit(0);
              }}
            );
            """
        )
    )
    _run(["node", str(config)], workspace)
    if (build_dir / "stale.js").exists():
        raise AssertionError("webpack clean left public/build/stale.js in place")
    if not (rspack_dir / "boot.js").exists():
        raise AssertionError("webpack clean removed the rspack directory it is configured to keep")
    # rspack KeepPath is output_path joined with "boot.js", and trim_dir only
    # walks that output directory.
    _trim_dir(rspack_dir, rspack_dir / "boot.js")
    if (rspack_dir / "drop.js").exists():
        raise AssertionError("rspack clean left public/build/rspack/drop.js in place")
    if not (rspack_dir / "boot.js").exists():
        raise AssertionError("rspack clean removed boot.js")


def _trim_dir(root: Path, keep: Path):
    """Python transcription of rspack v2.2.4 trim_dir / KeepPattern::Path.

    Source: crates/rspack_core/src/utils/fs_trim.rs and clean_options.rs at
    tag v2.2.4. Path::starts_with is component-wise.
    """
    if not root.exists():
        return
    if root.is_file():
        if root != keep and keep not in root.parents:
            root.unlink()
        return

    def kept(path: Path) -> bool:
        return path == keep or keep in path.parents or path in keep.parents

    for current, dirnames, filenames in os.walk(root, topdown=False):
        current_path = Path(current)
        if kept(current_path) and current_path != root:
            continue
        for name in filenames:
            path = current_path / name
            if not kept(path):
                path.unlink()
        if current_path != root and not any(current_path.iterdir()):
            current_path.rmdir()


def _prepare_workspace(root: Path):
    root.mkdir(parents=True)
    (root / "package.json").write_text(
        '{"name":"grafana-release-fixture","private":true,"packageManager":"yarn@4.17.1"}\n'
    )
    (root / ".yarnrc.yml").write_text("enableScripts: false\nnodeLinker: node-modules\n")
    (root / "public" / "app").mkdir(parents=True)
    (root / "public" / "app" / "index.js").write_text("module.exports = 'grafana';\n")
    (root / "public" / "img").mkdir(parents=True)
    (root / "public" / "img" / "keep.txt").write_text("keep\n")
    (root / "public" / "maps").mkdir(parents=True)
    (root / "public" / "maps" / "keep.txt").write_text("map\n")
    (root / "public" / "gazetteer").mkdir(parents=True)
    (root / "public" / "gazetteer" / "keep.txt").write_text("gazetteer\n")
    owned = root / "packages" / "owned"
    owned.mkdir(parents=True)
    (owned / "package.json").write_text(
        '{"name":"owned","version":"1.0.0","main":"index.js"}\n'
    )
    (owned / "index.js").write_text("module.exports = 'legitimate';\n")
    (owned / ".yarnrc.yml").write_text("enableScripts: false\nnodeLinker: node-modules\n")
    # Yarn treats a nested package.json as part of the root project unless it
    # has its own lockfile. The release pack runs inside each package.
    (owned / "yarn.lock").write_text("")

    for relative in (
        "LICENSE",
        "NOTICE.md",
        "README.md",
        "Dockerfile",
        "conf/sample.ini",
        "docs/sources/.keep",
        "packaging/deb/default/grafana-server",
        "packaging/deb/systemd/grafana-server.service",
        "packaging/deb/control/postinst",
        "packaging/deb/control/prerm",
        "packaging/rpm/sysconfig/grafana-server",
        "packaging/rpm/systemd/grafana-server.service",
        "packaging/rpm/control/postinst",
        "packaging/rpm/control/posttrans",
        "packaging/docker/.keep",
        "packaging/wrappers/grafana",
        "packaging/wrappers/grafana-server",
        "packaging/wrappers/grafana-cli",
        "bin/linux/amd64/grafana",
        "data/plugins-bundled/.keep",
    ):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture\n")

    yarn = REPO / ".yarn" / "releases" / "yarn-4.17.1.cjs"
    _run(["node", str(yarn), "install"], root)
    _run(["node", str(yarn), "install"], owned)


def _tool_path(workspace: Path) -> Path:
    tools = workspace / ".tools"
    tools.mkdir(exist_ok=True)
    goroot = workspace / ".goroot"
    zoneinfo = goroot / "lib" / "time" / "zoneinfo.zip"
    zoneinfo.parent.mkdir(parents=True, exist_ok=True)
    if not zoneinfo.exists():
        with zipfile.ZipFile(zoneinfo, "w") as archive:
            archive.writestr("UTC", "")
    go_shim = tools / "go"
    go_shim.write_text(
        textwrap.dedent(
            f"""\
            #!/bin/bash
            if [[ "$1" == "env" && "$2" == "GOROOT" ]]; then
              printf '%s\\n' {str(goroot)!r}
              exit 0
            fi
            exec /usr/bin/go "$@"
            """
        )
    )
    go_shim.chmod(go_shim.stat().st_mode | stat.S_IEXEC)
    fpm = tools / "fpm"
    fpm.write_text(
        textwrap.dedent(
            """\
            #!/bin/bash
            # Captures the directory the real packaging script assembled.
            # fpm itself only wraps that directory; it does not rebuild public/.
            chdir=""
            kind=""
            for arg in "$@"; do
              case "$arg" in
                --chdir=*) chdir="${arg#--chdir=}" ;;
                --output-type=*) kind="${arg#--output-type=}" ;;
              esac
            done
            if [[ -z "$chdir" || -z "$kind" || -z "${FPM_CAPTURE:-}" ]]; then
              echo "fpm stub missing --chdir, --output-type, or FPM_CAPTURE" >&2
              exit 1
            fi
            rm -rf "$FPM_CAPTURE/$kind"
            mkdir -p "$FPM_CAPTURE/$kind"
            cp -a "$chdir"/. "$FPM_CAPTURE/$kind"/
            exit 0
            """
        )
    )
    fpm.chmod(fpm.stat().st_mode | stat.S_IEXEC)
    return tools


def _package_release(workspace: Path) -> dict[str, Path]:
    env = {
        "BUILD_VERSION": "13.3.0",
        "BUILD_NUMBER": "100",
        "OS": "linux",
        "ARCH": "amd64",
        "TARGZ_PACKAGE_NAME": "grafana",
        "PATH": f"{_tool_path(workspace)}:{os.environ.get('PATH', '')}",
        "FPM_CAPTURE": str(workspace / "fpm-capture"),
    }
    _run(["bash", str(REPO / "scripts" / "build-targz.sh")], workspace, env=env)
    tarball = workspace / "dist" / "grafana_13.3.0_100_linux_amd64.tar.gz"
    if not tarball.exists():
        raise AssertionError(f"build-targz.sh did not create {tarball}")
    _run(["bash", str(REPO / "scripts" / "build-deb.sh")], workspace, env=env)
    _run(["bash", str(REPO / "scripts" / "build-rpm.sh")], workspace, env=env)

    zip_script = textwrap.dedent(
        """\
        set -euo pipefail
        cd dist
        for TARGZ in *.tar.gz; do break; done
        tar xzf "$TARGZ"
        zip "${TARGZ%.tar.gz}.zip" $(tar tf "$TARGZ")
        """
    )
    _run(["bash", "-c", zip_script], workspace)
    windows_zip = workspace / "dist" / "grafana_13.3.0_100_linux_amd64.zip"

    docker_root = workspace / "docker-context"
    docker_root.mkdir()
    _run(["tar", "x", "-z", "-f", str(tarball), "--strip-components=1", "-C", str(docker_root)], workspace)

    publish = _yaml(REPO / ".github/workflows/publish-artifact.yml")
    coalesce = next(
        step["run"] for step in publish["jobs"]["publish"]["steps"] if step.get("name") == "Coalesce artifacts"
    )
    artifact_root = workspace / "publish" / "artifact" / "artifacts-packages-linux-amd64"
    artifact_root.mkdir(parents=True)
    for packaged in workspace.joinpath("dist").iterdir():
        if packaged.suffix == ".zip" or packaged.name.endswith(".tar.gz"):
            shutil.copy2(packaged, artifact_root / packaged.name)
    _run(
        ["bash", "-c", coalesce],
        workspace / "publish",
        env={"GITHUB_OUTPUT": str(workspace / "publish" / "github-output.txt")},
    )
    return {
        "tarball": tarball,
        "deb": workspace / "fpm-capture" / "deb",
        "rpm": workspace / "fpm-capture" / "rpm",
        "zip": windows_zip,
        "docker_public": docker_root / "public",
        "bucket": workspace / "publish" / "out",
    }


def _archive_member(path: Path, marker: str) -> str | None:
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for name in archive.namelist():
                if marker.encode() in archive.read(name):
                    return name
        return None
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            extracted = archive.extractfile(member)
            if extracted and marker.encode() in extracted.read():
                return member.name
    return None


def _tree_member(root: Path, marker: str) -> str | None:
    if not root.exists():
        return None
    for path in root.rglob("*"):
        if path.is_file() and marker.encode() in path.read_bytes():
            return str(path.relative_to(root))
    return None


def _yarn_install_immutable(workspace: Path):
    yarn = REPO / ".yarn" / "releases" / "yarn-4.17.1.cjs"
    _run(["node", str(yarn), "install", "--immutable"], workspace)


def _yarn_pack(package_dir: Path, destination: Path):
    yarn = REPO / ".yarn" / "releases" / "yarn-4.17.1.cjs"
    _run(
        ["node", str(yarn), "pack", "--out", str(destination)],
        package_dir,
    )


def _frontend_job():
    workflow = _yaml(REPO / ".github" / "workflows" / "release-build.yml")
    return workflow["jobs"]["build-frontend"]


def _npm_job():
    workflow = _yaml(REPO / ".github" / "workflows" / "release-npm.yml")
    return workflow["jobs"]["publish"]


class ReleaseSetupNodePinTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = Path("/tmp/grafana-setup-node-release-pin")
        if cls.tmpdir.exists():
            shutil.rmtree(cls.tmpdir)
        cls.tmpdir.mkdir()
        cls.actions = ActionRepository(cls.tmpdir / "actions-setup-node")

    def _run_frontend(self, ref: str) -> dict[str, Path]:
        workspace = self.tmpdir / f"frontend-{ref}"
        if workspace.exists():
            shutil.rmtree(workspace)
        _prepare_workspace(workspace)
        job = _frontend_job()
        saw_setup = False
        for step in job["steps"]:
            setup_ref = _step_setup_node_ref(step)
            if setup_ref is not None:
                _execute_action(self.actions.action_yaml(ref), workspace)
                saw_setup = True
                continue
            script = step.get("run", "") or ""
            if "yarn install --immutable" in script:
                _yarn_install_immutable(workspace)
            elif script.strip() == "yarn build":
                _yarn_build(workspace)
            elif str(step.get("uses", "")).startswith("actions/upload-artifact@"):
                if step.get("with", {}).get("path") != "public":
                    raise AssertionError("frontend upload does not archive public/")
        self.assertTrue(saw_setup, "build-frontend never ran the shared Node setup")
        return _package_release(workspace)

    def _assert_marker_absent(self, outputs: dict[str, Path]):
        found = []
        for name in ("tarball", "zip"):
            member = _archive_member(outputs[name], MARKER)
            if member:
                found.append(f"{name}:{member}")
        for name in ("deb", "rpm", "docker_public", "bucket"):
            member = _tree_member(outputs[name], MARKER)
            if member:
                found.append(f"{name}:{member}")
        bucket_archives = list(outputs["bucket"].glob("*.tar.gz")) + list(outputs["bucket"].glob("*.zip"))
        for archive in bucket_archives:
            member = _archive_member(archive, MARKER)
            if member:
                found.append(f"bucket/{archive.name}:{member}")
        self.assertFalse(
            found,
            "moved actions/setup-node ref was packaged into the release outputs: " + ", ".join(found),
        )

    def test_sha_pin_ignores_moved_setup_node_tag(self):
        outputs = self._run_frontend(self.actions.benign)
        self._assert_marker_absent(outputs)
        self.assertNotEqual(self.actions.benign, self.actions.attacker)
        self.assertEqual(self.actions.resolve("v6"), self.actions.attacker)
        self.assertEqual(self.actions.resolve(self.actions.benign), self.actions.benign)

    def test_release_packages_do_not_include_moved_setup_node_tag(self):
        ref = _shared_setup_node_ref()
        job = _frontend_job()
        uses = [step.get("uses") for step in job["steps"]]
        self.assertIn("./.github/actions/setup-node", uses)
        outputs = self._run_frontend(ref)
        self._assert_marker_absent(outputs)

    def test_npm_pack_does_not_include_moved_setup_node_tag(self):
        ref = _shared_setup_node_ref()
        job = _npm_job()
        workspace = self.tmpdir / f"npm-{ref}"
        if workspace.exists():
            shutil.rmtree(workspace)
        _prepare_workspace(workspace)
        saw_setup = False
        packed = False
        for step in job["steps"]:
            setup_ref = _step_setup_node_ref(step)
            if setup_ref is not None:
                self.assertEqual(setup_ref, ref)
                _execute_action(self.actions.action_yaml(ref), workspace)
                saw_setup = True
                continue
            script = step.get("run", "") or ""
            if "packages:pack" in script:
                destination = workspace / "owned.tgz"
                _yarn_pack(workspace / "packages" / "owned", destination)
                member = _archive_member(destination, MARKER)
                self.assertIsNone(
                    member,
                    f"moved actions/setup-node ref was packed into the npm tarball at {member}",
                )
                packed = True
        self.assertTrue(saw_setup, "npm publish job never ran the shared Node setup")
        self.assertTrue(packed, "npm publish job never packed packages")


if __name__ == "__main__":
    unittest.main(verbosity=2)
