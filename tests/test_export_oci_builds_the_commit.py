"""export-oci.sh builds the images from `git archive HEAD`, never from the working tree.

The layout is stamped with HEAD's revision. A working-tree context would also carry what git
ignores but `COPY src ./src` still copies (``__pycache__/``, an ``*.egg-info/``), and
uncommitted edits; the stamp would then say "clean commit" about other code. A stub podman
records the build context and stops the export at the first build.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "containers" / "honeypot" / "export-oci.sh"

STUB = """#!/bin/sh
if [ "$1" = build ]; then
    for last in "$@"; do :; done
    printf '%s\\n' "$last" > "$RECORD/context"
    (cd "$last" && find . -type f | sort) > "$RECORD/files"
    exit 1
fi
exit 0
"""


def _run(tmp_path: Path, *names: str, **env: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    record = tmp_path / "record"
    record.mkdir()
    stub = tmp_path / "podman"
    stub.write_text(STUB)
    stub.chmod(0o755)
    r = subprocess.run(
        # names == ("",): no arguments at all (the default list)
        ["bash", str(SCRIPT), *([] if names == ("",) else (names or ("ssh",)))],
        capture_output=True,
        text=True,
        env={
            "PATH": "/usr/bin:/bin",
            "CONTAINER": str(stub),
            "RECORD": str(record),
            "EXPORT_OUT": str(tmp_path / "out"),
            **env,
        },
        check=False,
    )
    return r, record


def test_the_build_context_is_the_committed_tree_only(tmp_path: Path) -> None:
    r, record = _run(tmp_path)
    assert (record / "context").exists(), r.stderr
    context = Path((record / "context").read_text().strip())
    assert context.resolve() != ROOT.resolve(), "built from the working tree"
    files = {f.removeprefix("./") for f in (record / "files").read_text().split()}
    committed = set(
        subprocess.run(
            ["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
    )
    assert files, "empty context"
    assert files <= committed, sorted(files - committed)[:5]
    assert not any("__pycache__" in f or ".egg-info" in f for f in files)


def test_a_failed_export_leaves_neither_layout_nor_context(tmp_path: Path) -> None:
    r, record = _run(tmp_path)
    assert r.returncode != 0
    assert not (tmp_path / "out" / "images").exists()
    context = Path((record / "context").read_text().strip())
    assert not context.exists(), "temporary build context left behind"


def test_the_default_decoy_list_is_the_commit_s_manifest(tmp_path: Path) -> None:
    """Without names, the decoys come from the archived manifest, not from a working-tree
    venv (HP_BIN), which may be stale or carry an uncommitted manifest change."""
    r, record = _run(tmp_path, "", HP_BIN="/usr/bin/false")
    committed = tmp_path / "committed"
    committed.mkdir()
    archive = subprocess.run(
        ["git", "-C", str(ROOT), "archive", "--format=tar", "HEAD", "src"],
        capture_output=True,
        check=True,
    ).stdout
    subprocess.run(["tar", "-xf", "-", "-C", str(committed)], input=archive, check=True)
    expected = subprocess.run(
        [
            "python3",
            "-I",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "from honeylens.honeypots.manifest import HONEYPOTS; print(len(HONEYPOTS))",
            str(committed / "src"),
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert f"decoys from the manifest of {_head()}: {expected}" in r.stdout, (r.stdout, r.stderr)
    assert (record / "context").exists(), r.stderr


def _head() -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
