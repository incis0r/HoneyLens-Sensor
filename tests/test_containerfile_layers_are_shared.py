"""The honeypot images must share every expensive layer.

One Containerfile builds ~45 images that differ only in ``ARG HONEYPOT``. Every instruction
after that ARG is rebuilt per image, so anything that writes files there is duplicated 45
times. This parses the Containerfile text (no container tool needed) and pins the layout
that keeps the per-image part empty:

    deps -> builder (our code)  \
    deps -> runtime-base (clean-up, user, directories) -> final (COPY from builder, ARG)
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "containers" / "honeypot" / "Containerfile"

# Instructions that add no filesystem content (RUN is judged separately).
METADATA_ONLY = {"ENV", "LABEL", "STOPSIGNAL", "VOLUME", "USER", "WORKDIR", "ENTRYPOINT", "ARG"}
WRITING_COMMANDS = ("dnf", "pip", "useradd", "mkdir", "chown", "chmod", "rm ", "cp ", "mv ", "tee")


def _instructions() -> list[tuple[str, str]]:
    """(keyword, rest) per instruction, comments dropped, continuations joined."""
    out: list[tuple[str, str]] = []
    buf = ""
    for raw in CONTAINERFILE.read_text().splitlines():
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if buf and line.startswith("#"):
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        keyword, _, rest = buf.partition(" ")
        out.append((keyword.upper(), rest.strip()))
        buf = ""
    return out


def _stages() -> dict[str, list[tuple[str, str]]]:
    stages: dict[str, list[tuple[str, str]]] = {}
    current = None
    for keyword, rest in _instructions():
        if keyword == "FROM":
            m = re.search(r"\bAS\s+(\S+)\s*$", rest, re.IGNORECASE)
            current = m.group(1) if m else f"stage{len(stages)}"
            stages[current] = [(keyword, rest)]
        elif current is not None:
            stages[current].append((keyword, rest))
    return stages


def _from(stage: str) -> str:
    return _stages()[stage][0][1].split()[0]


def test_the_stages_exist_and_chain_as_designed():
    stages = _stages()
    assert {"deps", "builder", "runtime-base"} <= set(stages)
    assert _from("builder") == "deps"
    assert _from("runtime-base") == "deps"
    final = list(stages)[-1]
    assert final not in {"deps", "builder", "runtime-base"}
    assert _from(final) == "runtime-base"


def test_dependencies_are_installed_from_the_lock_before_our_code_arrives():
    """The deps stage installs requirements.txt whole, hash-checked, and nothing else.

    That is correct only because requirements.txt is EXACTLY the closure of the package's
    declared runtime dependencies (host-only and optional libraries are in
    requirements-host.txt, see tests/test_lock_carries_hashes.py): an attacker-facing image must
    not carry them. Before the split the lock was wider, and this stage installed a stub package
    under `-c requirements.txt` instead; with a hashed lock that form fails outright (pip enters
    hash-checking mode and refuses the unhashed local project).
    """
    deps = _stages()["deps"]
    text = [f"{k} {r}" for k, r in deps]
    segments = [s.strip() for t in text for s in t.split("&&")]
    lock_installs = [s for s in segments if "pip install" in s and "--upgrade pip" not in s]
    assert lock_installs == [
        "/opt/honeylens/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.txt"
    ], lock_installs
    assert not any("requirements-host" in t for t in text), "host extras must not reach a decoy"
    assert not any("-c requirements.txt" in t for t in text)
    # Dependencies must not depend on our code: no src tree in the deps stage at all.
    assert not any(k == "COPY" and re.search(r"\bsrc\b", r) for k, r in deps)
    assert not any("src/honeylens" in t for t in text)
    # Only the lock: this layer is rebuilt when requirements.txt changes and for nothing else.
    copies = [r for k, r in deps if k == "COPY"]
    assert copies == ["requirements.txt ./"], copies
    builder = _stages()["builder"]
    install_at = next(
        i for i, (k, r) in enumerate(builder) if "pip install" in r and "--no-deps" in r
    )
    copy_at = next(i for i, (k, r) in enumerate(builder) if k == "COPY" and "src" in r)
    assert copy_at < install_at
    # deps no longer copies them, so the builder must: `pip install .` needs the project metadata.
    meta_at = next(
        i
        for i, (k, r) in enumerate(builder)
        if k == "COPY" and {"pyproject.toml", "README.md"} <= set(r.split())
    )
    assert meta_at < install_at


def test_runtime_base_does_all_the_cleanup_once():
    text = " ".join(r for k, r in _stages()["runtime-base"])
    assert "dnf -y remove" in text
    assert "pip uninstall" in text
    assert "useradd --uid 1000" in text
    assert "mkdir -p" in text and "chown" in text


def test_the_final_stage_copies_only_our_code_from_the_builder():
    final = _stages()[list(_stages())[-1]]
    copies = [r for k, r in final if k == "COPY"]
    assert len(copies) == 1, "our code must be one COPY layer"
    assert copies[0].startswith("--from=builder")
    assert all(k != "COPY" for k, _ in _stages()["runtime-base"])


def test_nothing_after_arg_honeypot_writes_files():
    final = _stages()[list(_stages())[-1]]
    arg_at = next(i for i, (k, r) in enumerate(final) if k == "ARG" and r.startswith("HONEYPOT"))
    assert any(k == "COPY" for k, _ in final[:arg_at]), "the code COPY must precede the ARG"
    for keyword, rest in final[arg_at + 1 :]:
        if keyword == "RUN":
            assert not any(c in rest for c in WRITING_COMMANDS), rest
            assert "test -n" in rest or "honeylens-hp --list" in rest, rest
        else:
            assert keyword in METADATA_ONLY, f"{keyword} writes files after ARG HONEYPOT"
    # And the only checks that remain are the two read-only ones.
    runs = [r for k, r in final[arg_at + 1 :] if k == "RUN"]
    assert len(runs) == 2


def test_the_runtime_contract_is_unchanged():
    final = dict(_stages()[list(_stages())[-1]][::-1])  # last occurrence per keyword
    assert final["USER"] == "honeylens"
    assert final["STOPSIGNAL"] == "SIGINT"
    assert final["ENTRYPOINT"] == '["/bin/sh", "-c", "exec honeylens-hp \\"$HONEYPOT\\""]'
    base = " ".join(r for k, r in _stages()["runtime-base"])
    assert "useradd --uid 1000" in base


def test_src_has_exactly_the_top_level_packages_the_build_is_known_to_ship():
    """pip installs every top-level package under src/; a third one must be noticed and reviewed."""
    found = {
        p.name for p in (ROOT / "src").iterdir() if p.is_dir() and (p / "__init__.py").exists()
    }
    assert found == {"honeylens", "honeylens_plugin_api"}


def test_the_builder_stages_what_pip_installed_not_hand_named_paths():
    builder = " ".join(r for k, r in _stages()["builder"])
    assert "importlib.metadata" in builder and "distribution('honeylens').files" in builder
    # No package named by hand: a second top-level package (honeylens_plugin_api) was once left behind.
    assert "site-packages/honeylens" not in builder
    assert "bin/honeylens-" not in builder
    assert "RECORD lists paths outside" in builder
    # The venv's lib64 is a symlink to lib: staging through it makes a second, real directory.
    assert "os.path.realpath" in builder


def test_runtime_base_leaves_the_directory_it_is_about_to_delete():
    run = next(r for k, r in _stages()["runtime-base"] if k == "RUN" and "rm -rf /build" in r)
    assert run.index("cd /") < run.index("rm -rf /build")


def test_staging_never_skips_a_record_entry_that_is_missing():
    builder = " ".join(r for k, r in _stages()["builder"])
    assert " if os.path.isfile" not in builder, (
        "a missing file must abort the build, not be skipped"
    )
    assert "not a regular file" in builder and builder.count("sys.exit(") >= 2


def test_staged_directories_keep_the_source_modes():
    builder = " ".join(r for k, r in _stages()["builder"])
    assert "shutil.copystat" in builder
