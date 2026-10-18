"""The packaged unit variant is derived from the source units and points at /opt, /etc, /var/lib."""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path

import pytest

from honeylens.setup import units

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "containers" / "systemd"
SOURCES = sorted(p for p in SOURCE_DIR.iterdir() if p.is_file())
VENV_BIN = "/opt/honeylens/venv/bin/"


def _active_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.name)
def test_no_checkout_or_state_reference_remains(path: Path) -> None:
    out = units.packaged(path.read_text())
    assert "%h/sensor-1.0" not in out
    assert "/home/sensor/sensor-1.0" not in out
    assert "honeylens-state" not in out
    assert not [ln for ln in _active_lines(out) if "%h" in ln]


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.name)
def test_env_file_workdir_and_state_dir_are_remapped(path: Path) -> None:
    out = units.packaged(path.read_text())
    for line in out.splitlines():
        if line.startswith("WorkingDirectory="):
            root = path.name in ROOT_UNITS
            assert line == ("WorkingDirectory=/" if root else "WorkingDirectory=/var/lib/honeylens")
        if "HONEYLENS_ENV_FILE=" in line:
            assert line.endswith("HONEYLENS_ENV_FILE=/etc/honeylens/secrets.env")
        if line.startswith("EnvironmentFile="):
            assert line == "EnvironmentFile=-/etc/honeylens/secrets.env"
        if line.startswith("Environment=INGEST_STATE_DIR="):
            assert line == "Environment=INGEST_STATE_DIR=/var/lib/honeylens/ingest"


def test_ingest_state_dir_is_present_where_the_source_had_it() -> None:
    src = (SOURCE_DIR / "honeylens-ingest-paloalto.service").read_text()
    assert "INGEST_STATE_DIR=" in src
    assert "INGEST_STATE_DIR=/var/lib/honeylens/ingest" in units.packaged(src)


def test_exec_binaries_are_declared_entry_points() -> None:
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["scripts"]
    seen = 0
    for path in SOURCES:
        for line in units.packaged(path.read_text()).splitlines():
            m = re.match(r"ExecStart=(\S+)", line)
            if not m:
                continue
            binary = m.group(1)
            if binary.startswith(VENV_BIN):
                assert binary[len(VENV_BIN) :] in scripts, (path.name, binary)
                seen += 1
            else:
                assert not binary.startswith("%h"), (path.name, binary)
    assert seen == 11  # 9 user units + mitm + ttl-deception


def test_unmapped_home_path_is_refused() -> None:
    with pytest.raises(units.UnmappedPath):
        units.packaged("[Service]\nExecStart=%h/elsewhere/bin/x\n")


def test_all_packaged_covers_every_source_and_leaves_sources_untouched() -> None:
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in SOURCES}
    out = units.all_packaged(SOURCE_DIR)
    assert set(out) == {p.name for p in SOURCES}
    assert all("honeylens-state" not in t for t in out.values())
    after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in SOURCES}
    assert before == after


ROOT_UNITS = ("honeylens-mitm@.service", "honeylens-ttl-deception.service")


def _workdir(text: str) -> str | None:
    return next((ln for ln in text.splitlines() if ln.startswith("WorkingDirectory=")), None)


@pytest.mark.parametrize("path", SOURCES, ids=lambda p: p.name)
def test_root_units_start_in_slash_and_user_units_in_the_state_dir(path: Path) -> None:
    out = units.packaged(path.read_text())
    if _workdir(path.read_text()) is None:  # timers have none
        assert _workdir(out) is None
    elif path.name in ROOT_UNITS:
        assert "User=root" in path.read_text()
        assert _workdir(out) == "WorkingDirectory=/"
    else:
        assert "User=root" not in path.read_text()
        assert _workdir(out) == "WorkingDirectory=/var/lib/honeylens"
