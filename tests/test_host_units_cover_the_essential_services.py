"""The two host services without which a sensor runs decoys and stores nothing have a source unit.

``honeylens-api`` and ``honeylens-ingest-honeypot`` used to be copied by hand onto each host.
A packaged sensor built from the source units alone would have started the decoys and never
moved one event into the database, with no error anywhere. One source of truth for the fleet
and the package.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

from honeylens.setup import units

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "containers" / "systemd"
NAMES = ["honeylens-api.service", "honeylens-ingest-honeypot.service"]


@pytest.mark.parametrize("name", NAMES)
def test_the_source_unit_exists(name: str) -> None:
    assert (SOURCE_DIR / name).is_file()


@pytest.mark.parametrize("name", NAMES)
def test_exec_start_binary_is_a_declared_entry_point(name: str) -> None:
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["scripts"]
    text = (SOURCE_DIR / name).read_text()
    match = re.search(r"^ExecStart=%h/sensor-1\.0/\.venv/bin/(\S+)", text, re.M)
    assert match, f"{name}: no ExecStart under the checkout venv"
    assert match.group(1) in scripts


@pytest.mark.parametrize("name", NAMES)
def test_user_unit_shape_matches_the_other_user_units(name: str) -> None:
    text = (SOURCE_DIR / name).read_text()
    for line in (
        "WorkingDirectory=%h/sensor-1.0",
        "Environment=HONEYLENS_ENV_FILE=%h/honeylens-state/.env",
        "UMask=0077",
        "WantedBy=default.target",
    ):
        assert line in text.splitlines(), (name, line)
    assert "/home/" not in text


@pytest.mark.parametrize("name", NAMES)
def test_the_packaged_text_points_at_opt_and_etc(name: str) -> None:
    out = units.all_packaged(SOURCE_DIR)
    assert name in out
    text = out[name]
    assert re.search(r"^ExecStart=/opt/honeylens/venv/bin/honeylens-", text, re.M)
    assert "/etc/honeylens/secrets.env" in text
    assert "%h" not in text


@pytest.mark.parametrize(
    ("name", "restart_sec"),
    [("honeylens-api.service", 5), ("honeylens-ingest-honeypot.service", 10)],
)
def test_long_running_daemons_restart_even_after_a_clean_exit(name: str, restart_sec: int) -> None:
    lines = (SOURCE_DIR / name).read_text().splitlines()
    assert "Restart=always" in lines
    assert f"RestartSec={restart_sec}" in lines


def test_honeypot_ingest_keeps_no_offset_file_so_needs_no_state_dir() -> None:
    """INGEST_STATE_DIR is read only by ingest.state (fortigate/paloalto/suricata).

    The honeypot ingest does not import it, so its unit carries no such variable. If it ever
    starts to, this fails and the unit must gain INGEST_STATE_DIR like the fortigate one.
    """
    import subprocess
    import sys

    code = (
        "import sys, honeylens.ingest.honeypot; sys.exit('honeylens.ingest.state' in sys.modules)"
    )
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0
