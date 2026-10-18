"""Every service that runs as the service account carries a baseline sandbox.

These processes read what attackers send and hold the database credentials. The directives
here need no mount namespace, so a user manager applies them without privileges; the ones
that do need one (``ProtectSystem``, ``PrivateTmp``) wait for a measurement on a sensor.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from honeylens.setup import units

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "containers" / "systemd"
BASELINE = {
    "NoNewPrivileges": "yes",
    "LockPersonality": "yes",
    "RestrictSUIDSGID": "yes",
    "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
    "SystemCallArchitectures": "native",
}
USER_UNITS = sorted(
    p.name for p in SOURCE_DIR.glob("*.service") if "User=root" not in p.read_text().splitlines()
)


def test_there_are_user_units_to_check() -> None:
    assert len(USER_UNITS) >= 8


@pytest.mark.parametrize("name", USER_UNITS)
def test_a_user_unit_carries_the_baseline(name: str) -> None:
    lines = [line.strip() for line in (SOURCE_DIR / name).read_text().splitlines()]
    for key, value in BASELINE.items():
        assert f"{key}={value}" in lines, f"{name}: {key}"


def test_the_packaged_units_keep_it() -> None:
    for name, text in units.all_packaged(SOURCE_DIR).items():
        if name.endswith(".service"):
            assert "NoNewPrivileges=yes" in text, name
