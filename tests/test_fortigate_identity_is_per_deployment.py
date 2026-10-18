"""The FortiGate decoy's host name and serial are made up per deployment.

Both were constants in the module, so every sensor's login page, API answers and config
backup named the same device. One observation was a search key for the whole fleet.
"""

from __future__ import annotations

import re
import stat
from pathlib import Path

import pytest

from honeylens.honeypots import honeypot_fortigate as fg


def test_two_volumes_get_two_identities(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = fg.deployment_identity(tmp_path / "a")
    b = fg.deployment_identity(tmp_path / "b")
    assert a != b
    assert a[0] != "FW-EDGE-01" and a[1] != "FGT60FTK22000001"
    assert re.fullmatch(r"FGT60FTK\d{8}", a[1])


def test_the_identity_survives_a_restart(tmp_path: Path) -> None:
    assert fg.deployment_identity(tmp_path) == fg.deployment_identity(tmp_path)
    assert stat.S_IMODE((tmp_path / "fgt_identity.json").stat().st_mode) == 0o600


def test_a_damaged_file_is_replaced_not_fatal(tmp_path: Path) -> None:
    (tmp_path / "fgt_identity.json").write_text("{not json")
    host, serial = fg.deployment_identity(tmp_path)
    assert host and serial
    assert fg.deployment_identity(tmp_path) == (host, serial)


def test_no_volume_still_gives_an_identity() -> None:
    host, serial = fg.deployment_identity(None)
    assert host != "FW-EDGE-01" and re.fullmatch(r"FGT60FTK\d{8}", serial)


def test_the_environment_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FORTIGATE_HOSTNAME", "LAB-FW-77")
    monkeypatch.setenv("FORTIGATE_SERIAL", "FGT60FTK00000042")
    assert fg.deployment_identity(tmp_path) == ("LAB-FW-77", "FGT60FTK00000042")


def test_the_module_no_longer_carries_the_fleet_wide_pair() -> None:
    assert fg.HOSTNAME != "FW-EDGE-01"
    assert fg.SERIAL_NUMBER != "FGT60FTK22000001"


# ------------------------------------------------- a sensor already in service keeps its face

from honeylens.honeypots import cli  # noqa: E402


def _pair(directory: Path, common_name: str) -> None:
    cli.ensure_self_signed(directory / "fortigate.crt", directory / "fortigate.key", common_name)


def test_a_sensor_in_service_keeps_the_name_its_certificate_was_issued_with(tmp_path: Path) -> None:
    """An upgrade must not change what a returning scanner sees. A sensor whose certificate
    still carries the old shared name keeps the old host name and serial with it, so page and
    certificate go on agreeing until an operator replaces the identity as one step."""
    _pair(tmp_path, "FW-EDGE-01")
    assert fg.deployment_identity(tmp_path) == ("FW-EDGE-01", "FGT60FTK22000001")
    assert not (tmp_path / "fgt_identity.json").exists()


def test_replacing_the_certificate_is_what_gives_a_new_identity(tmp_path: Path) -> None:
    _pair(tmp_path, "FW-EDGE-01")
    fg.deployment_identity(tmp_path)
    (tmp_path / "fortigate.crt").unlink()
    (tmp_path / "fortigate.key").unlink()
    _pair(tmp_path, "FGT61E1234567890")
    host, serial = fg.deployment_identity(tmp_path)
    assert host != "FW-EDGE-01" and serial != "FGT60FTK22000001"
    assert (tmp_path / "fgt_identity.json").exists()


def test_an_unreadable_certificate_is_not_taken_for_an_old_one(tmp_path: Path) -> None:
    (tmp_path / "fortigate.crt").write_text("not a certificate")
    assert fg.deployment_identity(tmp_path)[0] != "FW-EDGE-01"


# ------------------------------------------ the page and the certificate name one device


def test_the_page_shows_the_serial_the_certificate_was_issued_to(tmp_path: Path) -> None:
    """A FortiGate's factory certificate is issued to its serial number. The first sensor to
    get an identity of its own (2026-11-29) presented one serial in the certificate and
    another on the login page, which no real appliance does."""
    _pair(tmp_path, "FGT61E1234567890")
    host, serial = fg.deployment_identity(tmp_path)
    assert serial == "FGT61E1234567890" and host
    assert fg.deployment_identity(tmp_path) == (host, serial)  # and it is what was stored


def test_a_certificate_issued_to_a_host_name_gives_no_serial(tmp_path: Path) -> None:
    _pair(tmp_path, "vpn.example.org")
    assert re.fullmatch(r"FGT60FTK\d{8}", fg.deployment_identity(tmp_path)[1])


def test_a_stored_identity_is_not_rewritten_to_match(tmp_path: Path) -> None:
    """A sensor that already presents a pair keeps it: changing what scanners see is an
    operator's step, not a side effect of an upgrade."""
    _pair(tmp_path, "FGT61E1234567890")
    (tmp_path / "fgt_identity.json").write_text(
        '{"hostname": "HQ-FW-11", "serial": "FGT60FTK00000042"}'
    )
    assert fg.deployment_identity(tmp_path) == ("HQ-FW-11", "FGT60FTK00000042")
