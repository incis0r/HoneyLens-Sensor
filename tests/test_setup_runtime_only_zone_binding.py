"""final-review-2 N1: the zones the management port is opened in are read from the runtime
bindings, and the move then reloads firewalld, which drops a runtime-only binding. When a
management interface's runtime zone is not the zone it will have after a reload, the move
(and the way back, which shares the zone function) refuses before anything changes."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Result
from tests.setup_apply_fakes import Host, make_paths

MP = 2222


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        decoys=("ssh", "telnet"),
        management_port=MP,
        management_interfaces=("eth1",),
        hardening=Hardening(move_sshd=True, open_firewall=True),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


@pytest.fixture
def host(tmp_path: Path) -> Host:
    h = Host(make_paths(tmp_path))
    h.fw_zones = {"public", "internal"}
    h.fw_active = {"public": ["interfaces: eth0"], "internal": ["interfaces: eth1"]}
    return h


def _refused(host: Host, cfg: SensorConfig) -> str:
    with pytest.raises(apply.StepFailed) as exc:
        host.apply(cfg)
    assert exc.value.step == "validate"
    assert not host.paths.sshd_dropin.exists()
    assert not host.paths.secrets.exists()
    return " ".join(str(exc.value).split())


def test_a_runtime_only_binding_refuses_the_move_naming_both_zones(host: Host) -> None:
    host.fw_iface_perm = {"eth0": "public"}  # eth1 is bound to internal at runtime only
    text = _refused(host, _cfg())
    assert "eth1" in text and "internal" in text and "public" in text
    assert "--permanent --zone=internal --change-interface=eth1" in text


def test_a_permanent_binding_lets_the_move_go(host: Host) -> None:
    host.fw_iface_perm = {"eth0": "public", "eth1": "internal"}
    host.apply(_cfg())
    assert ("internal", "port", f"{MP}/tcp") in host.fw_rules


def test_a_networkmanager_binding_survives_a_reload_and_passes(host: Host) -> None:
    host.fw_iface_perm = {"eth0": "public"}
    host.nm_zones = {"eth1": "internal"}
    host.apply(_cfg())


def test_a_networkmanager_zone_that_differs_from_runtime_refuses(host: Host) -> None:
    host.fw_iface_perm = {"eth0": "public"}
    host.nm_zones = {"eth1": ""}  # NM puts it in the default zone at the next reload
    _refused(host, _cfg())


def test_an_unreadable_zone_of_interface_refuses(host: Host) -> None:
    def broken(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[-1].startswith("--get-zone-of-interface=") and "--permanent" in argv:
            return Result(1, "", "Error: something")
        return None

    host.override = broken
    _refused(host, _cfg())


def test_the_way_back_shares_the_check(host: Host) -> None:
    host.fw_iface_perm = {"eth0": "public", "eth1": "internal"}
    host.fw_services = {"public": {"ssh"}, "internal": {"ssh"}}
    host.apply(_cfg())  # moved, permanent binding
    host.fw_iface_perm = {"eth0": "public"}  # now runtime-only
    with pytest.raises(apply.StepFailed) as exc:
        host.apply(_cfg(hardening=Hardening(move_sshd=False, open_firewall=True)))
    assert exc.value.step == "validate"
    assert "eth1" in str(exc.value) and "permanent" in str(exc.value)


def test_without_management_interfaces_nothing_is_compared(host: Host) -> None:
    host.fw_iface_perm = {}
    host.apply(_cfg(management_interfaces=()))
