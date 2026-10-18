"""The move opens the management port in every zone management traffic arrives in, the
same zones the way back checks (one function), never in a zone bound to sources or one
that drops or rejects; it refuses before anything changes when the zones cannot be read."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply, model
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import Host, make_paths

MP = 2222


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        decoys=("ssh", "telnet"),
        management_port=MP,
        hardening=Hardening(move_sshd=True, open_firewall=True),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


@pytest.fixture
def host(tmp_path: Path) -> Host:
    h = Host(make_paths(tmp_path))
    h.fw_zones = {"public", "internal", "trusted", "drop"}
    return h


def _opened(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls if f"--add-port={MP}/tcp" in c.argv]


def test_the_management_interface_zone_is_opened_not_only_the_default(host: Host) -> None:
    host.fw_active = {"public": ["interfaces: eth0"], "internal": ["interfaces: eth1"]}
    rec = host.apply(_cfg(management_interfaces=("eth1",)))
    assert _opened(rec) == [
        ["firewall-cmd", "--permanent", "--zone=internal", f"--add-port={MP}/tcp"]
    ]
    assert ("internal", "port", f"{MP}/tcp") in host.fw_runtime


def test_without_management_interfaces_every_arrival_zone_is_opened(host: Host) -> None:
    host.fw_active = {"public": ["interfaces: eth0"], "internal": ["interfaces: eth1"]}
    rec = host.apply(_cfg())
    zones = sorted(a[2] for a in _opened(rec))
    assert zones == ["--zone=internal", "--zone=public"]


def test_a_source_bound_or_dropping_zone_is_never_opened(host: Host) -> None:
    host.fw_active = {
        "public": ["interfaces: eth0"],
        "trusted": ["sources: 203.0.113.0/24"],
        "drop": ["interfaces: eth1"],
    }
    host.fw_targets = {"drop": "DROP"}
    rec = host.apply(_cfg())
    assert [a[2] for a in _opened(rec)] == ["--zone=public"]


def test_unreadable_zones_refuse_the_move_before_anything_changes(host: Host) -> None:
    def broken(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv == ["firewall-cmd", "--get-active-zones"]:
            return Result(1, "", "Error: something")
        return None

    host.override = broken
    with pytest.raises(apply.StepFailed) as exc:
        host.apply(_cfg())
    assert exc.value.step == "validate"
    assert "zone" in str(exc.value)
    assert not host.paths.sshd_dropin.exists()
    assert not (host.paths.etc / "secrets.env").exists()


def test_no_zone_that_may_be_opened_refuses_the_move(host: Host) -> None:
    host.fw_zone = "drop"
    host.fw_active = {"drop": ["interfaces: eth0"]}
    host.fw_targets = {"drop": "DROP"}
    with pytest.raises(apply.StepFailed) as exc:
        host.apply(_cfg())
    assert exc.value.step == "validate"
    assert not host.paths.sshd_dropin.exists()


def test_the_move_and_the_way_back_use_one_zone_function(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []
    real = apply.management_zones

    def spy(run, cfg):  # type: ignore[no-untyped-def]
        seen.append("called")
        return real(run, cfg)

    monkeypatch.setattr(apply, "management_zones", spy)
    host.apply(_cfg())
    assert seen  # the move
    seen.clear()
    host.apply(_cfg(hardening=Hardening(move_sshd=False, open_firewall=True)))
    assert seen  # the way back


def test_firewalld_stopped_opens_nothing_as_before(host: Host) -> None:
    host.firewalld_running = False
    host.fw_unit = "disabled"
    rec = host.apply(_cfg(hardening=Hardening(move_sshd=True, open_firewall=False)))
    assert _opened(rec) == []


def test_move_zones_names_each_zone_and_says_who_will_not_reach_the_port(host: Host) -> None:
    host.fw_active = {
        "public": ["interfaces: eth0"],
        "trusted": ["sources: 203.0.113.0/24"],
    }
    mz = apply.move_zones(host.runner(), _cfg())
    assert mz is not None
    assert [a.zone for a in mz.open_in] == ["public"]
    assert any("trusted" in why and "203.0.113.0/24" in why for why in mz.not_reached)


def test_the_plan_names_the_zones_the_port_is_opened_in(tmp_path: Path) -> None:
    from tests.test_setup_cli import MOVING, World

    host = Host(make_paths(tmp_path / "h"))
    host.fw_zones = {"public", "trusted"}
    host.fw_active = {"public": ["interfaces: eth0"], "trusted": ["sources: 203.0.113.0/24"]}
    w = World(tmp_path)
    w.paths = host.paths
    w.rec = Recording(lambda a, u, i: w._script(a, u, i) or host._script(a, u, i))
    w.toml.write_text(model.dump(MOVING))
    assert w.main(["apply"], read=lambda prompt: "no") == 0
    text = " ".join(w.out.lines)
    assert "read when applying" not in text
    assert "2222/tcp is opened in zone(s) public" in text
    assert "trusted" in text and "will not reach 2222/tcp" in text


def test_the_plan_command_runs_nothing_and_says_the_zones_are_read_when_applying(
    tmp_path: Path,
) -> None:
    from tests.test_setup_cli import MOVING, World

    w = World(tmp_path, euid=1000)
    w.toml.write_text(model.dump(MOVING))
    assert w.main(["plan"]) == 0
    assert w.rec.calls == []
    assert "read when applying" in " ".join(w.out.lines)


def test_before_apply_unreadable_zones_are_said(tmp_path: Path) -> None:
    from tests.test_setup_cli import MOVING, World

    w = World(tmp_path)  # firewall-cmd answers nothing: the default zone is no name
    w.toml.write_text(model.dump(MOVING))
    assert w.main(["apply"], read=lambda prompt: "no") == 0
    assert "could not be read here" in " ".join(w.out.lines)
