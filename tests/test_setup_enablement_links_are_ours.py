"""final-review-2 C1: the links `systemctl --user enable` writes into the service account's
~/.config/systemd/user/*.wants/ are the configurator's own, not "units of its own": a second
apply must not be refused for them. Hand-made units, and links to them, still refuse."""

from __future__ import annotations

from pathlib import Path

import pytest

from honeylens.setup import apply
from honeylens.setup.model import Features, SensorConfig
from tests.setup_apply_fakes import Host, make_paths

CFG = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh", "fortigate"))


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(make_paths(tmp_path))


def _user_dir(host: Host) -> Path:
    home = host.paths.service_home
    assert home is not None
    return home / ".config" / "systemd" / "user"


def test_the_first_apply_leaves_enablement_links_where_systemd_puts_them(host: Host) -> None:
    host.apply(CFG)
    d = _user_dir(host)
    api = d / "default.target.wants" / "honeylens-api.service"
    timer = d / "timers.target.wants" / "honeylens-db-retention.timer"
    assert api.is_symlink() and timer.is_symlink()
    assert Path(api.readlink()).parent == host.paths.packaged_user_units


def test_a_second_apply_after_the_first_succeeds(host: Host) -> None:
    host.apply(CFG)
    host.apply(CFG)
    host.apply(CFG)  # and a third


def test_turning_a_feature_off_on_a_second_apply_removes_its_link(host: Host) -> None:
    on = SensorConfig(
        presented_name="edge-gw-01", exposure="public", decoys=("ssh",),
        features=Features(ai_backend="ollama"),
    )  # fmt: skip
    host.apply(on)
    link = _user_dir(host) / "default.target.wants" / "honeylens-ai-analyzer.service"
    assert link.is_symlink()
    host.apply(SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh",)))
    assert not link.is_symlink()


def test_a_hand_made_regular_unit_still_refuses(host: Host) -> None:
    host.apply(CFG)
    made = _user_dir(host) / "honeylens-api.service"
    made.write_text("[Service]\nExecStart=/bin/true\n")
    with pytest.raises(apply.StepFailed, match="units of its own") as exc:
        host.apply(CFG)
    assert str(made) in str(exc.value)


def test_a_regular_file_in_a_wants_directory_still_refuses(host: Host) -> None:
    host.apply(CFG)
    made = _user_dir(host) / "default.target.wants" / "hp-extra.service"
    made.write_text("[Service]\n")
    with pytest.raises(apply.StepFailed, match="units of its own"):
        host.apply(CFG)


def test_a_wants_link_to_a_hand_made_unit_still_refuses(host: Host, tmp_path: Path) -> None:
    host.apply(CFG)
    own = tmp_path / "elsewhere" / "honeylens-api.service"
    own.parent.mkdir()
    own.write_text("[Service]\n")
    link = _user_dir(host) / "default.target.wants" / "honeylens-api.service"
    link.unlink()
    link.symlink_to(own)
    with pytest.raises(apply.StepFailed, match="units of its own") as exc:
        host.apply(CFG)
    assert str(link) in str(exc.value)


def test_a_relative_wants_link_escaping_into_the_home_refuses(host: Host) -> None:
    host.apply(CFG)
    d = _user_dir(host)
    (d / "honeylens-x.service").write_text("[Service]\n")
    link = d / "default.target.wants" / "honeylens-x.service"
    link.symlink_to("../honeylens-x.service")
    with pytest.raises(apply.StepFailed, match="units of its own"):
        host.apply(CFG)


def test_a_wants_link_named_otherwise_than_its_packaged_target_refuses(host: Host) -> None:
    host.apply(CFG)
    link = _user_dir(host) / "default.target.wants" / "honeylens-other.service"
    link.symlink_to(host.paths.packaged_user_units / "honeylens-api.service")
    with pytest.raises(apply.StepFailed, match="units of its own"):
        host.apply(CFG)


def test_a_dangling_wants_link_into_the_packaged_directory_does_not_block(host: Host) -> None:
    host.apply(CFG)
    link = _user_dir(host) / "default.target.wants" / "honeylens-retired.service"
    link.symlink_to(host.paths.packaged_user_units / "honeylens-retired.service")
    assert not link.exists()  # a unit a package update removed
    host.apply(CFG)


def test_a_link_outside_a_wants_directory_still_refuses_even_into_packaged(host: Host) -> None:
    host.apply(CFG)
    link = _user_dir(host) / "honeylens-api.service"  # `systemctl link`: shadows the unit
    link.symlink_to(host.paths.packaged_user_units / "honeylens-api.service")
    with pytest.raises(apply.StepFailed, match="units of its own"):
        host.apply(CFG)
