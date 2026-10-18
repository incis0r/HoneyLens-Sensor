"""After the move, a ``Port 22`` in one of this host's own sshd files keeps sshd on 22 as well
(Port lines add up across files; measured on Rocky 9). honeylens-setup never edits those
files, so it cannot remove the line: the move stands (the management port works), but apply
ends with a finding naming the file, prove's "sshd off port 22" row is NO, and the plan says
so before anything is applied."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from honeylens.setup import apply, prove
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Result
from tests.setup_apply_fakes import Host, make_paths
from tests.test_setup_cli import MOVING, World, _world

MP = 2222
MOVED = apply._sshd_text([MP])
FORWARD_22 = "--add-forward-port=port=22:proto=tcp:toport=30022"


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
    return Host(make_paths(tmp_path))


def _operator_file(host: Host, name: str, text: str) -> Path:
    path = host.paths.sshd_dropin.parent / name
    path.write_text(text)
    return path


def _main_config(paths: Any) -> Path:
    return paths.sshd_dropin.parent.parent / "sshd_config"


# ------------------------------------------------------------------ apply


def test_an_operator_port_22_is_a_finding_and_the_move_stands(host: Host) -> None:
    path = _operator_file(host, "50-operator.conf", "# kept from the image\nPort 22\n")
    host.operator_ports = [22]
    rec = host.apply(_cfg())
    assert host.paths.sshd_dropin.read_text() == MOVED  # not rolled back
    assert [a for a in (c.argv for c in rec.calls) if FORWARD_22 in a]
    (finding,) = host.findings
    assert "sshd still listens on port 22" in finding
    assert f"{path}:2" in finding
    assert "systemctl reload sshd" in finding
    assert "IPv6" in finding and "port=22:proto=tcp:toport=30022" in finding


def test_the_main_file_is_named_too_and_comments_and_other_ports_are_not(host: Host) -> None:
    main = _main_config(host.paths)
    main.write_text(
        "#Port 22\nPort 2200\n  port   22  \nInclude /etc/ssh/sshd_config.d/*.conf\n"
        "Match User operator\n    Port 22\n"
    )
    host.operator_ports = [2200, 22]
    host.apply(_cfg())
    (finding,) = host.findings
    assert f"{main}:3" in finding
    assert f"{main}:1" not in finding and f"{main}:2" not in finding
    assert f"{main}:6" not in finding


def test_port_22_with_no_file_found_still_is_a_finding(host: Host) -> None:
    host.operator_ports = [22]  # set where honeylens-setup does not look
    host.apply(_cfg())
    (finding,) = host.findings
    assert "sshd still listens on port 22" in finding
    assert "could not find" in finding


def test_a_clean_move_has_no_finding(host: Host) -> None:
    _operator_file(host, "50-operator.conf", "#Port 22\nPermitRootLogin no\n")
    host.apply(_cfg())
    assert host.findings == []


def test_a_rerun_of_the_finished_move_reports_it_again(host: Host) -> None:
    host.apply(_cfg())
    _operator_file(host, "50-operator.conf", "Port 22\n")
    host.operator_ports = [22]
    host.sshd_seen.clear()
    host.apply(_cfg())
    assert host.sshd_seen == []  # nothing to change in our drop-in
    assert len(host.findings) == 1


def test_without_the_firewall_choice_the_finding_says_22_is_open_from_outside(
    host: Host,
) -> None:
    _operator_file(host, "50-operator.conf", "Port 22\n")
    host.operator_ports = [22]
    host.apply(_cfg(hardening=Hardening(move_sshd=True, open_firewall=False)))
    (finding,) = host.findings
    assert "nothing forwards port 22" in finding
    assert "IPv4 and IPv6" in finding


def test_sshd_T_failing_after_the_move_is_a_finding_not_a_failure(host: Host) -> None:
    def broken_after_move(argv: list[str], as_user: str | None, stdin: str | None) -> Any:
        if argv[:2] == ["sshd", "-T"] and "arm" in host.events:
            return Result(255, "", "boom")
        return None

    host.override = broken_after_move
    host.apply(_cfg())
    assert host.paths.sshd_dropin.read_text() == MOVED
    (finding,) = host.findings
    assert "could not be read" in finding and "boom" in finding


def test_no_finding_check_without_the_move(host: Host) -> None:
    host.operator_ports = [22]
    rec = host.apply(_cfg(hardening=Hardening(move_sshd=False, open_firewall=True)))
    assert host.findings == []
    assert not [c for c in rec.calls if c.argv[:2] == ["sshd", "-T"]]


# ------------------------------------------------------------------ prove


def _rows(host: Host) -> list[tuple[str, bool]]:
    return prove.sshd_port_22_rows(
        _cfg(),
        run=host.runner(),
        drop=host.paths.sshd_dropin,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
        banner=lambda address, port: host.banner(port, 1.0),
        address="192.0.2.20",
    )


def test_prove_says_no_while_sshd_still_holds_22(host: Host) -> None:
    host.operator_ports = [22]
    host.apply(_cfg())
    assert _rows(host) == [("sshd off port 22", False)]


def test_prove_a_clean_move_is_off_22(host: Host) -> None:
    host.apply(_cfg())
    assert _rows(host) == [("sshd off port 22", True)]


def _proved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, off_22: bool) -> World:
    w = _world(tmp_path, cfg=MOVING)
    monkeypatch.setattr(prove, "sshd_row", lambda cfg, **kw: ("sshd owns management port", True))
    monkeypatch.setattr(
        prove, "sshd_port_22_rows", lambda cfg, **kw: [("sshd off port 22", off_22)]
    )
    return w


def test_the_proof_is_not_proven_while_sshd_holds_22(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = _proved(tmp_path, monkeypatch, off_22=False)
    assert w.main(["prove"]) == 1
    assert "sshd off port 22: NO" in w.out.text and "NOT PROVEN" in w.out.text


def test_the_proof_is_proven_when_sshd_left_22(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = _proved(tmp_path, monkeypatch, off_22=True)
    assert w.main(["prove"]) == 0
    assert "sshd off port 22: yes" in w.out.text and "PROVEN." in w.out.text


def test_apply_prints_its_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w = _proved(tmp_path, monkeypatch, off_22=False)
    applied: list[SensorConfig] = []

    def apply_run(cfg: SensorConfig, **kw: Any) -> list[str]:
        applied.append(cfg)
        return ["sshd still listens on port 22 after the move: remove it"]

    w.apply_run = apply_run  # type: ignore[method-assign,assignment]
    assert w.main(["apply", "--yes"]) == 1
    text = w.out.text
    assert "FINDING: sshd still listens on port 22 after the move" in text
    assert text.index("FINDING") < text.index("NOT PROVEN")


# ------------------------------------------------------------------ the plan


def _squeezed(text: str) -> str:
    return "".join(text.split())


def test_the_plan_says_sshd_remains_on_22_until_the_line_is_removed(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MOVING, euid=1000)
    path = w.paths.sshd_dropin.parent / "50-operator.conf"
    path.write_text("Port 22\n")
    assert w.main(["plan"]) == 0
    assert w.rec.calls == []  # read from the files; no command
    text = _squeezed(w.out.text)  # the plan is wrapped, long paths across lines
    assert _squeezed(f"{path}:1") in text
    assert _squeezed("sshd will remain on 22 locally until you remove that line") in text


def test_the_plan_of_a_clean_host_promises_nothing_about_a_foreign_line(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MOVING, euid=1000)
    assert w.main(["plan"]) == 0
    assert _squeezed("will remain on 22") not in _squeezed(w.out.text)


def test_the_plan_says_when_a_file_could_not_be_read(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MOVING, euid=1000)
    main = _main_config(w.paths)
    main.write_text("Port 22\n")
    main.chmod(0o000)
    try:
        assert w.main(["plan"]) == 0
    finally:
        main.chmod(0o600)
    assert _squeezed(f"{main} could not be read") in _squeezed(w.out.text)


def test_foreign_port_lines_reads_only_other_files(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    paths.sshd_dropin.write_text("Port 22\nPort 2222\n")  # ours: never counted
    other = paths.sshd_dropin.parent / "70-other.conf"
    other.write_text("Port=22\n")
    found, unreadable = apply.foreign_port_lines(paths.sshd_dropin)
    assert found == [f"{other}:1"] and unreadable == []
