"""``move_sshd = false`` after an earlier move gives port 22 back to sshd with the guarantees of
the move: the firewalld step has already taken the forward of 22 away from the decoy; then
(a) sshd listens on 22 and the management port, (b) the operator logs in on 22, (c) only our
``Port`` line goes, with the independent revert armed. A failed check restores the moved
configuration; unattended runs need the flag exactly when this change is needed."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply, cli, model, prove, render
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import Host, make_paths

MP = 2222
FORWARD_22 = ("public", "forward-port", "port=22:proto=tcp:toport=30022")
OPEN_MP = ("public", "port", f"{MP}/tcp")
ETH0 = "192.0.2.20"
MOVED = apply._sshd_text([MP])


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        decoys=("ssh", "telnet"),
        management_port=MP,
        hardening=Hardening(move_sshd=True, open_firewall=True),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


BACK = Hardening(move_sshd=False, open_firewall=True)


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(make_paths(tmp_path))


def _argvs(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls]


def _drop(host: Host) -> str | None:
    d = host.paths.sshd_dropin
    return d.read_text() if d.exists() else None


def _moved(host: Host, **kw: object) -> None:
    host.apply(_cfg(**kw))
    assert FORWARD_22 in host.fw_rules and OPEN_MP in host.fw_rules
    host.sshd_seen.clear()
    host.events.clear()
    host.probes.clear()
    host.probe_addresses.clear()
    host.armed_with.clear()


# ------------------------------------------------------------------ the good path


def test_the_way_back_removes_only_our_port_line_in_order_through_two_phases(host: Host) -> None:
    _moved(host)
    rec = host.apply(_cfg(hardening=BACK))
    argvs = _argvs(rec)
    widen = apply._sshd_text([22, MP])
    # (a) 22 and the management port, (c) no line of ours at all: the file is gone
    assert [t for _, t in host.sshd_seen] == [widen, widen, None, None]
    assert _drop(host) is None
    # the forward left firewalld (permanent and runtime) before sshd was touched
    remove_fwd = next(
        i for i, a in enumerate(argvs) if f"--remove-forward-port={FORWARD_22[2]}" in a
    )
    first_test = argvs.index(["sshd", "-t"])
    assert remove_fwd < first_test
    assert FORWARD_22 not in host.fw_rules and FORWARD_22 not in host.fw_runtime
    # sshd is confirmed on 22 while the management port still works, then the revert is armed
    assert host.probes == [22]
    assert host.events.index("probe:True") < host.events.index("arm")
    assert host.armed_with == [widen]
    assert "banner:22" in host.events[host.events.index("arm") :]
    # the opening of the management port is not ours to remove (not in the ledger)
    assert OPEN_MP in host.fw_rules
    assert not [a for a in argvs if a[0] == "semanage"]
    state = host.paths.sshd_revert_state
    assert not state.exists() and not state.with_suffix(".claimed").exists()


def test_a_second_run_after_the_way_back_does_nothing(host: Host) -> None:
    _moved(host)
    host.apply(_cfg(hardening=BACK))
    host.sshd_seen.clear()
    host.probes.clear()
    rec = host.apply(_cfg(hardening=BACK))
    assert host.sshd_seen == [] and host.probes == []
    assert not [a for a in _argvs(rec) if a[0] in ("systemd-run", "semanage")]


def test_nothing_to_do_without_our_port_line(host: Host) -> None:
    rec = host.apply(_cfg(hardening=BACK))
    assert _drop(host) is None
    assert host.sshd_seen == [] and host.probes == []
    assert not [a for a in _argvs(rec) if a[:2] in (["sshd", "-t"], ["sshd", "-T"])]
    assert not [a for a in _argvs(rec) if a[0] == "systemd-run"]


def test_an_operator_port_22_is_already_live_so_phase_a_is_skipped(host: Host) -> None:
    _moved(host)
    host.operator_ports = [22]
    host.apply(_cfg(hardening=BACK))
    # nothing to widen (sshd already listens on 22): the operator's check, then ours goes
    assert [t for _, t in host.sshd_seen] == [None, None]
    assert host.probes == [22]
    assert _drop(host) is None


def test_the_way_back_keeps_the_management_interface_restriction(host: Host) -> None:
    _moved(host, management_interfaces=("eth0",))
    head = apply._HEADER_LISTEN
    assert _drop(host) == head + f"Port {MP}\nListenAddress {ETH0}\n"
    host.apply(_cfg(hardening=BACK, management_interfaces=("eth0",)))
    widen = apply._sshd_text([22, MP])  # every address, both ports
    final = head + f"ListenAddress {ETH0}\n"
    assert [t for _, t in host.sshd_seen] == [widen, widen, final, final]
    assert _drop(host) == final
    assert host.probes == [22] and host.probe_addresses == [(ETH0,)]
    assert (ETH0, 22) in host.banners_at
    assert host.events.index("probe:True") < host.events.index("arm")


# ------------------------------------------------------------------ failures restore


def test_the_operator_check_failing_restores_the_moved_configuration(host: Host) -> None:
    _moved(host)
    host.probe_answers = [False]
    with pytest.raises(apply.SshdMoveFailed, match="does not answer on 22") as err:
        host.apply(_cfg(hardening=BACK))
    assert _drop(host) == MOVED
    assert f"port {MP} stays with sshd" in str(err.value)
    assert "arm" not in host.events
    assert host.sshd_seen[-1] == ("systemctl", MOVED)


def test_no_banner_on_22_after_our_line_went_restores(host: Host) -> None:
    _moved(host)

    def silent_after_arming(port: int) -> None:
        if "arm" in host.events:
            host.banner_ok = False

    host.banner_hook = silent_after_arming
    with pytest.raises(apply.SshdMoveFailed, match="did not answer on 22"):
        host.apply(_cfg(hardening=BACK))
    assert _drop(host) == MOVED
    assert host.sshd_seen[-1] == ("systemctl", MOVED)
    assert "stop:claimed" in host.events  # the armed revert was claimed, then stopped


def test_a_forward_of_22_that_is_not_ours_refuses_before_any_change(host: Host) -> None:
    _moved(host)
    host.paths.firewall_ledger.unlink()  # firewalld has the forward, the ledger does not know it
    with pytest.raises(apply.StepFailed, match="still forwarded") as err:
        host.apply(_cfg(hardening=BACK))
    assert err.value.step == "validate"  # fix round 1: refused before the firewalld step
    assert FORWARD_22[2] in str(err.value)
    assert _drop(host) == MOVED
    assert host.sshd_seen == [] and host.probes == []


def test_operator_port_lines_without_22_refuse_before_any_change(host: Host) -> None:
    _moved(host)
    host.operator_ports = [2200]
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match="2200") as err:
        host.apply(_cfg(hardening=BACK), rec)
    assert err.value.step == "validate"
    assert str(host.paths.sshd_dropin) in str(err.value)
    assert _drop(host) == MOVED
    assert host.sshd_seen == [] and host.probes == []
    assert FORWARD_22 in host.fw_rules  # refused before the firewalld step, too
    assert not [a for a in _argvs(rec) if any(x.startswith("--remove-") for x in a)]


def test_sshd_T_not_showing_our_port_refuses(host: Host) -> None:
    _moved(host)
    host.sshd_T_out = "port 22\nlistenaddress 0.0.0.0:22\n"  # our drop-in is not read
    with pytest.raises(apply.StepFailed, match="does not read") as err:
        host.apply(_cfg(hardening=BACK))
    assert err.value.step == "validate"
    assert _drop(host) == MOVED


# ------------------------------------------------------------------ the change, as decided


def test_sshd_change_marks_the_way_back(host: Host) -> None:
    drop = host.paths.sshd_dropin
    drop.write_text(MOVED)
    change = apply.sshd_change(_cfg(hardening=BACK), drop, ())
    assert change.needed and change.reverting and not change.moving
    assert change.final is None
    drop.write_text(apply._HEADER_LISTEN + f"ListenAddress {ETH0}\n")
    kept = apply.sshd_change(_cfg(hardening=BACK), drop, (ETH0,))
    assert not kept.needed and not kept.reverting


# ------------------------------------------------------------------ unattended


def _world_files(tmp_path: Path, cfg: SensorConfig) -> tuple[Path, render.Paths]:
    paths = make_paths(tmp_path)
    paths.sshd_dropin.write_text(MOVED)
    answers = tmp_path / "answers.toml"
    answers.write_text(model.dump(cfg), encoding="utf-8")
    return answers, paths


def _answers_any(port: int, transport: str, timeout: float = 0.0) -> bool:
    return True


def _connect(address: str) -> Callable[[int, str, float], bool]:
    return _answers_any


def _main(paths: render.Paths, argv: list[str], applied: list[SensorConfig]) -> tuple[int, str]:
    out: list[str] = []

    def apply_run(cfg: SensorConfig, **kw: object) -> None:
        applied.append(cfg)

    code = cli.main(
        argv,
        read=lambda prompt: "",
        write=out.append,
        run=Recording(),
        err=out.append,
        paths=paths,
        geteuid=lambda: 0,
        isatty=lambda: False,
        listening=lambda cfg: frozenset(),
        apply_run=apply_run,
        connect=_connect,
        management_address=lambda: "192.0.2.5",
        banner=lambda address, port, timeout: True,
        probe_ollama=lambda url: None,
        chown=lambda *a: None,
        now=lambda: 0.0,
        wait=lambda s: None,
        socket_inodes=lambda pid: frozenset(),
        net_tables=lambda: {},
        hostname="host.example",
        user="operator",
        environ={},
        interfaces=lambda: frozenset({"eth0", "lo"}),
        api_answers=lambda address, port, timeout: True,
    )
    return code, "\n".join(out)


def test_the_way_back_unattended_without_the_flag_is_refused(tmp_path: Path) -> None:
    answers, paths = _world_files(tmp_path, _cfg(hardening=BACK))
    applied: list[SensorConfig] = []
    code, text = _main(paths, ["--answers", str(answers)], applied)
    assert code == 1 and applied == []
    assert "port 22" in text and cli.ASSUME_FLAG in text and "Nothing was applied" in text


def test_the_way_back_unattended_with_the_flag_goes_ahead(tmp_path: Path) -> None:
    answers, paths = _world_files(tmp_path, _cfg(hardening=BACK))
    applied: list[SensorConfig] = []
    _main(paths, ["--answers", str(answers), cli.ASSUME_FLAG], applied)
    assert len(applied) == 1


def test_unattended_without_our_port_line_needs_no_flag(tmp_path: Path) -> None:
    answers, paths = _world_files(tmp_path, _cfg(hardening=BACK))
    paths.sshd_dropin.unlink()
    applied: list[SensorConfig] = []
    _main(paths, ["--answers", str(answers)], applied)
    assert len(applied) == 1


def test_the_probe_refuses_port_22_unattended_without_the_flag() -> None:
    said: list[str] = []
    probe = cli.sshd_probe(
        read=lambda prompt: "yes",
        write=said.append,
        interactive=False,
        address="192.0.2.5",
        user="operator",
        banner=lambda address, port, timeout: True,
        unattended_ok=False,
    )
    assert probe(22) is False
    assert cli.ASSUME_FLAG in " ".join(said)


def test_the_probe_asks_for_a_login_on_22_when_sshd_goes_back() -> None:
    said: list[str] = []
    probe = cli.sshd_probe(
        read=lambda prompt: "yes",
        write=said.append,
        interactive=True,
        address="192.0.2.5",
        user="operator",
        banner=lambda address, port, timeout: True,
    )
    assert probe(22) is True
    text = " ".join(said)
    assert "ssh -p 22 operator@192.0.2.5" in text
    assert "as well as 22" not in text


# ------------------------------------------------------------------ plan and prove


def test_the_plan_without_the_move_says_the_management_port_stays_open() -> None:
    p = render.plan(_cfg(hardening=BACK), version="1.0.3", secrets={}, paths=_paths_no_uid())
    text = render.describe(p, current={})
    assert "Port line" in text and "stays open" in text


def _paths_no_uid() -> render.Paths:
    return render.Paths(quadlets=Path("/nonexistent/quadlets"))


def test_prove_without_the_move_states_that_sshd_answers_on_22(host: Host) -> None:
    rows = prove.sshd_port_22_rows(
        _cfg(hardening=BACK),
        run=host.runner(),
        drop=host.paths.sshd_dropin,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
        banner=lambda address, port: host.banner(port, 1.0),
        address="192.0.2.20",
    )
    assert rows == [("sshd answers on 22", True)]
    host.sshd_active = False
    rows = prove.sshd_port_22_rows(
        _cfg(hardening=BACK),
        run=host.runner(),
        drop=host.paths.sshd_dropin,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
        banner=lambda address, port: host.banner(port, 1.0),
        address="192.0.2.20",
    )
    assert rows == [("sshd answers on 22", False)]


def test_prove_makes_no_claim_about_22_when_this_hosts_own_files_moved_sshd(host: Host) -> None:
    host.operator_ports = [2200]
    rows = prove.sshd_port_22_rows(
        _cfg(hardening=BACK),
        run=host.runner(),
        drop=host.paths.sshd_dropin,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
        banner=lambda address, port: host.banner(port, 1.0),
        address="192.0.2.20",
    )
    assert rows == []


def test_prove_sshd_T_failing_is_proof_unavailable(host: Host) -> None:
    host.paths.sshd_dropin.write_text(apply._HEADER_LISTEN + "ListenAddress 192.0.2.20\n")

    def broken(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        return Result(255, "", "boom") if argv[:2] == ["sshd", "-T"] else None

    with pytest.raises(prove.ProofUnavailable):
        prove.sshd_port_22_rows(
            _cfg(hardening=BACK),
            run=Recording(broken),
            drop=host.paths.sshd_dropin,
            socket_inodes=host.socket_inodes,
            net_tables=host.net_tables,
            banner=lambda address, port: True,
            address="192.0.2.20",
        )
