"""Moving the real sshd off port 22 is two-phase: listen on both, prove the new port answers,
only then drop 22 and hand it to the decoy. Any failure restores the previous sshd config,
keeps port 22 away from the decoy, raises, and starts nothing."""

from __future__ import annotations

import os
import socket
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import Host, make_paths

MP = 2222
BOTH = "Port 22\nPort 2222\n"
FINAL = "Port 2222\n"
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


def _ports(text: str | None) -> str:
    return (
        ""
        if text is None
        else "".join(ln + "\n" for ln in text.splitlines() if ln.startswith("Port "))
    )


def _argvs(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls]


def _forwards_22(rec: Recording) -> list[list[str]]:
    return [a for a in _argvs(rec) if FORWARD_22 in a]


def _started(rec: Recording) -> list[list[str]]:
    # `is-active` is a query the files step makes, not a start
    return [a for a in _argvs(rec) if a[:2] == ["systemctl", "--user"] and "is-active" not in a]


def _tests_fail_at(n: int):  # type: ignore[no-untyped-def]
    """`sshd -t` fails on its n-th call (1-based)."""
    count = {"n": 0}

    def override(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[:2] == ["sshd", "-t"]:
            count["n"] += 1
            if count["n"] == n:
                return Result(255, "", "bad configuration option")
        return None

    return override


# ------------------------------------------------------------------ the good path


def _arm_index(host: Host) -> int:
    return host.events.index("arm")


def test_success_listens_on_both_then_verifies_then_drops_22_and_hands_it_over(
    host: Host,
) -> None:
    rec = host.apply(_cfg())
    seen = [(cmd, _ports(text)) for cmd, text in host.sshd_seen]
    assert seen == [("sshd", BOTH), ("systemctl", BOTH), ("sshd", FINAL), ("systemctl", FINAL)]
    assert host.probes == [MP]
    assert _ports(host.paths.sshd_dropin.read_text()) == FINAL
    argvs = _argvs(rec)
    assert ["semanage", "port", "-a", "-t", "ssh_port_t", "-p", "tcp", str(MP)] in argvs
    opening = ["firewall-cmd", "--permanent", "--zone=public", f"--add-port={MP}/tcp"]
    assert opening in argvs
    open_mp = argvs.index(opening)
    first_reload = argvs.index(["systemctl", "reload", "sshd"])
    assert open_mp < first_reload
    (fwd,) = _forwards_22(rec)
    last_reload = len(argvs) - 1 - argvs[::-1].index(["systemctl", "reload", "sshd"])
    assert argvs.index(fwd) > last_reload
    assert _started(rec)
    state = host.paths.sshd_revert_state
    assert not state.exists() and not state.with_suffix(".claimed").exists()


def test_semanage_already_defined_is_tolerated(host: Host) -> None:
    def defined(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[0] == "semanage":
            return Result(1, "", "ValueError: Port tcp/2222 already defined")
        return None

    host.override = defined
    rec = host.apply(_cfg())
    assert _forwards_22(rec)


def test_an_already_moved_sshd_is_left_alone(host: Host) -> None:
    host.apply(_cfg())
    host.sshd_seen.clear()
    mtime = host.paths.sshd_dropin.stat().st_mtime_ns
    rec = host.apply(_cfg())
    assert host.sshd_seen == []
    assert host.paths.sshd_dropin.stat().st_mtime_ns == mtime
    assert _forwards_22(rec)


def test_without_firewall_choice_sshd_moves_but_nothing_is_forwarded(host: Host) -> None:
    rec = host.apply(_cfg(hardening=Hardening(move_sshd=True, open_firewall=False)))
    assert _ports(host.paths.sshd_dropin.read_text()) == FINAL
    assert not _forwards_22(rec)


def test_firewalld_down_does_not_block_the_move_without_the_firewall_choice(host: Host) -> None:
    host.firewalld_running = False
    rec = host.apply(_cfg(hardening=Hardening(move_sshd=True, open_firewall=False)))
    assert not [a for a in _argvs(rec) if a[:2] == ["firewall-cmd", "--permanent"]]
    assert _ports(host.paths.sshd_dropin.read_text()) == FINAL


def test_no_sshd_change_without_a_port_22_decoy(host: Host) -> None:
    rec = host.apply(_cfg(decoys=("telnet",)))
    assert not host.paths.sshd_dropin.exists()
    assert not [a for a in _argvs(rec) if a[0] in ("sshd", "semanage")]


# ------------------------------------------------------------------ failure branches


def _assert_reverted(host: Host, rec: Recording, previous: str | None) -> None:
    drop = host.paths.sshd_dropin
    assert (drop.read_text() if drop.exists() else None) == previous
    assert not _forwards_22(rec)
    assert _started(rec) == []
    qdir = host.paths.quadlets
    assert qdir is not None
    assert not (qdir / "hp-ssh.container").exists()


def test_probe_false_reverts_keeps_22_and_raises(host: Host) -> None:
    host.probe_answers = [False]
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    assert err.value.step == "sshd"
    assert str(MP) in str(err.value)
    _assert_reverted(host, rec, None)
    assert host.sshd_seen[-1] == ("systemctl", None)
    assert "arm" not in host.events


def test_sshd_t_failing_in_the_first_phase_reverts_before_any_reload(host: Host) -> None:
    host.override = _tests_fail_at(1)
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, None)
    assert host.probes == []
    assert [cmd for cmd, _ in host.sshd_seen] == ["sshd"]  # never reloaded with the bad config


def test_sshd_t_failing_in_the_second_phase_reverts_and_reloads(host: Host) -> None:
    host.override = _tests_fail_at(2)
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, None)
    assert host.sshd_seen[-1] == ("systemctl", None)


def test_no_banner_after_22_is_dropped_reverts_within_the_deadline(host: Host) -> None:
    def silence(port: int) -> None:
        if "arm" in host.events:
            host.banner_ok = False

    host.banner_hook = silence
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, None)
    assert host.sshd_seen[-1] == ("systemctl", None)
    assert host.now <= 30.0


def test_revert_restores_an_earlier_drop_in_exactly_with_its_mode(host: Host) -> None:
    earlier = "# operator's own\nPort 22\nPort 2022\n"
    host.paths.sshd_dropin.write_text(earlier)
    host.paths.sshd_dropin.chmod(0o644)
    host.probe_answers = [False]
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, earlier)
    assert host.paths.sshd_dropin.stat().st_mode & 0o777 == 0o644


def test_semanage_real_error_reverts(host: Host) -> None:
    def broken(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[0] == "semanage":
            return Result(1, "", "SELinux policy is not managed or store cannot be accessed.")
        return None

    host.override = broken
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, None)
    assert host.probes == []


# ------------------------------------------------------------------ the revert timer


def test_the_operator_is_asked_while_both_ports_live_and_nothing_is_armed(host: Host) -> None:
    host.apply(_cfg())
    probes = [i for i, e in enumerate(host.events) if e.startswith("probe:")]
    assert probes and max(probes) < _arm_index(host)
    # The final phase is automatic: banner checks only, no operator.
    assert all(e.startswith(("banner:", "stop")) for e in host.events[_arm_index(host) + 1 :])


def test_the_revert_timer_is_armed_before_the_final_drop_in_is_written(host: Host) -> None:
    rec = host.apply(_cfg())
    (arm,) = [a for a in _argvs(rec) if a[0] == "systemd-run"]
    assert "--on-active=120" in arm
    assert "--unit=honeylens-sshd-revert" in arm
    assert str(host.paths.sshd_revert_state) in arm
    assert [_ports(t) for t in host.armed_with] == [BOTH]
    assert not any("Port" in a for a in arm)


def test_stale_revert_units_are_stopped_before_arming(host: Host) -> None:
    rec = host.apply(_cfg())
    stop_both = [
        "systemctl",
        "stop",
        "honeylens-sshd-revert.timer",
        "honeylens-sshd-revert.service",
    ]
    assert host.events[_arm_index(host) - 1] == "stop"
    assert _argvs(rec).count(stop_both) == 2


def test_the_revert_state_is_root_only_and_says_what_to_restore(host: Host) -> None:
    import json

    state = host.paths.sshd_revert_state
    seen: dict[str, object] = {}

    def watch(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[0] == "systemd-run":
            seen["mode"] = state.stat().st_mode & 0o777
            seen["dir"] = state.parent.stat().st_mode & 0o777
            seen["state"] = json.loads(state.read_text())
        return None

    earlier = "Port 22\nPort 2022\n"
    host.paths.sshd_dropin.write_text(earlier)
    host.paths.sshd_dropin.chmod(0o640)
    host.override = watch
    host.apply(_cfg())
    assert seen["mode"] == 0o600 and seen["dir"] == 0o700
    assert seen["state"] == {
        "dropin": str(host.paths.sshd_dropin),
        "previous": earlier,
        "mode": 0o640,
    }


def test_success_is_claimed_then_both_units_are_stopped(host: Host) -> None:
    host.apply(_cfg())
    after = host.events[_arm_index(host) + 1 :]
    assert "stop:claimed" in after
    claimed_at = after.index("stop:claimed")
    assert any(e.startswith("banner:") for e in after[:claimed_at])  # checked before claiming
    assert any(e.startswith("banner:") for e in after[claimed_at:])  # and once after


def test_the_timer_firing_during_the_final_phase_fails_the_move(host: Host) -> None:
    """The countdown ran out while sshd was checked: the revert put the old config back.
    Apply must notice, keep 22 away from the decoy, and say so."""
    from honeylens.setup import sshd_revert

    def fire(port: int) -> None:
        if "arm" in host.events and host.paths.sshd_revert_state.exists():
            sshd_revert.restore(host.paths.sshd_revert_state, run=host.runner())

    host.banner_hook = fire
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    # Observed: the revert's file is gone and sshd's own socket holds 22 again.
    assert "automatic revert restored the previous sshd configuration" in str(err.value)
    _assert_reverted(host, rec, None)


def test_a_revert_running_at_claim_time_fails_the_move(host: Host) -> None:
    """The banner still answers, but the revert service has already taken the state."""
    state = host.paths.sshd_revert_state

    def take(port: int) -> None:
        if "arm" in host.events and state.exists():
            state.rename(state.with_suffix(".reverting"))

    host.banner_hook = take
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    # The revert took the state but was never seen to finish: no claim of a restore.
    assert "automatic revert started but was not seen to finish" in str(err.value)
    assert "by hand" in str(err.value)
    assert "restored" not in str(err.value)
    assert host.now <= 2 * 30.0 + 1
    assert not _forwards_22(rec)
    assert _started(rec) == []
    qdir = host.paths.quadlets
    assert qdir is not None
    assert not (qdir / "hp-ssh.container").exists()


class _RevertWon:
    """The revert unit claims the state during a banner check and is done with it; from then
    on reading the kernel's socket tables fails with ``error``. Every in-process restore
    action after that moment is recorded."""

    def __init__(
        self, host: Host, monkeypatch: pytest.MonkeyPatch, error: BaseException, *, banner: bool
    ) -> None:
        self.fired = False
        self.failed_reads = 0
        self.writes: list[Path] = []
        state = host.paths.sshd_revert_state
        real_write = apply.write_file

        def spy(path: Path, text: str, **kw: object) -> bool:
            if self.fired:
                self.writes.append(path)
            return real_write(path, text, **kw)  # type: ignore[arg-type]

        def take(port: int) -> None:
            if "arm" in host.events and state.exists():
                state.unlink()
                self.fired = True
                host.banner_ok = banner

        def read_fails() -> None:
            if self.fired:
                self.failed_reads += 1
                raise error

        monkeypatch.setattr(apply, "write_file", spy)
        host.paths.sshd_dropin.write_text("Port 22\nPort 2022\n")
        host.banner_hook = take
        host.net_hook = read_fails

    def assert_no_restore_in_process(self, host: Host, rec: Recording) -> None:
        assert self.fired
        assert self.writes == []
        assert _ports(host.paths.sshd_dropin.read_text()) == FINAL  # left to the revert unit
        assert ["systemctl", "reload-or-restart", "sshd"] not in _argvs(rec)
        assert not _forwards_22(rec) and not _started(rec)


def test_a_failed_read_while_watching_the_revert_restores_nothing(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The revert unit won the claim and the listeners cannot be read: say "check by hand".
    A second restore from this process would race the unit, and it observed nothing."""
    won = _RevertWon(host, monkeypatch, OSError("cannot read /proc/net/tcp"), banner=True)
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    assert "automatic revert started but was not seen to finish" in str(err.value)
    assert "by hand" in str(err.value)
    assert "restored" not in str(err.value)
    won.assert_no_restore_in_process(host, rec)


def test_a_failed_read_after_the_in_process_claim_is_lost_restores_nothing(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same, on the other path: the automatic check failed, the in-process restore went to
    claim the state and found the revert unit had it."""
    won = _RevertWon(host, monkeypatch, OSError("cannot read /proc/net/tcp"), banner=False)
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    assert "by hand" in str(err.value)
    assert "restored" not in str(err.value)
    assert "REVERT FAILED" not in str(err.value)  # nothing of ours failed: the unit has it
    won.assert_no_restore_in_process(host, rec)


def test_an_interrupt_while_watching_the_revert_restores_nothing(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    won = _RevertWon(host, monkeypatch, KeyboardInterrupt(), banner=True)
    rec = host.runner()
    with pytest.raises(KeyboardInterrupt):
        host.apply(_cfg(), rec)
    won.assert_no_restore_in_process(host, rec)
    assert won.failed_reads == 1  # the claim is known lost: no second attempt to restore


def test_revert_outcome_never_raises(host: Host) -> None:
    def boom() -> dict[str, str]:
        raise RuntimeError("no tables")

    ctx = apply._Ctx(
        _cfg(), "1.0.3", host.runner(), host.probe, host.paths, host.chown,
        None, {},  # type: ignore[arg-type]
        clock=host.clock, sleep=host.sleep, socket_inodes=host.socket_inodes, net_tables=boom,
    )  # fmt: skip
    said = apply._revert_outcome(ctx, host.paths.sshd_revert_state, host.paths.sshd_dropin)
    assert "by hand" in said and "restored" not in said


def test_a_failing_check_after_the_claim_restores(host: Host) -> None:
    def silence_after_claim(port: int) -> None:
        if "stop:claimed" in host.events:
            host.banner_ok = False

    host.banner_hook = silence_after_claim
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, None)


def test_a_failed_automatic_check_is_reverted_in_process_and_the_units_stopped(
    host: Host,
) -> None:
    def silence(port: int) -> None:
        if "arm" in host.events:
            host.banner_ok = False

    host.banner_hook = silence
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg())
    assert "stop:claimed" in host.events[_arm_index(host) :]
    state = host.paths.sshd_revert_state
    assert not state.exists() and not state.with_suffix(".claimed").exists()


def test_an_interrupt_during_the_final_phase_restores_and_reraises(host: Host) -> None:
    count = {"n": 0}

    def interrupt(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[:2] == ["sshd", "-t"]:
            count["n"] += 1
            if count["n"] == 2:
                raise KeyboardInterrupt
        return None

    host.override = interrupt
    rec = host.runner()
    with pytest.raises(KeyboardInterrupt):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, None)
    assert ["systemctl", "reload-or-restart", "sshd"] in _argvs(rec)


def test_the_revert_restarts_sshd_that_died_after_the_final_reload(host: Host) -> None:
    count = {"n": 0}

    def die(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv == ["systemctl", "reload", "sshd"]:
            count["n"] += 1
            if count["n"] == 2:
                host.sshd_active = False  # signalled, then the new sshd failed to bind
        return None

    host.override = die
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    assert "REVERT FAILED" not in str(err.value)
    assert host.sshd_active
    _assert_reverted(host, rec, None)
    assert _argvs(rec).count(["systemctl", "reload-or-restart", "sshd"]) == 1


def test_a_reload_that_returns_non_zero_still_counts_as_reloaded(host: Host) -> None:
    def half(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv == ["systemctl", "reload", "sshd"]:
            return Result(1, "", "Job for sshd.service failed")
        return None

    host.override = half
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg(), rec)
    _assert_reverted(host, rec, None)
    assert ["systemctl", "reload-or-restart", "sshd"] in _argvs(rec)


# ------------------------------------------------------------------ sshd is identified by pid


def test_a_management_port_taken_by_another_pid_after_reload_fails_the_move(host: Host) -> None:
    host.stolen = frozenset({MP})  # the service account's socket, not sshd's, got the port
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    assert str(MP) in str(err.value)
    _assert_reverted(host, rec, None)
    assert host.probes == []  # the operator is never asked about an impostor
    assert "arm" not in host.events


# ------------------------------------------------------------------ the run directory


def test_a_run_directory_that_is_not_root_only_is_refused(host: Host) -> None:
    run_dir = host.paths.sshd_revert_state.parent
    run_dir.mkdir(parents=True)
    run_dir.chmod(0o755)
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(), rec)
    assert str(run_dir) in str(err.value)
    assert "arm" not in host.events
    _assert_reverted(host, rec, None)


def test_a_symlinked_run_directory_is_refused(host: Host, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    run_dir = host.paths.sshd_revert_state.parent
    run_dir.parent.mkdir(parents=True)
    run_dir.symlink_to(elsewhere)
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg())
    assert "arm" not in host.events
    assert list(elsewhere.iterdir()) == []


# ------------------------------------------------------------------ the revert command


def test_the_revert_command_restores_the_saved_state(tmp_path: Path) -> None:
    from honeylens.setup import sshd_revert

    drop = tmp_path / "01-honeylens-management.conf"
    state = tmp_path / "run" / "sshd-revert.json"
    for previous, mode in ((None, 0o600), ("Port 22\nPort 2022\n", 0o644)):
        drop.write_text("Port 2222\n")
        sshd_revert.save(state, dropin=drop, previous=previous, mode=mode, root_uid=os.getuid())
        rec = Recording()
        sshd_revert.restore(state, run=rec)
        assert (drop.read_text() if drop.exists() else None) == previous
        if previous is not None:
            assert drop.stat().st_mode & 0o777 == mode
        assert [c.argv for c in rec.calls] == [["systemctl", "reload-or-restart", "sshd"]]
        assert list(state.parent.iterdir()) == []


def test_the_revert_command_does_nothing_when_apply_claimed_first(tmp_path: Path) -> None:
    from honeylens.setup import sshd_revert

    drop = tmp_path / "01-honeylens-management.conf"
    drop.write_text("Port 2222\n")
    state = tmp_path / "run" / "sshd-revert.json"
    sshd_revert.save(state, dropin=drop, previous=None, mode=0o600, root_uid=os.getuid())
    state.rename(state.with_suffix(".claimed"))  # apply won the race
    rec = Recording()
    sshd_revert.restore(state, run=rec)
    assert rec.calls == []
    assert drop.read_text() == "Port 2222\n"


# ------------------------------------------------------------------ the probe helper


def _serve_once(payload: bytes) -> tuple[int, threading.Thread]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def answer() -> None:
        conn, _ = srv.accept()
        with conn:
            conn.sendall(payload)
        srv.close()

    t = threading.Thread(target=answer, daemon=True)
    t.start()
    return port, t


def test_banner_probe_accepts_an_ssh_banner() -> None:
    port, t = _serve_once(b"SSH-2.0-OpenSSH_9.9\r\n")
    assert apply.banner_probe("127.0.0.1", port, timeout=2.0) is True
    t.join(2)


def test_banner_probe_refuses_another_service_on_the_port() -> None:
    port, t = _serve_once(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    assert apply.banner_probe("127.0.0.1", port, timeout=2.0) is False
    t.join(2)


def test_banner_probe_refuses_a_closed_port() -> None:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert apply.banner_probe("127.0.0.1", port, timeout=1.0) is False


def test_the_probe_contract_is_documented() -> None:
    doc = apply.run.__doc__ or ""
    assert "SSH-2.0-" in doc and "non-loopback" in doc and "second session" in doc
