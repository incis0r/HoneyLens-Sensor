"""Restricting the real sshd to the management interfaces is the same verified change as the
port move: the pair (ports, listen addresses) in our own drop-in, (a) every address, (b) the
operator logs in at a chosen address while sshd still listens everywhere, (c) the
ListenAddress lines, with the independent revert armed. sshd -T must agree with every
candidate; the operator's own ListenAddress lines and a session arriving elsewhere refuse it
before anything is applied."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import SENSOR_UID, Host, make_paths, net_row, net_text

ETH0 = "192.0.2.20"
ETH1 = ("198.51.100.4", "2001:db8::4")
HEAD = apply._HEADER_LISTEN


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        decoys=("telnet",),
        management_interfaces=("eth0",),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(make_paths(tmp_path))


def _argvs(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls]


def _reloads(rec: Recording) -> int:
    return sum(1 for a in _argvs(rec) if a == ["systemctl", "reload", "sshd"])


def _drop(host: Host) -> str | None:
    d = host.paths.sshd_dropin
    return d.read_text() if d.exists() else None


def _api_host(host: Host) -> list[str]:
    return [ln for ln in host.paths.sensor_env.read_text().splitlines() if "API_HOST" in ln]


def _restarts(rec: Recording) -> list[list[str]]:
    return [a for a in _argvs(rec) if "try-restart" in a]


# ------------------------------------------------------------------ sshd -T, as measured

# `sshd -T` on the Rocky 9 dev VM (OpenSSH 9.9p1), other drop-ins setting Port 22 and 62222,
# ours holding `Port 2222` and `ListenAddress 192.0.2.20` (case 2 of the measurement), and
# ours holding `ListenAddress ::1` (case 5); baseline without ours. Only port/listenaddress
# lines are shown; sshd -T prints ~100 other keys, which the parser ignores. The host's
# address is replaced by a documentation address.
MEASURED_RESTRICTED = """\
port 2222
port 22
port 62222
addressfamily any
listenaddress 192.0.2.20:2222
listenaddress 192.0.2.20:22
listenaddress 192.0.2.20:62222
usepam yes
"""
MEASURED_V6 = "port 22\nport 62222\nlistenaddress [::1]:22\nlistenaddress [::1]:62222\n"
MEASURED_BASELINE = """\
port 22
port 62222
listenaddress [::]:22
listenaddress 0.0.0.0:22
listenaddress [::]:62222
listenaddress 0.0.0.0:62222
"""


def test_the_sshd_T_format_measured_on_the_vm_is_parsed() -> None:
    assert apply.parse_sshd_T(MEASURED_RESTRICTED) == (
        [2222, 22, 62222],
        [("192.0.2.20", 2222), ("192.0.2.20", 22), ("192.0.2.20", 62222)],
    )
    assert apply.parse_sshd_T(MEASURED_V6) == ([22, 62222], [("::1", 22), ("::1", 62222)])
    ports, listen = apply.parse_sshd_T(MEASURED_BASELINE)
    assert ports == [22, 62222]
    assert all(apply.is_wildcard(h) for h, _ in listen)


@pytest.mark.parametrize("line", ["listenaddress 192.0.2.20", "listenaddress [::1]22"])
def test_an_sshd_T_line_in_another_shape_is_refused_not_skipped(line: str) -> None:
    with pytest.raises(ValueError, match="listenaddress"):
        apply.parse_sshd_T(f"port 22\n{line}\n")


# ------------------------------------------------------------------ the good paths


def test_restricting_probes_at_the_chosen_address_before_arming_then_adds_listen_lines(
    host: Host,
) -> None:
    rec = host.apply(_cfg())
    assert _drop(host) == HEAD + f"ListenAddress {ETH0}\n"
    assert host.probes == [22] and host.probe_addresses == [(ETH0,)]
    assert host.events.index("probe:True") < host.events.index("arm")
    assert (ETH0, 22) in host.banners_at
    assert host.armed_with == [None]  # sshd still listened everywhere when the revert was armed
    # sshd -t and the reload saw only the final text: there was nothing to widen
    assert [t for _, t in host.sshd_seen] == [_drop(host)] * 2
    assert ["sshd", "-T", "-o", f"ListenAddress={ETH0}"] in _argvs(rec)
    assert _api_host(host) == [f"API_HOST={ETH0}"]
    state = host.paths.sshd_revert_state
    assert not state.exists() and not state.with_suffix(".claimed").exists()


def test_an_unchanged_configuration_is_a_no_op(host: Host) -> None:
    host.apply(_cfg())
    host.sshd_seen.clear()
    rec = host.apply(_cfg())
    assert _reloads(rec) == 0 and host.sshd_seen == []
    assert not [a for a in _argvs(rec) if a[:2] == ["sshd", "-T"]]
    assert _restarts(rec) == []


def test_changing_the_list_rewidens_probes_the_new_addresses_and_restarts_the_api(
    host: Host,
) -> None:
    host.apply(_cfg())
    host.sshd_seen.clear()
    host.probe_addresses.clear()
    rec = host.apply(_cfg(management_interfaces=("eth1",)))
    seen = [t for _, t in host.sshd_seen]
    final = HEAD + "".join(f"ListenAddress {a}\n" for a in ETH1)
    assert seen == [None, None, final, final]  # (a) every address, then (c)
    assert host.probe_addresses == [ETH1]
    assert {(a, 22) for a in ETH1} <= set(host.banners_at)
    assert _api_host(host) == [f"API_HOST={','.join(ETH1)}"]
    assert ["systemctl", "--user", "try-restart", "honeylens-api.service"] in _restarts(rec)


def test_going_back_to_all_removes_the_lines_through_the_checked_path(host: Host) -> None:
    host.apply(_cfg())
    host.sshd_seen.clear()
    host.probes.clear()
    host.events.clear()
    rec = host.apply(_cfg(management_interfaces=()))
    assert _drop(host) is None
    assert [t for _, t in host.sshd_seen] == [None, None]  # sshd -t, reload
    assert ["sshd", "-T"] in _argvs(rec)  # the candidate listens everywhere
    assert host.probes == [] and "arm" not in host.events  # nothing is taken away
    assert _api_host(host) == []
    assert ["systemctl", "--user", "try-restart", "honeylens-api.service"] in _restarts(rec)


def test_with_the_move_both_ports_first_then_the_new_port_at_the_chosen_address(
    host: Host,
) -> None:
    cfg = _cfg(
        decoys=("ssh", "telnet"),
        management_port=2222,
        hardening=Hardening(move_sshd=True, open_firewall=True),
    )
    rec = host.apply(cfg)
    seen = [t for _, t in host.sshd_seen]
    widen = apply._sshd_text([22, 2222])
    final = HEAD + f"Port 2222\nListenAddress {ETH0}\n"
    assert seen == [widen, widen, final, final]
    assert host.probes == [2222] and host.probe_addresses == [(ETH0,)]
    assert ["semanage", "port", "-a", "-t", "ssh_port_t", "-p", "tcp", "2222"] in _argvs(rec)
    fwd = "--add-forward-port=port=22:proto=tcp:toport=30022"
    last_reload = max(i for i, a in enumerate(_argvs(rec)) if a == ["systemctl", "reload", "sshd"])
    assert next(i for i, a in enumerate(_argvs(rec)) if fwd in a) > last_reload


def test_the_operator_ports_are_restricted_too_and_checked_on_each(host: Host) -> None:
    host.operator_ports = [22, 62222]
    host.apply(_cfg())
    assert {(ETH0, 22), (ETH0, 62222)} <= set(apply.parse_sshd_T(host.sshd_T(["sshd", "-T"]))[1])
    assert host.probes == [22]


def test_the_probe_uses_the_port_this_session_arrived_on(host: Host) -> None:
    host.operator_ports = [22, 62222]
    host.arrival = (ETH0, 62222)
    host.apply(_cfg())
    assert host.probes == [62222]
    assert (ETH0, 62222) in host.banners_at


# ------------------------------------------------------------------ refusals before anything


def _assert_nothing_applied(host: Host, rec: Recording) -> None:
    assert not host.paths.sensor_env.exists()
    assert _drop(host) is None
    assert not [a for a in _argvs(rec) if a[0] in ("usermod", "podman", "systemd-run")]
    assert _reloads(rec) == 0


def test_the_operators_own_listen_address_lines_refuse_the_restriction(host: Host) -> None:
    host.operator_listen = ["203.0.113.99"]
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(), rec)
    assert err.value.step == "validate"
    assert "already has ListenAddress lines (203.0.113.99)" in str(err.value)
    _assert_nothing_applied(host, rec)


def test_an_operators_explicit_wildcard_also_refuses_it(host: Host) -> None:
    host.operator_listen = ["0.0.0.0"]
    with pytest.raises(apply.StepFailed, match=r"ListenAddress lines \(0\.0\.0\.0\)"):
        host.apply(_cfg())


def test_a_session_arriving_on_another_address_refuses_it(host: Host) -> None:
    host.arrival = ("203.0.113.9", 22)
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match=r"arrives on 203\.0\.113\.9"):
        host.apply(_cfg(), rec)
    _assert_nothing_applied(host, rec)


def test_ssh_connection_naming_another_address_refuses_it(host: Host) -> None:
    host.arrival_hint = "203.0.113.9"
    with pytest.raises(apply.StepFailed, match=r"SSH_CONNECTION\) on 203.0.113.9"):
        host.apply(_cfg())


def test_unattended_with_an_unknown_arrival_is_refused(host: Host) -> None:
    host.attended = False
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match="cannot be determined"):
        host.apply(_cfg(), rec)
    _assert_nothing_applied(host, rec)


def test_unattended_with_a_known_allowed_arrival_goes_ahead(host: Host) -> None:
    host.attended = False
    host.arrival = (ETH0, 22)
    host.apply(_cfg())
    assert _drop(host) == HEAD + f"ListenAddress {ETH0}\n"


def test_an_interface_without_an_address_is_refused_naming_it(host: Host) -> None:
    host.iface_addrs["eth2"] = ()
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match="'eth2'"):
        host.apply(_cfg(management_interfaces=("eth2",)), rec)
    _assert_nothing_applied(host, rec)


def test_an_interface_the_host_lacks_is_refused_listing_those_it_has(host: Host) -> None:
    with pytest.raises(apply.StepFailed, match=r"'eth9' does not exist .*eth0, eth1, lo"):
        host.apply(_cfg(management_interfaces=("eth9",)))


# ------------------------------------------------------------------ failures revert


def test_sshd_T_disagreeing_with_the_final_candidate_restores_before_any_reload(
    host: Host,
) -> None:
    def wildcard_after_arming(argv: list[str], as_user: str | None, stdin: str | None):  # type: ignore[no-untyped-def]
        if argv == ["sshd", "-T"] and "arm" in host.events:
            return Result(0, "port 22\nlistenaddress 0.0.0.0:22\nlistenaddress 192.0.2.20:22\n", "")
        return None

    host.override = wildcard_after_arming
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed, match="not exactly on the chosen addresses"):
        host.apply(_cfg(), rec)
    assert _drop(host) is None
    assert _reloads(rec) == 0  # the restricted text was never loaded
    assert not [a for a in _argvs(rec) if a[:3] == ["systemctl", "--user", "enable"]]


def test_no_banner_at_a_chosen_address_after_the_restriction_reverts(host: Host) -> None:
    def silence(port: int) -> None:
        if "arm" in host.events:
            host.banner_ok = False

    host.banner_hook = silence
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed, match="did not answer on every chosen address"):
        host.apply(_cfg(), rec)
    assert _drop(host) is None
    assert host.sshd_seen[-1] == ("systemctl", None)  # reloaded back to every address
    assert host.now <= 30.0


def test_a_wildcard_listener_left_on_the_port_fails_the_restriction(host: Host) -> None:
    def squat() -> None:
        if "arm" in host.events and not host.net_rows:
            host.net_rows.append(net_row(22, 4242, uid=SENSOR_UID))

    host.net_hook = squat
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg())
    assert _drop(host) is None


def test_the_probe_refusing_restores_and_arms_nothing(host: Host) -> None:
    host.probe_answers = [False]
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed, match=f"does not answer at {ETH0}"):
        host.apply(_cfg(), rec)
    assert "arm" not in host.events and _drop(host) is None


# ------------------------------------------------------------------ where this session arrives


def _tables_with_session(local: str, ino: int) -> dict[str, str]:
    return net_text(
        [
            net_row(22, 70022),  # sshd's listener
            net_row(22, ino, state="01", address=local, remote="198.51.100.200"),
            net_row(5000, 4711, state="01", address="198.51.100.50", remote="203.0.113.50"),
        ]
    )


def _walk(tree: dict[int, tuple[int, bool]]):  # type: ignore[no-untyped-def]
    return lambda pid: tree.get(pid)


def _systemctl(main: int) -> Recording:
    return Recording(lambda argv, u, i: Result(0, f"{main}\n", "") if "MainPID" in argv else None)


def test_the_session_arrives_where_its_sshd_child_holds_the_connection() -> None:
    # setup(500) <- sudo(400, root) <- bash(300) <- sshd-session(200, user) <- (100, root) <- sshd(10)
    tree = {500: (400, True), 400: (300, True), 300: (200, False), 200: (100, False),
            100: (10, True)}  # fmt: skip
    inodes = {10: frozenset({70022}), 100: frozenset({81, 82})}
    got = apply.session_arrival(
        _systemctl(10),
        socket_inodes=lambda pid: inodes.get(pid, frozenset()),
        net_tables=lambda: _tables_with_session(ETH0, 81),
        process=_walk(tree),
        start=500,
    )
    assert got == (ETH0, 22)


def test_no_sshd_ancestor_means_unknown() -> None:  # tmux, screen, a cron job
    tree = {500: (400, True), 400: (1, True)}
    got = apply.session_arrival(
        _systemctl(10),
        socket_inodes=lambda pid: frozenset(),
        net_tables=lambda: _tables_with_session(ETH0, 81),
        process=_walk(tree),
        start=500,
    )
    assert got is None


def test_a_child_of_sshd_that_is_not_root_is_not_believed() -> None:
    tree = {500: (100, True), 100: (10, False)}
    got = apply.session_arrival(
        _systemctl(10),
        socket_inodes=lambda pid: frozenset({81}) if pid == 100 else frozenset({70022}),
        net_tables=lambda: _tables_with_session(ETH0, 81),
        process=_walk(tree),
        start=500,
    )
    assert got is None


def test_two_connections_in_the_session_process_mean_unknown() -> None:
    tables = net_text(
        [
            net_row(22, 70022),
            net_row(22, 81, state="01", address=ETH0, remote="198.51.100.200"),
            net_row(22, 82, state="01", address="198.51.100.4", remote="198.51.100.201"),
        ]
    )
    got = apply.session_arrival(
        _systemctl(10),
        socket_inodes=lambda pid: frozenset({81, 82}) if pid == 100 else frozenset({70022}),
        net_tables=lambda: tables,
        process=_walk({500: (100, True), 100: (10, True)}),
        start=500,
    )
    assert got is None


def test_proc_process_reads_the_parent_after_the_last_parenthesis(tmp_path: Path) -> None:
    import os

    got = apply.proc_process(os.getpid()) if Path("/proc/self/stat").exists() else None
    if got is not None:
        assert got[0] == os.getppid()


# ------------------------------------------------------------------ fix round 1: dynamic addresses


def test_a_leased_address_on_a_chosen_interface_refuses_before_anything(host: Host) -> None:
    host.dynamic = {"198.51.100.4"}
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(management_interfaces=("eth1",)), rec)
    assert err.value.step == "validate"
    assert "198.51.100.4 is leased or auto-configured" in str(err.value)
    _assert_nothing_applied(host, rec)
    assert not [a for a in _argvs(rec) if a[:2] == ["sshd", "-T"]]


# ------------------------------------------------------------------ fix round 1: remove + move


def test_removing_the_restriction_with_a_first_port_move_succeeds(host: Host) -> None:
    host.apply(_cfg())
    assert _drop(host) == HEAD + f"ListenAddress {ETH0}\n"
    host.sshd_seen.clear()
    host.events.clear()
    moving = _cfg(
        management_interfaces=(),
        decoys=("ssh", "telnet"),
        management_port=2222,
        hardening=Hardening(move_sshd=True, open_firewall=True),
    )
    rec = host.apply(moving)
    widen = apply._sshd_text([22, 2222])
    final = apply._sshd_text([2222])
    assert [t for _, t in host.sshd_seen] == [widen, widen, final, final]
    assert _drop(host) == final
    assert host.events.index("probe:True") < host.events.index("arm")  # 22 goes: armed
    assert ["sshd", "-T"] in _argvs(rec)
    assert _api_host(host) == []


def test_removal_with_the_move_fails_if_sshd_T_is_not_wildcard_on_the_final_ports(
    host: Host,
) -> None:
    host.apply(_cfg())
    before = _drop(host)

    def specific_after_arming(argv, as_user, stdin):  # type: ignore[no-untyped-def]
        if argv == ["sshd", "-T"] and "arm" in host.events:
            return Result(0, "port 2222\nlistenaddress 203.0.113.5:2222\n", "")
        return None

    host.override = specific_after_arming
    host.events.clear()
    moving = _cfg(
        management_interfaces=(),
        decoys=("ssh", "telnet"),
        management_port=2222,
        hardening=Hardening(move_sshd=True),
    )
    with pytest.raises(apply.SshdMoveFailed, match="not everywhere"):
        host.apply(moving, host.runner())
    assert _drop(host) == before


# ------------------------------------------------------------------ fix round 1: phase (a) guards
# On the removal path these are the only verification, and nothing is armed there.


def test_removal_stops_before_reloading_when_sshd_T_is_not_wildcard(host: Host) -> None:
    host.apply(_cfg())
    before = _drop(host)
    host.sshd_seen.clear()

    tested: list[bool] = []

    def specific(argv, as_user, stdin):  # type: ignore[no-untyped-def]
        if argv[:2] == ["sshd", "-t"]:
            tested.append(True)
        if argv == ["sshd", "-T"] and tested:  # the phase (a) candidate, not the pre-check
            return Result(0, "port 22\nlistenaddress 203.0.113.5:22\n", "")
        return None

    host.override = specific
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed, match="not everywhere"):
        host.apply(_cfg(management_interfaces=()), rec)
    assert _drop(host) == before
    assert _reloads(rec) == 0
    assert not [a for a in _argvs(rec) if a[:2] == ["systemctl", "reload-or-restart"]]


def test_removal_fails_and_restores_when_sshd_does_not_hold_every_address(host: Host) -> None:
    host.apply(_cfg())
    before = _drop(host)

    def stolen_on_reload(argv, as_user, stdin):  # type: ignore[no-untyped-def]
        if argv == ["systemctl", "reload", "sshd"]:
            host.stolen = frozenset({22})  # another account got the wildcard socket
        return None

    host.override = stolen_on_reload
    host.events.clear()
    rec = host.runner()
    with pytest.raises(apply.SshdMoveFailed, match="does not listen on every address"):
        host.apply(_cfg(management_interfaces=()), rec)
    assert _drop(host) == before
    assert ["systemctl", "reload-or-restart", "sshd"] in _argvs(rec)
    assert "arm" not in host.events
