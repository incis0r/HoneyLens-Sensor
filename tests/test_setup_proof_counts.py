"""The proof counts running containers against the configured set, probes each port and
checks the event store; it never infers success from the absence of failed units."""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.honeypots.manifest import BY_NAME, HONEYPOTS
from honeylens.setup import prove
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result

PS = ["podman", "ps", "--format", "{{.Names}}"]


def cfg(*decoys: str, move_sshd: bool = False, port: int = 2222) -> SensorConfig:
    return SensorConfig(
        presented_name="x",
        exposure="direct",
        decoys=tuple(decoys),
        management_port=port,
        hardening=Hardening(move_sshd=move_sshd),
    )


def podman(*names: str) -> Recording:
    return Recording({tuple(PS): Result(0, "".join(n + "\n" for n in names), "")})


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0
        self.waits: list[float] = []

    def now(self) -> float:
        return self.t

    def wait(self, s: float) -> None:
        self.waits.append(s)
        self.t += s


def everything(decoys, since):
    return set(decoys)


def go(c, run, *, connect=lambda p, t, timeout=None: True, query=everything, clock=None):
    clock = clock or Clock()
    return prove.check(c, run=run, connect=connect, query=query, now=clock.now, wait=clock.wait)


def test_configured_decoy_without_container_fails_without_any_failed_unit():
    run = podman("hp-ssh")  # hp-ftp configured but not running; no unit is "failed"
    rows = go(cfg("ssh", "ftp"), run)
    by = {r.decoy: r for r in rows}
    assert by["ssh"].running is True
    assert by["ftp"].running is False
    assert prove.ok(rows, configured=2) is False
    assert run.calls[0].argv == PS and run.calls[0].as_user == "sensor"
    assert all("systemctl" not in c.argv for c in run.calls)


def test_container_runs_but_probe_never_reaches_the_store():
    rows = go(cfg("ssh"), podman("hp-ssh"), query=lambda d, s: set())
    assert rows[0].running and rows[0].port_answers is True
    assert rows[0].event_stored is False
    assert prove.ok(rows, configured=1) is False


def test_ok_is_false_if_any_cell_is_false():
    good = prove.Row("ssh", True, True, True)
    assert prove.ok([good], configured=1)
    for bad in (
        prove.Row("ftp", False, True, True),
        prove.Row("ftp", True, False, True),
        prove.Row("ftp", True, True, False),
    ):
        assert not prove.ok([good, bad], configured=2)
    assert prove.ok([prove.Row("bacnet", True, None, True)], configured=1)


def test_count_is_configured_against_podman_names():
    rows = go(cfg("ssh", "ftp", "telnet"), podman("hp-ssh", "hp-telnet"))
    assert [r.running for r in rows] == [True, False, True]


def test_udp_decoy_row_has_no_port_answer():
    seen: list[tuple[int, str]] = []

    def connect(port, transport, timeout=None):
        seen.append((port, transport))
        return None

    rows = go(cfg("bacnet"), podman("hp-bacnet"), connect=connect)
    assert rows[0].port_answers is None
    assert seen == [(47808, "udp")]
    assert prove.ok(rows, configured=1)


def test_every_bound_port_is_probed_and_all_must_answer():
    hp = BY_NAME["nginx"]
    seen = []

    def connect(port, transport, timeout=None):
        seen.append(port)
        return port == hp.port_map[0][0]

    rows = go(cfg("nginx"), podman("hp-nginx"), connect=connect)
    ports = [b for b, _ in hp.port_map]
    assert seen[: len(ports)] == ports  # no short-circuit: each port gets a probe
    assert rows[0].port_answers is False


def test_extra_containers_are_reported():
    run = podman("hp-ssh", "hp-ftp", "something-else")
    assert prove.extra_containers(cfg("ssh"), run) == ["hp-ftp", "something-else"]


def test_polling_stops_as_soon_as_everything_is_stored():
    rounds = []
    clock = Clock()

    def query(decoys, since):
        rounds.append(list(decoys))
        return set(decoys) if len(rounds) >= 3 else set()

    rows = go(cfg("ssh"), podman("hp-ssh"), query=query, clock=clock)
    assert rows[0].event_stored and len(rounds) == 3
    assert len(clock.waits) == 2


def test_one_query_per_round_for_all_pending_decoys():
    rounds = []

    def query(decoys, since):
        rounds.append(sorted(decoys))
        return {"ssh"}  # ftp never arrives

    clock = Clock()
    rows = go(cfg("ssh", "ftp"), podman("hp-ssh", "hp-ftp"), query=query, clock=clock)
    assert rounds[0] == ["ftp", "ssh"] and rounds[1] == ["ftp"]
    assert [r.event_stored for r in rows] == [True, False]


def test_polling_gives_up_at_the_deadline_for_the_whole_run():
    clock = Clock()
    rows = go(cfg("ssh", "ftp"), podman("hp-ssh", "hp-ftp"), query=lambda d, s: set(), clock=clock)
    assert not any(r.event_stored for r in rows)
    assert 60 <= sum(clock.waits) < 70  # one budget, not 60 s per decoy


def test_query_gets_a_since_taken_before_the_probe():
    clock = Clock()
    stamps = []

    def connect(port, transport, timeout=None):
        clock.t += 5
        return True

    def query(decoys, since):
        stamps.append(since)
        return set(decoys)

    go(cfg("ssh"), podman("hp-ssh"), connect=connect, query=query, clock=clock)
    assert stamps == [1000.0]


def test_not_running_decoy_is_not_polled():
    q = []
    go(cfg("ssh"), podman(), query=lambda d, s: q.append(d) or set())
    assert q == []


def test_ok_of_empty():
    assert prove.ok([], configured=0) is True  # nothing configured
    assert prove.ok([], configured=1) is False
    with pytest.raises(TypeError):
        prove.ok([])  # type: ignore[call-arg]  # configured is required


def test_check_with_no_decoys_is_empty_and_ok():
    rows = go(cfg(), podman())
    assert rows == [] and prove.ok(rows, configured=0)


def test_table_lines_and_summary():
    rows = [
        prove.Row("ssh", True, True, True),
        prove.Row("ftp", False, False, False),
        prove.Row("bacnet", True, None, True),
        prove.Row("mysql", True, True, None),
    ]
    lines = prove.table(rows).splitlines()
    assert len(lines) == 1 + 4 + 1  # header, one per decoy, summary
    assert lines[-1] == "2 of 4 decoys proven, 1 running but not provable by the generic probe"
    ftp = next(line for line in lines if line.startswith("ftp"))
    assert ftp.split() == ["ftp", "NO", "NO", "NO"]
    bac = next(line for line in lines if line.startswith("bacnet"))
    assert bac.split() == ["bacnet", "yes", "n/a", "yes"]
    my = next(line for line in lines if line.startswith("mysql"))
    assert my.split() == ["mysql", "yes", "yes", "n/a"]
    assert lines[0].split() == ["decoy", "running", "port", "event"]


# ------------------------------------------------------- decoys the generic probe cannot prove

MEASURED_NOT_LOGGING = {
    "adb", "afp", "cassandra", "dahua", "ldap", "mysql", "postgres", "smb", "telnet",
    "paloalto-ssh", "llm", "llm-tls",
}  # fmt: skip


def test_not_provable_set_is_the_twelve_measured_manifest_decoys():
    assert prove.NOT_PROVABLE_BY_GENERIC_PROBE == MEASURED_NOT_LOGGING
    assert prove.NOT_PROVABLE_BY_GENERIC_PROBE <= {hp.name for hp in HONEYPOTS}


def test_not_provable_decoys_are_not_polled_and_show_na():
    q = []
    rows = go(
        cfg("mysql", "ssh"),
        podman("hp-mysql", "hp-ssh"),
        query=lambda d, s: q.append(list(d)) or set(d),
    )
    by = {r.decoy: r for r in rows}
    assert by["mysql"].event_stored is None
    assert q == [["ssh"]]
    assert prove.ok(rows, configured=2)


def test_not_provable_decoy_must_still_run_and_answer():
    rows = go(cfg("mysql"), podman(), connect=lambda p, t, timeout=None: True)
    assert rows[0].running is False and not prove.ok(rows, configured=1)
    rows = go(cfg("mysql"), podman("hp-mysql"), connect=lambda p, t, timeout=None: False)
    assert not prove.ok(rows, configured=1)


def test_unknown_event_state_is_acceptable_only_for_the_named_decoys():
    assert prove.ok([prove.Row("mysql", True, True, None)], configured=1)
    assert not prove.ok([prove.Row("ssh", True, True, None)], configured=1)


def test_summary_never_counts_a_not_provable_decoy_as_proven():
    rows = [prove.Row("mysql", True, True, None)]
    assert prove.table(rows).splitlines()[-1] == (
        "0 of 1 decoys proven, 1 running but not provable by the generic probe"
    )


# ----------------------------------------------------------------- default callables


def test_probe_refuses_loopback():
    for addr in ("127.0.0.1", "127.5.5.5", "::1"):
        with pytest.raises(ValueError):
            prove.tcp_udp_probe(addr)


def serve(n_connections):
    """A listener that records what each of the first n connections sends, then closes it."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    got: list[bytes] = []

    def loop():
        for i in range(n_connections):
            conn, _ = srv.accept()
            conn.settimeout(3)
            try:
                got.append(conn.recv(4096))
                if i == n_connections - 1:
                    conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
            except OSError:
                got.append(b"")
            conn.close()
        srv.close()

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    return srv.getsockname()[1], got, t


def test_tcp_probe_tries_tls_first_then_speaks_plaintext():
    port, got, t = serve(2)
    assert prove._tcp_connect("127.0.0.1", port, 3.0, "127.0.0.1") is True
    t.join(5)
    assert got[0][:1] == b"\x16"  # TLS handshake record: the ClientHello
    assert got[1] == b"GET / HTTP/1.0\r\n\r\n"


def test_tcp_probe_reports_a_closed_port():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.close()
    assert prove._tcp_connect("127.0.0.1", port, 2.0, "127.0.0.1") is False


def test_tcp_probe_counts_an_accepting_but_silent_port_as_answering():
    """Review 2026-11-22: a listener that accepts and never reads or writes used the whole
    budget in the TLS handshake, the plaintext connect then timed out and the port showed
    NO. The first accepted connection is the answer; the exchanges only make the decoy log."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)  # the kernel accepts; nobody reads, writes or closes
    port = srv.getsockname()[1]
    try:
        start = time.monotonic()
        assert prove._tcp_connect("127.0.0.1", port, 1.5, "127.0.0.1") is True
        assert time.monotonic() - start < 2.5
    finally:
        srv.close()


def test_tcp_probe_binds_the_client_socket_to_the_probe_address(monkeypatch):
    port, _got, t = serve(2)
    sources = []
    real = socket.create_connection

    def spy(addr, timeout=None, source_address=None):
        sources.append(source_address)
        return real(addr, timeout=timeout, source_address=source_address)

    monkeypatch.setattr(prove.socket, "create_connection", spy)
    prove._tcp_connect("127.0.0.1", port, 3.0, "127.0.0.1")
    t.join(5)
    assert sources and all(s == ("127.0.0.1", 0) for s in sources)


def test_udp_probe_sends_the_same_bytes_from_the_probe_address():
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(2)
    assert prove._udp_send("127.0.0.1", rx.getsockname()[1], "127.0.0.1") is None
    data, frm = rx.recvfrom(64)
    assert data == b"GET / HTTP/1.0\r\n\r\n" and frm[0] == "127.0.0.1"
    rx.close()


# ------------------------------------------------------------------ event store


def test_every_manifest_decoy_has_a_source_entry():
    assert set(prove.SOURCES) == {hp.name for hp in HONEYPOTS}


def test_known_sources_come_from_the_code():
    assert prove.SOURCES["ssh"] == ("honeypot-ssh",)
    assert prove.SOURCES["s7comm"] == ("honeypot-s7comm",)
    assert prove.SOURCES["fortigate"] == ("fortigate-honeypot",)
    assert "paloalto-honeypot" in prove.SOURCES["paloalto"]
    assert prove.SOURCES["netscaler"] == ("netscaler",)
    for name in ("honeypot", "wago"):
        assert prove.SOURCES[name] == ("honeypotng",)
    assert set(prove.SOURCES["k8s"]) == {"honeypotng", "honeypot_k8s"}
    assert prove.SOURCES["llm"] == prove.SOURCES["llm-tls"] == ("llm-honeypot",)
    assert all(v for v in prove.SOURCES.values())


def rows_out(*pairs):
    return "".join(f"{s}|{p}\n" for s, p in pairs)


def one_query(decoys, out="", probe="192.0.2.7"):
    run = Recording(lambda argv, u, i: Result(0, out, ""))
    result = prove.event_query(run, probe_address=probe)(decoys, 1000.0)
    return result, run.calls


def var(call, name):
    return next(a.split("=", 1)[1] for a in call.argv if a.startswith(name + "="))


def test_event_query_uses_peer_auth_stdin_and_psql_variables_in_one_call():
    result, calls = one_query(["ssh", "ftp"], rows_out(("honeypot-ssh", 22)))
    assert result == {"ssh"}
    assert len(calls) == 1
    call = calls[0]
    assert call.as_user == "postgres"
    assert call.argv[:6] == ["psql", "-X", "-At", "-d", "sensor", "-v"]
    for name in ("sources", "probe_ip", "since"):
        assert f":'{name}'" in call.input
    assert set(var(call, "sources").split(",")) == {"honeypot-ssh", "honeypot-ftp"}
    assert var(call, "probe_ip") == "192.0.2.7" and var(call, "since") == "1000.0"
    assert "honeypot-ssh" not in call.input and "192.0.2.7" not in call.input


def test_source_match_accepts_link_local_or_the_probe_address():
    # Measured 2026-11-21 on a rootless-podman/pasta sensor: every stored probe row had a
    # source in 169.254.0.0/16, never the host's address.
    _, calls = one_query(["ssh"])
    sql = calls[0].input
    assert "src_ip <<= '169.254.0.0/16'::inet" in sql and "src_ip = :'probe_ip'::inet" in sql


def test_a_row_must_match_source_and_port_of_that_decoy():
    out = rows_out(("honeypotng", 3389), ("honeypotng", 8090), ("llm-honeypot", 443))
    result, _ = one_query(["honeypot", "k8s", "wago", "llm", "llm-tls"], out)
    assert result == {"honeypot", "wago", "llm-tls"}


def test_wrong_port_for_the_source_does_not_count():
    result, _ = one_query(["ssh"], rows_out(("honeypot-ssh", 2222)))
    assert result == set()


def test_fortigate_rows_are_stored_with_port_443():
    # Measured 2026-11-21: source fortigate-honeypot, dst_port 443 (not 10443/20443).
    assert one_query(["fortigate"], rows_out(("fortigate-honeypot", 443)))[0] == {"fortigate"}
    assert one_query(["fortigate"], rows_out(("fortigate-honeypot", 10443)))[0] == {"fortigate"}


def test_profinet_and_fox_match_on_any_port():
    # They log some events with no dst_port (stored 0), so a port filter would fail them.
    out = rows_out(("honeypot-profinet", 0), ("honeypot-fox", 0))
    assert one_query(["profinet", "fox"], out)[0] == {"profinet", "fox"}


MEASURED = {  # source -> dst_ports seen on a real sensor, 2026-11-21
    "cms": [20080], "fortigate-honeypot": [443], "honeypot-bacnet": [47808],
    "honeypot-dnp3": [20000], "honeypot-elasticsearch": [9200], "honeypot-enip": [44818],
    "honeypot-express": [3000], "honeypot-fins": [9600], "honeypot-fox": [1911],
    "honeypot-ftp": [21], "honeypot-http": [80], "honeypot-iec104": [2404],
    "honeypot-javarmi": [1099], "honeypot-memcached": [11211], "honeypot-modbus": [502],
    "honeypot-mqtt": [1883], "honeypot-nginx": [8000, 8443], "honeypot-opcua": [4840],
    "honeypot-oracle": [1521], "honeypot-profinet": [34964], "honeypot-rdp": [3389],
    "honeypot-redis": [6379], "honeypot-rsync": [873], "honeypot-s7comm": [102],
    "honeypot-smtp": [25], "honeypot-ssh": [22], "honeypot-vnc": [5900],
    "netscaler": [80, 443], "paloalto-captive-honeypot": [6082], "paloalto-honeypot": [4443],
}  # fmt: skip


def test_every_measured_row_is_accepted_by_the_decoy_that_owns_it():
    for decoy, sources in prove.SOURCES.items():
        for source in sources:
            for port in MEASURED.get(source, []):
                got, _ = one_query([decoy], rows_out((source, port)))
                assert got == {decoy}, (decoy, source, port)


def test_event_query_validates_names_and_probe_address_before_running_anything():
    run = Recording()
    with pytest.raises(KeyError):
        prove.event_query(run, probe_address="192.0.2.7")(["nope'; DROP TABLE x;--"], 1.0)
    for bad in ("1.2.3.4'; DROP TABLE x;--", "not-an-ip", ""):
        with pytest.raises(ValueError):
            prove.event_query(run, probe_address=bad)
    assert run.calls == []


def test_unknown_source_still_raises_when_the_source_is_not_known(monkeypatch):
    monkeypatch.setitem(prove.SOURCES, "ssh", None)
    run = Recording()
    with pytest.raises(prove.UnknownSource):
        prove.event_query(run, probe_address="192.0.2.7")(["ssh"], 1.0)
    assert run.calls == []


def test_database_error_is_proof_unavailable():
    run = Recording(lambda argv, u, i: Result(2, "", "psql: connection refused\n"))
    with pytest.raises(prove.ProofUnavailable, match="connection refused"):
        prove.event_query(run, probe_address="192.0.2.7")(["ssh"], 1.0)


def test_podman_failure_is_proof_unavailable_not_nothing_running():
    run = Recording({tuple(PS): Result(125, "", "cannot find user sensor\n")})
    with pytest.raises(prove.ProofUnavailable, match="cannot find user"):
        go(cfg("ssh"), run)
    with pytest.raises(prove.ProofUnavailable):
        prove.extra_containers(cfg("ssh"), run)


# ----------------------------------------------------------------------- sshd row


def test_sshd_row_none_when_not_moved():
    assert (
        prove.sshd_row(cfg("ssh"), run=Recording(), socket_inodes=lambda pid: frozenset()) is None
    )


def test_sshd_row_reports_ownership(monkeypatch):
    seen = {}

    def fake(run, port, *, socket_inodes, net_tables):
        seen["port"] = port
        return True

    monkeypatch.setattr(prove.apply, "sshd_owns", fake)
    row = prove.sshd_row(
        cfg("ssh", move_sshd=True, port=2222),
        run=Recording(),
        socket_inodes=lambda pid: frozenset(),
    )
    assert row is not None and row[1] is True and "2222" in row[0]
    assert seen["port"] == 2222


def test_sshd_row_unreadable_proc_net_is_proof_unavailable():
    def unreadable():
        raise OSError("permission denied")

    with pytest.raises(prove.ProofUnavailable, match="permission denied"):
        prove.sshd_row(
            cfg("ssh", move_sshd=True),
            run=Recording(),
            socket_inodes=lambda pid: frozenset(),
            net_tables=unreadable,
        )


def test_sshd_row_unexpected_proc_net_is_proof_unavailable():
    def odd():
        raise prove.apply.UnexpectedProcNet("tcp", 3, "bad header")

    with pytest.raises(prove.ProofUnavailable, match="bad header"):
        prove.sshd_row(
            cfg("ssh", move_sshd=True),
            run=Recording(),
            socket_inodes=lambda pid: frozenset(),
            net_tables=odd,
        )


# On the Rocky 9 dev VM the proof right after apply reported `http  yes  NO`: systemd had
# reported hp-http started at 22:47:33.320, the decoy logged "listening on 0.0.0.0:30080" at
# 22:47:33.671, and the single probe fell in between (pasta accepts on the host and resets the
# connection while nothing listens inside). `honeylens-setup prove` alone a minute later: yes.


def test_a_port_that_answers_within_the_budget_counts_as_answering():
    clock = Clock()
    tries = []

    def connect(port, transport, timeout=None):
        tries.append(clock.t)
        return len(tries) >= 3

    rows = go(cfg("ssh"), podman("hp-ssh"), connect=connect, clock=clock)
    assert rows[0].port_answers is True
    assert len(tries) == 3 and tries[1] > tries[0]


def test_a_port_that_never_answers_is_retried_only_until_the_one_budget():
    clock = Clock()
    rows = go(cfg("ssh"), podman("hp-ssh"), connect=lambda p, t, timeout=None: False, clock=clock)
    assert rows[0].port_answers is False
    assert 60 <= sum(clock.waits) < 70


def test_a_decoy_that_does_not_run_is_not_probed_again():
    tries = []

    def connect(port, transport, timeout=None):
        tries.append(port)
        return False

    rows = go(cfg("ssh"), podman(), connect=connect)
    assert rows[0].port_answers is False and len(tries) == 1


# Review: the deadline was checked only before a round, a round cost the poll interval plus
# up to the connect timeout per failing port, and the event poll shared that deadline, so a
# decoy that began answering at 55 s got no time for the asynchronous ingest.


def test_no_probe_starts_after_the_deadline_and_each_is_capped_by_the_time_left():
    clock = Clock()
    calls = []

    def hanging(port, transport, timeout=None):  # costs its whole timeout, then fails
        calls.append((clock.t, timeout))
        clock.t += timeout
        return False

    rows = go(cfg("ssh", "ftp", "telnet"), podman("hp-ssh", "hp-ftp", "hp-telnet"),
              connect=hanging, clock=clock)  # fmt: skip
    deadline = 1000.0 + prove.PORT_BUDGET
    assert calls and all(t < deadline and 0 < to <= deadline - t for t, to in calls)
    assert all(to <= prove.CONNECT_TIMEOUT for _, to in calls)
    assert clock.t - 1000.0 <= prove.WORST_CASE
    assert not any(r.port_answers for r in rows)


def test_a_decoy_answering_late_still_gets_its_event_window():
    clock = Clock()
    answer_at = 1000.0 + 55.0

    def late(port, transport, timeout=None):
        return clock.t >= answer_at

    def query(decoys, since):
        return set(decoys) if clock.t >= answer_at + 15.0 else set()

    rows = go(cfg("ssh"), podman("hp-ssh"), connect=late, query=query, clock=clock)
    assert rows[0].port_answers is True
    assert rows[0].event_stored is True
    assert clock.t - 1000.0 <= prove.WORST_CASE


def test_the_worst_case_is_the_port_budget_plus_the_event_floor():
    assert prove.EVENT_FLOOR >= 20
    assert prove.WORST_CASE == prove.PORT_BUDGET + prove.EVENT_FLOOR
    assert f"{prove.WORST_CASE:.0f} s" in prove.check.__doc__


# On the Rocky 9 dev VM honeylens-api restart-looped (PermissionError on /opt/honeylens/certs)
# while apply reported success: `systemctl start` of a Type=simple unit returns at fork. Each
# host unit the configuration enables must be active and not restarting. Recorded there:
#   $ systemctl --user show -p ActiveState -p NRestarts honeylens-api.service
#   NRestarts=44            (lifetime counter: compare two readings, never the value)
#   ActiveState=active
#   $ systemctl --user show -p ActiveState -p NRestarts honeylens-db-retention.timer
#   ActiveState=active      (a timer has no NRestarts)


def _systemd(readings):
    """readings: unit -> list of (ActiveState, NRestarts or None), one per `show` call."""
    seen: dict[str, int] = {}

    def script(argv, as_user, stdin):
        if argv[:2] == ["podman", "ps"]:
            return Result(0, "", "")
        if "show" in argv:
            unit = argv[-1]
            i = seen.get(unit, 0)
            seen[unit] = i + 1
            got = readings.get(unit, [("active", 0)])
            state, restarts = got[min(i, len(got) - 1)]
            text = (f"NRestarts={restarts}\n" if restarts is not None else "") + (
                f"ActiveState={state}\n"
            )
            return Result(0, text, "")
        return None

    return Recording(script)


def test_every_host_unit_the_configuration_enables_is_checked():
    rec = _systemd({})
    rows = prove.host_check(cfg("ssh"), run=rec, wait=lambda s: None)
    names = [r.unit for r in rows]
    assert names == [
        "honeylens-api.service",
        "honeylens-ingest-honeypot.service",
        "honeylens-db-retention.timer",
        "honeylens-refresh-stats.timer",
    ]
    assert all(r.ok for r in rows)
    user = [c for c in rec.calls if "show" in c.argv]
    assert all(
        c.as_user == "sensor" and c.argv[:3] == ["systemctl", "--user", "show"] for c in user
    )


def test_a_restart_loop_is_caught_even_while_the_unit_looks_active():
    rec = _systemd({"honeylens-api.service": [("active", 44), ("active", 46)]})
    waits = []
    rows = prove.host_check(cfg("ssh"), run=rec, wait=waits.append)
    api = rows[0]
    assert api.active is True and api.stable is False and not api.ok
    assert waits == [prove.STABLE_INTERVAL]


def test_an_activating_unit_is_not_active():
    rec = _systemd({"honeylens-api.service": [("activating", 3), ("activating", 3)]})
    api = prove.host_check(cfg("ssh"), run=rec, wait=lambda s: None)[0]
    assert api.active is False and not api.ok


def test_a_timer_has_no_restart_count_and_is_judged_on_its_state():
    rec = _systemd({"honeylens-db-retention.timer": [("active", None), ("active", None)]})
    rows = {r.unit: r for r in prove.host_check(cfg("ssh"), run=rec, wait=lambda s: None)}
    assert rows["honeylens-db-retention.timer"].stable is None
    assert rows["honeylens-db-retention.timer"].ok


def test_the_root_unit_is_read_through_the_system_manager():
    from honeylens.setup.model import Features

    c = replace(cfg("ssh"), features=Features(ttl_deception=True))
    rec = _systemd({})
    rows = prove.host_check(c, run=rec, wait=lambda s: None)
    assert rows[-1].unit == "honeylens-ttl-deception.service"
    (call, *_) = [x for x in rec.calls if x.argv[-1] == "honeylens-ttl-deception.service"]
    assert call.argv[:2] == ["systemctl", "show"] and call.as_user is None


def test_the_interval_outlasts_the_longest_restart_delay_of_a_host_unit():
    units = Path(__file__).resolve().parent.parent / "containers" / "systemd"
    delays = [
        int(m.group(1))
        for p in units.glob("honeylens-*.service")
        for m in re.finditer(r"^RestartSec=(\d+)$", p.read_text(), re.M)
    ]
    assert delays and prove.STABLE_INTERVAL > max(delays)


def test_host_rows_are_in_the_table_and_ok_requires_them():
    good = [prove.HostRow("honeylens-api.service", True, True)]
    bad = [prove.HostRow("honeylens-api.service", True, False)]
    text = prove.host_table(bad)
    assert "honeylens-api.service" in text and "NO" in text
    assert prove.host_ok(good) and not prove.host_ok(bad)


# ----------------------------------------------------------------- management interfaces

from tests.setup_apply_fakes import net_row, net_text  # noqa: E402

API = 60443
SVC = 990
ETH0 = "192.0.2.20"


def _mgmt_cfg(*names: str) -> SensorConfig:
    return SensorConfig(presented_name="x", exposure="public", management_interfaces=names)


def _ip_run(addrs: dict[str, tuple[str, ...]], sshd_pid: int = 801) -> Recording:
    def script(argv, as_user, stdin):  # type: ignore[no-untyped-def]
        if argv[:2] == ["ip", "-j"]:
            info = [
                {"family": "inet", "local": a, "scope": "global", "valid_life_time": 4294967295}
                for a in addrs[argv[5]]
            ]
            return Result(0, json.dumps([{"ifname": argv[5], "addr_info": info}]), "")
        if "MainPID" in argv:
            return Result(0, f"{sshd_pid}\n", "")
        return None

    return Recording(script)


def _rows(rows_net, *, answers=lambda a, p, t: True, names=("eth0",), sshd_inodes=()):  # type: ignore[no-untyped-def]
    return prove.management_rows(
        _mgmt_cfg(*names),
        run=_ip_run({"eth0": (ETH0,), "eth1": ("198.51.100.4",)}),
        socket_inodes=lambda pid: frozenset(sshd_inodes),
        net_tables=lambda: net_text(rows_net),
        service_uid=SVC,
        api_answers=answers,
    )


def test_no_management_rows_without_interfaces():
    assert _rows([], names=()) == []


def test_the_api_must_answer_on_each_chosen_address_and_on_no_wildcard():
    good = [net_row(API, 1, uid=SVC, address=ETH0), net_row(22, 2, address=ETH0)]
    rows = dict(_rows(good, sshd_inodes={2}))
    assert rows == {
        f"API answers on {ETH0}:{API}": True,
        f"API listens on no wildcard address ({API})": True,
        f"sshd listens on {ETH0}": True,
        "sshd listens on no wildcard address": True,
    }


def test_an_api_still_on_the_wildcard_is_not_proven():
    rows = dict(_rows([net_row(API, 1, uid=SVC), net_row(API, 3, uid=SVC, address=ETH0)]))
    assert rows[f"API listens on no wildcard address ({API})"] is False


def test_an_address_that_does_not_answer_is_not_proven():
    rows = dict(_rows([net_row(API, 1, uid=SVC, address=ETH0)], answers=lambda a, p, t: False))
    assert rows[f"API answers on {ETH0}:{API}"] is False


def test_a_listener_of_another_account_is_not_the_api():
    rows = dict(_rows([net_row(API, 1, uid=1234, address=ETH0)]))
    assert rows[f"API answers on {ETH0}:{API}"] is False


def test_sshd_on_the_wildcard_or_missing_an_address_is_not_proven():
    rows = dict(_rows([net_row(22, 2)], sshd_inodes={2}))
    assert rows[f"sshd listens on {ETH0}"] is False
    assert rows["sshd listens on no wildcard address"] is False


def test_an_interface_without_an_address_makes_the_proof_unavailable():
    with pytest.raises(prove.ProofUnavailable, match="'eth9'"):
        prove.management_rows(
            _mgmt_cfg("eth9"),
            run=Recording(
                lambda argv, u, i: (
                    Result(1, "", "Device does not exist") if argv[0] == "ip" else None
                )
            ),
            socket_inodes=lambda pid: frozenset(),
            net_tables=lambda: net_text([]),
            service_uid=SVC,
        )


def test_the_default_api_check_is_a_tcp_connection():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        assert prove.tcp_answers("127.0.0.1", port, 1.0) is True
    finally:
        srv.close()
    assert prove.tcp_answers("127.0.0.1", port, 1.0) is False
