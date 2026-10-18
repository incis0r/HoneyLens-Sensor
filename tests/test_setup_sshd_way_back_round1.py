"""Fix round 1 of the sshd way back and the port 22 finding: the proof decides from OUR drop-in
and probes where sshd is meant to listen; the way back is refused in validate, with the host
untouched, unless firewalld provably admits 22/tcp and nothing but our recorded rule forwards
22; one predicate says whether sshd moves."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply, prove, render
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import STRANGER_INO, Host, make_paths, net_row

MP = 2222
MOVED = apply._sshd_text([MP])
FORWARD_22 = ("public", "forward-port", "port=22:proto=tcp:toport=30022")
MGMT = "192.0.2.20"  # the default-route address (eth0)
ETH1 = "198.51.100.4"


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


def _drop(host: Host) -> str | None:
    d = host.paths.sshd_dropin
    return d.read_text() if d.exists() else None


def _moved(host: Host, **kw: object) -> None:
    host.apply(_cfg(**kw))
    assert FORWARD_22 in host.fw_rules
    host.sshd_seen.clear()
    host.events.clear()
    host.probes.clear()


def _both(host: Host, rule: tuple[str, str, str]) -> None:
    host.fw_rules.add(rule)
    host.fw_runtime.add(rule)


def _refused_untouched(host: Host, cfg: SensorConfig, match: str) -> str:
    """The way back refused in validate: no firewalld change, sshd untouched."""
    rules, runtime = set(host.fw_rules), set(host.fw_runtime)
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match=match) as err:
        host.apply(cfg, rec)
    assert err.value.step == "validate"
    assert _drop(host) == MOVED
    assert host.fw_rules == rules and host.fw_runtime == runtime
    assert host.sshd_seen == [] and host.probes == []
    assert not [c for c in rec.calls if any(a.startswith(("--remove-", "--add-")) for a in c.argv)]
    return str(err.value)


def _rows(host: Host, cfg: SensorConfig, address: str = MGMT) -> list[tuple[str, bool]]:
    return prove.sshd_port_22_rows(
        cfg,
        run=host.runner(),
        drop=host.paths.sshd_dropin,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
        banner=lambda a, p: host.banner_at(a, p, 1.0),
        address=address,
    )


# ------------------------------------------------------------------ 1. leftover drop-in


def test_a_leftover_moved_drop_in_is_not_proven(host: Host) -> None:
    host.paths.sshd_dropin.write_text(MOVED)  # move_sshd = false, our Port line still there
    rows = _rows(host, _cfg(hardening=BACK))
    assert ("sshd answers on 22", False) in rows
    assert any(not ok and str(host.paths.sshd_dropin) in label for label, ok in rows)


# ------------------------------------------------------------------ 2. where sshd listens


def test_a_restriction_to_another_interface_is_probed_at_its_address(host: Host) -> None:
    host.paths.sshd_dropin.write_text(apply._HEADER_LISTEN + f"ListenAddress {ETH1}\n")
    rows = _rows(host, _cfg(hardening=BACK, management_interfaces=("eth1",)))
    assert rows == [("sshd answers on 22", True)]
    assert (ETH1, 22) in host.banners_at and (MGMT, 22) not in host.banners_at


def test_the_operators_own_listen_address_is_probed_at_its_address(host: Host) -> None:
    host.operator_listen = [ETH1]
    assert _rows(host, _cfg(hardening=BACK)) == [("sshd answers on 22", True)]
    assert host.banners_at == [(ETH1, 22)]


def test_listening_everywhere_is_probed_at_the_management_address(host: Host) -> None:
    assert _rows(host, _cfg(hardening=BACK)) == [("sshd answers on 22", True)]
    assert host.banners_at == [(MGMT, 22)]


# ------------------------------------------------------------------ 3. firewalld admits 22


def test_the_way_back_is_refused_when_firewalld_would_drop_22(host: Host) -> None:
    _moved(host)
    host.fw_services["public"] = set()  # the operator removed the ssh service after the move
    why = _refused_untouched(host, _cfg(hardening=BACK), "does not admit 22/tcp")
    assert "public" in why and "--add-service=ssh" in why


@pytest.mark.parametrize(
    "admit",
    [
        lambda h: _both(h, ("public", "port", "22/tcp")),  # round 2: both sides
        lambda h: _both(h, ("public", "port", "20-30/tcp")),
        lambda h: h.fw_targets.update(public="ACCEPT"),
    ],
    ids=["port", "range", "accept-target"],
)
def test_other_ways_of_admitting_22_are_accepted(
    host: Host, admit: Callable[[Host], object]
) -> None:
    _moved(host)
    host.fw_services["public"] = set()
    admit(host)
    host.apply(_cfg(hardening=BACK))
    assert _drop(host) is None


def test_the_zone_of_the_management_interface_must_admit_22(host: Host) -> None:
    _moved(host, management_interfaces=("eth1",))
    moved = _drop(host)
    host.fw_active = {"public": ["interfaces: eth0"], "dmz": ["interfaces: eth1"]}
    back = _cfg(hardening=BACK, management_interfaces=("eth1",))
    rules = set(host.fw_rules)
    with pytest.raises(apply.StepFailed, match="zone dmz") as err:
        host.apply(back)
    assert err.value.step == "validate" and host.fw_rules == rules and _drop(host) == moved
    # the zone of eth1 decides: public (eth0 only) need not admit 22
    host.fw_services = {"public": set(), "dmz": {"ssh"}}
    host.apply(back)
    assert "Port" not in (_drop(host) or "")


def test_without_management_interfaces_every_bound_zone_must_admit_22(host: Host) -> None:
    _moved(host)
    host.fw_active = {"public": ["interfaces: eth0"], "dmz": ["sources: 203.0.113.0/24"]}
    _refused_untouched(host, _cfg(hardening=BACK), "zone dmz")


@pytest.mark.parametrize(
    "argv_tail, result",
    [
        ("--get-active-zones", Result(0, "public\n  bogus line\n", "")),
        ("--get-active-zones", Result(1, "", "boom")),
        ("--list-services", Result(0, "ssh\nextra\n", "")),
        ("--list-ports", Result(0, "22/tcp twenty/tcp\n", "")),
        ("--list-all", Result(0, "public\n  target: SOMETHING\n", "")),  # round 2
    ],
)
def test_unexpected_firewalld_output_refuses_the_way_back(
    host: Host, argv_tail: str, result: Result
) -> None:
    _moved(host)
    host.override = lambda argv, u, i: result if argv[-1] == argv_tail else None
    _refused_untouched(host, _cfg(hardening=BACK), "firewalld")


def test_admission_is_not_asked_without_the_way_back(host: Host) -> None:
    rec = host.apply(_cfg(hardening=BACK))
    assert not [c for c in rec.calls if "--get-active-zones" in c.argv]


# ------------------------------------------------------------------ 4. forwards of 22


def test_a_foreign_forward_of_22_in_another_zone_refuses_in_validate(host: Host) -> None:
    _moved(host)
    host.fw_runtime.add(("dmz", "forward-port", "port=22:proto=tcp:toport=30022"))
    why = _refused_untouched(host, _cfg(hardening=BACK), "still forwarded")
    assert "dmz" in why


def test_a_forward_of_a_range_holding_22_refuses(host: Host) -> None:
    _moved(host)
    host.fw_runtime.add(("public", "forward-port", "port=20-25:proto=tcp:toport=30020-30025"))
    _refused_untouched(host, _cfg(hardening=BACK), "still forwarded")


def test_a_rich_rule_forwarding_22_refuses(host: Host) -> None:
    _moved(host)
    host.fw_rich["dmz"] = [
        'rule family="ipv4" forward-port port="22" protocol="tcp" to-port="30022"'
    ]
    _refused_untouched(host, _cfg(hardening=BACK), "still forwarded")


def test_a_policy_forwarding_22_refuses(host: Host) -> None:
    _moved(host)
    host.fw_policies["edge"] = ["port=22:proto=tcp:toport=30022:toaddr="]
    _refused_untouched(host, _cfg(hardening=BACK), "policy edge")


def test_a_rich_rule_that_does_not_forward_22_is_ignored(host: Host) -> None:
    _moved(host)
    host.fw_rich["public"] = [
        'rule family="ipv4" source address="203.0.113.0/24" service name="ssh" accept',
        'rule forward-port port="80" protocol="tcp" to-port="30080"',
    ]
    host.apply(_cfg(hardening=BACK))
    assert _drop(host) is None


@pytest.mark.parametrize(
    "argv_tail, out",
    [
        ("--list-forward-ports", "port=22:proto=tcp:what=x\n"),
        ("--list-forward-ports", "nonsense\n"),
        ("--list-rich-rules", 'rule forward-port protocol="tcp"\n'),
        ("--get-zones", "public b@d\n"),
    ],
)
def test_forward_output_that_cannot_be_parsed_refuses(host: Host, argv_tail: str, out: str) -> None:
    _moved(host)
    host.override = lambda argv, u, i: Result(0, out, "") if argv[-1] == argv_tail else None
    _refused_untouched(host, _cfg(hardening=BACK), "firewalld")


def test_our_own_recorded_forward_does_not_refuse(host: Host) -> None:
    _moved(host)
    host.apply(_cfg(hardening=BACK))  # the ledgered forward is ours: removed by the firewalld step
    assert FORWARD_22 not in host.fw_rules and _drop(host) is None


def test_the_plan_says_rules_outside_firewalld_are_not_checked() -> None:
    p = render.plan(_cfg(hardening=BACK), version="1.0.3", secrets={}, paths=_paths())
    text = " ".join(render.describe(p, current={}).split())
    assert "direct rules" in text and "not checked" in text


def _paths() -> render.Paths:
    return render.Paths(quadlets=Path("/nonexistent/quadlets"))


# ------------------------------------------------------------------ 5. one predicate


def test_move_sshd_without_a_port_22_decoy_is_not_a_move_for_prove(host: Host) -> None:
    cfg = _cfg(decoys=("telnet",))  # move_sshd = true, nothing wants 22
    assert not render.moves_sshd(cfg)
    assert prove.sshd_row(cfg, run=host.runner(), socket_inodes=host.socket_inodes) is None
    assert _rows(host, cfg) == [("sshd answers on 22", True)]


def test_the_plan_says_move_sshd_without_a_port_22_decoy_moves_nothing() -> None:
    p = render.plan(_cfg(decoys=("telnet",)), version="1.0.3", secrets={}, paths=_paths())
    text = " ".join(render.describe(p, current={}).split())
    assert "no selected decoy needs port 22" in text
    assert "moves it back to 22" in text


# ------------------------------------------------------------------ 6. the advice


def test_the_refusal_for_operator_ports_says_to_log_in_there_first(host: Host) -> None:
    _moved(host)
    host.operator_ports = [2200]
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(hardening=BACK))
    text = str(err.value)
    assert "confirm a login on 2200" in text
    assert "yourself and reload sshd" not in text


# ------------------------------------------------------------------ 7. ListenAddress x:22


def test_an_operator_listen_address_on_22_is_a_finding(host: Host) -> None:
    conf = host.paths.sshd_dropin.parent / "50-operator.conf"
    conf.write_text(f"ListenAddress {MGMT}:22\n")
    host.sshd_T_out = (
        f"port {MP}\nlistenaddress 0.0.0.0:{MP}\nlistenaddress {MGMT}:22\n"  # no `port 22`
    )
    host.apply(_cfg())
    (finding,) = host.findings
    assert f"{conf}:1" in finding and "ListenAddress" in finding


def test_foreign_port_lines_finds_listen_addresses_on_22(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    conf = paths.sshd_dropin.parent / "50-operator.conf"
    conf.write_text(
        f"ListenAddress {MGMT}:22\nListenAddress [2001:db8::4]:22\nListenAddress {ETH1}\n"
    )
    found, _ = apply.foreign_port_lines(paths.sshd_dropin)
    assert found == [f"{conf}:1", f"{conf}:2"]


# ------------------------------------------------------------------ 8. any sshd socket on 22


def test_sshd_still_on_22_beside_another_listener_is_not_off_22(host: Host) -> None:
    host.operator_ports = [22]
    host.apply(_cfg())
    host.net_rows.append(net_row(22, STRANGER_INO + 22, uid=990, v6=True))
    assert _rows(host, _cfg()) == [("sshd off port 22", False)]


# ------------------------------------------------------------------ 9. the words


def test_the_plan_of_the_way_back_says_what_happens_unattended_and_on_failure() -> None:
    p = render.plan(_cfg(hardening=BACK), version="1.0.3", secrets={}, paths=_paths())
    text = " ".join(render.describe(p, current={}).split())
    assert "only the SSH banner" in text
    assert "refused before anything changes" in text
    assert "neither sshd nor the decoy" in text


def test_a_failed_way_back_says_22_is_now_answered_by_nobody(host: Host) -> None:
    _moved(host)
    host.probe_answers = [False]
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(hardening=BACK))
    assert "neither sshd nor the decoy" in str(err.value)
    assert "move_sshd = true" in str(err.value)


# ------------------------------------------------------------------ 10. sshd -T failing


def _broken(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
    return Result(255, "", "boom") if argv[:2] == ["sshd", "-T"] else None


def test_a_failing_sshd_T_on_a_never_moved_host_makes_no_claim(host: Host) -> None:
    rows = prove.sshd_port_22_rows(
        _cfg(hardening=BACK),
        run=Recording(_broken),
        drop=host.paths.sshd_dropin,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
        banner=lambda a, p: True,
        address=MGMT,
    )
    assert rows == []


def test_a_failing_sshd_T_with_our_drop_in_is_proof_unavailable(host: Host) -> None:
    host.paths.sshd_dropin.write_text(apply._HEADER_LISTEN + f"ListenAddress {ETH1}\n")
    with pytest.raises(prove.ProofUnavailable):
        prove.sshd_port_22_rows(
            _cfg(hardening=BACK),
            run=Recording(_broken),
            drop=host.paths.sshd_dropin,
            socket_inodes=host.socket_inodes,
            net_tables=host.net_tables,
            banner=lambda a, p: True,
            address=MGMT,
        )
