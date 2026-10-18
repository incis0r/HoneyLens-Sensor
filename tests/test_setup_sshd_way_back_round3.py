"""Fix round 3 of the sshd way back: the deny classifier normalises the protocol (tcp in any
case, and 6, are tcp; an unknown value refuses) and resolves a denied service's ports on the
same side; policy denials are read on both sides; an empty permanent side is expressible."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Result
from tests.setup_apply_fakes import Host, make_paths

MP = 2222
FORWARD_22 = ("public", "forward-port", "port=22:proto=tcp:toport=30022")
BACK = Hardening(move_sshd=False, open_firewall=True)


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
    h.apply(_cfg())
    assert FORWARD_22 in h.fw_rules
    h.sshd_seen.clear()
    h.probes.clear()
    return h


def _refused(host: Host, match: str) -> str:
    rules = set(host.fw_rules)
    with pytest.raises(apply.StepFailed, match=match) as err:
        host.apply(_cfg(hardening=BACK))
    assert err.value.step == "validate" and host.fw_rules == rules
    assert host.sshd_seen == [] and host.probes == []
    return " ".join(str(err.value).split())


def _goes_back(host: Host) -> None:
    host.apply(_cfg(hardening=BACK))
    drop = host.paths.sshd_dropin
    assert "Port" not in (drop.read_text() if drop.exists() else "")


# ------------------------------------------------------------------ 1a. the protocol


@pytest.mark.parametrize(
    "rule",
    [
        'rule protocol value="6" drop',
        'rule protocol value="TCP" reject',
        'rule family="ipv4" source address="203.0.113.0/24" protocol value="Tcp" drop',
        'rule port port="22" protocol="TCP" drop',
        'rule source-port port="1024-65535" protocol="6" reject',
    ],
)
def test_tcp_in_any_spelling_is_tcp(host: Host, rule: str) -> None:
    host.fw_rich = {"public": [rule]}
    assert rule in _refused(host, "drop or reject")


@pytest.mark.parametrize(
    "rule",
    [
        'rule protocol value="udp" drop',
        'rule protocol value="17" drop',
        'rule protocol value="icmp" reject',
        'rule protocol value="ipv6-icmp" drop',
        'rule protocol value="sctp" drop',
    ],
)
def test_protocols_known_not_to_be_tcp_pass(host: Host, rule: str) -> None:
    host.fw_rich = {"public": [rule]}
    _goes_back(host)


@pytest.mark.parametrize(
    "rule", ['rule protocol value="ipip" drop', 'rule protocol value="250" drop']
)
def test_an_unknown_protocol_refuses(host: Host, rule: str) -> None:
    host.fw_rich = {"public": [rule]}
    _refused(host, "could not be read")


# ------------------------------------------------------------------ 1b. other services


def test_a_denied_service_carrying_22_refuses(host: Host) -> None:
    host.fw_service_ports["admin-range"] = "20-30/tcp 8443/tcp"
    host.fw_rich = {"public": ['rule service name="admin-range" drop']}
    assert 'service name="admin-range"' in _refused(host, "drop or reject")


def test_a_denied_service_without_22_passes(host: Host) -> None:
    host.fw_rich = {"public": ['rule service name="http" reject']}
    _goes_back(host)


def test_a_denied_service_carrying_22_udp_only_passes(host: Host) -> None:
    host.fw_service_ports["odd"] = "22/udp"
    host.fw_rich = {"public": ['rule service name="odd" drop']}
    _goes_back(host)


def test_a_denied_service_firewalld_cannot_describe_refuses(host: Host) -> None:
    host.fw_rich = {"public": ['rule service name="nowhere" drop']}
    _refused(host, "could not be read")


def test_the_service_is_resolved_on_the_side_of_the_rule(host: Host) -> None:
    host.fw_service_ports["mgmt"] = "8443/tcp"  # runtime: harmless
    host.fw_service_ports_perm = {"http": "80/tcp", "mgmt": "22/tcp"}  # after a reload: not
    host.fw_rich = {"public": ['rule service name="mgmt" drop']}
    assert "(permanent)" in _refused(host, "drop or reject")


# ------------------------------------------------------------------ 2. surviving mutations


def test_a_permanent_only_dropping_policy_towards_the_host_refuses(host: Host) -> None:
    host.fw_policies["edge-in"] = []
    host.fw_policy_egress["edge-in"] = "HOST"
    host.fw_policy_targets_perm = {"edge-in": "DROP"}  # runtime: CONTINUE until a reload
    assert "policy edge-in (permanent)" in _refused(host, "drop or reject")


def test_a_tcp_source_port_drop_refuses(host: Host) -> None:
    host.fw_rich = {"public": ['rule source-port port="1024-65535" protocol="tcp" drop']}
    _refused(host, "drop or reject")


def test_two_target_lines_refuse(host: Host) -> None:
    host.override = lambda argv, u, i: (
        Result(0, "public\n  target: default\n  target: ACCEPT\n", "")
        if argv[-1] == "--list-all" and "--zone=public" in argv
        else None
    )
    _refused(host, "could not be read")


# ------------------------------------------------------------------ 3. an empty permanent side


def test_an_empty_permanent_side_is_empty_not_the_runtime_one(host: Host) -> None:
    host.fw_services_perm = {}  # nothing at all in the permanent configuration
    _refused(host, "does not admit 22/tcp in its permanent configuration")


# ------------------------------------------------------------------ 4. what a policy means


def test_a_policy_refusal_says_what_is_true_for_a_policy(host: Host) -> None:
    host.fw_policies["edge-in"] = []
    host.fw_policy_egress["edge-in"] = "HOST"
    host.fw_policy_targets["edge-in"] = "DROP"
    why = _refused(host, "drop or reject")
    assert "ahead of any service" not in why
    assert "that its rules do not accept" in why


def test_a_zone_rule_refusal_still_says_it_comes_ahead_of_the_services(host: Host) -> None:
    host.fw_rich = {"public": ['rule service name="ssh" drop']}
    assert "ahead of the zone's services" in _refused(host, "drop or reject")
