"""Fix round 2 of the sshd way back: the firewall gate holds beyond the runtime configuration.
Admission of 22 must hold in the permanent AND the runtime configuration; a stopped but
enabled firewalld refuses; rules that drop or reject 22 refuse; the advice never opens the
real sshd to a zone bound to sources or one that drops; failures after our forward of 22 went
say what now answers 22."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Result
from tests.setup_apply_fakes import Host, make_paths

MP = 2222
MOVED = apply._sshd_text([MP])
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


def _refused(host: Host, match: str, **kw: object) -> str:
    """Refused in validate, with firewalld and sshd untouched."""
    rules, runtime = set(host.fw_rules), set(host.fw_runtime)
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match=match) as err:
        host.apply(_cfg(hardening=BACK, **kw), rec)
    assert err.value.step == "validate"
    assert host.fw_rules == rules and host.fw_runtime == runtime
    assert host.sshd_seen == [] and host.probes == []
    assert not [c for c in rec.calls if any(a.startswith(("--remove-", "--add-")) for a in c.argv)]
    return " ".join(str(err.value).split())


def _goes_back(host: Host, **kw: object) -> None:
    host.apply(_cfg(hardening=BACK, **kw))
    assert "Port" not in (_drop(host) or "")


# ------------------------------------------------------------------ 1. both configurations


def test_ssh_admitted_at_runtime_only_refuses(host: Host) -> None:
    _moved(host)
    host.fw_services_perm = {"public": set()}  # added with firewall-cmd, never --permanent
    why = _refused(host, "does not admit 22/tcp in its permanent configuration")
    assert "zone public" in why


def test_ssh_admitted_in_the_permanent_configuration_only_refuses(host: Host) -> None:
    _moved(host)
    host.fw_services_perm = {"public": {"ssh"}}
    host.fw_services = {"public": set()}  # not reloaded yet
    _refused(host, "does not admit 22/tcp in its runtime configuration")


def test_a_port_rule_at_runtime_only_refuses(host: Host) -> None:
    _moved(host)
    host.fw_services = {"public": set()}
    host.fw_runtime.add(("public", "port", "22/tcp"))
    _refused(host, "does not admit 22/tcp")


def test_target_accept_on_one_side_only_refuses(host: Host) -> None:
    _moved(host)
    host.fw_services = {"public": set()}
    host.fw_targets_perm = {"public": "ACCEPT"}
    _refused(host, "does not admit 22/tcp")


def test_both_sides_admitting_goes_back(host: Host) -> None:
    _moved(host)
    host.fw_services_perm = {"public": {"ssh"}}
    _goes_back(host)


@pytest.mark.parametrize("unit", ["disabled", "masked", "absent"])
def test_a_stopped_firewalld_that_will_not_start_passes_the_gate(host: Host, unit: str) -> None:
    host.firewalld_running = False
    host.fw_unit = unit
    rec = host.runner()
    assert apply.way_back_firewall_problem(rec, _cfg(hardening=BACK), ()) is None


def test_a_stopped_but_enabled_firewalld_refuses(host: Host) -> None:
    _moved(host)
    host.firewalld_running = False
    host.fw_unit = "enabled"
    why = _refused(host, "not running but is enabled")
    assert "systemctl start firewalld" in why and "systemctl disable firewalld" in why


@pytest.mark.parametrize("unit", ["bad-state", ""])
def test_an_unknown_unit_state_refuses(host: Host, unit: str) -> None:
    host.firewalld_running = False
    host.fw_unit = unit
    why = apply.way_back_firewall_problem(host.runner(), _cfg(hardening=BACK), ())
    assert why is not None and "could not be read" in why


# ------------------------------------------------------------------ 2. rules that deny 22


@pytest.mark.parametrize(
    "rule",
    [
        'rule family="ipv4" source address="203.0.113.0/24" service name="ssh" reject',
        'rule port port="22" protocol="tcp" drop',
        'rule port port="20-30" protocol="tcp" reject type="icmp-host-prohibited"',
        'rule family="ipv4" source address="198.51.100.0/24" drop',
        'rule protocol value="tcp" log prefix="x" level="info" drop',
    ],
)
def test_a_rich_rule_that_drops_or_rejects_22_refuses(host: Host, rule: str) -> None:
    _moved(host)
    host.fw_rich = {"public": [rule]}
    why = _refused(host, "drop or reject 22/tcp")
    assert rule in why


def test_a_denying_rich_rule_in_the_permanent_configuration_only_refuses(host: Host) -> None:
    _moved(host)
    host.fw_rich_perm = {"public": ['rule service name="ssh" drop']}
    why = _refused(host, "drop or reject")
    assert "permanent" in why


@pytest.mark.parametrize(
    "rule",
    [
        'rule port port="80" protocol="tcp" drop',
        'rule service name="http" reject',
        'rule icmp-block name="echo-request" drop',
        'rule port port="22" protocol="udp" drop',
        'rule family="ipv4" source address="203.0.113.0/24" service name="ssh" accept',
    ],
)
def test_rich_rules_that_leave_22_alone_pass(host: Host, rule: str) -> None:
    _moved(host)
    host.fw_rich = {"public": [rule]}
    _goes_back(host)


def test_an_unclassifiable_rich_rule_refuses(host: Host) -> None:
    _moved(host)
    host.fw_rich = {"public": ['rule family="ipv4" frobnicate value="x" drop']}
    _refused(host, "could not be read")


def test_a_policy_to_the_host_that_drops_refuses(host: Host) -> None:
    _moved(host)
    host.fw_policies["edge-in"] = []
    host.fw_policy_egress["edge-in"] = "HOST"
    host.fw_policy_targets["edge-in"] = "DROP"
    why = _refused(host, "drop or reject")
    assert "policy edge-in" in why


def test_a_policy_to_the_host_with_a_rejecting_rule_refuses(host: Host) -> None:
    _moved(host)
    host.fw_policies["edge-in"] = []
    host.fw_policy_egress["edge-in"] = "ANY"
    host.fw_rich = {"edge-in": ['rule service name="ssh" reject']}
    _refused(host, "policy edge-in")


def test_a_dropping_policy_towards_another_zone_passes(host: Host) -> None:
    _moved(host)
    host.fw_policies["to-dmz"] = []
    host.fw_policy_egress["to-dmz"] = "dmz"
    host.fw_policy_targets["to-dmz"] = "DROP"
    _goes_back(host)


# ------------------------------------------------------------------ 3. the advice


def test_a_source_bound_zone_is_counted_but_never_advised_to_admit_ssh(host: Host) -> None:
    _moved(host)
    host.fw_active = {"public": ["interfaces: eth0 eth1"], "drop": ["sources: 203.0.113.0/24"]}
    host.fw_zones.add("drop")
    why = _refused(host, "zone drop")
    assert "traffic from 203.0.113.0/24 arrives there" in why
    assert "--zone=drop --add-service" not in why
    assert "you must decide" in why


def test_a_dropping_zone_is_never_advised_to_admit_ssh(host: Host) -> None:
    _moved(host)
    host.fw_services = {"public": set()}
    host.fw_targets = {"public": "DROP"}
    why = _refused(host, "zone public")
    assert "--zone=public --add-service" not in why and "you must decide" in why


def test_an_ordinary_closed_zone_is_advised_to_admit_ssh(host: Host) -> None:
    _moved(host)
    host.fw_services = {"public": set()}
    why = _refused(host, "zone public")
    assert "firewall-cmd --permanent --zone=public --add-service=ssh" in why


def test_without_management_interfaces_the_refusal_offers_them(host: Host) -> None:
    _moved(host)
    host.fw_services = {"public": set()}
    assert "set management_interfaces" in _refused(host, "does not admit")


def test_with_management_interfaces_the_refusal_does_not_offer_them(host: Host) -> None:
    _moved(host, management_interfaces=("eth1",))
    host.fw_services = {"public": set()}
    assert "set management_interfaces" not in _refused(
        host, "does not admit", management_interfaces=("eth1",)
    )


# ------------------------------------------------------------------ 4. permanent forwards


def test_a_foreign_forward_of_22_in_the_permanent_configuration_only_refuses(host: Host) -> None:
    _moved(host)
    host.fw_rules.add(("dmz", "forward-port", "port=22:proto=tcp:toport=30022"))
    why = _refused(host, "still forwarded")
    assert "zone dmz (permanent)" in why


# ------------------------------------------------------------------ 5. a redefined ssh service


def test_an_ssh_service_redefined_away_from_22_does_not_admit(host: Host) -> None:
    _moved(host)
    host.fw_ssh_ports = {"permanent": "2200/tcp", "runtime": "2200/tcp"}
    _refused(host, "does not admit 22/tcp")


def test_an_unparsable_ssh_service_refuses(host: Host) -> None:
    _moved(host)
    host.override = lambda argv, u, i: (
        Result(0, "ssh\nports 22/tcp\n", "") if argv[-1] == "--info-service=ssh" else None
    )
    _refused(host, "could not be read")


# ------------------------------------------------------------------ 6. firewalld step failures


def test_a_firewalld_step_failure_after_our_forward_went_says_who_answers_22(host: Host) -> None:
    _moved(host)

    def telnet_add_fails(argv: list[str], u: str | None, i: str | None) -> Result | None:
        if argv[:2] == ["firewall-cmd", "--permanent"] and "port=23:" in argv[-1]:
            if argv[-1].startswith("--add-"):
                return Result(1, "", "Error: COMMAND_FAILED\n")
        return None

    host.fw_rules.discard(("public", "forward-port", "port=23:proto=tcp:toport=30023"))
    host.override = telnet_add_fails
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(hardening=BACK))
    assert err.value.step == "firewalld"
    assert FORWARD_22 not in host.fw_rules  # ours went first
    assert "neither sshd nor the decoy" in str(err.value)
    assert _drop(host) == MOVED


def test_a_firewalld_step_failure_without_the_way_back_says_nothing_of_22(host: Host) -> None:
    def add_fails(argv: list[str], u: str | None, i: str | None) -> Result | None:
        if argv[:2] == ["firewall-cmd", "--permanent"] and argv[-1].startswith("--add-forward"):
            return Result(1, "", "Error: COMMAND_FAILED\n")
        return None

    host.override = add_fails
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert err.value.step == "firewalld"
    assert "neither sshd" not in str(err.value)


# ------------------------------------------------------------------ 7. sshd already on 22


def test_a_failed_way_back_on_a_host_that_keeps_22_itself_says_so(host: Host) -> None:
    _moved(host)
    host.operator_ports = [22]
    host.probe_answers = [False]
    with pytest.raises(apply.SshdMoveFailed) as err:
        host.apply(_cfg(hardening=BACK))
    text = str(err.value)
    assert "stays with sshd itself" in text
    assert "neither sshd nor the decoy" not in text


# ------------------------------------------------------------------ 8. surviving mutations


def test_a_dropping_target_without_ssh_does_not_admit(host: Host) -> None:
    _moved(host)
    host.fw_services = {"public": set()}
    host.fw_targets = {"public": "REJECT"}
    _refused(host, "does not admit 22/tcp")


def test_source_zones_count_beside_the_management_interface(host: Host) -> None:
    _moved(host, management_interfaces=("eth1",))
    host.fw_active = {
        "public": ["interfaces: eth0"],
        "dmz": ["interfaces: eth1"],
        "drop": ["sources: 203.0.113.0/24"],
    }
    host.fw_zones.add("drop")
    host.fw_services = {"public": set(), "dmz": {"ssh"}}
    why = _refused(host, "zone drop", management_interfaces=("eth1",))
    assert "zone public" not in why.split("zones checked")[1].split(")")[0]


def test_the_sshd_step_looks_again_for_a_forward_of_22(host: Host) -> None:
    _moved(host)
    foreign = ("dmz", "forward-port", "port=22:proto=tcp:toport=30022")

    def appears(argv: list[str], u: str | None, i: str | None) -> Result | None:
        if argv[-1] == f"--remove-forward-port={FORWARD_22[2]}" and "--permanent" not in argv:
            host.fw_rules.add(foreign)  # someone adds one between validate and the sshd step,
            host.fw_runtime.add(foreign)  # permanently: the firewalld step's reload keeps it
        return None

    host.override = appears
    with pytest.raises(apply.SshdMoveFailed, match="still forwarded"):
        host.apply(_cfg(hardening=BACK))
    assert _drop(host) == MOVED and host.sshd_seen == []


def test_an_unknown_key_in_a_forward_of_another_port_still_refuses(host: Host) -> None:
    _moved(host)
    host.fw_runtime.add(("dmz", "forward-port", "port=80:proto=tcp:what=x"))
    _refused(host, "could not be read")


def test_the_plan_names_the_firewall_conditions_of_the_way_back() -> None:
    from honeylens.setup import render

    cfg = _cfg(hardening=BACK)
    paths = render.Paths(quadlets=Path("/nonexistent/quadlets"))
    text = " ".join(
        render.describe(
            render.plan(cfg, version="1.0.3", secrets={}, paths=paths), current={}
        ).split()
    )
    assert "in the permanent and the runtime configuration" in text
    assert "stopped but enabled" in text
    assert "drop or reject" in text
