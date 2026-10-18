"""The configurator removes the firewalld rules IT added and no longer plans, and nothing else.

A ledger in /etc/honeylens records each rule this configurator added (zone + the exact
``--add-…`` argument). A rule present before and not in the ledger is someone else's: never
recorded, never removed. A ledgered rule on a port sshd listens on, the management port or the
API port is never removed. The ledger is strict data; a bad one stops apply before any
firewall change."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply, fwledger, render
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import Host, make_paths

TELNET_FWD = ("public", "forward-port", "port=23:proto=tcp:toport=30023")
MYSQL_PORT = ("public", "port", "3306/tcp")


def _cfg(*decoys: str, **kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        decoys=decoys,
        hardening=Hardening(open_firewall=True),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(make_paths(tmp_path))


def _ledger(host: Host) -> Path:
    return host.paths.firewall_ledger


def _recorded(host: Host) -> set[tuple[str, str, str]]:
    if not _ledger(host).exists():
        return set()
    data = json.loads(_ledger(host).read_text())
    return {(r["zone"], r["kind"], r["value"]) for r in data["rules"]}


def _fw(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls if c.argv[0] == "firewall-cmd"]


def _removes(rec: Recording) -> list[list[str]]:
    return [a for a in _fw(rec) if any(x.startswith("--remove-") for x in a)]


def _reloads(rec: Recording) -> int:
    return sum(1 for a in _fw(rec) if a == ["firewall-cmd", "--reload"])


def test_added_rules_are_recorded_with_their_zone(host: Host) -> None:
    host.apply(_cfg("telnet", "mysql"))
    assert TELNET_FWD in host.fw_rules and MYSQL_PORT in host.fw_rules
    assert {TELNET_FWD, MYSQL_PORT} <= _recorded(host)
    st = _ledger(host).lstat()
    assert st.st_mode & 0o777 == 0o600


def test_a_stale_rule_of_ours_is_removed_and_dropped_from_the_ledger(host: Host) -> None:
    host.apply(_cfg("telnet", "mysql"))
    rec = host.apply(_cfg("mysql"))
    assert _removes(rec) == [
        ["firewall-cmd", "--permanent", "--zone=public",
         "--remove-forward-port=port=23:proto=tcp:toport=30023"],
        ["firewall-cmd", "--zone=public",
         "--remove-forward-port=port=23:proto=tcp:toport=30023"],
    ]  # fmt: skip
    assert TELNET_FWD not in host.fw_rules
    assert TELNET_FWD not in _recorded(host) and MYSQL_PORT in _recorded(host)
    assert _reloads(rec) == 0  # removed from the runtime directly
    assert TELNET_FWD not in host.fw_runtime


def test_a_foreign_rule_that_looks_identical_is_never_recorded_or_removed(host: Host) -> None:
    host.fw_rules.add(TELNET_FWD)  # an earlier version or the operator added it
    host.fw_runtime.add(TELNET_FWD)
    rec = host.apply(_cfg("telnet"))
    assert TELNET_FWD not in _recorded(host)
    assert not [a for a in _fw(rec) if a[-1] == "--add-forward-port=" + TELNET_FWD[2]]
    rec = host.apply(_cfg())
    assert _removes(rec) == []
    assert TELNET_FWD in host.fw_rules


def test_a_crash_between_recording_and_adding_is_harmless(host: Host) -> None:
    def fail_add(argv, as_user, stdin):  # type: ignore[no-untyped-def]
        if argv[-1] == "--add-forward-port=" + TELNET_FWD[2]:
            return Result(1, "", "Error: COMMAND_FAILED")
        return None

    host.override = fail_add
    with pytest.raises(apply.StepFailed):
        host.apply(_cfg("telnet"), host.runner())
    assert TELNET_FWD in _recorded(host) and TELNET_FWD not in host.fw_rules
    host.override = None
    rec = host.apply(_cfg())  # deselected: the ledgered rule that never existed is removed
    assert len(_removes(rec)) == 2  # permanent and runtime, both harmless no-ops here
    assert TELNET_FWD not in _recorded(host)


def test_a_crashed_add_is_completed_by_the_next_run(host: Host) -> None:
    def fail_add(argv, as_user, stdin):  # type: ignore[no-untyped-def]
        if argv[-1] == "--add-forward-port=" + TELNET_FWD[2]:
            return Result(1, "", "Error: COMMAND_FAILED")
        return None

    host.override = fail_add
    with pytest.raises(apply.StepFailed):
        host.apply(_cfg("telnet"), host.runner())
    host.override = None
    host.apply(_cfg("telnet"))
    assert TELNET_FWD in host.fw_rules and TELNET_FWD in _recorded(host)


@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        "[]",
        '{"version": 1}',
        '{"version": 2, "rules": []}',
        '{"version": 1, "rules": [], "extra": 1}',
        '{"version": 1, "rules": [{"zone": "public", "kind": "rich-rule", "value": "x"}]}',
        '{"version": 1, "rules": [{"zone": "pub lic", "kind": "port", "value": "23/tcp"}]}',
        '{"version": 1, "rules": [{"zone": "public", "kind": "port", "value": "99999/tcp"}]}',
        '{"version": 1, "rules": [{"zone": "public", "kind": "port", "value": "23/sctp"}]}',
        '{"version": 1, "rules": [{"zone": "public", "kind": "forward-port",'
        ' "value": "port=23:proto=tcp:toport=30023:toaddr=192.0.2.9"}]}',
        '{"version": 1, "rules": [{"zone": "public", "kind": "port", "value": "23/tcp",'
        ' "note": "x"}]}',
        '{"version": 1, "rules": [{"zone": "public", "kind": "port", "value": "23/tcp"},'
        ' {"zone": "public", "kind": "port", "value": "23/tcp"}]}',
    ],
)
def test_a_corrupted_ledger_stops_apply_before_any_firewall_change(host: Host, text: str) -> None:
    _ledger(host).write_text(text)
    _ledger(host).chmod(0o600)
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg("telnet"), rec)
    assert err.value.step == "validate"
    assert str(_ledger(host)) in str(err.value)
    assert _fw(rec) == []
    assert _ledger(host).read_text() == text  # not silently replaced


def _hand_edit(host: Host, *rules: tuple[str, str, str]) -> None:
    body = {"version": 1, "rules": [{"zone": z, "kind": k, "value": v} for z, k, v in rules]}
    _ledger(host).write_text(json.dumps(body))
    _ledger(host).chmod(0o600)


@pytest.mark.parametrize(
    "rule",
    [
        ("public", "port", "22/tcp"),  # sshd listens on 22 in the fake host
        ("public", "forward-port", "port=2200:proto=tcp:toport=22"),  # traffic sent TO sshd
        ("public", "port", f"{render.API_PORT}/tcp"),
        ("public", "forward-port", "port=8443:proto=tcp:toport=2222"),  # management port
    ],
)
def test_a_ledgered_rule_on_an_access_port_is_never_removed(
    host: Host, rule: tuple[str, str, str]
) -> None:
    host.fw_rules.add(rule)
    _hand_edit(host, rule)
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match="refusing to remove"):
        host.apply(_cfg("mysql", management_port=2222), rec)
    assert _removes(rec) == []
    assert rule in host.fw_rules


def test_an_unchanged_configuration_is_a_no_op(host: Host) -> None:
    host.apply(_cfg("telnet", "mysql"))
    before = (_ledger(host).read_bytes(), _ledger(host).stat().st_mtime_ns)
    rec = host.apply(_cfg("telnet", "mysql"))
    assert _reloads(rec) == 0 and _removes(rec) == []
    assert (_ledger(host).read_bytes(), _ledger(host).stat().st_mtime_ns) == before


def test_without_open_firewall_our_rules_are_removed_and_nothing_added(host: Host) -> None:
    host.apply(_cfg("telnet", "mysql"))
    rec = host.apply(_cfg("telnet", "mysql", hardening=Hardening(open_firewall=False)))
    assert {tuple(a[-1:]) for a in _removes(rec)} == {
        ("--remove-forward-port=port=23:proto=tcp:toport=30023",),
        ("--remove-port=3306/tcp",),
    }
    assert not [a for a in _fw(rec) if any(x.startswith("--add-") for x in a)]
    assert _recorded(host) == set()


def test_without_open_firewall_and_no_ledger_firewalld_is_not_even_asked(host: Host) -> None:
    rec = host.apply(_cfg("telnet", hardening=Hardening(open_firewall=False)))
    assert _fw(rec) == []
    assert not _ledger(host).exists()


def test_a_symlinked_ledger_is_refused(host: Host, tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.json"
    target.write_text('{"version": 1, "rules": []}')
    _ledger(host).symlink_to(target)
    with pytest.raises(apply.StepFailed, match="symlink"):
        host.apply(_cfg("telnet"))


def test_a_group_writable_ledger_is_refused(host: Host) -> None:
    _hand_edit(host)
    _ledger(host).chmod(0o620)
    with pytest.raises(apply.StepFailed, match="writable"):
        host.apply(_cfg("telnet"))


def test_a_ledger_owned_by_another_account_is_refused(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    paths = replace(paths, root_uid=os.getuid() + 1)  # the file's owner is then "not root"
    host = Host(paths)
    _hand_edit(host)
    with pytest.raises(apply.StepFailed, match="owned by"):
        host.apply(_cfg("telnet"))


def test_the_plan_says_what_happens_to_recorded_rules() -> None:
    p = render.plan(
        _cfg("telnet"), version="1", secrets={}, paths=render.Paths(quadlets=Path("/q"))
    )
    off = render.plan(
        _cfg("telnet", hardening=Hardening(open_firewall=False)),
        version="1", secrets={}, paths=render.Paths(quadlets=Path("/q")),
    )  # fmt: skip
    on_text = render.describe(p, current={})
    off_text = render.describe(off, current={})
    assert "recorded" in on_text and "never removed" in on_text
    assert "removed" in off_text and "open_firewall is off" in off_text


def test_the_ledger_round_trips_deterministically() -> None:
    rules = {fwledger.Rule(*TELNET_FWD), fwledger.Rule(*MYSQL_PORT)}
    text = fwledger.dump(rules)
    assert text == fwledger.dump(set(reversed(sorted(rules))))
    assert fwledger.parse(text, "x") == frozenset(rules)


# ------------------------------------------------------------------ round 2: removal crash windows


class _Killed(Exception):
    """The process dies at this command: nothing after it runs, whatever its check flag."""


def _crash_on(pred, fired: list[list[str]]):  # type: ignore[no-untyped-def]
    def override(argv, as_user, stdin):  # type: ignore[no-untyped-def]
        if pred(argv) and not fired:
            fired.append(argv)
            raise _Killed(argv)
        return None

    return override


def _removing(a: list[str]) -> bool:
    return any(x.startswith("--remove-forward-port=port=23:") for x in a)


@pytest.mark.parametrize(
    "crash",
    [
        lambda a: _removing(a) and "--permanent" in a,  # at the permanent removal
        lambda a: _removing(a) and "--permanent" not in a,  # at the runtime removal
        # after both removals, at the runtime query that must come back empty before the
        # entry may leave the ledger
        lambda a: (
            "--permanent" not in a and any(x.startswith("--query-forward-port=port=23:") for x in a)
        ),
    ],
    ids=["permanent-removal", "runtime-removal", "query-before-ledger"],
)
def test_a_crash_while_removing_leaves_a_state_the_next_run_finishes(host: Host, crash) -> None:  # type: ignore[no-untyped-def]
    host.apply(_cfg("telnet", "mysql"))
    fired: list[list[str]] = []
    host.override = _crash_on(crash, fired)
    with pytest.raises((apply.StepFailed, _Killed)):
        host.apply(_cfg("mysql"), host.runner())
    assert fired, "the crash point was never reached: the case tests nothing"
    assert TELNET_FWD in _recorded(host)  # the crash left the entry recorded
    host.override = None
    host.apply(_cfg("mysql"))
    assert TELNET_FWD not in host.fw_rules
    assert TELNET_FWD not in host.fw_runtime
    assert TELNET_FWD not in _recorded(host)


def test_an_entry_leaves_the_ledger_only_once_the_rule_is_gone_from_the_runtime(
    host: Host,
) -> None:
    host.apply(_cfg("telnet", "mysql"))
    seen: list[bool] = []
    real = apply.Ledger.save

    def spy(self, chown):  # type: ignore[no-untyped-def]
        if TELNET_FWD not in {(r.zone, r.kind, r.value) for r in self.rules}:
            seen.append(TELNET_FWD in host.fw_runtime)
        return real(self, chown)

    import unittest.mock

    with unittest.mock.patch.object(apply.Ledger, "save", spy):
        host.apply(_cfg("mysql"))
    assert seen and not any(seen)


# ------------------------------------------------------------------ round 2: guard by target


def test_a_stale_forward_from_an_sshd_port_to_a_decoy_is_removed(host: Host) -> None:
    # The ssh decoy is deselected while sshd still listens on 22: removing 22 -> 30022 gives
    # port 22 back to sshd, so refusing it would protect nothing and fail every run.
    rule = ("public", "forward-port", "port=22:proto=tcp:toport=30022")
    host.fw_rules.add(rule)
    host.fw_runtime.add(rule)
    _hand_edit(host, rule)
    host.apply(_cfg("mysql"))
    assert rule not in host.fw_rules and rule not in host.fw_runtime
    assert rule not in _recorded(host)


def test_the_guard_checks_a_forwards_target_and_a_ports_own_number() -> None:
    fwd = fwledger.Rule("public", "forward-port", "port=22:proto=tcp:toport=30022")
    assert fwd.guarded_ports() == frozenset({30022})
    assert fwledger.Rule("public", "port", "22/tcp").guarded_ports() == frozenset({22})


# ------------------------------------------------------------------ round 2: say what is wrong


def test_recorded_rules_with_firewalld_stopped_stop_with_what_to_do(host: Host) -> None:
    host.apply(_cfg("telnet"))
    before = _ledger(host).read_text()
    host.firewalld_running = False
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg("telnet", hardening=Hardening(open_firewall=False)))
    text = str(err.value)
    assert "firewalld is not running" in text and "systemctl start firewalld" in text
    assert str(_ledger(host)) in text
    assert _ledger(host).read_text() == before  # nothing discarded


def test_a_recorded_rule_in_a_zone_that_no_longer_exists_stops_with_what_to_do(
    host: Host,
) -> None:
    gone = ("dmz", "port", "4444/tcp")
    _hand_edit(host, gone)
    host.fw_zones.discard("dmz")
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg("mysql"))
    text = str(err.value)
    assert "zone 'dmz' no longer exists" in text
    assert "--add-port=4444/tcp" in text and str(_ledger(host)) in text
    assert gone in _recorded(host)  # not silently discarded
