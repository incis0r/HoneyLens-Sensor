"""A feature turned off stops its units (final review I4): apply stops, and disables when
enabled, each unit of ours this configuration no longer uses, in both scopes; the plan
names them; a unit that is not ours (not installed by honeylens-sensor, or one the
configurator never plans) is never touched; the proof reads them stopped."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply, prove, render
from honeylens.setup.model import Features, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import Host, make_paths

CFG = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh", "fortigate"))


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(make_paths(tmp_path))


def _enabled(*units: str):  # type: ignore[no-untyped-def]
    def override(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if "is-enabled" in argv and argv[-1] != "firewalld":
            on = argv[-1] in units
            return Result(0 if on else 1, ("enabled" if on else "disabled") + "\n", "")
        if "is-active" in argv:
            asked = argv[argv.index("is-active") + 1 :]
            out = "".join(("active" if u in units else "inactive") + "\n" for u in asked)
            return Result(0 if any(u in units for u in asked) else 3, out, "")
        return None

    return override


def _argvs(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls]


def test_a_feature_turned_off_is_stopped_and_disabled_in_both_scopes(host: Host) -> None:
    on = replace(CFG, features=Features(ai_backend="ollama", ttl_deception=True))
    off = replace(CFG, decoys=("ssh",))
    host.override = _enabled(
        "honeylens-ai-analyzer.service",
        "honeylens-profiler.service",
        "honeylens-ttl-deception.service",
        "honeylens-ingest-fortigate.timer",
    )
    del on  # the units were enabled by an earlier configuration; only the state matters
    rec = host.apply(off, host.runner())
    calls = rec.calls
    for unit in (
        "honeylens-ai-analyzer.service",
        "honeylens-profiler.service",
        "honeylens-ingest-fortigate.timer",
    ):
        (c,) = [c for c in calls if c.argv == ["systemctl", "--user", "disable", "--now", unit]]
        assert c.as_user == "sensor"
    (c,) = [
        c
        for c in calls
        if c.argv == ["systemctl", "disable", "--now", "honeylens-ttl-deception.service"]
    ]
    assert c.as_user is None
    argvs = _argvs(rec)
    first = min(i for i, a in enumerate(argvs) if "disable" in a)
    assert argvs.index(["systemctl", "--user", "daemon-reload"]) < first


def test_a_running_but_not_enabled_unit_is_stopped(host: Host) -> None:
    def running(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if "is-active" in argv and argv[-1] == "honeylens-profiler.service":
            return Result(0, "active\n", "")
        return None

    host.override = running
    rec = host.apply(CFG, host.runner())
    assert ["systemctl", "--user", "stop", "honeylens-profiler.service"] in _argvs(rec)


def test_planned_units_and_units_never_planned_are_not_touched(host: Host) -> None:
    host.override = _enabled(
        "honeylens-api.service",
        "honeylens-ingest-fortigate.timer",
        "honeylens-auto-backfill.timer",
        "honeylens-mitm@.service",
    )
    rec = host.apply(CFG, host.runner())
    touched = [
        a[-1] for a in _argvs(rec) if a[0] == "systemctl" and ("disable" in a or "stop" in a)
    ]
    for unit in (
        "honeylens-api.service",
        "honeylens-ingest-fortigate.timer",
        "honeylens-auto-backfill.timer",
        "honeylens-mitm@.service",
    ):
        assert unit not in touched


def test_a_unit_not_installed_by_the_package_is_not_ours(host: Host) -> None:
    (host.paths.packaged_user_units / "honeylens-profiler.service").unlink()
    host.override = _enabled("honeylens-profiler.service")
    rec = host.apply(CFG, host.runner())
    assert not [a for a in _argvs(rec) if a[-1] == "honeylens-profiler.service"]


def test_the_plan_names_the_units_it_stops() -> None:
    p = render.plan(CFG, version="1", secrets={}, paths=render.Paths(quadlets=Path("/q")))
    text = render.describe(p, current={})
    line = next(ln for ln in text.splitlines() if "does not use it" in ln)
    assert "honeylens-ai-analyzer.service" in line
    assert "honeylens-ttl-deception.service" in line
    assert "honeylens-ingest-paloalto.timer" in line
    assert "honeylens-ingest-fortigate.timer" not in line  # fortigate is selected
    assert "honeylens-auto-backfill" not in line


def test_the_proof_reads_them_stopped(tmp_path: Path) -> None:
    paths = make_paths(tmp_path)
    state = {"honeylens-profiler.service": "active"}

    def show(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if "show" in argv:
            return Result(0, f"ActiveState={state.get(argv[-1], 'inactive')}\n", "")
        return None

    label, ok = prove.retired_row(CFG, run=Recording(show), paths=paths)
    assert not ok and "honeylens-profiler.service" in label
    state.clear()
    assert prove.retired_row(CFG, run=Recording(show), paths=paths)[1] is True


def test_unplanned_and_planned_units_partition_the_managed_set() -> None:
    for cfg in (CFG, replace(CFG, decoys=()), replace(CFG, features=Features(ai_backend="x"))):
        planned = set(render.host_units(cfg))
        retired = {u for u, root in render.unplanned_units(cfg) if not root}
        assert planned | retired == set(render.MANAGED_USER_UNITS)
        assert not planned & retired
    assert apply.TTL_UNIT == render.TTL_UNIT
