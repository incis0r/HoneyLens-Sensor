"""After ``dnf upgrade`` the next apply must restart everything onto the new build, and the
proof must say NO until it has (final review I1): the image tag and the applied record are
the installed build's identity, not the package's constant version number."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

import honeylens
from honeylens.setup import apply, build, model, prove, render
from honeylens.setup.model import SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import Host, make_paths

CFG = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh", "telnet"))


def _restarts(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls if "try-restart" in c.argv]


def _all_active(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
    if "is-active" in argv:
        asked = argv[argv.index("is-active") + 1 :]
        return Result(0, "active\n" * len(asked), "")
    return None


# ------------------------------------------------------------------ the identity


def test_identity_is_the_build_id_and_the_image_list(tmp_path: Path) -> None:
    digests = tmp_path / "image-digests.txt"
    digests.write_text("ssh sha256:" + "a" * 64 + "\n")
    one = build.installed(digests, build="4a5f37a2")
    assert one.startswith("4a5f37a2-") and len(one) == len("4a5f37a2-") + 12
    assert build.installed(digests, build="4a5f37a3") != one
    digests.write_text("ssh sha256:" + "b" * 64 + "\n")
    assert build.installed(digests, build="4a5f37a2") != one  # same commit, other images


def test_a_dev_checkout_without_a_digest_list_is_the_build_id_alone(tmp_path: Path) -> None:
    assert build.installed(tmp_path / "absent", build="dev") == "dev"


def test_identity_is_never_the_constant_version_number(tmp_path: Path) -> None:
    assert build.installed(tmp_path / "absent") != honeylens.__version__


@pytest.mark.parametrize("bad", ["", "-x", "a b", "a:b", "a/b", "x" * 65])
def test_a_build_id_that_is_no_tag_is_refused(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError):
        build.installed(tmp_path / "absent", build=bad)


def test_the_quadlet_names_the_image_by_the_identity() -> None:
    p = render.plan(
        CFG, version="4a5f37a2-0123456789ab", secrets={}, paths=render.Paths(quadlets=Path("/q"))
    )
    text = p.files[Path("/q/hp-ssh.container")]
    assert "Image=localhost/honeylens/hp-ssh:4a5f37a2-0123456789ab" in text


# ------------------------------------------------------------------ apply


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(make_paths(tmp_path))


def _apply(host: Host, version: str) -> Recording:
    rec = host.runner()
    host.findings = apply.run(
        CFG,
        version=version,
        run=rec,
        probe_sshd=host.probe,
        rng=__import__("random").Random(7),
        paths=host.paths,
        chown=host.chown,
        sshd_banner=host.banner,
        clock=host.clock,
        sleep=host.sleep,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
        interfaces=lambda: frozenset({*host.iface_addrs, "lo"}),
    )
    return rec


def test_a_complete_apply_records_the_build_root_owned(host: Host) -> None:
    _apply(host, "b1")
    assert build.recorded(host.paths.applied_build) == "b1"
    assert {(u, g) for p, u, g in host.chowns if "applied-build" in p.name} == {("root", "root")}


def test_a_new_build_restarts_every_running_unit_after_the_reloads(host: Host) -> None:
    _apply(host, "b1")
    host.override = _all_active
    rec = _apply(host, "b2")
    restarts = _restarts(rec)
    for unit in (
        "honeylens-api.service",
        "honeylens-ingest-honeypot.service",
        "hp-ssh.service",
        "hp-telnet.service",
    ):
        assert ["systemctl", "--user", "try-restart", unit] in restarts
    argvs = [c.argv for c in rec.calls]
    first = argvs.index(restarts[0])
    assert argvs.index(["systemctl", "--user", "daemon-reload"]) < first
    assert build.recorded(host.paths.applied_build) == "b2"


def test_the_same_build_restarts_nothing(host: Host) -> None:
    _apply(host, "b1")
    host.override = _all_active
    assert _restarts(_apply(host, "b1")) == []


def test_the_ttl_root_unit_restarts_on_a_new_build(host: Host) -> None:
    cfg = replace(CFG, features=replace(CFG.features, ttl_deception=True))
    rec = host.runner()
    common = dict(
        probe_sshd=host.probe, rng=__import__("random").Random(7), paths=host.paths,
        chown=host.chown, sshd_banner=host.banner, clock=host.clock, sleep=host.sleep,
        socket_inodes=host.socket_inodes, net_tables=host.net_tables,
    )  # fmt: skip
    apply.run(cfg, version="b1", run=rec, **common)  # type: ignore[arg-type]
    host.override = _all_active
    rec = host.runner()
    apply.run(cfg, version="b2", run=rec, **common)  # type: ignore[arg-type]
    assert ["systemctl", "try-restart", "honeylens-ttl-deception.service"] in _restarts(rec)


def test_the_record_is_written_only_after_the_start_step_succeeded(host: Host) -> None:
    _apply(host, "b1")

    def failing(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[:3] == ["systemctl", "--user", "start"]:
            return Result(1, "", "boom")
        return _all_active(argv, as_user, stdin)

    host.override = failing
    with pytest.raises(apply.StepFailed):
        _apply(host, "b2")
    assert build.recorded(host.paths.applied_build) == "b1"
    host.override = _all_active
    rec = _apply(host, "b2")  # the quadlets are already rewritten: the record still marks
    assert ["systemctl", "--user", "try-restart", "honeylens-api.service"] in _restarts(rec)
    assert build.recorded(host.paths.applied_build) == "b2"


def test_a_first_apply_on_a_host_where_nothing_runs_restarts_nothing(host: Host) -> None:
    assert _restarts(_apply(host, "b1")) == []


# ------------------------------------------------------------------ the proof


def test_the_proof_says_no_until_the_installed_build_was_applied(tmp_path: Path) -> None:
    record = tmp_path / "applied-build"
    label, ok = prove.build_row(installed="b2", applied=record)
    assert not ok and "none" in label
    record.write_text("b1\n")
    assert prove.build_row(installed="b2", applied=record)[1] is False
    record.write_text("b2\n")
    assert prove.build_row(installed="b2", applied=record)[1] is True


def test_prove_after_an_upgrade_without_apply_is_not_proven(tmp_path: Path) -> None:
    from tests.test_setup_cli import CFG as CLI_CFG
    from tests.test_setup_cli import World

    w = World(tmp_path)
    w.toml.write_text(model.dump(CLI_CFG))
    assert w.main(["prove"]) == 0
    w.paths.digests.write_text(w.paths.digests.read_text() + "\n")  # dnf upgrade: new images
    assert w.main(["prove"]) == 1
    assert "running build is the installed build" in w.out.text


def test_the_cli_hands_apply_the_identity_not_the_version_number(tmp_path: Path) -> None:
    from tests.test_setup_cli import CFG as CLI_CFG
    from tests.test_setup_cli import World

    w = World(tmp_path)
    w.toml.write_text(model.dump(CLI_CFG))
    assert w.main(["apply", "--yes"]) == 0
    assert w.apply_kw[0]["version"] == build.installed(w.paths.digests)
    assert w.apply_kw[0]["version"] != honeylens.__version__
