"""No take-over of another install (final review I5): on a host this configurator has not
set up (no secrets.env), an existing database role or database is refused unless
--adopt-existing-database is given; the service account's own quadlets and units are
refused, named. Nothing changes before a refusal."""

from __future__ import annotations

from pathlib import Path

import pytest

from honeylens.setup import apply, model
from honeylens.setup.model import SensorConfig
from honeylens.setup.runner import Result
from tests.setup_apply_fakes import Host, make_paths, tree

CFG = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh",))


@pytest.fixture
def host(tmp_path: Path) -> Host:
    h = Host(make_paths(tmp_path))
    (h.paths.pgdata / "PG_VERSION").write_text("13\n")
    (h.paths.pgdata / "pg_hba.conf").write_text("local all all peer\n")
    return h


def _existing(*what: str):  # type: ignore[no-untyped-def]
    def override(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[0] == "psql" and "-tA" in argv:
            assert as_user == "postgres" and stdin and "pg_roles" in stdin
            return Result(0, "".join(f"{w}\n" for w in what), "")
        return None

    return override


def _apply_refused(host: Host, **kw: object) -> apply.StepFailed:
    before = tree(host.paths.etc.parents[1])
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as exc:
        apply.run(
            CFG, version="1", run=rec, probe_sshd=host.probe, rng=__import__("random").Random(7),
            paths=host.paths, chown=host.chown, socket_inodes=host.socket_inodes,
            net_tables=host.net_tables, **kw,  # type: ignore[arg-type]
        )  # fmt: skip
    assert exc.value.step == "validate"
    assert tree(host.paths.etc.parents[1]) == before
    assert not [c for c in rec.calls if c.argv[0] in ("install", "openssl", "usermod", "loginctl")]
    return exc.value


@pytest.mark.parametrize("what", [("role",), ("database",), ("role", "database")])
def test_an_existing_role_or_database_is_refused_on_a_host_not_set_up(
    host: Host, what: tuple[str, ...]
) -> None:
    host.override = _existing(*what)
    err = _apply_refused(host)
    assert apply.ADOPT_FLAG in str(err)
    for w in what:
        assert w in str(err)


def test_the_adopt_flag_takes_them_over(host: Host) -> None:
    host.override = _existing("role", "database")
    apply.run(
        CFG, version="1", run=host.runner(), probe_sshd=host.probe,
        rng=__import__("random").Random(7), paths=host.paths, chown=host.chown,
        socket_inodes=host.socket_inodes, net_tables=host.net_tables, adopt_database=True,
    )  # fmt: skip
    assert host.paths.secrets.exists()


def test_once_set_up_the_role_is_ours_and_not_asked_about(host: Host) -> None:
    host.apply(CFG)  # nothing exists yet: set up
    host.override = _existing("role", "database")
    rec = host.apply(CFG, host.runner())
    assert not [c for c in rec.calls if c.argv[0] == "psql" and "-tA" in c.argv]


def test_a_cluster_that_cannot_be_asked_is_refused(host: Host) -> None:
    def down(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[0] == "psql" and "-tA" in argv:
            return Result(2, "", "could not connect to server")
        return None

    host.override = down
    assert "could not be asked" in str(_apply_refused(host))


def test_an_uninitialised_cluster_has_nothing_to_take_over(tmp_path: Path) -> None:
    h = Host(make_paths(tmp_path))
    h.override = _existing("role")
    h.apply(CFG)  # not asked: no PG_VERSION
    assert h.paths.secrets.exists()


@pytest.mark.parametrize(
    "rel",
    [
        ".config/containers/systemd/hp-ssh.container",
        ".config/containers/systemd/sub/mine.pod",
        ".config/systemd/user/honeylens-api.service",
        ".config/systemd/user/hp-ssh.service",
        ".local/share/systemd/user/honeylens-ingest-honeypot.service",
    ],
)
def test_the_accounts_own_quadlets_and_units_are_refused_named(host: Host, rel: str) -> None:
    home = host.paths.service_home
    assert home is not None
    path = home / rel
    path.parent.mkdir(parents=True)
    path.write_text("[Unit]\n")
    err = _apply_refused(host)
    assert str(path) in str(err)


def test_a_hand_made_unit_of_our_name_in_etc_systemd_user_is_refused(host: Host) -> None:
    host.paths.user_units.mkdir(parents=True)
    (host.paths.user_units / "honeylens-profiler.service").write_text("[Unit]\n")
    assert "honeylens-profiler.service" in str(_apply_refused(host))


def test_other_units_of_the_account_and_our_own_dropins_pass(host: Host) -> None:
    home = host.paths.service_home
    assert home is not None
    other = home / ".config/systemd/user/backup.service"
    other.parent.mkdir(parents=True)
    other.write_text("[Unit]\n")
    host.apply(CFG)  # writes our drop-ins under /etc/systemd/user/honeylens-*.service.d
    host.apply(CFG)


def test_the_flag_is_a_command_line_flag_not_an_answers_key(tmp_path: Path) -> None:
    from tests.test_setup_cli import CFG as CLI_CFG
    from tests.test_setup_cli import World

    w = World(tmp_path, tty=False)
    answers = tmp_path / "answers.toml"
    answers.write_text(model.dump(CLI_CFG))
    assert w.main(["--answers", str(answers), apply.ADOPT_FLAG]) == 0
    assert w.apply_kw[-1]["adopt_database"] is True
    assert w.main(["--answers", str(answers)]) == 0
    assert w.apply_kw[-1]["adopt_database"] is False
    keyed = tmp_path / "keyed.toml"
    keyed.write_text(model.dump(CLI_CFG) + "\nadopt_existing_database = true\n")
    with pytest.raises(model.ConfigError):
        model.load(keyed)
