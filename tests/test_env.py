"""core.env — .env, then os.environ, then the default value, in that order."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from honeylens import env as envmod


@pytest.fixture
def envfile(tmp_path: Path) -> Path:
    p = tmp_path / ".env"
    p.write_text(
        "# comment\n"
        "PLAIN=value\n"
        'QUOTED="with # hash inside"\n'
        "SINGLE='single quoted'\n"
        "INLINE=abc # comment after value\n"
        "export EXPORTED=yes\n"
        "EMPTY=\n"
        "NUM=42\n"
        "FLAG=on\n"
        "not a valid line\n"
        "  SPACED = nope\n"
    )
    p.chmod(0o600)
    return p


def test_load_env_file_parses_the_documented_forms(envfile: Path) -> None:
    got = envmod.load_env_file(envfile)
    assert got == {
        "PLAIN": "value",
        "QUOTED": "with # hash inside",
        "SINGLE": "single quoted",
        "INLINE": "abc",
        "EXPORTED": "yes",
        "EMPTY": "",
        "NUM": "42",
        "FLAG": "on",
    }


def test_missing_file_is_empty(tmp_path: Path) -> None:
    assert envmod.load_env_file(tmp_path / "nope") == {}


def test_resolution_order_file_then_environ_then_default(envfile: Path, monkeypatch) -> None:
    monkeypatch.setenv("PLAIN", "from-environ")
    monkeypatch.setenv("ONLY_ENVIRON", "e")
    envmod.reload([envfile])
    try:
        assert envmod.env("PLAIN") == "value"  # the file wins, as in 0.9
        assert envmod.env("ONLY_ENVIRON") == "e"
        assert envmod.env("NOWHERE", "dflt") == "dflt"
        assert envmod.env("NOWHERE") is None
        assert envmod.env_file_path() == envfile
    finally:
        envmod.reload([])


def test_casts(envfile: Path) -> None:
    envmod.reload([envfile])
    try:
        assert envmod.env("NUM", cast=int) == 42
        assert envmod.env("NUM", cast=float) == 42.0
        assert envmod.env("FLAG", cast=bool) is True
        assert envmod.env("PLAIN", cast=bool) is False
        assert envmod.env("MISSING", True, cast=bool) is True
        assert envmod.env("MISSING", 7, cast=int) == 7
        assert envmod.env("PLAIN", cast=lambda s: s.upper()) == "VALUE"
    finally:
        envmod.reload([])


@pytest.mark.parametrize("raw", ["1", "true", "TRUE", "yes", "On"])
def test_bool_truthy_spellings(raw: str, monkeypatch) -> None:
    monkeypatch.setenv("B", raw)
    envmod.reload([])
    assert envmod.env("B", cast=bool) is True


def test_no_file_means_environ_only(monkeypatch) -> None:
    envmod.reload([])
    monkeypatch.setenv("X_ONLY", "1")
    assert envmod.env("X_ONLY") == "1"
    assert envmod.env_file_path() is None


def test_permissive_env_file_is_reported(envfile: Path, caplog) -> None:
    envfile.chmod(0o644)
    with caplog.at_level(logging.WARNING, logger="honeylens.env"):
        envmod.reload([envfile])
    envmod.reload([])
    assert any("0644" in r.message and "chmod 600" in r.message for r in caplog.records)


def test_default_search_paths_are_the_documented_ones(monkeypatch) -> None:
    monkeypatch.delenv("HONEYLENS_ENV_FILE", raising=False)
    paths = envmod.default_search_paths()
    assert paths[0] == Path.cwd() / ".env"
    assert Path("/opt/honeylens/.env") in paths
    assert Path("/opt/sensor/.env") in paths  # 0.9 installs until the migrator lands
    monkeypatch.setenv("HONEYLENS_ENV_FILE", "/tmp/x.env")
    assert envmod.default_search_paths()[0] == Path("/tmp/x.env")


# On the Rocky 9 dev VM every packaged unit logged "SECURITY: /etc/honeylens/secrets.env has
# unsafe permissions (0640); expected 0600": the packaged layout is root-owned, group = the
# service account, 0640, so the account reads but cannot rewrite it. Exactly two shapes pass.

ME, MY_GID, OTHER_GID = 990, 990, 4242


def _ok(mode: int, uid: int, gid: int) -> bool:
    return envmod._permissions_ok(0o100000 | mode, uid, gid, uid_self=ME, groups={MY_GID})


def test_own_file_0600_is_accepted() -> None:
    assert _ok(0o600, ME, MY_GID)
    assert _ok(0o600, ME, OTHER_GID)


def test_root_owned_0640_with_one_of_my_groups_is_accepted() -> None:
    assert _ok(0o640, 0, MY_GID)


@pytest.mark.parametrize(
    ("mode", "uid", "gid"),
    [
        (0o644, ME, MY_GID),  # other-readable
        (0o640, ME, MY_GID),  # own file, group-readable: not one of the two shapes
        (0o620, ME, MY_GID),  # group-writable
        (0o602, ME, MY_GID),  # other-writable
        (0o400, ME, MY_GID),  # not exactly 0600
        (0o600, 0, MY_GID),  # root-owned, unreadable to me
        (0o640, 0, OTHER_GID),  # root-owned, group I am not in
        (0o660, 0, MY_GID),  # root-owned, group-writable
        (0o644, 0, MY_GID),  # root-owned, other-readable
        (0o642, 0, MY_GID),  # root-owned, other-writable
        (0o640, 1234, MY_GID),  # someone else's file
        (0o4600, ME, MY_GID),  # special bits
    ],
)
def test_every_other_shape_is_rejected(mode: int, uid: int, gid: int) -> None:
    assert not _ok(mode, uid, gid)


def test_own_0600_file_logs_no_warning(envfile: Path, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="honeylens.env"):
        envmod.reload([envfile])
    envmod.reload([])
    assert not [r for r in caplog.records if "SECURITY" in r.message]


def test_own_0640_file_is_reported(envfile: Path, caplog) -> None:
    envfile.chmod(0o640)
    with caplog.at_level(logging.WARNING, logger="honeylens.env"):
        envmod.reload([envfile])
    envmod.reload([])
    assert any("0640" in r.message and "SECURITY" in r.message for r in caplog.records)
