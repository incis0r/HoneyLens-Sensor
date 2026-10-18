"""The command runner: ``Recording`` for tests, ``Real`` building the argv."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from honeylens.setup import runner


def test_recording_records_every_call_and_answers_from_a_mapping() -> None:
    rec = runner.Recording({("echo", "hi"): runner.Result(0, "hi\n", "")})
    res = rec.run(["echo", "hi"], as_user="sensor", input="secret")
    assert res == runner.Result(0, "hi\n", "")
    assert rec.calls == [(["echo", "hi"], "sensor", "secret")]
    assert rec.calls[0].argv == ["echo", "hi"]
    assert rec.calls[0].as_user == "sensor"
    assert rec.calls[0].input == "secret"


def test_recording_answers_from_a_callback_and_defaults_to_success() -> None:
    rec = runner.Recording(lambda argv, as_user, input: runner.Result(0, argv[0], ""))
    assert rec.run(["a"]).out == "a"
    assert runner.Recording().run(["x"]) == runner.Result(0, "", "")


def test_check_raises_command_failed_on_non_zero_rc() -> None:
    rec = runner.Recording({("false",): runner.Result(1, "", "boom")})
    with pytest.raises(runner.CommandFailed) as exc:
        rec.run(["false"])
    assert exc.value.argv == ["false"]
    assert exc.value.result.rc == 1
    assert rec.run(["false"], check=False).rc == 1


def test_command_failed_message_never_contains_input() -> None:
    rec = runner.Recording({("tool",): runner.Result(2, "", "bad")})
    with pytest.raises(runner.CommandFailed) as exc:
        rec.run(["tool"], input="TOPSECRET")
    assert "TOPSECRET" not in str(exc.value)
    assert "tool" in str(exc.value)
    assert "bad" in str(exc.value)


def _patch(monkeypatch: pytest.MonkeyPatch, rc: int = 0) -> dict:
    seen: dict = {}

    def fake_run(argv, **kw):  # type: ignore[no-untyped-def]
        seen["argv"] = argv
        seen["kw"] = kw
        return SimpleNamespace(returncode=rc, stdout="o", stderr="e")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("pwd.getpwnam", lambda name: SimpleNamespace(pw_uid=992))
    return seen


def test_real_runs_a_list_argv_without_a_shell_from_root(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _patch(monkeypatch)
    res = runner.Real().run(["ls", "-l"], input="in")
    assert res == runner.Result(0, "o", "e")
    assert seen["argv"] == ["ls", "-l"]
    assert not seen["kw"].get("shell")
    assert seen["kw"]["cwd"] == "/"
    assert seen["kw"]["input"] == "in"
    assert seen["kw"]["capture_output"] is True
    assert seen["kw"]["text"] is True


def test_real_as_user_prefixes_sudo_with_xdg_runtime_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _patch(monkeypatch)
    runner.Real().run(["podman", "ps"], as_user="sensor")
    assert seen["argv"] == [
        "sudo",
        "-n",
        "-u",
        "sensor",
        "env",
        "XDG_RUNTIME_DIR=/run/user/992",
        "podman",
        "ps",
    ]


def test_real_raises_on_failure_unless_unchecked(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, rc=3)
    with pytest.raises(runner.CommandFailed):
        runner.Real().run(["x"])
    assert runner.Real().run(["x"], check=False).rc == 3


def test_real_passes_the_timeout_and_defaults_to_none(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _patch(monkeypatch)
    runner.Real().run(["x"], timeout=10)
    assert seen["kw"]["timeout"] == 10
    runner.Real().run(["x"])
    assert seen["kw"]["timeout"] is None


def test_real_maps_a_timeout_to_command_timed_out_without_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(argv, **kw):  # type: ignore[no-untyped-def]
        raise subprocess.TimeoutExpired(argv, kw["timeout"], output=b"TOPSECRET")

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(runner.CommandTimedOut) as exc:
        runner.Real().run(["head", "f"], input="TOPSECRET", timeout=3)
    assert exc.value.argv == ["head", "f"]
    assert exc.value.timeout == 3
    assert "TOPSECRET" not in str(exc.value)
    assert "head" in str(exc.value)


def test_recording_records_the_timeout() -> None:
    rec = runner.Recording()
    rec.run(["a"], timeout=10)
    rec.run(["b"])
    assert rec.timeouts == [10, None]


def test_a_real_process_past_its_timeout_is_cut_off_promptly() -> None:
    import time

    start = time.monotonic()
    with pytest.raises(runner.CommandTimedOut):
        runner.Real().run(["sleep", "5"], timeout=0.2)
    assert time.monotonic() - start < 2


# ------------------------------------------------------------------ write_stdin_as
#
# On the Rocky 9 dev VM, `sudo -n -u postgres install -m 0600 /dev/stdin DEST` fails with
# "install: cannot open '/dev/stdin' for reading: Permission denied": the pipe belongs to
# root, and re-opening it through /dev/stdin as another uid is refused. The helper reads the
# inherited descriptor instead.


def test_write_stdin_as_runs_a_shell_reading_the_inherited_stdin_as_the_user() -> None:
    rec = runner.Recording()
    runner.write_stdin_as(rec, "postgres", "/var/lib/pgsql/data/.x.new", 0o600, "text\n")
    (call,) = rec.calls
    assert call.as_user == "postgres"
    assert call.input == "text\n"
    assert call.argv == [
        "sh", "-c", runner.WRITE_STDIN_SCRIPT, "sh", "0177", "/var/lib/pgsql/data/.x.new",
    ]  # fmt: skip
    assert "/dev/stdin" not in " ".join(call.argv)
    assert "text" not in " ".join(call.argv)


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o600, 0o400])
def test_write_stdin_as_umask_gives_the_final_mode_at_creation(mode: int) -> None:
    rec = runner.Recording()
    runner.write_stdin_as(rec, "sensor", "/d/f", mode, "")
    assert int(rec.calls[0].argv[4], 8) == 0o777 & ~mode


@pytest.mark.parametrize("mode", [0o755, 0o4644, 0o1000, -1])
def test_write_stdin_as_refuses_modes_a_umask_cannot_produce(mode: int) -> None:
    with pytest.raises(ValueError):
        runner.write_stdin_as(runner.Recording(), "sensor", "/d/f", mode, "")


def _sh(dest: object, mode: str, text: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", "-c", runner.WRITE_STDIN_SCRIPT, "sh", mode, str(dest)],
        input=text,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_script_creates_the_file_with_its_mode_and_content(tmp_path) -> None:  # type: ignore[no-untyped-def]
    dest = tmp_path / "f"
    assert _sh(dest, "0177", "secret\n").returncode == 0
    assert dest.read_text() == "secret\n"
    assert dest.stat().st_mode & 0o777 == 0o600


def test_the_script_replaces_an_existing_file_like_install_did(tmp_path) -> None:  # type: ignore[no-untyped-def]
    # GNU install unlinks an existing destination before creating it; so does the script.
    dest = tmp_path / "f"
    dest.write_text("old old old old\n")
    dest.chmod(0o666)
    assert _sh(dest, "0133", "new\n").returncode == 0
    assert dest.read_text() == "new\n"
    assert dest.stat().st_mode & 0o777 == 0o644


def test_the_script_never_follows_an_existing_destination_symlink(tmp_path) -> None:  # type: ignore[no-untyped-def]
    target = tmp_path / "target"
    target.write_text("untouched\n")
    dest = tmp_path / "f"
    dest.symlink_to(target)
    assert _sh(dest, "0177", "new\n").returncode == 0
    assert target.read_text() == "untouched\n"
    assert not dest.is_symlink() and dest.read_text() == "new\n"


def test_no_setup_module_reopens_dev_stdin() -> None:
    # Any `/dev/stdin` argument would run through the runner, most of them as another user.
    import pathlib

    import honeylens.setup

    pkg = pathlib.Path(honeylens.setup.__file__).parent
    offenders = [p.name for p in sorted(pkg.glob("*.py")) if "/dev/stdin" in p.read_text()]
    assert offenders == []


def test_the_script_fails_cleanly_on_a_directory_at_the_destination(tmp_path) -> None:  # type: ignore[no-untyped-def]
    dest = tmp_path / "d"
    dest.mkdir()
    (dest / "inside").write_text("kept\n")
    got = _sh(dest, "0177", "new\n")
    assert got.returncode != 0
    assert dest.is_dir() and (dest / "inside").read_text() == "kept\n"


def test_write_stdin_as_raises_command_failed_when_the_script_fails() -> None:
    rec = runner.Recording(lambda argv, as_user, input: runner.Result(1, "", "Is a directory"))
    with pytest.raises(runner.CommandFailed):
        runner.write_stdin_as(rec, "sensor", "/d", 0o600, "x")


def test_the_log_directory_name_is_spelled_in_one_place() -> None:
    import pathlib

    import honeylens

    root = pathlib.Path(honeylens.__file__).parent
    files = [*sorted((root / "setup").glob("*.py")), root / "honeypots" / "cli.py"]
    assert [
        p.name for p in files if '"hp-logs"' in p.read_text() or "/hp-logs" in p.read_text()
    ] == []
    from honeylens.honeypots.manifest import HOST_LOG_DIR_NAME

    assert HOST_LOG_DIR_NAME == "hp-logs"
