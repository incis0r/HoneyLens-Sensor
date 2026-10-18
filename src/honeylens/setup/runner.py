"""Command runner: one seam for every external command the configurator runs.

``Real`` executes (no shell, list argv, ``cwd=/``); ``Recording`` records calls
and answers from a script, so tests never touch podman or systemd. Secrets go
through ``input`` (stdin), never argv, and never into error messages.
"""

from __future__ import annotations

import pwd
import subprocess  # nosec B404 — argv lists only, never a shell, see Real.run
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import NamedTuple, Protocol


@dataclass(frozen=True)
class Result:
    rc: int
    out: str
    err: str


class CommandFailed(Exception):
    """A checked command returned non-zero. The message omits ``input``."""

    def __init__(self, argv: list[str], result: Result) -> None:
        super().__init__(argv, result)
        self.argv = argv
        self.result = result

    def __str__(self) -> str:
        return f"command {self.argv!r} failed with rc={self.result.rc}: {self.result.err.strip()}"


class CommandTimedOut(Exception):
    """A command ran past its timeout. The message omits ``input``."""

    def __init__(self, argv: list[str], timeout: float | None) -> None:
        super().__init__(argv, timeout)
        self.argv = argv
        self.timeout = timeout

    def __str__(self) -> str:
        return f"command {self.argv!r} did not finish within {self.timeout} s"


class Runner(Protocol):
    def run(
        self,
        argv: list[str],
        *,
        as_user: str | None = None,
        input: str | None = None,
        check: bool = True,
        timeout: float | None = None,
    ) -> Result: ...


class Call(NamedTuple):
    argv: list[str]
    as_user: str | None
    input: str | None


Script = (
    Mapping[tuple[str, ...], Result] | Callable[[list[str], str | None, str | None], Result | None]
)


class Recording:
    """Test double. ``script`` is a ``{tuple(argv): Result}`` map or a callback
    ``(argv, as_user, input) -> Result | None``; unanswered calls succeed empty."""

    def __init__(self, script: Script | None = None) -> None:
        self._script = script
        self.calls: list[Call] = []
        self.timeouts: list[float | None] = []  # parallel to ``calls``

    def run(
        self,
        argv: list[str],
        *,
        as_user: str | None = None,
        input: str | None = None,
        check: bool = True,
        timeout: float | None = None,
    ) -> Result:
        self.calls.append(Call(list(argv), as_user, input))
        self.timeouts.append(timeout)
        result: Result | None
        if callable(self._script):
            result = self._script(list(argv), as_user, input)
        elif self._script is not None:
            result = self._script.get(tuple(argv))
        else:
            result = None
        result = result or Result(0, "", "")
        if check and result.rc != 0:
            raise CommandFailed(list(argv), result)
        return result


class Real:
    def run(
        self,
        argv: list[str],
        *,
        as_user: str | None = None,
        input: str | None = None,
        check: bool = True,
        timeout: float | None = None,
    ) -> Result:
        full = list(argv)
        if as_user is not None:
            uid = pwd.getpwnam(as_user).pw_uid
            # Rootless podman and `systemctl --user` need XDG_RUNTIME_DIR.
            full = ["sudo", "-n", "-u", as_user, "env", f"XDG_RUNTIME_DIR=/run/user/{uid}", *full]
        try:
            proc = subprocess.run(  # noqa: S603 # nosec B603 — list argv, no shell, fixed cwd
                full,
                input=input,
                capture_output=True,
                text=True,
                cwd="/",
                check=False,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise CommandTimedOut(list(argv), timeout) from None
        result = Result(proc.returncode, proc.stdout, proc.stderr)
        if check and result.rc != 0:
            raise CommandFailed(list(argv), result)
        return result


# Writes stdin to "$2" as whichever user runs it. `install -m MODE <stdin device path> DEST`
# cannot do this through sudo: the stdin pipe belongs to root, and re-opening it by path as
# another uid fails with EACCES. `cat` reads the inherited descriptor instead. The umask gives
# the file its final mode at creation; like GNU install, an existing destination is unlinked
# first (a symlink there is removed, never followed); `set -C` (noclobber) then refuses to
# open anything that reappeared as a regular file in between.
WRITE_STDIN_SCRIPT = 'umask "$1" && rm -f -- "$2" && set -C && cat > "$2"'


def write_stdin_as(run: Runner, as_user: str, dest: object, mode: int, text: str) -> Result:
    """Create ``dest`` with ``mode`` and content ``text`` (on stdin) as ``as_user``."""
    if mode < 0 or mode & ~0o666:
        raise ValueError(f"mode {mode:#o} cannot be produced by a umask on a new file")
    umask = f"{0o777 & ~mode:04o}"
    return run.run(
        ["sh", "-c", WRITE_STDIN_SCRIPT, "sh", umask, str(dest)], as_user=as_user, input=text
    )
