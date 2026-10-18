"""Put the sshd drop-in back the way it was, from a transient systemd timer.

``apply`` saves the previous drop-in state here (root-only, under /run) and arms
``systemd-run --on-active=120 … python -P -m honeylens.setup.sshd_revert <state>`` before
it makes sshd listen on the management port alone. If apply does not CLAIM the state in time
-- an interrupt, a dropped session, a killed process, a slow check -- this restores the saved
state and runs ``systemctl reload-or-restart sshd``, so port 22 is back within two minutes.

Exactly one party acts: each side first renames the state file (apply to ``.claimed``, this
command to ``.reverting``); whoever finds it gone does nothing. The command line carries only
the state file's path, never its content.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

from honeylens.setup.runner import Real, Runner


def _write_private(path: Path, text: str, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise RuntimeError(f"{path} is a symlink; refusing to write through it")
    tmp = path.with_name(f".{path.name}.new")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    tmp.chmod(mode)
    tmp.replace(path)


def _private_dir(path: Path, root_uid: int) -> None:
    """``path`` is a real directory owned by ``root_uid`` with mode 0700, or is made one."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        path.mkdir(mode=0o700, parents=True)
        path.chmod(0o700)
        st = path.lstat()
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"{path} is not a directory (a symlink?); refusing to use it")
    if st.st_uid != root_uid or stat.S_IMODE(st.st_mode) != 0o700:
        raise RuntimeError(
            f"{path} must be owned by uid {root_uid} with mode 0700 "
            f"(is uid {st.st_uid}, mode {stat.S_IMODE(st.st_mode):04o}); refusing to use it"
        )


def save(state: Path, *, dropin: Path, previous: str | None, mode: int, root_uid: int) -> None:
    """Record what to restore: the drop-in's path, previous content (None = absent), mode."""
    _private_dir(state.parent, root_uid)
    _write_private(state, json.dumps({"dropin": str(dropin), "previous": previous, "mode": mode}))


def restore(state: Path, *, run: Runner) -> None:
    """Claim the state, restore it, reload-or-restart sshd. Already claimed: do nothing."""
    taken = state.with_suffix(".reverting")
    try:
        state.rename(taken)
    except FileNotFoundError:
        return  # apply confirmed the move, or another revert is acting
    data = json.loads(taken.read_text(encoding="utf-8"))
    dropin = Path(data["dropin"])
    previous = data["previous"]
    if previous is None:
        if dropin.is_symlink():
            raise RuntimeError(f"{dropin} is a symlink; refusing to touch it")
        dropin.unlink(missing_ok=True)
    else:
        _write_private(dropin, previous, int(data.get("mode", 0o600)))
    run.run(["systemctl", "reload-or-restart", "sshd"])
    taken.unlink()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -P -m honeylens.setup.sshd_revert <state.json>", file=sys.stderr)
        return 2
    restore(Path(args[0]), run=Real())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
