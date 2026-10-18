"""Derive the packaged systemd units from the source units in containers/systemd/.

The source units target a git checkout in the service account's home. The RPM
installs the code under /opt/honeylens/venv, secrets in /etc/honeylens and
state in /var/lib/honeylens. One pure function maps one to the other, so the
fleet's existing files stay untouched.
"""

from __future__ import annotations

from pathlib import Path

VENV_BIN = "/opt/honeylens/venv/bin"
SECRETS_ENV = "/etc/honeylens/secrets.env"
STATE_DIR = "/var/lib/honeylens"

# Longest / most specific first. Root units spell out the service account's
# home because %h is root's home there; both spellings map identically.
_HOMES = ("%h", "/home/sensor")
_REWRITES = tuple(
    pair
    for home in _HOMES
    for pair in (
        (f"{home}/honeylens-state/.env", SECRETS_ENV),
        (f"{home}/honeylens-state", STATE_DIR),
        (f"{home}/sensor-1.0/.venv/bin", VENV_BIN),
    )
)
_WORKDIRS = tuple(f"WorkingDirectory={home}/sensor-1.0" for home in _HOMES)


class UnmappedPath(Exception):
    def __init__(self, line: str) -> None:
        super().__init__(f"no packaged mapping for home-relative path: {line!r}")
        self.line = line


def _is_root_unit(text: str) -> bool:
    return any(line.strip() == "User=root" for line in text.splitlines())


def packaged(text: str) -> str:
    """Return the packaged variant of a source unit's text."""
    out: list[str] = []
    # A root unit must not start in a directory the service account can write.
    workdir = "/" if _is_root_unit(text) else STATE_DIR
    for line in text.splitlines(keepends=True):
        for old, new in _REWRITES:
            line = line.replace(old, new)
        for old in _WORKDIRS:
            if line.startswith(old):
                line = f"WorkingDirectory={workdir}" + line[len(old) :]
        if not line.lstrip().startswith("#") and "%h" in line:
            raise UnmappedPath(line.rstrip("\n"))
        out.append(line)
    return "".join(out)


def all_packaged(source_dir: Path) -> dict[str, str]:
    """File name -> packaged text, for every unit file in ``source_dir``."""
    return {p.name: packaged(p.read_text()) for p in sorted(source_dir.iterdir()) if p.is_file()}
