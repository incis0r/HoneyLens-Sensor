"""The identity of the installed build, as the configurator uses it.

It is the decoy images' tag in every quadlet (``localhost/honeylens/hp-<name>:<identity>``)
and what ``/etc/honeylens/applied-build`` records once a run has restarted everything onto
it. ``honeylens.__version__`` cannot serve: it is the package's version number, the same for
every dev build, so the quadlet text did not change across an upgrade and nothing restarted.

The identity is ``<build>-<images>``:

- ``<build>``: line 1 of the packaged ``BUILD_INFO`` (the commit the package was built from,
  ``honeylens.version.BUILD_NUMBER``). In a git checkout without ``BUILD_INFO`` it is the
  checkout's short HEAD (uncommitted edits do not change it); without git, ``dev``.
- ``<images>``: the first 12 hex digits of the sha256 of the shipped image-digest list, so two
  builds of one commit whose images differ still get different tags. Without that file (a dev
  checkout) the identity is ``<build>`` alone.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from honeylens import version

# A container image tag: at most 128 characters of [A-Za-z0-9_.-], not starting with . or -.
_BUILD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def installed(digests: Path, *, build: str | None = None) -> str:
    """The identity of what is installed now (see the module docstring)."""
    b = version.BUILD_NUMBER if build is None else build
    if not _BUILD.fullmatch(b):
        raise ValueError(f"the build id {b!r} (BUILD_INFO line 1) is not a plain identifier")
    try:
        data = digests.read_bytes()
    except FileNotFoundError:
        return b
    return f"{b}-{hashlib.sha256(data).hexdigest()[:12]}"


def recorded(path: Path) -> str | None:
    """The identity the last complete apply recorded; None when none is recorded."""
    if path.is_symlink():
        raise RuntimeError(f"{path} is a symlink; refusing to use it")
    try:
        text = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    return text or None
