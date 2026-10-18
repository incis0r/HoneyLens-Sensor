"""The h2 library has to reach the honeypot image, not just the lock file.

requirements.txt is compiled from pyproject.toml ``[project] dependencies`` (plus floors) and is
what containers/honeypot/Containerfile installs; a name that is only in requirements.in or in
requirements-host.txt never reaches the decoy image.
"""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_h2_is_a_project_dependency_not_only_a_constraint():
    """The runtime lock is the closure of pyproject's dependencies, so h2 has to be there."""
    text = (ROOT / "pyproject.toml").read_text()
    deps = text.split("dependencies = [", 1)[1].split("]", 1)[0]
    assert "h2>=" in deps


def test_the_h2_library_imports():
    import h2.config
    import h2.connection
    import h2.events

    assert h2.connection.H2Connection
