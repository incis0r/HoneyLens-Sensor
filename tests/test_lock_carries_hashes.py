"""The dependency locks are hashed and split into the runtime set and the host additions.

The RPM build installs from a local wheelhouse with ``pip install --require-hashes``, so every
pinned line needs its hashes. ``requirements.txt`` is EXACTLY the closure of the package's declared
runtime dependencies: the decoy images install it with ``-r``, and an attacker-facing image must
not carry the optional libraries. Those live in ``requirements-host.txt``, compiled under
``requirements.txt`` as a constraint so that a package in both files has one version.
"""

import pathlib
import re
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "requirements.txt"
HOST = ROOT / "requirements-host.txt"

# Measured 2026-11-21: what the old single lock carried beyond `pip install -c requirements.txt .`.
HOST_ONLY = {
    "defusedxml",
    "httptools",
    "ldap3",
    "pyasn1",
    "pyroute2",
    "python-dotenv",
    "pyyaml",
    "uvloop",
    "watchfiles",
    "websockets",
}

PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9.+!_-]+)\s*(;[^\\]*)?\\?$")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _entries(path: pathlib.Path) -> list[tuple[str, str, list[str]]]:
    """(requirement line, normalized name, hash lines) for every requirement in a lock file."""
    entries: list[tuple[str, str, list[str]]] = []
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if raw[0].isspace():
            assert entries, f"{path.name}: continuation before any requirement: {raw!r}"
            entries[-1][2].append(line)
            continue
        name = re.split(r"[=<>!~;\[ @]", line, maxsplit=1)[0]
        entries.append((line, _norm(name), []))
    return entries


def _pins(path: pathlib.Path) -> dict[str, str]:
    out = {}
    for line, name, _ in _entries(path):
        m = PIN.match(line)
        assert m, f"{path.name}: not an exact pin: {line!r}"
        out[name] = m.group(2)
    return out


def _declared() -> set[str]:
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    return {_norm(re.split(r"[=<>!~;\[ ]", d, maxsplit=1)[0]) for d in deps}


def test_both_locks_exist_and_are_not_empty():
    assert len(_entries(RUNTIME)) > 10
    assert len(_entries(HOST)) > 0


def test_every_requirement_carries_a_sha256_hash():
    for path in (RUNTIME, HOST):
        for line, _, rest in _entries(path):
            hashes = [h for h in rest if h.startswith("--hash=sha256:")]
            assert hashes, f"{path.name}: {line!r} has no --hash=sha256:"


def test_no_unpinned_or_url_requirement():
    for path in (RUNTIME, HOST):
        for line, _, _ in _entries(path):
            assert PIN.match(line), f"{path.name}: not an exact name==version pin: {line!r}"
            assert "://" not in line and " @ " not in line, f"{path.name}: URL requirement {line!r}"
            assert not line.startswith("-"), f"{path.name}: option line {line!r}"


def test_the_runtime_lock_carries_no_host_only_distribution():
    leaked = HOST_ONLY & set(_pins(RUNTIME))
    assert not leaked, f"requirements.txt reaches the decoy images; host-only: {sorted(leaked)}"


def test_the_host_lock_carries_the_host_only_distributions():
    assert HOST_ONLY <= set(_pins(HOST))


def test_every_declared_dependency_is_in_the_runtime_lock():
    missing = _declared() - set(_pins(RUNTIME))
    assert not missing, sorted(missing)


def test_a_package_in_both_locks_has_one_version():
    runtime, host = _pins(RUNTIME), _pins(HOST)
    differ = {n: (runtime[n], host[n]) for n in set(runtime) & set(host) if runtime[n] != host[n]}
    assert not differ, differ
