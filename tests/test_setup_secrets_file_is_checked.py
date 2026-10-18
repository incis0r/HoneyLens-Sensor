"""An existing secrets.env is checked before it is used (parked T8 item): a regular file,
owned by root, readable by the service account's group at most. Anything else refuses in
validate and nothing changes."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from honeylens.setup import apply
from honeylens.setup.model import SensorConfig
from tests.setup_apply_fakes import Host, make_paths, tree

CFG = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh",))


@pytest.fixture
def host(tmp_path: Path) -> Host:
    h = Host(make_paths(tmp_path))
    h.apply(CFG)
    return h


def _refused(host: Host, match: str) -> None:
    before = tree(host.paths.etc.parents[1])
    rec = host.runner()
    with pytest.raises(apply.StepFailed, match=match) as exc:
        host.apply(CFG, rec)
    assert exc.value.step == "validate"
    assert tree(host.paths.etc.parents[1]) == before
    assert not [c for c in rec.calls if c.argv[0] in ("psql", "podman", "install")]


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o660, 0o666, 0o740, 0o4640])
def test_a_secrets_file_readable_or_writable_beyond_its_group_refuses(
    host: Host, mode: int
) -> None:
    host.paths.secrets.chmod(mode)
    _refused(host, "mode")


@pytest.mark.parametrize("mode", [0o640, 0o600, 0o400])
def test_the_modes_identity_creates_pass(host: Host, mode: int) -> None:
    host.paths.secrets.chmod(mode)
    host.apply(CFG)


def test_a_secrets_file_not_owned_by_root_refuses(tmp_path: Path) -> None:
    from dataclasses import replace

    h = Host(make_paths(tmp_path))
    h.apply(CFG)
    h.paths = replace(h.paths, root_uid=os.getuid() + 1)
    _refused(h, "not root")


def test_group_read_by_another_group_refuses(tmp_path: Path) -> None:
    from dataclasses import replace

    h = Host(make_paths(tmp_path))
    h.apply(CFG)
    h.paths = replace(h.paths, service_gid=h.paths.secrets.stat().st_gid + 1)
    _refused(h, "readable by group")


def test_a_symlinked_secrets_file_refuses(host: Host, tmp_path: Path) -> None:
    real = tmp_path / "elsewhere.env"
    real.write_text(host.paths.secrets.read_text())
    host.paths.secrets.unlink()
    host.paths.secrets.symlink_to(real)
    _refused(host, "not a regular file")
