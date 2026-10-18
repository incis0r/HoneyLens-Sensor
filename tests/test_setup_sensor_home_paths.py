"""SENSOR_HOME as the packaged units see it.

On the Rocky 9 dev VM honeylens-api could not create /opt/honeylens/certs: config.py derives
certs, pcaps, archives and runtime data from SENSOR_HOME, whose default is the root-owned code
tree. The user-unit drop-in moves SENSOR_HOME to the state directory; the system drop-in does
not, so root units must not use any path derived from it (root would then write in a
directory the service account owns).
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from honeylens.setup import render
from honeylens.setup.model import SensorConfig

SRC = Path(__file__).resolve().parent.parent / "src"
ROOT_UNIT_ENTRY_MODULES = ("intelligence/mitm_detector.py", "ebpf/ebpf_ttl_loader.py")

_DUMP = r"""
import json, pathlib
import honeylens.config as c

def flat(prefix, value, out):
    if isinstance(value, dict):
        for k, v in value.items():
            flat(f"{prefix}[{k!r}]", v, out)
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            flat(f"{prefix}[{i}]", v, out)
    elif isinstance(value, (str, pathlib.PurePath)):
        out[prefix] = str(value)

out = {}
for name in dir(c):
    if not name.startswith("_"):
        flat(name, getattr(c, name), out)
print(json.dumps(out))
"""


def _config_strings(tmp_path: Path, environment: dict[str, str]) -> dict[str, str]:
    env_file = tmp_path / "empty.env"
    env_file.write_text("")
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(SRC)}
    env.update(environment, HONEYLENS_ENV_FILE=str(env_file))
    out = subprocess.run(
        [sys.executable, "-P", "-c", _DUMP],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return dict(json.loads(out))


def _user_dropin_environment() -> dict[str, str]:
    p = render.Paths(quadlets=Path("/etc/containers/systemd/users/990"))
    cfg = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh",))
    plan = render.plan(cfg, version="1.0.0", secrets={}, paths=p)
    text = plan.files[p.user_units / "honeylens-.service.d" / "10-sensor-env.conf"]
    env: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("Environment="):
            key, _, value = line.removeprefix("Environment=").partition("=")
            env[key] = value
    return env


@pytest.fixture(scope="module")
def derived(tmp_path_factory: pytest.TempPathFactory) -> set[str]:
    """Names in honeylens.config whose value follows SENSOR_HOME."""
    tmp = tmp_path_factory.mktemp("cfg")
    a = _config_strings(tmp, {"SENSOR_HOME": "/probe-a"})
    b = _config_strings(tmp, {"SENSOR_HOME": "/probe-b"})
    names = {k for k in a if a[k] != b.get(k)}
    assert "TLS_CERT_DIR" in names and "DB_ARCHIVE_DIR" in names  # the measure works
    return names


def test_every_sensor_home_path_lies_under_the_state_directory_for_user_units(
    tmp_path: Path, derived: set[str]
) -> None:
    env = _user_dropin_environment()
    state = str(render.Paths().state)
    assert env.get("SENSOR_HOME") == state
    values = _config_strings(tmp_path, env)
    outside = {k: values[k] for k in derived if not values[k].startswith(state + "/")}
    outside.pop("SENSOR_HOME", None)
    assert values["SENSOR_HOME"] == state
    assert outside == {}


def _top_name(name: str) -> str:
    return name.split("[", 1)[0]


def _config_names_used(module: Path) -> set[str]:
    tree = ast.parse(module.read_text())
    used: set[str] = set()
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "honeylens.config":
            used |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module == "honeylens":
            aliases |= {a.asname or a.name for a in node.names if a.name == "config"}
        elif isinstance(node, ast.Import):
            aliases |= {a.asname or a.name for a in node.names if a.name == "honeylens.config"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            base = ast.unparse(node.value)
            if base in aliases:
                used.add(node.attr)
    return used


@pytest.mark.parametrize("module", ROOT_UNIT_ENTRY_MODULES)
def test_root_units_use_no_path_derived_from_sensor_home(module: str, derived: set[str]) -> None:
    used = _config_names_used(SRC / "honeylens" / module)
    assert used, "the parse found no use of honeylens.config: the check would be vacuous"
    assert used & {_top_name(n) for n in derived} == set()
