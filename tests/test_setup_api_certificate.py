"""The API's certificate is per installation (final review I7): identity.ensure makes it
with a random subject, sensor.env points the API at it, an existing pair is kept, and the
API's own fallback subject no longer names the product. The plan says the API binds every
address by default."""

from __future__ import annotations

import inspect
from pathlib import Path

from honeylens import api
from honeylens.setup import identity, render
from honeylens.setup.model import SensorConfig
from tests.test_setup_identity_is_per_installation import _fake, _run

CFG = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh",))


def test_a_pair_is_made_per_installation_with_modes_and_owner(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _, run, _ = _run(CFG, a, 1)
    _run(CFG, b, 2)
    cert, key = identity.api_pair(a / "state")
    assert cert.exists() and key.exists()
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    assert oct(cert.stat().st_mode & 0o777) == "0o644"
    made = [c for c in run.calls if c.argv[0] == "openssl" and ".api.crt.new" in " ".join(c.argv)]
    (call,) = made
    assert call.as_user == "sensor"
    subj = call.argv[call.argv.index("-subj") + 1]
    assert subj.startswith("/CN=") and "/O=" not in subj
    assert "sensor" not in subj.lower() and "honeylens" not in subj.lower()
    assert cert.read_text() != identity.api_pair(b / "state")[0].read_text()


def test_without_decoys_the_api_still_gets_its_pair(tmp_path: Path) -> None:
    _run(SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=()), tmp_path, 1)
    assert identity.api_pair(tmp_path / "state")[0].exists()


def test_an_existing_pair_is_kept(tmp_path: Path) -> None:
    _run(CFG, tmp_path, 1)
    cert, key = identity.api_pair(tmp_path / "state")
    before = (cert.read_bytes(), key.read_bytes())
    run = _fake()
    _run(CFG, tmp_path, 99, run=run)
    assert (cert.read_bytes(), key.read_bytes()) == before
    assert not [c for c in run.calls if c.argv[0] == "openssl"]


def test_sensor_env_points_the_api_at_it() -> None:
    paths = render.Paths(quadlets=Path("/q"))
    p = render.plan(CFG, version="1", secrets={}, paths=paths)
    env = p.files[paths.sensor_env]
    cert, key = identity.api_pair(paths.state)
    assert f"TLS_CERT_FILE={cert}\n" in env and f"TLS_KEY_FILE={key}\n" in env
    assert any(str(cert.parent) in g for g in p.generated)


def test_the_plan_says_the_api_binds_every_address_by_default() -> None:
    p = render.plan(CFG, version="1", secrets={}, paths=render.Paths(quadlets=Path("/q")))
    assert any("listens on every address" in n and "60443" in n for n in p.notes)


def test_the_apis_fallback_subject_does_not_name_the_product() -> None:
    src = inspect.getsource(api)
    assert '"sensor-api"' not in src
    assert 'NameOID.ORGANIZATION_NAME, "Sensor"' not in src
