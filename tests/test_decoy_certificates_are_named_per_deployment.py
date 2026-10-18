"""A decoy's certificate name is made up on the sensor, not shared by the fleet.

The manifest used to hand ``honeylens-hp`` one name per decoy -- the same string on every
sensor -- so a single observation of the FortiGate or NGINX certificate was a search key for
all the others. The packaged installer already invented a name per installation; the path the
fleet runs (``honeylens-hp`` inside the decoy container) did not use it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

from honeylens.honeypots import cli, identity_names, manifest
from honeylens.setup import identity as setup_identity


@pytest.mark.parametrize("name", ["fortigate", "nginx", "llm-tls"])
def test_two_deployments_get_two_names(name: str, tmp_path: Path) -> None:
    hp = manifest.get(name)
    a = cli.ensure_certs(hp, str(tmp_path / "a"))
    b = cli.ensure_certs(hp, str(tmp_path / "b"))
    assert a and b and a != b
    shared = {cn for _, _, cn in hp.certs}
    assert not shared & set(a) and not shared & set(b)


def test_the_certificate_carries_the_generated_name(tmp_path: Path) -> None:
    hp = manifest.get("fortigate")
    (cn,) = cli.ensure_certs(hp, str(tmp_path))
    cert = x509.load_pem_x509_certificate((tmp_path / "fortigate.crt").read_bytes())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == cn


def test_an_existing_pair_is_kept(tmp_path: Path) -> None:
    hp = manifest.get("nginx")
    cli.ensure_certs(hp, str(tmp_path))
    before = (tmp_path / "nginx.crt").read_bytes()
    assert cli.ensure_certs(hp, str(tmp_path)) == []
    assert (tmp_path / "nginx.crt").read_bytes() == before


def test_a_decoy_that_names_itself_is_left_to_do_so(tmp_path: Path) -> None:
    assert cli.ensure_certs(manifest.get("netscaler"), str(tmp_path)) == []
    assert not list(tmp_path.iterdir())


def test_the_packaged_installer_uses_the_same_generator() -> None:
    assert setup_identity._common_name is identity_names.common_name
