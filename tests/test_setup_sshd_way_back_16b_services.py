"""16b, parked fail-open (final review): a reject/drop rich rule naming a service denies 22
not only through the service's ports. Its ``protocols:`` and ``source-ports:`` can carry
tcp (every tcp connection, or every client port), and an ``includes:`` brings in other
services whose ports are not followed here: the way back refuses on each."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.setup_apply_fakes import Host, make_paths
from tests.test_setup_sshd_way_back_round3 import FORWARD_22, _cfg, _goes_back, _refused


@pytest.fixture
def host(tmp_path: Path) -> Host:
    """sshd moved by an earlier run (as in round 3); each test then asks for the way back."""
    h = Host(make_paths(tmp_path))
    h.apply(_cfg())
    assert FORWARD_22 in h.fw_rules
    h.sshd_seen.clear()
    h.probes.clear()
    return h


RULE = 'rule service name="web" drop'


@pytest.mark.parametrize("value", ["tcp", "TCP", "6", "udp tcp"])
def test_a_denied_service_whose_protocols_carry_tcp_refuses(host: Host, value: str) -> None:
    host.fw_service_ports["web"] = "80/tcp"
    host.fw_service_more["web"] = {"protocols": value}
    host.fw_rich = {"public": [RULE]}
    assert RULE in _refused(host, "drop or reject")


def test_a_denied_service_whose_source_ports_carry_tcp_refuses(host: Host) -> None:
    host.fw_service_ports["web"] = "80/tcp"
    host.fw_service_more["web"] = {"source-ports": "1024-65535/tcp"}
    host.fw_rich = {"public": [RULE]}
    assert RULE in _refused(host, "drop or reject")


def test_a_denied_service_with_includes_refuses_as_unreadable(host: Host) -> None:
    host.fw_service_ports["web"] = "80/tcp"
    host.fw_service_more["web"] = {"includes": "ssh"}
    host.fw_rich = {"public": [RULE]}
    text = _refused(host, "could not be read")
    assert "includes" in text


def test_udp_protocols_and_source_ports_and_empty_includes_pass(host: Host) -> None:
    host.fw_service_ports["web"] = "80/tcp"
    host.fw_service_more["web"] = {"protocols": "udp", "source-ports": "53/udp", "includes": ""}
    host.fw_rich = {"public": [RULE]}
    _goes_back(host)
