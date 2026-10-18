"""UDP decoys carry a TTL profile; the egress program has to act on it.

Found in a parallel review, 2026-11-25: the manifest gives ``bacnet`` and ``profinet`` the
``plc`` profile and ``cldap`` the ``windows`` one, the loader put their ports into the map and
logged them as remapped, and the program returned on every packet that was not TCP. So the
domain controller answered LDAP on 389/tcp with a Windows TTL and the netlogon ping on 389/udp
with the host's own — a difference one probe of each kind shows.

The map is now keyed on (IP protocol, source port), so a TCP decoy's port does not also remap
UDP packets that happen to leave from the same number. What the program does with a packet is
checked where a kernel is available (it is loaded through the verifier on a staging host);
here the loader's side and the shape of the source are pinned.
"""

from __future__ import annotations

import re
from pathlib import Path

from honeylens.ebpf import ebpf_ttl_loader as loader

_SOURCE = (Path(loader.__file__).parent / "ebpf_ttl_deception.c").read_text()


def test_udp_decoys_are_in_the_map_under_the_udp_protocol():
    entries = loader.load_config()["port_entries"]

    assert entries[(17, 47808)] == "plc"  # bacnet
    assert entries[(17, 34964)] == "plc"  # profinet
    assert entries[(17, 389)] == "windows"  # cldap
    assert entries[(6, 389)] == "windows"  # ldap
    assert (6, 47808) not in entries, "a UDP decoy does not remap TCP from the same port"
    assert (17, 502) not in entries, "a TCP decoy does not remap UDP from the same port"


def test_the_map_key_packs_protocol_and_port():
    assert loader.map_key(6, 502) == (6 << 16) | 502
    assert loader.map_key(17, 389) == (17 << 16) | 389
    assert loader.map_key(6, 389) != loader.map_key(17, 389)


def test_the_program_no_longer_returns_on_everything_that_is_not_tcp():
    assert not re.search(r"if \(ip->protocol != IPPROTO_TCP\)\s*return TC_ACT_OK;", _SOURCE)
    assert "IPPROTO_UDP" in _SOURCE
    assert "BPF_HASH(port_profiles, u32, struct os_profile" in _SOURCE


def test_the_window_rewrite_stays_tcp_only():
    window_block = _SOURCE[_SOURCE.index("Rewrite TCP Window") :]

    assert re.search(
        r"if \(l4 == IPPROTO_TCP && prof->tcp_window > 0 && is_syn_ack\)", window_block
    )


def test_the_tcp_only_view_is_kept_for_callers_that_ask_by_port():
    port_profiles = loader.load_config()["port_profiles"]

    assert port_profiles[502] == "plc"
    assert 47808 not in port_profiles
