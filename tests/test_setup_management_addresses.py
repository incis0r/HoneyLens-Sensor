"""Which addresses the management services listen on: the host's interfaces from
/sys/class/net, their addresses from ``ip -j addr show dev <name>`` (through the runner), and
the local address of each socket in /proc/net."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from honeylens.setup import apply, netif
from honeylens.setup.runner import Recording, Result

# `ip -j addr show dev eth0` on the Rocky 9 dev VM (iproute2-6.17.0), 2026-11-22; the address,
# broadcast and MAC are replaced by documentation values, the shape is as measured.
VM_ETH0 = (
    '[{"ifindex":2,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],'
    '"mtu":1500,"qdisc":"fq_codel","operstate":"UP","group":"default","txqlen":1000,'
    '"link_type":"ether","address":"52:54:00:00:00:01","broadcast":"ff:ff:ff:ff:ff:ff",'
    '"altnames":["enp0s9"],"addr_info":[{"family":"inet","local":"192.0.2.20","prefixlen":24,'
    '"broadcast":"192.0.2.255","scope":"global","noprefixroute":true,"label":"eth0",'
    '"valid_life_time":4294967295,"preferred_life_time":4294967295},{"family":"inet6",'
    '"local":"fe80::5054:ff:fe00:1","prefixlen":64,"scope":"link","protocol":"kernel_ll",'
    '"valid_life_time":4294967295,"preferred_life_time":4294967295}]}]\n'
)
VM_LO = (
    '[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"addr_info":[{"family":'
    '"inet","local":"127.0.0.1","prefixlen":8,"scope":"host","label":"lo"},{"family":"inet6",'
    '"local":"::1","prefixlen":128,"scope":"host"}]}]\n'
)


def _ip(answers: dict[str, str | None]) -> Recording:
    def script(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        assert argv[:5] == ["ip", "-j", "addr", "show", "dev"] and len(argv) == 6
        out = answers.get(argv[5])
        if out is None:
            return Result(1, "", f'Device "{argv[5]}" does not exist.\n')
        return Result(0, out, "")

    return Recording(script)


PERMANENT = {"valid_life_time": 4294967295, "preferred_life_time": 4294967295}


def _info(*entries: dict) -> str:
    """Entries are permanent (no `dynamic`, infinite lifetime) unless they say otherwise."""
    return json.dumps([{"ifname": "x", "addr_info": [{**PERMANENT, **e} for e in entries]}])


def test_the_host_interfaces_are_the_entries_of_sys_class_net(tmp_path: Path) -> None:
    for name in ("eth0", "lo", "em0.vlan12"):
        (tmp_path / name).mkdir()
    assert netif.host_interfaces(tmp_path) == frozenset({"eth0", "lo", "em0.vlan12"})


def test_ipv4_is_used_and_link_local_ipv6_skipped_measured_on_the_vm() -> None:
    assert netif.addresses(_ip({"eth0": VM_ETH0}), ("eth0",)) == {"eth0": ("192.0.2.20",)}


def test_global_ipv6_is_used_link_local_temporary_and_unfinished_are_not() -> None:
    out = _info(
        {"family": "inet6", "local": "2001:db8::20", "scope": "global"},
        {"family": "inet6", "local": "fd00::20", "scope": "global"},
        {"family": "inet6", "local": "fe80::1", "scope": "link"},
        {"family": "inet6", "local": "2001:db8::98", "scope": "global", "tentative": True},
        {"family": "inet6", "local": "2001:db8::97", "scope": "global", "dadfailed": True},
        {"family": "inet", "local": "192.0.2.20", "scope": "global", "secondary": True},
    )
    got = netif.addresses(_ip({"eth2.200": out}), ("eth2.200",))
    assert got == {"eth2.200": ("2001:db8::20", "fd00::20", "192.0.2.20")}


def test_several_interfaces_keep_their_order() -> None:
    a = _info({"family": "inet", "local": "192.0.2.1", "scope": "global"})
    b = _info({"family": "inet", "local": "198.51.100.1", "scope": "global"})
    got = netif.addresses(_ip({"b0": b, "a0": a}), ("b0", "a0"))
    assert list(got) == ["b0", "a0"]
    assert netif.flat(got) == ("198.51.100.1", "192.0.2.1")


def test_an_interface_with_no_usable_address_is_an_error_naming_it() -> None:
    only_ll = _info({"family": "inet6", "local": "fe80::1", "scope": "link"})
    with pytest.raises(netif.NoAddress, match="'eth1'"):
        netif.addresses(_ip({"eth1": only_ll}), ("eth1",))


def test_loopback_addresses_are_never_management_addresses() -> None:
    with pytest.raises(netif.NoAddress, match="'lo'"):
        netif.addresses(_ip({"lo": VM_LO}), ("lo",))


def test_an_interface_that_vanished_is_an_error_naming_it() -> None:
    with pytest.raises(netif.NoAddress, match=r"'eth7'.*does not exist"):
        netif.addresses(_ip({}), ("eth7",))


@pytest.mark.parametrize("out", ["", "not json", "{}", '[{"addr_info": 5}]', "[1]"])
def test_output_that_is_not_ip_json_is_refused(out: str) -> None:
    with pytest.raises(netif.NoAddress, match="unexpected"):
        netif.addresses(_ip({"eth0": out}), ("eth0",))


def test_a_name_that_is_not_an_interface_name_never_reaches_ip() -> None:
    rec = _ip({})
    with pytest.raises(ValueError, match="interface name"):
        netif.addresses(rec, ("-h",))
    assert rec.calls == []


# ------------------------------------------------------------------ /proc/net addresses

# Rows of /proc/net/tcp and /proc/net/tcp6 as the kernel prints them on x86-64 (little
# endian): 192.0.2.20 is 140200C0, 0.0.0.0 is 00000000, ::1 is 4 words with the last 01000000.
TCP_HEAD = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode"
)
TCP6_HEAD = (
    "  sl  local_address                         remote_address                        "
    "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
)
MID = "00000000:00000000 00:00000000 00000000"
TAIL = "1 0000000000000000 100 0 0 10 0"


def _row(local: str, remote: str, state: str, uid: int, ino: int) -> str:
    return f"   0: {local} {remote} {state} {MID} {uid:5d} {0:8d} {ino} {TAIL}"


def test_listeners_carry_their_local_address() -> None:
    tables = {
        "tcp": "\n".join([
            TCP_HEAD,
            _row("140200C0:EBEB", "00000000:0000", "0A", 990, 11),
            _row("00000000:0016", "00000000:0000", "0A", 0, 12),
        ]) + "\n",
        "tcp6": "\n".join([
            TCP6_HEAD,
            _row("00000000000000000000000001000000:0016", "0" * 32 + ":0000", "0A", 0, 13),
            _row("B80D0120000000000000000020000000:0016", "0" * 32 + ":0000", "0A", 0, 14),
        ]) + "\n",
    }  # fmt: skip
    got = {(ls.address, ls.port, ls.ino) for ls in apply.parse_listening(tables)}
    assert got == {
        ("192.0.2.20", 60395, 11),
        ("0.0.0.0", 22, 12),
        ("::1", 22, 13),
        ("2001:db8::20", 22, 14),
    }


def test_established_tcp_sockets_are_read_with_their_local_address() -> None:
    tables = {
        "tcp": "\n".join([
            TCP_HEAD,
            _row("140200C0:F27E", "C86433C6:B320", "01", 0, 21),
            _row("00000000:F27E", "00000000:0000", "0A", 0, 22),
        ]) + "\n",
        "tcp6": "\n".join([
            TCP6_HEAD,
            _row("0000000000000000FFFF0000140200C0:0016", "0" * 32 + ":1234", "01", 0, 23),
        ]) + "\n",
    }  # fmt: skip
    got = {(s.address, s.port, s.ino) for s in apply.parse_established(tables)}
    # an IPv4-mapped IPv6 address is the IPv4 address it maps
    assert got == {("192.0.2.20", 62078, 21), ("192.0.2.20", 22, 23)}


def test_wildcards_are_recognised() -> None:
    assert apply.is_wildcard("0.0.0.0") and apply.is_wildcard("::")
    assert not apply.is_wildcard("192.0.2.20")


# ------------------------------------------------------------------ dynamic addresses

# Measured on the Rocky 9 dev VM, 2026-11-22, on a throw-away dummy interface (deleted at once):
# `ip addr add ... valid_lft 600 preferred_lft 300` versus a plain `ip addr add`. A static
# address on the uplink (NetworkManager ipv4.method manual) printed the permanent form too.
MEASURED_DYNAMIC = (
    '[{"ifindex":5,"ifname":"hlmeas0","flags":["BROADCAST","NOARP","UP","LOWER_UP"],'
    '"addr_info":[{"family":"inet","local":"192.0.2.99","prefixlen":24,"scope":"global",'
    '"dynamic":true,"label":"hlmeas0","valid_life_time":600,"preferred_life_time":300},'
    '{"family":"inet","local":"198.51.100.99","prefixlen":24,"scope":"global","label":"hlmeas0",'
    '"valid_life_time":4294967295,"preferred_life_time":4294967295},{"family":"inet6",'
    '"local":"2001:db8::99","prefixlen":64,"scope":"global","nodad":true,"dynamic":true,'
    '"valid_life_time":600,"preferred_life_time":300}]}]\n'
)


def test_a_leased_or_auto_configured_address_refuses_the_interface() -> None:
    with pytest.raises(netif.DynamicAddress) as err:
        netif.addresses(_ip({"hlmeas0": MEASURED_DYNAMIC}), ("hlmeas0",))
    text = str(err.value)
    assert "'hlmeas0'" in text and "192.0.2.99" in text and "2001:db8::99" in text
    assert "leased or auto-configured" in text
    assert "statically" in text and '"all"' in text
    assert "198.51.100.99" not in text  # the permanent one is not the problem


@pytest.mark.parametrize(
    "entry",
    [
        {"dynamic": True},  # flag alone
        {"valid_life_time": 86400},  # finite lifetime alone
        {"valid_life_time": None},  # no lifetime: permanence not shown
        {"mngtmpaddr": True, "dynamic": True, "valid_life_time": 86400},  # SLAAC global
    ],
)
def test_anything_but_a_permanent_address_is_refused_not_skipped(entry: dict) -> None:
    raw = {"family": "inet6", "local": "2001:db8::20", "scope": "global", **entry}
    if "valid_life_time" in raw and raw["valid_life_time"] is None:
        raw.pop("valid_life_time")
        out = json.dumps([{"ifname": "x", "addr_info": [raw]}])
    else:
        out = _info(raw)
    with pytest.raises(netif.DynamicAddress, match="2001:db8::20"):
        netif.addresses(_ip({"eth0": out}), ("eth0",))


def test_link_local_lifetimes_do_not_matter_because_they_are_never_used() -> None:
    out = _info(
        {"family": "inet", "local": "192.0.2.20", "scope": "global"},
        {"family": "inet6", "local": "fe80::1", "scope": "link", "dynamic": True,
         "valid_life_time": 600},
    )  # fmt: skip
    assert netif.addresses(_ip({"eth0": out}), ("eth0",)) == {"eth0": ("192.0.2.20",)}


def test_temporary_privacy_addresses_are_skipped_they_are_never_bound() -> None:
    out = _info(
        {"family": "inet6", "local": "2001:db8::20", "scope": "global"},
        {"family": "inet6", "local": "2001:db8::99", "scope": "global", "temporary": True,
         "dynamic": True, "valid_life_time": 600},
    )  # fmt: skip
    assert netif.addresses(_ip({"eth0": out}), ("eth0",)) == {"eth0": ("2001:db8::20",)}


def test_a_slaac_address_refuses_and_says_autoconfiguration_must_go() -> None:
    out = _info(
        {"family": "inet", "local": "192.0.2.20", "scope": "global"},
        {"family": "inet6", "local": "2001:db8::5054:ff:fe00:1", "scope": "global",
         "mngtmpaddr": True, "dynamic": True, "valid_life_time": 86400},
    )  # fmt: skip
    with pytest.raises(netif.DynamicAddress) as err:
        netif.addresses(_ip({"eth0": out}), ("eth0",))
    text = " ".join(str(err.value).split())
    assert "2001:db8::5054:ff:fe00:1" in text
    assert "IPv6 autoconfiguration on 'eth0' must be made static or disabled" in text
