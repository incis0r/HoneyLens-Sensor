"""The host's network interfaces and the addresses the management services listen on.

Interfaces are the entries of ``/sys/class/net`` (kernel names; an ``altname`` such as
``enp0s9`` is not one). Addresses come from ``ip -j addr show dev <name>`` through the runner:
iproute2's JSON, parsed by the standard library, never its text layout. Used: IPv4, and IPv6
of scope global (ULA included). Skipped: link-local (``fe80::/10``, scope link), loopback,
and IPv6 addresses that are never bound -- ``temporary`` (privacy addresses rotate),
``tentative`` (duplicate address detection not finished: binding fails) and ``dadfailed``. Measured on the Rocky 9 dev VM, iproute2-6.17.0: flags are
JSON booleans next to ``family``/``local``/``scope`` in each ``addr_info`` entry.

Every address that WOULD be used must be PERMANENT, or the interface is refused
(:class:`DynamicAddress`), never silently narrowed: sshd and the API bind it by number, so a
DHCP lease or a SLAAC/privacy address that changes leaves sshd unable to bind at its next
restart or boot, with no way back in over SSH. Measured (dummy interface on the dev VM): an
address with a finite lifetime prints ``"dynamic": true`` and its ``valid_life_time`` in
seconds; a permanent one has no ``dynamic`` and ``valid_life_time`` 4294967295 (iproute2's
"forever"), as the static uplink address (NetworkManager ``manual``) did. That a DHCP lease
or SLAAC address prints the dynamic form is assumed from this (no DHCP address on the VM).
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping
from pathlib import Path

from honeylens.setup.model import interface_problems
from honeylens.setup.runner import Runner

SYS_CLASS_NET = Path("/sys/class/net")
# Never bound: privacy addresses rotate by design (and SLAAC keeps a stable one beside them),
# and tentative / dadfailed ones cannot be bound yet or at all.
_NEVER_USED = ("temporary", "tentative", "dadfailed")
FOREVER = 4294967295  # iproute2's valid_life_time for an address that never expires


class NoAddress(ValueError):
    """An interface has no address the management services can listen on."""


class DynamicAddress(NoAddress):
    """An address of the interface that would be used is leased or auto-configured."""


def host_interfaces(root: Path = SYS_CLASS_NET) -> frozenset[str]:
    """Names of the host's network interfaces."""
    return frozenset(p.name for p in root.iterdir())


def _usable(entry: object) -> str | None:
    if not isinstance(entry, dict):
        raise TypeError("addr_info entry is not an object")
    family, local = entry.get("family"), entry.get("local")
    if family not in ("inet", "inet6") or not isinstance(local, str):
        return None
    ip = ipaddress.ip_address(local)
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return None
    if family == "inet6" and (
        entry.get("scope") != "global" or any(entry.get(f) is True for f in _NEVER_USED)
    ):
        return None
    return str(ip)


def _permanent(entry: dict[str, object]) -> bool:
    return entry.get("dynamic") is not True and entry.get("valid_life_time") == FOREVER


def addresses(run: Runner, names: tuple[str, ...]) -> dict[str, tuple[str, ...]]:
    """``{interface: (address, ...)}`` in the order given. Raises :class:`NoAddress` naming
    the interface when it has no usable address, is gone, or ``ip`` answers something else."""
    bad = [p for p in interface_problems(names, frozenset(names)) if "not a valid" in p]
    if bad:
        raise ValueError("; ".join(bad))  # never reaches argv: checked before anything runs
    out: dict[str, tuple[str, ...]] = {}
    for name in names:
        got = run.run(["ip", "-j", "addr", "show", "dev", name], check=False)
        if got.rc != 0:
            raise NoAddress(f"interface {name!r}: {got.err.strip() or 'does not exist'}")
        try:
            data = json.loads(got.out)
            if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
                raise TypeError("not a list of one interface")
            info = data[0].get("addr_info")
            if not isinstance(info, list):
                raise TypeError("no addr_info list")
            found: list[str] = []
            leased: list[str] = []
            for entry in info:
                address = _usable(entry)
                if address is not None:
                    (found if _permanent(entry) else leased).append(address)
        except (ValueError, TypeError) as exc:
            raise NoAddress(
                f"interface {name!r}: unexpected output of `ip -j addr show dev {name}`: {exc}"
            ) from None
        if leased:
            v6 = (
                f" IPv6 autoconfiguration on {name!r} must be made static or disabled to "
                "restrict to it."
                if any(":" in a for a in leased)
                else ""
            )
            raise DynamicAddress(
                f"interface {name!r}: {', '.join(leased)} is leased or auto-configured (DHCP "
                "or SLAAC) and may change; sshd and the API could then not bind it at their "
                "next start and you would need console access. Configure the address "
                f'statically, or leave the management interfaces at "all".{v6}'
            )
        if not found:
            raise NoAddress(
                f"interface {name!r} has no usable address (IPv4 or global IPv6; link-local, "
                "loopback and tentative addresses are not used)"
            )
        out[name] = tuple(dict.fromkeys(found))
    return out


def flat(by_interface: Mapping[str, tuple[str, ...]]) -> tuple[str, ...]:
    """Every address once, in interface order."""
    return tuple(dict.fromkeys(a for addrs in by_interface.values() for a in addrs))
