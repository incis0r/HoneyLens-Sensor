"""The two services that run as root say which capabilities they keep.

``honeylens-ttl-deception`` and ``honeylens-mitm@`` load eBPF programs and read raw packets,
so they run as root. Until now they ran with every capability root has and no sandbox, while
parsing bytes that arrive from the internet. A unit that needs five capabilities should hold
five.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from honeylens.setup import units

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = ROOT / "containers" / "systemd"
ROOT_UNITS = ["honeylens-ttl-deception.service", "honeylens-mitm@.service"]
# Never, for either unit.
FORBIDDEN = {
    "CAP_SYS_MODULE",
    "CAP_SYS_BOOT",
    "CAP_SYS_TIME",
    "CAP_MKNOD",
    "CAP_SYS_PTRACE",
    "CAP_DAC_OVERRIDE",
    "CAP_CHOWN",
    "CAP_FOWNER",
    # Remount, arbitrary BPF, namespaces: with it in the set the bound is nominal. The
    # starting set leaves it out so that a run on a sensor can show whether it is needed.
    "CAP_SYS_ADMIN",
}
# What each unit is known to need, with the reason in the unit file.
REQUIRED = {
    "honeylens-ttl-deception.service": {"CAP_BPF", "CAP_NET_ADMIN", "CAP_DAC_READ_SEARCH"},
    # tcpdump on RHEL drops from root to the ``tcpdump`` user, which is a setuid/setgid call;
    # without the two capabilities every monitor exits and the unit stays active.
    "honeylens-mitm@.service": {
        "CAP_BPF",
        "CAP_NET_RAW",
        "CAP_DAC_READ_SEARCH",
        "CAP_SETUID",
        "CAP_SETGID",
    },
}


def service_section(path: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    section = ""
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line
        elif section == "[Service]" and "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            out.setdefault(key.strip(), []).append(value.strip())
    return out


def test_these_are_the_root_units() -> None:
    found = sorted(
        p.name for p in SOURCE_DIR.glob("*.service") if "User=root" in p.read_text().splitlines()
    )
    assert found == sorted(ROOT_UNITS)


@pytest.mark.parametrize("name", ROOT_UNITS)
def test_a_root_unit_states_the_capabilities_it_keeps(name: str) -> None:
    svc = service_section(SOURCE_DIR / name)
    caps = set(" ".join(svc["CapabilityBoundingSet"]).split())
    assert caps and not caps & FORBIDDEN
    assert all(c.startswith("CAP_") for c in caps)
    assert svc["NoNewPrivileges"] == ["yes"]
    assert svc["ProtectSystem"] == ["strict"]
    assert svc["ProtectHome"] == ["read-only"]
    assert svc["PrivateTmp"] == ["yes"]


@pytest.mark.parametrize("name", ROOT_UNITS)
def test_it_keeps_what_it_is_known_to_need(name: str) -> None:
    caps = set(" ".join(service_section(SOURCE_DIR / name)["CapabilityBoundingSet"]).split())
    assert REQUIRED[name] <= caps


@pytest.mark.parametrize("name", ROOT_UNITS)
def test_only_two_directories_are_writable_and_their_absence_is_not_fatal(name: str) -> None:
    """The state directory and the log directory, nothing else. Without the ``-`` a host that
    has no such directory fails the unit with 226/NAMESPACE."""
    assert service_section(SOURCE_DIR / name)["ReadWritePaths"] == [
        "-/home/sensor/honeylens-state",
        "-/var/log",
    ]


@pytest.mark.parametrize("name", ROOT_UNITS)
def test_the_kernel_headers_stay_readable(name: str) -> None:
    """ProtectKernelModules makes /usr/lib/modules inaccessible, and that is where BCC finds
    the headers it compiles against. With it set, no eBPF program loads."""
    assert "ProtectKernelModules" not in service_section(SOURCE_DIR / name)


@pytest.mark.parametrize("name", ROOT_UNITS)
def test_the_packaged_form_keeps_the_sandbox(name: str) -> None:
    packaged = units.packaged((SOURCE_DIR / name).read_text())
    assert "CapabilityBoundingSet=" in packaged and "ProtectSystem=strict" in packaged
    assert "ReadWritePaths=/home/" not in packaged  # the mapping rewrote the state path
    assert "ReadWritePaths=" in packaged


@pytest.mark.parametrize("name", ROOT_UNITS)
def test_a_root_unit_can_still_write_the_file_it_exists_to_write(name: str) -> None:
    """``ProtectSystem=strict`` makes ``/var/log`` read-only, and both services keep their
    output there: the MITM detector's findings (``MITM_LOG_FILE``, 135 MB on the one sensor
    that runs it) and the TTL loader's log. Both swallow the write error, so a unit without
    this line runs, looks healthy and records nothing (found on 2026-11-29, before any
    sensor ran the sandbox)."""
    import re

    from honeylens import config

    loader = (ROOT / "src" / "honeylens" / "ebpf" / "ebpf_ttl_loader.py").read_text()
    ttl_log = re.search(r'^LOG_FILE = "([^"]+)"', loader, re.MULTILINE).group(1)
    written = {
        "honeylens-ttl-deception.service": ttl_log,
        "honeylens-mitm@.service": config.MITM_LOG_FILE,
    }[name]
    svc = service_section(SOURCE_DIR / name)
    writable = {p.lstrip("-") for value in svc.get("ReadWritePaths", []) for p in value.split()}
    assert any(Path(written).is_relative_to(p) for p in writable), (written, writable)


@pytest.mark.parametrize("name", ROOT_UNITS)
def test_the_kernel_headers_module_is_loaded_before_the_sandbox_applies(name: str) -> None:
    """On a sensor without the kernel development package BCC gets its headers from the
    ``kheaders`` module and runs ``modprobe`` for it. Inside the bound that fails with
    "Operation not permitted" and no program compiles (measured on 2026-11-29). Loading a
    module needs CAP_SYS_MODULE, which this unit must never hold, so the one ``modprobe`` runs
    before the service, outside the sandbox (``+``), and may fail where the module does not
    exist (``-``)."""
    pre = service_section(SOURCE_DIR / name).get("ExecStartPre", [])
    assert "+-/usr/sbin/modprobe kheaders" in pre
