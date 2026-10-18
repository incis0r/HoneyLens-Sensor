"""A fake Rocky host for ``honeylens.setup.apply`` tests: every location under tmp_path, every
command answered by a ``runner.Recording`` script that emulates its effect on those files."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import random
import sys
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from honeylens.honeypots.manifest import BY_NAME
from honeylens.setup import apply, render
from honeylens.setup.model import SensorConfig
from honeylens.setup.runner import WRITE_STDIN_SCRIPT, Call, Recording, Result

DIGEST = "sha256:" + "a" * 64
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
OCI_INDEX = "application/vnd.oci.image.index.v1+json"


def _blob(layout: Path, data: bytes) -> str:
    """Store ``data`` as ``blobs/sha256/<hex>`` and return ``sha256:<hex>``."""
    hexd = hashlib.sha256(data).hexdigest()
    d = layout / "blobs" / "sha256"
    d.mkdir(parents=True, exist_ok=True)
    (d / hexd).write_bytes(data)
    return f"sha256:{hexd}"


def build_layout(
    layout: Path, names: list[str], *, wrap_index: bool = False, diff_ids: int | None = None
) -> dict[str, dict]:
    """A miniature OCI layout with real sha256-named blobs: per name one config and two layers.

    Returns ``{name: {"manifest": digest, "config": digest, "layers": [digest, ...]}}``."""
    layout.mkdir(parents=True, exist_ok=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    out: dict[str, dict] = {}
    descs = []
    for name in names:
        layers = [_blob(layout, f"layer{i}-{name}".encode() * 50) for i in range(2)]
        ids = [f"sha256:{hashlib.sha256(f'{name}{i}'.encode()).hexdigest()}" for i in range(2)]
        if diff_ids is not None:
            ids = (ids * diff_ids)[:diff_ids]
        cfg = {"architecture": "amd64", "rootfs": {"type": "layers", "diff_ids": ids}}
        config = _blob(layout, json.dumps(cfg).encode())
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": OCI_MANIFEST,
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config,
                    "size": 1,
                },
                "layers": [
                    {"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d, "size": 1}
                    for d in layers
                ],
            }
        ).encode()
        mdigest = _blob(layout, manifest)
        top = mdigest
        if wrap_index:
            idx = json.dumps(
                {
                    "schemaVersion": 2,
                    "mediaType": OCI_INDEX,
                    "manifests": [
                        {"mediaType": OCI_MANIFEST, "digest": mdigest, "size": len(manifest)}
                    ],
                }
            ).encode()
            top = _blob(layout, idx)
        out[name] = {"manifest": top, "config": config, "layers": layers}
        descs.append(
            {
                "mediaType": OCI_INDEX if wrap_index else OCI_MANIFEST,
                "digest": top,
                "size": 1,
                "annotations": {"org.opencontainers.image.ref.name": f"hp-{name}"},
            }
        )
    (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": descs}))
    return out


SENSOR_UID = 990
SSHD_INO = 70000  # sshd's socket on port p has inode SSHD_INO + p
STRANGER_INO = 90000


TCP_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode"
).ljust(149)
UDP_HEADER = (
    "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode ref pointer drops"
).ljust(127)
TCP6_HEADER = (
    "  sl  local_address                         remote_address                        "
    "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
)
UDP6_HEADER = TCP6_HEADER + " ref pointer drops"
HEADERS = {"tcp": TCP_HEADER, "tcp6": TCP6_HEADER, "udp": UDP_HEADER, "udp6": UDP6_HEADER}


def proc_hex(address: str) -> str:
    """An address as /proc/net prints it: 32-bit words in host order."""
    raw = ipaddress.ip_address(address).packed
    return "".join(
        f"{int.from_bytes(raw[i : i + 4], sys.byteorder):08X}" for i in range(0, len(raw), 4)
    )


def net_row(
    port: int,
    ino: int,
    *,
    uid: int = 0,
    proto: str = "tcp",
    v6: bool = False,
    state: str = "",
    address: str = "",
    remote: str = "",
) -> tuple[str, str]:
    """``(table, row)``: one socket as the kernel prints it in /proc/net/{tcp,tcp6,udp,udp6},
    bound to ``address`` (default: the wildcard). TCP defaults to LISTEN (0A), UDP to 07."""
    if address:
        v6 = ipaddress.ip_address(address).version == 6
    zero = "0" * (32 if v6 else 8)
    local = proc_hex(address) if address else zero
    far = f"{proc_hex(remote)}:D431" if remote else f"{zero}:0000"
    head = f"{local}:{port:04X} {far} {state or ('0A' if proto == 'tcp' else '07')}"
    mid = f"00000000:00000000 00:00000000 00000000 {uid:5d} {0:8d} {ino}"
    if proto == "tcp":
        row = f"{0:4d}: {head} {mid} 1 0000000000000000 100 0 0 10 0"
    else:
        row = f"{0:5d}: {head} {mid} 2 0000000000000000 0"
    return (proto + ("6" if v6 else ""), row)


def net_text(rows: list[tuple[str, str]]) -> dict[str, str]:
    """The four tables' text, each with its header, from ``(table, row)`` pairs."""
    return {
        table: "".join(line + "\n" for line in [head, *(r for t, r in rows if t == table)])
        for table, head in HEADERS.items()
    }


PG_HBA_DEFAULT = """\
# TYPE  DATABASE        USER            ADDRESS                 METHOD

# "local" is for Unix domain socket connections only
local   all             all                                     peer
# IPv4 local connections:
host    all             all             127.0.0.1/32            ident
# IPv6 local connections:
host    all             all             ::1/128                 ident
"""

_REPO = Path(__file__).resolve().parents[1]
PACKAGED_UNITS = tuple(sorted(p.name for p in (_REPO / "containers" / "systemd").iterdir()))
ROOT_UNITS = frozenset({"honeylens-mitm@.service", "honeylens-ttl-deception.service"})

CONFIGS: dict[str, str] = {}  # name -> config digest of the layout make_paths last built

Override = Callable[[list[str], str | None, str | None], Result | None]


def make_paths(tmp_path: Path) -> render.Paths:
    root = tmp_path / "host"
    paths = render.Paths(
        etc=root / "etc/honeylens",
        state=root / "var/lib/honeylens",
        images=root / "usr/share/honeylens/images",
        digests=root / "usr/share/honeylens/image-digests.txt",
        quadlets=root / "etc/containers/systemd/users/990",
        user_units=root / "etc/systemd/user",
        system_units=root / "etc/systemd/system",
        sshd_dropin=root / "etc/ssh/sshd_config.d/01-honeylens-management.conf",
        subuid=root / "etc/subuid",
        subgid=root / "etc/subgid",
        linger=root / "var/lib/systemd/linger",
        pgdata=root / "var/lib/pgsql/data",
        sshd_revert_state=root / "run/honeylens/sshd-revert.json",
        root_uid=os.getuid(),
        service_uid=SENSOR_UID,
        service_home=root / "var/lib/honeylens",
        packaged_user_units=root / "usr/lib/systemd/user",
        packaged_system_units=root / "usr/lib/systemd/system",
    )
    # the units honeylens-sensor installs (the names of containers/systemd/)
    for d in (paths.packaged_user_units, paths.packaged_system_units):
        d.mkdir(parents=True)
    for unit in PACKAGED_UNITS:
        root_unit = unit in ROOT_UNITS
        d = paths.packaged_system_units if root_unit else paths.packaged_user_units
        (d / unit).write_text("[Unit]\n")
    for d in (paths.etc, paths.state, paths.images, paths.linger, paths.pgdata):
        d.mkdir(parents=True, exist_ok=True)
    # the group files created there get: the tests' stand-in for the service account's group
    paths = replace(paths, service_gid=paths.etc.stat().st_gid)
    paths.sshd_dropin.parent.mkdir(parents=True)
    paths.subuid.write_text("operator:100000:65536\n")
    paths.subgid.write_text("operator:100000:65536\n")
    built = build_layout(paths.images, list(BY_NAME))
    paths.digests.write_text("".join(f"{n} {b['manifest']}\n" for n, b in built.items()))
    CONFIGS.update({n: b["config"] for n, b in built.items()})
    return paths


def _arg(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


@dataclass
class Host:
    paths: render.Paths
    override: Override | None = None
    firewalld_running: bool = True
    # firewalld: (zone, kind, value) rules, permanent and runtime; kind "port" / "forward-port"
    fw_zone: str = "public"
    fw_zones: set[str] = field(default_factory=lambda: {"public", "dmz"})
    fw_rules: set[tuple[str, str, str]] = field(default_factory=set)
    fw_runtime: set[tuple[str, str, str]] = field(default_factory=set)
    # what firewalld admits per zone, besides the port rules above (runtime = permanent here)
    fw_services: dict[str, set[str]] = field(default_factory=lambda: {"public": {"ssh"}})
    fw_targets: dict[str, str] = field(default_factory=dict)  # zone -> target; else "default"
    # zones with an interface or a source bound: zone -> ["interfaces: eth0", "sources: ..."]
    fw_active: dict[str, list[str]] = field(
        default_factory=lambda: {"public": ["interfaces: eth0 eth1"]}
    )
    fw_rich: dict[str, list[str]] = field(default_factory=dict)  # zone or policy -> rich rules
    # interface -> zone in the PERMANENT configuration; None: as bound at runtime (fw_active)
    fw_iface_perm: dict[str, str] | None = None
    # interface -> its NetworkManager connection's zone ("" = default); absent: not managed
    nm_zones: dict[str, str] = field(default_factory=dict)
    fw_policies: dict[str, list[str]] = field(  # policy -> its forward ports
        default_factory=lambda: {"allow-host-ipv6": []}
    )
    # the permanent side where it differs from the runtime one (None: the same)
    fw_services_perm: dict[str, set[str]] | None = None
    fw_targets_perm: dict[str, str] | None = None
    fw_rich_perm: dict[str, list[str]] | None = None
    fw_ssh_ports: dict[str, str] = field(  # side -> the ports of the ssh service there
        default_factory=lambda: {"permanent": "22/tcp", "runtime": "22/tcp"}
    )
    fw_policy_egress: dict[str, str] = field(default_factory=lambda: {"allow-host-ipv6": "HOST"})
    fw_policy_targets: dict[str, str] = field(default_factory=dict)  # else CONTINUE
    fw_policy_targets_perm: dict[str, str] | None = None  # None: as at runtime
    # other services, as `--info-service=X` reports them: name -> ports (runtime); a name
    # in neither dict is unknown to firewalld (rc 101)
    fw_service_ports: dict[str, str] = field(default_factory=lambda: {"http": "80/tcp"})
    fw_service_ports_perm: dict[str, str] | None = None  # None: as at runtime
    # a service's other `--info-service` lines, both sides: name -> {"protocols": "tcp", ...}
    fw_service_more: dict[str, dict[str, str]] = field(default_factory=dict)
    fw_unit: str = "enabled"  # `systemctl is-enabled firewalld`; "absent": no such unit
    # sockets besides sshd's: `(table, row)` pairs, as net_row() makes them
    net_rows: list[tuple[str, str]] = field(default_factory=list)
    # called at each read of the tables; raise from it to make the read fail
    net_hook: Callable[[], None] | None = None
    net_reads: int = 0
    sshd_active: bool = True
    sshd_pid: int = 801
    # sshd's listeners on these ports belong to another process (an impostor got there first)
    stolen: frozenset[int] = frozenset()
    stranger_pid: int = 999
    now: float = 0.0
    banner_hook: Callable[[int], None] | None = None
    banner_ok: bool = True
    # one timeline of probes and revert-timer commands, to check their order
    events: list[str] = field(default_factory=list)
    # sshd drop-in content when the revert timer was armed
    armed_with: list[str | None] = field(default_factory=list)
    chowns: list[tuple[Path, str, str]] = field(default_factory=list)
    probes: list[int] = field(default_factory=list)
    probe_answers: list[bool] = field(default_factory=list)
    # sshd drop-in content at the time of each `sshd -t` and `systemctl reload sshd`
    sshd_seen: list[tuple[str, str | None]] = field(default_factory=list)
    # the operator's own sshd files: Port and ListenAddress values (they accumulate with ours)
    operator_ports: list[int] = field(default_factory=list)
    operator_listen: list[str] = field(default_factory=list)
    # the host's interfaces and what `ip -j addr show dev <name>` reports for each
    iface_addrs: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: {
            "eth0": ("192.0.2.20",),
            "eth1": ("198.51.100.4", "2001:db8::4"),
        }
    )
    # addresses `ip` reports as leased/auto-configured (finite lifetime); the rest are permanent
    dynamic: set[str] = field(default_factory=set)
    # where this session arrives, as apply would find it; and whether a human confirms
    arrival: tuple[str, int] | None = None
    arrival_hint: str | None = None
    attended: bool = True
    # addresses the probe was asked to check, per call
    probe_addresses: list[tuple[str, ...]] = field(default_factory=list)
    # `(address, port)` pairs sshd's own banner check was asked about
    banners_at: list[tuple[str, int]] = field(default_factory=list)
    # answers `sshd -T` like a broken sshd would: replaces the computed output when set
    sshd_T_out: str | None = None
    # what the last apply.run returned: its non-fatal findings
    findings: list[str] = field(default_factory=list)

    def _script(self, argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        p = self.paths
        drop = p.sshd_dropin
        if argv[:2] == ["sshd", "-t"] or (
            argv[0] == "systemctl"
            and argv[1] in ("reload", "reload-or-restart")
            and argv[-1] == "sshd"
        ):
            self.sshd_seen.append((argv[0], drop.read_text() if drop.exists() else None))
        if argv[0] == "systemd-run":
            self.events.append("arm")
            self.armed_with.append(drop.read_text() if drop.exists() else None)
        if argv[:2] == ["systemctl", "stop"] and argv[-1].startswith("honeylens-sshd-revert"):
            claimed = p.sshd_revert_state.with_suffix(".claimed")
            self.events.append("stop:claimed" if claimed.exists() else "stop")
        if self.override is not None:
            got = self.override(argv, as_user, stdin)
            if got is not None:
                return got
        if argv[0] == "systemctl" and ("enable" in argv or "disable" in argv):
            self.enablement(argv, as_user)
        elif argv[0] == "systemctl" and "is-enabled" in argv and argv[-1] != "firewalld":
            on = self.enabled_link(argv[-1], user="--user" in argv) is not None
            return Result(0 if on else 1, ("enabled" if on else "disabled") + "\n", "")
        elif argv[:4] == ["nmcli", "-g", "GENERAL.CONNECTION", "device"]:
            iface = argv[-1]
            return (
                Result(0, f"conn-{iface}\n", "") if iface in self.nm_zones else Result(10, "", "")
            )
        elif argv[:4] == ["nmcli", "-g", "connection.zone", "connection"]:
            iface = argv[-1].removeprefix("conn-")
            return Result(0, self.nm_zones.get(iface, "") + "\n", "")
        elif argv[0] == "openssl":
            Path(_arg(argv, "-keyout")).write_text("KEY")
            Path(_arg(argv, "-out")).write_text("CERT")
        elif argv[0] == "ssh-keygen":
            Path(_arg(argv, "-f")).write_text("SSHKEY")
            Path(_arg(argv, "-f") + ".pub").write_text("SSHPUB")
        elif argv[:2] == ["install", "-d"]:
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        elif argv[:3] == ["sh", "-c", WRITE_STDIN_SCRIPT]:
            Path(argv[-1]).unlink(missing_ok=True)
            Path(argv[-1]).write_text(stdin or "")
            Path(argv[-1]).chmod(0o666 & ~int(argv[4], 8))
        elif argv[0] == "cat":
            return Result(0, Path(argv[1]).read_text(), "")
        elif argv[:2] == ["mv", "-f"]:
            os.replace(argv[2], argv[3])
        elif argv[0] == "chmod":
            Path(argv[2]).chmod(int(argv[1], 8))
        elif argv[:2] == ["mv", "-n"]:
            if not Path(argv[3]).exists():
                os.rename(argv[2], argv[3])
        elif argv[:2] == ["rm", "-f"]:
            Path(argv[2]).unlink(missing_ok=True)
        elif argv[0] == "usermod":
            for flag, path in (("--add-subuids", p.subuid), ("--add-subgids", p.subgid)):
                if flag in argv:
                    lo, hi = (int(x) for x in _arg(argv, flag).split("-"))
                    with path.open("a") as fh:
                        fh.write(f"{argv[-1]}:{lo}:{hi - lo + 1}\n")
        elif argv[:2] == ["loginctl", "enable-linger"]:
            (p.linger / argv[2]).write_text("")
        elif argv[:2] == ["postgresql-setup", "--initdb"]:
            (p.pgdata / "PG_VERSION").write_text("13\n")
            (p.pgdata / "pg_hba.conf").write_text(PG_HBA_DEFAULT)
        elif argv[:2] == ["podman", "pull"]:
            return Result(
                0, CONFIGS[argv[2].rsplit(":hp-", 1)[1]].removeprefix("sha256:") + "\n", ""
            )
        elif argv == ["systemctl", "reload", "sshd"]:
            if not self.sshd_active:
                return Result(1, "", "sshd.service is not active, cannot reload.")
        elif argv == ["systemctl", "reload-or-restart", "sshd"]:
            self.sshd_active = True
        elif argv[:2] == ["sshd", "-T"]:
            return Result(0, self.sshd_T(argv), "")
        elif argv[:5] == ["ip", "-j", "addr", "show", "dev"]:
            name = argv[5]
            if name not in self.iface_addrs:
                return Result(1, "", f'Device "{name}" does not exist.\n')
            info = [
                {
                    "family": "inet6" if ":" in a else "inet",
                    "local": a,
                    "scope": "global",
                    **(
                        {"dynamic": True, "valid_life_time": 3600}
                        if a in self.dynamic
                        else {"valid_life_time": 4294967295}
                    ),
                }
                for a in self.iface_addrs[name]
            ]
            return Result(0, json.dumps([{"ifname": name, "addr_info": info}]), "")
        elif argv[0] == "ss":
            raise AssertionError("ss must never be run: its output carries process-chosen text")
        elif argv[:3] == ["systemctl", "show", "-p"] and argv[-1] == "sshd":
            return Result(0, f"{self.sshd_pid if self.sshd_active else 0}\n", "")
        elif argv == ["systemctl", "is-enabled", "firewalld"]:
            if self.fw_unit == "absent":
                return Result(
                    1,
                    "",
                    "Failed to get unit file state for firewalld.service: No such file or "
                    "directory\n",
                )
            return Result(0 if self.fw_unit.startswith("enabled") else 1, self.fw_unit + "\n", "")
        elif argv[:2] == ["firewall-cmd", "--state"]:
            if not self.firewalld_running:
                return Result(252, "not running\n", "")
            return Result(0, "running\n", "")
        elif argv[0] == "firewall-cmd":
            return self.firewall(argv)
        return None

    def _wants_dir(self, unit: str, *, user: bool) -> Path:
        """Where `systemctl [--user] enable` puts the unit's link, from its [Install]
        WantedBy= (timers.target for the timers, default.target for the user services,
        multi-user.target for the root ones, as in containers/systemd/)."""
        if not user:
            return self.paths.system_units / "multi-user.target.wants"
        home = self.paths.service_home
        assert home is not None
        target = "timers.target" if unit.endswith(".timer") else "default.target"
        return home / ".config" / "systemd" / "user" / f"{target}.wants"

    def enabled_link(self, unit: str, *, user: bool) -> Path | None:
        link = self._wants_dir(unit, user=user) / unit
        return link if link.is_symlink() else None

    def enablement(self, argv: list[str], as_user: str | None) -> None:
        """systemd's enable/disable: a symlink in the target's .wants directory to the
        packaged unit file, created or removed."""
        user = "--user" in argv
        unit = argv[-1]
        link = self._wants_dir(unit, user=user) / unit
        if "enable" in argv:
            where = self.paths.packaged_user_units if user else self.paths.packaged_system_units
            link.parent.mkdir(parents=True, exist_ok=True)
            if not link.is_symlink():
                link.symlink_to(where / unit)
        elif link.is_symlink():
            link.unlink()

    def firewall(self, argv: list[str]) -> Result | None:
        """firewalld 1.3.4 as measured on the Rocky 9 dev VM: permanent rules per zone, the
        runtime equal to them after a reload; query rc 0/1; add of a present rule and remove
        of an absent one both rc 0 with a Warning on stderr."""
        if argv == ["firewall-cmd", "--get-default-zone"]:
            return Result(0, f"{self.fw_zone}\n", "")
        # listings, as firewall-cmd 1.3 prints them: names and ports space separated on one
        # line; forward ports and rich rules one per line
        if argv[1:] in (["--get-zones"], ["--permanent", "--get-zones"]):
            return Result(0, " ".join(sorted(self.fw_zones)) + "\n", "")
        if argv[1:] in (["--get-policies"], ["--permanent", "--get-policies"]):
            return Result(0, " ".join(sorted(self.fw_policies)) + "\n", "")
        if argv == ["firewall-cmd", "--get-active-zones"]:
            out = "".join(
                z + "\n" + "".join(f"  {ln}\n" for ln in lines)
                for z, lines in sorted(self.fw_active.items())
            )
            return Result(0, out, "")
        if argv[-1].startswith("--get-zone-of-interface="):
            iface = argv[-1].split("=", 1)[1]
            runtime = {
                i: z
                for z, lines in self.fw_active.items()
                for ln in lines
                if ln.startswith("interfaces:")
                for i in ln.split()[1:]
            }
            side = (
                self.fw_iface_perm
                if "--permanent" in argv and self.fw_iface_perm is not None
                else runtime
            )
            zone = side.get(iface)
            # assumed shape (unmeasured): the zone name, or "no zone" with a non-zero exit
            return Result(0, f"{zone}\n", "") if zone else Result(2, "no zone\n", "")
        if argv == ["firewall-cmd", "--reload"]:
            self.fw_runtime = set(self.fw_rules)
            return None
        permanent = "--permanent" in argv
        side = "permanent" if permanent else "runtime"
        # the permanent side: None mirrors the runtime one; {} is "nothing there"
        services = self._side(self.fw_services_perm, self.fw_services, permanent)
        targets = self._side(self.fw_targets_perm, self.fw_targets, permanent)
        rich = self._side(self.fw_rich_perm, self.fw_rich, permanent)
        policy_targets = self._side(self.fw_policy_targets_perm, self.fw_policy_targets, permanent)
        if argv[-1].startswith("--info-service="):
            name = argv[-1].split("=", 1)[1]
            known = self._side(self.fw_service_ports_perm, self.fw_service_ports, permanent)
            if name == "ssh":
                ports = self.fw_ssh_ports[side]
            elif name in known:
                ports = known[name]
            else:
                return Result(101, "", f"Error: INVALID_SERVICE: {name}\n")
            more = {"protocols": "", "source-ports": "", **self.fw_service_more.get(name, {})}
            lines = "".join(f"  {k}: {v}\n" for k, v in more.items())
            return Result(0, f"{name}\n  ports: {ports}\n{lines}", "")
        sel = next((a for a in argv if a.startswith("--policy=")), None)
        if sel is not None:
            name = sel.split("=", 1)[1]
            if name not in self.fw_policies:
                return Result(2, "", f"Error: INVALID_POLICY: {name}\n")
            if argv[-1] == "--list-forward-ports":
                return Result(0, "".join(f"{v}\n" for v in self.fw_policies[name]), "")
            if argv[-1] == "--list-rich-rules":
                return Result(0, "".join(f"{r}\n" for r in rich.get(name, [])), "")
            if argv[-1] == "--list-egress-zones":
                return Result(0, self.fw_policy_egress.get(name, "") + "\n", "")
            if argv[-1] == "--list-all":
                target = policy_targets.get(name, "CONTINUE")
                return Result(0, f"{name}\n  target: {target}\n  priority: -1\n", "")
        if argv[-1] in ("--list-services", "--list-ports", "--list-rich-rules", "--list-all"):
            zone = next(a.split("=", 1)[1] for a in argv if a.startswith("--zone="))
            if zone not in self.fw_zones:
                return Result(112, "", f"Error: INVALID_ZONE: {zone}\n")
            if argv[-1] == "--list-services":
                return Result(0, " ".join(sorted(services.get(zone, set()))) + "\n", "")
            if argv[-1] == "--list-ports":
                rules = self.fw_rules if permanent else self.fw_runtime
                listed = sorted(v for z, k, v in rules if z == zone and k == "port")
                return Result(0, " ".join(listed) + "\n", "")
            if argv[-1] == "--list-rich-rules":
                return Result(0, "".join(f"{r}\n" for r in rich.get(zone, [])), "")
            target = targets.get(zone, "default")
            return Result(0, f"{zone}\n  target: {target}\n  services: \n", "")
        zone = next((a.split("=", 1)[1] for a in argv if a.startswith("--zone=")), self.fw_zone)
        if zone not in self.fw_zones:  # measured: rc 112, permanent and runtime alike
            return Result(112, "", f"Error: INVALID_ZONE: {zone}\n")
        op = argv[-1]
        if op == "--list-forward-ports":  # runtime; one rule per line, as firewalld prints them
            rules = self.fw_rules if permanent else self.fw_runtime
            fwds = sorted(v for z, k, v in rules if z == zone and k == "forward-port")
            return Result(0, "".join(f"{v}:toaddr=\n" for v in fwds), "")
        if not op.startswith("--") or "=" not in op:
            return None
        verb_kind, value = op[2:].split("=", 1)
        verb, _, kind = verb_kind.partition("-")
        rule = (zone, kind, value)
        rules = self.fw_rules if permanent else self.fw_runtime
        item = value.replace("/", ":") if kind == "port" else value
        if verb == "query":
            return Result(0, "yes\n", "") if rule in rules else Result(1, "no\n", "")
        if verb == "add":
            if rule in rules:
                return Result(0, "success\n", f"Warning: ALREADY_ENABLED: {item}\n")
            rules.add(rule)
            return Result(0, "success\n", "")
        if verb == "remove":
            if rule not in rules:
                return Result(0, "success\n", f"Warning: NOT_ENABLED: {item}\n")
            rules.discard(rule)
            return Result(0, "success\n", "")
        return None

    @staticmethod
    def _side(perm: Any, runtime: Any, permanent: bool) -> Any:
        return perm if permanent and perm is not None else runtime

    def _dropin(self, key: str) -> list[str]:
        drop = self.paths.sshd_dropin
        if not drop.exists():
            return []
        return [ln.split()[1] for ln in drop.read_text().splitlines() if ln.startswith(key + " ")]

    def config_ports(self) -> list[int]:
        """sshd's ports as its configuration gives them: ours, then the operator's (Port lines
        accumulate across files); none at all = the default 22."""
        ports = [int(p) for p in self._dropin("Port")] + self.operator_ports
        return ports or [22]

    def config_hosts(self, extra: list[str] | None = None) -> list[str]:
        """sshd's listen addresses (ListenAddress lines accumulate); [] = every address."""
        return [*self.operator_listen, *self._dropin("ListenAddress"), *(extra or [])]

    def sshd_ports(self) -> list[int]:
        """The ports the real sshd listens on, from its drop-in (none: 22)."""
        return self.config_ports() if self.sshd_active else []

    def sshd_T(self, argv: list[str]) -> str:
        """`sshd -T`, as measured on OpenSSH 9.9p1: port lines, then one listenaddress line per
        address and port; `-o ListenAddress=X` accumulates like a file."""
        if self.sshd_T_out is not None:
            return self.sshd_T_out
        extra = [a.split("=", 1)[1] for a in argv if a.startswith("ListenAddress=")]
        hosts = self.config_hosts(extra) or ["::", "0.0.0.0"]
        lines = [f"port {p}" for p in self.config_ports()]
        for p in self.config_ports():
            for h in hosts:
                lines.append(f"listenaddress [{h}]:{p}" if ":" in h else f"listenaddress {h}:{p}")
        return "addressfamily any\n" + "\n".join(lines) + "\nmaxauthtries 6\n"

    def _sshd_sockets(self) -> list[tuple[int, str, int]]:
        """(port, address, inode) of every listener sshd holds; "" = the IPv4 wildcard."""
        out = []
        hosts = self.config_hosts() or [""]
        for port in self.sshd_ports():
            for i, host in enumerate(hosts):
                out.append((port, host, SSHD_INO + port + (0 if not host else 100000 * (i + 1))))
        return out

    def net_tables(self) -> dict[str, str]:
        """Stands in for reading /proc/net/{tcp,tcp6,udp,udp6}."""
        self.net_reads += 1
        if self.net_hook is not None:
            self.net_hook()
        rows = []
        for port, host, ino in self._sshd_sockets():
            if port in self.stolen:  # another process, as the service account, got there first
                rows.append(net_row(port, STRANGER_INO + port, uid=SENSOR_UID, address=host))
            else:
                rows.append(net_row(port, ino, address=host))
        return net_text(rows + self.net_rows)

    def socket_inodes(self, pid: int) -> frozenset[int]:
        """Stands in for reading /proc/<pid>/fd."""
        if pid != self.sshd_pid:
            return frozenset()
        return frozenset(ino for p, _h, ino in self._sshd_sockets() if p not in self.stolen)

    def banner_at(self, address: str, port: int, timeout: float) -> bool:
        self.banners_at.append((address, port))
        self.events.append(f"banner:{address}:{port}")
        if self.banner_hook is not None:
            self.banner_hook(port)
        hosts = self.config_hosts()
        return self.banner_ok and port in self.sshd_ports() and (not hosts or address in hosts)

    def banner(self, port: int, timeout: float) -> bool:
        self.events.append(f"banner:{port}")
        if self.banner_hook is not None:
            self.banner_hook(port)
        return self.banner_ok and port in self.sshd_ports()  # an impostor answers it too

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def runner(self) -> Recording:
        return Recording(self._script)

    def chown(self, path: Path, user: str, group: str) -> None:
        self.chowns.append((Path(path), user, group))

    def probe(self, port: int, addresses: tuple[str, ...] = ()) -> bool:
        self.probes.append(port)
        self.probe_addresses.append(addresses)
        answer = self.probe_answers.pop(0) if self.probe_answers else True
        self.events.append(f"probe:{answer}")
        return answer

    def apply(self, cfg: SensorConfig, rec: Recording | None = None) -> Recording:
        rec = rec or self.runner()
        self.findings = []
        self.findings = apply.run(
            cfg,
            version="1.0.3",
            run=rec,
            probe_sshd=self.probe,
            rng=random.Random(7),
            paths=self.paths,
            chown=self.chown,
            sshd_banner=self.banner,
            clock=self.clock,
            sleep=self.sleep,
            socket_inodes=self.socket_inodes,
            net_tables=self.net_tables,
            interfaces=lambda: frozenset({*self.iface_addrs, "lo"}),
            arrival=lambda: self.arrival,
            arrival_hint=self.arrival_hint,
            attended=self.attended,
            sshd_banner_at=self.banner_at,
        )
        return rec


def kinds(calls: list[Call], management_port: int) -> list[str]:
    """Which apply step each recorded command belongs to, consecutive repeats folded."""
    out: list[str] = []
    in_sshd = False
    for c in calls:
        a = c.argv
        if a[:2] == ["systemctl", "show"]:
            k = "sshd" if in_sshd else "validate"
        elif c.as_user == "postgres":
            k = "postgresql"
        elif a[0] in ("install", "sh", "openssl", "ssh-keygen", "chmod", "mv", "rm"):
            k = "identity"
        elif a[0] == "usermod":
            k = "subuid"
        elif a[0] == "loginctl":
            k = "linger"
        elif a[0] in ("postgresql-setup", "psql") or a[-1] == "postgresql":
            k = "postgresql"
        elif a[0] == "env" and a[-1].endswith("/honeylens-migrate"):
            k = "migrate"
        elif a[0] == "podman":
            k = "images"
        elif (a[:3] == ["systemctl", "--user", "stop"] or "is-active" in a) and "start" not in out:
            k = "files"
        elif (
            a[0] in ("semanage", "sshd", "systemd-run")
            or (a[0] == "systemctl" and a[1] in ("reload", "reload-or-restart") and a[-1] == "sshd")
            or a[-1].startswith("honeylens-sshd-revert")
        ):
            k, in_sshd = "sshd", True
        elif a[0] == "firewall-cmd" and out in ([], ["validate"]):
            k = "validate"  # validate reads the zones of a move or a way back
        elif a[0] == "firewall-cmd":
            k = "sshd" if in_sshd or f"--add-port={management_port}/tcp" in a else "firewalld"
        elif a[0] == "systemctl":
            k = "start"
        else:
            k = "?" + a[0]
        if not out or out[-1] != k:
            out.append(k)
    return out


def tree(root: Path) -> dict[Path, tuple[bytes, int, int]]:
    """Content, mtime and mode of every regular file below ``root``."""
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            st = path.stat()
            out[path] = (path.read_bytes(), st.st_mtime_ns, st.st_mode)
    return out
