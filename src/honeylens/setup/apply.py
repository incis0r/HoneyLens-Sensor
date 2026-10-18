"""Apply a rendered plan to the host, as root, in one fixed order.

Order: identity and secrets -> sub-uid ranges -> linger -> PostgreSQL (init, pg_hba, role and
database) -> ``honeylens-migrate`` -> images -> files (sensor.env, drop-ins) -> firewalld ->
sshd move -> quadlets, daemon-reload, enable, start.

Identity runs first, not fifth as first drafted: the database role needs the password it
generates, and the plan (quadlets carry the WAF salt and vendor) is rendered from it.

Every step is idempotent. The first failure raises :class:`StepFailed` naming the step, and
nothing after it runs: in particular nothing is enabled or started. All commands go through
the injected :class:`Runner`; secrets travel on stdin, never on argv.
"""

from __future__ import annotations

import base64
import grp
import hashlib
import hmac
import ipaddress
import os
import pwd
import re
import shutil
import socket
import stat
import sys
import time
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from secrets import token_bytes
from typing import Any

from honeylens.honeypots.manifest import BY_NAME
from honeylens.setup import (
    build,
    fwcheck,
    fwledger,
    identity,
    images,
    netif,
    render,
    sshd_revert,
)
from honeylens.setup.model import SensorConfig, validate
from honeylens.setup.render import (
    API_PORT,
    DB_NAME,
    DB_USER,
    GENERATED,
    PG_HBA_SOURCES,
    SERVICE_USER,
    SSH_PORT,
    VENV_BIN,
    Paths,
    Plan,
    Step,
)
from honeylens.setup.runner import CommandFailed, Result, Runner, write_stdin_as

__all__ = ["ORDER", "Paths", "SshdMoveFailed", "StepFailed", "run"]

ORDER = (
    "identity",
    "subuid",
    "linger",
    "postgresql",
    "migrate",
    "images",
    "files",
    "firewalld",
    "sshd",
    "start",
)
SUBID_WIDTH = 65536
SUBID_FLOOR = 100000
HBA_BEGIN = "# BEGIN honeylens-setup (managed block: sensor database over TCP, password)"
HBA_END = "# END honeylens-setup"
_PASSWORD = re.compile(r"[A-Za-z0-9]{16,128}")


class StepFailed(Exception):
    """Apply stopped at ``step``; nothing later ran."""

    def __init__(self, step: str, cause: object) -> None:
        super().__init__(f"apply stopped at step {step!r}: {cause}")
        self.step = step
        self.cause = cause


class SshdMoveFailed(StepFailed):
    """sshd could not be moved; its previous configuration is back and port 22 stays with it."""

    def __init__(self, cause: object) -> None:
        super().__init__("sshd", cause)


@dataclass
class Ledger:
    """The firewalld rule ledger as apply holds it: written whenever a rule is recorded or
    dropped, never otherwise (an unchanged run leaves the file byte for byte as it was)."""

    path: Path
    rules: set[fwledger.Rule]

    def save(self, chown: Callable[..., Any]) -> None:
        write_file(self.path, fwledger.dump(self.rules), mode=0o600, group="root", chown=chown)


@dataclass(frozen=True)
class _Ctx:
    cfg: SensorConfig
    version: str
    run: Runner
    probe_sshd: SshdProbe
    paths: Paths
    chown: Callable[..., Any]
    plan: Plan
    secrets: Mapping[str, str]
    sshd_banner: Callable[[int, float], bool] = lambda port, timeout: False
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    socket_inodes: Callable[[int], frozenset[int]] = lambda pid: frozenset()
    net_tables: Callable[[], Mapping[str, str]] = dict
    sshd: SshdChange | None = None  # decided before anything is applied
    ledger: Ledger | None = None  # firewalld rules this configurator added, read in validate
    arrival_port: int | None = None  # the sshd port this session came in on, if known
    sshd_banner_at: Callable[[str, int, float], bool] = lambda address, port, timeout: False
    kept_ports: tuple[int, ...] = ()  # the way back: sshd's ports without ours (way_back)
    own_22: bool = False  # the way back: this host's own sshd files already keep sshd on 22
    # the move: zones the management port is opened in (validate); None = firewalld stopped
    move_zones: tuple[str, ...] | None = None
    findings: list[str] = field(default_factory=list)  # non-fatal; run() returns them


@contextmanager
def _step(kind: str) -> Iterator[None]:
    try:
        yield
    except StepFailed:
        raise
    except Exception as exc:
        raise StepFailed(kind, exc) from exc


# ------------------------------------------------------------------ file helpers


def read_env(path: Path) -> dict[str, str]:
    """``KEY=value`` lines of an env file (the format identity writes)."""
    out: dict[str, str] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value
    return out


def _refuse_symlink(path: Path) -> None:
    if path.is_symlink():
        raise RuntimeError(f"{path} is a symlink; refusing to write through it")


def write_file(path: Path, text: str, *, mode: int, group: str, chown: Callable[..., Any]) -> bool:
    """Write ``text`` atomically as root:``group`` ``mode``. Unchanged content is not rewritten
    (its mode and owner are still enforced). Returns whether the content was written."""
    _refuse_symlink(path)
    if path.exists() and path.read_text(encoding="utf-8") == text:
        if path.stat().st_mode & 0o7777 != mode:
            path.chmod(mode)
        chown(path, "root", group)
        return False
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.honeylens-new")
    _refuse_symlink(tmp)
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    tmp.chmod(mode)
    chown(tmp, "root", group)
    tmp.replace(path)
    return True


# ------------------------------------------------------------------ the sshd probe

SshdProbe = Callable[..., bool]
"""``probe(port) -> bool`` -- the contract ``run`` relies on before it takes port 22 away.
For a restriction to management interfaces it is called ``probe(port, addresses)``: the
banner must come from EACH address, and the operator's second session goes to one of them.

True ONLY if an ``SSH-2.0-`` banner was read from ``port`` on the host's non-loopback
management address (a loopback connect passes while an upstream firewall blocks the port)
AND, when a human is at the terminal, the operator confirmed that a second session on the new
port works. Anything else -- timeout, refused, another service's banner, no confirmation --
is False. :func:`banner_probe` does the first half."""


def banner_probe(address: str, port: int, timeout: float) -> bool:
    """Connect to ``address:port`` and read the server's identification line; True only for
    ``SSH-2.0-...``. No key exchange, no authentication."""
    try:
        with socket.create_connection((address, port), timeout=timeout) as conn:
            conn.settimeout(timeout)
            data = b""
            while b"\n" not in data and len(data) < 256:
                chunk = conn.recv(256)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return False
    return data.startswith(b"SSH-2.0-")


def management_address() -> str:
    """The address this host uses for outbound traffic: the non-loopback address an operator's
    second session reaches. A connected UDP socket sends nothing.

    TO BE CONFIRMED on a clean VM: on a multi-homed sensor this may not be the management
    interface; the configurator should then ask for it."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))  # TEST-NET-1, never routed anywhere
        return str(s.getsockname()[0])


def _default_banner(port: int, timeout: float) -> bool:
    return banner_probe(management_address(), port, timeout)


# ------------------------------------------------------------------ the host's sockets
#
# Nothing here reads text an unprivileged process controls. `ss -p` prints process names and
# `ss -e` prints cgroup paths, both chosen by whoever owns the process; each forged a listener
# once. Listeners come from the kernel's own tables, /proc/net/{tcp,tcp6,udp,udp6}: hex
# addresses and ports, a state, the socket's uid and inode, nothing else. "This is sshd" means
# the socket is root's AND its inode is one of the fds of sshd's MainPID, read by root from
# /proc. The inode alone is not enough: socket inode numbers come from a 32-bit counter an
# unprivileged account can walk until one of its own sockets collides.

PROC_NET = ("tcp", "tcp6", "udp", "udp6")
PROC_NET_DIR = "/proc/net"
TCP_LISTEN = "0A"
# Columns, space separated, as net/ipv4/tcp_ipv4.c, net/ipv6/tcp_ipv6.c and net/ipv4/udp.c
# print them: 0 `sl:` 1 local `ADDR:PORT` 2 remote 3 state 4 `tx:rx` 5 `tr:when` 6 retrnsmt
# 7 uid 8 timeout 9 inode, then per-socket extras. A full TCP socket row has 17 columns, a
# TIME_WAIT or request row 12; a UDP row has 13.
_NET_COLUMNS = {"tcp": (12, 17), "udp": (13,)}
_NET_ADDRESS = {"tcp": 8, "udp": 8, "tcp6": 32, "udp6": 32}
_HEX = frozenset("0123456789ABCDEF")
_DIGITS = frozenset("0123456789")
_SOCKET_LINK = re.compile(r"socket:\[(\d+)\]")

NetTables = Callable[[], Mapping[str, str]]


class UnexpectedProcNet(ValueError):
    """A row of a ``/proc/net`` table that is not in the kernel's format: refuse, never skip."""

    def __init__(self, table: str, line: int, why: str) -> None:
        super().__init__(
            f"{PROC_NET_DIR}/{table} line {line}: {why}. This host's kernel prints the table "
            "in a format this version does not know, so listening sockets cannot be read "
            f"safely and nothing was decided from it; send the output of "
            f"`head -n {max(line, 2)} {PROC_NET_DIR}/{table}` with the report"
        )
        self.table = table
        self.line = line


def proc_net_tables() -> dict[str, str]:
    """The four kernel socket tables, read by root. A host without IPv6 has no ``tcp6`` or
    ``udp6``: an empty table. A missing IPv4 table is an error. Bytes are mapped one to one
    (latin-1) so that the parser, not the decoder, refuses anything that is not ASCII."""
    out: dict[str, str] = {}
    for table in PROC_NET:
        try:
            out[table] = Path(PROC_NET_DIR, table).read_bytes().decode("latin-1")
        except FileNotFoundError:
            if not table.endswith("6"):
                raise
            out[table] = ""
    return out


@dataclass(frozen=True)
class Listener:
    port: int
    proto: str
    uid: int  # the socket's owner, as the kernel reports it
    ino: int
    address: str = ""  # the local address, e.g. "0.0.0.0", "::", "192.0.2.20"


TCP_ESTABLISHED = "01"


def _address(hexed: str) -> str:
    """A /proc/net address: 32-bit words, each printed as the host-order integer of a
    network-order value (on x86-64 192.0.2.20 is ``140200C0``). An IPv4-mapped IPv6 address is
    the IPv4 address it maps."""
    raw = b"".join(
        int(hexed[i : i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(hexed), 8)
    )
    ip = ipaddress.ip_address(raw)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def is_wildcard(address: str) -> bool:
    return ipaddress.ip_address(address).is_unspecified


def _is(text: str, alphabet: frozenset[str], length: int | None = None) -> bool:
    return bool(text) and set(text) <= alphabet and (length is None or len(text) == length)


def _parse_table(table: str, text: str, state: str = TCP_LISTEN) -> list[Listener]:
    proto = table.rstrip("6")
    out: list[Listener] = []
    if not text:
        return out
    lines = text.split("\n")  # never splitlines(): it also splits on \r, \x0b, \x85, ...
    if lines[-1] == "":
        lines.pop()
    for number, line in enumerate(lines, start=1):
        if not line or any(not " " <= ch <= "~" for ch in line):
            raise UnexpectedProcNet(table, number, "an empty line or a non-printable character")
        cols = line.split(" ")
        cols = [c for c in cols if c]
        if number == 1:
            if cols[:2] != ["sl", "local_address"] or "inode" not in cols:
                raise UnexpectedProcNet(table, number, "not the table's header")
            continue
        if len(cols) not in _NET_COLUMNS[proto]:
            raise UnexpectedProcNet(table, number, f"{len(cols)} columns")
        local, _, port = cols[1].partition(":")
        remote, _, rport = cols[2].partition(":")
        width = _NET_ADDRESS[table]
        if not (
            cols[0].endswith(":")
            and _is(cols[0][:-1], _DIGITS)
            and _is(local, _HEX, width)
            and _is(port, _HEX, 4)
            and _is(remote, _HEX, width)
            and _is(rport, _HEX, 4)
            and _is(cols[3], _HEX, 2)
            and _is(cols[7], _DIGITS)
            and _is(cols[9], _DIGITS)
        ):
            raise UnexpectedProcNet(table, number, "a field is not the hex or decimal expected")
        if proto == "tcp" and cols[3] != state:
            continue
        if proto == "udp" and state != TCP_LISTEN:
            continue
        out.append(
            Listener(
                port=int(port, 16),
                proto=proto,
                uid=int(cols[7]),
                ino=int(cols[9]),
                address=_address(local),
            )
        )
    return out


def parse_listening(tables: Mapping[str, str]) -> list[Listener]:
    """Listening TCP sockets (state ``0A``) and bound UDP sockets (every row) from the text of
    ``/proc/net/{tcp,tcp6,udp,udp6}``, keyed by file name. Local port, uid and inode are taken
    by column position; a row that is not in the kernel's format raises
    :class:`UnexpectedProcNet` naming the file and the line."""
    unknown = sorted(set(tables) - set(PROC_NET))
    if unknown:
        raise ValueError(f"unknown socket table(s): {', '.join(unknown)}")
    out: list[Listener] = []
    for table in PROC_NET:
        out += _parse_table(table, tables.get(table, ""))
    return out


def parse_established(tables: Mapping[str, str]) -> list[Listener]:
    """Established TCP connections (state ``01``), with their LOCAL address and port, in the
    same strict format as :func:`parse_listening`."""
    out: list[Listener] = []
    for table in ("tcp", "tcp6"):
        out += _parse_table(table, tables.get(table, ""), TCP_ESTABLISHED)
    return out


SocketInodes = Callable[[int], frozenset[int]]


def proc_socket_inodes(pid: int) -> frozenset[int]:
    """Inodes of the sockets process ``pid`` holds, from ``/proc/<pid>/fd`` (root reads it).
    A process that is gone or unreadable holds nothing, which fails every ownership check."""
    found: set[int] = set()
    try:
        fds = list(Path(f"/proc/{pid}/fd").iterdir())
    except OSError:
        return frozenset()
    for fd in fds:
        try:
            m = _SOCKET_LINK.fullmatch(str(fd.readlink()))
        except OSError:
            continue
        if m:
            found.add(int(m.group(1)))
    return frozenset(found)


def sshd_main_pid(run: Runner) -> int | None:
    """sshd's MainPID from systemd (a process NAME proves nothing: any account can set one)."""
    out = run.run(["systemctl", "show", "-p", "MainPID", "--value", "sshd"], check=False).out
    text = out.strip()
    return int(text) if text.isdigit() and int(text) > 0 else None


def sshd_inodes(run: Runner, socket_inodes: SocketInodes) -> frozenset[int]:
    pid = sshd_main_pid(run)
    return frozenset() if pid is None else socket_inodes(pid)


def host_listening(
    cfg: SensorConfig,
    listeners: list[Listener],
    *,
    sshd_sockets: frozenset[int],
    service_uid: int,
) -> frozenset[tuple[int, str]]:
    """What ``validate`` must treat as taken. Not counted: a TCP listener on the management
    port or 22 that is sshd's own (root's socket AND one of sshd's inodes: a re-run after a
    move; the port the move frees), and a listener on a selected decoy's own bound port whose
    socket belongs to the service account (the decoy itself, on a re-run). Anything else is a
    collision."""
    ours = {
        (bound, hp.transport) for name in cfg.decoys if name in BY_NAME
        for hp in (BY_NAME[name],) for bound, _ in hp.port_map
    }  # fmt: skip
    sshd_ports = {cfg.management_port, SSH_PORT}
    taken = set()
    for ls in listeners:
        if ls.proto == "tcp" and ls.port in sshd_ports and _is_sshd(ls, sshd_sockets):
            continue
        if (ls.port, ls.proto) in ours and ls.uid == service_uid:
            continue
        taken.add((ls.port, ls.proto))
    return frozenset(taken)


def _is_sshd(ls: Listener, sshd_sockets: frozenset[int]) -> bool:
    """Root's socket (kernel-reported uid 0) AND an inode sshd's MainPID holds. Either alone
    can be arranged by another account: any root service owns root sockets, and an inode
    number can be made to collide."""
    return ls.uid == 0 and ls.ino in sshd_sockets


def sshd_owns(
    run: Runner,
    port: int,
    *,
    socket_inodes: SocketInodes,
    net_tables: NetTables = proc_net_tables,
) -> bool:
    """Every TCP listener on ``port`` is sshd's own socket, and there is at least one."""
    mine = sshd_inodes(run, socket_inodes)
    on_port = [ls for ls in parse_listening(net_tables()) if ls.proto == "tcp" and ls.port == port]
    return bool(mine) and bool(on_port) and all(_is_sshd(ls, mine) for ls in on_port)


def sshd_holds(
    run: Runner,
    port: int,
    *,
    socket_inodes: SocketInodes,
    net_tables: NetTables = proc_net_tables,
) -> bool:
    """At least one TCP listener on ``port`` is sshd's own socket, whoever else holds one."""
    mine = sshd_inodes(run, socket_inodes)
    return any(
        ls.proto == "tcp" and ls.port == port and _is_sshd(ls, mine)
        for ls in parse_listening(net_tables())
    )


def _service_uid(paths: Paths) -> int:
    if paths.service_uid is not None:
        return paths.service_uid
    return pwd.getpwnam(SERVICE_USER).pw_uid


# ------------------------------------------------------------------ steps


def _literal(ctx: _Ctx, steps: list[Step]) -> None:
    for s in steps:
        ctx.run.run(s.argv, as_user=s.as_user)


def _service_gid(paths: Paths) -> int | None:
    if paths.service_gid is not None:
        return paths.service_gid
    try:
        return grp.getgrnam(SERVICE_USER).gr_gid
    except KeyError:
        return None


def secrets_problem(paths: Paths) -> str | None:
    """Validate: an existing secrets.env must be what identity.ensure creates before anything
    reads it: a regular file owned by root, readable by the group of the service account at
    most (root:sensor 0640, or 0600). Anything wider may already have been read by others;
    a file another user owns could be rewritten under us. Never changed here."""
    path = paths.secrets
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    fix = f"`chown root:{SERVICE_USER} {path} && chmod 0640 {path}`"
    if not stat.S_ISREG(st.st_mode):
        return (
            f"{path} is not a regular file (a symlink?); refusing to read it. Nothing was changed"
        )
    mode = stat.S_IMODE(st.st_mode)
    why: list[str] = []
    if st.st_uid != paths.root_uid:
        why.append(f"it is owned by uid {st.st_uid}, not root")
    if mode & 0o7137:
        why.append(f"its mode is {mode:04o} (writable, executable or readable beyond its group)")
    elif mode & 0o040 and st.st_gid != _service_gid(paths):
        why.append(f"it is readable by group {st.st_gid}, not {SERVICE_USER}'s group")
    if not why:
        return None
    return (
        f"{path} holds the sensor's secrets, but {' and '.join(why)}. If others could read or "
        f"change it, treat the passwords in it as known. Fix it with {fix} (and change the "
        "passwords if it was exposed), then apply again. Nothing was changed"
    )


ADOPT_FLAG = "--adopt-existing-database"
_EXISTING_SQL = (
    f"SELECT 'role' FROM pg_roles WHERE rolname = '{DB_USER}' "  # noqa: S608 # nosec B608
    f"UNION ALL SELECT 'database' FROM pg_database WHERE datname = '{DB_NAME}';\n"
)


def existing_database_problem(run: Runner, paths: Paths) -> str | None:
    """Validate, while secrets.env does not exist yet (this configurator has not set this
    host up): why the database role or database would be taken over, or None. Apply sets
    the role's password and migrates the database, which cuts off and changes whatever
    install created them. A cluster that is not initialised has neither. Read-only."""
    if not (paths.pgdata / "PG_VERSION").exists():
        return None
    argv = ["psql", "-v", "ON_ERROR_STOP=1", "--no-psqlrc", "-tA", "-d", "postgres"]
    got = run.run(argv, as_user="postgres", input=_EXISTING_SQL, check=False)
    if got.rc != 0:
        return (
            f"{paths.secrets} does not exist yet, so this host was not set up by "
            f"honeylens-setup, but a PostgreSQL cluster exists at {paths.pgdata} and could not "
            f"be asked whether role {DB_USER} or database {DB_NAME} exist (psql rc={got.rc}; is "
            "postgresql running?). Start it and apply again; nothing was changed"
        )
    found = sorted({ln.strip() for ln in got.out.splitlines() if ln.strip()})
    if not found:
        return None
    named = " and ".join(f"{what} {DB_USER if what == 'role' else DB_NAME}" for what in found)
    return (
        f"PostgreSQL already has {named}, and {paths.secrets} does not exist yet: another "
        "install (an earlier sensor, a hand-made one) created them. apply would reset the "
        f"role's password, cutting that install off, and migrate its database. Nothing was "
        f"changed. If they are to become this sensor's, apply again with {ADOPT_FLAG}"
    )


_OUR_PREFIXES = ("honeylens-", "hp-")


def service_home(paths: Paths) -> Path | None:
    if paths.service_home is not None:
        return paths.service_home
    try:
        return Path(pwd.getpwnam(SERVICE_USER).pw_dir)
    except KeyError:
        return None  # no service account yet: it has nothing of its own


def _enablement_link(path: Path, packaged: Path) -> bool:
    """``path`` is a link ``systemctl --user enable`` makes for a packaged unit, not a unit of
    the account's own: a symlink in a ``*.wants`` or ``*.requires`` directory whose target
    (read with readlink and normalised lexically, never followed) is the file of the same
    name directly under the packaged unit directory. That file must be a regular file, or
    absent: a unit a package update removed leaves a dangling link, which systemd ignores,
    so it does not block apply. A link anywhere else, or to anything else, is not ours."""
    if not path.is_symlink() or not path.parent.name.endswith((".wants", ".requires")):
        return False
    target = Path(os.path.normpath(path.parent / path.readlink()))
    if target.parent != Path(os.path.normpath(packaged)) or target.name != path.name:
        return False
    try:
        st = target.lstat()
    except FileNotFoundError:
        return True
    return stat.S_ISREG(st.st_mode)


def foreign_units_problem(paths: Paths) -> str | None:
    """Validate: quadlets and ``honeylens-*``/``hp-*`` units of the service account's own
    (its home's quadlet and user-unit directories, and unit files of those names in
    /etc/systemd/user) shadow the packaged ones, and their listeners pass the port checks as
    "the decoy itself". Names are listed, nothing is read or followed. The enablement links
    our own start step creates (:func:`_enablement_link`) are not counted."""
    home = service_home(paths)
    found: list[str] = []

    def walk(root: Path, quadlets: bool) -> None:
        if root.is_symlink() or not root.is_dir():
            if root.is_symlink():
                found.append(f"{root} (a symlink)")
            return
        for top, dirs, files in os.walk(root, followlinks=False):
            for name in sorted([*files, *(d for d in dirs if Path(top, d).is_symlink())]):
                entry = Path(top, name)
                if not quadlets and _enablement_link(entry, paths.packaged_user_units):
                    continue
                if quadlets or name.startswith(_OUR_PREFIXES):
                    found.append(str(entry))

    if home is not None:
        walk(home / ".config" / "containers" / "systemd", quadlets=True)
        walk(home / ".config" / "systemd" / "user", quadlets=False)
        walk(home / ".local" / "share" / "systemd" / "user", quadlets=False)
    if paths.user_units.is_dir():
        for entry in sorted(paths.user_units.iterdir()):
            if entry.name.startswith(_OUR_PREFIXES) and not entry.name.endswith(".d"):
                found.append(str(entry))
    if not found:
        return None
    return (
        f"the service account {SERVICE_USER} has quadlets or units of its own that would "
        f"shadow or stand next to the packaged ones: {', '.join(found)}. Remove them or "
        "rename them (an earlier or hand-made install?), and apply again; nothing was changed"
    )


def _subid_lines(path: Path) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []
    if not path.exists():
        return out
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        parts = text.split(":")
        if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
            raise ValueError(f"{path}: line {number}: expected 'name:start:count'")
        out.append((parts[0], int(parts[1]), int(parts[2])))
    return out


def _free_start(taken: list[tuple[int, int]]) -> int:
    start = SUBID_FLOOR
    moved = True
    while moved:
        moved = False
        for lo, count in taken:
            if start < lo + count and lo < start + SUBID_WIDTH:
                start = lo + count
                moved = True
    return start


def _subuid(ctx: _Ctx, steps: list[Step]) -> None:
    uids = _subid_lines(ctx.paths.subuid)
    gids = _subid_lines(ctx.paths.subgid)
    need_uid = not any(name == SERVICE_USER for name, _, _ in uids)
    need_gid = not any(name == SERVICE_USER for name, _, _ in gids)
    if not (need_uid or need_gid):
        return
    start = _free_start([(lo, n) for _, lo, n in (*uids, *gids)])
    span = f"{start}-{start + SUBID_WIDTH - 1}"
    argv = ["usermod"]
    if need_uid:
        argv += ["--add-subuids", span]
    if need_gid:
        argv += ["--add-subgids", span]
    ctx.run.run([*argv, SERVICE_USER])


def _linger(ctx: _Ctx, steps: list[Step]) -> None:
    if (ctx.paths.linger / SERVICE_USER).exists():
        return
    _literal(ctx, steps)


def _hba_block() -> list[str]:
    rules = [f"host    {DB_NAME}    {DB_USER}    {src}    scram-sha-256" for src in PG_HBA_SOURCES]
    return [HBA_BEGIN, *rules, HBA_END]


def _with_hba_block(text: str) -> str:
    """The block, once, ahead of the first rule; everything else as it was."""
    lines = text.splitlines()
    kept: list[str] = []
    inside = False
    for line in lines:
        if line == HBA_BEGIN:
            inside = True
            continue
        if inside:
            if line == HBA_END:
                inside = False
            continue
        kept.append(line)
    if inside:
        raise ValueError(f"pg_hba.conf: {HBA_BEGIN!r} without {HBA_END!r}")
    at = next(
        (i for i, ln in enumerate(kept) if ln.strip() and not ln.lstrip().startswith("#")),
        len(kept),
    )
    out = [*kept[:at], *_hba_block(), *kept[at:]]
    return "\n".join(out) + "\n"


SCRAM_ITERATIONS = 4096


def scram_sha256_verifier(password: str, *, salt: bytes | None = None) -> str:
    """The SCRAM-SHA-256 verifier PostgreSQL stores for ``password`` (RFC 5802 / 7677), so
    only the verifier, never the password, is sent to the server. ASCII passwords only: the
    SASLprep step is the identity for them, and the generated password is alphanumeric."""
    salt = token_bytes(16) if salt is None else salt
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, SCRAM_ITERATIONS)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()

    def b64(raw: bytes) -> str:
        return base64.b64encode(raw).decode("ascii")

    return f"SCRAM-SHA-256${SCRAM_ITERATIONS}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def _role_sql(password: str) -> str:
    """SQL for psql's stdin: create the role if missing, then ALWAYS set its password to the
    secrets.env one (an existing role with another password would lock the services out).
    Only the SCRAM verifier is sent, so a statement log never holds the password. Names are
    constants and the verifier is base64 plus ``$`` and ``:``: nothing here can be injected."""
    if not _PASSWORD.fullmatch(password):
        raise ValueError("DB_PASSWORD in secrets.env is not the generated alphanumeric form")
    verifier = scram_sha256_verifier(password)
    lines = [
        f"SELECT 'CREATE ROLE {DB_USER} LOGIN' WHERE NOT EXISTS "  # noqa: S608 # nosec B608
        f"(SELECT FROM pg_roles WHERE rolname = '{DB_USER}')\\gexec",
        f"ALTER ROLE {DB_USER} WITH LOGIN PASSWORD '{verifier}';",
        f"SELECT 'CREATE DATABASE {DB_NAME} OWNER {DB_USER}' WHERE NOT EXISTS "  # noqa: S608 # nosec B608
        f"(SELECT FROM pg_database WHERE datname = '{DB_NAME}')\\gexec",
    ]
    return "\n".join(lines) + "\n"


def _postgresql(ctx: _Ctx, steps: list[Step]) -> None:
    by_cmd = {s.argv[0]: s for s in steps if s.argv}
    pgdata = ctx.paths.pgdata
    if not (pgdata / "PG_VERSION").exists():
        ctx.run.run(by_cmd["postgresql-setup"].argv)
    # The data directory belongs to postgres: root does not read or write in it. The file is
    # read and replaced AS postgres (new text on stdin, rename in the same directory), so a
    # planted symlink can never turn this into a root read or write elsewhere.
    hba = pgdata / "pg_hba.conf"
    st = hba.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"{hba} is a symlink; refusing to use it")
    old = ctx.run.run(["cat", str(hba)], as_user="postgres").out
    new = _with_hba_block(old)
    if new != old:
        tmp = hba.with_name(".pg_hba.conf.honeylens-new")
        # An x bit on the old file must not stop apply: a umask cannot create one.
        write_stdin_as(ctx.run, "postgres", tmp, stat.S_IMODE(st.st_mode) & 0o666, new)
        ctx.run.run(["mv", "-f", str(tmp), str(hba)], as_user="postgres")
    ctx.run.run(by_cmd["systemctl"].argv)
    if new != old:
        ctx.run.run(["systemctl", "reload", "postgresql"])
    password = ctx.secrets.get("DB_PASSWORD", "")
    if not password:
        raise RuntimeError(f"DB_PASSWORD is missing from {ctx.paths.secrets}")
    psql = by_cmd["psql"]
    try:
        ctx.run.run(psql.argv, as_user=psql.as_user, input=_role_sql(password))
    except CommandFailed as exc:
        # psql echoes the failing statement, and that statement carries the password.
        raise StepFailed(
            "postgresql",
            f"psql failed creating {DB_USER} / {DB_NAME} (rc={exc.result.rc}); "
            "its output is withheld because the statement carries the password",
        ) from None


def _images(ctx: _Ctx, steps: list[Step]) -> None:
    images.load(
        ctx.cfg.decoys,
        layout=ctx.paths.images,
        digests=ctx.paths.digests,
        version=ctx.version,
        run=ctx.run,
    )


def _files(ctx: _Ctx, steps: list[Step]) -> None:
    qdir = ctx.paths.quadlet_dir()
    wanted = {path for path in ctx.plan.files if path.parent == qdir}
    if qdir.is_dir():
        for old in sorted(qdir.glob("hp-*.container")):
            if old in wanted:
                continue
            got = ctx.run.run(
                ["systemctl", "--user", "stop", f"{old.stem}.service"],
                as_user=SERVICE_USER,
                check=False,
            )
            if got.rc not in (0, 5):  # 5: unit not loaded, nothing to stop
                raise CommandFailed(["systemctl", "--user", "stop", f"{old.stem}.service"], got)
            old.unlink()
    # Record what must restart BEFORE anything is rewritten: a later step may fail, and the
    # next run then finds nothing to rewrite while units still run on the old settings.
    pending: set[str] = set()
    created: list[Path] = []
    for path, text in ctx.plan.files.items():
        if not path.exists():
            if path.parent != qdir:
                created.append(path)
        elif path.read_text(encoding="utf-8") != text:
            pending.add(f"{path.stem}.service" if path.parent == qdir else SETTINGS)
    if created and SETTINGS not in pending and _any_active_for(ctx, created):
        pending.add(SETTINGS)  # an upgrade that adds a drop-in for a unit already running
    pending |= _build_changed(ctx, wanted)
    mark_restart(ctx.paths, ctx.chown, pending)
    for path, text in ctx.plan.files.items():
        if path.parent == qdir:
            continue  # written by the start step, see _start
        mode, group = ctx.plan.modes[path]
        write_file(path, text, mode=mode, group=group, chown=ctx.chown)


TTL_UNIT = render.TTL_UNIT


def _active(run: Runner, units: list[str], *, user: bool) -> bool:
    """Whether any of ``units`` is active. A user manager that is not running (a fresh host)
    answers with an error: nothing of it is active."""
    if not units:
        return False
    scope = ["--user"] if user else []
    got = run.run(
        ["systemctl", *scope, "is-active", *units],
        as_user=SERVICE_USER if user else None,
        check=False,
    )
    return any(line.strip() == "active" for line in got.out.splitlines())


def _any_active_for(ctx: _Ctx, created: list[Path]) -> bool:
    """A settings file or drop-in about to be created applies to a unit that already runs:
    files under the system unit directory to the root units, files under the user unit
    directory to the service account's units, sensor.env to both."""
    user_scope = root_scope = False
    for path in created:
        if path == ctx.paths.sensor_env:
            user_scope = root_scope = True
        elif path.is_relative_to(ctx.paths.system_units):
            root_scope = True
        elif path.is_relative_to(ctx.paths.user_units):
            user_scope = True
    root_units = [TTL_UNIT] if ctx.cfg.features.ttl_deception else []
    return (user_scope and _active(ctx.run, render.host_units(ctx.cfg), user=True)) or (
        root_scope and _active(ctx.run, root_units, user=False)
    )


def _build_changed(ctx: _Ctx, quadlets: set[Path]) -> set[str]:
    """Another build is installed than the last complete apply restarted onto (or none is
    recorded): every RUNNING unit of this configuration still runs the old code or image.
    Host units restart through the settings marker, each running decoy by name. On a host
    where nothing runs yet (a first apply) nothing is marked."""
    if build.recorded(ctx.paths.applied_build) == ctx.version:
        return set()
    out: set[str] = set()
    root_units = [TTL_UNIT] if ctx.cfg.features.ttl_deception else []
    if _active(ctx.run, render.host_units(ctx.cfg), user=True) or _active(
        ctx.run, root_units, user=False
    ):
        out.add(SETTINGS)
    for unit in sorted(f"{q.stem}.service" for q in quadlets):
        if _active(ctx.run, [unit], user=True):
            out.add(unit)
    return out


# Marker entry: sensor.env, a drop-in or secrets.env changed -> every host service restarts.
# Any other entry is a decoy unit name whose quadlet changed.
SETTINGS = "settings"


def _pending(paths: Paths) -> set[str]:
    marker = paths.restart_pending
    _refuse_symlink(marker)
    if not marker.exists():
        return set()
    return set(marker.read_text(encoding="utf-8").split())


def mark_restart(paths: Paths, chown: Callable[..., Any], entries: set[str]) -> None:
    """Add ``entries`` to the root-owned 0600 restart marker in /etc/honeylens."""
    old = _pending(paths)
    if entries <= old:
        return
    text = "".join(f"{e}\n" for e in sorted(old | entries))
    write_file(paths.restart_pending, text, mode=0o600, group="root", chown=chown)


def _restarts(ctx: _Ctx, steps: list[Step]) -> list[Step]:
    """``try-restart`` for every unit of this configuration the marker names. ``enable --now``
    and ``start`` do nothing to a running unit, so without this it keeps the old environment.
    ``try-restart`` leaves a stopped unit alone; the enable/start that follows starts it."""
    pending = _pending(ctx.paths)
    out: list[Step] = []
    for step in steps:
        a = step.argv
        unit = a[-1]
        if SETTINGS in pending and "enable" in a and unit.endswith(".service"):
            # A timer's service reads its settings anew at every run.
            out.append(
                Step("start", [*a[: a.index("enable")], "try-restart", unit], step.as_user, "")
            )
        elif a[-2:-1] == ["start"] and unit in pending:
            out.append(Step("start", [*a[:-2], "try-restart", unit], step.as_user, ""))
    return out


def _start(ctx: _Ctx, steps: list[Step]) -> None:
    """Write the quadlets, then reload, enable and start. A quadlet with ``[Install]
    WantedBy=default.target`` counts as enabled the moment it exists, so it is written only
    here, after firewalld and the sshd move succeeded: a failure before this point leaves no
    new decoy to come up at the next daemon-reload or boot."""
    qdir = ctx.paths.quadlet_dir()
    for path, text in ctx.plan.files.items():
        if path.parent == qdir:
            mode, group = ctx.plan.modes[path]
            write_file(path, text, mode=mode, group=group, chown=ctx.chown)
    retire = [s for s in steps if not s.argv]
    reloads = [s for s in steps if s.argv and s.argv[-1] == "daemon-reload"]
    rest = [s for s in steps if s not in reloads and s not in retire]
    _literal(ctx, reloads)
    if retire:
        _retire(ctx)
    _literal(ctx, [*_restarts(ctx, rest), *rest])
    ctx.paths.restart_pending.unlink(missing_ok=True)  # only once the whole step succeeded
    if build.recorded(ctx.paths.applied_build) != ctx.version:
        write_file(
            ctx.paths.applied_build, f"{ctx.version}\n", mode=0o644, group="root", chown=ctx.chown
        )


def shipped(paths: Paths, unit: str, root: bool) -> bool:
    """``unit`` is ours: honeylens-sensor installed its file (a hand-made unit of the same
    name elsewhere is not; validate refuses those in the service account's own directory)."""
    where = paths.packaged_system_units if root else paths.packaged_user_units
    return (where / unit).is_file()


def retired_units(paths: Paths, cfg: SensorConfig) -> list[tuple[str, bool]]:
    """The units of features ``cfg`` no longer uses that are ours (see render.unplanned_units)."""
    return [(u, root) for u, root in render.unplanned_units(cfg) if shipped(paths, u, root)]


def _retire(ctx: _Ctx) -> None:
    """Stop, and disable when enabled, each of our units this configuration no longer uses
    (a feature turned off, a vendor decoy deselected): ``enable --now`` of the remaining
    units does nothing about them, and they would run, and come back at boot, unseen."""
    for unit, root in retired_units(ctx.paths, ctx.cfg):
        scope = [] if root else ["--user"]
        who = None if root else SERVICE_USER
        state = ctx.run.run(["systemctl", *scope, "is-enabled", unit], as_user=who, check=False)
        if state.out.strip() in ("enabled", "enabled-runtime"):
            ctx.run.run(["systemctl", *scope, "disable", "--now", unit], as_user=who)
        elif _active(ctx.run, [unit], user=not root):
            ctx.run.run(["systemctl", *scope, "stop", unit], as_user=who)


def _unchanged(run: Runner, argv: list[str], result: Result) -> bool:
    """A ``--permanent --add-*`` that changed nothing: firewalld answers rc 0 with
    ``Warning: ALREADY_ENABLED: ...`` on stderr (firewalld 1.3.4, Rocky 9), AND the rule is
    also in the runtime configuration (``--query-*``), so a reload would add nothing."""
    if "ALREADY_ENABLED" not in result.err:
        return False
    query = ["firewall-cmd", argv[2].replace("--add-", "--query-", 1)]
    return run.run(query, check=False).rc == 0


def _default_zone(run: Runner) -> str:
    zone = run.run(["firewall-cmd", "--get-default-zone"]).out.strip()
    if fwledger.check(fwledger.Rule(zone, "port", "1/tcp")):
        raise RuntimeError(f"firewalld's default zone {zone!r} is not a zone name")
    return zone


def management_zones(run: Runner, cfg: SensorConfig) -> list[fwcheck.Arrival]:
    """THE zones management traffic arrives in (see ``fwcheck.zones_for``): one computation
    for the move, which opens the management port there, and for the way back, which needs
    22 admitted there. Both reload firewalld, so a management interface whose binding a
    reload would change refuses (fwcheck.BindingNotPermanent)."""
    default = _default_zone(run)
    if cfg.management_interfaces:
        problems = fwcheck.binding_problems(run, default, cfg.management_interfaces)
        if problems:
            raise fwcheck.BindingNotPermanent("; ".join(problems))
    return fwcheck.zones_for(run, default, cfg.management_interfaces)


@dataclass(frozen=True)
class MoveZones:
    """Where the move opens the management port: ``open_in``; and, in words, the arrival
    zones it is never opened in (bound to sources, or a DROP/REJECT target)."""

    open_in: tuple[fwcheck.Arrival, ...]
    not_reached: tuple[str, ...]


def move_zones(run: Runner, cfg: SensorConfig) -> MoveZones | None:
    """The zones of :func:`management_zones` the management port is opened in; None when
    firewalld is not running (nothing is opened, as without zones). Never a zone bound to
    sources (adding a port there opens it to those sources only, plausibly a block list) or
    one whose target drops or rejects, on either side: management traffic arriving there
    will not reach the port, and the plan says so. Raises fwcheck.Unreadable (or
    RuntimeError) when firewalld's zones cannot be read."""
    if not _firewalld_running(run):
        return None
    mp = cfg.management_port
    open_in: list[fwcheck.Arrival] = []
    not_reached: list[str] = []
    for a in management_zones(run, cfg):
        if a.sources:
            not_reached.append(
                f"zone {a.zone} is bound to sources ({', '.join(a.sources)}): management "
                f"traffic from them arrives there and will not reach {mp}/tcp, which "
                "honeylens-setup does not open in such a zone"
            )
            continue
        denying = sorted({t for t in fwcheck.zone_targets(run, a.zone).values()} & fwcheck.DENYING)
        if denying:
            not_reached.append(
                f"zone {a.zone} ({a.why}) has target {', '.join(denying)}: management traffic "
                f"arriving there will not reach {mp}/tcp, which honeylens-setup does not open "
                "in such a zone"
            )
            continue
        open_in.append(a)
    return MoveZones(tuple(open_in), tuple(not_reached))


def _move_zones_for_apply(run: Runner, cfg: SensorConfig) -> tuple[str, ...] | None:
    """Validate, for a move: the zone names to open the management port in. Refuses when the
    zones cannot be read or no arrival zone may be opened (nobody could reach the port)."""
    mp = cfg.management_port
    try:
        mz = move_zones(run, cfg)
    except fwcheck.BindingNotPermanent as exc:
        raise RuntimeError(
            f"{exc}. The move opens {mp}/tcp in the zone the interface is in now, then "
            "reloads firewalld; sshd is not moved. Nothing was changed"
        ) from exc
    except RuntimeError as exc:  # fwcheck.Unreadable, or a default zone that is not a name
        raise RuntimeError(
            f"firewalld's zones could not be read for opening the management port {mp}/tcp "
            f"({exc}); the zone management traffic arrives in is not known, so sshd is not "
            "moved. Nothing was changed"
        ) from exc
    if mz is None:
        return None
    if not mz.open_in:
        raise RuntimeError(
            f"no zone management traffic arrives in may be opened for {mp}/tcp ("
            + "; ".join(mz.not_reached)
            + "): after the move nobody could reach sshd. Nothing was changed"
        )
    return tuple(a.zone for a in mz.open_in)


def _rule_steps(steps: list[Step]) -> list[Step]:
    return [s for s in steps if s.argv[:2] == ["firewall-cmd", "--permanent"]]


def _access_ports(ctx: _Ctx) -> frozenset[int]:
    """Ports no ledgered rule may be removed from: those sshd's own sockets listen on, the
    management port and the API port."""
    mine = sshd_inodes(ctx.run, ctx.socket_inodes)
    sshd = {
        ls.port
        for ls in parse_listening(ctx.net_tables())
        if ls.proto == "tcp" and _is_sshd(ls, mine)
    }
    return frozenset(
        {*sshd, API_PORT, *([ctx.cfg.management_port] if ctx.cfg.management_port else [])}
    )


def _remove_stale(ctx: _Ctx, planned: set[fwledger.Rule]) -> bool:
    """Remove the ledgered rules the plan no longer holds; True if firewalld changed."""
    led = ctx.ledger
    if led is None:
        raise RuntimeError("the firewalld ledger was not read in the validate stage")
    stale = sorted(r for r in led.rules if r not in planned)
    if not stale:
        return False
    protected = _access_ports(ctx)
    blocked = [r for r in stale if r.guarded_ports() & protected]
    if blocked:
        named = "; ".join(f"zone {r.zone}: {r.arg('add')}" for r in blocked)
        raise RuntimeError(
            f"refusing to remove firewalld rules recorded in {led.path} that open, or forward "
            f"to, a port sshd listens on, the management port or the API port ({named}): a "
            "damaged or "
            "hand-edited ledger must not cut access. Nothing was removed; take the entry out "
            "of the ledger and change the rule by hand if it really is to go"
        )
    for r in stale:
        # Permanent, then runtime, then the ledger: an entry leaves the ledger only once the
        # rule is gone from both, so a crash anywhere leaves it recorded and the next run
        # finishes it. Measured (firewalld 1.3.4): removing an absent rule is rc 0 with
        # "Warning: NOT_ENABLED", so repeating a removal is harmless.
        for scope in (["--permanent"], []):
            argv = ["firewall-cmd", *scope, f"--zone={r.zone}", r.arg("remove")]
            got = ctx.run.run(argv, check=False)
            if got.rc == 112 or "INVALID_ZONE" in got.err:  # measured: rc 112, INVALID_ZONE
                raise RuntimeError(
                    f"the firewalld zone {r.zone!r} no longer exists, so the rule recorded in "
                    f"{led.path} for it ({r.arg('add')}) cannot be removed; it went with the "
                    "zone. Take that entry out of the ledger (or recreate the zone) and apply "
                    "again; nothing was discarded"
                )
            if got.rc != 0:
                raise CommandFailed(argv, got)
        live = ctx.run.run(["firewall-cmd", f"--zone={r.zone}", r.arg("query")], check=False)
        if live.rc == 0:
            raise RuntimeError(
                f"firewalld still has {r.arg('add')} in zone {r.zone} at runtime after removing "
                f"it; it stays recorded in {led.path}"
            )
        led.rules.discard(r)
        led.save(ctx.chown)
    return False  # removed from the runtime directly: no reload needed for removals


def _add_ours(ctx: _Ctx, steps: list[Step], zone: str) -> bool:
    """Add each planned rule firewalld does not have yet, recording it FIRST; a rule it already
    has and the ledger does not list is someone else's and left alone. True if a permanent
    rule was added or is missing from the runtime."""
    led = ctx.ledger
    if led is None:
        raise RuntimeError("the firewalld ledger was not read in the validate stage")
    changed = False
    for s in steps:
        rule = fwledger.from_argv(s.argv, zone)
        if rule is None:
            raise RuntimeError(f"not a rule this configurator writes: {s.argv}")
        if rule not in led.rules:
            query = ["firewall-cmd", "--permanent", f"--zone={zone}", rule.arg("query")]
            got = ctx.run.run(query, check=False)
            if got.rc == 0:
                # Someone else's rule: not recorded, not touched. A planned rule missing from
                # the runtime still needs the reload, as before the ledger existed.
                live = ctx.run.run(["firewall-cmd", rule.arg("query")], check=False)
                changed = changed or live.rc != 0
                continue
            if got.rc != 1:
                raise CommandFailed(query, got)
            led.rules.add(rule)
            led.save(ctx.chown)  # before the add: a crash leaves an entry, never an orphan rule
        result = ctx.run.run(s.argv, as_user=s.as_user)
        changed = changed or not _unchanged(ctx.run, s.argv, result)
    return changed


def _firewalld(ctx: _Ctx, steps: list[Step]) -> None:
    """Remove our stale rules, add the planned ones (see fwledger), and ``--reload`` (which
    drops runtime-only rules) only when a permanent rule changed or is missing from the
    runtime. With open_firewall off and nothing recorded, firewalld is not even asked."""
    led = ctx.ledger
    if led is None:
        raise RuntimeError("the firewalld ledger was not read in the validate stage")
    adds = _rule_steps(steps)
    if not ctx.cfg.hardening.open_firewall and not led.rules:
        return
    state = ctx.run.run(["firewall-cmd", "--state"], check=False)
    if state.rc != 0:
        recorded = (
            f"; {len(led.rules)} rule(s) recorded in {led.path} cannot be checked or removed "
            "while it is stopped (remove that file only if you removed those rules yourself)"
            if led.rules
            else ""
        )
        raise RuntimeError(
            f"firewalld is not running (firewall-cmd --state: rc {state.rc} "
            f"{(state.out + state.err).strip()}){recorded}. Start it with `systemctl start "
            "firewalld` and apply again"
        )
    ours_22 = {r for r in led.rules if _forwards_22(r)}
    try:
        zone = _default_zone(ctx.run)
        later = _rule_steps([s for s in ctx.plan.steps if s.kind == "sshd"])
        planned = {r for s in [*adds, *later] if (r := fwledger.from_argv(s.argv, zone))}
        changed = _remove_stale(ctx, planned)
        changed = _add_ours(ctx, adds, zone) or changed
        if changed:
            ctx.run.run(["firewall-cmd", "--reload"])
    except Exception as exc:
        gone = ours_22 - led.rules
        if gone and ctx.sshd is not None and ctx.sshd.needed and ctx.sshd.reverting:
            raise RuntimeError(f"{exc}; sshd was not changed; {_on_22_now(ctx)}") from exc
        raise


def _forwards_22(rule: fwledger.Rule) -> bool:
    """A recorded forward FROM TCP port 22 (the one the move handed to the decoy)."""
    return rule.kind == "forward-port" and rule.value.startswith(f"port={SSH_PORT}:proto=tcp:")


def _firewalld_running(run: Runner) -> bool:
    return run.run(["firewall-cmd", "--state"], check=False).rc == 0


# ------------------------------------------------------------------ the sshd change
#
# "The sshd change" is the pair (ports, listen addresses) in the configurator's OWN drop-in;
# the operator's other files are never edited. Measured on the Rocky 9 dev VM (OpenSSH 9.9p1,
# Rocky 9.9), with config tests only (`sshd -t`, `sshd -T`, nothing reloaded), main file plus
# drop-ins that set `Port 22` and a second port (`Port <p2>`):
#
# - `Port` lines ACCUMULATE across the main file and every drop-in.
# - A `ListenAddress <addr>` (no port) in our drop-in alone restricts sshd: `sshd -T` then
#   lists `listenaddress <addr>:<p>` for EVERY port p of every file, and no wildcard. The
#   order of `Port` and `ListenAddress` lines, in one file or across files, does not matter.
# - `ListenAddress` lines also ACCUMULATE across files (no "first wins"), in reading order;
#   an operator's `ListenAddress 0.0.0.0` next to ours is listed as both, so the result would
#   be a wildcard AND our address. `-o ListenAddress=<addr>` on the command line accumulates
#   in the same way, which lets `sshd -T` predict the merged set without writing anything.
# - `ListenAddress <addr>:<port>` restricts that line to that port, ignoring `Port` lines.
# - `sshd -t` accepts an address the host does not have (it fails only at bind).
# - `sshd -T` prints IPv6 as `[addr]:port`, IPv4 as `addr:port`; duplicates are repeated.
#
# So: ours carries `Port` lines (the move) and bare `ListenAddress` lines (the restriction);
# an operator's own `ListenAddress` lines cannot be narrowed by ours, and are refused.

_HEADER_PORT = "# Managed by honeylens-setup: the real sshd's port. Removed on a failed move.\n"
_HEADER_LISTEN = (
    "# Managed by honeylens-setup: the real sshd's ports and listen addresses. Restored on a "
    "failed change.\n"
)


def _sshd_text(ports: list[int], addresses: tuple[str, ...] = ()) -> str:
    """Our drop-in. Without addresses, the text earlier versions wrote, byte for byte."""
    return (
        (_HEADER_LISTEN if addresses else _HEADER_PORT)
        + "".join(f"Port {p}\n" for p in ports)
        + "".join(f"ListenAddress {a}\n" for a in addresses)
    )


def _dropin_lines(text: str) -> tuple[list[int], list[str]]:
    """The ``Port`` and ``ListenAddress`` values of our drop-in, in order."""
    ports: list[int] = []
    addrs: list[str] = []
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key == "Port" and value.strip().isdigit():
            ports.append(int(value))
        elif key == "ListenAddress" and value.strip():
            addrs.append(str(ipaddress.ip_address(value.strip())))
    return ports, addrs


def parse_sshd_T(text: str) -> tuple[list[int], list[tuple[str, int]]]:
    """``port`` and ``listenaddress`` lines of ``sshd -T``: (ports, [(address, port), ...]).
    The format (``[v6]:port``, ``v4:port``) is pinned by a test from the measured output; a
    line in another shape raises ValueError instead of being skipped."""
    ports: list[int] = []
    listen: list[tuple[str, int]] = []
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if key == "port":
            ports.append(int(value))
        elif key == "listenaddress":
            if value.startswith("["):
                host, sep, rest = value[1:].partition("]:")
            else:
                host, sep, rest = value.rpartition(":")
            if not sep or not rest.isdigit():
                raise ValueError(f"sshd -T: unexpected listenaddress {value!r}")
            listen.append((str(ipaddress.ip_address(host)), int(rest)))
    return ports, listen


def _sshd_T(run: Runner, listen: tuple[str, ...] = ()) -> tuple[list[int], list[tuple[str, int]]]:
    argv = ["sshd", "-T", *(x for a in listen for x in ("-o", f"ListenAddress={a}"))]
    got = run.run(argv, check=False)
    if got.rc != 0:
        raise RuntimeError(f"sshd -T failed (rc={got.rc}): {got.err.strip()[-300:]}")
    return parse_sshd_T(got.out)


@dataclass(frozen=True)
class SshdChange:
    """What the sshd step does: from ``previous`` (our drop-in now; None = absent) through
    ``widen`` (phase a: every address, ports of both) to ``final``."""

    previous: str | None
    widen: str | None
    final: str | None
    moving: bool
    addresses: tuple[str, ...] = ()  # final listen addresses; () = every address
    previous_addresses: tuple[str, ...] = ()
    # Not moving, and our drop-in still carries the Port line(s) of an earlier move: they go,
    # and port 22 comes back to sshd through the same two phases (see _way_back).
    reverting: bool = False

    @property
    def needed(self) -> bool:
        return self.previous != self.final

    @property
    def by_address(self) -> bool:
        """Listen addresses are added, changed or removed: the address-checked path."""
        return bool(self.addresses or self.previous_addresses)


def _moving(cfg: SensorConfig) -> bool:
    return render.moves_sshd(cfg)


def sshd_change(cfg: SensorConfig, drop: Path, addresses: tuple[str, ...]) -> SshdChange:
    _refuse_symlink(drop)
    previous = drop.read_text(encoding="utf-8") if drop.exists() else None
    prev_ports, prev_addrs = _dropin_lines(previous or "")
    moving, mp = _moving(cfg), cfg.management_port
    # The way back (not moving, our Port lines present): phase (a) adds 22 to our ports on
    # every address; _way_back drops that 22 again when this host's own files already set
    # Port lines, since sshd then listens on those without ours.
    back = not moving and bool(prev_ports)
    back_widen = prev_ports if SSH_PORT in prev_ports else [SSH_PORT, *prev_ports]
    if not addresses and not prev_addrs:  # as before this feature: the port move alone
        if back:
            return SshdChange(previous, _sshd_text(back_widen), None, False, reverting=True)
        if not moving:
            return SshdChange(previous, previous, previous, False)
        return SshdChange(previous, _sshd_text([SSH_PORT, mp]), _sshd_text([mp]), True)
    final_ports = [mp] if moving else []
    if back:
        widen_ports = back_widen
    elif moving and prev_ports != [mp]:
        widen_ports = [SSH_PORT, mp]
    else:
        widen_ports = final_ports
    final = _sshd_text(final_ports, addresses) if final_ports or addresses else None
    widen = _sshd_text(widen_ports) if widen_ports else None
    return SshdChange(previous, widen, final, moving, addresses, tuple(prev_addrs), reverting=back)


def operator_listen_problem(run: Runner, change: SshdChange) -> str | None:
    """The operator's own files carry ``ListenAddress`` lines: ours cannot make sshd listen
    on fewer addresses than they allow, so the result cannot be predicted. Read from
    ``sshd -T`` with the chosen addresses given as ``-o`` (accumulating like a file would):
    every listen address that is neither chosen nor ours now is the operator's. When our
    lines are removed, an operator's wildcard is harmless and not counted."""
    _ports, listen = _sshd_T(run, change.addresses)
    ours = {*change.addresses, *change.previous_addresses}
    theirs = sorted(
        {h for h, _ in listen}
        - ours
        - (set() if change.addresses else {h for h, _ in listen if is_wildcard(h)})
    )
    if not theirs:
        return None
    return (
        f"this host's own sshd configuration already has ListenAddress lines ({', '.join(theirs)}"
        "); honeylens-setup does not edit those files and cannot make sshd listen on fewer "
        "addresses than they allow, so it does not restrict sshd by interface here. Remove "
        "those lines, or set management_interfaces = [] in sensor.toml"
    )


def arrival_problem(
    change: SshdChange, arrival: str | None, hint: str | None, *, attended: bool
) -> str | None:
    """Refuse a restriction the operator's own session provably does not arrive through, and
    an unattended one whose arrival address is unknown (nobody could confirm a login)."""
    if not change.addresses:
        return None
    allowed = ", ".join(change.addresses)
    for seen, how in ((arrival, "arrives on"), (hint, "arrives (SSH_CONNECTION) on")):
        if seen is not None and seen not in change.addresses:
            return (
                f"your SSH session {how} {seen}, which is not an address of the chosen "
                f"management interfaces ({allowed}); restricting sshd to them would leave this "
                "session's way in closed. Choose the interface you are connected through"
            )
    if arrival is None and not attended:
        return (
            "the address this session arrives on cannot be determined, and without a terminal "
            f"nobody can confirm a login on {allowed}: run at a terminal to restrict sshd by "
            "interface"
        )
    return None


# ------------------------------------------------------------------ where this session arrives

ProcessInfo = Callable[[int], tuple[int, bool] | None]


def proc_process(pid: int) -> tuple[int, bool] | None:
    """(parent pid, runs as root with every uid 0) of ``pid``, read by root from /proc;
    None when it is gone. The parent is the field after the LAST ``)``: a process may put
    anything, ``)`` included, in its name."""
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="latin-1")
        status = Path(f"/proc/{pid}/status").read_text(encoding="latin-1")
    except OSError:
        return None
    fields = stat_text.rpartition(")")[2].split()
    uids = next((ln.split()[1:] for ln in status.splitlines() if ln.startswith("Uid:")), [])
    if len(fields) < 2 or not fields[1].isdigit() or len(uids) != 4:
        return None
    return int(fields[1]), all(u == "0" for u in uids)


def session_arrival(
    run: Runner,
    *,
    socket_inodes: SocketInodes,
    net_tables: NetTables,
    process: ProcessInfo = proc_process,
    start: int | None = None,
) -> tuple[str, int] | None:
    """The local (address, port) of the SSH connection this process runs under, or None when it
    cannot be told soundly. Walk the parents to the child of sshd's MainPID (systemd's word,
    not a process name): sshd forks it per connection, as root, and it holds the connection's
    socket. That root process must hold exactly one established TCP socket on a port sshd
    itself listens on; its local address is the answer. Under sudo SSH_CONNECTION is gone;
    in tmux or screen the chain does not reach sshd and the answer is None."""
    main = sshd_main_pid(run)
    if main is None:
        return None
    pid = os.getpid() if start is None else start
    for _ in range(64):
        info = process(pid)
        if info is None:
            return None
        parent, root = info
        if parent == main:
            if not root:
                return None
            tables = net_tables()
            mine = socket_inodes(main)
            ports = {
                ls.port
                for ls in parse_listening(tables)
                if ls.proto == "tcp" and _is_sshd(ls, mine)
            }
            held = socket_inodes(pid)
            found = {
                (c.address, c.port)
                for c in parse_established(tables)
                if c.ino in held and c.uid == 0 and c.port in ports
            }
            return found.pop() if len(found) == 1 else None
        if parent <= 1:
            return None
        pid = parent
    return None


def _sshd(ctx: _Ctx, steps: list[Step]) -> None:
    """The sshd change, then (with the move) port 22 to the decoy.

    Without listen addresses, as before: move sshd to the management port in two phases.
    (a) listen on 22 AND the management port, label and open the new port, ``sshd -t``,
    reload; (b) prove sshd answers on the new port; (c) only then listen on the new port
    alone, ``sshd -t``, reload, prove again. With listen addresses (added, changed or
    removed) the same two phases: (a) every address, (b) the operator logs in at a chosen
    address, (c) the ``ListenAddress`` lines; ``sshd -T`` must agree with each candidate
    before it is loaded. Any failure restores the previous drop-in (and reloads if a reload
    happened), keeps port 22 away from the decoy and raises SshdMoveFailed. The current
    session is never the only way in while an unverified config is live."""
    change = ctx.sshd
    if change is None:
        raise RuntimeError("the sshd change was not worked out in the validate stage")
    give_22 = [s for s in steps if s.argv and s.argv[0] == "firewall-cmd"]
    if change.needed:
        kept = list(ctx.kept_ports)
        if change.reverting:
            _no_forward_of_22(ctx)
            try:
                if change.by_address:
                    _restrict_sshd(ctx, change, kept)
                else:
                    _move_sshd_back(ctx, change, kept)
            except SshdMoveFailed as exc:
                raise SshdMoveFailed(f"{exc.cause}; {_on_22_now(ctx)}") from exc
        elif change.by_address:
            _restrict_sshd(ctx, change, kept)
        else:
            if change.widen is None or change.final is None:
                raise RuntimeError("an sshd port move without its port lists")
            _move_sshd(
                ctx,
                drop=ctx.paths.sshd_dropin,
                previous=change.previous,
                both=change.widen,
                final=change.final,
                mp=ctx.cfg.management_port,
            )
    if give_22:
        if _add_ours(ctx, _rule_steps(give_22), _default_zone(ctx.run)):
            ctx.run.run(["firewall-cmd", "--reload"])
    if change.moving:
        why = _port_22_left(ctx, [s.argv[2] for s in _rule_steps(give_22)])
        if why:
            ctx.findings.append(why)


def foreign_port_lines(drop: Path, port: int = SSH_PORT) -> tuple[list[str], list[str]]:
    """``path:line`` of every active ``Port <port>`` and ``ListenAddress <addr>:<port>`` in
    sshd's main file and its drop-in directory, ours (``drop``) excepted, and the files that could not be read. Read only:
    those files are the operator's and are never edited. A comment is not active; nor is
    anything after the first ``Match`` (sshd does not accept Port there). An Include outside
    the drop-in directory is not followed: sshd -T stays the authority on the ports."""
    found: list[str] = []
    unreadable: list[str] = []
    main = drop.parent.parent / "sshd_config"
    for path in [main, *sorted(p for p in drop.parent.glob("*.conf") if p != drop)]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            continue
        except OSError:
            unreadable.append(str(path))
            continue
        for n, line in enumerate(text.splitlines(), 1):
            words = line.strip().replace("=", " ", 1).split()
            if not words or words[0].startswith("#"):
                continue
            if words[0].lower() == "match":
                break
            key, value = words[0].lower(), words[1] if len(words) > 1 else ""
            if key == "port" and value == str(port):
                found.append(f"{path}:{n}")
            elif key == "listenaddress" and _explicit_port(value) == port:
                found.append(f"{path}:{n}")
    return found, unreadable


def _explicit_port(value: str) -> int | None:
    """The port of ``ListenAddress [v6]:p`` / ``v4:p`` / ``name:p``; None without one."""
    if value.startswith("["):
        _host, sep, rest = value[1:].partition("]:")
    elif value.count(":") == 1:
        _host, sep, rest = value.partition(":")
    else:
        return None  # a bare address (IPv6 has several colons)
    return int(rest) if sep and rest.isdigit() else None


def _port_22_left(ctx: _Ctx, forwards: list[str]) -> str | None:
    """After the move: sshd's effective configuration (sshd -T; Port lines add up across
    files) still listing 22 is a finding. Ours lists the management port alone by now, so a
    22 there is set by another file. The move is not undone: the management port works."""
    mp = ctx.cfg.management_port
    try:
        ports, listen = _sshd_T(ctx.run)
    except (RuntimeError, ValueError) as exc:
        return (
            f"sshd's effective configuration could not be read after the move ({exc}); check "
            f"by hand (`sshd -T | grep ^port`) that sshd no longer listens on port {SSH_PORT}"
        )
    on_22 = sorted({h for h, p in listen if p == SSH_PORT and SSH_PORT not in ports})
    if SSH_PORT not in ports and not on_22:
        return None
    found, unreadable = foreign_port_lines(ctx.paths.sshd_dropin)
    what = (
        f"ListenAddress {', '.join(on_22)} with port {SSH_PORT} (an explicit port ignores the "
        "Port lines)"
        if on_22
        else f"Port {SSH_PORT}"
    )
    if found:
        where = f"{what} is set at {', '.join(found)}"
    else:
        where = (
            f"sshd -T lists {what}, and honeylens-setup could not find the file that sets it"
            + (f" ({', '.join(unreadable)} could not be read)" if unreadable else "")
            + "; look for a Port or ListenAddress line in sshd_config, the files it includes, "
            "or sshd's options"
        )
    if forwards:
        outside = (
            f"from outside, port {SSH_PORT} reaches the decoy only through the firewalld "
            f"forward ({', '.join(forwards)}) in the default zone. That rule carries no "
            "address family, and that it also covers IPv6 has not been established: treat the "
            f"real sshd as reachable on {SSH_PORT} over IPv6, and from any interface outside "
            "that zone"
        )
    else:
        outside = (
            f"nothing forwards port {SSH_PORT} (open_firewall is off), so the real sshd "
            f"answers on {SSH_PORT} from outside, over IPv4 and IPv6"
        )
    return (
        f"sshd still listens on port {SSH_PORT} after the move: {where}. Port lines add up "
        f"across sshd's files, so sshd listens on {SSH_PORT} as well as {mp}. honeylens-setup "
        "does not edit that file: remove the line yourself and run `systemctl reload sshd`. "
        f"Until then the real sshd answers on {SSH_PORT} on this host; {outside}. The proof "
        f'stays NOT PROVEN ("sshd off port {SSH_PORT}") until the line is gone'
    )


# ------------------------------------------------------------------ the way back to port 22
#
# Order (with the move undone, ``move_sshd = false``):
# - validate, before anything changes: sshd keeps 22 without our Port lines (way_back);
#   firewalld forwards TCP 22 nowhere except through our recorded rule, and admits 22/tcp in
#   the zone(s) management traffic arrives in (way_back_firewall_problem). honeylens-setup
#   does not open 22 itself.
# - the firewalld step removes the recorded forward of 22 to the decoy, so a login on 22
#   from outside reaches sshd, not the decoy; the sshd step looks again for any forward.
# - (a) sshd listens on 22 AND our ports, reloaded, sshd's own socket holds 22; (b) the
#   operator logs in on 22 while the management port still works; (c) the revert is armed,
#   our Port lines go, sshd -T must list exactly the ports sshd keeps, reload, sshd answers
#   on 22. The firewalld opening and the SELinux label of the management port stay.

NOBODY_ON_22 = (
    f"port {SSH_PORT} is now answered by neither sshd nor the decoy: the firewalld step "
    f"already removed the forward of {SSH_PORT}, and sshd stays on its management port. Fix "
    f"the cause and apply again, or set move_sshd = true to hand {SSH_PORT} back to the decoy"
)
OWN_22 = (
    f"port {SSH_PORT} is no longer forwarded to the decoy (the firewalld step already removed "
    f"the forward) and stays with sshd itself, which this host's own sshd files keep on "
    f"{SSH_PORT}; our Port line for the management port stays too. Fix the cause and apply "
    f"again, or set move_sshd = true to hand {SSH_PORT} back to the decoy"
)


def _on_22_now(ctx: _Ctx) -> str:
    """What answers port 22 after a way back failed past the firewalld step."""
    return OWN_22 if ctx.own_22 else NOBODY_ON_22


def _forwards_problem(run: Runner, ours: Collection[fwledger.Rule]) -> str | None:
    found = fwcheck.forwards_of(run, SSH_PORT, ours=ours)
    if not found:
        return None
    return (
        f"port {SSH_PORT} is still forwarded by firewalld ({'; '.join(map(str, found))}) and "
        "that rule is not recorded as this configurator's, so it is not removed. While it "
        f"stands, a login on {SSH_PORT} from outside reaches the decoy, not sshd: remove the "
        "forward and apply again (direct rules and nft rules outside firewalld's "
        "configuration are not checked)"
    )


def _closed_advice(arrival: fwcheck.Arrival, adm: fwcheck.Admission) -> str:
    """For one zone that does not admit 22: what to do. Never "add ssh" to a zone bound to
    sources or one that drops or rejects (on a honeypot host that is plausibly a block list:
    adding ssh there opens the real sshd to the very sources it blocks)."""
    sides = " and ".join(adm.closed)
    head = f"zone {arrival.zone} ({arrival.why}) does not admit {SSH_PORT}/tcp in its {sides} "
    head += "configuration"
    denying = sorted({t for t in adm.targets.values() if t in fwcheck.DENYING})
    if arrival.sources or denying:
        why = (
            f"it is bound to sources ({', '.join(arrival.sources)})"
            if arrival.sources
            else f"its target is {', '.join(denying)}"
        )
        return (
            f"{head}: {why}, so management traffic arriving there will not reach "
            f"{SSH_PORT}. honeylens-setup does not recommend adding ssh to such a zone (it "
            "would open the real sshd to that traffic): you must decide"
        )
    return (
        f"{head}: add it with `firewall-cmd --permanent --zone={arrival.zone} "
        "--add-service=ssh && firewall-cmd --reload` (both configurations)"
    )


def way_back_firewall_problem(
    run: Runner, cfg: SensorConfig, ours: Collection[fwledger.Rule]
) -> str | None:
    """Validate, for the way back: why firewalld would keep the operator from sshd on 22,
    now or at its next reload or boot, or None. Both the permanent and the runtime
    configuration are read. firewalld not running passes only when it would not start at
    boot either (disabled, masked or not installed)."""
    try:
        if not _firewalld_running(run):
            state = fwcheck.unit_state(run)
            if state == "enabled":
                return (
                    "firewalld is not running but is enabled: at the next boot it loads its "
                    f"permanent zones, which may not admit {SSH_PORT}, and that cannot be read "
                    "while it is stopped. Start it (`systemctl start firewalld`) so it can be "
                    "checked, or disable it (`systemctl disable firewalld`), and apply again"
                )
            return None
        why = _forwards_problem(run, ours)
        if why:
            return why
        arrivals = management_zones(run, cfg)
        admissions = [(a, fwcheck.admission(run, a.zone, SSH_PORT)) for a in arrivals]
        denied = [d for _a, adm in admissions for d in adm.denied]
        by_policy = fwcheck.policy_denials(run, SSH_PORT)
    except fwcheck.BindingNotPermanent as exc:
        return (
            f"{exc}. The way back checks that {SSH_PORT} is admitted in the zone the interface "
            "is in now, and a reload would move it; nothing was changed"
        )
    except fwcheck.Unreadable as exc:
        return (
            f"firewalld's configuration could not be read for moving sshd back to "
            f"{SSH_PORT} ({exc}); nothing was changed"
        )
    if denied or by_policy:
        parts = []
        if denied:
            parts.append(
                f"rich rules that drop or reject {SSH_PORT}/tcp ahead of the zone's services "
                f"({'; '.join(denied)})"
            )
        if by_policy:
            parts.append(
                f"policies towards the host that drop or reject {SSH_PORT}/tcp: traffic to "
                "the host that its rules do not accept, or that one of its rules drops or "
                f"rejects, is refused there ({'; '.join(by_policy)})"
            )
        return (
            f"firewalld has {' and '.join(parts)}. Without our Port line sshd listens on "
            f"{SSH_PORT}, and those could keep you out. honeylens-setup does not change them: "
            "remove or narrow them yourself, and apply again"
        )
    closed = [(a, adm) for a, adm in admissions if adm.closed]
    if not closed:
        return None
    checked = ", ".join(a.zone for a in arrivals)
    alternative = (
        "; or set management_interfaces in sensor.toml to the interface(s) you manage this "
        "host through, so that only their zone(s) must admit it"
        if not cfg.management_interfaces
        else ""
    )
    return (
        f"firewalld would not let the way back to {SSH_PORT} through (zones checked: "
        f"{checked}; admitted means the ssh service carrying {SSH_PORT}/tcp, a port rule or "
        "target ACCEPT, in the permanent AND the runtime configuration). "
        + "; ".join(_closed_advice(a, adm) for a, adm in closed)
        + f". Without our Port line sshd listens on {SSH_PORT} only, and firewalld would drop "
        f"it: you would be locked out. honeylens-setup does not open {SSH_PORT} itself"
        + alternative
    )


def _without(ports: list[int], ours: list[int]) -> list[int] | None:
    """``ports`` (sshd -T: every file's Port lines, accumulated) minus one occurrence of each
    of ours; None when one of ours is missing (sshd does not read our drop-in)."""
    rest = list(ports)
    for p in ours:
        if p not in rest:
            return None
        rest.remove(p)
    return rest


def way_back(
    run: Runner, drop: Path, change: SshdChange
) -> tuple[SshdChange, tuple[int, ...], bool]:
    """Decided in the validate stage, before anything changes: whether our Port lines can go
    (sshd must keep port 22 without them); the change with its phase (a) text for this host,
    the ports sshd keeps without ours, and whether this host's own files already keep sshd on
    22 (then phase (a) adds nothing)."""
    ours = _dropin_lines(change.previous or "")[0]
    now = _sshd_T(run)[0]
    theirs = _without(now, ours)
    if theirs is None:
        raise RuntimeError(
            f"sshd -T lists ports {now}, without the Port lines of {drop} ({ours}): sshd does "
            "not read that file, so removing them cannot be checked"
        )
    kept = theirs or [SSH_PORT]  # no Port line anywhere else: sshd's default, 22
    if SSH_PORT not in kept:
        raise RuntimeError(
            f"without the Port lines of {drop} ({ours}) sshd would listen on {kept}, not on "
            f"{SSH_PORT}: this host's own sshd files set those ports, and honeylens-setup "
            f"moves sshd back to {SSH_PORT} only. Set move_sshd = true again; or first confirm "
            f"a login on {' or '.join(map(str, kept))} from a second terminal, and only then "
            f"remove {drop} and reload sshd"
        )
    if theirs:  # sshd already listens on 22 through this host's own files: (a) adds nothing
        widen = _sshd_text(ours)
        change = replace(change, widen=change.previous if not change.by_address else widen)
    return change, tuple(kept), bool(theirs)


def _no_forward_of_22(ctx: _Ctx) -> None:
    """The sshd step, after the firewalld step removed our forward: none may be left at all."""
    if not _firewalld_running(ctx.run):
        return
    try:
        why = _forwards_problem(ctx.run, ())
    except fwcheck.Unreadable as exc:
        why = f"firewalld's forwards could not be read ({exc})"
    if why:
        raise SshdMoveFailed(f"{why}. sshd was not changed; {_on_22_now(ctx)}")


def _kept_wrong(run: Runner, kept: list[int]) -> str | None:
    ports = _sshd_T(run)[0]
    if sorted(ports) != sorted(kept):
        return f"sshd -T lists ports {ports} without our Port lines, not {kept}"
    return None


def _move_sshd_back(ctx: _Ctx, change: SshdChange, kept: list[int]) -> None:
    """Our Port lines go: (a) 22 and ours; (b) the operator logs in on 22; (c) none of ours."""
    ours = _dropin_lines(change.previous or "")[0]
    _two_phase(
        ctx,
        drop=ctx.paths.sshd_dropin,
        previous=change.previous,
        widen=change.widen,
        final=change.final,
        p=_Phases(
            open_port=None,
            widen_rejected=f"sshd -t rejected listening on {SSH_PORT} and {ours}",
            widen_wrong=lambda: None,
            listens=lambda: _sshd_listens(ctx, SSH_PORT),
            not_listening=(
                f"sshd's own process does not listen on {SSH_PORT} (another process may)"
            ),
            probe=lambda: ctx.probe_sshd(SSH_PORT),
            no_answer=f"sshd does not answer on {SSH_PORT}",
            final_rejected=f"sshd -t rejected the configuration without the Port lines {ours}",
            final_wrong=lambda: _kept_wrong(ctx.run, kept),
            answers=lambda: _sshd_answers(ctx, SSH_PORT),
            not_answering=(
                f"sshd did not answer on {SSH_PORT} within {CHECK_DEADLINE_S:.0f} s after "
                f"the Port lines {ours} were removed"
            ),
            stopped=f"sshd stopped answering on {SSH_PORT} after the way back was confirmed",
            kept_port=ours[0],
            always_widen=False,
        ),
    )


REVERT_UNIT = "honeylens-sshd-revert"
REVERT_UNITS = (f"{REVERT_UNIT}.timer", f"{REVERT_UNIT}.service")
REVERT_AFTER_S = 120
CHECK_DEADLINE_S = 30.0  # the automatic check after arming; far below REVERT_AFTER_S


def _arm_argv(state: Path) -> list[str]:
    return [
        "systemd-run",
        f"--on-active={REVERT_AFTER_S}",
        f"--unit={REVERT_UNIT}",
        "--description=HoneyLens setup: restore sshd unless the move was confirmed",
        f"{VENV_BIN}/python",
        "-P",
        "-m",
        "honeylens.setup.sshd_revert",
        str(state),
    ]


def _within(ctx: _Ctx, test: Callable[[float], bool]) -> bool:
    """Retry ``test(remaining_seconds)`` once a second until it holds or the deadline passes."""
    deadline = ctx.clock() + CHECK_DEADLINE_S
    while True:
        remaining = deadline - ctx.clock()
        if remaining <= 0:
            return False
        if test(remaining):
            return True
        ctx.sleep(min(1.0, max(remaining, 0.0)))


def _owns(ctx: _Ctx, port: int) -> bool:
    return sshd_owns(ctx.run, port, socket_inodes=ctx.socket_inodes, net_tables=ctx.net_tables)


def _sshd_listens(ctx: _Ctx, mp: int) -> bool:
    return _within(ctx, lambda _left: _owns(ctx, mp))


def _sshd_answers(ctx: _Ctx, mp: int) -> bool:
    """Automatic and bounded: sshd's own process holds the port AND a banner comes back."""
    return _within(
        ctx,
        lambda left: _owns(ctx, mp) and ctx.sshd_banner(mp, min(5.0, left)),
    )


def _revert_outcome(ctx: _Ctx, state: Path, drop: Path, port: int = SSH_PORT) -> str:
    """The revert claimed the state first. Say "restored" only if that was observed: its
    claimed file is gone and sshd's own socket holds ``port`` (22, or the port the operator
    reaches sshd on), within the deadline. Never raises: the revert unit is acting on sshd
    right now, and an error escaping from here would be answered by a second, concurrent
    restore. Failing to observe is "not seen"."""
    reverting = state.with_suffix(".reverting")
    seen = False
    try:
        seen = _within(ctx, lambda _left: not reverting.exists() and _owns(ctx, port))
    except Exception:  # whatever went wrong, the answer is "check by hand"
        seen = False
    if seen:
        return (
            "the automatic revert restored the previous sshd configuration; "
            f"port {port} stays with sshd"
        )
    return (
        f"the automatic revert started but was not seen to finish within "
        f"{CHECK_DEADLINE_S:.0f} s; check sshd and {drop} by hand"
    )


@dataclass(frozen=True)
class _Phases:
    """The checks and words of one sshd change; ``_two_phase`` is the procedure."""

    open_port: int | None  # the port the move labels ssh_port_t and opens; None = no move
    widen_rejected: str
    widen_wrong: Callable[[], str | None]  # sshd -T on the phase (a) candidate; None = agrees
    listens: Callable[[], bool]
    not_listening: str
    probe: Callable[[], bool]
    no_answer: str
    final_rejected: str
    final_wrong: Callable[[], str | None]
    answers: Callable[[], bool]
    not_answering: str
    stopped: str
    kept_port: int  # the port the operator keeps when the change is undone
    always_widen: bool = True  # False: phase (a) is skipped when it changes nothing


def _move_sshd(
    ctx: _Ctx, *, drop: Path, previous: str | None, both: str, final: str, mp: int
) -> None:
    """The port move: (a) both ports, sshd's own pid must hold the new one; (b) the
    operator's probe; (c) the new port alone."""
    _two_phase(
        ctx,
        drop=drop,
        previous=previous,
        widen=both,
        final=final,
        p=_Phases(
            open_port=mp,
            widen_rejected=f"sshd -t rejected listening on {SSH_PORT} and {mp}",
            widen_wrong=lambda: None,
            listens=lambda: _sshd_listens(ctx, mp),
            not_listening=f"sshd's own process does not listen on {mp} (another process may)",
            probe=lambda: ctx.probe_sshd(mp),
            no_answer=f"sshd does not answer on {mp}",
            final_rejected=f"sshd -t rejected listening on {mp} alone",
            final_wrong=lambda: None,
            answers=lambda: _sshd_answers(ctx, mp),
            not_answering=(
                f"sshd did not answer on {mp} within {CHECK_DEADLINE_S:.0f} s after "
                f"{SSH_PORT} was dropped"
            ),
            stopped=f"sshd stopped answering on {mp} after the move was confirmed",
            kept_port=SSH_PORT,
        ),
    )


def _wildcard_wrong(run: Runner) -> str | None:
    """sshd -T on a candidate that must listen everywhere: only wildcard addresses, on
    every port."""
    ports, listen = _sshd_T(run)
    specific = sorted({h for h, _ in listen if not is_wildcard(h)})
    if specific:
        return f"sshd -T says sshd would listen only on {', '.join(specific)}, not everywhere"
    if {p for _, p in listen} != set(ports):
        return f"sshd -T lists ports {ports} but listens on {sorted({p for _, p in listen})}"
    return None


def _restricted_wrong(run: Runner, addresses: tuple[str, ...]) -> str | None:
    """sshd -T on the restricted candidate: exactly every chosen address on every port."""
    ports, listen = _sshd_T(run)
    want = {(a, p) for a in addresses for p in ports}
    if set(listen) != want:
        got = ", ".join(f"{h}:{p}" for h, p in sorted(set(listen)))
        return (
            f"sshd -T says sshd would listen on {got}, not exactly on the chosen addresses "
            f"({', '.join(addresses)}) on ports {ports}"
        )
    return None


def _tcp_on(ctx: _Ctx, ports: set[int]) -> tuple[list[Listener], frozenset[int]]:
    mine = sshd_inodes(ctx.run, ctx.socket_inodes)
    tcp = [ls for ls in parse_listening(ctx.net_tables()) if ls.proto == "tcp" and ls.port in ports]
    return tcp, mine


def sshd_listens_everywhere(ctx: _Ctx, ports: set[int]) -> bool:
    """Every TCP listener on ``ports`` is sshd's own, and each port has a wildcard one."""
    tcp, mine = _tcp_on(ctx, ports)
    if not mine or not all(_is_sshd(ls, mine) for ls in tcp):
        return False
    return all(any(ls.port == p and is_wildcard(ls.address) for ls in tcp) for p in ports)


def sshd_listens_only_on(ctx: _Ctx, addresses: tuple[str, ...], ports: set[int]) -> bool:
    """sshd's own sockets (root uid AND an inode of its MainPID) hold every chosen
    address:port pair, and no listener of anyone remains on a wildcard address there."""
    tcp, mine = _tcp_on(ctx, ports)
    held = {(ls.address, ls.port) for ls in tcp if _is_sshd(ls, mine)}
    if not all((a, p) in held for a in addresses for p in ports):
        return False
    return not any(is_wildcard(ls.address) for ls in tcp)


def _probe_port(ctx: _Ctx, change: SshdChange, ports: list[int]) -> int:
    """The port the operator's second session uses: the management port when sshd moves,
    otherwise the one this session came in on if sshd keeps it, else sshd's first port."""
    if change.moving:
        return ctx.cfg.management_port
    if change.reverting:
        return SSH_PORT
    if ctx.arrival_port in ports:
        return ctx.arrival_port
    return ports[0]


def _restrict_sshd(ctx: _Ctx, change: SshdChange, kept_ports: list[int] | None = None) -> None:
    """Add, change or remove our ``ListenAddress`` lines (with the move, if any), in the two
    phases of the move: (a) every address (ports of both when moving); (b) the operator logs
    in at a chosen address while sshd still listens everywhere; (c) the restriction."""
    addrs, drop, mp = change.addresses, ctx.paths.sshd_dropin, ctx.cfg.management_port
    where = ", ".join(addrs) or "every address"
    found: dict[str, list[int]] = {}

    def widen_wrong() -> str | None:
        found["ports"] = _sshd_T(ctx.run)[0]
        return _wildcard_wrong(ctx.run)

    def ports() -> list[int]:
        if "ports" not in found:
            found["ports"] = _sshd_T(ctx.run)[0]
        return found["ports"]

    def final_wrong() -> str | None:
        found["final"] = _sshd_T(ctx.run)[0]
        if change.reverting:
            wrong = _kept_wrong(ctx.run, kept_ports or [])
            if wrong:
                return wrong
        if not addrs:  # the lines go, with the move: wildcard on exactly the final ports
            return _wildcard_wrong(ctx.run)
        return _restricted_wrong(ctx.run, addrs)

    def listens() -> bool:
        return _within(ctx, lambda _left: sshd_listens_everywhere(ctx, set(ports())))

    def probe() -> bool:
        port = _probe_port(ctx, change, ports())
        return bool(ctx.probe_sshd(port, addrs))

    def answers() -> bool:
        live = set(found["final"])
        port = _probe_port(ctx, change, found["final"])
        if not addrs:  # every address again, on the final ports, as the move checks it
            return _within(
                ctx,
                lambda left: (
                    sshd_listens_everywhere(ctx, live) and ctx.sshd_banner(port, min(5.0, left))
                ),
            )
        return _within(
            ctx,
            lambda left: (
                sshd_listens_only_on(ctx, addrs, live)
                and all(ctx.sshd_banner_at(a, port, min(5.0, left)) for a in addrs)
            ),
        )

    prev_ports = _dropin_lines(change.previous or "")[0]
    if change.moving:
        kept = mp if prev_ports == [mp] else SSH_PORT  # what the revert gives back
    elif change.reverting:
        kept = prev_ports[0]  # the revert gives the moved configuration back
    else:
        kept = ctx.arrival_port or (prev_ports[0] if prev_ports else SSH_PORT)
    _two_phase(
        ctx,
        drop=drop,
        previous=change.previous,
        widen=change.widen,
        final=change.final,
        p=_Phases(
            open_port=mp if change.moving else None,
            widen_rejected="sshd -t rejected listening on every address"
            + (f" on {SSH_PORT} and {mp}" if change.moving else ""),
            widen_wrong=widen_wrong,
            listens=listens,
            not_listening="sshd's own process does not listen on every address "
            "(another process may hold a port)",
            probe=probe,
            no_answer=f"sshd does not answer at {where}",
            final_rejected=f"sshd -t rejected listening only on {where}",
            final_wrong=final_wrong,
            answers=answers,
            not_answering=(
                f"sshd did not answer on every chosen address ({where}) within "
                f"{CHECK_DEADLINE_S:.0f} s after it was restricted to them"
            ),
            stopped=f"sshd stopped answering at {where} after the change was confirmed",
            kept_port=kept,
            always_widen=False,
        ),
    )


def _two_phase(
    ctx: _Ctx, *, drop: Path, previous: str | None, widen: str | None, final: str | None, p: _Phases
) -> None:
    """(a) ``widen``: nothing is taken away; ``sshd -t``, sshd -T agrees, reload, sshd holds
    what it should; (b) ``p.probe``, the operator's check, while (a) is live and nothing is
    armed; (c) arm the independent revert, write ``final``, check automatically within
    CHECK_DEADLINE_S, then CLAIM the revert state. Whoever renames the state file first acts:
    if the revert got there first, the change failed. Phases (b) and (c) are skipped when
    ``final`` takes nothing away from ``widen``."""
    run = ctx.run
    state = ctx.paths.sshd_revert_state
    claimed = state.with_suffix(".claimed")
    for leftover in (state, claimed, state.with_suffix(".reverting")):
        if leftover.exists():
            raise SshdMoveFailed(
                f"an earlier sshd revert is unfinished ({leftover}); check sshd and remove the "
                "file by hand"
            )
    prev_mode = stat.S_IMODE(drop.lstat().st_mode) if previous is not None else 0o600
    reloaded = False
    armed = False
    lost = False  # the revert unit claimed the state first: it restores, this process must not

    def stop_units() -> None:
        run.run(["systemctl", "stop", *REVERT_UNITS], check=False)

    def put(text: str | None) -> None:
        if text is None:
            drop.unlink(missing_ok=True)
        else:
            write_file(drop, text, mode=0o600, group="root", chown=ctx.chown)

    def restore(reason: str) -> SshdMoveFailed:
        nonlocal lost
        notes = [reason]
        if lost:
            notes.append(f"the automatic revert is restoring sshd; check sshd and {drop} by hand")
            return SshdMoveFailed("; ".join(notes))
        try:
            if armed:
                try:
                    state.rename(claimed)
                except FileNotFoundError:
                    lost = True
                    notes.append(_revert_outcome(ctx, state, drop, p.kept_port))
                    return SshdMoveFailed("; ".join(notes))
            if previous is None:
                drop.unlink(missing_ok=True)
            else:
                write_file(drop, previous, mode=prev_mode, group="root", chown=ctx.chown)
            if reloaded:
                # reload alone fails on an sshd that died after the last reload
                run.run(["systemctl", "reload-or-restart", "sshd"])
            if armed:
                stop_units()
                claimed.unlink(missing_ok=True)
        except BaseException as exc:  # the operator must hear that the revert itself failed
            notes.append(
                f"REVERT FAILED, check {drop} and sshd by hand (an armed {REVERT_UNIT} timer "
                f"retries within {REVERT_AFTER_S} s unless its state was claimed): {exc!r}"
            )
        else:
            notes.append(
                f"previous sshd configuration restored; port {p.kept_port} stays with sshd"
            )
        return SshdMoveFailed("; ".join(notes))

    def check() -> bool:
        return run.run(["sshd", "-t"], check=False).rc == 0

    try:
        # ---- (a) take nothing away: both ports, every address
        if p.always_widen or widen != previous:
            put(widen)
            if p.open_port is not None:
                mp = p.open_port
                got = run.run(
                    ["semanage", "port", "-a", "-t", "ssh_port_t", "-p", "tcp", str(mp)],
                    check=False,
                )
                if got.rc != 0 and "already defined" not in got.err:
                    raise restore(f"semanage could not label {mp} ssh_port_t: {got.err.strip()}")
                if _firewalld_running(run):
                    if ctx.move_zones is None:
                        raise restore(
                            "firewalld was not running when its zones were read and runs now; "
                            "apply again"
                        )
                    for zone in ctx.move_zones:  # every zone management traffic arrives in
                        run.run(
                            [
                                "firewall-cmd",
                                "--permanent",
                                f"--zone={zone}",
                                f"--add-port={mp}/tcp",
                            ]
                        )
                    run.run(["firewall-cmd", "--reload"])
            if not check():
                raise restore(p.widen_rejected)
            wrong = p.widen_wrong()
            if wrong:
                raise restore(wrong)
            reloaded = True  # before the call: a reload can signal sshd and still return non-zero
            run.run(["systemctl", "reload", "sshd"])
            if not p.listens():
                raise restore(p.not_listening)
        if final == widen:
            return  # nothing is taken away: no operator check, nothing to arm
        # ---- (b) the operator's check: may wait for a human; (a) is live, nothing armed
        if not p.probe():
            raise restore(p.no_answer)
        # ---- (c) automatic and bounded from arm to claim
        stop_units()  # a stale elapsed transient unit would block systemd-run
        run.run(["systemctl", "reset-failed", *REVERT_UNITS], check=False)
        sshd_revert.save(
            state, dropin=drop, previous=previous, mode=prev_mode, root_uid=ctx.paths.root_uid
        )
        armed = True  # before the call: systemd-run may have created the timer and failed after
        run.run(_arm_argv(state))
        put(final)
        if not check():
            raise restore(p.final_rejected)
        wrong = p.final_wrong()
        if wrong:
            raise restore(wrong)
        reloaded = True
        run.run(["systemctl", "reload", "sshd"])
        if not p.answers():
            raise restore(p.not_answering)
        try:
            state.rename(claimed)
        except FileNotFoundError:
            lost = True
            raise SshdMoveFailed(
                "the move was not confirmed in time; "
                + _revert_outcome(ctx, state, drop, p.kept_port)
            ) from None
        armed = False
        stop_units()
        claimed.unlink(missing_ok=True)
        if not p.answers():
            raise restore(p.stopped)
    except SshdMoveFailed:
        raise
    except Exception as exc:
        raise restore(str(exc)) from exc
    except BaseException:
        restore("interrupted")
        raise


_HANDLERS: dict[str, Callable[[_Ctx, list[Step]], None]] = {
    "subuid": _subuid,
    "linger": _linger,
    "postgresql": _postgresql,
    "migrate": _literal,
    "images": _images,
    "files": _files,
    "firewalld": _firewalld,
    "sshd": _sshd,
    "start": _start,
}


# ------------------------------------------------------------------ entry point


def run(
    cfg: SensorConfig,
    *,
    version: str,
    run: Runner,
    probe_sshd: SshdProbe,
    rng: Any,
    paths: Paths = Paths(),  # noqa: B008 — frozen, immutable default
    chown: Callable[..., Any] = shutil.chown,
    sshd_banner: Callable[[int, float], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    socket_inodes: SocketInodes = proc_socket_inodes,
    net_tables: NetTables = proc_net_tables,
    interfaces: Callable[[], frozenset[str]] = netif.host_interfaces,
    arrival: Callable[[], tuple[str, int] | None] | None = None,
    arrival_hint: str | None = None,
    attended: bool = False,
    sshd_banner_at: Callable[[str, int, float], bool] = banner_probe,
    adopt_database: bool = False,
) -> list[str]:
    """Bring the host to what ``cfg`` describes. Raises :class:`StepFailed` at the first
    failure (:class:`SshdMoveFailed` for the sshd move), with nothing later run. Returns the
    non-fatal findings (for example, sshd still on port 22 after the move because another of
    its files sets ``Port 22``): applied, but not as the plan intended.

    ``probe_sshd(port)`` (see :data:`SshdProbe`) decides whether port 22 may be taken from
    the real sshd. It must return True only if an ``SSH-2.0-`` banner was read from ``port``
    on the host's non-loopback management address AND, when a human is at the terminal, the
    operator confirmed a second session on the new port. A probe that only connects to
    loopback is not enough: it passes while an upstream firewall blocks the port.

    With ``management_interfaces``, their addresses are resolved here, and the sshd change is
    decided before anything is applied: it is refused when the operator's own sshd files
    have ``ListenAddress`` lines, when this session provably arrives on another address
    (``arrival()``, the session's socket; ``arrival_hint``, SSH_CONNECTION), and, unless
    ``attended`` (someone at a terminal confirms the second login), when the arrival
    address is unknown. ``probe_sshd(port, addresses)`` is then called with the chosen
    addresses, and ``sshd_banner_at(address, port, timeout)`` checks each of them.

    Before anything changes it also refuses the quadlets or units the service account has of
    its own (:func:`foreign_units_problem`) and, unless ``adopt_database``, a database role or
    database another install created (:func:`existing_database_problem`)."""
    with _step("validate"):
        why = secrets_problem(paths) or foreign_units_problem(paths)
        if why:
            raise RuntimeError(why)
        if not paths.secrets.exists() and not adopt_database:
            why = existing_database_problem(run, paths)
            if why:
                raise RuntimeError(why)
        listening = host_listening(
            cfg,
            parse_listening(net_tables()),
            sshd_sockets=sshd_inodes(run, socket_inodes),
            service_uid=_service_uid(paths),
        )
        host_ifaces = interfaces() if cfg.management_interfaces else frozenset()
        ledger = Ledger(
            paths.firewall_ledger,
            set(fwledger.load(paths.firewall_ledger, root_uid=paths.root_uid)),
        )
    problems = validate(cfg, listening=listening, interfaces=host_ifaces)
    if problems:
        raise StepFailed("validate", "; ".join(problems))
    arrived: tuple[str, int] | None = None
    with _step("validate"):
        by_iface = netif.addresses(run, cfg.management_interfaces)
        change = sshd_change(cfg, paths.sshd_dropin, netif.flat(by_iface))
        kept: tuple[int, ...] = ()
        own_22 = False
        zones: tuple[str, ...] | None = None
        if change.needed and change.moving:
            zones = _move_zones_for_apply(run, cfg)
        if change.needed and change.reverting:
            change, kept, own_22 = way_back(run, paths.sshd_dropin, change)
            why = way_back_firewall_problem(run, cfg, ledger.rules)
            if why:
                raise RuntimeError(why)
        if change.needed and change.by_address:
            why = operator_listen_problem(run, change)
            if why:
                raise RuntimeError(why)
            if change.addresses:
                find = arrival or (
                    lambda: session_arrival(run, socket_inodes=socket_inodes, net_tables=net_tables)
                )
                arrived = find()
                why = arrival_problem(
                    change, arrived[0] if arrived else None, arrival_hint, attended=attended
                )
                if why:
                    raise RuntimeError(why)
    with _step("identity"):
        identity.ensure(
            cfg,
            state_dir=paths.state,
            secrets_path=paths.secrets,
            rng=rng,
            run=run,
            chown=chown,
            before_secrets_append=lambda: mark_restart(paths, chown, {SETTINGS}),
        )
        secrets = read_env(paths.secrets)
    with _step("plan"):
        plan = render.plan(cfg, version=version, secrets=secrets, paths=paths, addresses=by_iface)
        missing = [
            str(p)
            for p, text in plan.files.items()
            if GENERATED in text or render.RESOLVED_WHEN_APPLYING in text
        ]
        if missing:
            raise RuntimeError(f"a value is still {GENERATED} in: {', '.join(missing)}")
    ctx = _Ctx(
        cfg,
        version,
        run,
        probe_sshd,
        paths,
        chown,
        plan,
        secrets,
        sshd_banner=sshd_banner or _default_banner,
        clock=clock,
        sleep=sleep,
        socket_inodes=socket_inodes,
        net_tables=net_tables,
        sshd=change,
        ledger=ledger,
        arrival_port=arrived[1] if arrived else None,
        sshd_banner_at=sshd_banner_at,
        kept_ports=kept,
        own_22=own_22,
        move_zones=zones,
    )
    for kind in ORDER[1:]:
        steps = [s for s in plan.steps if s.kind == kind]
        if not steps:
            continue
        with _step(kind):
            _HANDLERS[kind](ctx, steps)
    return ctx.findings
