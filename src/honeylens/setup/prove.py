"""Proof: show the operator that the configured sensor works, instead of inferring it.

"No failed units" is not proof. Units have sat in a restart loop in state ``deactivating``,
invisible to ``systemctl --failed``, and a decoy has run for weeks storing nothing because its
ingest was missing. So this counts running containers against the configured set, probes
every port, and checks that the probe arrived in the event store.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path

from honeylens.honeypots.manifest import BY_NAME, get
from honeylens.setup import apply, build, netif, render
from honeylens.setup.model import SensorConfig
from honeylens.setup.render import API_PORT, DB_NAME, SERVICE_USER, host_units
from honeylens.setup.runner import Runner

PORT_BUDGET = 60.0  # seconds for probing ports AND the event poll when they answer at once
EVENT_FLOOR = 20.0  # seconds the event poll gets at least after the last port began answering
WORST_CASE = PORT_BUDGET + EVENT_FLOOR  # plus the duration of one event query
POLL_INTERVAL = 2.0
CONNECT_TIMEOUT = 3.0
PROBE_BYTES = (
    b"GET / HTTP/1.0\r\n\r\n"  # harmless; measured 2026-11-21 to be stored by 31 of 44 decoys
)


@dataclass(frozen=True)
class Row:
    decoy: str
    running: bool
    port_answers: bool | None  # None: UDP, a port that cannot be said to "answer"
    # None: this decoy does not log the generic probe (NOT_PROVABLE_BY_GENERIC_PROBE).
    event_stored: bool | None

    @property
    def proven(self) -> bool:
        """Every cell true (or n/a for UDP). A not-provable decoy is never "proven"."""
        return self.running and self.event_stored is True and self.port_answers is not False

    @property
    def acceptable(self) -> bool:
        if self.event_stored is None and self.decoy in NOT_PROVABLE_BY_GENERIC_PROBE:
            return self.running and self.port_answers is not False
        return self.proven


class ProofUnavailable(Exception):
    """The proof could not be taken (podman or the database failed). That is not a result:
    "nothing is running" and "no event stored" would be claims, and this is the absence of one."""


class UnknownSource(Exception):
    """The code does not tell which ``sensor_events.source`` this decoy writes."""

    def __init__(self, decoy: str) -> None:
        super().__init__(decoy)
        self.decoy = decoy

    def __str__(self) -> str:
        return f"no known sensor_events.source for decoy {self.decoy!r}"


# decoy -> the `source` values its rows carry in sensor_events (None: cannot be told apart).
#
# - BaseHoneypot decoys and hp_nginx call honeypots._base.log_event(PROTOCOL, ...), which
#   writes source=f"honeypot-{protocol}"; s7comm is Cotp102Honeypot with PROTOCOL "s7comm".
# - netscaler / sharepoint / cms call sink.build_record(source=<name>) directly.
# - fortigate: ingest/fortigate.py stores "fortigate-honeypot"; paloalto: ingest/paloalto.py
#   picks one of three values by event (login pages -> paloalto-honeypot, CAPTIVE_* ->
#   paloalto-captive-honeypot, SSH -> paloalto-ssh-honeypot).
# - `honeypot` (monolith) and `wago` write flat legacy lines without a source, which the
#   ingest stores as "honeypotng"; `k8s` does too, or "honeypot_k8s" when the protocol text
#   names k8s. The destination port tells them apart (see PORT_FREE below).
# - `llm` and `llm-tls` run one module and both store "llm-honeypot"; again by port.
_PLAIN = (
    "adb afp bacnet cassandra checkpoint cldap dahua dnp3 elasticsearch enip express fins fox ftp http iec104 "
    "javarmi ldap memcached modbus mqtt mysql opcua oracle postgres profinet rdp redis rsync "
    "s7comm smb smtp ssh telnet vnc nginx"
).split()

SOURCES: dict[str, tuple[str, ...] | None] = {
    **{name: (f"honeypot-{name}",) for name in _PLAIN},
    "netscaler": ("netscaler",),
    "sharepoint": ("sharepoint",),
    "cms": ("cms",),
    "collector": ("honeypot-collector",),
    "fortigate": ("fortigate-honeypot",),
    "paloalto": ("paloalto-honeypot", "paloalto-captive-honeypot"),
    "paloalto-ssh": ("paloalto-ssh-honeypot",),
    "llm": ("llm-honeypot",),
    "llm-tls": ("llm-honeypot",),
    "honeypot": ("honeypotng",),
    "k8s": ("honeypotng", "honeypot_k8s"),
    "wago": ("honeypotng",),
}

# Decoys matched WITHOUT a port. The stored `dst_port` is normally the protocol port: the event
# carries the bound port and `sink.public_port` (HONEYLENS_PORT_MAP, set from the manifest)
# translates it before the ingest copies it into the column. profinet and fox log some events
# with no dst_port at all, which the ingest stores as 0, so a port filter would fail a decoy
# that works.
PORT_FREE = frozenset({"profinet", "fox"})

# Stored dst_port values that differ from `Honeypot.ports`; the MEASURED value wins.
# fortigate rows were stored with dst_port 443, not 10443/20443 (2026-11-21, real sensor);
# the manifest ports are kept as well. `sharepoint` was not deployed on the measured host:
# its mapping is derived from the code and is unmeasured.
EXTRA_STORED_PORTS: dict[str, tuple[int, ...]] = {"fortigate": (443,)}

# Decoys measured on 2026-11-21 (rootless podman + pasta, 44 decoys running) NOT to store a row
# for the generic probe (TLS attempt, plaintext fallback, `GET / HTTP/1.0`). They must still be
# running and (TCP) accepting, but their event cell is n/a, never "yes".
NOT_PROVABLE_BY_GENERIC_PROBE = frozenset(
    {
        "adb", "afp", "cassandra", "dahua", "ldap", "mysql", "postgres", "smb", "telnet",
        "paloalto-ssh", "llm", "llm-tls",
    }
)  # fmt: skip


def stored_ports(decoy: str) -> frozenset[int]:
    return frozenset(get(decoy).ports) | frozenset(EXTRA_STORED_PORTS.get(decoy, ()))


# ------------------------------------------------------------------ default callables


def _exchange(conn: socket.socket, left: Callable[[], float]) -> None:
    conn.settimeout(left())
    conn.sendall(PROBE_BYTES)
    try:
        conn.settimeout(left())
        conn.recv(64)
    except OSError:
        pass  # the request was sent; a decoy that stays silent is still a decoy that accepted


def _tcp_connect(address: str, port: int, timeout: float, source: str) -> bool:
    """True as soon as a TCP connection was accepted, False only when none was. What follows
    serves only to make the decoy log something: a TLS handshake (no verification) within
    half of the time left, then, if time remains, a plaintext connection; each sends the
    request line and reads up to 64 bytes. A decoy that accepts and stays silent still
    answered. The whole call takes at most about ``timeout`` seconds."""
    end = time.monotonic() + timeout

    def left() -> float:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("probe time used up")
        return remaining

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # nosec B501 — a probe of our own decoys, nothing is trusted
    try:
        raw = socket.create_connection((address, port), timeout=left(), source_address=(source, 0))
    except OSError:
        return False
    tls_end = time.monotonic() + (end - time.monotonic()) / 2  # the rest is plaintext's share

    def tls_left() -> float:
        remaining = min(tls_end, end) - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("TLS share used up")
        return remaining

    try:
        raw.settimeout(tls_left())
        with ctx.wrap_socket(raw, server_hostname=None) as tls:
            _exchange(tls, tls_left)
        return True
    except (OSError, ssl.SSLError):
        raw.close()
    try:
        with socket.create_connection(
            (address, port), timeout=left(), source_address=(source, 0)
        ) as plain:
            _exchange(plain, left)
    except OSError:
        pass  # no time left, or the decoy dropped the second connection: it accepted the first
    return True


def _udp_send(address: str, port: int, source: str) -> bool | None:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        try:
            s.bind((source, 0))
            s.sendto(PROBE_BYTES, (address, port))
        except OSError:
            pass
    return None


def _probe_address(address: str) -> str:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError(f"not an IP address: {address!r}") from None
    if ip.is_loopback or ip.is_unspecified:
        raise ValueError(
            f"probe address {address} is loopback/unspecified; use the host's own address"
        )
    return str(ip)


def tcp_udp_probe(address: str) -> Callable[[int, str, float], bool | None]:
    """Probe ``address`` FROM ``address`` (the client socket is bound to it, so the source the
    decoy sees is the one ``event_query`` looks for). TCP returns whether a connection was
    accepted; UDP sends one datagram and returns None. Loopback is refused: a decoy sees the
    source address, and loopback traffic is filtered as the sensor's own."""
    address = _probe_address(address)

    def connect(port: int, transport: str, timeout: float = CONNECT_TIMEOUT) -> bool | None:
        if transport == "udp":
            return _udp_send(address, port, address)
        return _tcp_connect(address, port, timeout, address)

    return connect


# The probe is the conjunction source + destination port + source address + time. The source
# address is link-local OR the probe address: measured 2026-11-21 on a rootless-podman/pasta
# sensor, every stored row for a probe sent from the host's LAN address had a source in
# 169.254.0.0/16, never the host's own address (pasta presents host-originated traffic that
# way). A link-local source cannot arrive from the internet, so a stranger still cannot satisfy
# the proof. `source_class` is deliberately not filtered: the ingest MARKS the host's own
# traffic (intelligence/source_class.py), it does not drop it.
_SQL = (
    "SELECT DISTINCT source, coalesce(dst_port, 0) FROM sensor_events "
    "WHERE source = ANY (string_to_array(:'sources', ',')) "
    "AND (src_ip <<= '169.254.0.0/16'::inet OR src_ip = :'probe_ip'::inet) "
    "AND timestamp > to_timestamp(:'since'::double precision);\n"
)


def event_query(run: Runner, *, probe_address: str) -> Callable[[Collection[str], float], set[str]]:
    """One psql call per round, as OS user ``postgres`` (peer auth, no password), returning the
    (source, dst_port) pairs stored since ``since``; the decoys they belong to come back as a
    set. Values travel as psql variables and the SQL is a constant on stdin. Names are checked
    against the manifest and the address is parsed before either reaches psql."""
    try:
        probe_ip = str(ipaddress.ip_address(probe_address))
    except ValueError:
        raise ValueError(f"not an IP address: {probe_address!r}") from None

    def query(decoys: Collection[str], since: float) -> set[str]:
        sources: set[str] = set()
        for decoy in decoys:
            get(decoy)  # KeyError for a name that is not a manifest decoy
            known = SOURCES.get(decoy)
            if not known:
                raise UnknownSource(decoy)
            sources.update(known)
        if not sources:
            return set()
        result = run.run(
            [
                "psql", "-X", "-At", "-d", DB_NAME,
                "-v", "ON_ERROR_STOP=1",
                "-v", f"sources={','.join(sorted(sources))}",
                "-v", f"probe_ip={probe_ip}",
                "-v", f"since={since!r}",
            ],
            as_user="postgres",
            input=_SQL,
            check=False,
        )  # fmt: skip
        if result.rc != 0:
            raise ProofUnavailable(f"event store query failed: {result.err.strip()[-300:]}")
        pairs: set[tuple[str, int]] = set()
        for line in result.out.splitlines():
            src, _, text = line.partition("|")
            if src and text.strip().lstrip("-").isdigit():
                pairs.add((src, int(text)))
        hit: set[str] = set()
        for decoy in decoys:
            ports = stored_ports(decoy)
            for src, port in pairs:
                if src in (SOURCES[decoy] or ()) and (decoy in PORT_FREE or port in ports):
                    hit.add(decoy)
        return hit

    return query


# ------------------------------------------------------------------------------ checks


def _running(run: Runner) -> set[str]:
    res = run.run(["podman", "ps", "--format", "{{.Names}}"], as_user=SERVICE_USER, check=False)
    if res.rc != 0:
        raise ProofUnavailable(f"podman ps failed (rc={res.rc}): {res.err.strip()[-300:]}")
    return {line.strip() for line in res.out.splitlines() if line.strip()}


def check(
    cfg: SensorConfig,
    *,
    run: Runner,
    connect: Callable[[int, str, float], bool | None],
    query: Callable[[Collection[str], float], set[str]],
    now: Callable[[], float] = time.time,
    wait: Callable[[float], None] = time.sleep,
) -> list[Row]:
    """Probe every port, then poll the event store.

    Ports: one probe each, then a TCP port of a running decoy that did not accept is retried
    every ``POLL_INTERVAL`` (a container counts as started before the decoy inside listens).
    No probe starts after ``PORT_BUDGET`` and each is capped by the time left. Events: polled
    until ``PORT_BUDGET`` after the start, and at least ``EVENT_FLOOR`` after the last port
    began answering, because the ingest is asynchronous. Worst case 80 s in all, plus one
    event query."""
    names = _running(run)
    since = now()
    port_deadline = since + PORT_BUDGET
    last_answer = since
    answers: dict[str, list[bool | None]] = {
        d: [False] * len(BY_NAME[d].port_map) for d in cfg.decoys
    }
    todo = [(d, i) for d in cfg.decoys for i in range(len(BY_NAME[d].port_map))]
    while todo:
        for d, i in todo:  # every port, no short-circuit
            left = port_deadline - now()
            if left <= 0:
                break
            hp = BY_NAME[d]
            got = connect(hp.port_map[i][0], hp.transport, min(CONNECT_TIMEOUT, left))
            if got is True:
                last_answer = now()
            answers[d][i] = got
        todo = [
            (d, i)
            for d, got_all in answers.items()
            if BY_NAME[d].unit in names and not BY_NAME[d].udp
            for i, a in enumerate(got_all)
            if a is not True
        ]
        left = port_deadline - now()
        if not todo or left <= 0:
            break
        wait(min(POLL_INTERVAL, left))
    partial: list[tuple[str, bool, bool | None]] = []
    for decoy in cfg.decoys:
        hp = BY_NAME[decoy]
        port: bool | None = None if hp.udp else all(a is True for a in answers[decoy])
        partial.append((decoy, hp.unit in names, port))

    stored: dict[str, bool | None] = {
        d: None for d, _, _ in partial if d in NOT_PROVABLE_BY_GENERIC_PROBE
    }
    pending = [d for d, running, _ in partial if running and d not in NOT_PROVABLE_BY_GENERIC_PROBE]
    deadline = max(port_deadline, last_answer + EVENT_FLOOR)
    while pending:
        try:
            hit = query(list(pending), since)
        except UnknownSource as exc:
            stored[exc.decoy] = False
            pending.remove(exc.decoy)
            continue
        for decoy in hit:
            stored[decoy] = True
        pending = [d for d in pending if d not in hit]
        if not pending or now() >= deadline:
            break
        wait(min(POLL_INTERVAL, deadline - now()))
    return [Row(d, r, p, stored.get(d, False)) for d, r, p in partial]


def extra_containers(cfg: SensorConfig, run: Runner) -> list[str]:
    """Containers that run but are not configured, sorted."""
    configured = {BY_NAME[d].unit for d in cfg.decoys}
    return sorted(_running(run) - configured)


# ------------------------------------------------------------------------ host units

# Longer than the longest RestartSec of a host unit (15 s), so a unit in a restart loop
# restarts at least once between the two readings.
STABLE_INTERVAL = 20.0
TTL_UNIT = "honeylens-ttl-deception.service"


@dataclass(frozen=True)
class HostRow:
    unit: str
    active: bool
    stable: bool | None  # None: a timer, which has no restart count

    @property
    def ok(self) -> bool:
        return self.active and self.stable is not False


def _host_units(cfg: SensorConfig) -> list[tuple[str, bool]]:
    """(unit, is a root unit) for every host unit this configuration enables."""
    units = [(u, False) for u in host_units(cfg)]
    if cfg.features.ttl_deception:
        units.append((TTL_UNIT, True))
    return units


def _show(run: Runner, unit: str, system: bool) -> dict[str, str]:
    scope = [] if system else ["--user"]
    argv = ["systemctl", *scope, "show", "-p", "ActiveState", "-p", "NRestarts", unit]
    res = run.run(argv, as_user=None if system else SERVICE_USER, check=False)
    if res.rc != 0:
        raise ProofUnavailable(f"systemctl show {unit} failed (rc={res.rc})")
    out: dict[str, str] = {}
    for line in res.out.splitlines():  # key=value, in systemd's order, not the -p order
        key, sep, value = line.partition("=")
        if sep:
            out[key] = value
    return out


def retired_row(cfg: SensorConfig, *, run: Runner, paths: render.Paths) -> tuple[str, bool]:
    """None of our units of features this configuration does not use is running."""
    running = [
        unit
        for unit, root in apply.retired_units(paths, cfg)
        if _show(run, unit, root).get("ActiveState") in ("active", "activating", "reloading")
    ]
    if running:
        return (f"units of features not configured are stopped ({', '.join(running)})", False)
    return ("units of features not configured are stopped", True)


def build_row(*, installed: str, applied: Path) -> tuple[str, bool]:
    """Whether the build the units were last restarted onto (``applied``, written by a
    complete apply) is the build installed now. After ``dnf upgrade`` and before the next
    complete apply the processes still run the old code and images: NO."""
    try:
        got = build.recorded(applied)
    except (OSError, RuntimeError) as exc:
        return (f"running build is the installed build {installed} ({exc})", False)
    if got == installed:
        return (f"running build is the installed build {installed}", True)
    return (f"running build is the installed build {installed} (applied: {got or 'none'})", False)


def host_snapshot(cfg: SensorConfig, *, run: Runner) -> dict[str, dict[str, str]]:
    return {u: _show(run, u, system) for u, system in _host_units(cfg)}


def host_rows(
    cfg: SensorConfig, *, run: Runner, before: dict[str, dict[str, str]]
) -> list[HostRow]:
    """Compare a reading taken now with ``before``: active now, and NRestarts unchanged (a
    lifetime counter: its value says nothing, its growth says the unit is looping)."""
    rows = []
    for unit, system in _host_units(cfg):
        now = _show(run, unit, system)
        old = before.get(unit, {})
        stable: bool | None = None
        if "NRestarts" in now or "NRestarts" in old:
            stable = (
                old.get("NRestarts") == now.get("NRestarts") and now.get("NRestarts") is not None
            )
        rows.append(HostRow(unit, now.get("ActiveState") == "active", stable))
    return rows


def host_check(
    cfg: SensorConfig, *, run: Runner, wait: Callable[[float], None] = time.sleep
) -> list[HostRow]:
    before = host_snapshot(cfg, run=run)
    wait(STABLE_INTERVAL)
    return host_rows(cfg, run=run, before=before)


def host_ok(rows: list[HostRow]) -> bool:
    return all(r.ok for r in rows)


def host_table(rows: list[HostRow]) -> str:
    width = max([len("host unit"), *(len(r.unit) for r in rows)])
    fmt = f"{{:<{width}}}  {{:<8}}{{}}"
    lines = [fmt.format("host unit", "active", "stable")]
    lines += [fmt.format(r.unit, _cell(r.active), _cell(r.stable)) for r in rows]
    return "\n".join(lines)


def ok(rows: list[Row], *, configured: int) -> bool:
    """Every row proven. An empty list is not ok when decoys are configured (``configured``)."""
    if configured and not rows:
        return False
    return all(r.acceptable for r in rows)


def _cell(value: bool | None) -> str:
    return "n/a" if value is None else ("yes" if value else "NO")


def table(rows: list[Row]) -> str:
    width = max([len("decoy"), *(len(r.decoy) for r in rows)])
    fmt = f"{{:<{width}}}  {{:<8}}{{:<6}}{{}}"
    lines = [fmt.format("decoy", "running", "port", "event")]
    for r in rows:
        lines.append(
            fmt.format(r.decoy, _cell(r.running), _cell(r.port_answers), _cell(r.event_stored))
        )
    proven = sum(1 for r in rows if r.proven)
    unprovable = sum(
        1 for r in rows if r.event_stored is None and r.acceptable
    )  # running, answering, but no event expected
    lines.append(
        f"{proven} of {len(rows)} decoys proven, "
        f"{unprovable} running but not provable by the generic probe"
    )
    return "\n".join(lines)


def sshd_row(
    cfg: SensorConfig,
    *,
    run: Runner,
    socket_inodes: apply.SocketInodes,
    net_tables: apply.NetTables = apply.proc_net_tables,
) -> tuple[str, bool] | None:
    """Whether sshd still owns the management port; None when sshd was not moved. Unreadable
    or unexpected /proc/net input is not an answer: it raises ProofUnavailable."""
    if not apply._moving(cfg):
        return None
    port = cfg.management_port
    try:
        owns = apply.sshd_owns(run, port, socket_inodes=socket_inodes, net_tables=net_tables)
    except (OSError, apply.UnexpectedProcNet) as exc:
        raise ProofUnavailable(f"could not read the host's listeners: {exc}") from exc
    return (f"sshd owns management port {port}", owns)


def sshd_port_22_rows(
    cfg: SensorConfig,
    *,
    run: Runner,
    drop: Path,
    socket_inodes: apply.SocketInodes,
    net_tables: apply.NetTables = apply.proc_net_tables,
    banner: Callable[[str, int], bool],
    address: str,
) -> list[tuple[str, bool]]:
    """Port 22, from sshd's own sockets.

    Moved (``moves_sshd``): no socket on 22 is sshd's, whoever else holds one (a ``Port 22``
    in another of its files keeps it there: Port lines add up).

    Not moved: decided first from OUR drop-in. Port lines still in it mean an earlier move
    was not undone: NO. Otherwise sshd's own configuration (``sshd -T``) says whether 22 is
    sshd's at all; where it is not (this host's files put sshd elsewhere) no claim is made,
    and an ``sshd -T`` that fails makes no claim either unless our drop-in exists. Where it is,
    sshd holds 22 and a banner comes back at each address sshd is meant to listen on 22: the
    specific ones ``sshd -T`` lists (ours or the operator's ListenAddress), and ``address``
    (the management address) where it listens everywhere."""
    port = apply.SSH_PORT
    try:
        ours = drop.read_text(encoding="utf-8") if drop.exists() else None
        if apply._moving(cfg):
            holds = apply.sshd_holds(run, port, socket_inodes=socket_inodes, net_tables=net_tables)
            return [(f"sshd off port {port}", not holds)]
    except (OSError, ValueError) as exc:
        raise ProofUnavailable(f"could not read sshd's drop-in or listeners: {exc}") from exc
    if ours is not None and apply._dropin_lines(ours)[0]:
        return [
            (f"sshd answers on {port}", False),
            (f"no Port line left in {drop} (an earlier move is not undone)", False),
        ]
    try:
        ports, listen = apply._sshd_T(run)
    except (RuntimeError, ValueError) as exc:
        if ours is None:
            return []  # never touched by us: no claim about this host's own sshd
        raise ProofUnavailable(f"could not read sshd's configuration: {exc}") from exc
    on_22 = [h for h, p in listen if p == port]
    if port not in ports and not on_22:
        return []
    targets = sorted({h for h in on_22 if not apply.is_wildcard(h)})
    if not on_22 or any(apply.is_wildcard(h) for h in on_22):
        targets.append(address)
    try:
        holds = apply.sshd_holds(run, port, socket_inodes=socket_inodes, net_tables=net_tables)
    except (OSError, ValueError) as exc:
        raise ProofUnavailable(f"could not read the host's listeners: {exc}") from exc
    return [(f"sshd answers on {port}", holds and all(banner(a, port) for a in targets))]


# ------------------------------------------------------------------ management interfaces


def tcp_answers(address: str, port: int, timeout: float) -> bool:
    """A TCP connection to ``address:port`` was accepted."""
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def management_rows(
    cfg: SensorConfig,
    *,
    run: Runner,
    socket_inodes: apply.SocketInodes,
    net_tables: apply.NetTables = apply.proc_net_tables,
    service_uid: int,
    api_answers: Callable[[str, int, float], bool] = tcp_answers,
) -> list[tuple[str, bool]]:
    """With management interfaces: the API answers on each of their addresses and its
    sockets (the service account's, on the API port) hold no wildcard address; sshd's own
    sockets (root uid AND an inode of its MainPID) hold each address and no wildcard. The
    addresses are resolved now, as apply resolved them. Empty without interfaces."""
    if not cfg.management_interfaces:
        return []
    try:
        addrs = netif.flat(netif.addresses(run, cfg.management_interfaces))
        listeners = [ls for ls in apply.parse_listening(net_tables()) if ls.proto == "tcp"]
        mine = apply.sshd_inodes(run, socket_inodes)
    except (OSError, ValueError) as exc:
        raise ProofUnavailable(
            f"could not read the management addresses or listeners: {exc}"
        ) from exc
    api = [ls for ls in listeners if ls.port == API_PORT and ls.uid == service_uid]
    sshd = [ls for ls in listeners if apply._is_sshd(ls, mine)]
    rows = [
        (
            f"API answers on {a}:{API_PORT}",
            any(ls.address == a for ls in api) and api_answers(a, API_PORT, CONNECT_TIMEOUT),
        )
        for a in addrs
    ]
    rows.append(
        (
            f"API listens on no wildcard address ({API_PORT})",
            not any(apply.is_wildcard(ls.address) for ls in api),
        )
    )
    rows += [(f"sshd listens on {a}", any(ls.address == a for ls in sshd)) for a in addrs]
    rows.append(
        ("sshd listens on no wildcard address", bool(sshd) and not any(
            apply.is_wildcard(ls.address) for ls in sshd))
    )  # fmt: skip
    return rows
