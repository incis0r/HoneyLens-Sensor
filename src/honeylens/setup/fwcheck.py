"""Read-only questions to firewalld that decide whether sshd may go back to port 22.

Every answer is parsed strictly: output in a shape not described here, or a non-zero exit,
raises :class:`Unreadable` (the caller refuses), never "nothing found". Each question is
asked of BOTH configurations, the permanent one (what the next reload or boot loads) and
the runtime one (what filters now), and each side is read on its own, every query of one
side with or without ``--permanent`` alike. Only firewalld's own configuration is read:
direct rules and nft rules added outside firewalld are not checked.

Output shapes assumed (firewall-cmd 1.3, Rocky 9; to be measured, see the task-16b report):
names, services and ports space separated on one line; forward ports and rich rules one
per line; ``--get-active-zones`` a zone name per line, each followed by indented
``interfaces: ...`` / ``sources: ...`` lines; ``--list-all`` one indented ``target: X``
line; ``--info-service=ssh`` the name, then indented ``key: values`` lines with one
``ports:`` (asked for ssh, and for any service a reject/drop rich rule names, of which
``protocols:``, ``source-ports:`` and ``includes:`` are read too);
``systemctl is-enabled firewalld`` one state word.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection
from dataclasses import dataclass, field

from honeylens.setup import fwledger
from honeylens.setup.runner import Runner

SIDES = (("permanent", ("--permanent",)), ("runtime", ()))
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_PORTS = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")
_PORT_RULE = re.compile(r"([0-9]{1,5}(?:-[0-9]{1,5})?)/(tcp|udp|sctp|dccp)")
_ZONE_TARGETS = frozenset({"default", "ACCEPT", "DROP", "%%REJECT%%", "REJECT"})
_POLICY_TARGETS = frozenset({"CONTINUE", "ACCEPT", "DROP", "REJECT"})
DENYING = frozenset({"DROP", "REJECT", "%%REJECT%%"})
_FORWARD_KEYS = frozenset({"port", "proto", "toport", "toaddr"})
_TOKEN = re.compile(r'([a-z][a-z-]*)="([^"]*)"|(\S+)')
_RICH_ELEMENTS = frozenset(
    {
        "source", "destination", "service", "port", "protocol", "icmp-block", "icmp-type",
        "masquerade", "forward-port", "source-port", "log", "nflog", "audit", "accept",
        "reject", "drop", "mark", "limit",
    }
)  # fmt: skip
_ENABLED = frozenset(
    {"enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "static", "indirect",
     "generated", "transient"}
)  # fmt: skip
_OFF = frozenset({"disabled", "masked", "masked-runtime"})


class Unreadable(RuntimeError):
    """firewalld answered in a way this module does not know; the caller must refuse."""


def _ask(run: Runner, argv: list[str]) -> str:
    got = run.run(argv, check=False)
    if got.rc != 0:
        raise Unreadable(f"`{' '.join(argv)}` failed (rc={got.rc}): {got.err.strip()[-200:]}")
    return got.out


def _fw(side: tuple[str, ...], *args: str) -> list[str]:
    return ["firewall-cmd", *side, *args]


def _names(run: Runner, argv: list[str]) -> list[str]:
    names = _ask(run, argv).split()
    bad = [n for n in names if not _NAME.fullmatch(n)]
    if bad:
        raise Unreadable(f"`{' '.join(argv)}` listed {bad!r}, not zone or policy names")
    return names


def _one_line(run: Runner, argv: list[str]) -> list[str]:
    out = _ask(run, argv)
    if len(out.strip().splitlines()) > 1:
        raise Unreadable(f"`{' '.join(argv)}` printed more than one line")
    return out.split()


def _covers(spec: str, port: int) -> bool:
    m = _PORTS.fullmatch(spec)
    if not m:
        raise Unreadable(f"{spec!r} is not a port or a port range")
    lo = int(m.group(1))
    hi = int(m.group(2) or lo)
    return lo <= port <= hi


def _port_rules(where: str, specs: list[str]) -> list[tuple[str, str]]:
    out = []
    for spec in specs:
        m = _PORT_RULE.fullmatch(spec)
        if not m:
            raise Unreadable(f"{where}: port {spec!r} is not in a known form")
        out.append((m.group(1), m.group(2)))
    return out


# ------------------------------------------------------------------ firewalld itself


def unit_state(run: Runner) -> str:
    """``systemctl is-enabled firewalld``: "enabled" (it starts at boot), "off" (disabled
    or masked) or "absent" (no such unit). Any other answer is Unreadable."""
    argv = ["systemctl", "is-enabled", "firewalld"]
    got = run.run(argv, check=False)
    words = got.out.split()
    if len(words) == 1 and words[0] in _ENABLED:
        return "enabled"
    if len(words) == 1 and words[0] in _OFF:
        return "off"
    if got.rc != 0 and not words and "No such file or directory" in got.err:
        return "absent"
    raise Unreadable(f"`{' '.join(argv)}` answered rc={got.rc} {got.out.strip()!r}")


# ------------------------------------------------------------------ forwards of 22


@dataclass(frozen=True)
class Forward:
    where: str  # "zone public (permanent)" / "policy edge (runtime)"
    rule: str  # as firewalld printed it

    def __str__(self) -> str:
        return f"{self.where}: {self.rule}"


def _forward_port(
    where: str, zone: str | None, line: str, port: int, ours: Collection[fwledger.Rule]
) -> bool:
    """One ``--list-forward-ports`` line covers TCP ``port`` and is not our recorded rule."""
    fields: dict[str, str] = {}
    for part in line.split(":"):
        key, sep, value = part.partition("=")
        if not sep or key not in _FORWARD_KEYS or key in fields:
            raise Unreadable(f"{where}: forward port {line!r} is not in a known form")
        fields[key] = value
    if "port" not in fields or "proto" not in fields:
        raise Unreadable(f"{where}: forward port {line!r} has no port or protocol")
    if fields["proto"] != "tcp" or not _covers(fields["port"], port):
        return False
    if zone is not None and not fields.get("toaddr") and "toport" in fields:
        value = f"port={fields['port']}:proto=tcp:toport={fields['toport']}"
        if fwledger.Rule(zone, "forward-port", value) in ours:
            return False
    return True


@dataclass(frozen=True)
class Rich:
    """A rich rule, read element by element: (keyword, {attribute: value})."""

    elements: tuple[tuple[str, dict[str, str]], ...]

    def get(self, name: str) -> dict[str, str] | None:
        return next((attrs for key, attrs in self.elements if key == name), None)

    def has(self, name: str) -> bool:
        return self.get(name) is not None


def parse_rich(where: str, line: str) -> Rich:
    """``rule [attr=".."] element [attr=".."] ...``; an unknown element is Unreadable."""
    elements: list[tuple[str, dict[str, str]]] = []
    for m in _TOKEN.finditer(line):
        key, value, word = m.groups()
        if word is None:
            if not elements:
                raise Unreadable(f"{where}: rich rule {line!r} does not start with 'rule'")
            elements[-1][1][key] = value
            continue
        if word == "not":
            continue
        if not elements and word != "rule":
            raise Unreadable(f"{where}: rich rule {line!r} does not start with 'rule'")
        if elements and word not in _RICH_ELEMENTS:
            raise Unreadable(f"{where}: rich rule {line!r}: unknown element {word!r}")
        elements.append((word, {}))
    if not elements:
        raise Unreadable(f"{where}: empty rich rule")
    return Rich(tuple(elements))


def _rich_forwards(where: str, rich: Rich, line: str, port: int) -> bool:
    fwd = rich.get("forward-port")
    if fwd is None:
        return False
    if "port" not in fwd or "protocol" not in fwd:
        raise Unreadable(f"{where}: rich rule {line!r} forwards without a port or protocol")
    return fwd["protocol"] == "tcp" and _covers(fwd["port"], port)


# Protocol values a rich rule may carry, normalised to lower case. tcp is "tcp" or its number;
# the others are known NOT to be tcp. Anything else is Unreadable: not guessed from a local
# /etc/protocols, which need not match the host's.
_TCP = frozenset({"tcp", "6"})
_NOT_TCP = frozenset(
    {"udp", "17", "icmp", "1", "ipv6-icmp", "icmpv6", "58", "sctp", "132", "dccp", "33",
     "udplite", "136", "igmp", "2", "gre", "47", "esp", "50", "ah", "51"}
)  # fmt: skip


@dataclass(frozen=True)
class ServiceInfo:
    """What ``--info-service`` says a service matches: ``ports`` (port, protocol),
    ``protocols`` (whole protocols), ``source_ports`` (port, protocol) and ``includes``
    (other services it brings in)."""

    ports: list[tuple[str, str]]
    protocols: list[str] = field(default_factory=list)
    source_ports: list[tuple[str, str]] = field(default_factory=list)
    includes: list[str] = field(default_factory=list)


ServicePorts = Callable[[str], ServiceInfo]


def _is_tcp(where: str, value: str | None) -> bool:
    proto = (value or "").lower()
    if proto in _TCP:
        return True
    if proto in _NOT_TCP:
        return False
    raise Unreadable(f"{where}: protocol {value!r} is not one this check knows")


def denies(where: str, rich: Rich, port: int, service_ports: ServicePorts) -> bool:
    """A ``reject``/``drop`` rich rule that can match TCP ``port``: a service whose ports (as
    ``service_ports`` reads them, on the rule's own side) carry it, a port element covering
    it, the tcp protocol (any case, or 6), a tcp source port (the client's), or no traffic
    selector at all (all traffic of its source)."""
    if not (rich.has("reject") or rich.has("drop")):
        return False
    service = rich.get("service")
    if service is not None:
        name = service.get("name", "")
        if not _SERVICE.fullmatch(name):
            raise Unreadable(f"{where}: rich rule service name {name!r}")
        info = service_ports(name)
        if info.includes:
            # What an included service matches is not followed here: refuse, not guess.
            raise Unreadable(
                f"{where}: the denied service {name} includes {', '.join(info.includes)}, "
                "which this check does not follow"
            )
        return (
            any(p == "tcp" and _covers(s, port) for s, p in info.ports)
            or any(_is_tcp(f"{where}: service {name}", proto) for proto in info.protocols)
            or any(p == "tcp" for _s, p in info.source_ports)  # every tcp client port
        )
    for element in ("port", "source-port"):
        attrs = rich.get(element)
        if attrs is not None:
            if not _is_tcp(where, attrs.get("protocol")):
                return False
            return element == "source-port" or _covers(attrs.get("port", ""), port)
    proto = rich.get("protocol")
    if proto is not None:
        return _is_tcp(where, proto.get("value"))
    return not any(rich.has(e) for e in ("icmp-block", "icmp-type", "masquerade", "forward-port"))


def _resolver(run: Runner, side: tuple[str, ...]) -> ServicePorts:
    """Service ports read on ``side``, for :func:`denies`."""

    def ports(name: str) -> ServiceInfo:
        return service_info(run, side, name)

    return ports


def _scopes(run: Runner, side: tuple[str, ...]) -> list[tuple[str, str]]:
    zones = [("zone", z) for z in _names(run, _fw(side, "--get-zones"))]
    return zones + [("policy", p) for p in _names(run, _fw(side, "--get-policies"))]


def _rich_rules(run: Runner, side: tuple[str, ...], sel: str, where: str) -> list[tuple[str, Rich]]:
    lines = [ln.strip() for ln in _ask(run, _fw(side, sel, "--list-rich-rules")).splitlines()]
    return [(ln, parse_rich(where, ln)) for ln in lines if ln]


def forwards_of(run: Runner, port: int, *, ours: Collection[fwledger.Rule]) -> list[Forward]:
    """Every forward of TCP ``port``, in the permanent AND the runtime configuration, in every
    zone and every policy, as forward ports (ranges included) and rich rules, except a rule
    recorded in the ledger (``ours``): that one the firewalld step removes."""
    found: list[Forward] = []
    for side_name, side in SIDES:
        for kind, name in _scopes(run, side):
            where = f"{kind} {name} ({side_name})"
            sel = f"--{kind}={name}"
            zone = name if kind == "zone" else None
            for line in _ask(run, _fw(side, sel, "--list-forward-ports")).splitlines():
                line = line.strip()
                if line and _forward_port(where, zone, line, port, ours):
                    found.append(Forward(where, line))
            for line, rich in _rich_rules(run, side, sel, where):
                if _rich_forwards(where, rich, line, port):
                    found.append(Forward(where, line))
    return found


# ------------------------------------------------------------------ where management arrives


def active_zones(run: Runner) -> dict[str, dict[str, list[str]]]:
    """zone -> {"interfaces": [...], "sources": [...]} for every zone with one bound."""
    out: dict[str, dict[str, list[str]]] = {}
    zone: str | None = None
    for raw in _ask(run, ["firewall-cmd", "--get-active-zones"]).splitlines():
        if not raw.strip():
            continue
        if not raw[0].isspace():
            if not _NAME.fullmatch(raw.strip()):
                raise Unreadable(f"--get-active-zones: {raw!r} is not a zone name")
            zone = raw.strip()
            out[zone] = {"interfaces": [], "sources": []}
            continue
        key, sep, value = raw.strip().partition(": ")
        if zone is None or not sep or key not in ("interfaces", "sources"):
            raise Unreadable(f"--get-active-zones: unexpected line {raw!r}")
        out[zone][key] += value.split()
    return out


class BindingNotPermanent(RuntimeError):
    """A management interface's zone now is not the zone it has after a firewalld reload."""


def _zone_of_interface(run: Runner, side: tuple[str, ...], iface: str) -> str | None:
    """``--get-zone-of-interface`` on ``side``: the zone, or None for no zone (assumed
    shape, unmeasured: the name alone, or ``no zone``). Anything else is Unreadable."""
    argv = _fw(side, f"--get-zone-of-interface={iface}")
    got = run.run(argv, check=False)
    out = got.out.strip()
    if "no zone" in (out, got.err.strip()):
        return None
    if got.rc == 0 and _NAME.fullmatch(out):
        return out
    raise Unreadable(f"`{' '.join(argv)}` answered rc={got.rc} {out!r}")


def _nm_zone(run: Runner, iface: str) -> str | None:
    """The zone of ``iface``'s NetworkManager connection ("" for the default zone), which
    firewalld asks NetworkManager for again at a reload; None when NetworkManager does not
    manage it or cannot be asked (then the permanent configuration decides, fail-closed)."""
    try:
        conn = run.run(["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface], check=False)
        name = conn.out.strip()
        if conn.rc != 0 or not name or "\n" in name:
            return None
        zone = run.run(
            ["nmcli", "-g", "connection.zone", "connection", "show", "id", name], check=False
        )
    except OSError:
        return None
    value = zone.out.strip()
    if zone.rc != 0 or (value and not _NAME.fullmatch(value)):
        return None
    return value


def binding_problems(run: Runner, default: str, interfaces: Collection[str]) -> list[str]:
    """Each management interface whose zone now (runtime) differs from the zone it gets back
    after ``firewall-cmd --reload``: its permanent binding, or its NetworkManager
    connection's zone; no binding means the default zone. Unreadable answers raise."""
    out: list[str] = []
    for iface in interfaces:
        now = _zone_of_interface(run, (), iface) or default
        perm = _zone_of_interface(run, ("--permanent",), iface) or default
        if now == perm:
            continue
        nm = _nm_zone(run, iface)
        if nm is not None and (nm or default) == now:
            continue  # NetworkManager puts it back in this zone at the reload
        after = perm if nm is None else (nm or default)
        out.append(
            f"management interface {iface} is in zone {now} now but in zone {after} after a "
            f"firewalld reload (its binding is runtime only): make it permanent with "
            f"`firewall-cmd --permanent --zone={now} --change-interface={iface}` (or set the "
            "zone of its NetworkManager connection) and apply again"
        )
    return out


@dataclass(frozen=True)
class Arrival:
    zone: str
    why: str  # how management traffic can arrive there, in words
    sources: tuple[str, ...] = ()  # the zone is bound to these sources


def zones_for(run: Runner, default: str, interfaces: Collection[str]) -> list[Arrival]:
    """The zones management traffic can arrive in. With management interfaces: the zone
    each is bound to (the default zone when unbound) and every zone bound to a source (a
    source binding wins over the interface for traffic from it). Without them the arrival
    zone is not known: the default zone and every zone with an interface or source bound."""
    active = active_zones(run)
    found: dict[str, list[str]] = {}

    def add(zone: str, why: str) -> None:
        found.setdefault(zone, []).append(why)

    for zone, bound in active.items():
        if bound["sources"]:
            add(zone, f"traffic from {', '.join(bound['sources'])} arrives there")
    if interfaces:
        for iface in interfaces:
            hit = [z for z, b in active.items() if iface in b["interfaces"]]
            add(hit[0] if hit else default, f"management interface {iface}")
    else:
        add(default, "the default zone")
        for zone, bound in active.items():
            if bound["interfaces"]:
                add(zone, f"interfaces {', '.join(bound['interfaces'])}")
    return [
        Arrival(z, "; ".join(why), tuple(active.get(z, {}).get("sources", [])))
        for z, why in sorted(found.items())
    ]


# ------------------------------------------------------------------ admission and denial


def _target(run: Runner, side: tuple[str, ...], sel: str, allowed: frozenset[str]) -> str:
    """The ``target:`` line of ``--list-all``, of the same side as everything else read."""
    argv = _fw(side, sel, "--list-all")
    lines = [ln.strip() for ln in _ask(run, argv).splitlines()]
    targets = [ln.partition(": ")[2].strip() for ln in lines if ln.startswith("target:")]
    if len(targets) != 1 or targets[0] not in allowed:
        raise Unreadable(f"`{' '.join(argv)}`: target {targets!r}")
    return targets[0]


def zone_targets(run: Runner, zone: str) -> dict[str, str]:
    """``zone``'s target on each side: {"permanent": X, "runtime": Y}."""
    return {name: _target(run, side, f"--zone={zone}", _ZONE_TARGETS) for name, side in SIDES}


def ssh_service_ports(run: Runner, side: tuple[str, ...]) -> list[tuple[str, str]]:
    """The ports of the ``ssh`` service as this side defines it (it can be redefined)."""
    return service_ports(run, side, "ssh")


def service_ports(run: Runner, side: tuple[str, ...], name: str) -> list[tuple[str, str]]:
    """The ports of service ``name`` as this side defines it (``--info-service``)."""
    return service_info(run, side, name).ports


def service_info(run: Runner, side: tuple[str, ...], name: str) -> ServiceInfo:
    """Service ``name`` as this side defines it (``--info-service``): its ``ports:`` line
    (required), and ``protocols:``, ``source-ports:`` and ``includes:`` (empty when absent).
    Each key at most once."""
    argv = _fw(side, f"--info-service={name}")
    lines = _ask(run, argv).splitlines()
    if not lines or lines[0].strip() != name:
        raise Unreadable(f"`{' '.join(argv)}` does not start with the service name")
    seen: dict[str, list[str]] = {}
    for raw in lines[1:]:
        if not raw.strip():
            continue
        key, sep, value = raw.strip().partition(":")
        if not raw[0].isspace() or not sep or not re.fullmatch(r"[a-z][a-z-]*", key):
            raise Unreadable(f"`{' '.join(argv)}`: unexpected line {raw!r}")
        if key in ("ports", "protocols", "source-ports", "includes"):
            if key in seen:
                raise Unreadable(f"`{' '.join(argv)}`: two {key} lines")
            seen[key] = value.split()
    if "ports" not in seen:
        raise Unreadable(f"`{' '.join(argv)}`: no ports line")
    bad = [n for n in seen.get("includes", []) if not _SERVICE.fullmatch(n)]
    if bad:
        raise Unreadable(f"`{' '.join(argv)}`: includes {bad!r}")
    return ServiceInfo(
        ports=_port_rules(f"service {name}", seen["ports"]),
        protocols=seen.get("protocols", []),
        source_ports=_port_rules(f"service {name} source ports", seen.get("source-ports", [])),
        includes=seen.get("includes", []),
    )


@dataclass
class Admission:
    """One zone, both sides: ``closed`` names the sides that do not admit the port;
    ``denied`` the rich rules that reject or drop it; ``targets`` each side's target."""

    closed: list[str] = field(default_factory=list)
    denied: list[str] = field(default_factory=list)
    targets: dict[str, str] = field(default_factory=dict)


def admission(run: Runner, zone: str, port: int) -> Admission:
    """Whether ``zone`` admits TCP ``port`` in the permanent AND the runtime configuration:
    target ACCEPT, the ``ssh`` service carrying it (read on that side), or a port rule
    covering it; and no reject/drop rich rule that can match it. A rich rule that accepts is
    not counted: it may admit only some sources."""
    out = Admission()
    sel = f"--zone={zone}"
    for side_name, side in SIDES:
        where = f"zone {zone} ({side_name})"
        target = _target(run, side, sel, _ZONE_TARGETS)
        out.targets[side_name] = target
        services = _one_line(run, _fw(side, sel, "--list-services"))
        if any(not _SERVICE.fullmatch(n) for n in services):
            raise Unreadable(f"{where}: --list-services printed {services!r}")
        rules = _port_rules(where, _one_line(run, _fw(side, sel, "--list-ports")))
        for line, rich in _rich_rules(run, side, sel, where):
            if denies(where, rich, port, _resolver(run, side)):
                out.denied.append(f"{where}: {line}")
        admitted = target == "ACCEPT" or any(p == "tcp" and _covers(s, port) for s, p in rules)
        if not admitted and "ssh" in services:
            ssh = ssh_service_ports(run, side)
            admitted = any(p == "tcp" and _covers(s, port) for s, p in ssh)
        if not admitted:
            out.closed.append(side_name)
    return out


def policy_denials(run: Runner, port: int) -> list[str]:
    """Policies that send traffic to the host (egress HOST or ANY) and can drop or reject
    TCP ``port``: a DROP/REJECT target, or a reject/drop rich rule matching it. Both sides."""
    found: list[str] = []
    for side_name, side in SIDES:
        for name in _names(run, _fw(side, "--get-policies")):
            where = f"policy {name} ({side_name})"
            sel = f"--policy={name}"
            egress = _one_line(run, _fw(side, sel, "--list-egress-zones"))
            if any(not _NAME.fullmatch(z) for z in egress):
                raise Unreadable(f"{where}: egress zones {egress!r}")
            if not {"HOST", "ANY"} & set(egress):
                continue
            target = _target(run, side, sel, _POLICY_TARGETS)
            if target in DENYING:
                found.append(f"{where}: target {target} towards {', '.join(egress)}")
            for line, rich in _rich_rules(run, side, sel, where):
                if denies(where, rich, port, _resolver(run, side)):
                    found.append(f"{where}: {line}")
    return found
