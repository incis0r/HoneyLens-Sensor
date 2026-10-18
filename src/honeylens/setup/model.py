"""The declarative state of a packaged sensor: ``/etc/honeylens/sensor.toml``.

The file holds the operator's choices and NO secrets (those live in a separate secrets
file). ``load`` is strict: an unknown key, a wrong type, a bad enum value or a
secret-looking key raises :class:`ConfigError` naming the key. ``validate`` checks the
choices against the decoy manifest and the host and returns readable problems.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from honeylens.honeypots.cli import port_conflicts
from honeylens.honeypots.manifest import BY_NAME, HOST_RESERVED_PORTS

EXPOSURES = ("public", "nat", "proxy")
CERT_MODES = ("generate", "import")
LLM_BACKENDS = ("canned", "ollama")
UPDATE_POLICIES = ("automatic", "notify", "manual")
MONOLITH = "honeypot"

# Declared fields that look secret by name but are paths.
_SECRET_EXEMPT = frozenset({"import_key"})
_SECRET_WORDS = ("password", "salt", "secret", "token")


class ConfigError(ValueError):
    """The file is not a valid sensor.toml; the message names the offending key."""


@dataclass(frozen=True)
class CertChoice:
    mode: str = "generate"
    import_cert: str = ""
    import_key: str = ""  # a PATH to the key, not the key


@dataclass(frozen=True)
class WafCanary:
    enabled: bool = False  # vendor name and salt live in the secrets file


@dataclass(frozen=True)
class LlmChoice:
    persona_company: str = ""
    persona_assistant: str = ""
    persona_model: str = ""  # empty = generated later
    backend: str = "canned"
    ollama_url: str = ""
    ollama_model: str = ""


@dataclass(frozen=True)
class Hardening:
    move_sshd: bool = False
    open_firewall: bool = False


@dataclass(frozen=True)
class Features:
    ttl_deception: bool = False
    ai_backend: str = ""  # empty = off
    retention_days: int = 30
    update_policy: str = "automatic"


@dataclass(frozen=True)
class SensorConfig:
    presented_name: str
    exposure: str
    proxy_address: str = ""
    decoy_addresses: tuple[str, ...] = ()
    # 0 = not set. There is no usable default: 60443 is the API's port, and a port that a
    # decoy, firewalld or another service holds would lock the operator out.
    management_port: int = 0
    decoys: tuple[str, ...] = ()
    # Interfaces the management services (API/WebUI and the real sshd) listen on; () = all.
    management_interfaces: tuple[str, ...] = ()
    certificates: dict[str, CertChoice] = field(default_factory=dict)
    waf_canary: WafCanary = field(default_factory=WafCanary)
    llm: LlmChoice = field(default_factory=LlmChoice)
    hardening: Hardening = field(default_factory=Hardening)
    features: Features = field(default_factory=Features)


_ENUMS = {
    "exposure": EXPOSURES,
    "certificates.mode": CERT_MODES,
    "llm.backend": LLM_BACKENDS,
    "features.update_policy": UPDATE_POLICIES,
}
_SECTIONS: dict[str, type] = {
    "waf_canary": WafCanary,
    "llm": LlmChoice,
    "hardening": Hardening,
    "features": Features,
}
_TOP_SCALARS = ("presented_name", "exposure", "proxy_address", "management_port")
_LISTS = ("decoy_addresses", "decoys", "management_interfaces")


# --------------------------------------------------------------------------- load


def _is_secret_name(key: str) -> bool:
    if key in _SECRET_EXEMPT:
        return False
    low = key.lower()
    return any(w in low for w in _SECRET_WORDS) or low == "key" or low.endswith("_key")


def _refuse_secrets(node: Any, prefix: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            path = f"{prefix}{k}"
            if _is_secret_name(str(k)):
                raise ConfigError(f"{path}: secret-looking key; sensor.toml holds no secrets")
            _refuse_secrets(v, path + ".")


def _typed(path: str, value: Any, typ: type) -> Any:
    # bool is an int subclass: keep them apart.
    ok = isinstance(value, typ) and (typ is bool or not isinstance(value, bool))
    if not ok:
        raise ConfigError(f"{path}: expected {typ.__name__}, got {type(value).__name__}")
    return value


def _str_list(path: str, value: Any) -> tuple[str, ...]:
    _typed(path, value, list)
    for i, item in enumerate(value):
        _typed(f"{path}[{i}]", item, str)
    return tuple(value)


def _enum(path: str, enum_key: str, value: str) -> str:
    allowed = _ENUMS[enum_key]
    if value not in allowed:
        raise ConfigError(f"{path}: {value!r} is not one of {', '.join(allowed)}")
    return value


def _build(path: str, cls: type, raw: Any, enum_prefix: str) -> Any:
    _typed(path, raw, dict)
    names = {f.name: f for f in fields(cls)}
    kwargs: dict[str, Any] = {}
    for k, v in raw.items():
        if k not in names:
            raise ConfigError(f"{path}.{k}: unknown key")
        typ = {"str": str, "bool": bool, "int": int}[str(names[k].type)]
        val = _typed(f"{path}.{k}", v, typ)
        enum_key = f"{enum_prefix}.{k}"
        if enum_key in _ENUMS:
            _enum(f"{path}.{k}", enum_key, val)
        kwargs[k] = val
    return cls(**kwargs)


def load(path: str | Path) -> SensorConfig:
    with Path(path).open("rb") as fh:
        try:
            raw = tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"{path}: not valid TOML: {exc}") from exc
    _refuse_secrets(raw)
    allowed = {*_TOP_SCALARS, *_LISTS, "certificates", *_SECTIONS}
    for k in raw:
        if k not in allowed:
            raise ConfigError(f"{k}: unknown key")
    for req in ("presented_name", "exposure"):
        if req not in raw:
            raise ConfigError(f"{req}: required key is missing")
    kwargs: dict[str, Any] = {}
    for k in ("presented_name", "exposure", "proxy_address"):
        if k in raw:
            kwargs[k] = _typed(k, raw[k], str)
    _enum("exposure", "exposure", kwargs["exposure"])
    if "management_port" in raw:
        kwargs["management_port"] = _typed("management_port", raw["management_port"], int)
    for k in _LISTS:
        if k in raw:
            kwargs[k] = _str_list(k, raw[k])
    if "certificates" in raw:
        certs = _typed("certificates", raw["certificates"], dict)
        kwargs["certificates"] = {
            name: _build(f"certificates.{name}", CertChoice, body, "certificates")
            for name, body in certs.items()
        }
    for name, cls in _SECTIONS.items():
        if name in raw:
            kwargs[name] = _build(name, cls, raw[name], name)
    return SensorConfig(**kwargs)


# --------------------------------------------------------------------------- dump


_SHORT_ESCAPES = {
    "\\": "\\\\",
    '"': '\\"',
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _quote(text: str) -> str:
    """A TOML basic string: escape backslash, quote and control characters; all else raw."""
    out = []
    for ch in text:
        if ch in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[ch])
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _quote(value)
    return "[" + ", ".join(_scalar(v) for v in value) + "]"


def _table(header: str, obj: Any) -> list[str]:
    lines = ["", f"[{header}]"]
    lines += [f"{f.name} = {_scalar(getattr(obj, f.name))}" for f in fields(obj)]
    return lines


def dump(cfg: SensorConfig) -> str:
    """Deterministic TOML: top-level scalars first, then tables in a fixed order."""
    lines = [f"{k} = {_scalar(getattr(cfg, k))}" for k in _TOP_SCALARS]
    lines += [f"{k} = {_scalar(getattr(cfg, k))}" for k in _LISTS]
    for name in sorted(cfg.certificates):
        lines += _table(f"certificates.{_quote(name)}", cfg.certificates[name])
    for name in _SECTIONS:
        lines += _table(name, getattr(cfg, name))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- validate


def _management_port_problems(
    cfg: SensorConfig, chosen: list[Any], listening: frozenset[tuple[int, str]]
) -> list[str]:
    """The port the real sshd moves to must be one nothing else can take or redirect."""
    mp = cfg.management_port
    if not 1 <= mp <= 65535:
        return []
    out: list[str] = []
    if cfg.hardening.move_sshd and mp == 22:
        out.append("management_port: 22 is the port sshd is moving away from")
    if mp in HOST_RESERVED_PORTS:
        out.append(f"management_port: {mp} is reserved for the sensor itself (database, API)")
    for hp in chosen:
        if hp.udp:
            continue
        if mp in hp.ports:
            out.append(
                f"management_port: {mp} is a protocol port of {hp.name}; firewalld "
                "would redirect it to the decoy"
            )
        elif mp in {bound for bound, _ in hp.port_map}:
            out.append(f"management_port: {mp} is the bound port of {hp.name}")
    if (mp, "tcp") in listening:
        out.append(f"management_port: {mp}/tcp is already in use on this host")
    return out


def _forward_problems(chosen: list[Any]) -> list[str]:
    """firewalld forwards a protocol port to ONE bound port: two decoys whose port maps both
    forward from it cannot both be exposed there. Ports bound as themselves get no forward."""
    owner: dict[tuple[int, str], str] = {}
    out: list[str] = []
    for hp in chosen:
        for bound, public in hp.port_map:
            if bound == public:
                continue
            key = (public, hp.transport)
            if key in owner and owner[key] != hp.name:
                out.append(
                    f"decoys: {owner[key]} and {hp.name} both want {public}/{hp.transport} "
                    "forwarded; choose one"
                )
            else:
                owner.setdefault(key, hp.name)
    return out


# A Linux interface name: at most IFNAMSIZ-1 = 15 bytes. The kernel refuses "/", whitespace,
# ":" and the names "." and ".."; this is narrower still: the characters VLAN and bridge names
# use, never a leading "-" (it would read as an option) or ".".
_IFACE_NAME = re.compile(r"[A-Za-z0-9_@][A-Za-z0-9._@-]{0,14}")
LOOPBACK_INTERFACES = frozenset({"lo"})


def interface_problems(names: tuple[str, ...], interfaces: frozenset[str]) -> list[str]:
    """Problems with ``management_interfaces`` against the host's ``interfaces``."""
    out: list[str] = []
    seen: set[str] = set()
    known = ", ".join(sorted(interfaces)) or "(none)"
    for i, name in enumerate(names):
        key = f"management_interfaces[{i}]"
        if not _IFACE_NAME.fullmatch(name):
            out.append(f"{key}: {name!r} is not a valid interface name")
        elif name in LOOPBACK_INTERFACES:
            out.append(
                f"{key}: {name!r} is the loopback interface; management on loopback only "
                "would lock you out of this host"
            )
        elif name in seen:
            out.append(f"{key}: {name!r} is listed twice")
        elif name not in interfaces:
            out.append(f"{key}: {name!r} does not exist on this host (it has: {known})")
        seen.add(name)
    return out


def validate(
    cfg: SensorConfig,
    *,
    listening: frozenset[tuple[int, str]],
    interfaces: frozenset[str] = frozenset(),
) -> list[str]:
    """Human-readable problems with the choices; never raises. ``interfaces`` are the host's
    network interfaces (``/sys/class/net``); not given, every management interface is unknown."""
    problems: list[str] = []
    problems += interface_problems(cfg.management_interfaces, interfaces)
    if cfg.exposure not in EXPOSURES:
        problems.append(f"exposure: {cfg.exposure!r} is not one of {', '.join(EXPOSURES)}")
    if cfg.exposure == "proxy" and not cfg.proxy_address:
        problems.append("proxy_address: required when exposure is 'proxy'")
    if cfg.exposure != "proxy" and cfg.proxy_address:
        problems.append("proxy_address: must be empty unless exposure is 'proxy'")
    if cfg.hardening.move_sshd and not 1 <= cfg.management_port <= 65535:
        problems.append(
            f"management_port: {cfg.management_port} is not a valid port "
            "(required when hardening.move_sshd is on)"
        )
    elif cfg.management_port and not 1 <= cfg.management_port <= 65535:
        problems.append(f"management_port: {cfg.management_port} is not a valid port")
    if cfg.features.retention_days < 1:
        problems.append("features.retention_days: must be at least 1")
    if cfg.llm.backend == "ollama":
        for k in ("ollama_url", "ollama_model"):
            if not getattr(cfg.llm, k):
                problems.append(f"llm.{k}: required when llm.backend is 'ollama'")
    for name, cert in cfg.certificates.items():
        if name not in BY_NAME:
            problems.append(f"certificates.{name}: unknown decoy {name!r}")
        if cert.mode == "import":
            for k in ("import_cert", "import_key"):
                if not getattr(cert, k):
                    problems.append(f"certificates.{name}.{k}: required when mode is 'import'")

    seen: set[str] = set()
    chosen = []
    for i, name in enumerate(cfg.decoys):
        if name not in BY_NAME:
            problems.append(f"decoys[{i}]: unknown decoy {name!r}")
        elif name in seen:
            problems.append(f"decoys[{i}]: {name!r} is listed twice")
        else:
            seen.add(name)
            chosen.append(BY_NAME[name])

    for key, a, b in port_conflicts(chosen):
        problems.append(f"decoys: {a} and {b} both bind {key}")
    monolith = BY_NAME.get(MONOLITH)
    if monolith is not None and MONOLITH in seen:
        for hp in chosen:
            if hp is monolith or hp.transport != monolith.transport:
                continue
            shared = sorted(set(hp.ports) & set(monolith.ports))
            if shared:
                ports = ", ".join(f"{p}/{hp.transport}" for p in shared)
                problems.append(
                    f"decoys: {MONOLITH} (monolith) and {hp.name} both use {ports}; choose one"
                )

    if cfg.hardening.open_firewall:
        problems += _forward_problems(chosen)

    problems += _management_port_problems(cfg, chosen, listening)

    for hp in chosen:
        used = {*hp.ports, *(bound for bound, _ in hp.port_map)}
        for port in sorted(used):
            if (port, hp.transport) in listening:
                problems.append(
                    f"decoys: {hp.name} needs {port}/{hp.transport}, which the host already uses"
                )
    return problems
