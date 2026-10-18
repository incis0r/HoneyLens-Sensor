"""Per-installation identity and secrets, generated once and never regenerated.

A honeypot that looks the same on every installation can be fingerprinted, so the
certificates, host keys, WAF canary vendor and salt, LLM persona and passwords are made
here, from the installation's own randomness. A re-run only fills in what is missing:
existing files are never rewritten, so their bytes and mtimes survive.

X.509 and SSH keys come from ``openssl`` and ``ssh-keygen`` through the injected runner
(key material goes to files, never argv); cosmetic values (subjects, WAF vendor, LLM persona) come from ``rng``. Secrets
(passwords, vault key, canary salt) ALWAYS come from the ``secrets`` module, never from ``rng``,
so an injected deterministic generator cannot make them predictable. Everything under the
identity tree is created as the service account through the runner, never by root.
"""

from __future__ import annotations

import functools
import json
import os
import re
import secrets
import shutil
import stat
import string
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from honeylens.honeypots.identity_names import LLM_DECOYS as _LLM_DECOYS
from honeylens.honeypots.identity_names import brand as _brand
from honeylens.honeypots.identity_names import common_name as _common_name
from honeylens.honeypots.identity_names import digits as _digits
from honeylens.honeypots.identity_names import word as _word
from honeylens.honeypots.manifest import (
    BY_NAME,
    CONTAINER_IDENTITY_DIR,
    HOST_LOG_DIR_NAME,
    Honeypot,
)
from honeylens.setup.model import SensorConfig
from honeylens.setup.runner import CommandFailed, CommandTimedOut, Runner, write_stdin_as

SERVICE_USER = "sensor"
SECRETS_GROUP = "sensor"

_LOWER = string.ascii_lowercase
_ALNUM = string.ascii_letters + string.digits
_PANOS_DECOYS = ("paloalto", "paloalto-ssh")


@dataclass
class Generated:
    """What this run created: file paths and secret key NAMES, never values."""

    created: list[str] = field(default_factory=list)


# ------------------------------------------------------------------ randomness


def _secret_token(n: int) -> str:
    """A password-grade token. Private seam: tests patch it, the public API cannot."""
    return "".join(secrets.choice(_ALNUM) for _ in range(n))


def _secret_hex(nbytes: int) -> str:
    """Hex-encoded random bytes for salts and keys. Private seam like ``_secret_token``."""
    return secrets.token_hex(nbytes)


def _title(rng: Any) -> str:
    """An invented, pronounceable name of at least seven letters (see `identity_names.brand`).

    Only ever asked for a name that does not exist yet: `_wanted_secrets` generates a value
    when the installation has none, so a sensor that already has its vendor, company and
    certificate names keeps them.
    """
    return _brand(rng)


# ------------------------------------------------------------------ file helpers


class UnsafePath(Exception):
    """A path at or below the identity root is a symlink; root refuses to act on it."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"{path} is a symlink inside the identity tree; refusing to use it")
        self.path = path


class IncompletePair(Exception):
    """Exactly one half of a pair exists. Never overwritten, never regenerated."""

    def __init__(self, first: Path, last: Path) -> None:
        have, lack = (first, last) if first.exists() else (last, first)
        super().__init__(
            f"{have} exists but {lack} does not: remove {have} to regenerate the pair, "
            f"or restore {lack} from a backup"
        )
        self.first = first
        self.last = last


def _host_path(container_path: str, state_dir: Path, hp: Honeypot) -> Path:
    rel = container_path.removeprefix(CONTAINER_IDENTITY_DIR).lstrip("/")
    return state_dir / "identity" / str(hp.identity) / rel


def _present(path: Path) -> bool:
    """Existence without following a symlink (a dangling link counts as present)."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except NotADirectoryError:  # a parent component is a file: not a tree we created
        raise UnsafePath(path) from None
    return True


def _refuse_symlinks(root: Path, path: Path) -> None:
    """Raise UnsafePath if ``root`` or any component of ``path`` below it is a symlink."""
    node = root
    for part in ("", *path.relative_to(root).parts):
        node = node / part if part else node
        if node.is_symlink():
            raise UnsafePath(node)


def _as_service(run: Runner, argv: list[str], input: str | None = None) -> None:
    # Everything under the identity tree runs as the service account that owns it, so a
    # planted symlink can never turn a root write, chmod or chown into a redirect.
    run.run(argv, as_user=SERVICE_USER, input=input)


def _mkdir_private(path: Path, run: Runner, created: list[str]) -> None:
    if _present(path):
        return
    _as_service(run, ["install", "-d", "-m", "0700", str(path)])
    created.append(str(path))


def _ensure_pair(
    first: Path,
    last: Path,
    make: Callable[[Path, Path], None],
    *,
    tmp_first: Path,
    tmp_last: Path,
    mode_first: str,
    mode_last: str,
    run: Runner,
    created: list[str],
) -> None:
    """Create ``first`` and ``last`` together. ``make`` writes the temporaries; they are then
    moved into place with ``first`` first and ``last`` last, so the presence of ``last`` means
    the pair is complete."""
    have_first, have_last = _present(first), _present(last)
    if have_first and have_last:
        return
    if have_first or have_last:
        raise IncompletePair(first, last)
    for tmp in (tmp_first, tmp_last):  # leftovers of a crashed run
        if _present(tmp):
            _as_service(run, ["rm", "-f", str(tmp)])
    _mkdir_private(first.parent, run, created)
    make(tmp_first, tmp_last)
    _as_service(run, ["chmod", mode_first, str(tmp_first)])
    _as_service(run, ["chmod", mode_last, str(tmp_last)])
    _as_service(run, ["mv", "-n", str(tmp_first), str(first)])
    _as_service(run, ["mv", "-n", str(tmp_last), str(last)])
    created.extend((str(first), str(last)))


def _ensure_tls_pair(
    cert: Path,
    key: Path,
    cn: Callable[[], str],
    *,
    import_from: tuple[str, str] | None,
    days: Callable[[], int],
    run: Runner,
    created: list[str],
    subject_is_full: bool = False,
) -> None:
    tmp_key = key.with_name(f".{key.name}.new")
    tmp_cert = cert.with_name(f".{cert.name}.new")

    def make(tk: Path, tc: Path) -> None:
        if import_from is not None:
            # Root reads the operator's files; the bytes reach the file through stdin.
            for src, dest, mode in ((import_from[1], tk, 0o600), (import_from[0], tc, 0o644)):
                write_stdin_as(run, SERVICE_USER, dest, mode, Path(src).read_text())
        else:
            _as_service(
                run,
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(tk), "-out", str(tc),
                    "-days", str(days()), "-subj", cn() if subject_is_full else f"/CN={cn()}",
                ],
            )  # fmt: skip

    _ensure_pair(
        key,
        cert,
        make,
        tmp_first=tmp_key,
        tmp_last=tmp_cert,
        mode_first="0600",
        mode_last="0644",
        run=run,
        created=created,
    )


# ------------------------------------------------------------------ PAN-OS identity

# Serial prefix and content-pack versions as the decoy's init script uses them: a real
# PAN-OS serial is 12 digits (family prefix + 8), and ``show system info`` prints the
# release with the content versions of the same release, so the two must agree.
_PANOS_MODELS: dict[str, str] = {
    "PA-220": "0110", "PA-440": "0124", "PA-450": "0124", "PA-460": "0124",
    "PA-820": "0151", "PA-850": "0151", "PA-3200": "0180", "PA-3400": "0180",
    "PA-5200": "0190", "PA-5400": "0190",
    "VM-50": "0007", "VM-100": "0007", "VM-300": "0007", "VM-500": "0007", "VM-700": "0007",
}  # fmt: skip
_PANOS_RELEASES: dict[str, tuple[str, str, str]] = {
    "10.1.14": ("8835-8652", "4750-5180", "8835-8652"),
    "10.2.12": ("8890-8810", "4790-5240", "8890-8810"),
    "11.0.6": ("8910-8856", "4800-5260", "8910-8856"),
    "11.1.4": ("8933-8901", "4820-5290", "8933-8901"),
    "11.2.3": ("8950-8920", "4840-5310", "8950-8920"),
}
_PANOS_ETAG_EPOCH = {
    "10.1.14": 1710460800, "10.2.12": 1722470400, "11.0.6": 1726704000,
    "11.1.4": 1731628800, "11.2.3": 1738368000,
}  # fmt: skip


def _panos_values(rng: Any) -> dict[str, str]:
    """One coherent device: the serial prefix follows the model, the hostname the model."""
    model = rng.choice(sorted(_PANOS_MODELS))
    release = rng.choice(sorted(_PANOS_RELEASES))
    app, av, threat = _PANOS_RELEASES[release]
    mac_tail = ":".join(f"{rng.randrange(256):02x}" for _ in range(3))
    version = {
        "sw_version": release,
        "app_version": app,
        "av_version": av,
        "threat_version": threat,
        "logdb_version": release,
    }
    return {
        "model": model,
        "serial": _PANOS_MODELS[model] + _digits(rng, 8),
        "hostname": f"{model}-{''.join(rng.choice('0123456789abcdef') for _ in range(4))}",
        "mac": f"00:1b:17:{mac_tail}",
        "etag_seed": f"{_PANOS_ETAG_EPOCH[release]:08x}",
        "version.json": json.dumps(version, indent=4),
    }


_PANOS_FAMILY = {"PA-2": "200", "PA-4": "400", "PA-8": "800", "PA-3": "3000", "PA-5": "5000"}
_PANOS_IFACES = {
    "PA-220": 4, "PA-440": 6, "PA-450": 6, "PA-460": 8, "PA-820": 8, "PA-850": 12,
    "PA-3200": 16, "PA-3400": 24, "PA-5200": 24, "PA-5400": 32,
    "VM-50": 2, "VM-100": 4, "VM-300": 4, "VM-500": 8, "VM-700": 8,
}  # fmt: skip
_PANOS_TEMPLATE_NAMES = (
    "show_system_info.txt",
    "show_interface_all.txt",
    "show_security_policy.txt",
)

_PANOS_POLICY = """\
"Allow DNS" {
        from trust;
        source any;
        to untrust;
        destination any;
        application dns;
        service application-default;
        action allow;
}
"Allow NTP" {
        from trust;
        source any;
        to untrust;
        destination any;
        application ntp;
        service application-default;
        action allow;
}
"Allow Web" {
        from trust;
        source any;
        to untrust;
        destination any;
        application web-browsing ssl;
        service application-default;
        action allow;
        log-end yes;
}
"Allow VPN" {
        from untrust;
        source any;
        to trust;
        destination any;
        application ipsec ssl-vpn;
        service any;
        action allow;
        log-start yes;
        log-end yes;
}
"Deny All" {
        from any;
        source any;
        to any;
        destination any;
        application any;
        service any;
        action deny;
        log-end yes;
}"""


def _panos_templates(rng: Any, ident: dict[str, str], ver: dict[str, str]) -> dict[str, str]:
    """The three ``show`` outputs the decoys load, rendered from ONE identity so that they
    agree with the identity files (same content the decoy's init script writes)."""
    model, mac, host, serial = ident["model"], ident["mac"], ident["hostname"], ident["serial"]
    raw = mac.replace(":", "")
    byte0 = f"{int(raw[0:2], 16) ^ 0x02:02x}"
    ll = f"fe80::{byte0}{raw[2:4]}:{raw[4:6]}ff:fe{raw[6:8]}:{raw[8:12]}"
    family = "vm" if model.startswith("VM") else _PANOS_FAMILY.get(model[:4], "800")
    up = f"{rng.randint(7, 180)} days, {rng.randint(0, 23)}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}"
    sysinfo = f"""\
hostname: {host}
ip-address: 10.0.0.1
public-ip-address: unknown
netmask: 255.255.255.0
default-gateway: 10.0.0.254
ip-assignment: static
ipv6-address: unknown
ipv6-link-local-address: {ll}/64
ipv6-default-gateway:
mac-address: {mac}
time: {time.strftime("%a %b %d %H:%M:%S %Y")}
uptime: {up}
family: {family}
model: {model}
serial: {serial}
cloud-mode: non-cloud
sw-version: {ver["sw_version"]}
global-protect-client-package-version: 6.2.0-33
app-version: {ver["app_version"]}
app-release-date: 2026/03/28 14:30:00 CET
av-version: {ver["av_version"]}
av-release-date: 2026/03/28 10:05:59 CET
threat-version: {ver["threat_version"]}
threat-release-date: 2026/03/28 14:30:00 CET
wf-private-version: 0
wf-private-release-date: unknown
url-db: paloaltonetworks
wildfire-version: 0
wildfire-release-date: unknown
url-filtering-version: 20260328.20411
logdb-version: {ver["logdb_version"]}
platform-family: {family}
vpn-disable-mode: off
multi-vsys: off
operational-mode: normal"""

    def row(*c: str) -> str:
        return f"{c[0]:<20} {c[1]:<6} {c[2]:<18} {c[3]:<18} {c[4]:<10}"

    rows = [
        row("Name", "Tag", "IPv4 Address", "IPv6 Address", "State"),
        row("----", "---", "------------", "------------", "-----"),
        row("management", "0", "10.0.0.1/24", f"{ll}/64", "up"),
    ]
    for i in range(1, _PANOS_IFACES.get(model, 8) + 1):
        addr = {1: "192.168.1.1/24", 2: "10.10.10.1/24"}.get(i, "N/A")
        rows.append(row(f"ethernet1/{i}", "0", addr, "N/A", "up" if i <= 2 else "down"))
    return {
        "show_system_info.txt": sysinfo,
        "show_interface_all.txt": "\n".join(rows),
        "show_security_policy.txt": _PANOS_POLICY,
    }


class IncompleteIdentity(Exception):
    """Some of the PAN-OS core identity files exist and some do not. They must agree with
    each other, so a fresh draw is never mixed with existing values."""

    def __init__(self, directory: Path, missing: list[str]) -> None:
        super().__init__(
            f"{directory} has part of the device identity but lacks {', '.join(missing)}: "
            "restore them from a backup, or remove the rest to generate a new identity"
        )
        self.directory = directory
        self.missing = missing


class InvalidIdentity(Exception):
    """An existing identity file holds something that is not what a generator writes."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"{path} does not hold a valid value; fix or remove it")
        self.path = path


_MAX_VALUE_BYTES = 256
_READ_TIMEOUT = 10  # seconds; a read of a regular file takes milliseconds
_MAX_VERSION_BYTES = 1024
_SHAPES: dict[str, re.Pattern[str]] = {
    "serial": re.compile(r"[0-9]{12}", re.ASCII),
    "hostname": re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", re.ASCII),
    "model": re.compile(r"[A-Za-z0-9-]{1,32}", re.ASCII),
    "mac": re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE | re.ASCII),
    "etag_seed": re.compile(r"[0-9a-f]{8}", re.ASCII),
}
_RELEASE = re.compile(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}", re.ASCII)
_CONTENT = re.compile(r"[0-9]{3,5}-[0-9]{3,5}", re.ASCII)
_VERSION_KEYS: dict[str, re.Pattern[str]] = {
    "sw_version": _RELEASE,
    "app_version": _CONTENT,
    "av_version": _CONTENT,
    "threat_version": _CONTENT,
    "logdb_version": _RELEASE,
}


def _require_regular(path: Path) -> None:
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):  # metadata only, no content
            raise InvalidIdentity(path)
    except OSError:
        raise InvalidIdentity(path) from None


def _read_as_service(run: Runner, path: Path, limit: int) -> str:
    """Read an existing file under the identity tree AS the service account: root never
    reads content there, so a swapped-in symlink cannot make it read an arbitrary file.
    Only a regular file is read (a FIFO would hang the run), and ``head -c`` bounds the
    bytes taken (a file without end would exhaust memory). ``timeout -s KILL`` inside the
    command kills the ``head`` that runs as the service account if it blocks (a FIFO swapped
    in after the check); the runner-level timeout only guards ``sudo`` itself."""
    _require_regular(path)
    argv = [
        "timeout",
        "-s",
        "KILL",
        str(_READ_TIMEOUT),
        "head",
        "-c",
        str(limit + 1),
        "--",
        str(path),
    ]
    try:
        res = run.run(
            argv,
            as_user=SERVICE_USER,
            timeout=_READ_TIMEOUT + 5,
            check=False,
        )  # fmt: skip
    except CommandTimedOut:  # outer guard: sudo itself did not return
        raise InvalidIdentity(path) from None
    except UnicodeDecodeError:  # bytes the service account planted; no generator writes them
        raise InvalidIdentity(path) from None
    if res.rc in (124, 137):  # the file blocked after the type check
        raise InvalidIdentity(path)
    if res.rc != 0:
        raise CommandFailed(argv, res)
    out = res.out
    if len(out.encode()) > limit:
        raise InvalidIdentity(path)
    return out.strip()


def _read_value(run: Runner, path: Path, kind: str) -> str:
    text = _read_as_service(run, path, _MAX_VALUE_BYTES)
    if not _SHAPES[kind].fullmatch(text):
        raise InvalidIdentity(path)
    return text


def _read_version(run: Runner, path: Path) -> dict[str, str]:
    text = _read_as_service(run, path, _MAX_VERSION_BYTES)
    try:
        data = json.loads(text)
    except ValueError:
        raise InvalidIdentity(path) from None
    if (
        not isinstance(data, dict)
        or set(data) != set(_VERSION_KEYS)
        or not all(isinstance(v, str) and _VERSION_KEYS[k].fullmatch(v) for k, v in data.items())
    ):
        raise InvalidIdentity(path)
    return data


def _ensure_file(
    path: Path, content: Callable[[], str], *, mode: str, run: Runner, created: list[str]
) -> None:
    """Create a single file from stdin as the service account; an existing one is left alone."""
    if _present(path):
        return
    tmp = path.with_name(f".{path.name}.new")
    if _present(tmp):  # leftover of a crashed run
        _as_service(run, ["rm", "-f", str(tmp)])
    _mkdir_private(path.parent, run, created)
    write_stdin_as(run, SERVICE_USER, tmp, int(mode, 8), content() + "\n")
    _as_service(run, ["mv", "-n", str(tmp), str(path)])
    created.append(str(path))


# ------------------------------------------------------------------ monolith certificate

_ORGS = ("Northwind", "Contoso", "Fabrikam", "Tailspin", "Wingtip", "Litware", "Adatum")
_COUNTRIES = ("US", "DE", "NL", "GB", "FR", "SE", "CA")


def api_pair(state_dir: Path) -> tuple[Path, Path]:
    """(certificate, key) the API and WebUI present, per installation (sensor.env points
    TLS_CERT_FILE and TLS_KEY_FILE here). Without them the API would generate its own pair
    on first start with a subject that is the same on every installation."""
    d = state_dir / "identity" / "api"
    return d / "api.crt", d / "api.key"


def _api_subject(rng: Any) -> str:
    """A host-like name, random per installation; never the product, never a fixed CN."""
    return f"{_word(rng, 3, 6)}{_digits(rng, 2)}.{_word(rng)}.{rng.choice(('com', 'net', 'org', 'io'))}"


def _monolith_subject(rng: Any) -> str:
    return (
        f"/C={rng.choice(_COUNTRIES)}/O={rng.choice(_ORGS)} {_title(rng)}"
        f"/CN={_word(rng)}{_digits(rng, 2)}.{_word(rng)}.{rng.choice(('com', 'net', 'org'))}"
    )


# ------------------------------------------------------------------ secrets


def _read_keys(path: Path) -> set[str]:
    if not path.exists():
        return set()
    keys = set()
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            keys.add(line.split("=", 1)[0].strip())
    return keys


def _wanted_secrets(cfg: SensorConfig, rng: Any) -> dict[str, Callable[[], str]]:
    """Key -> value factory, in file order. Factories are only called for missing keys,
    so a re-run with a different ``rng`` consumes nothing and changes nothing."""
    wanted: dict[str, Callable[[], str]] = {
        "DB_PASSWORD": lambda: _secret_token(32),
        # Empty in config.py means an unauthenticated API.
        "API_AUTH_PASSWORD": lambda: _secret_token(32),
        # Empty in config.py means the credential vault has no master key.
        "VAULT_MASTER_KEY": lambda: _secret_hex(32),
    }
    if cfg.waf_canary.enabled:
        wanted["WAF_CANARY_SALT"] = lambda: _secret_hex(16)
        # An invented name: the public pool in deception_waf.WAF_VENDORS is no secret, and
        # an explicit vendor is accepted by ``vendor_for_host`` and folded into the tokens.
        wanted["WAF_CANARY_VENDOR"] = lambda: (
            f"{_title(rng)}{rng.choice(('-WAF', '-FW', 'Shield', 'GW'))}"
        )
    if any(d in cfg.decoys for d in _LLM_DECOYS):
        if not cfg.llm.persona_company:
            wanted["LLM_HP_COMPANY"] = lambda: (
                f"{_title(rng)} {rng.choice(('Technologies', 'Systems', 'Labs'))}"
            )
        if not cfg.llm.persona_assistant:
            wanted["LLM_HP_ASSISTANT"] = lambda: (
                f"{_title(rng)}{rng.choice(('Assist', 'Bot', 'Pilot'))} AI"
            )
        if not cfg.llm.persona_model:
            wanted["LLM_HP_MODEL"] = lambda: f"{_word(rng)}-assistant-v{rng.randint(1, 4)}"
    return wanted


def _ensure_secrets(
    cfg: SensorConfig,
    secrets_path: Path,
    rng: Any,
    chown: Callable[..., Any],
    created: list[str],
    before_append: Callable[[], None],
) -> None:
    present = _read_keys(secrets_path)
    missing = {k: f for k, f in _wanted_secrets(cfg, rng).items() if k not in present}
    if not missing:
        return
    lines = "".join(f"{k}={make()}\n" for k, make in missing.items())
    if secrets_path.exists():
        before_append()  # running units read this file: they will need a restart
        old = secrets_path.read_text()
        with secrets_path.open("a") as fh:
            fh.write(("" if old.endswith("\n") or not old else "\n") + lines)
    else:
        secrets_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(secrets_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "w") as fh:
            fh.write(lines)
        secrets_path.chmod(0o640)
        chown(secrets_path, "root", SECRETS_GROUP)
    created.extend(missing)


# ------------------------------------------------------------------ entry point


def ensure(
    cfg: SensorConfig,
    *,
    state_dir: Path,
    secrets_path: Path,
    rng: Any,
    run: Runner,
    chown: Callable[..., Any] = shutil.chown,
    before_secrets_append: Callable[[], None] = lambda: None,
) -> Generated:
    """Create whatever identity is missing; never touch what exists. ``before_secrets_append``
    runs before a key is added to an EXISTING secrets file (units already read it)."""
    out = Generated()
    created = out.created
    selected = [BY_NAME[name] for name in cfg.decoys]
    root = state_dir / "identity"

    # Plan first, so an unsafe path stops us before any command or write.
    pairs: list[tuple[Honeypot, str, Path, Path]] = []
    seen: set[Path] = set()
    for hp in selected:
        for cert_c, key_c, _manifest_cn in hp.certs:
            cert = _host_path(cert_c, state_dir, hp)
            if cert not in seen:
                seen.add(cert)
                pairs.append((hp, cert_c, cert, _host_path(key_c, state_dir, hp)))
    panos = any(d in cfg.decoys for d in _PANOS_DECOYS)
    _panos_files = ("serial", "model", "hostname", "mac", "etag_seed", "version.json")
    tls = root / "paloalto" / "tls"
    guarded = [root / v for v in dict.fromkeys(hp.identity for hp in selected if hp.identity)]
    guarded += [p for _, _, c, k in pairs for p in (c, k)]
    panos_id = root / "paloalto" / "identity"
    honey = [root / "honeypot" / "honey.crt", root / "honeypot" / "honey.key"]
    if panos:
        guarded += [tls / n for n in ("management.crt", "management.key", "ssh_host_rsa_key")]
        guarded += [tls / "ssh_host_rsa_key.pub", tls / "captive.crt", tls / "captive.key"]
        guarded += [panos_id] + [panos_id / n for n in _panos_files]
        guarded += [panos_id.parent / "templates"]
        guarded += [panos_id.parent / "templates" / n for n in _PANOS_TEMPLATE_NAMES]
    if "honeypot" in cfg.decoys:
        guarded += honey
    api_cert, api_key = api_pair(state_dir)
    guarded += [api_cert.parent, api_cert, api_key]
    for path in guarded:
        _refuse_symlinks(root, path)
        _present(path)  # a file where a directory should be raises UnsafePath, before any command
    # Every decoy's quadlet bind-mounts this; podman does not create a missing bind source.
    logs = state_dir / HOST_LOG_DIR_NAME
    _refuse_symlinks(state_dir, logs)

    # Existing values the PAN-OS certificates and templates are rendered from are read (as the
    # service account) and validated BEFORE anything is created, so a bad one stops us early.
    existing: dict[str, Any] = {}
    if panos:
        core = ("serial", "model", "hostname", "mac", "version.json")
        have = [n for n in core if _present(panos_id / n)]
        if have and len(have) != len(core):
            raise IncompleteIdentity(panos_id, [n for n in core if n not in have])
        tdir = panos_id.parent / "templates"
        need: set[str] = set()
        if not (_present(tls / "management.crt") and _present(tls / "management.key")):
            need.add("serial")
        if not (_present(tls / "captive.crt") and _present(tls / "captive.key")):
            need.add("hostname")
        if not all(_present(tdir / n) for n in _PANOS_TEMPLATE_NAMES):
            need |= {"serial", "hostname", "model", "mac", "version.json"}
        for name in sorted(need):  # kind of file first, so nothing is read if one is a FIFO
            if _present(panos_id / name):
                _require_regular(panos_id / name)
        for name in sorted(need):
            path = panos_id / name
            if _present(path):
                existing[name] = (
                    _read_version(run, path)
                    if name == "version.json"
                    else _read_value(run, path, name)
                )

    _ensure_secrets(cfg, secrets_path, rng, chown, created, before_secrets_append)

    if selected:
        _mkdir_private(logs, run, created)

    for volume in dict.fromkeys(hp.identity for hp in selected if hp.identity):
        _mkdir_private(root / volume, run, created)

    for hp, cert_c, cert, key in pairs:
        choice = cfg.certificates.get(hp.name)
        imported = (
            (choice.import_cert, choice.import_key) if choice and choice.mode == "import" else None
        )
        _ensure_tls_pair(
            cert,
            key,
            functools.partial(_common_name, hp.name, cert_c, rng),
            import_from=imported,
            days=lambda: rng.randint(730, 3650),
            run=run,
            created=created,
        )

    if "honeypot" in cfg.decoys:
        # The monolith generates honey.{crt,key} itself, with a fixed subject, only when
        # either is missing; a complete pair made here means that code never runs.
        _ensure_tls_pair(
            honey[0],
            honey[1],
            functools.partial(_monolith_subject, rng),
            import_from=None,
            days=lambda: rng.randint(730, 3650),
            run=run,
            created=created,
            subject_is_full=True,
        )

    if panos:
        _mkdir_private(panos_id, run, created)
        values: dict[str, str] = {}

        def value(name: str) -> str:
            if not values:  # drawn once, and only when something is missing
                values.update(_panos_values(rng))
            return values[name]

        for name in _panos_files:
            _ensure_file(
                panos_id / name,
                functools.partial(value, name),
                mode="0644",
                run=run,
                created=created,
            )

        def known(name: str) -> str:
            """The device's own (validated) value if it already has one, else the drawn one."""
            return str(existing[name]) if name in existing else value(name)

        templates = panos_id.parent / "templates"
        _mkdir_private(templates, run, created)
        missing = [n for n in _PANOS_TEMPLATE_NAMES if not _present(templates / n)]
        if missing:
            ident = {n: known(n) for n in ("model", "serial", "hostname", "mac")}
            ver = existing.get("version.json") or json.loads(value("version.json"))
            rendered = _panos_templates(rng, ident, ver)
            for name in missing:
                _ensure_file(
                    templates / name,
                    functools.partial(rendered.__getitem__, name),
                    mode="0644",
                    run=run,
                    created=created,
                )
        _mkdir_private(tls, run, created)

        # PAN-OS issues the management certificate to the serial number.
        _ensure_tls_pair(
            tls / "management.crt",
            tls / "management.key",
            lambda: known("serial"),
            import_from=None,
            days=lambda: rng.randint(730, 3650),
            run=run,
            created=created,
        )

        def captive_name() -> str:
            return f"{known('hostname')}-captive"

        _ensure_tls_pair(
            tls / "captive.crt",
            tls / "captive.key",
            captive_name,
            import_from=None,
            days=lambda: rng.randint(200, 730),
            run=run,
            created=created,
        )
        host_key = tls / "ssh_host_rsa_key"
        tmp_key = tls / ".ssh_host_rsa_key.new"
        tmp_pub = tls / ".ssh_host_rsa_key.new.pub"

        def keygen(_tmp_pub: Path, tmp_k: Path) -> None:
            _as_service(
                run, ["ssh-keygen", "-t", "rsa", "-b", "2048", "-f", str(tmp_k), "-N", "", "-q"]
            )

        _ensure_pair(
            host_key.with_name(host_key.name + ".pub"),
            host_key,
            keygen,
            tmp_first=tmp_pub,
            tmp_last=tmp_key,
            mode_first="0644",
            mode_last="0600",
            run=run,
            created=created,
        )
    # The API's certificate: always (the API is the WebUI and runs on every sensor). Last, so
    # the decoys' values drawn from ``rng`` are those earlier versions drew.
    _mkdir_private(api_cert.parent, run, created)
    _ensure_tls_pair(
        api_cert,
        api_key,
        functools.partial(_api_subject, rng),
        import_from=None,
        days=lambda: rng.randint(730, 3650),
        run=run,
        created=created,
    )
    return out
