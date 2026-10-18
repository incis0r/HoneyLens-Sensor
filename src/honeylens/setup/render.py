"""Turn ``sensor.toml`` into a plan: the files to write and the host steps to run.

``plan`` is pure: it reads nothing on the host and changes nothing, so ``honeylens-setup
plan`` and ``apply`` show the same thing. ``describe`` turns a plan into the text the operator
approves: decoys and ports, every host change, every file with a diff, and what will be
generated -- never a secret value. ``apply`` executes the plan.

A secret that is not generated yet renders as the literal ``<generated>``.
"""

from __future__ import annotations

import difflib
import ipaddress
import pwd
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from honeylens.honeypots.cli import QuadletOptions, firewalld_forwards, quadlet
from honeylens.honeypots.manifest import BY_NAME, HOST_LOG_DIR_NAME, Honeypot
from honeylens.setup.identity import api_pair
from honeylens.setup.model import SensorConfig

GENERATED = "<generated>"
SERVICE_USER = "sensor"
VENV_BIN = "/opt/honeylens/venv/bin"
REGISTRY = "localhost"

# The defaults config.py reads (DB_NAME, DB_USER, DB_PORT). DB_HOST is spelled as the
# address the pg_hba rule below admits, not "localhost", which may resolve to either family.
DB_NAME = "sensor"
DB_USER = "sensor_user"
DB_HOST = "127.0.0.1"
DB_PORT = 5432
PG_HBA_SOURCES = ("127.0.0.1/32", "::1/128")

SSH_PORT = 22
API_PORT = 60443  # config.API_TLS_PORT's default: the honeylens-api unit sets no other
# sensor.env's API_HOST while the addresses of the chosen interfaces are not known (plan only).
RESOLVED_WHEN_APPLYING = "<resolved when applying: addresses of "
# apply.REVERT_AFTER_S, stated in the plan (render cannot import apply; a test keeps them equal).
SSHD_REVERT_AFTER_S = 120

# Which variable makes each decoy believe a proxy about the real client address
# (proxy_protocol.py, docs/deploy-behind-nginx.md). HONEYLENS_PROXY_PROTOCOL: a PROXY
# preamble on the stream; HONEYLENS_HTTP_PROXY: the X-Real-IP header of a reverse-proxied
# HTTP request. Measured from the decoy sources (a test keeps this table honest): decoys
# not listed read neither variable, so nothing can make them trust a proxy.
_PP = "HONEYLENS_PROXY_PROTOCOL"
_HTTP = "HONEYLENS_HTTP_PROXY"
PROXY_TRUST: dict[str, tuple[str, ...]] = {
    "netscaler": (_PP, _HTTP),
    "sharepoint": (_PP, _HTTP),
    "llm": (_HTTP,),
    "llm-tls": (_HTTP,),
    "cms": (_HTTP,),
    "collector": (_HTTP,),
    "honeypot": (_HTTP,),
}

# Vendor decoys write their own line format to files only their own ingest reads; without
# the timer and the log path the decoy runs and nothing is stored.
_VENDOR_INGEST: dict[str, tuple[str, tuple[str, ...]]] = {
    "fortigate": ("honeylens-ingest-fortigate.timer", ("FORTIGATE_LOG_FILE",)),
    "paloalto": ("honeylens-ingest-paloalto.timer", ("PALOALTO_LOG_FILE",)),
    "paloalto-ssh": ("honeylens-ingest-paloalto.timer", ("PALOALTO_SSH_LOG_FILE",)),
}
_LLM_DECOYS = ("llm", "llm-tls")
# Decoys that answer the OpenAI/Ollama paths through `honeypots/ai_endpoints.py`. They present
# the same assistant as the LLM decoy only if they are given the same persona: without it the
# two surfaces of one host named different companies and different models.
_AI_ENDPOINT_DECOYS = ("k8s", "nginx")
_LLM_PERSONA = (
    ("LLM_HP_COMPANY", "persona_company"),
    ("LLM_HP_ASSISTANT", "persona_assistant"),
    ("LLM_HP_MODEL", "persona_model"),
)
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")


@dataclass(frozen=True)
class Paths:
    """Every location the configurator reads or writes, so tests can point it at tmp_path."""

    etc: Path = Path("/etc/honeylens")
    state: Path = Path("/var/lib/honeylens")
    images: Path = Path("/usr/share/honeylens/images")
    digests: Path = Path("/usr/share/honeylens/image-digests.txt")
    # None = /etc/containers/systemd/users/<uid of sensor>, resolved by ``quadlet_dir``.
    quadlets: Path | None = None
    user_units: Path = Path("/etc/systemd/user")
    system_units: Path = Path("/etc/systemd/system")
    # Where honeylens-sensor installs its units (%{_userunitdir}, %{_unitdir}): a unit is
    # "ours" to stop only if its file is there (see unplanned_units).
    packaged_user_units: Path = Path("/usr/lib/systemd/user")
    packaged_system_units: Path = Path("/usr/lib/systemd/system")
    sshd_dropin: Path = Path("/etc/ssh/sshd_config.d/01-honeylens-management.conf")
    subuid: Path = Path("/etc/subuid")
    subgid: Path = Path("/etc/subgid")
    linger: Path = Path("/var/lib/systemd/linger")
    pgdata: Path = Path("/var/lib/pgsql/data")
    # Root-only (tmpfs, 0600): what the sshd revert timer restores if apply dies mid-move.
    sshd_revert_state: Path = Path("/run/honeylens/sshd-revert.json")
    # The owner the revert state's directory must have (root; tests run unprivileged).
    root_uid: int = 0
    # uid of the service account; None = looked up in the password database.
    service_uid: int | None = None
    # home of the service account; None = looked up in the password database.
    service_home: Path | None = None
    # gid of the service account's group (secrets.env's group); None = looked up.
    service_gid: int | None = None

    @property
    def secrets(self) -> Path:
        return self.etc / "secrets.env"

    @property
    def sensor_env(self) -> Path:
        return self.etc / "sensor.env"

    @property
    def firewall_ledger(self) -> Path:
        """Root-owned record of the firewalld rules this configurator added (fwledger)."""
        return self.etc / "firewalld-rules.json"

    @property
    def applied_build(self) -> Path:
        """Root-owned record of the build identity (setup.build) the last complete apply
        restarted every unit onto."""
        return self.etc / "applied-build"

    @property
    def restart_pending(self) -> Path:
        """Root-owned record of units a run rewrote settings for and has not yet restarted."""
        return self.etc / ".restart-pending"

    def quadlet_dir(self) -> Path:
        if self.quadlets is not None:
            return self.quadlets
        return _service_quadlet_dir()


def _service_quadlet_dir() -> Path:
    """Where rootless quadlets of the service account live, outside its own home.

    That the podman generator reads ``/etc/containers/systemd/users/<uid>`` for the account's
    user manager (podman >= 4.4 documents it) and accepts a root-owned 0640 file with group
    ``sensor`` there: confirmed on Rocky 9.9 / podman 5.8.5; Rocky 10 open.
    """
    return Path("/etc/containers/systemd/users") / str(pwd.getpwnam(SERVICE_USER).pw_uid)


@dataclass(frozen=True)
class Step:
    kind: str
    argv: list[str]
    as_user: str | None
    why: str


@dataclass(frozen=True)
class Plan:
    files: dict[Path, str]
    steps: list[Step]
    # path -> (mode, group); the owner is always root.
    modes: dict[Path, tuple[int, str]] = field(default_factory=dict)
    decoys: tuple[str, ...] = ()
    notes: list[str] = field(default_factory=list)
    # Secret key NAMES that apply generates when missing, and identity material.
    generated: list[str] = field(default_factory=list)
    # Secret VALUES the plan carries (quadlets need some); describe replaces each one.
    redact: tuple[str, ...] = field(default=(), repr=False)


# ------------------------------------------------------------------ helpers


def _check_inputs(cfg: SensorConfig) -> None:
    """Values that end up in env files and unit lines must not be able to inject lines."""
    if not cfg.presented_name:
        raise ValueError("presented_name: empty; the decoys would present the real hostname")
    if not _SAFE_NAME.fullmatch(cfg.presented_name):
        raise ValueError(f"presented_name: {cfg.presented_name!r} is not a plain host name")
    if cfg.features.ai_backend and not _SAFE_NAME.fullmatch(cfg.features.ai_backend):
        raise ValueError(f"features.ai_backend: {cfg.features.ai_backend!r} is not a plain name")
    if cfg.exposure == "proxy":
        try:
            ipaddress.ip_network(cfg.proxy_address, strict=False)
        except ValueError:
            raise ValueError(
                f"proxy_address: {cfg.proxy_address!r} is not an address or network"
            ) from None
    for name in cfg.decoys:
        if name not in BY_NAME:
            raise ValueError(f"decoys: unknown decoy {name!r}")
    if cfg.hardening.move_sshd and not 1 <= cfg.management_port <= 65535:
        raise ValueError(
            f"management_port: {cfg.management_port} is not a valid port; moving sshd needs one"
        )


def _unit_env(key: str, value: str) -> str:
    """One ``Environment=`` line, quoted the way systemd and quadlet parse it."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(f"{key}: control character in value")
    escaped = value.replace("%", "%%")
    if any(c in escaped for c in " \"\\'"):
        inner = escaped.replace("\\", "\\\\").replace('"', '\\"')
        return f'Environment="{key}={inner}"'
    return f"Environment={key}={escaped}"


def _with_env(text: str, lines: list[str]) -> str:
    if not lines:
        return text
    anchor = "Environment=TZ=UTC\n"
    if anchor not in text:
        raise RuntimeError("quadlet text has no Environment=TZ=UTC line to extend")
    return text.replace(anchor, anchor + "".join(f"{ln}\n" for ln in lines), 1)


_WAY_BACK = (
    f"; if an earlier run moved sshd off {SSH_PORT}, its Port line for the management port "
    "is removed in the same two phases. It is refused before anything changes when sshd would "
    f"not be on {SSH_PORT} without that line, when firewalld forwards {SSH_PORT} through a "
    "rule not recorded as ours (every zone and policy, ranges and rich rules), when firewalld "
    f"does not admit {SSH_PORT}/tcp in the zone(s) management traffic arrives in, or has a "
    f"rule there (or a policy towards the host) that would drop or reject {SSH_PORT} - each "
    "read in the permanent and the runtime configuration - and when firewalld is stopped but "
    "enabled (it would load its permanent zones at boot); direct rules and nft rules outside "
    f"firewalld's configuration are not checked, and honeylens-setup does not open {SSH_PORT}. "
    "Otherwise the firewalld step above removes the recorded forward of "
    f"{SSH_PORT} to the decoy; sshd listens on {SSH_PORT} and the management port; you log in "
    f"on {SSH_PORT} from a second terminal (unattended, with "
    "--assume-management-port-reachable, only the SSH banner is checked); only then does the "
    "Port line go (revert armed). If a check fails after the firewalld step, sshd is restored "
    f"to the management port and {SSH_PORT} is answered by neither sshd nor the decoy until "
    "the next successful run. The management port's firewalld opening (not recorded in the "
    "ledger) stays open until you remove it, and its SELinux label stays"
)


def _wants_ssh_port(hp: Honeypot) -> bool:
    return SSH_PORT in hp.ports and not hp.udp


def moves_sshd(cfg: SensorConfig) -> bool:
    """THE predicate for "sshd is moved off port 22": move_sshd is set AND a selected decoy
    wants port 22. apply, the plan and the proof all use this one; with move_sshd set and no
    such decoy, sshd is not moved (and an earlier move is undone)."""
    return cfg.hardening.move_sshd and any(
        _wants_ssh_port(BY_NAME[d]) for d in cfg.decoys if d in BY_NAME
    )


def _forwards(hps: list[Honeypot]) -> list[str]:
    """``--add-forward-port=...`` arguments, from the generator the fleet already uses."""
    out = []
    prefix = "firewall-cmd --permanent "
    for line in firewalld_forwards(hps).splitlines():
        if line.startswith(prefix + "--add-forward-port="):
            out.append(line[len(prefix) :].split("  #", 1)[0].strip())
    return out


def _wanted_secret_keys(cfg: SensorConfig) -> list[str]:
    keys = ["DB_PASSWORD", "API_AUTH_PASSWORD", "VAULT_MASTER_KEY"]
    if cfg.waf_canary.enabled:
        keys += ["WAF_CANARY_SALT", "WAF_CANARY_VENDOR"]
    if any(d in cfg.decoys for d in _LLM_DECOYS + _AI_ENDPOINT_DECOYS):
        keys += [key for key, attr in _LLM_PERSONA if not getattr(cfg.llm, attr)]
    return keys


# ------------------------------------------------------------------ files


def _api_host(cfg: SensorConfig, addresses: Mapping[str, tuple[str, ...]] | None) -> str:
    names = cfg.management_interfaces
    if addresses is None:
        return f"{RESOLVED_WHEN_APPLYING}{', '.join(names)}>"
    missing = [n for n in names if not addresses.get(n)]
    if missing:
        raise ValueError(f"management_interfaces: no address resolved for {', '.join(missing)}")
    flat = dict.fromkeys(a for n in names for a in addresses[n])
    for a in flat:
        ipaddress.ip_address(a)  # an address, not text that could inject a line
    return ",".join(flat)


def _sensor_env(
    cfg: SensorConfig, paths: Paths, addresses: Mapping[str, tuple[str, ...]] | None = None
) -> str:
    lines = [
        "# Generated by honeylens-setup from /etc/honeylens/sensor.toml: edit that, then apply.",
        f"# Non-secret settings only; secrets are in {paths.secrets}.",
        f"SENSOR_HOSTNAME={cfg.presented_name}",
        f"DB_HOST={DB_HOST}",
        f"DB_PORT={DB_PORT}",
        f"DB_NAME={DB_NAME}",
        f"DB_USER={DB_USER}",
        f"DECEPTION_ENABLED={'true' if cfg.features.ttl_deception else 'false'}",
        f"AI_ANALYSIS_ENABLED={'true' if cfg.features.ai_backend else 'false'}",
    ]
    if cfg.features.ai_backend:
        lines.append(f"AI_PROVIDER={cfg.features.ai_backend}")
    if cfg.management_interfaces:
        # Only then: with every interface the API keeps its default bind and this file the
        # text it had, so an unchanged host restarts nothing.
        lines.append(f"API_HOST={_api_host(cfg, addresses)}")
    # The API's per-installation certificate (identity.ensure makes it), not the pair the API
    # would generate itself.
    cert, key = api_pair(paths.state)
    lines += [f"TLS_CERT_FILE={cert}", f"TLS_KEY_FILE={key}"]
    logs = f"{paths.state}/{HOST_LOG_DIR_NAME}"
    # The host side of the decoys' log mount: config.py's default is the container side.
    lines.append(f"HONEYPOTNG_LOG_DIR={logs}/honeypotng")
    for name in cfg.decoys:
        if name in _VENDOR_INGEST:
            for var in _VENDOR_INGEST[name][1]:
                lines.append(f"{var}={BY_NAME[name].env[var].replace('{logs}', logs)}")
    return "\n".join(lines) + "\n"


def _env_dropin(paths: Paths, *, user: bool) -> str:
    text = (
        "# Generated by honeylens-setup: non-secret settings for every honeylens-* unit.\n"
        "[Service]\n"
        f"EnvironmentFile={paths.sensor_env}\n"
    )
    if user:
        # config.py keeps certs, pcaps, archives and runtime data under SENSOR_HOME, whose
        # default is the root-owned code tree. Only the service account's units move it to
        # the state directory: a root unit must not write in a directory that account owns.
        text += f"Environment=SENSOR_HOME={paths.state}\n"
    return text


def _retention_dropin(days: int) -> str:
    return (
        "# Generated by honeylens-setup: retention period from sensor.toml.\n"
        "[Service]\n"
        "ExecStart=\n"
        f"ExecStart={VENV_BIN}/honeylens-db-archive --days {days} --retention-days {days}\n"
    )


def _quadlet(
    hp: Honeypot, cfg: SensorConfig, *, version: str, secrets: Mapping[str, str], paths: Paths
) -> str:
    canary = cfg.waf_canary.enabled
    options = QuadletOptions(
        sensor_hostname=cfg.presented_name,
        waf_canary=canary,
        waf_salt=secrets.get("WAF_CANARY_SALT", GENERATED) if canary else "",
        waf_vendor=secrets.get("WAF_CANARY_VENDOR", GENERATED) if canary else "",
        h2_capture=False,
    )
    text = quadlet(
        hp, state_dir=str(paths.state), image_tag=version, registry=REGISTRY, options=options
    )
    extra: list[str] = []
    if cfg.exposure == "proxy":
        extra += [_unit_env(var, cfg.proxy_address) for var in PROXY_TRUST.get(hp.name, ())]
    if hp.name in _LLM_DECOYS + _AI_ENDPOINT_DECOYS:
        for key, attr in _LLM_PERSONA:
            extra.append(_unit_env(key, getattr(cfg.llm, attr) or secrets.get(key, GENERATED)))
    if hp.name in _LLM_DECOYS:
        if cfg.llm.backend == "ollama":
            extra.append(_unit_env("OLLAMA_URL", cfg.llm.ollama_url))
            extra.append(_unit_env("LLM_HP_OLLAMA_MODEL", cfg.llm.ollama_model))
    return _with_env(text, extra)


# ------------------------------------------------------------------ steps


def host_units(cfg: SensorConfig) -> list[str]:
    # The API is the WebUI: always. The honeypot ingest is what stores decoy events: without
    # it a packaged host records nothing, so it runs whenever any decoy is selected.
    units = ["honeylens-api.service"]
    if cfg.decoys:
        units.append("honeylens-ingest-honeypot.service")
    units += ["honeylens-db-retention.timer", "honeylens-refresh-stats.timer"]
    if cfg.features.ai_backend:
        units += ["honeylens-ai-analyzer.service", "honeylens-profiler.service"]
    for name in cfg.decoys:
        if name in _VENDOR_INGEST:
            units.append(_VENDOR_INGEST[name][0])
    return list(dict.fromkeys(units))


TTL_UNIT = "honeylens-ttl-deception.service"
# Every unit host_units() can name for some configuration, plus the root TTL unit: the units
# this configurator starts, and so the only ones it stops when a configuration no longer
# needs them. Packaged units it never plans (honeylens-auto-backfill.timer,
# honeylens-mitm@.service) are the operator's to run and are never touched.
MANAGED_USER_UNITS = (
    "honeylens-api.service",
    "honeylens-ingest-honeypot.service",
    "honeylens-db-retention.timer",
    "honeylens-refresh-stats.timer",
    "honeylens-ai-analyzer.service",
    "honeylens-profiler.service",
    *dict.fromkeys(unit for unit, _keys in _VENDOR_INGEST.values()),
)


def unplanned_units(cfg: SensorConfig) -> list[tuple[str, bool]]:
    """(unit, is a root unit) for every managed unit ``cfg`` does not need. apply stops and
    disables those that are enabled or running AND whose file honeylens-sensor installed."""
    planned = set(host_units(cfg))
    out = [(u, False) for u in MANAGED_USER_UNITS if u not in planned]
    if not cfg.features.ttl_deception:
        out.append((TTL_UNIT, True))
    return out


def _steps(cfg: SensorConfig, hps: list[Honeypot], paths: Paths, n_files: int) -> list[Step]:
    s: list[Step] = []
    mp = cfg.management_port
    s.append(
        Step(
            "subuid",
            [
                "usermod",
                "--add-subuids",
                "<free range>",
                "--add-subgids",
                "<free range>",
                SERVICE_USER,
            ],
            None,
            f"only if {SERVICE_USER} has no line in {paths.subuid} / {paths.subgid}: "
            "a free 65536-wide sub-uid/sub-gid range for rootless podman",
        )
    )
    s.append(
        Step(
            "linger",
            ["loginctl", "enable-linger", SERVICE_USER],
            None,
            f"keep {SERVICE_USER}'s user manager (and the decoys) running without a login",
        )
    )
    hba = ", ".join(PG_HBA_SOURCES)
    s += [
        Step("postgresql", ["postgresql-setup", "--initdb"], None,
             f"PostgreSQL: initialise the cluster, only if {paths.pgdata} is uninitialised"),
        Step("postgresql", [], None,
             f"PostgreSQL: pg_hba.conf gets a marked block admitting {DB_USER} to {DB_NAME} "
             f"from {hba} with scram-sha-256, ahead of the default (ident) rules"),
        Step("postgresql", ["systemctl", "enable", "--now", "postgresql"], None,
             "PostgreSQL: enable and start the host database"),
        Step("postgresql", ["psql", "-v", "ON_ERROR_STOP=1", "--no-psqlrc", "-d", "postgres"],
             "postgres",
             f"PostgreSQL: create role {DB_USER} and database {DB_NAME} if missing; the "
             "password travels on stdin"),
    ]  # fmt: skip
    s.append(
        Step(
            "migrate",
            [
                "env",
                f"HONEYLENS_ENV_FILE={paths.secrets}",
                f"DB_HOST={DB_HOST}",
                f"DB_PORT={DB_PORT}",
                f"DB_NAME={DB_NAME}",
                f"DB_USER={DB_USER}",
                f"{VENV_BIN}/honeylens-migrate",
            ],
            SERVICE_USER,
            "apply the database schema migrations",
        )
    )
    s.append(
        Step(
            "images",
            ["podman", "pull", f"oci:{paths.images}:hp-<name>"],
            SERVICE_USER,
            f"load {len(hps)} decoy images from {paths.images}, verified against "
            f"{paths.digests}, tagged {REGISTRY}/honeylens/hp-<name>:<build identity> (the "
            "build id of BUILD_INFO and the digest list: a new build is a new tag, so its "
            "quadlets change and the decoys restart onto it)",
        )
    )
    s.append(
        Step(
            "files",
            [],
            None,
            f"write {n_files} files (below; quadlets only in the start step, after firewalld and "
            "sshd); stop and remove quadlets of decoys no longer selected",
        )
    )
    moving = moves_sshd(cfg)
    ledger = paths.firewall_ledger
    if cfg.hardening.open_firewall:
        s.append(
            Step(
                "firewalld",
                [],
                None,
                f"firewalld: rules an earlier run added and recorded in {ledger} that this plan "
                "no longer holds are removed (never one that opens or forwards to a port sshd listens on, the "
                "management port or the API port); a rule firewalld already has and that is "
                "not recorded there is someone else's and is never removed, nor recorded",
            )
        )
        s.append(Step("firewalld", ["firewall-cmd", "--state"], None, "firewalld must be running"))
        for fwd in _forwards(hps):
            if fwd.startswith(f"--add-forward-port=port={SSH_PORT}:"):
                continue  # only the sshd step may hand port 22 over, after sshd has moved
            s.append(
                Step(
                    "firewalld",
                    ["firewall-cmd", "--permanent", fwd],
                    None,
                    "forward the protocol port to the decoy's bound port",
                )
            )
        # A forwarded port is reached through its protocol port only: measured with firewalld
        # 1.3.4 (nftables), the DNAT'd connection is accepted without the bound port open, and
        # opening it would expose the same service on two ports. Only a port nothing forwards to
        # is opened: one bound to its own number, or port 22's decoy while sshd keeps 22.
        for hp in hps:
            for bound, public in hp.port_map:
                forwarded = bound != public and (public != SSH_PORT or hp.udp or moving)
                if forwarded:
                    continue
                s.append(
                    Step(
                        "firewalld",
                        ["firewall-cmd", "--permanent", f"--add-port={bound}/{hp.transport}"],
                        None,
                        f"open {bound}/{hp.transport} for {hp.unit}",
                    )
                )
        s.append(
            Step(
                "firewalld",
                ["firewall-cmd", "--reload"],
                None,
                "load the permanent rules (only if one was added or is missing at runtime)",
            )
        )
    if not cfg.hardening.open_firewall:
        s.append(
            Step(
                "firewalld",
                [],
                None,
                f"firewalld: nothing is added (open_firewall is off); rules an earlier run "
                f"added and recorded in {ledger} are removed, as this plan holds none (never "
                "one that opens or forwards to a port sshd listens on, the management port or the API "
                "port); rules "
                "not recorded there are never removed",
            )
        )
    names = ", ".join(cfg.management_interfaces)
    if moving and not cfg.management_interfaces:
        s.append(
            Step(
                "sshd",
                ["sshd", "-t"],
                None,
                f"sshd: listen on {SSH_PORT} and {mp}, check, reload; verify sshd answers on "
                f"{mp}; only then drop {SSH_PORT} (revert and stop if it does not answer); "
                f"SELinux ssh_port_t for {mp}; firewalld, if it runs, opens {mp} in every zone "
                "management traffic arrives in (named in a note above; never a zone bound to "
                "sources or one that drops or rejects; refused if the zones cannot be read) "
                "(sshd's own access: not recorded in the firewalld ledger, so it stays open "
                "until you remove it)",
            )
        )
    elif moving:
        s.append(
            Step(
                "sshd",
                ["sshd", "-t"],
                None,
                f"sshd: listen on {SSH_PORT} and {mp} on every address, check, reload; verify "
                f"sshd answers on {mp} at the addresses of {names} and you log in there; only "
                f"then drop {SSH_PORT} and add ListenAddress lines for those addresses (sshd -t "
                "and sshd -T must agree; revert and stop if sshd does not answer on each); "
                f"SELinux ssh_port_t for {mp}; firewalld, if it runs, opens {mp} in every zone "
                "management traffic arrives in (named in a note above; never a zone bound to "
                "sources or one that drops or rejects; refused if the zones cannot be read) "
                "(sshd's own access: not recorded in the firewalld ledger, so it stays open "
                "until you remove it)",
            )
        )
    elif cfg.management_interfaces:
        s.append(
            Step(
                "sshd",
                ["sshd", "-t"],
                None,
                f"sshd: verify it answers at the addresses of {names} and you log in there "
                "while it still listens everywhere; only then add ListenAddress lines for "
                "those addresses (sshd -t and sshd -T must agree; revert and stop if sshd "
                "does not answer on each)" + _WAY_BACK,
            )
        )
    else:
        s.append(
            Step(
                "sshd",
                [],
                None,
                "sshd: not changed by this configuration; only if an earlier run restricted it "
                "to management interfaces are its ListenAddress lines removed (checked with "
                "sshd -t and sshd -T, then verified listening on every address)" + _WAY_BACK,
            )
        )
    if moving:
        if cfg.hardening.open_firewall:
            for hp in hps:
                for bound, public in hp.port_map:
                    if public == SSH_PORT and bound != public:
                        fwd = (
                            f"--add-forward-port=port={public}:proto={hp.transport}:toport={bound}"
                        )
                        s.append(
                            Step(
                                "sshd",
                                ["firewall-cmd", "--permanent", fwd],
                                None,
                                f"hand port {SSH_PORT} to {hp.unit}, after sshd answers on {mp}",
                            )
                        )
            s.append(Step("sshd", ["firewall-cmd", "--reload"], None, "load the port 22 forward"))
    s.append(
        Step(
            "start",
            ["systemctl", "--user", "daemon-reload"],
            SERVICE_USER,
            "write the quadlets, then regenerate the decoy units from them",
        )
    )
    s.append(Step("start", ["systemctl", "daemon-reload"], None, "load the drop-ins of root units"))
    retired = ", ".join(u for u, _root in unplanned_units(cfg))
    s.append(
        Step(
            "start",
            [],
            None,
            f"stop, and disable, whichever of these runs or is enabled, as this configuration "
            f"does not use it: {retired} (only a unit whose file honeylens-sensor installed in "
            f"{paths.packaged_user_units} or {paths.packaged_system_units}; a unit of that name "
            "anywhere else is not touched)",
        )
    )
    for unit in host_units(cfg):
        s.append(
            Step(
                "start",
                ["systemctl", "--user", "enable", "--now", unit],
                SERVICE_USER,
                "host unit the chosen features need",
            )
        )
    if cfg.features.ttl_deception:
        s.append(
            Step(
                "start",
                ["systemctl", "enable", "--now", "honeylens-ttl-deception.service"],
                None,
                "TTL / OS-fingerprint deception (eBPF, root unit)",
            )
        )
    for hp in hps:
        s.append(
            Step(
                "start",
                ["systemctl", "--user", "start", f"{hp.unit}.service"],
                SERVICE_USER,
                "start the decoy (quadlet units start at boot through their [Install])",
            )
        )
    return s


# ------------------------------------------------------------------ entry points


def _limits(cfg: SensorConfig, hps: list[Honeypot]) -> list[str]:
    """Known limits the operator must see before approving: never hidden in a plan."""
    out: list[str] = []
    mp = cfg.management_port
    if cfg.exposure == "proxy":
        blind = [hp.name for hp in hps if hp.name not in PROXY_TRUST]
        if blind:
            out.append(
                f"behind the proxy {cfg.proxy_address}: {', '.join(blind)} cannot be told to "
                "trust it and will record the proxy's address as the attacker"
            )
    if cfg.hardening.move_sshd and not moves_sshd(cfg):
        out.append(
            f"move_sshd is set, but no selected decoy needs port {SSH_PORT}: sshd is not "
            f"moved. If an earlier run moved it, this configuration moves it back to {SSH_PORT} "
            "(see the sshd step); otherwise it changes nothing about sshd's port."
        )
    if moves_sshd(cfg):
        out.append(
            f"sshd moves in two phases: first it listens on {SSH_PORT} and {mp} and must "
            f"answer on {mp} while {SSH_PORT} still works; then {SSH_PORT} is dropped and "
            f"sshd must answer on {mp} alone. If that final check does not complete, an "
            f"automatic revert restores the previous sshd configuration after "
            f"{SSHD_REVERT_AFTER_S} s. Port lines in sshd's other files add up with ours: a "
            f"Port {SSH_PORT} there keeps sshd on {SSH_PORT} as well (apply and the proof "
            "report it; honeylens-setup never edits those files)."
        )
    if not cfg.management_interfaces:
        out.append(
            f"the API/WebUI on {API_PORT} listens on every address of the host, the decoy-"
            "facing ones included (the default; set management_interfaces to restrict it); "
            f"honeylens-setup does not open {API_PORT} in firewalld"
        )
    if cfg.management_interfaces:
        names = ", ".join(cfg.management_interfaces)
        out.append(
            f"management services (API/WebUI on {API_PORT} and sshd) listen only on the "
            f"addresses of {names}, resolved when applying; they must be configured "
            "statically (a leased or auto-configured address is refused). If a management "
            "address later changes or disappears, sshd and the API cannot bind it and you "
            "need console access to recover: there is no way back in over SSH"
        )
        out.append(
            f"sshd is restricted with ListenAddress lines in its own drop-in: while sshd still "
            f"listens everywhere you open a second session to one of the addresses of {names} "
            "and confirm it, and only then are the lines added and sshd reloaded. If sshd "
            f"does not then answer on every chosen address, an automatic revert restores the "
            f"previous sshd configuration after {SSHD_REVERT_AFTER_S} s."
        )
    out.append(
        f"update policy {cfg.features.update_policy!r} is recorded, not applied by this "
        "version: nothing downloads or installs updates. Run `dnf upgrade` and then "
        "`honeylens-setup apply` yourself"
    )
    out.append(
        "keys of third-party services are not generated by honeylens-setup: add those you use "
        "to secrets.env yourself (AI backends: ANTHROPIC_API_KEY, NOUS_API_KEY, OPENAI_API_KEY "
        "or OPENAI_DEEP_API_KEY; OSINT lookups: the OSINT_*_KEY entries; BLOG_API_KEY; "
        "BACKUP_PASSWORD, without which backups are not encrypted)"
        + (
            f"; the AI backend {cfg.features.ai_backend!r} does nothing without its key"
            if cfg.features.ai_backend
            else ""
        )
    )
    if cfg.decoy_addresses:
        out.append(
            f"decoy addresses ({', '.join(cfg.decoy_addresses)}) are recorded but not applied "
            "by this version: the decoys answer on every address of the host"
        )
    return out


def plan(
    cfg: SensorConfig,
    *,
    version: str,
    secrets: Mapping[str, str],
    paths: Paths | None = None,
    addresses: Mapping[str, tuple[str, ...]] | None = None,
) -> Plan:
    """Files and steps for ``cfg``. Reads nothing on the host except, when ``paths`` does not
    name the quadlet directory, the service account's uid from the password database.
    ``addresses`` are those of the management interfaces (``netif.addresses``); without them
    sensor.env names the interfaces with a placeholder that apply refuses."""
    paths = paths or Paths()
    _check_inputs(cfg)
    hps = [BY_NAME[name] for name in cfg.decoys]
    qdir = paths.quadlet_dir()

    files: dict[Path, str] = {}
    modes: dict[Path, tuple[int, str]] = {}

    def put(path: Path, text: str, mode: int, group: str) -> None:
        files[path] = text
        modes[path] = (mode, group)

    put(paths.sensor_env, _sensor_env(cfg, paths, addresses), 0o644, "root")
    for root, user in ((paths.user_units, True), (paths.system_units, False)):
        dropin = _env_dropin(paths, user=user)
        put(root / "honeylens-.service.d" / "10-sensor-env.conf", dropin, 0o644, "root")
    put(
        paths.user_units / "honeylens-db-retention.service.d" / "20-retention.conf",
        _retention_dropin(cfg.features.retention_days),
        0o644,
        "root",
    )
    for hp in hps:
        # The service account reads what it runs and cannot rewrite it.
        text = _quadlet(hp, cfg, version=version, secrets=secrets, paths=paths)
        put(qdir / f"{hp.unit}.container", text, 0o640, SERVICE_USER)

    notes: list[str] = []
    mp = cfg.management_port
    for hp in hps:
        if _wants_ssh_port(hp):
            if cfg.hardening.move_sshd and cfg.hardening.open_firewall:
                notes.append(
                    f"port {SSH_PORT}: forwarded to {hp.unit} only after the real sshd answers "
                    f"on {mp}"
                )
            elif cfg.hardening.move_sshd:
                notes.append(
                    f"port {SSH_PORT}: sshd moves to {mp}; no forward to {hp.unit} is added "
                    "because open_firewall is off"
                )
            else:
                notes.append(
                    f"port {SSH_PORT} stays with sshd: {hp.unit} listens on its bound port only "
                    f"(an sshd an earlier run moved off {SSH_PORT} is moved back first)"
                )

    notes += _limits(cfg, hps)

    generated = [f"{paths.secrets}: {key}" for key in _wanted_secret_keys(cfg)]
    generated.append(
        f"{api_pair(paths.state)[0].parent}: the API and WebUI certificate and key, with a "
        "subject random per installation"
    )
    with_identity = [hp.name for hp in hps if hp.identity]
    if with_identity:
        generated.append(
            f"{paths.state}/identity: per-installation identity (certificates, keys) for "
            + ", ".join(with_identity)
        )
    return Plan(
        files=files,
        steps=_steps(cfg, hps, paths, len(files)),
        modes=modes,
        decoys=tuple(cfg.decoys),
        notes=notes,
        generated=generated,
        redact=tuple(sorted({v for v in secrets.values() if v}, key=len, reverse=True)),
    )


def _redacted(text: str, values: tuple[str, ...]) -> str:
    for value in values:
        text = text.replace(value, GENERATED)
    return text


def describe(plan: Plan, *, current: Mapping[Path, str]) -> str:
    """What would change, for the operator to approve. No secret value is ever printed."""
    out: list[str] = ["Decoys (protocol port -> bound port):"]
    for name in plan.decoys:
        hp = BY_NAME[name]
        ports = ", ".join(f"{p}/{hp.transport} -> {b}" for b, p in hp.port_map)
        out.append(f"  {hp.unit:<20} {ports}")
    if not plan.decoys:
        out.append("  (none)")
    for note in plan.notes:
        out.append(f"  note: {note}")

    out += ["", "Host changes, in order:"]
    for step in plan.steps:
        if step.kind == "files":
            continue
        out.append(f"  [{step.kind}] {step.why}")
        if step.argv:
            who = f"  (as {step.as_user})" if step.as_user else ""
            out.append(f"      $ {shlex.join(step.argv)}{who}")

    out += ["", "Generated on this host if missing (values are never shown):"]
    out += [f"  {item}" for item in plan.generated]

    out += ["", "Files:"]
    for path in sorted(plan.files):
        mode, group = plan.modes.get(path, (0o644, "root"))
        new = _redacted(plan.files[path], plan.redact)
        old = current.get(path)
        attrs = f"root:{group} {mode:04o}"
        if old is None:
            out.append(f"  {path} ({attrs}): new")
            out += [f"    +{ln}" for ln in new.splitlines()]
            continue
        old = _redacted(old, plan.redact)
        if old == new:
            out.append(f"  {path} ({attrs}): unchanged")
            continue
        out.append(f"  {path} ({attrs}): changed")
        diff = difflib.unified_diff(
            old.splitlines(),
            new.splitlines(),
            fromfile=f"{path} (current)",
            tofile=f"{path} (planned)",
            lineterm="",
        )
        out += [f"    {ln}" for ln in diff]
    return "\n".join(out) + "\n"
