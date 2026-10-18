"""``honeylens-setup``: the program the operator runs, over SSH, with sudo.

- ``honeylens-setup``: the interview, then ``/etc/honeylens/sensor.toml``, the plan, a
  confirmation, apply, and the proof.
- ``honeylens-setup plan``: load, validate and print the plan; changes nothing, any user.
- ``honeylens-setup apply [--yes]``: load, validate, plan, confirm, apply, prove.
- ``honeylens-setup --answers FILE``: FILE becomes sensor.toml with no questions, then as
  ``apply --yes``.
- ``honeylens-setup prove``: the proof alone.

Every path that loads a configuration validates it against the host's real listening sockets
and stops on any problem. Exit status: 0 applied and proven (or nothing to do), 1 refused or
failed, 2 applied but the proof could not be taken, 64 a usage error, 130 aborted at a prompt.
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import os
import pwd
import random
import shutil
import sys
import textwrap
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, NoReturn

from honeylens.setup import apply, build, fwcheck, interview, model, netif, prove, render
from honeylens.setup.model import SensorConfig
from honeylens.setup.render import SSH_PORT, Paths, Plan
from honeylens.setup.runner import Real, Runner

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_UNPROVEN = 2
EXIT_USAGE = 64  # EX_USAGE
EXIT_ABORTED = 130
WIDTH = 100
PROBE_TIMEOUT = 5.0
ASSUME_FLAG = "--assume-management-port-reachable"
CONFIRM = "Apply this plan? Type yes to apply [no]: "

Read = Callable[[str], str]
Write = Callable[[str], None]
Listening = Callable[[SensorConfig], frozenset[tuple[int, str]]]
Banner = Callable[[str, int, float], bool]
Connect = Callable[[str], Callable[[int, str, float], bool | None]]


class _Stop(Exception):
    """Leave main with ``code``; the reason was already printed."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class _Ctx:
    args: argparse.Namespace
    read: Read
    write: Write
    err: Write
    run: Runner
    paths: Paths
    geteuid: Callable[[], int]
    isatty: Callable[[], bool]
    listening: Listening | None
    apply_run: Callable[..., list[str] | None]
    connect: Connect
    management_address: Callable[[], str]
    banner: Banner
    probe_ollama: interview.OllamaProbe
    chown: Callable[..., Any]
    now: Callable[[], float]
    wait: Callable[[float], None]
    socket_inodes: apply.SocketInodes
    net_tables: apply.NetTables
    rng: Any
    hostname: str
    user: str
    environ: Mapping[str, str]
    interfaces: Callable[[], frozenset[str]] = netif.host_interfaces
    api_answers: Callable[[str, int, float], bool] = prove.tcp_answers

    def para(self, text: str) -> None:
        self.write(textwrap.fill(text, WIDTH))

    @property
    def toml(self) -> Path:
        return self.paths.etc / "sensor.toml"

    @property
    def interactive(self) -> bool:
        return self.isatty() and not self.args.answers


# ------------------------------------------------------------------ the sshd probe


def sshd_probe(
    *,
    read: Read,
    write: Write,
    interactive: bool,
    address: str,
    user: str,
    banner: Banner = apply.banner_probe,
    timeout: float = PROBE_TIMEOUT,
    shown_address: str | None = None,
    unattended_ok: bool = True,
) -> apply.SshdProbe:
    """``apply.SshdProbe``: an ``SSH-2.0-`` banner on ``address:port``, and at a terminal the
    operator's literal ``yes`` after logging in from a second one. Anything else is False.
    ``shown_address`` is the address the instruction names (the one the operator reached this
    host on); the banner is always read from ``address``."""

    def probe(port: int, addresses: tuple[str, ...] = ()) -> bool:
        if not interactive and not unattended_ok:
            # Only a needed change reaches the probe: refuse it here too, whatever the
            # earlier check concluded (the drop-in may have changed since).
            what = (
                f"restricted to {', '.join(addresses)}"
                if addresses
                else f"confirmed on port {port} before another of its ports is given up"
            )
            write(
                f"sshd would be {what}, but without a terminal nobody confirms a login there "
                f"and {ASSUME_FLAG} was not given."
            )
            return False
        for target in addresses or (address,):
            if not banner(target, port, timeout):
                write(f"sshd did not answer with an SSH banner on {target}:{port}.")
                return False
        where = ", ".join(f"{a}:{port}" for a in addresses or (address,))
        if not interactive:
            write(f"sshd answered on {where} (banner only; assumed reachable).")
            return True
        write("")
        if addresses:
            others = f" (or another of: {', '.join(addresses[1:])})" if addresses[1:] else ""
            write(
                f"sshd still listens on every address. Before it is restricted to "
                f"{', '.join(addresses)}:"
            )
            write(
                f"  open a SECOND terminal and run: ssh -p {port} {user}@{addresses[0]}{others}; "
                "do not close this one"
            )
        elif port == SSH_PORT:  # the way back: 22 again, the management port still works
            write(
                f"sshd listens on {port} again, and still on the management port. Before "
                "honeylens-setup's Port line for the management port is removed:"
            )
            write(
                f"  open a SECOND terminal and run: ssh -p {port} "
                f"{user}@{shown_address or address}; do not close this one"
            )
        else:
            write(f"sshd now listens on {port} as well as 22. Before port 22 is taken from it:")
            write(
                f"  open a SECOND terminal and run: ssh -p {port} "
                f"{user}@{shown_address or address}; do not close this one"
            )
        try:
            answer = read("Type yes once the second login worked [no]: ")
        except (EOFError, KeyboardInterrupt):
            return False
        return answer.strip() == "yes"

    return probe


# ------------------------------------------------------------------ helpers


class _Usage(Exception):
    """A command line argparse refuses; the message is one line."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise _Usage(message)


EPILOG = """\
exit status:
  0    proven (or the operator declined at the confirmation)
  1    failed or refused
  2    applied but not proven (the proof could not be taken)
  64   usage error
  130  interrupted at a prompt
"""


def _parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="honeylens-setup",
        description="Configure, apply and prove a HoneyLens sensor.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("command", nargs="?", choices=("plan", "apply", "prove"))
    ap.add_argument("--answers", metavar="FILE", help="use FILE as sensor.toml; ask nothing")
    ap.add_argument("--yes", action="store_true", help="apply without asking")
    ap.add_argument(
        ASSUME_FLAG,
        dest="assume_reachable",
        action="store_true",
        help="without a terminal, move sshd after the SSH banner check alone",
    )
    ap.add_argument(
        apply.ADOPT_FLAG,
        dest="adopt_database",
        action="store_true",
        help="on a host this configurator has not set up yet, take over an existing "
        f"{render.DB_USER} role and {render.DB_NAME} database (resets the role's password, "
        "migrates the database)",
    )
    return ap


def _fit(text: str) -> str:
    """Wrap long lines of the plan to WIDTH. Commands and file contents stay as they are,
    so they can be copied."""
    out: list[str] = []
    in_files = False
    for line in text.split("\n"):
        if line == "Files:":
            in_files = True
        if len(line) <= WIDTH or in_files or line.lstrip().startswith("$ "):
            out.append(line)
            continue
        lead = line[: len(line) - len(line.lstrip())]
        out.append(textwrap.fill(line, WIDTH, subsequent_indent=lead + "    "))
    return "\n".join(out)


def _moving(cfg: SensorConfig) -> bool:
    return render.moves_sshd(cfg)


def _service_uid(paths: Paths) -> int:
    if paths.service_uid is not None:
        return paths.service_uid
    try:
        return pwd.getpwnam(render.SERVICE_USER).pw_uid
    except KeyError:
        return -1  # no service account yet: no socket can be the decoys' own


def _listening(ctx: _Ctx) -> Listening:
    if ctx.listening is not None:
        return ctx.listening
    try:
        listeners = apply.parse_listening(ctx.net_tables())
        sshd = apply.sshd_inodes(ctx.run, ctx.socket_inodes)
    except (OSError, ValueError) as exc:
        ctx.write(f"Cannot read this host's listening sockets: {exc}")
        raise _Stop(EXIT_FAILED) from exc
    if ctx.geteuid() != 0:
        ctx.write(
            "(Not root: sockets cannot be attributed to sshd, so its ports count as taken. "
            "Run with sudo for the exact check.)"
        )
    uid = _service_uid(ctx.paths)
    return lambda cfg: apply.host_listening(cfg, listeners, sshd_sockets=sshd, service_uid=uid)


def _host_interfaces(ctx: _Ctx, cfg: SensorConfig | None = None) -> frozenset[str]:
    if cfg is not None and not cfg.management_interfaces:
        return frozenset()
    try:
        return ctx.interfaces()
    except OSError as exc:
        ctx.write(f"Cannot read this host's network interfaces: {exc}")
        raise _Stop(EXIT_FAILED) from exc


def _interface_addresses(ctx: _Ctx) -> dict[str, tuple[str, ...] | str]:
    """Every interface of the host with its usable addresses (``()``: none), or why it is
    refused (a leased or auto-configured address), for the interview to show."""
    out: dict[str, tuple[str, ...] | str] = {}
    for name in sorted(_host_interfaces(ctx)):
        try:
            out[name] = netif.addresses(ctx.run, (name,))[name]
        except netif.DynamicAddress as exc:
            out[name] = str(exc)
        except ValueError:
            out[name] = ()
    return out


SENSOR_PYTHON = f"{render.VENV_BIN}/python"


def _bcc_problem(ctx: _Ctx) -> str | None:
    """The TTL deception unit runs the packaged interpreter, which must import bcc.

    Measured on Rocky 9 (2026-11-22): python3-bcc installs for the system Python 3.9 only;
    the 3.12 venv cannot import it, and the unit would fail and restart every 15 s forever.
    """
    try:
        got = ctx.run.run([SENSOR_PYTHON, "-I", "-c", "import bcc"], check=False)
    except OSError:
        return "the sensor's Python is missing here, so the feature cannot be enabled"
    if got.rc == 0:
        return None
    return "the eBPF bindings are not available for this Python on this release; must stay off"


def _problems(ctx: _Ctx, cfg: SensorConfig, source: Path) -> None:
    problems = model.validate(
        cfg, listening=_listening(ctx)(cfg), interfaces=_host_interfaces(ctx, cfg)
    )
    if cfg.llm.ollama_url:
        # Not in model.validate (no model change for it): every loading path passes here.
        why = interview.url_problem(cfg.llm.ollama_url)
        if why:
            problems.append(f"llm.ollama_url: {why}")
    if cfg.features.ttl_deception:
        why = _bcc_problem(ctx)
        if why:
            problems.append(f"features.ttl_deception: {why}")
    if problems:
        ctx.write(f"{source} cannot be used on this host:")
        for problem in problems:
            ctx.write(f"  {problem}")
        raise _Stop(EXIT_FAILED)


def _load(ctx: _Ctx, path: Path) -> SensorConfig:
    try:
        cfg = model.load(path)
    except FileNotFoundError:
        ctx.write(f"No configuration at {path}; run `sudo honeylens-setup` to create one.")
        raise _Stop(EXIT_FAILED) from None
    except (model.ConfigError, OSError, UnicodeDecodeError) as exc:
        ctx.write(f"{path} cannot be read: {exc}")
        raise _Stop(EXIT_FAILED) from None
    _problems(ctx, cfg, path)
    return cfg


def _secrets(paths: Paths) -> dict[str, str]:
    try:
        return apply.read_env(paths.secrets)
    except (OSError, UnicodeDecodeError):
        return {}  # not root: secrets render as <generated>


def _unprovable(decoys: Collection[str]) -> list[str]:
    return [d for d in decoys if d in prove.NOT_PROVABLE_BY_GENERIC_PROBE]


def _build(ctx: _Ctx) -> str:
    """The installed build's identity (setup.build): the image tag and the applied record."""
    try:
        return build.installed(ctx.paths.digests)
    except (OSError, ValueError) as exc:
        ctx.write(f"The installed build cannot be identified: {exc}")
        raise _Stop(EXIT_FAILED) from None


def _plan(ctx: _Ctx, cfg: SensorConfig) -> Plan:
    try:
        addresses = netif.addresses(ctx.run, cfg.management_interfaces)
    except ValueError as exc:
        ctx.write(f"The management interfaces cannot be used: {exc}")
        raise _Stop(EXIT_FAILED) from None
    try:
        p = render.plan(
            cfg,
            version=_build(ctx),
            secrets=_secrets(ctx.paths),
            paths=ctx.paths,
            addresses=addresses,
        )
    except (ValueError, KeyError) as exc:
        ctx.write(f"The configuration cannot be rendered: {exc}")
        raise _Stop(EXIT_FAILED) from None
    if _moving(cfg):
        note = _port_22_note(ctx, cfg)
        if note:
            p = replace(p, notes=[*p.notes, note])
        p = replace(p, notes=[*p.notes, _ZONES_WHEN_APPLYING.format(mp=cfg.management_port)])
    blind = _unprovable(cfg.decoys)
    if blind:
        note = (
            f"the proof cannot verify end to end: {', '.join(blind)} (they store no event for "
            "the generic probe; the proof only checks that they run and accept connections)"
        )
        p = replace(p, notes=[*p.notes, note])
    return p


_ZONES_WHEN_APPLYING = (
    "the firewalld zones {mp}/tcp is opened in are read when applying (the plan runs no "
    "command); apply names them before it asks"
)


def _with_move_zones(ctx: _Ctx, cfg: SensorConfig, p: Plan) -> Plan:
    if not _moving(cfg):
        return p
    stub = _ZONES_WHEN_APPLYING.format(mp=cfg.management_port)
    notes = [n for n in p.notes if n != stub]
    return replace(p, notes=[*notes, *_move_zones_notes(ctx, cfg)])


def _move_zones_notes(ctx: _Ctx, cfg: SensorConfig) -> list[str]:
    """Before the move: the firewalld zones the management port is opened in, read with the
    same function apply uses (read-only queries), and the zones it is not opened in."""
    mp = cfg.management_port
    try:
        mz = apply.move_zones(ctx.run, cfg)
    except fwcheck.BindingNotPermanent as exc:
        return [f"{exc}; apply refuses the move until then"]
    except (RuntimeError, OSError) as exc:
        return [
            f"the firewalld zones management traffic arrives in could not be read here "
            f"({exc}); apply reads them again, as root, and refuses the move if it cannot"
        ]
    if mz is None:
        return [f"firewalld is not running: {mp}/tcp is not opened in any zone"]
    zones = "; ".join(f"{a.zone} ({a.why})" for a in mz.open_in) or "none (apply refuses)"
    return [f"firewalld: {mp}/tcp is opened in zone(s) {zones}", *mz.not_reached]


def _port_22_note(ctx: _Ctx, cfg: SensorConfig) -> str | None:
    """Before the move: a ``Port 22`` in this host's own sshd files keeps sshd on 22 (Port
    lines add up). Read from the files only, as the plan runs no command."""
    found, unreadable = apply.foreign_port_lines(ctx.paths.sshd_dropin)
    if found:
        return (
            f"this host's own sshd files set Port {SSH_PORT} ({', '.join(found)}). Port lines "
            f"add up across sshd's files and honeylens-setup does not edit those, so after the "
            f"move sshd will remain on {SSH_PORT} locally until you remove that line (as well "
            f"as on {cfg.management_port}); apply reports it and the proof is NOT PROVEN until "
            "then"
        )
    if unreadable:
        return (
            f"{', '.join(unreadable)} could not be read as this user, so whether it sets Port "
            f"{SSH_PORT} is not known: if it does, sshd remains on {SSH_PORT} after the move "
            "(apply reports it)"
        )
    return None


def _current(p: Plan) -> dict[Path, str]:
    out: dict[Path, str] = {}
    for path in p.files:
        try:
            out[path] = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # missing or unreadable for this user: shown as new
    return out


def _show(ctx: _Ctx, p: Plan) -> None:
    ctx.write(_fit(render.describe(p, current=_current(p))))


def _require_root(ctx: _Ctx) -> None:
    if ctx.geteuid() != 0:
        what = ctx.args.command or ("--answers" if ctx.args.answers else "the configurator")
        ctx.err(f"honeylens-setup: {what} changes the host and must run as root (use sudo)")
        raise _Stop(EXIT_FAILED)


def _write_toml(ctx: _Ctx, cfg: SensorConfig) -> None:
    text = model.dump(cfg)
    try:
        apply.write_file(ctx.toml, text, mode=0o644, group="root", chown=ctx.chown)
    except (OSError, RuntimeError) as exc:
        ctx.write(f"Cannot write {ctx.toml}: {exc}")
        raise _Stop(EXIT_FAILED) from None
    ctx.write(f"Saved {ctx.toml}.")


def _sshd_change_needed(ctx: _Ctx, cfg: SensorConfig) -> bool:
    """Whether apply would change sshd's listen addresses: our drop-in and the resolved
    addresses only, no session evidence. Anything unreadable counts as needed (the flag is
    then required). apply decides again on its own, and the probe refuses an unattended
    change without the flag, so a drop-in changed in between cannot slip through."""
    try:
        addresses = netif.flat(netif.addresses(ctx.run, cfg.management_interfaces))
        return apply.sshd_change(cfg, ctx.paths.sshd_dropin, addresses).needed
    except (OSError, ValueError, RuntimeError):
        return True


def _sshd_way_back(ctx: _Ctx, cfg: SensorConfig) -> bool:
    """Whether apply would remove our Port lines (an earlier move undone). Anything
    unreadable counts as yes (the flag is then required), as in _sshd_change_needed."""
    try:
        addresses = netif.flat(netif.addresses(ctx.run, cfg.management_interfaces))
        change = apply.sshd_change(cfg, ctx.paths.sshd_dropin, addresses)
    except (OSError, ValueError, RuntimeError):
        return True
    return change.needed and change.reverting


def _refuse_unattended_move(ctx: _Ctx, cfg: SensorConfig) -> None:
    if _moving(cfg) and not ctx.interactive and not ctx.args.assume_reachable:
        ctx.write(
            "Refusing to move sshd without a terminal: nobody can confirm a second login on "
            f"port {cfg.management_port}. Run at a terminal, or add {ASSUME_FLAG} if that port "
            "is known to be reachable (only the SSH banner is then checked). Nothing was applied."
        )
        raise _Stop(EXIT_FAILED)
    if (
        not _moving(cfg)
        and not ctx.interactive
        and not ctx.args.assume_reachable
        and _sshd_way_back(ctx, cfg)
    ):
        ctx.para(
            f"Refusing to move sshd back to port {SSH_PORT} without a terminal: an earlier run "
            f"moved it, and nobody can confirm a second login on port {SSH_PORT} before the "
            f"management port is given up. Run at a terminal, or add {ASSUME_FLAG} if port "
            f"{SSH_PORT} is known to be reachable (only the SSH banner is then checked). "
            "Nothing was applied."
        )
        raise _Stop(EXIT_FAILED)
    if (
        cfg.management_interfaces
        and not ctx.interactive
        and not ctx.args.assume_reachable
        and _sshd_change_needed(ctx, cfg)
    ):
        ctx.para(
            "Refusing to restrict sshd to the management interfaces without a terminal: nobody "
            f"can confirm a second login on {', '.join(cfg.management_interfaces)}. Run at a "
            f"terminal, or add {ASSUME_FLAG}: only the SSH banner on each chosen address is "
            "then checked, and apply still refuses unless this session's own connection is "
            "seen to arrive on one of them. Nothing was applied."
        )
        raise _Stop(EXIT_FAILED)


def _address(ctx: _Ctx) -> str:
    try:
        return ctx.management_address()
    except OSError as exc:
        ctx.write(f"Cannot find this host's management address: {exc}")
        raise _Stop(EXIT_FAILED) from None


# ------------------------------------------------------------------ flows


def _session_server_address(ctx: _Ctx) -> str | None:
    """The server address of the operator's own SSH session (third field of SSH_CONNECTION);
    under sudo it is usually not set."""
    fields = ctx.environ.get("SSH_CONNECTION", "").split()
    if len(fields) >= 3:
        try:
            return str(ipaddress.ip_address(fields[2]))
        except ValueError:
            pass
    return None


def _shown_address(ctx: _Ctx, fallback: str) -> str:
    """The address the operator reached this host on, which they can reach; otherwise the
    management address."""
    return _session_server_address(ctx) or fallback


def _confirm_apply_prove(
    ctx: _Ctx, cfg: SensorConfig, p: Plan, *, yes: bool, saved: bool = False
) -> int:
    untouched = "sensor.toml was saved; nothing was applied." if saved else "Nothing was applied."
    p = _with_move_zones(ctx, cfg, p)
    _show(ctx, p)
    if _moving(cfg) and not ctx.interactive:
        ctx.write("SSHD MOVE: THE MANAGEMENT PORT IS ASSUMED REACHABLE (" + ASSUME_FLAG + ").")
        ctx.write(
            f"ONLY THE SSH BANNER ON PORT {cfg.management_port} IS CHECKED; "
            "NOBODY CONFIRMS A SECOND LOGIN."
        )
    if not yes:
        try:
            answer = ctx.read(CONFIRM)
        except (EOFError, KeyboardInterrupt):
            ctx.write("")
            ctx.write(untouched)
            return EXIT_ABORTED
        if answer.strip() != "yes":
            ctx.write(untouched)
            return EXIT_OK
    address = _address(ctx)
    probe = sshd_probe(
        read=ctx.read,
        write=ctx.write,
        interactive=ctx.interactive,
        address=address,
        user=ctx.user,
        banner=ctx.banner,
        shown_address=_shown_address(ctx, address),
        unattended_ok=ctx.args.assume_reachable,
    )
    try:
        findings = ctx.apply_run(
            cfg,
            version=_build(ctx),
            run=ctx.run,
            probe_sshd=probe,
            rng=ctx.rng,
            paths=ctx.paths,
            interfaces=ctx.interfaces,
            arrival_hint=_session_server_address(ctx),
            attended=ctx.interactive,
            adopt_database=ctx.args.adopt_database,
        )
    except apply.StepFailed as exc:
        ctx.write(f"FAILED at step {exc.step!r}: {exc}")
        ctx.para(
            f"Nothing after the {exc.step} step ran. Commands of that step that completed "
            "before the failure stay in effect. Re-running honeylens-setup apply is safe: "
            "every step is idempotent." + (" sensor.toml was saved." if saved else "")
        )
        return EXIT_FAILED
    if findings:
        ctx.write("Applied, but not everything as planned:")
        for finding in findings:
            ctx.write(_fit(f"FINDING: {finding}"))
    else:
        ctx.write("Applied.")
    return _prove(ctx, cfg, address)


def _prove(ctx: _Ctx, cfg: SensorConfig, address: str) -> int:
    ctx.write("")
    ctx.write("Proof (running containers, ports, events in the store):")
    ctx.write(f"(takes up to {prove.WORST_CASE + prove.STABLE_INTERVAL:.0f} s)")
    ctx.write(
        "It probes the decoys' BOUND ports from this host: reachability from outside is untested."
    )
    try:
        started = ctx.now()
        before = prove.host_snapshot(cfg, run=ctx.run)
        rows = prove.check(
            cfg,
            run=ctx.run,
            connect=ctx.connect(address),
            query=prove.event_query(ctx.run, probe_address=address),
            now=ctx.now,
            wait=ctx.wait,
        )
        extra = prove.extra_containers(cfg, ctx.run)
        left = prove.STABLE_INTERVAL - (ctx.now() - started)
        if left > 0:
            ctx.wait(left)
        hosts = prove.host_rows(cfg, run=ctx.run, before=before)
        sshd = prove.sshd_row(
            cfg, run=ctx.run, socket_inodes=ctx.socket_inodes, net_tables=ctx.net_tables
        )
        port_22 = prove.sshd_port_22_rows(
            cfg,
            run=ctx.run,
            drop=ctx.paths.sshd_dropin,
            socket_inodes=ctx.socket_inodes,
            net_tables=ctx.net_tables,
            banner=lambda at, port: ctx.banner(at, port, prove.CONNECT_TIMEOUT),
            address=address,
        )
        management = prove.management_rows(
            cfg,
            run=ctx.run,
            socket_inodes=ctx.socket_inodes,
            net_tables=ctx.net_tables,
            service_uid=_service_uid(ctx.paths),
            api_answers=ctx.api_answers,
        )
        running_build = prove.build_row(installed=_build(ctx), applied=ctx.paths.applied_build)
        retired = prove.retired_row(cfg, run=ctx.run, paths=ctx.paths)
    except (prove.ProofUnavailable, ValueError) as exc:
        ctx.write(f"The configuration was applied, but it could not be proven: {exc}")
        return EXIT_UNPROVEN
    ctx.write(prove.table(rows))
    if extra:
        ctx.write(f"Running but not configured: {', '.join(extra)}")
    ctx.write(prove.host_table(hosts))
    good = prove.ok(rows, configured=len(cfg.decoys)) and prove.host_ok(hosts)
    if sshd is not None:
        label, owns = sshd
        ctx.write(f"{label}: {'yes' if owns else 'NO'}")
        good = good and owns
    for label, holds in [*port_22, *management, running_build, retired]:
        ctx.write(_fit(f"{label}: {'yes' if holds else 'NO'}"))
        good = good and holds
    ctx.write("PROVEN." if good else "NOT PROVEN: see the rows marked NO above.")
    return EXIT_OK if good else EXIT_FAILED


def _cmd_plan(ctx: _Ctx) -> int:
    cfg = _load(ctx, ctx.toml)
    _show(ctx, _plan(ctx, cfg))
    return EXIT_OK


def _cmd_apply(ctx: _Ctx) -> int:
    cfg = _load(ctx, ctx.toml)
    p = _plan(ctx, cfg)
    _refuse_unattended_move(ctx, cfg)
    return _confirm_apply_prove(ctx, cfg, p, yes=ctx.args.yes)


def _cmd_answers(ctx: _Ctx) -> int:
    cfg = _load(ctx, Path(ctx.args.answers))
    p = _plan(ctx, cfg)
    _refuse_unattended_move(ctx, cfg)
    _write_toml(ctx, cfg)
    return _confirm_apply_prove(ctx, cfg, p, yes=True)


def _cmd_prove(ctx: _Ctx) -> int:
    cfg = _load(ctx, ctx.toml)
    return _prove(ctx, cfg, _address(ctx))


def _cmd_interview(ctx: _Ctx) -> int:
    current: SensorConfig | None = None
    if ctx.toml.exists():
        try:
            current = model.load(ctx.toml)
        except (model.ConfigError, OSError, UnicodeDecodeError) as exc:
            ctx.write(f"{ctx.toml} cannot be read: {exc}")
            ctx.write("Fix or remove it, then run honeylens-setup again.")
            return EXIT_FAILED
    listening = _listening(ctx)
    try:
        cfg = interview.ask(
            current,
            read=ctx.read,
            write=ctx.write,
            listening=listening,
            probe_ollama=ctx.probe_ollama,
            hostname=ctx.hostname,
            interfaces=_interface_addresses(ctx),
        )
    except interview.Aborted:
        ctx.write("")
        ctx.write("Aborted: nothing was written.")
        return EXIT_ABORTED
    except interview.Refused:
        ctx.write("Nothing was written; fix sensor.toml or answer yes to drop those names.")
        return EXIT_FAILED
    _problems(ctx, cfg, ctx.toml)
    p = _plan(ctx, cfg)
    _write_toml(ctx, cfg)
    ctx.write("")
    ctx.write("Step 4 of 4 - apply and prove")
    _refuse_unattended_move(ctx, cfg)
    return _confirm_apply_prove(ctx, cfg, p, yes=False, saved=True)


# ------------------------------------------------------------------ entry point


def _ignored_flags(ctx: _Ctx) -> list[str]:
    a = ctx.args
    out = []
    if a.yes and (a.command in ("plan", "prove") or a.answers or not a.command):
        out.append("--yes")
    if a.assume_reachable and (a.command in ("plan", "prove") or ctx.interactive):
        out.append(ASSUME_FLAG)
    if a.adopt_database and a.command in ("plan", "prove"):
        out.append(apply.ADOPT_FLAG)
    return out


def _stderr(text: str) -> None:
    print(text, file=sys.stderr)


def main(
    argv: list[str] | None = None,
    *,
    read: Read = input,
    write: Write = print,
    run: Runner | None = None,
    err: Write = _stderr,
    paths: Paths | None = None,
    geteuid: Callable[[], int] = os.geteuid,
    isatty: Callable[[], bool] | None = None,
    listening: Listening | None = None,
    apply_run: Callable[..., list[str] | None] = apply.run,
    connect: Connect = prove.tcp_udp_probe,
    management_address: Callable[[], str] = apply.management_address,
    banner: Banner = apply.banner_probe,
    probe_ollama: interview.OllamaProbe = interview.probe_ollama,
    chown: Callable[..., Any] = shutil.chown,
    now: Callable[[], float] = time.time,
    wait: Callable[[float], None] = time.sleep,
    socket_inodes: apply.SocketInodes = apply.proc_socket_inodes,
    net_tables: apply.NetTables = apply.proc_net_tables,
    rng: Any = None,
    hostname: str = "",
    user: str | None = None,
    environ: Mapping[str, str] = os.environ,
    interfaces: Callable[[], frozenset[str]] = netif.host_interfaces,
    api_answers: Callable[[str, int, float], bool] = prove.tcp_answers,
) -> int:
    """Run ``honeylens-setup``. Every side effect is injectable, so tests script it whole."""
    try:
        args = _parser().parse_args(argv)
    except _Usage as exc:
        err(f"honeylens-setup: {exc} (see honeylens-setup --help)")
        return EXIT_USAGE
    except SystemExit as exc:  # --help
        return exc.code if isinstance(exc.code, int) else EXIT_OK
    if args.answers and args.command:
        err("honeylens-setup: --answers takes no command (it applies the file)")
        return EXIT_USAGE
    ctx = _Ctx(
        args=args,
        read=read,
        write=write,
        err=err,
        run=run or Real(),
        paths=paths or Paths(),
        geteuid=geteuid,
        isatty=isatty or sys.stdin.isatty,
        listening=listening,
        apply_run=apply_run,
        connect=connect,
        management_address=management_address,
        banner=banner,
        probe_ollama=probe_ollama,
        chown=chown,
        now=now,
        wait=wait,
        socket_inodes=socket_inodes,
        net_tables=net_tables,
        rng=rng or random.SystemRandom(),
        hostname=hostname,
        user=user or environ.get("SUDO_USER") or getpass.getuser(),
        environ=environ,
        interfaces=interfaces,
        api_answers=api_answers,
    )
    for flag in _ignored_flags(ctx):
        err(f"honeylens-setup: {flag} has no effect here and is ignored")
    try:
        if args.command == "plan":
            return _cmd_plan(ctx)
        _require_root(ctx)
        if args.answers:
            return _cmd_answers(ctx)
        if args.command == "apply":
            return _cmd_apply(ctx)
        if args.command == "prove":
            return _cmd_prove(ctx)
        return _cmd_interview(ctx)
    except _Stop as stop:
        return stop.code
    except KeyboardInterrupt:
        ctx.write("")
        ctx.write("Interrupted.")
        return EXIT_ABORTED


if __name__ == "__main__":
    sys.exit(main())
