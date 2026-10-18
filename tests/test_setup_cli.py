"""``honeylens-setup``: interview -> sensor.toml -> plan -> confirm -> apply -> prove.

Nothing here touches the real system: commands go to ``runner.Recording``, every path is
under tmp_path, and apply, the port probe, the listening set and the clock are injected.
"""

from __future__ import annotations

import functools
import itertools
import json
import random
import stat
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

from honeylens.honeypots.manifest import BY_NAME
from honeylens.setup import apply, build, cli, model, prove, render
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import Host, make_paths
from tests.test_setup_interview import DECOYS_Q, MGMT, MOVE, NAME, Operator, Screen

ADDRESS = "192.0.2.5"
CFG = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh", "mysql"))
MOVING = replace(CFG, management_port=2222, hardening=Hardening(move_sshd=True))
CONFIRM = "Apply this plan"


def _no_read(prompt: str) -> str:
    raise AssertionError(f"asked {prompt!r}")


@dataclass
class World:
    """Everything main() is given, and what it did."""

    tmp_path: Path
    running: tuple[str, ...] = ("hp-ssh", "hp-mysql")
    stored: str = "honeypot-ssh|22\n"
    podman_rc: int = 0
    tty: bool = True
    euid: int = 0
    step_failure: apply.StepFailed | None = None
    probe_port: int | None = None  # apply_run calls probe_sshd(probe_port) when set
    banner_ok: bool = True
    applied: list[SensorConfig] = field(default_factory=list)
    probe_results: list[bool] = field(default_factory=list)
    banners: list[tuple[str, int]] = field(default_factory=list)
    out: Screen = field(default_factory=Screen)
    environ: dict[str, str] = field(default_factory=dict)
    err: list[str] = field(default_factory=list)
    looping: str | None = None  # host unit whose NRestarts grows between two readings
    shows: dict[str, int] = field(default_factory=dict)
    # the host's interfaces and their addresses, as `ip -j addr show dev` reports them
    ifaces: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: {"eth0": ("192.0.2.5",), "eth1": ("198.51.100.4",), "lo": ()}
    )
    probe_addresses: tuple[str, ...] = ()  # apply_run passes these to probe_sshd when set
    apply_kw: list[dict[str, Any]] = field(default_factory=list)
    bcc_rc: int | None = 0  # `<venv python> -I -c "import bcc"` exit; None: no such file

    def __post_init__(self) -> None:
        self.paths = make_paths(self.tmp_path)
        self.rec = Recording(self._script)
        # a sensor that a complete apply of the installed build already brought up
        self.paths.applied_build.write_text(build.installed(self.paths.digests) + "\n")

    @property
    def toml(self) -> Path:
        return self.paths.etc / "sensor.toml"

    def _script(self, argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[-2:] == ["-c", "import bcc"]:
            if self.bcc_rc is None:
                raise FileNotFoundError(2, "No such file or directory", argv[0])
            err = "" if self.bcc_rc == 0 else "ModuleNotFoundError: No module named 'bcc'"
            return Result(self.bcc_rc, "", err)
        if argv[:2] == ["podman", "ps"]:
            return Result(self.podman_rc, "".join(f"{n}\n" for n in self.running), "boom")
        if argv[0] == "psql":
            return Result(0, self.stored, "")
        if argv[:2] == ["ip", "-j"]:
            name = argv[-1]
            if name not in self.ifaces:
                return Result(1, "", f'Device "{name}" does not exist.')
            info = [
                {"family": "inet", "local": a, "scope": "global", "valid_life_time": 4294967295}
                for a in self.ifaces[name]
            ]
            return Result(0, json.dumps([{"ifname": name, "addr_info": info}]), "")
        if argv[0] == "systemctl" and "show" in argv and "ActiveState" in argv:
            unit = argv[-1]
            if unit in self._unplanned():  # apply stopped what the configuration does not use
                return Result(0, "NRestarts=0\nActiveState=inactive\n", "")
            n = self.shows[unit] = self.shows.get(unit, 0) + 1
            restarts = n if unit == self.looping else 0
            return Result(0, f"NRestarts={restarts}\nActiveState=active\n", "")
        return None

    def _unplanned(self) -> set[str]:
        try:
            cfg = model.load(self.toml)
        except (OSError, model.ConfigError):
            return set()
        return {u for u, _root in render.unplanned_units(cfg)}

    def apply_run(self, cfg: SensorConfig, **kw: Any) -> None:
        assert set(kw) == {
            "version", "run", "probe_sshd", "rng", "paths", "interfaces", "arrival_hint",
            "attended", "adopt_database",
        }  # fmt: skip
        assert kw["paths"] == self.paths and kw["run"] is self.rec
        self.applied.append(cfg)
        self.apply_kw.append(kw)
        if self.probe_port is not None:
            if self.probe_addresses:
                got = kw["probe_sshd"](self.probe_port, self.probe_addresses)
            else:
                got = kw["probe_sshd"](self.probe_port)
            self.probe_results.append(got)
        if self.step_failure is not None:
            raise self.step_failure
        self.paths.applied_build.write_text(kw["version"] + "\n")  # as a complete apply does

    def banner(self, address: str, port: int, timeout: float) -> bool:
        self.banners.append((address, port))
        return self.banner_ok

    def main(self, argv: list[str], read: Callable[[str], str] = _no_read) -> int:
        return cli.main(
            argv,
            read=read,
            write=self.out,
            run=self.rec,
            err=self.err.append,
            paths=self.paths,
            geteuid=lambda: self.euid,
            isatty=lambda: self.tty,
            listening=lambda cfg: frozenset(),
            apply_run=self.apply_run,
            connect=lambda address: lambda port, transport, timeout=None: True,
            management_address=lambda: ADDRESS,
            banner=self.banner,
            probe_ollama=lambda url: None,
            chown=lambda *a: None,
            now=functools.partial(next, itertools.count(1000.0, 5.0)),
            wait=lambda s: None,
            socket_inodes=lambda pid: frozenset(),
            net_tables=lambda: {},
            hostname="realhost.example",
            user="operator",
            environ=self.environ,
            interfaces=lambda: frozenset(self.ifaces),
            api_answers=lambda address, port, timeout: True,
        )


def _world(tmp_path: Path, cfg: SensorConfig | None = CFG, **kw: Any) -> World:
    w = World(tmp_path, **kw)
    if cfg is not None:
        w.toml.write_text(model.dump(cfg), encoding="utf-8")
    return w


def _answers(tmp_path: Path, cfg: SensorConfig) -> Path:
    path = tmp_path / "answers.toml"
    path.write_text(model.dump(cfg), encoding="utf-8")
    return path


# ------------------------------------------------------------------ plan (ruling 1)


def test_plan_prints_the_plan_runs_no_step_and_works_for_any_user(tmp_path: Path) -> None:
    w = _world(tmp_path, euid=1000)
    before = sorted(p for p in tmp_path.rglob("*"))
    assert w.main(["plan"]) == 0
    assert w.rec.calls == []
    assert w.applied == []
    assert sorted(p for p in tmp_path.rglob("*")) == before
    assert "Decoys (protocol port -> bound port):" in w.out.text
    assert "hp-ssh" in w.out.text


def test_plan_without_a_configuration_says_so(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None)
    assert w.main(["plan"]) == 1
    assert "sensor.toml" in w.out.text + "\n".join(w.err)


BAD = replace(CFG, decoys=("nosuch", "ssh"), proxy_address="192.0.2.9")


@pytest.mark.parametrize(
    "argv", [["plan"], ["apply", "--yes"], ["prove"], ["--answers", "ANSWERS"]]
)
def test_validate_problems_abort_every_loading_path(tmp_path: Path, argv: list[str]) -> None:
    w = _world(tmp_path, cfg=BAD)
    answers = _answers(tmp_path, BAD)
    argv = [str(answers) if a == "ANSWERS" else a for a in argv]
    before = w.toml.read_text()
    assert w.main(argv) == 1
    lines = w.out.lines + w.err
    assert any(ln.strip() == "decoys[0]: unknown decoy 'nosuch'" for ln in lines), lines
    assert any(
        ln.strip() == "proxy_address: must be empty unless exposure is 'proxy'" for ln in lines
    )
    assert w.applied == [] and w.rec.calls == []
    assert w.toml.read_text() == before


def test_a_file_model_load_refuses_is_reported(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None)
    w.toml.write_text('presented_name = "x"\nexposure = "public"\nbogus = 1\n')
    assert w.main(["apply", "--yes"]) == 1
    assert "bogus: unknown key" in w.out.text + "\n".join(w.err)
    assert w.applied == []


# ------------------------------------------------------------------ root (ruling 3)


@pytest.mark.parametrize("argv", [["apply", "--yes"], [], ["--answers", "ANSWERS"]])
def test_apply_without_root_exits_1_with_one_line_on_stderr(
    tmp_path: Path, argv: list[str]
) -> None:
    w = _world(tmp_path, euid=1000)
    argv = [str(_answers(tmp_path, CFG)) if a == "ANSWERS" else a for a in argv]
    assert w.main(argv) == 1
    assert len(w.err) == 1 and "\n" not in w.err[0] and "root" in w.err[0]
    assert w.out.lines == []
    assert w.applied == [] and w.rec.calls == []


# ------------------------------------------------------------------ apply


def test_apply_shows_the_plan_and_asks_before_applying(tmp_path: Path) -> None:
    w = _world(tmp_path)
    op = Operator({CONFIRM: "yes"})
    assert w.main(["apply"], read=op) == 0
    assert len(op.asked(CONFIRM)) == 1 and "[no]" in op.asked(CONFIRM)[0]
    assert w.applied == [CFG]
    assert w.out.text.index("Decoys (protocol port") < w.out.text.index("decoy  ")


@pytest.mark.parametrize("answer", ["", "no", "y", "YES please"])
def test_anything_but_yes_at_the_confirmation_applies_nothing(tmp_path: Path, answer: str) -> None:
    w = _world(tmp_path)
    assert w.main(["apply"], read=Operator({CONFIRM: answer})) == 0
    assert w.applied == [] and w.rec.calls == []
    assert "nothing was applied" in w.out.text.lower()


def test_answers_asks_nothing_writes_sensor_toml_and_applies(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None)
    answers = _answers(tmp_path, CFG)
    assert w.main(["--answers", str(answers)]) == 0  # _no_read fails on any question
    assert w.applied == [CFG]
    assert w.toml.read_text(encoding="utf-8") == model.dump(CFG)
    assert stat.S_IMODE(w.toml.stat().st_mode) == 0o644


def test_sensor_toml_never_holds_a_secret(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None)
    w.paths.secrets.write_text("DB_PASSWORD=sentinel-db-password\n")
    assert w.main(["--answers", str(_answers(tmp_path, CFG))]) == 0
    text = w.toml.read_text()
    assert "sentinel" not in text
    model.load(w.toml)  # load refuses secret-looking keys


# ------------------------------------------------------------------ the interview flow


def _fresh_run(**more: str | list[str]) -> Operator:
    return Operator({NAME: "edge-gw-01", DECOYS_Q: "+ssh,+mysql", CONFIRM: "yes", **more})


def test_interview_writes_sensor_toml_then_plans_confirms_applies_and_proves(
    tmp_path: Path,
) -> None:
    w = _world(tmp_path, cfg=None)
    assert w.main([], read=_fresh_run()) == 0
    cfg = model.load(w.toml)
    assert set(cfg.decoys) == {"ssh", "mysql"} and cfg.presented_name == "edge-gw-01"
    assert w.applied == [cfg]
    text = w.out.text
    assert text.index("Step 1 of 4") < text.index("Step 4 of 4") < text.index("Decoys (protocol")
    assert "decoy  " in text  # the proof table


def test_re_running_the_interview_offers_the_file_as_defaults(tmp_path: Path) -> None:
    w = _world(tmp_path)
    op = Operator({CONFIRM: "yes"})
    assert w.main([], read=op) == 0
    assert any("[edge-gw-01]" in p for p in op.asked(NAME))
    assert model.load(w.toml) == CFG


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
@pytest.mark.parametrize("after", [0, 3])
def test_eof_or_ctrl_c_in_the_interview_exits_130_with_nothing_written(
    tmp_path: Path, exc: type[BaseException], after: int
) -> None:
    w = _world(tmp_path, cfg=None)
    count = itertools.count()

    def read(prompt: str) -> str:
        if next(count) >= after:
            raise exc
        return "edge-gw-01" if NAME in prompt else ""

    assert w.main([], read=read) == 130
    assert not w.toml.exists()
    # only the read-only listing of interface addresses the interview shows
    assert w.applied == [] and [c for c in w.rec.calls if c.argv[:2] != ["ip", "-j"]] == []


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_eof_at_the_confirmation_exits_130_and_applies_nothing(
    tmp_path: Path, exc: type[BaseException]
) -> None:
    w = _world(tmp_path)

    def read(prompt: str) -> str:
        raise exc

    assert w.main(["apply"], read=read) == 130
    assert w.applied == []


# ------------------------------------------------------------------ sshd probe (ruling 7)


def test_without_a_tty_moving_sshd_is_refused_before_anything(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None, tty=False)
    assert w.main(["--answers", str(_answers(tmp_path, MOVING))]) == 1
    assert w.applied == [] and w.rec.calls == []
    assert "--assume-management-port-reachable" in w.out.text + "\n".join(w.err)


def test_without_a_tty_apply_yes_also_refuses_to_move_sshd(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MOVING, tty=False)
    assert w.main(["apply", "--yes"]) == 1
    assert w.applied == []


def test_assume_flag_makes_the_probe_the_banner_alone_and_says_so(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None, tty=False, probe_port=2222)
    argv = ["--answers", str(_answers(tmp_path, MOVING)), "--assume-management-port-reachable"]
    w.main(argv)
    assert w.applied == [MOVING]
    assert w.probe_results == [True]
    assert w.banners == [(ADDRESS, 2222)]
    assert "MANAGEMENT PORT IS ASSUMED REACHABLE" in w.out.text


def test_assume_flag_still_needs_the_banner(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None, tty=False, probe_port=2222, banner_ok=False)
    argv = ["--answers", str(_answers(tmp_path, MOVING)), "--assume-management-port-reachable"]
    w.main(argv)
    assert w.probe_results == [False]


@pytest.mark.parametrize(
    ("answer", "expected"), [("yes", True), ("y", False), ("", False), ("YES", False)]
)
def test_at_a_tty_the_probe_needs_the_literal_yes(
    tmp_path: Path, answer: str, expected: bool
) -> None:
    w = _world(tmp_path, cfg=MOVING, probe_port=2222)
    op = Operator({CONFIRM: "yes", "second login": answer})
    w.main(["apply"], read=op)
    assert w.probe_results == [expected]
    assert w.banners == [(ADDRESS, 2222)]
    assert "open a SECOND terminal and run: ssh -p 2222 operator@192.0.2.5" in w.out.text
    assert "do not close this one" in w.out.text


def test_at_a_tty_no_banner_means_false_without_asking(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MOVING, probe_port=2222, banner_ok=False)
    op = Operator({CONFIRM: "yes"})
    w.main(["apply"], read=op)
    assert w.probe_results == [False]
    assert op.asked("second login") == []


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_eof_or_ctrl_c_at_the_probe_is_false(exc: type[BaseException]) -> None:
    def read(prompt: str) -> str:
        raise exc

    probe = cli.sshd_probe(
        read=read,
        write=lambda s: None,
        interactive=True,
        address=ADDRESS,
        user="operator",
        banner=lambda a, p, t: True,
    )
    assert probe(2222) is False


def test_the_interview_flow_moves_sshd_with_a_typed_port(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None, probe_port=2222)
    op = _fresh_run(**{MOVE: "yes", MGMT: ["22", "2222"], "second login": "yes"})
    w.main([], read=op)
    assert w.applied and w.applied[0].management_port == 2222
    assert w.probe_results == [True]


# ------------------------------------------------------------------ exit codes (ruling 8)


def test_proven_sensor_exits_0_and_prints_the_table(tmp_path: Path) -> None:
    w = _world(tmp_path)
    assert w.main(["apply", "--yes"]) == 0
    assert "ssh" in w.out.text and "1 of 2 decoys proven" in w.out.text


def test_a_failed_step_exits_1_names_it_and_says_nothing_after_ran(tmp_path: Path) -> None:
    w = _world(tmp_path, step_failure=apply.StepFailed("postgresql", "initdb failed"))
    assert w.main(["apply", "--yes"]) == 1
    text = w.out.text + "\n".join(w.err)
    assert "postgresql" in text and "initdb failed" in text
    assert "nothing after" in text.lower()
    assert not any(c.argv[:2] == ["podman", "ps"] for c in w.rec.calls)  # no proof


def test_proof_unavailable_exits_2(tmp_path: Path) -> None:
    w = _world(tmp_path, podman_rc=1)
    assert w.main(["apply", "--yes"]) == 2
    assert "podman ps failed" in w.out.text + "\n".join(w.err)
    assert "applied" in (w.out.text + "\n".join(w.err)).lower()


def test_a_decoy_that_does_not_run_fails_the_proof(tmp_path: Path) -> None:
    w = _world(tmp_path, running=("hp-mysql",))
    assert w.main(["apply", "--yes"]) == 1
    assert w.applied == [CFG]


def test_containers_that_run_but_are_not_configured_are_named(tmp_path: Path) -> None:
    w = _world(tmp_path, running=("hp-ssh", "hp-mysql", "hp-redis"))
    w.main(["apply", "--yes"])
    assert "hp-redis" in w.out.text


def test_prove_alone_runs_the_proof(tmp_path: Path) -> None:
    w = _world(tmp_path)
    assert w.main(["prove"]) == 0
    assert w.applied == []
    assert any(c.argv[:2] == ["podman", "ps"] for c in w.rec.calls)


def test_a_moved_sshd_that_does_not_own_the_port_fails_the_proof(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MOVING)
    assert w.main(["prove"]) == 1
    assert "sshd owns management port 2222" in w.out.text


# ------------------------------------------------------------------ known limits (ruling 9)


def test_behind_a_proxy_the_plan_names_the_decoys_that_record_the_proxy() -> None:
    cfg = replace(CFG, exposure="proxy", proxy_address="192.0.2.7", decoys=("ssh", "cms", "http"))
    notes = render.plan(cfg, version="1", secrets={}, paths=render.Paths(quadlets=Path("/q"))).notes
    hit = [n for n in notes if "proxy" in n and "attacker" in n]
    assert len(hit) == 1
    assert "ssh" in hit[0] and "http" in hit[0] and "cms" not in hit[0]
    assert all(d not in render.PROXY_TRUST for d in ("ssh", "http"))


def test_without_a_proxy_there_is_no_proxy_note() -> None:
    notes = render.plan(CFG, version="1", secrets={}, paths=render.Paths(quadlets=Path("/q"))).notes
    assert not any("proxy" in n for n in notes)


def test_moving_sshd_the_plan_states_both_phases_and_the_revert() -> None:
    cfg = replace(MOVING, hardening=Hardening(move_sshd=True, open_firewall=True))
    notes = render.plan(cfg, version="1", secrets={}, paths=render.Paths(quadlets=Path("/q"))).notes
    text = " ".join(notes)
    assert "two phases" in text
    assert f"{apply.REVERT_AFTER_S} s" in text and "revert" in text
    assert render.SSHD_REVERT_AFTER_S == apply.REVERT_AFTER_S


def test_the_plan_names_the_decoys_the_proof_cannot_verify(tmp_path: Path) -> None:
    w = _world(tmp_path, euid=1000)
    assert w.main(["plan"]) == 0
    line = next(ln for ln in w.out.lines if "cannot verify" in ln)
    assert "mysql" in line and "ssh" not in line.replace("mysql", "")
    assert "mysql" in prove.NOT_PROVABLE_BY_GENERIC_PROBE


def test_the_plan_says_decoy_addresses_are_not_applied() -> None:
    cfg = replace(CFG, decoy_addresses=("192.0.2.10",))
    notes = render.plan(cfg, version="1", secrets={}, paths=render.Paths(quadlets=Path("/q"))).notes
    assert any("192.0.2.10" in n and "every address" in n for n in notes)


def test_output_lines_are_ascii_and_at_most_100_columns(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=None, probe_port=2222)
    w.main([], read=_fresh_run(**{MOVE: "yes", MGMT: ["22", "2222"], "second login": "yes"}))
    for line in w.out.lines + w.err:
        if str(tmp_path) in line:
            continue  # the test's own long paths; the real ones are short
        if line.startswith("    ") and ("+" in line[:6] or "-" in line[:6]):
            continue  # file contents and diffs from describe are shown as they are
        assert line.isascii(), line
        assert len(line) <= 100, line


# ------------------------------------------------------------------ end to end, fake host


def test_answers_end_to_end_on_the_fake_host(tmp_path: Path) -> None:
    host = Host(make_paths(tmp_path / "e2e"))
    w = World(tmp_path)
    w.paths = host.paths
    host_script = host._script

    def script(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        return w._script(argv, as_user, stdin) or host_script(argv, as_user, stdin)

    rec = Recording(script)
    run_apply = functools.partial(
        apply.run,
        chown=host.chown,
        sshd_banner=host.banner,
        clock=host.clock,
        sleep=host.sleep,
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
    )
    code = cli.main(
        ["--answers", str(_answers(tmp_path, CFG))],
        read=_no_read,
        write=w.out,
        run=rec,
        err=w.err.append,
        paths=host.paths,
        geteuid=lambda: 0,
        isatty=lambda: False,
        listening=lambda cfg: frozenset(),
        apply_run=run_apply,
        connect=lambda address: lambda port, transport, timeout=None: True,
        management_address=lambda: ADDRESS,
        chown=host.chown,
        now=functools.partial(next, itertools.count(1000.0, 5.0)),
        wait=lambda s: None,
        rng=random.Random(3),
        hostname="realhost.example",
        user="operator",
        # the proof reads sshd's sockets and banner on 22: the fake host's, never this machine's
        banner=lambda address, port, timeout: host.banner(port, timeout),
        socket_inodes=host.socket_inodes,
        net_tables=host.net_tables,
    )
    assert code == 0, w.out.text + "\n".join(w.err)
    assert "sshd answers on 22: yes" in w.out.text
    assert (host.paths.etc / "sensor.toml").read_text() == model.dump(CFG)
    assert (host.paths.quadlets / "hp-ssh.container").exists()  # type: ignore[operator]
    assert BY_NAME["ssh"].unit in w.out.text


# ------------------------------------------------------------------ fix round 1


def test_a_failed_step_says_only_what_is_true(tmp_path: Path) -> None:
    w = _world(tmp_path, step_failure=apply.StepFailed("postgresql", "psql failed"))
    assert w.main(["apply", "--yes"]) == 1
    said = " ".join(ln.strip() for ln in w.out.lines)
    assert "Nothing after the postgresql step ran." in said
    assert "Commands of that step that completed before the failure stay in effect." in said
    assert "Re-running honeylens-setup apply is safe: every step is idempotent." in said
    assert "nothing was enabled" not in said.lower()


@pytest.mark.parametrize("argv", [["aply"], ["--bogus"], ["plan", "extra"]])
def test_usage_errors_exit_64_with_one_line_on_stderr(tmp_path: Path, argv: list[str]) -> None:
    w = _world(tmp_path)
    assert w.main(argv) == 64
    assert len(w.err) == 1 and "\n" not in w.err[0]
    assert w.out.lines == [] and w.rec.calls == []


def test_answers_with_a_command_is_a_usage_error(tmp_path: Path) -> None:
    w = _world(tmp_path)
    assert w.main(["plan", "--answers", str(_answers(tmp_path, CFG))]) == 64
    assert len(w.err) == 1


def test_help_documents_the_exit_statuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    w = _world(tmp_path)
    assert w.main(["--help"]) == 0
    text = " ".join(capsys.readouterr().out.split())
    for status in (
        "0 proven",
        "1 failed or refused",
        "2 applied but not proven",
        "64 usage",
        "130 interrupted",
    ):
        assert status in text, status


def test_unknown_names_in_sensor_toml_stop_the_rerun_unless_dropped(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=replace(CFG, decoys=("ssh", "rpd")))
    before = w.toml.read_text()
    op = Operator({CONFIRM: "yes"})
    assert w.main([], read=op) == 1
    assert w.toml.read_text() == before
    assert w.applied == []
    assert "  decoys[1]: unknown decoy 'rpd'" in w.out.lines
    assert op.asked("Continue and drop these")
    assert "nothing was written" in w.out.text.lower()


def test_dropping_unknown_names_in_sensor_toml_continues(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=replace(CFG, decoys=("ssh", "rpd")))
    op = Operator({"Continue and drop these": "yes", CONFIRM: "yes"})
    assert w.main([], read=op) == 0
    assert model.load(w.toml).decoys == ("ssh",)


@pytest.mark.parametrize(
    "url", ["http://user:secret@192.0.2.50:11434", "http://192.0.2.50:11434/?k=1"]
)
@pytest.mark.parametrize("argv", [["plan"], ["apply", "--yes"], ["--answers", "ANSWERS"]])
def test_an_ollama_url_with_credentials_is_refused_on_every_loading_path(
    tmp_path: Path, url: str, argv: list[str]
) -> None:
    from honeylens.setup.model import LlmChoice

    cfg = replace(
        CFG, decoys=("llm",), llm=LlmChoice(backend="ollama", ollama_url=url, ollama_model="m")
    )
    w = _world(tmp_path, cfg=cfg)
    argv = [str(_answers(tmp_path, cfg)) if a == "ANSWERS" else a for a in argv]
    assert w.main(argv) == 1
    assert any(ln.strip().startswith("llm.ollama_url:") for ln in w.out.lines), w.out.text
    assert w.applied == []
    assert "secret" not in w.out.text


@pytest.mark.parametrize("answer", ["no", ""])
def test_declining_after_the_interview_says_the_file_was_saved(tmp_path: Path, answer: str) -> None:
    w = _world(tmp_path, cfg=None)
    assert w.main([], read=_fresh_run(**{CONFIRM: answer})) == 0
    assert "sensor.toml was saved; nothing was applied." in w.out.lines
    assert w.toml.exists() and w.applied == []


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_interrupt_at_the_confirmation_after_the_interview_says_the_file_was_saved(
    tmp_path: Path, exc: type[BaseException]
) -> None:
    w = _world(tmp_path, cfg=None)
    op = _fresh_run()

    def read(prompt: str) -> str:
        if CONFIRM in prompt:
            raise exc
        return op(prompt)

    assert w.main([], read=read) == 130
    assert "sensor.toml was saved; nothing was applied." in w.out.lines
    assert w.applied == []


def test_a_failed_move_after_the_interview_says_the_file_was_saved(tmp_path: Path) -> None:
    w = _world(
        tmp_path, cfg=None, probe_port=2222, step_failure=apply.SshdMoveFailed("not confirmed")
    )
    op = _fresh_run(**{MOVE: "yes", MGMT: "2222", "second login": "no"})
    assert w.main([], read=op) == 1
    assert w.probe_results == [False]
    assert any("sensor.toml was saved" in ln for ln in w.out.lines)
    assert "sensor.toml was saved; nothing was applied." not in w.out.lines  # steps before ran


def test_the_second_terminal_instruction_uses_the_address_the_operator_came_to(
    tmp_path: Path,
) -> None:
    w = _world(tmp_path, cfg=MOVING, probe_port=2222)
    w.environ["SSH_CONNECTION"] = "198.51.100.9 50022 203.0.113.4 22"
    w.main(["apply"], read=Operator({CONFIRM: "yes", "second login": "yes"}))
    assert "open a SECOND terminal and run: ssh -p 2222 operator@203.0.113.4" in w.out.text
    assert w.banners == [(ADDRESS, 2222)]  # the banner check keeps the management address


@pytest.mark.parametrize("value", ["", "garbage", "198.51.100.9 50022 not-an-ip 22"])
def test_without_a_usable_ssh_connection_the_management_address_is_shown(
    tmp_path: Path, value: str
) -> None:
    w = _world(tmp_path, cfg=MOVING, probe_port=2222)
    w.environ["SSH_CONNECTION"] = value
    w.main(["apply"], read=Operator({CONFIRM: "yes", "second login": "yes"}))
    assert f"ssh -p 2222 operator@{ADDRESS}" in w.out.text


@pytest.mark.parametrize(
    ("argv", "flag"),
    [
        (["plan", "--yes"], "--yes"),
        (["prove", "--yes"], "--yes"),
        (["plan", "--assume-management-port-reachable"], "--assume-management-port-reachable"),
        (["prove", "--assume-management-port-reachable"], "--assume-management-port-reachable"),
        (["--answers", "ANSWERS", "--yes"], "--yes"),
        ([ "apply", "--yes", "--assume-management-port-reachable"],
         "--assume-management-port-reachable"),
    ],
)  # fmt: skip
def test_a_flag_without_effect_is_said_to_be_ignored(
    tmp_path: Path, argv: list[str], flag: str
) -> None:
    w = _world(tmp_path)  # a TTY: the second login is confirmed by a person
    argv = [str(_answers(tmp_path, CFG)) if a == "ANSWERS" else a for a in argv]
    w.main(argv)
    ignored = [ln for ln in w.err if "ignored" in ln]
    assert len(ignored) == 1 and flag in ignored[0]


def test_an_effective_flag_is_not_called_ignored(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MOVING, tty=False)
    w.main(["apply", "--yes", "--assume-management-port-reachable"])
    assert not any("ignored" in ln for ln in w.err)


def test_a_malformed_ollama_url_in_the_file_is_one_problem_line_not_a_traceback(
    tmp_path: Path,
) -> None:
    cfg = replace(CFG, decoys=("ssh", "llm"), llm=model.LlmChoice(backend="ollama"))
    w = _world(tmp_path, cfg=cfg)
    w.toml.write_text(
        model.dump(cfg).replace('ollama_url = ""', 'ollama_url = "http://[::1"'), encoding="utf-8"
    )
    assert "http://[::1" in w.toml.read_text()
    assert w.main(["plan"]) == 1
    lines = [ln for ln in w.out.lines + w.err if ln.strip().startswith("llm.ollama_url:")]
    assert len(lines) == 1
    assert "::1" not in lines[0]


def test_the_proof_states_its_budget_and_that_it_does_not_test_outside_reachability(
    tmp_path: Path,
) -> None:
    w = _world(tmp_path)
    w.main(["prove"])
    assert "(takes up to 100 s)" in w.out.text
    assert "BOUND ports from this host: reachability from outside is untested" in w.out.text


def test_a_host_unit_in_a_restart_loop_fails_the_proof(tmp_path: Path) -> None:
    w = _world(tmp_path, looping="honeylens-api.service")
    assert w.main(["prove"]) != 0
    line = next(ln for ln in w.out.text.splitlines() if ln.startswith("honeylens-api.service"))
    assert line.split()[1:] == ["yes", "NO"]
    assert "NOT PROVEN" in w.out.text


# ------------------------------------------------------------------ management interfaces

MGMT_CFG = replace(CFG, management_interfaces=("eth0",))


def test_plan_shows_the_resolved_addresses_and_the_reapply_note(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG, euid=1000)
    assert w.main(["plan"]) == 0
    text = " ".join(w.out.text.split())
    assert "+API_HOST=192.0.2.5" in text
    assert "listen only on the addresses of eth0, resolved when applying" in text
    assert "console access" in text
    assert [c.argv for c in w.rec.calls] == [["ip", "-j", "addr", "show", "dev", "eth0"]]


def test_an_interface_the_host_lacks_is_refused_listing_the_others(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=replace(CFG, management_interfaces=("eth9",)))
    assert w.main(["apply", "--yes"]) == 1
    assert "'eth9' does not exist on this host (it has: eth0, eth1, lo)" in w.out.text
    assert w.applied == []


def test_an_interface_without_an_address_is_refused_before_apply(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG)
    w.ifaces["eth0"] = ()
    assert w.main(["apply", "--yes"]) == 1
    assert "'eth0' has no usable address" in w.out.text
    assert w.applied == []


def test_apply_hands_over_who_confirms_and_where_the_session_says_it_arrives(
    tmp_path: Path,
) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG, environ={"SSH_CONNECTION": "198.51.100.9 5000 192.0.2.5 22"})
    w.main(["apply", "--yes"])
    (kw,) = w.apply_kw
    assert kw["attended"] is True and kw["arrival_hint"] == "192.0.2.5"
    assert kw["interfaces"]() == frozenset({"eth0", "eth1", "lo"})


def test_without_a_terminal_restricting_sshd_needs_the_assume_flag(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG, tty=False)
    assert w.main(["apply", "--yes"]) == 1
    assert "Refusing to restrict sshd to the management interfaces without a terminal" in (
        " ".join(w.out.text.split())
    )
    assert w.applied == []
    w2 = _world(tmp_path / "b", cfg=MGMT_CFG, tty=False)
    w2.main(["apply", "--yes", cli.ASSUME_FLAG])
    assert w2.applied and w2.apply_kw[0]["attended"] is False


def test_the_probe_checks_each_chosen_address_and_names_them(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG, probe_port=22, probe_addresses=("192.0.2.5", "198.51.100.4"))
    w.main(["apply", "--yes"], read=Operator({"second login": "yes"}))
    assert ("192.0.2.5", 22) in w.banners and ("198.51.100.4", 22) in w.banners
    text = " ".join(w.out.text.split())
    assert "Before it is restricted to 192.0.2.5, 198.51.100.4" in text
    assert "run: ssh -p 22 " in text and "@192.0.2.5 (or another of: 198.51.100.4)" in text
    assert w.probe_results == [True]


def test_the_probe_fails_when_one_chosen_address_gives_no_banner(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG, probe_port=22, probe_addresses=("192.0.2.5",))
    w.banner_ok = False
    w.main(["apply", "--yes"], read=_no_read)
    assert w.probe_results == [False]


def test_the_proof_requires_the_management_rows(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG)
    assert w.main(["prove"]) == 1  # nothing listens in this world
    assert "API answers on 192.0.2.5:60443: NO" in w.out.text
    assert "sshd listens on 192.0.2.5: NO" in w.out.text


def test_the_interview_shows_why_an_interface_with_a_leased_address_is_refused(
    tmp_path: Path,
) -> None:
    w = _world(tmp_path, cfg=None)
    w.ifaces["eth1"] = ("198.51.100.4",)
    real = w._script

    def leased(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[:2] == ["ip", "-j"] and argv[-1] == "eth1":
            info = [{"family": "inet", "local": "198.51.100.4", "scope": "global",
                     "dynamic": True, "valid_life_time": 3600}]  # fmt: skip
            return Result(0, json.dumps([{"ifname": "eth1", "addr_info": info}]), "")
        return real(argv, as_user, stdin)

    w.rec = Recording(leased)
    count = itertools.count()

    def read(prompt: str) -> str:
        if next(count) > 40:
            raise EOFError
        return "edge-gw-01" if NAME in prompt else ""

    w.main([], read=read)
    assert any("eth1" in ln and "leased or auto-configured" in ln for ln in w.out.lines)


# ------------------------------------------------------------------ fix round 1: item 5


def test_unattended_reapply_of_an_unchanged_restriction_needs_no_flag(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG, tty=False)
    w.paths.sshd_dropin.write_text(apply._sshd_text([], ("192.0.2.5",)))
    w.main(["apply", "--yes"])  # the proof then fails: nothing listens in this world
    assert w.applied == [MGMT_CFG]
    assert "Refusing" not in w.out.text


def test_unattended_with_a_changed_address_still_needs_the_flag(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=MGMT_CFG, tty=False)
    w.paths.sshd_dropin.write_text(apply._sshd_text([], ("198.51.100.4",)))
    assert w.main(["apply", "--yes"]) == 1
    assert w.applied == []


def test_the_probe_refuses_an_unattended_change_without_the_flag(tmp_path: Path) -> None:
    # The backstop: if a change turns out to be needed after all (the drop-in changed after
    # the check), the probe, which only runs for a needed change, says no.
    w = _world(tmp_path, cfg=MGMT_CFG, tty=False, probe_port=22, probe_addresses=("192.0.2.5",))
    w.paths.sshd_dropin.write_text(apply._sshd_text([], ("192.0.2.5",)))
    w.main(["apply", "--yes"])
    assert w.probe_results == [False]
    assert ASSUME_TEXT in " ".join(w.out.text.split())


ASSUME_TEXT = "without a terminal nobody confirms"


# ------------------------------------------------- TTL deception needs bcc in the venv


def _ttl(cfg: SensorConfig = CFG) -> SensorConfig:
    return replace(cfg, features=replace(cfg.features, ttl_deception=True))


@pytest.mark.parametrize("argv", [["plan"], ["apply", "--yes"], ["--answers", "ANSWERS"]])
def test_ttl_deception_is_refused_when_the_sensor_python_cannot_import_bcc(
    tmp_path: Path, argv: list[str]
) -> None:
    """Measured on Rocky 9: python3-bcc installs for the system Python 3.9 only, so the
    packaged 3.12 venv cannot import it and the unit would restart every 15 s forever."""
    cfg = _ttl()
    w = _world(tmp_path, cfg=cfg, bcc_rc=1)
    argv = [str(_answers(tmp_path, cfg)) if a == "ANSWERS" else a for a in argv]
    assert w.main(argv) == 1
    lines = [ln.strip() for ln in w.out.lines if ln.strip().startswith("features.ttl_deception:")]
    assert lines, w.out.text
    assert "eBPF bindings" in lines[0] and "must stay off" in lines[0]
    assert w.applied == []
    probes = [c.argv for c in w.rec.calls if c.argv[-2:] == ["-c", "import bcc"]]
    assert probes and probes[0][0] == "/opt/honeylens/venv/bin/python"
    assert all(c.as_user is None for c in w.rec.calls if c.argv[-2:] == ["-c", "import bcc"])


def test_ttl_deception_passes_when_bcc_imports(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=_ttl(), bcc_rc=0)
    assert w.main(["plan"]) == 0, w.out.text
    assert not any("features.ttl_deception:" in ln for ln in w.out.lines)


def test_without_ttl_deception_bcc_is_not_probed(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=CFG, bcc_rc=1)
    assert w.main(["plan"]) == 0, w.out.text
    assert not any(c.argv[-2:] == ["-c", "import bcc"] for c in w.rec.calls)


def test_ttl_deception_without_the_packaged_python_is_a_clean_refusal(tmp_path: Path) -> None:
    w = _world(tmp_path, cfg=_ttl(), bcc_rc=None)
    assert w.main(["plan"]) == 1
    lines = [ln.strip() for ln in w.out.lines if ln.strip().startswith("features.ttl_deception:")]
    assert lines and "missing" in lines[0], w.out.text
    assert w.applied == []
