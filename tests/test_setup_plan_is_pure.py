"""``render.plan`` turns sensor.toml into files and steps without touching the host;
``render.describe`` is what the operator approves, and it never prints a secret."""

from __future__ import annotations

import importlib.util
from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.honeypots.manifest import BY_NAME, HONEYPOTS
from honeylens.setup import model, render
from honeylens.setup.model import Features, Hardening, LlmChoice, SensorConfig, WafCanary

QUADLETS = Path("/etc/containers/systemd/users/990")
PATHS = render.Paths(quadlets=QUADLETS)
SECRETS = {
    "DB_PASSWORD": "sentinel-db",
    "API_AUTH_PASSWORD": "sentinel-admin",
    "VAULT_MASTER_KEY": "sentinel-vault",
    "WAF_CANARY_SALT": "sentinel-salt",
    "WAF_CANARY_VENDOR": "Quorvex-WAF",
}
WEB_PROXY_DECOYS = ("netscaler", "cms", "llm")


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(presented_name="edge-gw-01", exposure="public", decoys=("ssh", "cms"))
    return replace(base, **kw)  # type: ignore[arg-type]


def _plan(cfg: SensorConfig, secrets: dict[str, str] | None = None) -> render.Plan:
    return render.plan(
        cfg, version="1.0.3", secrets=SECRETS if secrets is None else secrets, paths=PATHS
    )


def _sensor_env(p: render.Plan) -> str:
    return p.files[PATHS.sensor_env]


def _quadlet(p: render.Plan, name: str) -> str:
    return p.files[QUADLETS / f"hp-{name}.container"]


def _all_text(p: render.Plan) -> str:
    """Everything the plan writes or runs; the step that stops units of features not in use
    names them on purpose and is left out (its own tests are in test_setup_retired_units)."""
    parts = list(p.files.values())
    for s in p.steps:
        if s.kind == "start" and not s.argv:
            continue
        parts += [*s.argv, s.why]
    parts += p.generated
    return "\n".join(parts)


def _enables(p: render.Plan, unit: str) -> list[render.Step]:
    return [s for s in p.steps if s.kind == "start" and unit in s.argv]


# ------------------------------------------------------------------ purity


def test_plan_is_identical_for_two_calls() -> None:
    cfg = _cfg(decoys=("ssh", "cms", "fortigate"), waf_canary=WafCanary(enabled=True))
    assert _plan(cfg) == _plan(cfg)


def test_plan_touches_nothing(tmp_path: Path) -> None:
    paths = render.Paths(
        etc=tmp_path / "etc",
        state=tmp_path / "state",
        quadlets=tmp_path / "quadlets",
        user_units=tmp_path / "user",
        system_units=tmp_path / "system",
    )
    render.plan(_cfg(), version="1.0.3", secrets={}, paths=paths)
    assert list(tmp_path.iterdir()) == []


def test_quadlets_land_in_the_service_accounts_directory_root_owned_and_unwritable() -> None:
    p = _plan(_cfg())
    for name in ("ssh", "cms"):
        path = QUADLETS / f"hp-{name}.container"
        assert path in p.files
        assert p.modes[path] == (0o640, "sensor")
    assert p.modes[PATHS.sensor_env] == (0o644, "root")


def test_empty_presented_name_is_refused_rather_than_leaking_the_real_hostname() -> None:
    with pytest.raises(ValueError, match="presented_name"):
        _plan(_cfg(presented_name=""))


# ------------------------------------------------------------------ vendor ingest


def test_fortigate_enables_its_ingest_timer_and_log_path() -> None:
    p = _plan(_cfg(decoys=("fortigate",)))
    assert _enables(p, "honeylens-ingest-fortigate.timer")
    assert (
        "FORTIGATE_LOG_FILE=/var/lib/honeylens/hp-logs/vendor/honeypot_fortigate.json\n"
        in _sensor_env(p)
    )
    assert not _enables(p, "honeylens-ingest-paloalto.timer")


def test_paloalto_enables_its_ingest_timer_and_both_log_paths() -> None:
    p = _plan(_cfg(decoys=("paloalto", "paloalto-ssh")))
    assert _enables(p, "honeylens-ingest-paloalto.timer")
    env = _sensor_env(p)
    assert "PALOALTO_LOG_FILE=/var/lib/honeylens/hp-logs/vendor/honeypot_paloalto.json\n" in env
    assert (
        "PALOALTO_SSH_LOG_FILE=/var/lib/honeylens/hp-logs/vendor/honeypot_paloalto_ssh.json\n"
        in env
    )


def test_no_vendor_decoy_no_vendor_ingest() -> None:
    p = _plan(_cfg())
    assert "ingest-fortigate" not in _all_text(p)
    assert "ingest-paloalto" not in _all_text(p)
    assert "_LOG_FILE" not in _sensor_env(p)


# On the Rocky 9 dev VM the packaged ingest logged "No honeypot log files found": sensor.env
# did not set HONEYPOTNG_LOG_DIR, so the host ingest read config.py's default, which is the
# CONTAINER side of the log mount (/opt/logs/honeypotng) and does not exist on the host.


def test_the_host_ingest_reads_the_host_side_of_the_decoys_log_mount() -> None:
    from honeylens.honeypots.manifest import CONTAINER_LOG_ROOT

    p = _plan(_cfg(decoys=("modbus", "http")))
    (volume,) = {
        line.removeprefix("Volume=")
        for line in _quadlet(p, "modbus").splitlines()
        if line.startswith("Volume=") and f":{CONTAINER_LOG_ROOT}:" in line
    }
    host_root = volume.split(":", 1)[0]
    # Inside the container sink.py writes to HONEYPOTNG_LOG_DIR = <CONTAINER_LOG_ROOT>/honeypotng.
    assert f"HONEYPOTNG_LOG_DIR={host_root}/honeypotng\n" in _sensor_env(p)
    assert host_root == "/var/lib/honeylens/hp-logs"


# ------------------------------------------------------------------ exposure


def test_behind_a_proxy_every_web_decoy_trusts_only_the_proxy() -> None:
    cfg = _cfg(exposure="proxy", proxy_address="203.0.113.1", decoys=(*WEB_PROXY_DECOYS, "ssh"))
    p = _plan(cfg)
    for name in WEB_PROXY_DECOYS:
        text = _quadlet(p, name)
        trust = [ln for ln in text.splitlines() if "PROXY" in ln and "HONEYLENS_" in ln]
        assert trust, name
        for var in render.PROXY_TRUST[name]:
            assert f"Environment={var}=203.0.113.1" in trust, (name, var)
        assert len(trust) == len(render.PROXY_TRUST[name])
    assert "PROXY" not in _quadlet(p, "ssh")


@pytest.mark.parametrize("exposure", ["public", "nat"])
def test_without_a_proxy_no_decoy_trusts_anyone(exposure: str) -> None:
    every = tuple(n for n in BY_NAME if n != model.MONOLITH)
    p = _plan(_cfg(exposure=exposure, decoys=every))
    text = _all_text(p)
    assert "HONEYLENS_PROXY_PROTOCOL" not in text
    assert "HONEYLENS_HTTP_PROXY" not in text


def test_proxy_trust_table_matches_what_the_decoys_read() -> None:
    """The table is not invented: each listed decoy's module reads each listed variable, and
    every decoy module that reads one is listed."""
    variables = ("HONEYLENS_PROXY_PROTOCOL", "HONEYLENS_HTTP_PROXY")
    for hp in HONEYPOTS:
        spec = importlib.util.find_spec(hp.module)
        assert spec is not None and spec.origin
        source = Path(spec.origin).read_text()
        reads = tuple(v for v in variables if f'"{v}"' in source)
        assert set(render.PROXY_TRUST.get(hp.name, ())) == set(reads), hp.name


# ------------------------------------------------------------------ features


def test_ttl_deception_only_when_on() -> None:
    off = _plan(_cfg())
    assert "honeylens-ttl-deception" not in _all_text(off)
    assert "DECEPTION_ENABLED=false\n" in _sensor_env(off)
    on = _plan(_cfg(features=Features(ttl_deception=True)))
    steps = _enables(on, "honeylens-ttl-deception.service")
    assert steps and all(s.as_user is None for s in steps)
    assert "DECEPTION_ENABLED=true\n" in _sensor_env(on)


def test_ai_backend_only_when_on() -> None:
    off = _plan(_cfg())
    assert "AI_PROVIDER" not in _sensor_env(off)
    assert "AI_ANALYSIS_ENABLED=false\n" in _sensor_env(off)
    assert "honeylens-ai-analyzer" not in _all_text(off)
    on = _plan(_cfg(features=Features(ai_backend="ollama")))
    assert "AI_PROVIDER=ollama\n" in _sensor_env(on)
    assert "AI_ANALYSIS_ENABLED=true\n" in _sensor_env(on)
    assert _enables(on, "honeylens-ai-analyzer.service")


def test_retention_period_is_the_configured_one() -> None:
    p = _plan(_cfg(features=Features(retention_days=45)))
    dropin = p.files[PATHS.user_units / "honeylens-db-retention.service.d" / "20-retention.conf"]
    assert "ExecStart=\n" in dropin
    assert "--days 45 --retention-days 45" in dropin
    assert _enables(p, "honeylens-db-retention.timer")


def test_sensor_env_reaches_host_units_through_a_prefix_dropin() -> None:
    p = _plan(_cfg())
    for root in (PATHS.user_units, PATHS.system_units):
        dropin = p.files[root / "honeylens-.service.d" / "10-sensor-env.conf"]
        assert "EnvironmentFile=/etc/honeylens/sensor.env" in dropin
    env = _sensor_env(p)
    assert "SENSOR_HOSTNAME=edge-gw-01\n" in env
    assert "DB_NAME=sensor\n" in env and "DB_USER=sensor_user\n" in env


# On the Rocky 9 dev VM honeylens-api died with "PermissionError: [Errno 13] Permission denied:
# '/opt/honeylens/certs'": config.py puts certs, pcaps, archives and runtime data under
# SENSOR_HOME, whose default is the root-owned code tree. The service account's units must use
# the state directory; the root units must not, or root would write into a directory the
# service account owns.


def test_user_units_keep_their_data_in_the_state_directory_root_units_do_not() -> None:
    p = _plan(_cfg())
    user = p.files[PATHS.user_units / "honeylens-.service.d" / "10-sensor-env.conf"]
    system = p.files[PATHS.system_units / "honeylens-.service.d" / "10-sensor-env.conf"]
    assert "Environment=SENSOR_HOME=/var/lib/honeylens\n" in user
    assert "SENSOR_HOME" not in system
    assert "SENSOR_HOME" not in _sensor_env(p)


def test_sensor_env_holds_no_secret() -> None:
    env = _sensor_env(_plan(_cfg(waf_canary=WafCanary(enabled=True))))
    for key, value in SECRETS.items():
        assert key not in env and value not in env


# ------------------------------------------------------------------ secrets


def test_admin_password_is_in_neither_the_plan_nor_sensor_toml() -> None:
    cfg = _cfg(decoys=("ssh", "cms", "netscaler"), waf_canary=WafCanary(enabled=True))
    p = _plan(cfg)
    pw = SECRETS["API_AUTH_PASSWORD"]
    assert pw not in _all_text(p)
    assert pw not in render.describe(p, current={})
    assert pw not in model.dump(cfg)
    assert "API_AUTH_PASSWORD" not in model.dump(cfg)


def test_describe_never_prints_a_secret_value() -> None:
    cfg = _cfg(
        decoys=("ssh", "cms", "netscaler", "llm"),
        waf_canary=WafCanary(enabled=True),
        llm=LlmChoice(backend="canned"),
    )
    secrets = {**SECRETS, "LLM_HP_COMPANY": "Brakel Systems", "LLM_HP_MODEL": "brakel-v2"}
    p = _plan(cfg, secrets)
    old = {QUADLETS / "hp-cms.container": "Environment=WAF_CANARY_SALT=sentinel-salt\n"}
    out = render.describe(p, current=old)
    for value in secrets.values():
        assert value not in out
    assert "<generated>" in out


def test_without_secrets_values_render_as_generated() -> None:
    p = _plan(_cfg(waf_canary=WafCanary(enabled=True)), secrets={})
    assert "Environment=WAF_CANARY_VENDOR=<generated>" in _quadlet(p, "cms")
    assert "Environment=WAF_CANARY_SALT=<generated>" in _quadlet(p, "cms")


# ------------------------------------------------------------------ WAF canary and options


def test_canary_on_every_web_decoy_carries_the_same_vendor() -> None:
    names = ("cms", "netscaler", "fortigate", "k8s")
    p = _plan(_cfg(decoys=names, waf_canary=WafCanary(enabled=True)))
    for name in names:
        assert BY_NAME[name].waf_canary
        text = _quadlet(p, name)
        assert "Environment=WAF_CANARY_ENABLED=true" in text
        assert "Environment=WAF_CANARY_VENDOR=Quorvex-WAF" in text
        assert "Environment=SENSOR_HOSTNAME=edge-gw-01" in text


def test_quadlet_options_are_explicit_never_read_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WAF_CANARY_VENDOR", "HostileVendor")
    monkeypatch.setenv("WAF_CANARY_SALT", "hostile-salt")
    monkeypatch.setenv("WAF_CANARY_ENABLED", "true")
    monkeypatch.setenv("SENSOR_HOSTNAME", "real-host-name")
    monkeypatch.setenv("H2_CAPTURE_ENABLED", "1")
    off = _plan(_cfg(decoys=("cms", "http")))
    text = _all_text(off)
    for bad in ("HostileVendor", "hostile-salt", "WAF_CANARY_ENABLED", "real-host-name"):
        assert bad not in text
    assert "HONEYLENS_H2_CAPTURE" not in text
    on = _plan(_cfg(decoys=("cms",), waf_canary=WafCanary(enabled=True)))
    assert "HostileVendor" not in _all_text(on)


def test_quadlets_use_the_local_registry_and_this_version() -> None:
    text = _quadlet(_plan(_cfg()), "ssh")
    assert "Image=localhost/honeylens/hp-ssh:1.0.3" in text
    assert "Volume=/var/lib/honeylens/hp-logs:" in text


# ------------------------------------------------------------------ port 22


def test_port_22_is_never_forwarded_by_the_firewall_step() -> None:
    hard = Hardening(open_firewall=True, move_sshd=True)
    p = _plan(_cfg(decoys=("ssh", "telnet"), hardening=hard, management_port=2222))
    fw = [s for s in p.steps if s.kind == "firewalld"]
    assert any("port=23:proto=tcp:toport=30023" in a for s in fw for a in s.argv)
    assert not any("port=22:" in a for s in fw for a in s.argv)
    assert [s for s in p.steps if s.kind == "sshd"]


def test_without_moving_sshd_port_22_stays_with_sshd() -> None:
    p = _plan(_cfg(decoys=("ssh",), hardening=Hardening(open_firewall=True)))
    # only the commandless note that an earlier interface restriction would be undone
    assert not [s for s in p.steps if s.kind == "sshd" and s.argv]
    assert "port=22:" not in _all_text(p)
    assert "port 22 stays with sshd" in render.describe(p, current={})


def test_no_firewall_steps_unless_asked() -> None:
    p = _plan(_cfg(decoys=("telnet",)))
    # only the commandless note that rules an earlier run recorded are removed
    assert not [s for s in p.steps if s.kind == "firewalld" and s.argv]


# ------------------------------------------------------------------ describe


def test_describe_lists_decoys_host_changes_files_and_diffs() -> None:
    cfg = _cfg(
        decoys=("ssh", "telnet"),
        hardening=Hardening(open_firewall=True, move_sshd=True),
        management_port=2222,
    )
    p = _plan(cfg)
    current = {PATHS.sensor_env: "SENSOR_HOSTNAME=old-name\n"}
    out = render.describe(p, current=current)
    assert "telnet" in out and "23/tcp -> 30023" in out
    assert "sshd" in out and "2222" in out
    assert "PostgreSQL" in out
    assert "firewalld" in out
    assert "-SENSOR_HOSTNAME=old-name" in out
    assert "+SENSOR_HOSTNAME=edge-gw-01" in out
    assert str(QUADLETS / "hp-ssh.container") in out
    assert "DB_PASSWORD" in out  # named as generated, value never shown


def test_describe_shows_unchanged_files_as_unchanged() -> None:
    p = _plan(_cfg())
    current = dict(p.files)
    out = render.describe(p, current=current)
    assert "unchanged" in out
    assert "+++" not in out


def test_moving_sshd_without_a_management_port_is_refused() -> None:
    with pytest.raises(ValueError, match="management_port"):
        _plan(_cfg(hardening=Hardening(move_sshd=True)))
    _plan(_cfg(hardening=Hardening(move_sshd=False)))  # unset is fine when sshd stays


# ------------------------------------------------------------------ core host units


@pytest.mark.parametrize("decoys", [("ssh",), ("cms", "fortigate"), ("modbus",)])
def test_api_and_decoy_ingest_start_whenever_a_decoy_is_selected(decoys: tuple[str, ...]) -> None:
    p = _plan(_cfg(decoys=decoys))
    for unit in ("honeylens-api.service", "honeylens-ingest-honeypot.service"):
        (step,) = _enables(p, unit)
        assert step.argv == ["systemctl", "--user", "enable", "--now", unit]
        assert step.as_user == "sensor"
        assert unit in render.describe(p, current={})


def test_without_decoys_the_api_starts_but_no_ingest() -> None:
    p = _plan(_cfg(decoys=()))
    assert _enables(p, "honeylens-api.service")
    assert not _enables(p, "honeylens-ingest-honeypot.service")
    assert "honeylens-ingest-honeypot" not in _all_text(p)


# Measured on the Rocky 9 dev VM (firewalld 1.3.4, nftables) from a network namespace whose
# veth sits in the uplink's zone: with the forward 80->30080 AND 30080/tcp open, both 80 and
# 30080 answered; with 30080/tcp removed, 80 still answered (source address preserved) and
# 30080 was rejected. Opening the bound port only adds a second door: the same service on 80
# and 30080 is a tell.


def _opened(p: render.Plan) -> list[str]:
    return [
        s.argv[2].removeprefix("--add-port=")
        for s in p.steps
        if s.kind == "firewalld" and s.argv[2:3] and s.argv[2].startswith("--add-port=")
    ]


def _fw(**kw: object) -> SensorConfig:
    return _cfg(hardening=Hardening(open_firewall=True, **kw))  # type: ignore[arg-type]


def test_a_forwarded_decoy_does_not_open_its_bound_port() -> None:
    p = _plan(replace(_fw(), decoys=("modbus", "http")))
    assert _opened(p) == []
    fwd = [a for s in p.steps if s.kind == "firewalld" for a in s.argv[2:] if "forward" in a]
    assert fwd == [
        "--add-forward-port=port=502:proto=tcp:toport=30502",
        "--add-forward-port=port=80:proto=tcp:toport=30080",
    ]


def test_a_decoy_on_its_own_port_opens_that_port() -> None:
    (bound, public) = BY_NAME["mysql"].port_map[0]
    assert bound == public
    assert _opened(_plan(replace(_fw(), decoys=("mysql",)))) == [f"{bound}/tcp"]


def test_ssh_without_the_move_opens_its_bound_port_and_with_the_move_does_not() -> None:
    assert _opened(_plan(replace(_fw(), decoys=("ssh",)))) == ["30022/tcp"]
    moved = _plan(replace(_fw(move_sshd=True), decoys=("ssh",), management_port=2222))
    assert "30022/tcp" not in _opened(moved)


def test_the_plan_says_the_reload_runs_only_when_a_rule_changed() -> None:
    p = _plan(replace(_fw(), decoys=("http",)))
    (reload,) = [s for s in p.steps if s.argv == ["firewall-cmd", "--reload"]]
    assert "only if" in reload.why


# ------------------------------------------------------------------ management interfaces

ADDRS = {"eth0": ("192.0.2.20", "2001:db8::20"), "em0.vlan12": ("198.51.100.4",)}


def _mgmt(**kw: object) -> SensorConfig:
    return _cfg(management_interfaces=("eth0", "em0.vlan12"), **kw)


def _api_host(p: render.Plan) -> list[str]:
    return [ln for ln in _sensor_env(p).splitlines() if ln.startswith("API_HOST=")]


def test_all_interfaces_leave_sensor_env_without_api_host() -> None:
    assert _api_host(_plan(_cfg())) == []


def test_chosen_interfaces_put_their_resolved_addresses_in_api_host() -> None:
    p = render.plan(_mgmt(), version="1.0.3", secrets=SECRETS, paths=PATHS, addresses=ADDRS)
    assert _api_host(p) == ["API_HOST=192.0.2.20,2001:db8::20,198.51.100.4"]


def test_unresolved_addresses_render_as_a_placeholder_apply_refuses() -> None:
    (line,) = _api_host(_plan(_mgmt()))
    assert line.startswith("API_HOST=" + render.RESOLVED_WHEN_APPLYING)
    assert "eth0" in line and "em0.vlan12" in line


def test_addresses_missing_for_a_chosen_interface_are_an_error() -> None:
    with pytest.raises(ValueError, match=r"em0\.vlan12"):
        render.plan(
            _mgmt(), version="1.0.3", secrets=SECRETS, paths=PATHS, addresses={"eth0": ("x",)}
        )


def test_the_plan_names_the_interfaces_and_says_when_addresses_are_resolved() -> None:
    notes = " ".join(_plan(_mgmt()).notes)
    assert "eth0, em0.vlan12" in notes
    assert "resolved when applying" in notes
    assert "must be configured statically" in notes
    assert "console access" in notes
    assert "run honeylens-setup apply again" not in notes


def test_the_plan_explains_the_sshd_restriction_and_its_revert() -> None:
    text = render.describe(_plan(_mgmt()), current={})
    assert "ListenAddress" in text
    assert "second session" in text
    assert f"after {render.SSHD_REVERT_AFTER_S} s" in text
    sshd = [s for s in _plan(_mgmt()).steps if s.kind == "sshd"]
    assert sshd and "eth0, em0.vlan12" in sshd[0].why


def test_without_interfaces_the_plan_says_sshd_is_left_alone_unless_a_restriction_is_undone() -> (
    None
):
    (step,) = [s for s in _plan(_cfg()).steps if s.kind == "sshd"]
    assert step.argv == []
    assert "not changed" in step.why and "ListenAddress" in step.why
    assert not [n for n in _plan(_cfg()).notes if "resolved when applying" in n]


def test_the_move_says_the_opened_management_port_is_not_recorded() -> None:
    for names in ((), ("eth0",)):
        cfg = _cfg(
            decoys=("ssh",),
            management_port=2222,
            hardening=Hardening(move_sshd=True, open_firewall=True),
            management_interfaces=names,
        )
        (step,) = [s for s in _plan(cfg).steps if s.kind == "sshd" and s.argv[:1] == ["sshd"]]
        assert "not recorded in the firewalld ledger" in step.why
        assert "stays open until you remove it" in step.why


def test_the_readme_says_the_management_port_stays_open() -> None:
    text = " ".join((Path(__file__).parent.parent / "README.md").read_text().split())
    assert "opened for the management port stays open until you remove it" in text
