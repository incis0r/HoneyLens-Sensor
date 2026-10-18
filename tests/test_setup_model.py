"""The sensor.toml data model: load, dump, validate."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import model
from honeylens.setup.model import (
    CertChoice,
    ConfigError,
    Features,
    Hardening,
    LlmChoice,
    SensorConfig,
    WafCanary,
)


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        proxy_address="",
        decoy_addresses=("192.0.2.10", "192.0.2.11"),
        management_port=2222,
        decoys=("ssh", "mysql", "dnp3"),
        certificates={"fortigate": CertChoice(mode="generate")},
        waf_canary=WafCanary(enabled=True),
        llm=LlmChoice(
            persona_company="Acme",
            persona_assistant="Ace",
            persona_model="",
            backend="ollama",
            ollama_url="http://192.0.2.50:11434",
            ollama_model="llama3",
        ),
        hardening=Hardening(move_sshd=True, open_firewall=False),
        features=Features(
            ttl_deception=True, ai_backend="", retention_days=30, update_policy="notify"
        ),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "sensor.toml"
    p.write_text(text, encoding="utf-8")
    return p


MINIMAL = 'presented_name = "x"\nexposure = "nat"\n'


def test_round_trip(tmp_path: Path) -> None:
    cfg = _cfg(
        certificates={
            "fortigate": CertChoice(mode="generate"),
            "paloalto": CertChoice(mode="import", import_cert="/a/c.pem", import_key="/a/k.pem"),
        }
    )
    text = model.dump(cfg)
    assert model.dump(cfg) == text  # deterministic
    assert model.load(_write(tmp_path, text)) == cfg


def test_round_trip_awkward_strings(tmp_path: Path) -> None:
    cfg = _cfg(presented_name='we"ird \\ name\n')
    assert model.load(_write(tmp_path, model.dump(cfg))) == cfg


def test_round_trip_non_bmp_and_control_characters(tmp_path: Path) -> None:
    cfg = _cfg(
        presented_name="gw \U0001f36f \x01\x7f\t end",
        llm=LlmChoice(persona_company="Caf\u00e9 \U0001f600", persona_assistant="A\x1fB"),
        certificates={"fort\U0001f600": CertChoice(import_cert="/p/\U0001f36f.pem")},
    )
    assert model.load(_write(tmp_path, model.dump(cfg))) == cfg


def test_minimal_file_gets_defaults(tmp_path: Path) -> None:
    cfg = model.load(_write(tmp_path, MINIMAL))
    assert cfg.features.update_policy == "automatic"
    assert cfg.decoys == ()
    assert cfg.llm.backend == "canned"
    assert cfg.waf_canary.enabled is False


def test_unknown_key_names_the_key(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"llm.bogus"):
        model.load(_write(tmp_path, MINIMAL + "[llm]\nbogus = 1\n"))
    with pytest.raises(ConfigError, match=r"surprise"):
        model.load(_write(tmp_path, MINIMAL + "surprise = 1\n"))


def test_wrong_type_and_bad_enum(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"management_port"):
        model.load(_write(tmp_path, MINIMAL + 'management_port = "x"\n'))
    with pytest.raises(ConfigError, match=r"llm.backend"):
        model.load(_write(tmp_path, MINIMAL + '[llm]\nbackend = "gpt"\n'))
    with pytest.raises(ConfigError, match=r"exposure"):
        model.load(_write(tmp_path, 'presented_name = "x"\nexposure = "moon"\n'))
    with pytest.raises(ConfigError, match=r"features.update_policy"):
        model.load(_write(tmp_path, MINIMAL + '[features]\nupdate_policy = "never"\n'))


@pytest.mark.parametrize("key", ["password", "salt", "key", "db_key", "api_token", "client_secret"])
def test_secret_looking_key_refused(tmp_path: Path, key: str) -> None:
    with pytest.raises(ConfigError, match=key):
        model.load(_write(tmp_path, MINIMAL + f'[waf_canary]\n{key} = "x"\n'))


def test_import_key_path_is_allowed(tmp_path: Path) -> None:
    text = (
        MINIMAL
        + '[certificates.fortigate]\nmode = "import"\nimport_cert = "/c"\nimport_key = "/k"\n'
    )
    assert model.load(_write(tmp_path, text)).certificates["fortigate"].import_key == "/k"


def test_valid_config_has_no_problems() -> None:
    assert model.validate(_cfg(), listening=frozenset()) == []


def test_unknown_decoy_reported_with_key() -> None:
    problems = model.validate(_cfg(decoys=("ssh", "nosuch")), listening=frozenset())
    assert any("decoys" in p and "nosuch" in p for p in problems)


def test_proxy_requires_address() -> None:
    problems = model.validate(_cfg(exposure="proxy", proxy_address=""), listening=frozenset())
    assert any("proxy_address" in p for p in problems)
    assert (
        model.validate(_cfg(exposure="proxy", proxy_address="198.51.100.2"), listening=frozenset())
        == []
    )


def test_bound_port_conflict_names_both(monkeypatch: pytest.MonkeyPatch) -> None:
    # The shipped manifest has no bound-port clash, so add a twin of mysql under another name.
    twin = replace(model.BY_NAME["mysql"], name="mysql-twin")
    monkeypatch.setattr(model, "BY_NAME", {**model.BY_NAME, "mysql-twin": twin})
    problems = model.validate(_cfg(decoys=("mysql", "mysql-twin")), listening=frozenset())
    assert any("hp-mysql" in p and "hp-mysql-twin" in p and "3306" in p for p in problems)


def test_monolith_conflicts_with_standalone_on_protocol_port() -> None:
    problems = model.validate(_cfg(decoys=("honeypot", "ssh")), listening=frozenset())
    assert any("honeypot" in p and "ssh" in p and "22" in p for p in problems)
    # A standalone decoy on none of the monolith's ports is fine.
    assert model.validate(_cfg(decoys=("honeypot", "dnp3")), listening=frozenset()) == []


def test_listening_port_refused_with_port_named() -> None:
    problems = model.validate(_cfg(decoys=("mysql",)), listening=frozenset({(3306, "tcp")}))
    assert any("3306" in p and "mysql" in p for p in problems)
    # Same number, other transport: not a conflict.
    assert model.validate(_cfg(decoys=("mysql",)), listening=frozenset({(3306, "udp")})) == []


# ------------------------------------------------------------------ management port


def _mp_problems(
    cfg: SensorConfig, listening: frozenset[tuple[int, str]] = frozenset()
) -> list[str]:
    return [p for p in model.validate(cfg, listening=listening) if p.startswith("management_port")]


def test_management_port_has_no_usable_default(tmp_path: Path) -> None:
    assert SensorConfig(presented_name="x", exposure="public").management_port == 0
    assert model.load(_write(tmp_path, MINIMAL)).management_port == 0


def test_moving_sshd_requires_a_real_management_port() -> None:
    assert _mp_problems(_cfg(management_port=0))
    assert _mp_problems(_cfg(management_port=70000))
    # Not moving sshd: an unset management port is fine.
    assert _mp_problems(_cfg(management_port=0, hardening=Hardening(move_sshd=False))) == []


def test_management_port_22_is_refused_when_moving_sshd() -> None:
    assert any("22" in p for p in _mp_problems(_cfg(management_port=22)))


@pytest.mark.parametrize("port", sorted(model.HOST_RESERVED_PORTS))
def test_management_port_on_a_reserved_port_is_refused(port: int) -> None:
    assert any(str(port) in p for p in _mp_problems(_cfg(management_port=port)))


def test_management_port_on_a_selected_decoys_protocol_port_is_refused() -> None:
    # telnet: protocol port 23, firewalld would redirect it to the decoy
    assert _mp_problems(_cfg(decoys=("telnet",), management_port=23))


def test_management_port_on_a_selected_decoys_bound_port_is_refused() -> None:
    assert _mp_problems(_cfg(decoys=("telnet",), management_port=30023))
    # The same number is fine when that decoy is not selected.
    assert _mp_problems(_cfg(decoys=("mysql",), management_port=30023)) == []


def test_management_port_already_listening_on_the_host_is_refused() -> None:
    assert _mp_problems(_cfg(management_port=2222), frozenset({(2222, "tcp")}))
    assert _mp_problems(_cfg(management_port=2222), frozenset({(2222, "udp")})) == []


# ------------------------------------------------------------------ firewalld forward collisions


def _forwarded(name: str) -> set[tuple[int, str]]:
    from honeylens.honeypots.manifest import BY_NAME

    hp = BY_NAME[name]
    return {(public, hp.transport) for bound, public in hp.port_map if bound != public}


def _colliding_pairs() -> list[tuple[str, str, tuple[int, str]]]:
    from honeylens.honeypots.manifest import HONEYPOTS

    out = []
    for i, a in enumerate(HONEYPOTS):
        for b in HONEYPOTS[i + 1 :]:
            shared = sorted(_forwarded(a.name) & _forwarded(b.name))
            if shared:
                out.append((a.name, b.name, shared[0]))
    return out


def test_the_manifest_has_forward_collisions_to_check() -> None:
    names = {frozenset(p[:2]) for p in _colliding_pairs()}
    assert frozenset({"netscaler", "sharepoint"}) in names
    assert frozenset({"netscaler", "llm-tls"}) in names


@pytest.mark.parametrize(("a", "b", "port"), _colliding_pairs())
def test_two_decoys_forwarded_from_one_port_are_refused_with_firewalld(
    a: str, b: str, port: tuple[int, str]
) -> None:
    cfg = _cfg(
        decoys=(a, b),
        certificates={},
        management_port=0,
        hardening=Hardening(move_sshd=False, open_firewall=True),
    )
    problems = model.validate(cfg, listening=frozenset())
    want = f"decoys: {a} and {b} both want {port[0]}/{port[1]} forwarded; choose one"
    assert want in problems, problems


@pytest.mark.parametrize(("a", "b", "port"), _colliding_pairs())
def test_without_firewalld_forwards_the_pair_is_no_forward_problem(
    a: str, b: str, port: tuple[int, str]
) -> None:
    cfg = _cfg(
        decoys=(a, b),
        certificates={},
        management_port=0,
        hardening=Hardening(move_sshd=False, open_firewall=False),
    )
    assert not any("forwarded" in p for p in model.validate(cfg, listening=frozenset()))


def test_a_port_bound_as_itself_is_no_forward() -> None:
    # fortigate binds 10443 as 10443: no forward, so nothing to collide with.
    cfg = _cfg(
        decoys=("fortigate", "paloalto"),
        certificates={},
        management_port=0,
        hardening=Hardening(open_firewall=True),
    )
    assert not any("forwarded" in p for p in model.validate(cfg, listening=frozenset()))


# ------------------------------------------------------------------ management interfaces

HOST_IFACES = frozenset({"eth0", "em0.vlan12", "eth2.200", "lo"})


def test_management_interfaces_default_to_all(tmp_path: Path) -> None:
    assert model.load(_write(tmp_path, MINIMAL)).management_interfaces == ()


def test_management_interfaces_round_trip(tmp_path: Path) -> None:
    cfg = _cfg(management_interfaces=("eth0", "em0.vlan12"))
    text = model.dump(cfg)
    assert 'management_interfaces = ["eth0", "em0.vlan12"]' in text
    assert model.load(_write(tmp_path, text)) == cfg


def test_management_interfaces_must_be_a_list_of_strings(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="management_interfaces"):
        model.load(_write(tmp_path, MINIMAL + 'management_interfaces = "eth0"\n'))


def _iface_problems(*names: str) -> list[str]:
    cfg = _cfg(management_interfaces=names)
    return [
        p
        for p in model.validate(cfg, listening=frozenset(), interfaces=HOST_IFACES)
        if p.startswith("management_interfaces")
    ]


def test_existing_interfaces_including_vlan_names_are_accepted() -> None:
    assert _iface_problems("eth0", "em0.vlan12", "eth2.200") == []


@pytest.mark.parametrize(
    "name",
    ["", "-eth0", ".eth0", "eth/0", ".", "..", "eth 0", "eth0\n", "a" * 16, "eth0:1", "eth0é"],
)
def test_a_name_that_cannot_be_an_interface_is_refused(name: str) -> None:
    (problem,) = _iface_problems(name)
    assert "not a valid interface name" in problem


def test_loopback_is_refused_because_it_would_lock_the_operator_out() -> None:
    (problem,) = _iface_problems("lo")
    assert "loopback" in problem


def test_a_duplicate_interface_is_an_error() -> None:
    (problem,) = _iface_problems("eth0", "eth0")
    assert "'eth0' is listed twice" in problem


def test_an_unknown_interface_is_named_with_the_existing_ones() -> None:
    (problem,) = _iface_problems("eth9")
    assert "'eth9'" in problem
    assert "em0.vlan12, eth0, eth2.200, lo" in problem


def test_without_the_host_interfaces_every_name_is_unknown() -> None:
    cfg = _cfg(management_interfaces=("eth0",))
    problems = model.validate(cfg, listening=frozenset())
    assert any("'eth0'" in p and "does not exist" in p for p in problems)


def test_no_interfaces_means_nothing_to_check() -> None:
    assert _iface_problems() == []
