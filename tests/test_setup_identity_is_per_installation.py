"""Identity and secrets are generated per installation, once, and never regenerated."""

from __future__ import annotations

import json
import os
import random
import re
import socket
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.honeypots.manifest import BY_NAME
from honeylens.setup import identity
from honeylens.setup.model import CertChoice, LlmChoice, SensorConfig, WafCanary
from honeylens.setup.runner import WRITE_STDIN_SCRIPT, CommandTimedOut, Recording, Result

DECOYS = ("nginx", "llm-tls", "fortigate", "paloalto", "paloalto-ssh", "netscaler", "ssh", "mysql")


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        decoys=DECOYS,
        waf_canary=WafCanary(enabled=True),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


def _arg(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def _fake() -> Recording:
    """Emulates the commands the configurator runs as the service account."""

    def script(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[0] == "openssl":
            Path(_arg(argv, "-keyout")).write_text("KEY")
            Path(_arg(argv, "-out")).write_text("CERT " + _arg(argv, "-subj"))
        elif argv[0] == "ssh-keygen":
            Path(_arg(argv, "-f")).write_text("SSHKEY")
            Path(_arg(argv, "-f") + ".pub").write_text("SSHPUB")
        elif argv[:2] == ["install", "-d"]:
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
            Path(argv[-1]).chmod(int(argv[3], 8))
        elif argv[:3] == ["sh", "-c", WRITE_STDIN_SCRIPT]:
            Path(argv[-1]).unlink(missing_ok=True)
            Path(argv[-1]).write_text(stdin or "")
            Path(argv[-1]).chmod(0o666 & ~int(argv[4], 8))
        elif argv[0] == "chmod":
            Path(argv[2]).chmod(int(argv[1], 8))
        elif argv[:2] == ["mv", "-n"]:
            if not Path(argv[3]).exists():
                os.rename(argv[2], argv[3])
        elif argv[:2] == ["rm", "-f"]:
            Path(argv[2]).unlink(missing_ok=True)
        elif argv[:5] == ["timeout", "-s", "KILL", "10", "head"]:  # ... head -c N -- PATH
            n = int(argv[6])
            return Result(0, Path(argv[8]).read_bytes()[:n].decode(), "")
        return None

    return Recording(script)


class _Chown:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None, str | None]] = []

    def __call__(self, path: object, user: str | None = None, group: str | None = None) -> None:
        self.calls.append((str(path), user, group))


def _run(cfg: SensorConfig, root: Path, seed: int, run: Recording | None = None, chown=None):
    run = run or _fake()
    chown = chown or _Chown()
    gen = identity.ensure(
        cfg,
        state_dir=root / "state",
        secrets_path=root / "etc" / "secrets.env",
        rng=random.Random(seed),
        run=run,
        chown=chown,
    )
    return gen, run, chown


def _secrets(root: Path) -> dict[str, str]:
    text = (root / "etc" / "secrets.env").read_text()
    return dict(line.split("=", 1) for line in text.splitlines())


def _subjects(root: Path) -> list[str]:
    out = []
    for p in sorted((root / "state" / "identity").rglob("*.crt")):
        out.append(p.read_text().split("/CN=")[1])
    return out


def test_two_installations_differ_in_subjects_vendor_salt_and_password(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _run(_cfg(), a, 1)
    _run(_cfg(), b, 2)
    sa, sb = _secrets(a), _secrets(b)
    for key in ("DB_PASSWORD", "WAF_CANARY_SALT", "WAF_CANARY_VENDOR", "API_AUTH_PASSWORD"):
        assert sa[key] != sb[key], key
    assert _subjects(a) and not set(_subjects(a)) & set(_subjects(b))


def test_no_subject_leaks_project_name_hostname_or_manifest_default(tmp_path: Path) -> None:
    _run(_cfg(), tmp_path, 7)
    defaults = {cn for hp in BY_NAME.values() for *_, cn in hp.certs if cn}
    for subject in _subjects(tmp_path):
        assert "honeylens" not in subject.lower()
        assert socket.gethostname().lower() not in subject.lower()
        assert "edge-gw-01" not in subject
        assert subject not in defaults
    assert "honeylens" not in _secrets(tmp_path)["WAF_CANARY_VENDOR"].lower()


def test_certificates_land_where_the_launcher_looks(tmp_path: Path) -> None:
    _run(_cfg(), tmp_path, 3)
    ident = tmp_path / "state" / "identity"
    for hp in (BY_NAME[n] for n in ("nginx", "llm-tls", "fortigate", "netscaler")):
        for cert, key, _cn in hp.certs:
            rel = cert.removeprefix("/var/lib/honeylens/identity/")
            assert (ident / hp.identity / rel).read_text().startswith("CERT")
            assert (ident / hp.identity / key.rsplit("/", 1)[1]).exists()
    assert not (ident / "wago").exists()  # not selected
    assert (ident / "mysql").exists() is False


def test_panos_gets_management_certificate_and_ssh_host_key(tmp_path: Path) -> None:
    _run(_cfg(decoys=("paloalto-ssh",)), tmp_path, 3)
    tls = tmp_path / "state" / "identity" / "paloalto" / "tls"
    assert (tls / "management.crt").exists() and (tls / "management.key").exists()
    assert (tls / "ssh_host_rsa_key").exists()
    assert oct((tls / "ssh_host_rsa_key").stat().st_mode & 0o777) == "0o600"


def test_second_run_creates_nothing_runs_nothing_and_changes_no_file(tmp_path: Path) -> None:
    _run(_cfg(), tmp_path, 1)
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in files}
    for p in files:  # make an accidental rewrite visible through mtime
        os.utime(p, ns=(1_000_000_000, 1_000_000_000))
    before = {p: (d, 1_000_000_000) for p, (d, _) in before.items()}
    gen, run, chown = _run(_cfg(), tmp_path, 999)
    assert gen.created == []
    assert run.calls == []
    assert chown.calls == []
    after = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in tmp_path.rglob("*") if p.is_file()}
    assert after == before


def test_existing_secret_keys_are_kept_and_only_missing_ones_appended(tmp_path: Path) -> None:
    sec = tmp_path / "etc" / "secrets.env"
    sec.parent.mkdir(parents=True)
    sec.write_text("DB_PASSWORD=keepme\nOTHER=1")
    gen, _, _ = _run(_cfg(), tmp_path, 5)
    values = _secrets(tmp_path)
    assert values["DB_PASSWORD"] == "keepme" and values["OTHER"] == "1"
    assert "DB_PASSWORD" not in gen.created and "WAF_CANARY_SALT" in gen.created
    assert "keepme" not in " ".join(gen.created)


def test_secrets_file_mode_owner_and_key_modes(tmp_path: Path) -> None:
    _, _, chown = _run(_cfg(), tmp_path, 5)
    sec = tmp_path / "etc" / "secrets.env"
    assert oct(sec.stat().st_mode & 0o777) == "0o640"
    assert (str(sec), "root", "sensor") in chown.calls
    ident = tmp_path / "state" / "identity"
    assert oct((ident / "nginx").stat().st_mode & 0o777) == "0o700"
    assert oct((ident / "nginx" / "nginx.key").stat().st_mode & 0o777) == "0o600"
    for d in ("nginx", "llm", "fortigate", "paloalto", "netscaler", "ssh"):
        assert (ident / d).is_dir()


def test_imported_certificate_is_copied_not_replaced(tmp_path: Path) -> None:
    src = tmp_path / "mine.crt"
    srck = tmp_path / "mine.key"
    src.write_text("MY CERT")
    srck.write_text("MY KEY")
    cfg = _cfg(
        decoys=("nginx",),
        certificates={
            "nginx": CertChoice(mode="import", import_cert=str(src), import_key=str(srck))
        },
    )
    _, run, _ = _run(cfg, tmp_path, 1)
    ident = tmp_path / "state" / "identity" / "nginx"
    assert (ident / "nginx.crt").read_text() == "MY CERT"
    assert (ident / "nginx.key").read_text() == "MY KEY"
    # the only certificate generated is the API's own, never the imported nginx one
    made = [c.argv for c in run.calls if c.argv[0] == "openssl"]
    assert [a[a.index("-out") + 1] for a in made] == [
        str(identity.api_pair(tmp_path / "state")[0].with_name(".api.crt.new"))
    ]
    src.write_text("CHANGED")
    _run(cfg, tmp_path, 2)
    assert (ident / "nginx.crt").read_text() == "MY CERT"


def test_no_key_material_in_argv(tmp_path: Path) -> None:
    _, run, _ = _run(_cfg(), tmp_path, 4)
    secrets = _secrets(tmp_path)
    for call in run.calls:
        if (
            call.input is not None
        ):  # only the cosmetic PAN-OS identity files and templates carry stdin
            assert call.argv[:5] == ["sh", "-c", WRITE_STDIN_SCRIPT, "sh", "0133"]
            assert call.as_user == "sensor"
            assert any(d in call.argv[-1] for d in ("/paloalto/identity/", "/paloalto/templates/"))
        assert not any(v in " ".join(call.argv) for v in secrets.values())


def test_canary_off_and_llm_persona_rules(tmp_path: Path) -> None:
    _run(_cfg(waf_canary=WafCanary(enabled=False), decoys=("llm",)), tmp_path, 1)
    values = _secrets(tmp_path)
    assert "WAF_CANARY_SALT" not in values and "WAF_CANARY_VENDOR" not in values
    assert {"LLM_HP_COMPANY", "LLM_HP_ASSISTANT", "LLM_HP_MODEL"} <= set(values)
    other = tmp_path / "o"
    _run(
        _cfg(
            decoys=("llm",),
            llm=LlmChoice(persona_company="Acme", persona_assistant="Ace", persona_model="m"),
        ),
        other,
        1,
    )
    assert "LLM_HP_COMPANY" not in _secrets(other)


def test_every_command_on_the_identity_tree_runs_as_the_service_account(tmp_path: Path) -> None:
    _, run, _ = _run(_cfg(), tmp_path, 1)
    assert run.calls
    assert all(c.as_user == "sensor" for c in run.calls)


def test_root_never_chowns_the_identity_tree(tmp_path: Path) -> None:
    _, _, chown = _run(_cfg(), tmp_path, 1)
    root = str(tmp_path / "state" / "identity")
    assert chown.calls  # secrets.env still goes through it
    assert not [c for c in chown.calls if c[0].startswith(root)]


def test_imported_key_travels_on_stdin_not_argv(tmp_path: Path) -> None:
    (tmp_path / "k").write_text("PRIVATE-KEY-TEXT")
    (tmp_path / "c").write_text("CERT-TEXT")
    cfg = _cfg(
        decoys=("nginx",),
        certificates={
            "nginx": CertChoice(
                mode="import", import_cert=str(tmp_path / "c"), import_key=str(tmp_path / "k")
            )
        },
    )
    _, run, _ = _run(cfg, tmp_path, 1)
    assert any(c.input == "PRIVATE-KEY-TEXT" for c in run.calls)
    assert not any("PRIVATE-KEY-TEXT" in " ".join(c.argv) for c in run.calls)
    assert (tmp_path / "state/identity/nginx/nginx.key").read_text() == "PRIVATE-KEY-TEXT"


def test_symlinked_identity_directory_is_refused_before_any_command(tmp_path: Path) -> None:
    ident = tmp_path / "state" / "identity"
    ident.mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    (ident / "nginx").symlink_to(tmp_path / "elsewhere")
    run = _fake()
    with pytest.raises(identity.UnsafePath):
        _run(_cfg(decoys=("nginx",)), tmp_path, 1, run)
    assert run.calls == []
    assert not (tmp_path / "etc" / "secrets.env").exists()


def test_symlinked_cert_path_is_refused_before_any_command(tmp_path: Path) -> None:
    d = tmp_path / "state" / "identity" / "nginx"
    d.mkdir(parents=True)
    (d / "nginx.crt").symlink_to(tmp_path / "target")
    run = _fake()
    with pytest.raises(identity.UnsafePath):
        _run(_cfg(decoys=("nginx",)), tmp_path, 1, run)
    assert run.calls == []


def test_half_a_pair_is_reported_and_nothing_is_modified(tmp_path: Path) -> None:
    d = tmp_path / "state" / "identity" / "nginx"
    d.mkdir(parents=True)
    (d / "nginx.key").write_text("ONLY-THE-KEY")
    before = (d / "nginx.key").stat().st_mtime_ns
    run = _fake()
    with pytest.raises(identity.IncompletePair) as exc:
        _run(_cfg(decoys=("nginx",)), tmp_path, 1, run)
    assert "nginx.key" in str(exc.value)
    assert not [c for c in run.calls if c.argv[0] in ("openssl", "mv")]
    assert (d / "nginx.key").read_text() == "ONLY-THE-KEY"
    assert (d / "nginx.key").stat().st_mtime_ns == before
    assert not (d / "nginx.crt").exists()


def test_half_a_ssh_host_key_pair_is_reported(tmp_path: Path) -> None:
    tls = tmp_path / "state" / "identity" / "paloalto" / "tls"
    tls.mkdir(parents=True)
    (tls / "management.crt").write_text("C")
    (tls / "management.key").write_text("K")
    (tls / "ssh_host_rsa_key").write_text("PRIV")
    with pytest.raises(identity.IncompletePair):
        _run(_cfg(decoys=("paloalto-ssh",)), tmp_path, 1)
    assert (tls / "ssh_host_rsa_key").read_text() == "PRIV"


def test_stale_temporary_from_a_crashed_run_is_cleaned_and_generation_proceeds(
    tmp_path: Path,
) -> None:
    d = tmp_path / "state" / "identity" / "nginx"
    d.mkdir(parents=True)
    (d / ".nginx.key.new").write_text("STALE")
    _run(_cfg(decoys=("nginx",)), tmp_path, 1)
    assert (d / "nginx.key").read_text() == "KEY"
    assert not (d / ".nginx.key.new").exists() and not (d / ".nginx.crt.new").exists()


def test_secrets_do_not_depend_on_rng_but_cosmetics_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(identity, "_secret_token", lambda n: "T" * n)
    monkeypatch.setattr(identity, "_secret_hex", lambda n: "a" * (2 * n))
    a, b = tmp_path / "a", tmp_path / "b"
    _run(_cfg(), a, 1)
    _run(_cfg(), b, 2)
    sa, sb = _secrets(a), _secrets(b)
    for key in ("DB_PASSWORD", "API_AUTH_PASSWORD", "VAULT_MASTER_KEY", "WAF_CANARY_SALT"):
        assert sa[key] == sb[key], key
    assert sa["WAF_CANARY_VENDOR"] != sb["WAF_CANARY_VENDOR"]
    assert _subjects(a) != _subjects(b)


def test_real_secret_source_gives_different_secrets_with_the_same_seed(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _run(_cfg(), a, 1)
    _run(_cfg(), b, 1)
    sa, sb = _secrets(a), _secrets(b)
    for key in ("DB_PASSWORD", "API_AUTH_PASSWORD", "VAULT_MASTER_KEY", "WAF_CANARY_SALT"):
        assert sa[key] != sb[key], key
    assert sa["WAF_CANARY_VENDOR"] == sb["WAF_CANARY_VENDOR"]  # cosmetic: seeded


# ------------------------------------------------------------------ PAN-OS identity files,
# monolith certificate, nginx path


_SRC = Path(__file__).resolve().parents[1] / "src" / "honeylens" / "honeypots"
_PANOS_FILES = ("serial", "model", "hostname", "mac", "etag_seed", "version.json")


def _panos_default(field: str) -> str:
    """The decoy's own fixed fallback, read from its source (never typed twice)."""
    text = (_SRC / "honeypot_paloalto.py").read_text()
    m = re.search(rf'"{field}": "([^"]+)"', text)
    assert m, field
    return m.group(1)


def _monolith_default_subject() -> str:
    m = re.search(r'"(/C=[^"]*CN=[^"]*)"', (_SRC / "honeypot.py").read_text())
    assert m
    return m.group(1)


def _panos_dir(root: Path) -> Path:
    return root / "state" / "identity" / "paloalto" / "identity"


def _only_service(run: Recording) -> bool:
    return bool(run.calls) and all(c.as_user == "sensor" for c in run.calls)


@pytest.mark.parametrize("decoy", ["paloalto", "paloalto-ssh"])
def test_panos_identity_files_are_created_as_the_service_account(
    tmp_path: Path, decoy: str
) -> None:
    gen, run, chown = _run(_cfg(decoys=(decoy,)), tmp_path, 5)
    ident = _panos_dir(tmp_path)
    for name in _PANOS_FILES:
        assert (ident / name).is_file(), name
        assert str(ident / name) in gen.created
    tls = ident.parent / "tls"
    assert (tls / "captive.crt").is_file() and (tls / "captive.key").is_file()
    assert oct((tls / "captive.key").stat().st_mode & 0o777) == "0o600"
    assert str(tls / "captive.crt") in gen.created
    assert _only_service(run)
    assert not [c for c in chown.calls if c[0].startswith(str(tmp_path / "state"))]
    # content travels on stdin, never argv. The captive portal's certificate subject is the
    # exception by construction — `openssl req -subj /CN=<hostname>` — and the hostname starts
    # with the model, so it is left out of the check. (The check used to pass only because
    # this seed happened to draw a VM-series model; a different draw order exposed it.)
    assert not [
        c for c in run.calls if any("PA-" in a and not a.startswith("/CN=") for a in c.argv)
    ]


def test_panos_identity_has_the_shape_of_a_real_device(tmp_path: Path) -> None:
    _run(_cfg(decoys=("paloalto",)), tmp_path, 5)
    ident = _panos_dir(tmp_path)
    serial = (ident / "serial").read_text().strip()
    model = (ident / "model").read_text().strip()
    assert re.fullmatch(r"\d{12}", serial)
    assert re.fullmatch(r"(PA-\d+|VM-\d+)", model)
    assert (ident / "hostname").read_text().strip().startswith(model)
    assert re.fullmatch(r"00:1b:17(:[0-9a-f]{2}){3}", (ident / "mac").read_text().strip())
    assert re.fullmatch(r"[0-9a-f]{8}", (ident / "etag_seed").read_text().strip())
    ver = json.loads((ident / "version.json").read_text())
    assert {"sw_version", "app_version", "av_version", "threat_version", "logdb_version"} <= set(
        ver
    )
    # the management certificate is issued to the same serial (CN=<serial>)
    mgmt = (ident.parent / "tls" / "management.crt").read_text()
    captive = (ident.parent / "tls" / "captive.crt").read_text()
    assert "-captive" in captive and captive.split("/CN=")[1].startswith(
        (ident / "hostname").read_text().strip()
    )
    assert mgmt.strip() == f"CERT /CN={serial}"


def test_panos_installations_differ_and_none_is_the_decoys_fixed_default(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _run(_cfg(decoys=("paloalto",)), a, 1)
    _run(_cfg(decoys=("paloalto",)), b, 2)
    # Not `etag_seed`: it is the build time of the drawn PAN-OS release, one of five values, so
    # two installations share it one time in five. The list used to include it and passed
    # because seeds 1 and 2 happened to draw different releases.
    for field in ("serial", "hostname", "mac"):
        va = (_panos_dir(a) / field).read_text().strip()
        vb = (_panos_dir(b) / field).read_text().strip()
        assert va != vb, field
    for root in (a, b):
        for field in ("serial", "hostname", "mac"):
            assert (_panos_dir(root) / field).read_text().strip() != _panos_default(field)
    for root in (a, b):
        text = "".join(p.read_text() for p in (root / "state").rglob("*") if p.is_file())
        assert "honeylens" not in text.lower()
        assert socket.gethostname().lower() not in text.lower()
        assert "edge-gw-01" not in text


def test_panos_second_run_runs_no_command_for_identity_even_with_another_rng(
    tmp_path: Path,
) -> None:
    _run(_cfg(decoys=("paloalto", "paloalto-ssh")), tmp_path, 1)
    snap = {p: p.read_bytes() for p in (tmp_path / "state").rglob("*") if p.is_file()}
    gen, run, _ = _run(_cfg(decoys=("paloalto", "paloalto-ssh")), tmp_path, 999)
    assert gen.created == [] and run.calls == []
    assert snap == {p: p.read_bytes() for p in (tmp_path / "state").rglob("*") if p.is_file()}


def test_panos_existing_file_is_kept_and_only_the_missing_ones_are_made(tmp_path: Path) -> None:
    _run(_cfg(decoys=("paloalto",)), tmp_path, 1)
    ident = _panos_dir(tmp_path)
    serial = (ident / "serial").read_bytes()
    (ident / "etag_seed").unlink()
    gen, run, _ = _run(_cfg(decoys=("paloalto",)), tmp_path, 2)
    assert gen.created == [str(ident / "etag_seed")]
    assert (ident / "serial").read_bytes() == serial
    assert _only_service(run)


def test_panos_half_a_captive_pair_is_reported(tmp_path: Path) -> None:
    _run(_cfg(decoys=("paloalto",)), tmp_path, 1)
    (_panos_dir(tmp_path).parent / "tls" / "captive.key").unlink()
    with pytest.raises(identity.IncompletePair):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 2)


def test_panos_symlinked_identity_file_is_refused_before_any_command(tmp_path: Path) -> None:
    ident = _panos_dir(tmp_path)
    ident.mkdir(parents=True)
    (tmp_path / "elsewhere").write_text("x")
    (ident / "serial").symlink_to(tmp_path / "elsewhere")
    run = _fake()
    with pytest.raises(identity.UnsafePath):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert run.calls == []


def test_panos_nothing_is_generated_when_the_decoy_is_not_selected(tmp_path: Path) -> None:
    _run(_cfg(decoys=("nginx", "ssh")), tmp_path, 1)
    assert not (tmp_path / "state" / "identity" / "paloalto").exists()


def test_monolith_certificate_is_created_per_installation_at_the_path_it_reads(
    tmp_path: Path,
) -> None:
    from honeylens.config import HONEY_TLS_CERT, HONEY_TLS_KEY

    # the decoy resolves honey.{crt,key} below TLS_CERT_DIR, which the manifest sets
    assert BY_NAME["honeypot"].env["TLS_CERT_DIR"] == "/var/lib/honeylens/identity"
    assert (HONEY_TLS_CERT.name, HONEY_TLS_KEY.name) == ("honey.crt", "honey.key")
    gen, run, chown = _run(_cfg(decoys=("honeypot",)), tmp_path, 3)
    vol = tmp_path / "state" / "identity" / "honeypot"
    assert (vol / "honey.crt").is_file() and (vol / "honey.key").is_file()
    assert {str(vol / "honey.crt"), str(vol / "honey.key")} <= set(gen.created)
    assert oct((vol / "honey.key").stat().st_mode & 0o777) == "0o600"
    assert _only_service(run)
    assert not [c for c in chown.calls if c[0].startswith(str(tmp_path / "state"))]


def test_monolith_installations_differ_and_none_is_the_decoys_fixed_subject(
    tmp_path: Path,
) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _run(_cfg(decoys=("honeypot",)), a, 1)
    _run(_cfg(decoys=("honeypot",)), b, 2)
    sa, sb = (
        (r / "state" / "identity" / "honeypot" / "honey.crt").read_text().removeprefix("CERT ")
        for r in (a, b)
    )
    fixed = _monolith_default_subject()
    assert sa != sb and fixed not in (sa, sb)
    for s in (sa, sb):
        low = s.lower()
        assert "/cn=" in low
        assert (
            "honeylens" not in low and "honeypot" not in low and "pl" not in low.split("/c=")[1][:2]
        )
        assert socket.gethostname().lower() not in low


def test_monolith_second_run_runs_nothing_and_half_a_pair_is_reported(tmp_path: Path) -> None:
    _run(_cfg(decoys=("honeypot",)), tmp_path, 1)
    gen, run, _ = _run(_cfg(decoys=("honeypot",)), tmp_path, 9)
    assert gen.created == [] and run.calls == []
    (tmp_path / "state" / "identity" / "honeypot" / "honey.key").unlink()
    with pytest.raises(identity.IncompletePair):
        _run(_cfg(decoys=("honeypot",)), tmp_path, 9)


def test_monolith_nothing_is_generated_when_not_selected(tmp_path: Path) -> None:
    _run(_cfg(decoys=("nginx",)), tmp_path, 1)
    assert not (tmp_path / "state" / "identity" / "honeypot").exists()


def test_nginx_decoy_reads_the_pair_the_configurator_writes(tmp_path: Path) -> None:
    hp = BY_NAME["nginx"]
    ((cert_c, key_c, _cn),) = hp.certs
    assert hp.env["HP_NGINX_CERT"] == cert_c and hp.env["HP_NGINX_KEY"] == key_c
    _run(_cfg(decoys=("nginx",)), tmp_path, 1)
    vol = tmp_path / "state" / "identity" / hp.identity
    assert (vol / cert_c.rsplit("/", 1)[1]).is_file() and (vol / key_c.rsplit("/", 1)[1]).is_file()


# ------------------------------------------------------------------ PAN-OS templates


def _template_names_the_decoys_load() -> set[str]:
    """Every name passed to ``_load_template("...")`` in either PAN-OS decoy."""
    names: set[str] = set()
    for src in ("honeypot_paloalto.py", "honeypot_paloalto_ssh.py"):
        names |= set(re.findall(r'_load_template\("([^"]+)"\)', (_SRC / src).read_text()))
    assert names
    return names


def _templates_dir(root: Path) -> Path:
    return root / "state" / "identity" / "paloalto" / "templates"


@pytest.mark.parametrize("decoy", ["paloalto", "paloalto-ssh"])
def test_every_template_the_decoys_load_exists_and_agrees_with_the_identity(
    tmp_path: Path, decoy: str
) -> None:
    gen, run, _ = _run(_cfg(decoys=(decoy,)), tmp_path, 5)
    ident = _panos_dir(tmp_path)
    serial = (ident / "serial").read_text().strip()
    host = (ident / "hostname").read_text().strip()
    model = (ident / "model").read_text().strip()
    mac = (ident / "mac").read_text().strip()
    sw = json.loads((ident / "version.json").read_text())["sw_version"]
    for name in _template_names_the_decoys_load():
        path = _templates_dir(tmp_path) / name
        assert path.is_file(), name
        assert str(path) in gen.created
        text = path.read_text()
        assert "honeylens" not in text.lower() and "init_paloalto" not in text
        for default in (_panos_default("serial"), _panos_default("mac")):
            assert default not in text
    info = (_templates_dir(tmp_path) / "show_system_info.txt").read_text()
    for token in (f"serial: {serial}", f"hostname: {host}", f"model: {model}", mac):
        assert token in info
    assert f"sw-version: {sw}" in info
    assert host in (_templates_dir(tmp_path) / "show_system_info.txt").read_text()
    assert "management" in (_templates_dir(tmp_path) / "show_interface_all.txt").read_text()
    assert _only_service(run)


def test_templates_of_two_installations_differ(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    _run(_cfg(decoys=("paloalto",)), a, 1)
    _run(_cfg(decoys=("paloalto",)), b, 2)
    n = "show_system_info.txt"
    assert (_templates_dir(a) / n).read_text() != (_templates_dir(b) / n).read_text()


def test_templates_second_run_runs_no_command(tmp_path: Path) -> None:
    _run(_cfg(decoys=("paloalto",)), tmp_path, 1)
    gen, run, _ = _run(_cfg(decoys=("paloalto",)), tmp_path, 42)
    assert gen.created == [] and run.calls == []


def test_missing_templates_are_rendered_from_the_existing_identity(tmp_path: Path) -> None:
    ident = _panos_dir(tmp_path)
    ident.mkdir(parents=True)
    given = {
        "serial": "012400000042",
        "model": "PA-460",
        "hostname": "FW-MIGRATED-01",
        "mac": "00:1b:17:01:02:03",
        "etag_seed": "67373e00",
        "version.json": json.dumps(
            {
                "sw_version": "10.2.12",
                "app_version": "8890-8810",
                "av_version": "4790-5240",
                "threat_version": "8890-8810",
                "logdb_version": "10.2.12",
            }
        ),
    }
    for name, text in given.items():
        (ident / name).write_text(text + "\n")
    gen, _, _ = _run(_cfg(decoys=("paloalto",)), tmp_path, 7)
    info = (_templates_dir(tmp_path) / "show_system_info.txt").read_text()
    for token in ("serial: 012400000042", "hostname: FW-MIGRATED-01", "model: PA-460"):
        assert token in info
    assert "sw-version: 10.2.12" in info and "mac-address: 00:1b:17:01:02:03" in info
    assert "ethernet1/8" in (_templates_dir(tmp_path) / "show_interface_all.txt").read_text()
    assert (ident / "serial").read_text() == "012400000042\n"
    assert not [p for p in gen.created if p.startswith(str(ident) + "/")]


def test_only_the_missing_template_is_created_and_the_others_are_untouched(
    tmp_path: Path,
) -> None:
    _run(_cfg(decoys=("paloalto",)), tmp_path, 1)
    tdir = _templates_dir(tmp_path)
    kept = (tdir / "show_system_info.txt").read_bytes()
    (tdir / "show_security_policy.txt").unlink()
    gen, run, _ = _run(_cfg(decoys=("paloalto",)), tmp_path, 2)
    assert gen.created == [str(tdir / "show_security_policy.txt")]
    assert (tdir / "show_system_info.txt").read_bytes() == kept
    assert _only_service(run)


def test_symlinked_template_is_refused_before_any_command(tmp_path: Path) -> None:
    tdir = _templates_dir(tmp_path)
    tdir.mkdir(parents=True)
    (tmp_path / "elsewhere").write_text("x")
    (tdir / "show_system_info.txt").symlink_to(tmp_path / "elsewhere")
    run = _fake()
    with pytest.raises(identity.UnsafePath):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert run.calls == []


def test_templates_are_not_generated_without_a_panos_decoy(tmp_path: Path) -> None:
    _run(_cfg(decoys=("nginx", "honeypot")), tmp_path, 1)
    assert not _templates_dir(tmp_path).exists()


# ------------------------------------------------------------------ reading existing identity


def _seed_identity(root: Path, **override: str) -> Path:
    ident = _panos_dir(root)
    ident.mkdir(parents=True, exist_ok=True)
    values = {
        "serial": "012400000042",
        "model": "PA-460",
        "hostname": "FW-MIGRATED-01",
        "mac": "00:1b:17:01:02:03",
        "etag_seed": "67373e00",
        "version.json": json.dumps(
            {
                "sw_version": "10.2.12",
                "app_version": "8890-8810",
                "av_version": "4790-5240",
                "threat_version": "8890-8810",
                "logdb_version": "10.2.12",
            }
        ),
    }
    values.update(override)
    for name, text in values.items():
        (ident / name).write_text(text + "\n")
    return ident


def test_existing_identity_is_read_as_the_service_account_never_by_root(tmp_path: Path) -> None:
    ident = _seed_identity(tmp_path)
    inner = _fake()

    def script(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[4:5] == ["head"] and argv[8] == str(ident / "serial"):
            return Result(0, "999988887777\n", "")  # what the service account sees
        return inner._script(argv, as_user, stdin)  # type: ignore[misc]

    run = Recording(script)
    reads: list[str] = []
    real_read = Path.read_text

    def spy(self: Path, *a: object, **k: object) -> str:
        caller = sys._getframe(1).f_code.co_filename  # the fake runner also reads files
        if caller == identity.__file__ and str(self).startswith(str(tmp_path / "state")):
            reads.append(str(self))
        return real_read(self, *a, **k)  # type: ignore[arg-type]

    Path.read_text = spy  # type: ignore[method-assign]
    try:
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    finally:
        Path.read_text = real_read  # type: ignore[method-assign]
    assert reads == []
    assert [c for c in run.calls if c.argv[4:5] == ["head"]]
    assert all(c.as_user == "sensor" for c in run.calls if c.argv[4:5] == ["head"])
    info = (_templates_dir(tmp_path) / "show_system_info.txt").read_text()
    assert "serial: 999988887777" in info and "012400000042" not in info
    assert (
        (tmp_path / "state/identity/paloalto/tls/management.crt")
        .read_text()
        .endswith("/CN=999988887777")
    )


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("serial", "012400000042/CN=evil"),
        ("serial", "0124000000\n/CN=evil"),
        ("serial", "12345"),
        ("hostname", "a" * 64),
        ("hostname", "-leading"),
        ("hostname", "host name"),
        ("model", "PA 460"),
        ("mac", "00:1b:17:01:02"),
        ("version.json", "{not json"),
        ("version.json", "[]"),
        ("version.json", '{"sw_version": "1.0.0"}'),
        (
            "version.json",
            json.dumps(
                {
                    "sw_version": "10.2.12/x",
                    "app_version": "8890-8810",
                    "av_version": "4790-5240",
                    "threat_version": "8890-8810",
                    "logdb_version": "10.2.12",
                }
            ),
        ),
        ("serial", "1" * 300),
    ],
)
def test_malformed_existing_identity_raises_and_nothing_is_generated(
    tmp_path: Path, field: str, bad: str
) -> None:
    _seed_identity(tmp_path, **{field: bad})
    run = _fake()
    with pytest.raises(identity.InvalidIdentity):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert not [
        c for c in run.calls if c.argv[0] in ("openssl", "install", "sh", "mv", "ssh-keygen")
    ]
    assert not (_templates_dir(tmp_path)).exists()


def test_valid_existing_identity_with_uppercase_mac_is_accepted(tmp_path: Path) -> None:
    _seed_identity(tmp_path, mac="00:1B:17:AA:BB:CC")
    _run(_cfg(decoys=("paloalto",)), tmp_path, 1)
    assert "00:1B:17:AA:BB:CC" in (_templates_dir(tmp_path) / "show_system_info.txt").read_text()


# ------------------------------------------------------------------ fix round 1


def test_fifo_at_an_identity_path_is_refused_and_no_command_runs(tmp_path: Path) -> None:
    ident = _seed_identity(tmp_path)
    (ident / "serial").unlink()
    os.mkfifo(ident / "serial")
    run = _fake()
    with pytest.raises(identity.InvalidIdentity):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert run.calls == []


def test_the_read_is_bounded_with_head_as_the_service_account(tmp_path: Path) -> None:
    ident = _seed_identity(tmp_path)
    _, run, _ = _run(_cfg(decoys=("paloalto",)), tmp_path, 1)
    reads = [c for c in run.calls if c.argv[4:5] == ["head"]]
    assert reads
    for c in reads:
        assert c.as_user == "sensor"
        assert c.argv[:4] == ["timeout", "-s", "KILL", "10"]
        assert c.argv[5] == "-c" and c.argv[6].isdigit() and c.argv[7] == "--"
        assert c.argv[8].startswith(str(ident))
    assert not [c for c in run.calls if c.argv[0] == "cat"]


def test_a_value_longer_than_the_limit_is_rejected_even_if_it_starts_valid(
    tmp_path: Path,
) -> None:
    _seed_identity(tmp_path, hostname="a" * 257)
    with pytest.raises(identity.InvalidIdentity):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1)


@pytest.mark.parametrize("missing", ["serial", "model", "hostname", "mac", "version.json"])
def test_partial_core_identity_is_refused_and_nothing_is_created(
    tmp_path: Path, missing: str
) -> None:
    ident = _seed_identity(tmp_path)
    (ident / missing).unlink()
    run = _fake()
    with pytest.raises(identity.IncompleteIdentity) as exc:
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert exc.value.missing == [missing]
    assert run.calls == []
    assert not _templates_dir(tmp_path).exists()
    assert not (ident / missing).exists()


def test_arabic_indic_digits_are_not_a_serial(tmp_path: Path) -> None:
    _seed_identity(tmp_path, serial="\u0661" * 12)
    with pytest.raises(identity.InvalidIdentity):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1)


def test_a_file_where_a_directory_should_be_is_unsafe(tmp_path: Path) -> None:
    ident = tmp_path / "state" / "identity"
    ident.mkdir(parents=True)
    (ident / "paloalto").write_text("not a directory")
    run = _fake()
    with pytest.raises(identity.UnsafePath):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert run.calls == []


# ------------------------------------------------------------------ bounded reads


def _raising_head(exc: Exception) -> Recording:
    inner = _fake()
    base = inner._script

    def script(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[4:5] == ["head"]:
            raise exc
        assert callable(base)
        return base(argv, as_user, stdin)

    return Recording(script)


def test_every_identity_read_carries_a_timeout(tmp_path: Path) -> None:
    _seed_identity(tmp_path)
    _, run, _ = _run(_cfg(decoys=("paloalto",)), tmp_path, 1)
    stamps = [t for c, t in zip(run.calls, run.timeouts, strict=True) if c.argv[4:5] == ["head"]]
    assert stamps
    assert all(t == 15 for t in stamps)  # the outer guard outlasts the inner kill


def test_a_timed_out_read_is_an_invalid_identity_and_nothing_is_created(tmp_path: Path) -> None:
    _seed_identity(tmp_path)
    run = _raising_head(CommandTimedOut(["head"], 10))
    with pytest.raises(identity.InvalidIdentity):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert not [
        c for c in run.calls if c.argv[0] in ("openssl", "install", "sh", "mv", "ssh-keygen")
    ]
    assert not _templates_dir(tmp_path).exists()


def test_content_that_is_not_utf8_is_an_invalid_identity(tmp_path: Path) -> None:
    _seed_identity(tmp_path)
    run = _raising_head(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"))
    with pytest.raises(identity.InvalidIdentity):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert not [
        c for c in run.calls if c.argv[0] in ("openssl", "install", "sh", "mv", "ssh-keygen")
    ]


@pytest.mark.parametrize("rc", [137, 124])
def test_a_read_killed_by_the_inner_timeout_is_invalid_and_nothing_is_created(
    tmp_path: Path, rc: int
) -> None:
    _seed_identity(tmp_path)
    inner = _fake()

    def script(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[4:5] == ["head"]:
            return Result(rc, "", "")
        return inner._script(argv, as_user, stdin)  # type: ignore[misc]

    run = Recording(script)
    with pytest.raises(identity.InvalidIdentity):
        _run(_cfg(decoys=("paloalto",)), tmp_path, 1, run)
    assert not [
        c for c in run.calls if c.argv[0] in ("openssl", "install", "sh", "mv", "ssh-keygen")
    ]
    assert not _templates_dir(tmp_path).exists()


# On the Rocky 9 dev VM the first start of hp-modbus failed with
# "Error: statfs /var/lib/honeylens/hp-logs: no such file or directory": every quadlet mounts
# <state>/hp-logs, and nothing created it. podman does not create a missing bind source.


def test_the_decoys_log_directory_is_created_as_the_service_account(tmp_path: Path) -> None:
    _, run, chown = _run(_cfg(decoys=("modbus",)), tmp_path, 1)
    logs = tmp_path / "state" / "hp-logs"
    assert logs.is_dir()
    assert logs.stat().st_mode & 0o777 == 0o700
    (call,) = [c for c in run.calls if c.argv[-1] == str(logs)]
    assert call.argv == ["install", "-d", "-m", "0700", str(logs)]
    assert call.as_user == "sensor"
    assert not [p for p, _, _ in chown.calls if p.startswith(str(logs))]
    _, again, _ = _run(_cfg(decoys=("modbus",)), tmp_path, 2)
    assert not [c for c in again.calls if c.argv[-1] == str(logs)]


def test_a_symlinked_log_directory_is_refused_before_any_command(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "hp-logs").symlink_to(tmp_path)
    run = _fake()
    with pytest.raises(identity.UnsafePath):
        _run(_cfg(decoys=("modbus",)), tmp_path, 1, run=run)
    assert run.calls == []
