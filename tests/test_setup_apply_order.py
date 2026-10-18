"""``apply.run`` changes the host in one fixed order, stops at the first failure without
starting anything, never puts a secret on argv, and a second run changes nothing."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from honeylens.setup import apply, render
from honeylens.setup.model import Hardening, SensorConfig
from honeylens.setup.runner import Recording, Result
from tests.setup_apply_fakes import (
    PG_HBA_DEFAULT,
    SENSOR_UID,
    SSHD_INO,
    Host,
    kinds,
    make_paths,
    net_row,
    tree,
)

MP = 2222
ORDER = [
    "validate",
    "identity",
    "subuid",
    "linger",
    "postgresql",
    "migrate",
    "images",
    "files",  # files writes without commands, but asks whether a unit it creates files for runs
    "firewalld",
    "sshd",
    "start",
]


def _cfg(**kw: object) -> SensorConfig:
    base = SensorConfig(
        presented_name="edge-gw-01",
        exposure="public",
        decoys=("ssh", "telnet", "fortigate"),
        management_port=MP,
        hardening=Hardening(move_sshd=True, open_firewall=True),
    )
    return replace(base, **kw)  # type: ignore[arg-type]


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(make_paths(tmp_path))


def _secrets(host: Host) -> dict[str, str]:
    out = {}
    for line in host.paths.secrets.read_text().splitlines():
        key, _, value = line.partition("=")
        out[key] = value
    return out


def _started(rec: Recording) -> list[list[str]]:
    return [
        c.argv
        for c in rec.calls
        if c.argv[0] == "systemctl"
        and c.argv[-1] != "postgresql"
        and c.argv[-1] != "sshd"
        and not c.argv[-1].startswith("honeylens-sshd-revert")
        and "stop" not in c.argv
        and "is-active" not in c.argv  # a query of the files step
    ]


# ------------------------------------------------------------------ order


def test_steps_run_in_the_fixed_order(host: Host) -> None:
    rec = host.apply(_cfg())
    assert kinds(rec.calls, MP) == ORDER


def test_files_are_written_after_images_and_quadlets_only_at_start(host: Host) -> None:
    quadlet = host.paths.quadlets / "hp-ssh.container"  # type: ignore[operator]
    env = host.paths.sensor_env
    seen: dict[str, tuple[bool, bool]] = {}

    def watch(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        now = (env.exists(), quadlet.exists())
        if argv[0] == "env":
            seen["migrate"] = now
        if argv[:2] == ["podman", "pull"]:
            seen.setdefault("images", now)
        if argv[:2] == ["firewall-cmd", "--state"] and "migrate" in seen:
            seen.setdefault("firewalld", now)  # not validate's reading of the zones
        if argv[0] == "semanage":
            seen["sshd"] = now
        if argv == ["systemctl", "--user", "daemon-reload"]:
            seen["start"] = now
        return None

    host.override = watch
    host.apply(_cfg())
    assert seen == {
        "migrate": (False, False),
        "images": (False, False),
        "firewalld": (True, False),
        "sshd": (True, False),
        "start": (True, True),
    }


def _containers(host: Host) -> list[str]:
    qdir = host.paths.quadlets
    assert qdir is not None
    return sorted(p.name for p in qdir.glob("*.container")) if qdir.is_dir() else []


def test_a_firewalld_failure_leaves_no_quadlet(host: Host) -> None:
    host.firewalld_running = False
    with pytest.raises(apply.StepFailed):
        host.apply(_cfg())
    assert _containers(host) == []


def test_an_sshd_failure_leaves_no_quadlet(host: Host) -> None:
    host.probe_answers = [False]
    with pytest.raises(apply.SshdMoveFailed):
        host.apply(_cfg())
    assert _containers(host) == []


# ------------------------------------------------------------------ individual steps


def test_migrate_runs_as_sensor_with_the_env_file_set(host: Host) -> None:
    rec = host.apply(_cfg())
    (call,) = [c for c in rec.calls if c.argv[-1].endswith("/honeylens-migrate")]
    assert call.argv[0] == "env"
    assert f"HONEYLENS_ENV_FILE={host.paths.secrets}" in call.argv
    assert call.argv[-1] == "/opt/honeylens/venv/bin/honeylens-migrate"
    assert call.as_user == "sensor"


def test_no_secret_ever_reaches_argv(host: Host) -> None:
    rec = host.apply(_cfg())
    values = [v for v in _secrets(host).values() if v]
    assert values
    for c in rec.calls:
        for v in values:
            assert not any(v in a for a in c.argv), c.argv


def test_role_and_database_are_created_through_psql_stdin_as_postgres(host: Host) -> None:
    rec = host.apply(_cfg())
    (psql,) = [c for c in rec.calls if c.argv[0] == "psql"]
    assert psql.as_user == "postgres"
    assert psql.input is not None
    assert "SELECT 'CREATE ROLE sensor_user LOGIN' WHERE NOT EXISTS" in psql.input
    assert "CREATE DATABASE sensor OWNER sensor_user" in psql.input
    assert "\\gexec" in psql.input
    # An existing role is brought to the secrets.env password on every run, as a verifier.
    assert "ALTER ROLE sensor_user WITH LOGIN PASSWORD 'SCRAM-SHA-256$4096:" in psql.input
    again = host.apply(_cfg())
    (psql2,) = [c for c in again.calls if c.argv[0] == "psql"]
    assert psql2.input is not None
    assert "ALTER ROLE sensor_user WITH LOGIN PASSWORD 'SCRAM-SHA-256$4096:" in psql2.input


def test_the_plaintext_db_password_reaches_no_command(host: Host) -> None:
    rec = host.apply(_cfg())
    pw = _secrets(host)["DB_PASSWORD"]
    for c in rec.calls:
        assert not any(pw in a for a in c.argv), c.argv
        assert c.input is None or pw not in c.input, c.argv


def test_scram_verifier_matches_the_rfc_7677_exchange() -> None:
    """RFC 7677 section 3: user "user", password "pencil". The verifier's StoredKey must
    validate the client's proof and its ServerKey must produce the server's signature."""
    import base64
    import hashlib
    import hmac

    salt = base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ==")
    verifier = apply.scram_sha256_verifier("pencil", salt=salt)
    head, keys = verifier.split("$", 1)[1].split("$")
    assert head == "4096:W22ZaJ0SNY7soEsUEjb6gQ=="
    stored, server = (base64.b64decode(k) for k in keys.split(":"))

    nonce = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
    auth = (
        "n=user,r=rOprNGfwEbeRWgbNEkqO,"
        f"r={nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,"
        f"c=biws,r={nonce}"
    ).encode()
    proof = base64.b64decode("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
    signature = hmac.new(stored, auth, hashlib.sha256).digest()
    client_key = bytes(a ^ b for a, b in zip(proof, signature, strict=True))
    assert hashlib.sha256(client_key).digest() == stored
    assert base64.b64encode(hmac.new(server, auth, hashlib.sha256).digest()).decode() == (
        "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
    )


def test_scram_verifier_salt_is_random_by_default() -> None:
    a, b = apply.scram_sha256_verifier("x" * 32), apply.scram_sha256_verifier("x" * 32)
    assert a != b and a.startswith("SCRAM-SHA-256$4096:")


def test_initdb_only_when_uninitialised_and_pg_hba_block_precedes_defaults(host: Host) -> None:
    rec = host.apply(_cfg())
    assert [c.argv for c in rec.calls if c.argv[0] == "postgresql-setup"]
    hba = (host.paths.pgdata / "pg_hba.conf").read_text()
    lines = [ln for ln in hba.splitlines() if ln and not ln.startswith("#")]
    assert lines[0].split() == ["host", "sensor", "sensor_user", "127.0.0.1/32", "scram-sha-256"]
    assert lines[1].split() == ["host", "sensor", "sensor_user", "::1/128", "scram-sha-256"]
    assert lines[2].split()[0] == "local"
    without_block = [
        ln for ln in hba.splitlines() if "sensor_user" not in ln and "honeylens" not in ln
    ]
    assert without_block == PG_HBA_DEFAULT.splitlines()

    again = host.apply(_cfg())
    assert not [c for c in again.calls if c.argv[0] == "postgresql-setup"]
    assert (host.paths.pgdata / "pg_hba.conf").read_text() == hba
    assert hba.count("BEGIN honeylens-setup") == 1


def test_a_changed_pg_hba_is_reloaded(host: Host) -> None:
    rec = host.apply(_cfg())
    assert ["systemctl", "reload", "postgresql"] in [c.argv for c in rec.calls]
    again = host.apply(_cfg())
    assert ["systemctl", "reload", "postgresql"] not in [c.argv for c in again.calls]


def test_subuid_range_added_only_when_missing_and_without_overlap(host: Host) -> None:
    host.paths.subuid.write_text("operator:100000:65536\nother:165536:65536\n")
    rec = host.apply(_cfg())
    (call,) = [c.argv for c in rec.calls if c.argv[0] == "usermod"]
    assert call == [
        "usermod",
        "--add-subuids",
        "231072-296607",
        "--add-subgids",
        "231072-296607",
        "sensor",
    ]


def test_subuid_present_means_no_usermod(host: Host) -> None:
    host.paths.subuid.write_text("sensor:300000:65536\n")
    host.paths.subgid.write_text("sensor:300000:65536\n")
    rec = host.apply(_cfg())
    assert not [c for c in rec.calls if c.argv[0] == "usermod"]


def test_linger_is_enabled_once(host: Host) -> None:
    rec = host.apply(_cfg())
    assert ["loginctl", "enable-linger", "sensor"] in [c.argv for c in rec.calls]
    again = host.apply(_cfg())
    assert not [c for c in again.calls if c.argv[0] == "loginctl"]


def test_quadlets_are_root_owned_group_sensor_0640(host: Host) -> None:
    host.apply(_cfg())
    path = host.paths.quadlets / "hp-telnet.container"  # type: ignore[operator]
    assert path.stat().st_mode & 0o777 == 0o640
    assert _chowned(host, path) == ("root", "sensor")
    env = host.paths.sensor_env
    assert env.stat().st_mode & 0o777 == 0o644
    assert _chowned(host, env) == ("root", "root")


def _chowned(host: Host, path: Path) -> tuple[str, str]:
    """Owner given to ``path``, or to the temporary it was renamed from."""
    tmp = path.with_name(f".{path.name}.honeylens-new")
    (owner,) = {(u, g) for p, u, g in host.chowns if p in (path, tmp)}
    return owner


def test_deselected_decoys_are_stopped_and_their_quadlets_removed(host: Host) -> None:
    host.apply(_cfg())
    rec = host.apply(_cfg(decoys=("ssh", "fortigate")))
    qdir = host.paths.quadlets
    assert qdir is not None
    assert not (qdir / "hp-telnet.container").exists()
    assert (qdir / "hp-ssh.container").exists()
    stop = [c for c in rec.calls if c.argv[:3] == ["systemctl", "--user", "stop"]]
    assert [c.argv for c in stop] == [["systemctl", "--user", "stop", "hp-telnet.service"]]
    assert stop[0].as_user == "sensor"


def test_start_reloads_then_enables_host_units_then_starts_decoys(host: Host) -> None:
    rec = host.apply(_cfg())
    started = _started(rec)
    assert started[0] == ["systemctl", "--user", "daemon-reload"]
    assert ["systemctl", "--user", "enable", "--now", "honeylens-ingest-fortigate.timer"] in started
    assert started[-3:] == [
        ["systemctl", "--user", "start", f"hp-{n}.service"] for n in ("ssh", "telnet", "fortigate")
    ]
    for c in rec.calls:
        if c.argv[:2] == ["systemctl", "--user"]:
            assert c.as_user == "sensor"


def test_firewalld_not_running_is_an_error_naming_the_step(host: Host) -> None:
    host.firewalld_running = False
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(), rec)
    assert err.value.step == "firewalld"
    assert "firewalld" in str(err.value)
    assert _started(rec) == []


# ------------------------------------------------------------------ failure stops everything


def _fail_on(predicate):  # type: ignore[no-untyped-def]
    def override(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        return Result(1, "", "boom") if predicate(argv) else None

    return override


@pytest.mark.parametrize(
    ("step", "predicate"),
    [
        ("identity", lambda a: a[0] == "install"),
        ("subuid", lambda a: a[0] == "usermod"),
        ("linger", lambda a: a[0] == "loginctl"),
        ("postgresql", lambda a: a[0] == "psql"),
        ("migrate", lambda a: a[0] == "env"),
        ("images", lambda a: a[:2] == ["podman", "pull"]),
        (
            "firewalld",
            lambda a: a[:2] == ["firewall-cmd", "--permanent"] and a[-1].startswith("--add-"),
        ),
    ],
)
def test_a_failed_step_stops_apply_and_nothing_is_started(host: Host, step: str, predicate) -> None:  # type: ignore[no-untyped-def]
    host.override = _fail_on(predicate)
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(), rec)
    assert err.value.step == step
    assert step in str(err.value)
    assert _started(rec) == []
    assert not [c for c in rec.calls if c.argv[0] in ("sshd", "semanage")]


def test_a_digest_mismatch_stops_apply(host: Host) -> None:
    def bad_digest(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[:2] == ["podman", "pull"]:
            return Result(0, "f" * 64 + "\n", "")
        return None

    host.override = bad_digest
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(), rec)
    assert err.value.step == "images"
    assert _started(rec) == []
    assert not (host.paths.quadlets / "hp-ssh.container").exists()  # type: ignore[operator]


def test_psql_failure_does_not_echo_the_password(host: Host) -> None:
    def leak(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[0] == "psql":
            return Result(3, "", f"ERROR: syntax error near {stdin}")
        return None

    host.override = leak
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert _secrets(host)["DB_PASSWORD"] not in str(err.value)
    assert err.value.__cause__ is None or _secrets(host)["DB_PASSWORD"] not in str(
        err.value.__cause__
    )


# ------------------------------------------------------------------ idempotence


def test_second_apply_on_an_unchanged_config_writes_no_file_and_adds_no_subuid(
    host: Host, tmp_path: Path
) -> None:
    host.apply(_cfg())
    before = tree(tmp_path)
    again = host.apply(_cfg())
    assert tree(tmp_path) == before
    assert not [c for c in again.calls if c.argv[0] == "usermod"]
    assert not [c for c in again.calls if c.argv[0] in ("openssl", "ssh-keygen")]


def test_plan_files_match_what_apply_wrote(host: Host) -> None:
    host.apply(_cfg())
    secrets = _secrets(host)
    p = render.plan(_cfg(), version="1.0.3", secrets=secrets, paths=host.paths)
    for path, text in p.files.items():
        assert path.read_text(encoding="utf-8") == text
    assert "<generated>" not in "".join(p.files.values())


# ------------------------------------------------------------------ the host's listening sockets

# Rows as the kernel prints them (net/ipv4/tcp_ipv4.c, net/ipv6/tcp_ipv6.c, net/ipv4/udp.c).
# The kernel pads /proc/net/tcp lines to 149 characters and /proc/net/udp lines to 127.
PROC_TCP = "".join(
    line.ljust(149) + "\n"
    for line in (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
        "   uid  timeout inode",
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
        "     0        0 70022 1 ffff8f2a44d6c8c0 100 0 0 10 0",
        "   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
        "    26        0 31337 1 ffff8f2a44d6d280 100 0 0 10 0",
        # an ESTABLISHED session on port 22 and a TIME_WAIT row (12 columns): not listeners
        "   2: 0A00000F:0016 0A000002:C9B4 01 00000000:00000000 02:000A8B1F 00000000"
        "     0        0 41234 4 ffff8f2a47a1b480 20 4 31 10 -1",
        "   3: 0A00000F:1F90 0A000002:C9B5 06 00000000:00000000 03:00001709 00000000"
        "     0        0 0 3 ffff8f2a47a1c000",
    )
)
PROC_TCP6 = (
    "  sl  local_address                         remote_address                        "
    "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A "
    "00000000:00000000 00:00000000 00000000     0        0 70122 1 ffff8f2a4a2e0000 100 0 0 10 0\n"
    "   1: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A "
    "00000000:00000000 00:00000000 00000000  1001        0 5123 1 ffff8f2a4a2e0a00 100 0 0 10 0\n"
    "   2: 0000000000000000FFFF00000F00000A:0016 0000000000000000FFFF00000200000A:D2F0 01 "
    "00000000:00000000 02:000A1B2C 00000000     0        0 41300 4 ffff8f2a4a2e1400 20 4 30 10 -1\n"
)
PROC_UDP = "".join(
    line.ljust(127) + "\n"
    for line in (
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
        "   uid  timeout inode ref pointer drops",
        "  323: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000"
        "   193        0 812 2 ffff8f2a45b3c000 0",
    )
)
PROC_UDP6 = (
    "  sl  local_address                         remote_address                        "
    "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
    " 1093: 00000000000000000000000000000000:0222 00000000000000000000000000000000:0000 07 "
    "00000000:00000000 00:00000000 00000000   990        0 9911 2 ffff8f2a45b3d000 0\n"
)
PROC_NET = {"tcp": PROC_TCP, "tcp6": PROC_TCP6, "udp": PROC_UDP, "udp6": PROC_UDP6}


def _listeners(tables: dict[str, str]) -> set[tuple[int, str, int, int]]:
    return {(s.port, s.proto, s.uid, s.ino) for s in apply.parse_listening(tables)}


def test_kernel_tables_are_parsed_in_both_address_families() -> None:
    assert _listeners(PROC_NET) == {
        (22, "tcp", 0, 70022),  # 0.0.0.0:22 LISTEN
        (5432, "tcp", 26, 31337),  # 127.0.0.1:5432 LISTEN, owned by uid 26
        (22, "tcp", 0, 70122),  # [::]:22 LISTEN
        (8080, "tcp", 1001, 5123),  # [::]:8080 LISTEN
        (53, "udp", 193, 812),  # 127.0.0.53:53, every UDP row is a bound socket
        (546, "udp", 990, 9911),  # [::]:546
    }


def test_an_established_or_time_wait_row_is_not_a_listener() -> None:
    got = apply.parse_listening({"tcp": PROC_TCP})
    assert 41234 not in {s.ino for s in got}  # state 01 on port 22
    assert 8080 not in {s.port for s in got}  # state 06, twelve columns


def test_a_host_without_ipv6_has_empty_v6_tables() -> None:
    assert _listeners({"tcp": PROC_TCP, "udp": PROC_UDP}) == {
        (22, "tcp", 0, 70022),
        (5432, "tcp", 26, 31337),
        (53, "udp", 193, 812),
    }
    assert _listeners({"tcp": PROC_TCP, "tcp6": "", "udp": PROC_UDP, "udp6": ""}) == _listeners(
        {"tcp": PROC_TCP, "udp": PROC_UDP}
    )


_ROW = (
    "   0: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
    "     0        0 5 1 ffff8f2a44d6c8c0 100 0 0 10 0"
)


@pytest.mark.parametrize(
    "row",
    [
        _ROW.rsplit(" ", 1)[0],  # sixteen columns
        _ROW + " 7",  # eighteen
        _ROW.replace("08AE", "08ZZ"),  # a port that is not hex
        _ROW.replace("08AE", "8AE"),  # a short port
        _ROW.replace(":08AE", " 08AE"),  # no colon, and one column too many
        _ROW.replace("00000000:08AE", "0000000:08AE"),  # a short address
        _ROW.replace(" 0A ", " LISTEN ", 1),  # the state as a word
        _ROW.replace("     0        0 5 ", "  root        0 5 "),  # a uid that is not a number
        _ROW.replace(" 0 5 1 ", " 0 0x5 1 "),  # an inode that is not decimal
        _ROW.replace("   0:", "   0"),  # no slot number
        "tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* ino:5 sk:1 <->",  # ss output is not a table
        "garbage",
        "",  # an empty line in the middle of the table
        _ROW + "\r" + _ROW.replace("08AE", "0016"),  # a carriage return never splits a row
        _ROW.replace("ffff8f2a44d6c8c0", "ffff8f2a\x85d6c8c0"),
        _ROW.replace("ffff8f2a44d6c8c0", "ffff8f2a\td6c8c0"),
    ],
)
def test_a_row_out_of_the_kernels_format_is_refused_not_skipped(row: str) -> None:
    text = PROC_TCP + row + "\n" + _ROW.replace("08AE", "1F91") + "\n"
    with pytest.raises(apply.UnexpectedProcNet) as err:
        apply.parse_listening({"tcp": text})
    assert "/proc/net/tcp line 6" in str(err.value)  # the header is line 1
    assert (err.value.table, err.value.line) == ("tcp", 6)


def test_a_malformed_udp_row_names_its_file_and_line() -> None:
    bad = PROC_UDP + PROC_UDP.split("\n")[1].replace(" 2 ffff8f2a45b3c000 0", " 2 0") + "\n"
    with pytest.raises(apply.UnexpectedProcNet) as err:
        apply.parse_listening({"udp": bad})
    assert "/proc/net/udp line 3" in str(err.value)
    assert "head -n 3 /proc/net/udp" in str(err.value)  # the operator's next step


def test_a_table_without_its_header_is_refused() -> None:
    with pytest.raises(apply.UnexpectedProcNet) as err:
        apply.parse_listening({"tcp": _ROW + "\n"})
    assert "/proc/net/tcp line 1" in str(err.value)


def test_a_table_this_version_does_not_know_is_refused() -> None:
    with pytest.raises(ValueError, match="raw"):
        apply.parse_listening({"raw": ""})


def test_no_text_a_process_chooses_can_invent_a_listener(host: Host) -> None:
    """`ss -e` printed `cgroup:<path>` verbatim, and a cgroup named with a carriage return and
    a fake listener line made the old parser return a root-owned listener on any port. The
    kernel tables carry no such text, and a row is one `\\n`-terminated line."""
    row = net_row(30023, 555, uid=SENSOR_UID)[1]
    forged = row + "\r" + net_row(MP, SSHD_INO + MP)[1]
    host.net_rows = [("tcp", forged)]
    host.paths.sshd_dropin.write_text("Port 22\n")
    with pytest.raises(apply.UnexpectedProcNet):
        apply.sshd_owns(
            host.runner(), MP, socket_inodes=lambda pid: frozenset({SSHD_INO + MP}),
            net_tables=host.net_tables,
        )  # fmt: skip
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert err.value.step == "validate"
    assert "/proc/net/tcp line 3" in str(err.value)
    assert not host.paths.secrets.exists()


def test_a_malformed_table_fails_the_step(host: Host) -> None:
    host.net_rows = [("udp", "something the kernel never prints")]
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(), rec)
    assert err.value.step == "validate"
    assert "/proc/net/udp line 2" in str(err.value)
    assert not host.paths.secrets.exists()


def test_listeners_come_from_the_kernel_tables_and_ss_is_never_run(host: Host) -> None:
    rec = host.apply(_cfg())
    assert host.net_reads > 0
    assert not any(c.argv[0] == "ss" for c in rec.calls)
    # the first command is sshd's MainPID: the tables were read without any command at all
    assert rec.calls[0].argv == ["systemctl", "show", "-p", "MainPID", "--value", "sshd"]
    assert not hasattr(apply, "SS_ARGV")


def test_the_default_reader_reads_the_four_proc_net_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(apply, "PROC_NET_DIR", str(tmp_path))
    (tmp_path / "tcp").write_text(PROC_TCP)
    (tmp_path / "udp").write_text(PROC_UDP)
    assert apply.proc_net_tables() == {"tcp": PROC_TCP, "tcp6": "", "udp": PROC_UDP, "udp6": ""}
    (tmp_path / "tcp6").write_text(PROC_TCP6)
    (tmp_path / "udp6").write_bytes(PROC_UDP6.encode() + b"\xff")  # refused later, by the parser
    got = apply.proc_net_tables()
    assert got["tcp6"] == PROC_TCP6
    with pytest.raises(apply.UnexpectedProcNet, match="udp6 line 3"):
        apply.parse_listening(got)
    (tmp_path / "udp").unlink()  # an IPv4 table must exist
    with pytest.raises(FileNotFoundError):
        apply.proc_net_tables()


def test_a_management_port_held_by_another_service_aborts_before_the_first_step(
    host: Host,
) -> None:
    host.net_rows = [net_row(MP, 4321, uid=48)]
    rec = host.runner()
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg(), rec)
    assert err.value.step == "validate"
    assert f"management_port: {MP}" in str(err.value)
    assert [c.argv[0] for c in rec.calls] == ["systemctl"]
    assert not host.paths.secrets.exists()


def test_a_management_port_held_by_sshd_itself_is_accepted_on_a_rerun(host: Host) -> None:
    host.paths.sshd_dropin.write_text(f"Port 22\nPort {MP}\n")  # sshd's own sockets on both
    host.apply(_cfg())


def test_sshd_on_port_22_does_not_block_the_ssh_decoy(host: Host) -> None:
    host.apply(_cfg())  # the fake sshd listens on 22 with its own inode


def test_a_listener_whose_inode_is_not_sshds_is_not_sshd(host: Host) -> None:
    # root-owned, on the management port, everything like sshd except the inode
    host.net_rows = [net_row(MP, 4242)]
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert err.value.step == "validate"
    assert f"management_port: {MP}" in str(err.value)


def test_no_sshd_main_pid_means_no_exemption(host: Host) -> None:
    host.paths.sshd_dropin.write_text(f"Port 22\nPort {MP}\n")

    def no_pid(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if argv[:2] == ["systemctl", "show"]:
            return Result(0, "0\n", "")
        return None

    host.override = no_pid
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert err.value.step == "validate"


def test_sshd_on_a_decoys_bound_port_is_a_collision(host: Host) -> None:
    host.paths.sshd_dropin.write_text("Port 22\nPort 30023\n")
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert err.value.step == "validate"
    assert "30023" in str(err.value)


def test_the_service_accounts_listener_on_a_selected_decoys_port_is_ours(host: Host) -> None:
    host.net_rows = [net_row(30023, 555, uid=SENSOR_UID)]
    host.apply(_cfg())


def test_a_root_listener_on_a_decoys_bound_port_is_a_collision(host: Host) -> None:
    host.net_rows = [net_row(30023, 555)]
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert err.value.step == "validate"
    assert "30023" in str(err.value)


def test_another_accounts_listener_on_a_decoys_bound_port_is_a_collision(host: Host) -> None:
    host.net_rows = [net_row(30023, 555, uid=1001)]
    with pytest.raises(apply.StepFailed):
        host.apply(_cfg())


# ------------------------------------------------------------------ an inode is not an identity


def test_a_service_account_socket_with_sshds_inode_is_not_sshd(host: Host) -> None:
    """Socket inode numbers come from a 32-bit counter any account can walk: a `sensor` socket
    whose inode equals one in sshd's fd table is still not root's, so it is not sshd."""
    host.net_rows = [net_row(MP, SSHD_INO + 22, uid=SENSOR_UID)]  # sshd holds 22 with this inode
    assert SSHD_INO + 22 in host.socket_inodes(host.sshd_pid)
    assert not apply.sshd_owns(
        host.runner(), MP, socket_inodes=host.socket_inodes, net_tables=host.net_tables
    )
    # the real sshd on 22 is still recognised by the same call
    assert apply.sshd_owns(
        host.runner(), 22, socket_inodes=host.socket_inodes, net_tables=host.net_tables
    )


def test_sshd_owns_needs_every_listener_on_the_port_to_be_sshds(host: Host) -> None:
    host.paths.sshd_dropin.write_text(f"Port 22\nPort {MP}\n")
    own = {"socket_inodes": host.socket_inodes, "net_tables": host.net_tables}
    assert apply.sshd_owns(host.runner(), MP, **own)  # type: ignore[arg-type]
    host.net_rows = [net_row(MP, SSHD_INO + 22, uid=SENSOR_UID, v6=True)]  # a second, on [::]
    assert not apply.sshd_owns(host.runner(), MP, **own)  # type: ignore[arg-type]
    assert not apply.sshd_owns(host.runner(), 2022, **own)  # type: ignore[arg-type]  # nobody


def test_a_service_account_socket_with_sshds_inode_is_a_collision_at_validate(
    host: Host,
) -> None:
    host.net_rows = [net_row(MP, SSHD_INO + 22, uid=SENSOR_UID)]
    with pytest.raises(apply.StepFailed) as err:
        host.apply(_cfg())
    assert err.value.step == "validate"
    assert f"management_port: {MP}" in str(err.value)
    assert not host.paths.secrets.exists()


def test_host_listening_exempts_sshd_only_by_root_uid_and_inode() -> None:
    def taken(uid: int, ino: int) -> frozenset[tuple[int, str]]:
        return apply.host_listening(
            _cfg(),
            [apply.Listener(port=MP, proto="tcp", uid=uid, ino=ino)],
            sshd_sockets=frozenset({70022}),
            service_uid=SENSOR_UID,
        )

    assert taken(0, 70022) == frozenset()
    assert taken(SENSOR_UID, 70022) == {(MP, "tcp")}  # the inode alone
    assert taken(0, 4242) == {(MP, "tcp")}  # root alone


def test_no_command_run_as_another_user_reopens_dev_stdin(host: Host) -> None:
    rec = host.apply(_cfg())
    as_other = [c.argv for c in rec.calls if c.as_user is not None]
    assert as_other
    assert [a for a in as_other if "/dev/stdin" in a] == []


def test_every_quadlet_bind_source_exists_before_the_decoys_start(host: Host) -> None:
    host.apply(_cfg())
    qdir = host.paths.quadlets
    assert qdir is not None
    sources = {
        line.split("=", 1)[1].split(":", 1)[0]
        for q in qdir.glob("*.container")
        for line in q.read_text().splitlines()
        if line.startswith("Volume=") and not line.startswith(f"Volume={host.paths.state}/identity")
    }
    assert sources == {f"{host.paths.state}/hp-logs"}
    assert all(Path(s).is_dir() for s in sources)


# On the Rocky 9 dev VM an apply rewrote sensor.env (it gained HONEYPOTNG_LOG_DIR) while
# honeylens-ingest-honeypot was running from an earlier apply. `enable --now` does nothing to a
# running unit, so the daemon kept the old environment (read from /proc/<pid>/environ) and kept
# reading the wrong directory. A unit whose settings changed must be restarted.


def _restarts(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls if "try-restart" in c.argv]


def test_a_first_apply_restarts_nothing(host: Host) -> None:
    assert _restarts(host.apply(_cfg())) == []


def test_an_unchanged_apply_restarts_nothing(host: Host) -> None:
    host.apply(_cfg())
    assert _restarts(host.apply(_cfg())) == []


def test_changed_settings_restart_the_running_host_services_after_the_reload(host: Host) -> None:
    host.apply(_cfg())
    rec = host.apply(_cfg(presented_name="edge-gw-02"))  # SENSOR_HOSTNAME in sensor.env
    started = _started(rec)
    restarts = _restarts(rec)
    assert ["systemctl", "--user", "try-restart", "honeylens-api.service"] in restarts
    assert ["systemctl", "--user", "try-restart", "honeylens-ingest-honeypot.service"] in restarts
    assert not [r for r in restarts if r[-1].endswith(".timer")]
    first = started.index(restarts[0])
    assert started.index(["systemctl", "--user", "daemon-reload"]) < first
    assert started.index(["systemctl", "daemon-reload"]) < first
    enables = [i for i, a in enumerate(started) if "enable" in a]
    assert max(started.index(r) for r in restarts) < min(enables)
    for call in rec.calls:
        if call.argv[:2] == ["systemctl", "--user"] and "try-restart" in call.argv:
            assert call.as_user == "sensor"


# Review 2026-11-22: only a REWRITTEN file marked a restart. An upgrade that adds a drop-in for
# a unit that already runs created the file and marked nothing, so the unit kept its old
# environment. A new settings file marks a restart when a unit it applies to is active.


def _active(*units: str):  # type: ignore[no-untyped-def]
    def override(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
        if "is-active" in argv:
            asked = argv[argv.index("is-active") + 1 :]
            out = "".join(("active" if u in units else "inactive") + "\n" for u in asked)
            return Result(0 if any(u in units for u in asked) else 3, out, "")
        return None

    return override


def test_a_new_dropin_for_a_running_unit_restarts_it(host: Host) -> None:
    host.apply(_cfg())
    (host.paths.user_units / "honeylens-db-retention.service.d" / "20-retention.conf").unlink()
    host.override = _active("honeylens-api.service")
    rec = host.apply(_cfg(), host.runner())
    assert ["systemctl", "--user", "try-restart", "honeylens-api.service"] in _restarts(rec)


def test_a_new_root_dropin_for_a_running_root_unit_restarts_it(host: Host) -> None:
    cfg = _cfg(features=replace(_cfg().features, ttl_deception=True))
    host.apply(cfg)
    (host.paths.system_units / "honeylens-.service.d" / "10-sensor-env.conf").unlink()
    host.override = _active("honeylens-ttl-deception.service")
    rec = host.apply(cfg, host.runner())
    assert ["systemctl", "try-restart", "honeylens-ttl-deception.service"] in _restarts(rec)


def test_new_files_on_a_host_where_nothing_runs_restart_nothing(host: Host) -> None:
    host.override = _active()
    rec = host.apply(_cfg(), host.runner())
    assert _restarts(rec) == []
    assert not _marker(host).exists()


def test_a_changed_quadlet_restarts_only_its_decoy(host: Host) -> None:
    host.apply(_cfg())
    qdir = host.paths.quadlets
    assert qdir is not None
    (qdir / "hp-telnet.container").write_text("stale\n")
    rec = host.apply(_cfg())
    assert _restarts(rec) == [["systemctl", "--user", "try-restart", "hp-telnet.service"]]


def test_a_changed_root_dropin_restarts_the_root_unit(host: Host) -> None:
    cfg = _cfg(features=replace(_cfg().features, ttl_deception=True))
    host.apply(cfg)
    (host.paths.system_units / "honeylens-.service.d" / "10-sensor-env.conf").write_text("x\n")
    rec = host.apply(cfg)
    assert ["systemctl", "try-restart", "honeylens-ttl-deception.service"] in _restarts(rec)


# Review of the restart fix: `files` rewrites sensor.env and the drop-ins BEFORE firewalld,
# sshd and start. A failure in between left the new files on disk, the running units on the
# old environment, and the next successful run saw "no change" and restarted nothing (the
# state the Rocky 9 dev VM was left in). A root-owned marker carries the restart across runs.


def _marker(host: Host) -> Path:
    return host.paths.etc / ".restart-pending"


def _fail_firewalld(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
    return Result(1, "", "boom") if argv[:2] == ["firewall-cmd", "--permanent"] else None


def test_a_rewrite_before_a_failed_step_is_restarted_by_the_next_run(host: Host) -> None:
    host.apply(_cfg())
    host.override = _fail_firewalld
    with pytest.raises(apply.StepFailed):
        host.apply(_cfg(presented_name="edge-gw-02"), host.runner())
    marker = _marker(host)
    assert marker.exists()
    assert marker.stat().st_mode & 0o777 == 0o600
    assert {(u, g) for p, u, g in host.chowns if ".restart-pending" in p.name} == {("root", "root")}
    host.override = None
    rec = host.apply(_cfg(presented_name="edge-gw-02"))  # nothing left to rewrite
    restarts = _restarts(rec)
    assert ["systemctl", "--user", "try-restart", "honeylens-api.service"] in restarts
    assert ["systemctl", "--user", "try-restart", "honeylens-ingest-honeypot.service"] in restarts
    assert not marker.exists()
    assert _restarts(host.apply(_cfg(presented_name="edge-gw-02"))) == []


def test_a_quadlet_written_before_a_failed_start_is_restarted_by_the_next_run(host: Host) -> None:
    host.apply(_cfg())
    qdir = host.paths.quadlets
    assert qdir is not None
    (qdir / "hp-telnet.container").write_text("stale\n")
    host.override = _fail_on(lambda a: a == ["systemctl", "--user", "daemon-reload"])
    with pytest.raises(apply.StepFailed):
        host.apply(_cfg(), host.runner())
    host.override = None
    rec = host.apply(_cfg())
    assert _restarts(rec) == [["systemctl", "--user", "try-restart", "hp-telnet.service"]]
    assert not _marker(host).exists()


def test_a_key_added_to_secrets_restarts_the_host_services(host: Host) -> None:
    host.apply(_cfg())
    kept = [
        ln for ln in host.paths.secrets.read_text().splitlines() if "VAULT_MASTER_KEY" not in ln
    ]
    host.paths.secrets.write_text("\n".join(kept) + "\n")
    host.override = _fail_firewalld
    with pytest.raises(apply.StepFailed):
        host.apply(_cfg(), host.runner())
    assert _marker(host).exists()
    host.override = None
    rec = host.apply(_cfg())
    assert ["systemctl", "--user", "try-restart", "honeylens-api.service"] in _restarts(rec)


def test_the_marker_is_written_before_any_settings_file(host: Host) -> None:
    host.apply(_cfg())
    seen: list[bool] = []
    env = host.paths.sensor_env

    real = apply.write_file

    def spy(path: Path, *a: object, **kw: object) -> bool:
        if path == env:
            seen.append(_marker(host).exists())
        return real(path, *a, **kw)  # type: ignore[arg-type]

    import unittest.mock

    with unittest.mock.patch.object(apply, "write_file", spy):
        host.apply(_cfg(presented_name="edge-gw-03"))
    assert seen == [True]


def test_an_executable_bit_on_pg_hba_does_not_stop_apply(host: Host) -> None:
    hba = host.paths.pgdata / "pg_hba.conf"
    host.apply(_cfg())
    hba.write_text(PG_HBA_DEFAULT)  # the block is missing again: it must be rewritten
    hba.chmod(0o700)
    rec = host.apply(_cfg())
    (call,) = [c for c in rec.calls if c.argv[:2] == ["sh", "-c"] and c.as_user == "postgres"]
    assert call.argv[4] == "0177"  # 0700 & 0666 = 0600


# Recorded on the Rocky 9 dev VM (firewalld 1.3.4) for a rule that is already permanent:
#   $ firewall-cmd --permanent --add-port=30080/tcp
#   rc=0, stdout "success", stderr "Warning: ALREADY_ENABLED: 30080:tcp"
#   $ firewall-cmd --permanent --add-forward-port=port=80:proto=tcp:toport=30080
#   rc=0, stdout "success", stderr "Warning: ALREADY_ENABLED: 80:tcp:30080:"
# A reload drops runtime-only rules, so it is skipped when nothing changed.


def _already(argv: list[str], as_user: str | None, stdin: str | None) -> Result | None:
    if argv[:2] == ["firewall-cmd", "--permanent"]:
        item = argv[2].split("=", 1)[1]
        return Result(0, "success\n", f"Warning: ALREADY_ENABLED: {item}\n")
    return None


def _reloads(rec: Recording) -> list[list[str]]:
    return [c.argv for c in rec.calls if c.argv == ["firewall-cmd", "--reload"]]


def _fw_cfg() -> SensorConfig:
    return _cfg(decoys=("telnet", "mysql"), hardening=Hardening(open_firewall=True))


def test_firewalld_reloads_when_a_permanent_rule_was_added(host: Host) -> None:
    assert _reloads(host.apply(_fw_cfg())) == [["firewall-cmd", "--reload"]]


def test_firewalld_does_not_reload_when_every_rule_was_already_enabled(host: Host) -> None:
    host.apply(_fw_cfg())  # added and recorded in the ledger: ours
    rec = host.apply(_fw_cfg())
    assert [c for c in rec.calls if c.argv[:2] == ["firewall-cmd", "--permanent"]]
    assert _reloads(rec) == []
    queries = [c.argv for c in rec.calls if c.argv == ["firewall-cmd", "--query-port=3306/tcp"]]
    assert queries == [["firewall-cmd", "--query-port=3306/tcp"]]


def test_firewalld_reloads_when_a_permanent_rule_is_missing_from_the_runtime(host: Host) -> None:
    host.apply(_fw_cfg())
    host.fw_runtime.discard(("public", "port", "3306/tcp"))  # e.g. a runtime-only change
    assert _reloads(host.apply(_fw_cfg())) == [["firewall-cmd", "--reload"]]


def test_firewalld_reloads_when_an_unrecorded_planned_rule_is_missing_from_the_runtime(
    host: Host,
) -> None:
    # An upgraded pre-ledger host: the rule is permanent, nobody recorded it, the runtime lost it.
    host.fw_rules.add(("public", "port", "3306/tcp"))
    rec = host.apply(_cfg(decoys=("mysql",), hardening=Hardening(open_firewall=True)))
    assert _reloads(rec) == [["firewall-cmd", "--reload"]]
    assert ["firewall-cmd", "--permanent", "--add-port=3306/tcp"] not in [c.argv for c in rec.calls]
    ledger = host.paths.firewall_ledger
    assert "3306/tcp" not in (ledger.read_text() if ledger.exists() else "")


def test_an_unrecorded_rule_present_at_runtime_too_does_not_reload(host: Host) -> None:
    host.apply(_fw_cfg())
    host.paths.firewall_ledger.unlink()  # as on a host from before the ledger
    rec = host.apply(_fw_cfg())
    assert _reloads(rec) == []
