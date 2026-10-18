"""Port 1433 answers in TDS and keeps the login.

The monolith mapped ``mssql`` to the MySQL responder ("similar enough greeting for capture").
A TDS client that connects to a SQL Server port and is greeted in the MySQL protocol knows at
once that the service is not what the port says, and never sends its login.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

from honeylens.honeypots import honeypot
from honeylens.honeypots.honeypot import MSSQLResponder


def _obfuscate(password: str) -> bytes:
    """What a TDS client does to the password: swap the nibbles of each byte, then XOR 0xA5."""
    return bytes((((b << 4) | (b >> 4)) & 0xFF) ^ 0xA5 for b in password.encode("utf-16-le"))


def build_login7(**fields: str) -> bytes:
    order = ["hostname", "username", "password", "appname", "servername"]
    blobs = []
    for name in order:
        value = fields.get(name, "")
        raw = _obfuscate(value) if name == "password" else value.encode("utf-16-le")
        blobs.append((len(value), raw))
    table_len = 4 * len(order)
    offset = 36 + table_len
    table = b""
    data = b""
    for chars, raw in blobs:
        table += struct.pack("<HH", offset + len(data), chars)
        data += raw
    return b"\x00" * 36 + table + data


def tds_packet(kind: int, body: bytes) -> bytes:
    return struct.pack(">BBHHBB", kind, 0x01, len(body) + 8, 0, 1, 0) + body


class _Writer:
    def __init__(self) -> None:
        self.sent = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    def is_closing(self) -> bool:
        return self.closed

    async def wait_closed(self) -> None:
        return None


@pytest.fixture
def converse(monkeypatch: pytest.MonkeyPatch):
    """Feed the decoy what a client sends; get back what it wrote and what it recorded."""

    def run(data: bytes, hangs: bool = False) -> tuple[_Writer, list[dict]]:
        logged: list[dict] = []
        monkeypatch.setattr(
            honeypot, "_log_event", lambda port, proto, peer, extra=None: logged.append(extra or {})
        )
        writer = _Writer()

        async def go() -> None:
            reader = asyncio.StreamReader()  # needs the running loop
            reader.feed_data(data)
            if hangs:  # the client keeps the connection open and sends nothing more
                monkeypatch.setattr(MSSQLResponder, "_TIMEOUT", 0.2)
            else:
                reader.feed_eof()
            await MSSQLResponder().handle(reader, writer, 1433, ("203.0.113.9", 40000))

        asyncio.run(go())
        return writer, logged

    return run


def test_the_prelogin_answer_is_a_tabular_result_with_a_version() -> None:
    r = MSSQLResponder.prelogin_response()
    assert r[0] == 0x04 and r[1] == 0x01
    assert int.from_bytes(r[2:4], "big") == len(r)
    assert bytes([15, 0]) + (2000).to_bytes(2, "big") in r  # 15.0.2000


def test_login7_gives_back_what_was_typed() -> None:
    body = build_login7(username="sa", password="P@ssw0rd!", hostname="WS01", appname="sqlcmd")
    got = MSSQLResponder.parse_login7(body)
    assert (got["username"], got["password"], got["hostname"]) == ("sa", "P@ssw0rd!", "WS01")
    assert got["appname"] == "sqlcmd"


@pytest.mark.parametrize("body", [b"", b"\x00" * 35, b"\xff" * 94])
def test_a_short_or_absurd_login7_is_empty_fields_not_an_error(body: bytes) -> None:
    assert MSSQLResponder.parse_login7(body)["username"] == ""


@pytest.mark.parametrize(
    "first",
    [
        b"\x16\x03\x01\x00\x05hello",
        b"GET / HTTP/1.1\r\n\r\n",
        b"",
        b"\x12\x01\xff\xff\x00\x00\x00\x00",
    ],
)
def test_a_foreign_first_packet_is_recorded_and_closed(first: bytes, converse) -> None:
    writer, logged = converse(first)
    assert writer.closed and logged  # a row, no exception
    assert writer.sent == b""  # nothing is said to a client that did not speak TDS in full


def test_a_login_is_kept_and_refused_in_the_protocol(converse) -> None:
    conversation = tds_packet(0x12, b"\x00\x00\x06\x00\x06\xff" + bytes(6)) + tds_packet(
        0x10, build_login7(username="sa", password="Summer2026", hostname="WS01")
    )
    writer, logged = converse(conversation)
    auth = [e for e in logged if e.get("phase") == "auth"]
    assert auth and auth[0]["username"] == "sa" and auth[0]["password"] == "Summer2026"
    assert writer.sent.startswith(MSSQLResponder.prelogin_response())
    refusal = writer.sent[len(MSSQLResponder.prelogin_response()) :]
    assert refusal[0] == 0x04 and refusal[8] == 0xAA  # tabular result, ERROR token
    assert struct.unpack("<I", refusal[11:15])[0] == 18456
    assert "Login failed for user 'sa'.".encode("utf-16-le") in refusal
    assert writer.closed


def test_port_1433_is_no_longer_answered_as_mysql() -> None:
    assert isinstance(honeypot._RESPONDER_MAP["mssql"], MSSQLResponder)
    assert not isinstance(honeypot._RESPONDER_MAP["mssql"], honeypot.MySQLResponder)


def _overstated(kind: int, body: bytes, claim: int) -> bytes:
    """A packet whose header promises ``claim`` more bytes than it carries."""
    return struct.pack(">BBHHBB", kind, 0x01, len(body) + 8 + claim, 0, 1, 0) + body


def test_what_arrived_is_kept_when_the_client_promises_more_and_waits(converse) -> None:
    """The length field is the client's. Overstating it and holding the socket open must not
    make the decoy throw away the bytes it already has."""
    body = b"\x00\x00\x06\x00\x06\xff" + b"probe-marker-0123456789"
    writer, logged = converse(_overstated(0x12, body, 300), hangs=True)
    assert writer.closed and writer.sent == b""
    assert len(logged) == 1 and b"probe-marker-0123456789".hex() in logged[0]["client_hex"]


def test_a_login_with_an_overstated_length_still_gives_up_its_credentials(converse) -> None:
    login = build_login7(username="sa", password="Winter2026!", hostname="WS09")
    conversation = tds_packet(0x12, b"\x00\x00\x06\x00\x06\xff" + bytes(6)) + _overstated(
        0x10, login, 500
    )
    writer, logged = converse(conversation, hangs=True)
    auth = [e for e in logged if e.get("phase") == "auth"]
    assert auth and auth[0]["username"] == "sa" and auth[0]["password"] == "Winter2026!"
    assert auth[0]["truncated"] is True
    assert writer.closed


def test_a_header_that_never_completes_is_kept_too(converse) -> None:
    writer, logged = converse(b"\x12\x01\x00", hangs=True)
    assert writer.closed and logged[0]["client_hex"] == "120100"


def _as_the_ingest_reads_it(event: dict) -> str | None:
    """The label the host ingest gives one monolith line, classifier included."""
    from honeylens.ingest import honeypot as ingest

    line = {
        "timestamp": "2026-11-29T08:00:00+00:00",
        "protocol": "mssql",
        "peer_ip": "203.0.113.9",
        "peer_port": 40000,
        "port": 1433,
        **event,
    }
    rec = ingest._normalise(line)
    labels, _rows = ingest._attack_hits(rec, rec["payload"])
    return labels


def test_a_captured_login_is_labelled_as_one(converse) -> None:
    """The MySQL, PostgreSQL, FTP and telnet decoys call a captured login CREDENTIAL_CAPTURE;
    the first TDS logins on the fleet arrived with no label at all (2026-11-29)."""
    conversation = tds_packet(0x12, b"\x00\x00\x06\x00\x06\xff" + bytes(6)) + tds_packet(
        0x10, build_login7(username="sa", password="Summer2026", hostname="WS01")
    )
    _writer, logged = converse(conversation)
    auth = next(e for e in logged if e.get("phase") == "auth")
    assert "CREDENTIAL_CAPTURE" in (_as_the_ingest_reads_it(auth) or "").split(",")


def test_a_connection_that_never_logs_in_is_not_called_a_credential(converse) -> None:
    _writer, logged = converse(tds_packet(0x12, b"\x00\x00\x06\x00\x06\xff" + bytes(6)))
    assert logged and all(e.get("phase") != "auth" for e in logged)
    for event in logged:
        assert "CREDENTIAL_CAPTURE" not in (_as_the_ingest_reads_it(event) or "")


# ---- the pre-TDS 7 login (packet type 2) -------------------------------------------------
#
# Measured 2026-12-03: 1,645 logins from two addresses arrived in this format (the client
# names itself `pymssql`), every one for `sa`, and the decoy filed each as a bare `connect`.


def build_login4(hostname="h", username="sa", password="pw", appname="pymssql", server="s"):
    def fixed(text: str) -> bytes:
        raw = text.encode("latin-1")[:30]
        return raw.ljust(30, b"\x00") + bytes([len(raw)])

    body = fixed(hostname) + fixed(username) + fixed(password) + fixed("7934")
    body += bytes.fromhex("0301060a090100000000020000000000")
    body += fixed(appname) + fixed(server)
    body = body.ljust(504, b"\x00")
    return struct.pack(">BBHHBB", 0x02, 0x00, 512, 0, 0, 0) + body


def test_an_old_format_login_is_a_login(converse):
    writer, logged = converse(build_login4(username="sa", password="P@ssw0rd!", hostname="WS1"))
    assert len(logged) == 1
    event = logged[0]
    assert event["phase"] == "auth"
    assert event["attack_type"] == "CREDENTIAL_CAPTURE"
    assert event["rule_name"] == "mssql_auth"
    assert event["tds_login"] == "pre-7"
    assert (event["username"], event["password"]) == ("sa", "P@ssw0rd!")
    assert (event["hostname"], event["appname"]) == ("WS1", "pymssql")
    assert event["truncated"] is False
    assert "Login failed".encode("utf-16-le") in writer.sent


def test_an_old_format_login_cut_short_keeps_what_it_has(converse):
    whole = build_login4(username="sa", password="secret")
    _, logged = converse(whole[: 8 + 100])
    assert logged[0]["phase"] == "auth"
    assert (logged[0]["username"], logged[0]["password"]) == ("sa", "secret")
    assert logged[0]["appname"] == ""
    assert logged[0]["truncated"] is True


def test_a_type_2_packet_too_short_for_a_password_is_still_a_connect(converse):
    _, logged = converse(build_login4()[:40])
    assert logged[0]["phase"] == "connect"


def test_a_length_byte_cannot_read_past_its_field():
    body = bytearray(build_login4(username="sa")[8:])
    body[61] = 255  # the client claims a 255-byte account name in a 30-byte field
    assert len(MSSQLResponder.parse_login4(bytes(body))["username"]) <= 30
