"""Four decoys whose first-line or first-byte parser accepted any protocol.

Measured in the 2026-11-25 review: all 157 ``MEMCACHED_READ`` rows were HTTP request lines
(``GET`` read as memcached ``get``), 97 of 151 ``MQTT_INJECT`` rows were HTTP header lines or
TLS fragments, 17 of 66 ``RSYNC_ATTACK`` rows were TLS hellos, and 34 of 53 PostgreSQL
``CREDENTIAL`` rows were not startup messages. The contract is the industrial family's: a
stream that is not the decoy's protocol is recorded once, with ``SCANNER``/LOW, and never
parsed. The second half pins that real clients still get their own phases.
"""

from __future__ import annotations

import asyncio
import importlib
import struct

import pytest

PEER = ("203.0.113.9", 40000)

FOREIGN = {
    "tls": bytes.fromhex("1603010200010001fc0303") + bytes(range(64)),
    "http": b"GET / HTTP/1.1\r\nHost: scanner.example\r\n30: x\r\nUser-Agent: x\r\n\r\n",
    "rdp": bytes.fromhex("0300002b26e00000000000") + b"Cookie: mstshash=hello\r\n",
    "smb": b"\x00\x00\x00\x2f\xffSMB\x72" + b"\x00" * 40,
    "ssh": b"SSH-2.0-Go\r\n",
    "noise": bytes.fromhex("9d41c7f2e80b663a5510ffee0123456789abcdef") * 4,
}

DECOYS = {
    "memcached": ("honeylens.honeypots.hp_memcached", "MemcachedHoneypot", "foreign_protocol"),
    "rsync": ("honeylens.honeypots.hp_rsync", "RsyncHoneypot", "foreign_protocol"),
    "postgres": ("honeylens.honeypots.hp_postgres", "PostgresHoneypot", "foreign_protocol"),
    "mqtt": ("honeylens.honeypots.hp_mqtt", "MQTTHoneypot", "foreign_on_ics_port"),
}


class Reader:
    """The whole client stream is already there; then the peer has gone."""

    def __init__(self, data: bytes) -> None:
        self._buf = bytearray(data)

    async def read(self, n: int = -1) -> bytes:
        n = len(self._buf) if n < 0 else n
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    async def readexactly(self, n: int) -> bytes:
        if len(self._buf) < n:
            chunk = bytes(self._buf)
            self._buf.clear()
            raise asyncio.IncompleteReadError(chunk, n)
        return await self.read(n)

    async def readline(self) -> bytes:
        end = self._buf.find(b"\n")
        return await self.read(len(self._buf) if end < 0 else end + 1)


class Writer:
    def __init__(self) -> None:
        self.sent = bytearray()

    def write(self, data: bytes) -> None:
        self.sent.extend(data)

    async def drain(self) -> None:
        pass

    def get_extra_info(self, key, default=None):
        return PEER if key == "peername" else default

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def _run(monkeypatch, name: str, stream: bytes):
    module_name, class_name, _ = DECOYS[name]
    module = importlib.import_module(module_name)
    events: list[tuple[dict, str | None, str | None]] = []

    def _log(protocol, peer, data, attack_type=None, severity=None, **_kw):
        events.append((data, attack_type, severity))
        return {}

    monkeypatch.setattr(module, "log_event", _log)
    writer = Writer()
    asyncio.run(getattr(module, class_name)().handle_connection(Reader(stream), writer, PEER))
    return events, bytes(writer.sent)


@pytest.mark.parametrize("name", sorted(DECOYS))
@pytest.mark.parametrize("kind", sorted(FOREIGN))
def test_a_foreign_stream_is_recorded_once_and_not_parsed(monkeypatch, name, kind):
    events, _ = _run(monkeypatch, name, FOREIGN[kind])

    assert [(d["phase"], at, sev) for d, at, sev in events] == [
        (DECOYS[name][2], "SCANNER", "LOW")
    ], events
    assert events[0][0]["client_bytes"] == len(FOREIGN[kind])
    assert events[0][0]["first_bytes_hex"] == FOREIGN[kind][:64].hex()


@pytest.mark.parametrize("name", ["memcached", "postgres", "mqtt"])
@pytest.mark.parametrize("kind", sorted(FOREIGN))
def test_a_decoy_that_waits_for_the_client_does_not_answer_a_foreign_stream(
    monkeypatch, name, kind
):
    # rsync is left out: the daemon sends its banner on connect, as the real one does.
    _, sent = _run(monkeypatch, name, FOREIGN[kind])

    assert sent == b""


def test_the_rsync_decoy_sends_only_its_banner_to_a_foreign_stream(monkeypatch):
    _, sent = _run(monkeypatch, "rsync", FOREIGN["tls"])

    assert sent.startswith(b"@RSYNCD: ") and sent.count(b"\n") == 1


# --- real clients keep their phases -----------------------------------------------------


def test_memcached_get_is_still_a_read(monkeypatch):
    events, _ = _run(monkeypatch, "memcached", b"get session:42\r\n")

    assert ("get", "MEMCACHED_READ") in [(d["phase"], at) for d, at, _ in events]


def test_memcached_garbage_after_a_real_command_is_an_unknown_command(monkeypatch):
    # Recognition is for the opening of the stream; a session that began as memcached and
    # then sends something else is that session's own evidence.
    events, _ = _run(monkeypatch, "memcached", b"version\r\nGET / HTTP/1.1\r\n")

    assert [d["phase"] for d, _, _ in events][:2] == ["version", "get"]


def test_rsync_module_request_still_reaches_auth(monkeypatch):
    events, _ = _run(monkeypatch, "rsync", b"@RSYNCD: 31.0\nbackup\nroot 0123abcd\n")

    assert [(d["phase"], at) for d, at, _ in events] == [("auth", "RSYNC_ATTACK")]
    assert events[0][0]["module"] == "backup"


def test_rsync_module_listing_is_still_recon(monkeypatch):
    events, _ = _run(monkeypatch, "rsync", b"@RSYNCD: 31.0\n#list\n")

    assert [(d["phase"], at) for d, at, _ in events] == [("module_list", "RSYNC_RECON")]


def _pg_startup(**params: str) -> bytes:
    body = struct.pack(">I", 196608)
    for key, value in params.items():
        body += key.encode() + b"\x00" + value.encode() + b"\x00"
    body += b"\x00"
    return struct.pack(">I", len(body) + 4) + body


def test_postgres_startup_is_still_a_startup(monkeypatch):
    events, sent = _run(monkeypatch, "postgres", _pg_startup(user="postgres", database="app"))

    assert [d["phase"] for d, _, _ in events] == ["startup"]
    assert events[0][0]["username"] == "postgres"
    assert sent.startswith(b"R")


def test_postgres_ssl_request_then_startup_is_still_a_startup(monkeypatch):
    ssl_request = struct.pack(">II", 8, 80877103)
    events, sent = _run(monkeypatch, "postgres", ssl_request + _pg_startup(user="postgres"))

    assert [d["phase"] for d, _, _ in events] == ["startup"]
    assert sent.startswith(b"NR")


def test_postgres_gss_then_ssl_request_then_startup_is_still_a_startup(monkeypatch):
    # libpq with its defaults: GSSENCRequest, refused, SSLRequest, refused, startup.
    opening = struct.pack(">II", 8, 80877104) + struct.pack(">II", 8, 80877103)
    events, sent = _run(monkeypatch, "postgres", opening + _pg_startup(user="postgres"))

    assert [d["phase"] for d, _, _ in events] == ["startup"]
    assert sent.startswith(b"NNR")


def test_postgres_tls_after_a_refused_ssl_request_is_foreign(monkeypatch):
    ssl_request = struct.pack(">II", 8, 80877103)
    events, _ = _run(monkeypatch, "postgres", ssl_request + FOREIGN["tls"])

    assert [(d["phase"], at) for d, at, _ in events] == [("foreign_protocol", "SCANNER")]


def _mqtt_connect(client_id: bytes = b"c1") -> bytes:
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(client_id)) + client_id
    return bytes([0x10, len(body)]) + body


def test_mqtt_connect_and_publish_keep_their_phases(monkeypatch):
    topic = b"plant/valve"
    publish_body = struct.pack(">H", len(topic)) + topic + b"open"
    stream = _mqtt_connect() + bytes([0x30, len(publish_body)]) + publish_body
    events, sent = _run(monkeypatch, "mqtt", stream)

    assert [(d["phase"], at) for d, at, _ in events] == [
        ("connect", "MQTT_PROBE"),
        ("client_id", None),
        ("publish", "MQTT_INJECT"),
    ]
    assert sent == bytes([0x20, 0x02, 0x00, 0x00])


def test_mqtt_v31_connect_is_recognised(monkeypatch):
    body = b"\x00\x06MQIsdp\x03\x02\x00\x3c\x00\x02c1"
    events, _ = _run(monkeypatch, "mqtt", bytes([0x10, len(body)]) + body)

    assert events[0][0]["phase"] == "connect"
