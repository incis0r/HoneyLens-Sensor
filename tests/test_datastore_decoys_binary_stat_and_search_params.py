"""Two data-store requests that were filed under the wrong verdict.

memcached: a binary-protocol `stat` was "not memcached" (`SCANNER`), four minutes after the
same sender's text `stats` was `MEMCACHED_ENUM`. Elasticsearch: `/<index>/_search?size=200`
ends in its parameters, so the data-access verdict missed it — two of four data hunts in a
day were `ES_SCAN` only. Both measured on 2026-11-27.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

import honeylens.honeypots.hp_elasticsearch as es
import honeylens.honeypots.hp_memcached as mc

PEER = ("203.0.113.9", 40000)


class Reader:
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

    async def readuntil(self, sep: bytes = b"\n") -> bytes:
        end = self._buf.find(sep)
        if end < 0:
            chunk = bytes(self._buf)
            self._buf.clear()
            raise asyncio.IncompleteReadError(chunk, None)
        return await self.read(end + len(sep))

    def at_eof(self) -> bool:
        return not self._buf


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


def _run(monkeypatch, module, cls, stream: bytes):
    events: list[tuple[dict, str | None, str | None]] = []

    def _log(protocol, peer, data, attack_type=None, severity=None, **_kw):
        events.append((data, attack_type, severity))
        return {}

    monkeypatch.setattr(module, "log_event", _log)
    writer = Writer()
    asyncio.run(getattr(module, cls)().handle_connection(Reader(stream), writer, PEER))
    return events, bytes(writer.sent)


def _frame(opcode: int, key: bytes = b"", value: bytes = b"", extras: bytes = b"") -> bytes:
    body = extras + key + value
    return (
        struct.pack("!BBHBBHI", 0x80, opcode, len(key), len(extras), 0, 0, len(body))
        + b"\xde\xad\xbe\xef"
        + bytes(8)
        + body
    )


# --- memcached binary protocol ----------------------------------------------------------------


def test_a_binary_stat_is_enumeration_like_the_text_command(monkeypatch):
    events, sent = _run(monkeypatch, mc, "MemcachedHoneypot", _frame(0x10))

    assert [(d["phase"], at, sev) for d, at, sev in events] == [
        ("stats", "MEMCACHED_ENUM", "MEDIUM")
    ]
    assert events[0][0]["transport"] == "binary"
    # The terminating frame of a statistics reply, with the request's opaque echoed.
    assert sent == bytes.fromhex("81100000000000000000 0000".replace(" ", "")) + (
        b"\xde\xad\xbe\xef" + bytes(8)
    )


@pytest.mark.parametrize(
    ("opcode", "phase", "verdict"),
    [
        (0x00, "get", "MEMCACHED_READ"),
        (0x01, "write", "MEMCACHED_WRITE"),
        (0x04, "delete", "MEMCACHED_WRITE"),
        (0x08, "flush", "MEMCACHED_FLUSH"),
        (0x0B, "version", "MEMCACHED_ENUM"),
    ],
)
def test_binary_opcodes_carry_the_text_commands_verdicts(monkeypatch, opcode, phase, verdict):
    frame = _frame(opcode, key=b"session:42", value=b"v", extras=bytes(8) if opcode == 1 else b"")
    events, sent = _run(monkeypatch, mc, "MemcachedHoneypot", frame)

    assert [(d["phase"], at) for d, at, _ in events] == [(phase, verdict)]
    assert events[0][0]["key"] == "session:42"
    assert sent[:2] == bytes([0x81, opcode])


def test_a_binary_write_keeps_its_value(monkeypatch):
    frame = _frame(0x01, key=b"k", value=b"<?php x ?>", extras=bytes(8))
    events, _ = _run(monkeypatch, mc, "MemcachedHoneypot", frame)

    assert events[0][0]["value"] == "<?php x ?>" and events[0][0]["bytes"] == 10


def test_an_unknown_opcode_is_recorded_without_a_verdict(monkeypatch):
    events, sent = _run(monkeypatch, mc, "MemcachedHoneypot", _frame(0x7F))

    assert [(d["phase"], at) for d, at, _ in events] == [("unknown", None)]
    assert sent[6:8] == b"\x00\x81"


@pytest.mark.parametrize(
    "stream",
    [
        b"\x80\x10\x00",  # a header that never arrives
        b"\x80\x10\xff\xff\x00\x00\x00\x00\x00\x00\x00\x01" + bytes(12),  # key longer than body
        bytes.fromhex("80") + bytes(range(1, 40)),
    ],
)
def test_a_stream_that_only_starts_with_the_magic_byte_stays_foreign(monkeypatch, stream):
    events, sent = _run(monkeypatch, mc, "MemcachedHoneypot", stream)

    assert [(d["phase"], at) for d, at, _ in events] == [("foreign_protocol", "SCANNER")]
    assert events[0][0]["client_bytes"] == len(stream)
    assert sent == b""


def test_the_text_protocol_is_untouched(monkeypatch):
    events, sent = _run(monkeypatch, mc, "MemcachedHoneypot", b"stats\r\nget a\r\n")

    assert [(d["phase"], at) for d, at, _ in events][:2] == [
        ("stats", "MEMCACHED_ENUM"),
        ("get", "MEMCACHED_READ"),
    ]
    assert sent.startswith(b"STAT pid")


# --- Elasticsearch search with URL parameters -------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/_search",
        "/logs/_search",
        "/_search?q=AKIA*",
        "/logs-2026/_search?size=200&from=0",
        "/_all/_search?pretty&q=aws_secret_access_key",
    ],
)
def test_a_search_is_data_access_with_or_without_parameters(monkeypatch, path):
    request = f"GET {path} HTTP/1.1\r\nHost: es.example\r\n\r\n".encode()
    events, _ = _run(monkeypatch, es, "ElasticsearchHoneypot", request)

    assert "ES_DATA_ACCESS" in [at for _, at, _ in events]


def test_a_parameter_that_mentions_search_is_not_a_search(monkeypatch):
    request = b"GET /_cat/health?next=/_search HTTP/1.1\r\nHost: es.example\r\n\r\n"
    events, _ = _run(monkeypatch, es, "ElasticsearchHoneypot", request)

    assert "ES_DATA_ACCESS" not in [at for _, at, _ in events]


# --- SMTP: a relay test and a relayed letter are two verdicts ---------------------------------

import honeylens.honeypots.hp_smtp as smtp  # noqa: E402


def _smtp(monkeypatch, mail_from: str, rcpts: list[str], prelude: str = "") -> list[tuple]:
    lines = ["EHLO probe.example", prelude, f"MAIL FROM:<{mail_from}>"]
    lines += [f"RCPT TO:<{r}>" for r in rcpts]
    lines += ["DATA", "Subject: hello", "", "body", ".", "QUIT"]
    stream = "".join(f"{line}\r\n" for line in lines if line).encode()
    events, _ = _run(monkeypatch, smtp, "SMTPHoneypot", stream)
    return [(d, at, sev) for d, at, sev in events if d.get("phase") in ("data", "relay_attempt")]


def test_a_message_addressed_to_its_own_sender_is_the_relay_test(monkeypatch):
    rows = _smtp(monkeypatch, "Check@Example.org", ["check@example.org"])

    assert [(d["phase"], at, sev) for d, at, sev in rows] == [
        ("relay_attempt", "SMTP_RELAY", "MEDIUM"),
        ("data", "SMTP_RELAY_TEST", "MEDIUM"),
    ]
    assert rows[1][0]["self_addressed"] is True


def test_a_letter_for_other_people_is_relayed_mail(monkeypatch):
    rcpts = ["a@one.example", "b@two.example", "c@three.example"]
    rows = _smtp(monkeypatch, "sender@example.org", rcpts)
    data = [r for r in rows if r[0]["phase"] == "data"]

    assert [(at, sev) for _, at, sev in data] == [("SMTP_MAIL_RELAYED", "HIGH")]
    assert data[0][0]["rcpts"] == rcpts and data[0][0]["rcpt_count"] == 3
    assert data[0][0]["mail_from"] == "sender@example.org"


def test_one_recipient_who_is_not_the_sender_is_relayed_mail(monkeypatch):
    data = _smtp(monkeypatch, "sender@example.org", ["victim@other.example"])[-1]

    assert data[1] == "SMTP_MAIL_RELAYED"


def test_a_reset_clears_the_envelope(monkeypatch):
    stream = (
        b"EHLO x\r\nMAIL FROM:<a@a.example>\r\nRCPT TO:<z@z.example>\r\nRSET\r\n"
        b"MAIL FROM:<a@a.example>\r\nRCPT TO:<a@a.example>\r\nDATA\r\nx\r\n.\r\nQUIT\r\n"
    )
    events, _ = _run(monkeypatch, smtp, "SMTPHoneypot", stream)
    data = [(d, at) for d, at, _ in events if d.get("phase") == "data"]

    assert data[0][1] == "SMTP_RELAY_TEST" and data[0][0]["rcpts"] == ["a@a.example"]
