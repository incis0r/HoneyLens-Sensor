"""
honeypots/hp_memcached.py — Modular Memcached honeypot service
================================================================
Emulates a Memcached 1.6 server with text protocol. Captures stats
enumeration, cachedump data theft, flush_all, and cache poisoning.

Run standalone:
    python -m honeypots.hp_memcached
    HP_MEMCACHED_PORT=11211 python -m honeypots.hp_memcached
"""

from __future__ import annotations

import asyncio
import logging
import struct
import time

from honeylens.honeypots._base import BaseHoneypot, log_event
from honeylens.honeypots.ics.foreign import (
    FOREIGN_PHASE,
    FOREIGN_VERDICT,
    foreign_event,
    guess_foreign,
    read_rest,
)


def _sanitize(data: bytes, max_len: int = 500) -> str:
    return data.decode(errors="ignore").replace("\x00", "").strip()[:max_len]


_UPTIME = int(time.time()) - 847293

_FAKE_STATS = f"""\
STAT pid 12345
STAT uptime 847293
STAT time {int(time.time())}
STAT version 1.6.22
STAT pointer_size 64
STAT rusage_user 4.280000
STAT rusage_system 8.120000
STAT max_connections 1024
STAT curr_connections 5
STAT total_connections 1847
STAT rejected_connections 0
STAT connection_structures 10
STAT cmd_get 28493
STAT cmd_set 9281
STAT cmd_flush 0
STAT get_hits 24102
STAT get_misses 4391
STAT delete_misses 0
STAT delete_hits 0
STAT bytes_read 2847293
STAT bytes_written 19283744
STAT limit_maxbytes 67108864
STAT accepting_conns 1
STAT listen_disabled_num 0
STAT threads 4
STAT curr_items 0
STAT total_items 0
STAT evictions 0
STAT reclaimed 0
END\r\n"""

_FAKE_STATS_SLABS = """\
STAT 1:chunk_size 96
STAT 1:chunks_per_page 10922
STAT 1:total_pages 1
STAT 1:total_chunks 10922
STAT 1:used_chunks 0
STAT 1:free_chunks 10922
STAT 1:free_chunks_end 0
STAT 1:mem_requested 0
STAT 1:get_hits 0
STAT 1:cmd_set 0
STAT 1:delete_hits 0
STAT 1:cas_hits 0
STAT 1:cas_badval 0
STAT active_slabs 1
STAT total_malloced 1048576
END\r\n"""

_FAKE_STATS_ITEMS = """\
STAT items:1:number 0
STAT items:1:age 0
STAT items:1:evicted 0
STAT items:1:outofmemory 0
END\r\n"""


_NOT_TEXT = {"tls", "http", "ssh", "smb", "rdp", "tpkt", "fox", "binary"}


# The binary protocol: a 24-byte header — magic 0x80, opcode, key length, extras length, data
# type, vbucket, total body length, opaque, CAS — then extras, key and value. It is memcached
# as much as the text protocol is, and until 2026-11-27 it was filed as another protocol: a
# sender's text `stats` was `MEMCACHED_ENUM` and its binary `stat` four minutes later was
# `SCANNER` with the note "not memcached".
_BIN_HEADER = struct.Struct("!BBHBBHIIQ")
_BIN_MAX_BODY = 65536
#: opcode -> (name, phase, verdict, severity), the same verdicts the text commands carry.
_BIN_OPCODES: dict[int, tuple[str, str, str, str]] = {
    0x00: ("get", "get", "MEMCACHED_READ", "LOW"),
    0x09: ("getq", "get", "MEMCACHED_READ", "LOW"),
    0x0C: ("getk", "get", "MEMCACHED_READ", "LOW"),
    0x0D: ("getkq", "get", "MEMCACHED_READ", "LOW"),
    0x01: ("set", "write", "MEMCACHED_WRITE", "MEDIUM"),
    0x02: ("add", "write", "MEMCACHED_WRITE", "MEDIUM"),
    0x03: ("replace", "write", "MEMCACHED_WRITE", "MEDIUM"),
    0x0E: ("append", "write", "MEMCACHED_WRITE", "MEDIUM"),
    0x0F: ("prepend", "write", "MEMCACHED_WRITE", "MEDIUM"),
    0x05: ("increment", "write", "MEMCACHED_WRITE", "MEDIUM"),
    0x06: ("decrement", "write", "MEMCACHED_WRITE", "MEDIUM"),
    0x04: ("delete", "delete", "MEMCACHED_WRITE", "MEDIUM"),
    0x08: ("flush", "flush", "MEMCACHED_FLUSH", "HIGH"),
    0x0A: ("noop", "version", "MEMCACHED_ENUM", "LOW"),
    0x0B: ("version", "version", "MEMCACHED_ENUM", "LOW"),
    0x10: ("stat", "stats", "MEMCACHED_ENUM", "MEDIUM"),
}


def _binary_request(data: bytes) -> dict | None:
    """The fields of one binary-protocol request, or ``None`` when ``data`` is not one.

    A leading 0x80 is not enough: the header has to be whole and its three lengths have to
    agree, or this is some other stream that happens to start with that byte and it stays
    foreign.
    """
    if len(data) < _BIN_HEADER.size or data[0] != 0x80:
        return None
    _magic, opcode, key_len, extras_len, _dtype, _vbucket, body_len, _opaque, _cas = (
        _BIN_HEADER.unpack_from(data)
    )
    if body_len > _BIN_MAX_BODY or key_len + extras_len > body_len:
        return None
    body = data[_BIN_HEADER.size : _BIN_HEADER.size + body_len]
    key = body[extras_len : extras_len + key_len]
    value = body[extras_len + key_len :]
    return {
        "opcode": opcode,
        "key": key.decode(errors="replace")[:100],
        "value": _sanitize(value, 200),
        "bytes": max(body_len - extras_len - key_len, 0),
        "opaque": data[12:16],
    }


def _binary_reply(opcode: int, opaque: bytes, status: int = 0, value: bytes = b"") -> bytes:
    """One response frame: magic 0x81, the request's opcode and opaque echoed back."""
    return (
        struct.pack("!BBHBBHI", 0x81, opcode, 0, 0, 0, status, len(value))
        + opaque
        + bytes(8)
        + value
    )


def _not_memcached(line: bytes) -> str:
    """Why the first line of a stream is not the memcached text protocol; "" when it may be.
    Unknown text stays a memcached ``unknown`` command: only another protocol is foreign.
    A stream opening with 0x80 is looked at as the binary protocol first (``_binary``); it
    reaches this function only when it was not a well-formed request."""
    if line[:1] == b"\x80":
        return "first byte is the memcached binary magic, the frame is not a request"
    guess = guess_foreign(line)
    return f"first line is {guess}" if guess in _NOT_TEXT else ""


class MemcachedHoneypot(BaseHoneypot):
    """Interactive Memcached honeypot with text protocol."""

    PROTOCOL = "memcached"
    DEFAULT_PORT = 11211
    TTL_PROFILE = "linux"
    CONNECTION_TIMEOUT = 60

    async def _foreign(self, reader, peer, line: bytes, defect: str) -> None:
        data = await read_rest(reader, line)
        log_event(
            self.PROTOCOL,
            peer,
            foreign_event(self.port, data, "memcached", defect, phase=FOREIGN_PHASE),
            attack_type=FOREIGN_VERDICT[0],
            severity=FOREIGN_VERDICT[1],
            raw=data,
        )

    async def _binary(self, reader, writer, peer, line: bytes) -> bool:
        """Record and answer one binary-protocol request; False when the bytes are not one."""
        data = line if len(line) >= _BIN_HEADER.size else await read_rest(reader, line)
        request = _binary_request(data)
        if request is None:
            await self._foreign(reader, peer, data, _not_memcached(data))
            return False
        opcode = request["opcode"]
        name, phase, verdict, severity = _BIN_OPCODES.get(
            opcode, (f"opcode_0x{opcode:02x}", "unknown", "", "")
        )
        event = {
            "phase": phase,
            "transport": "binary",
            "command": name,
            "opcode": opcode,
            "dst_port": self.port,
        }
        if request["key"]:
            event["key"] = request["key"]
        if phase == "write":
            event["value"] = request["value"]
            event["bytes"] = request["bytes"]
        if phase == "stats":
            event["section"] = request["key"] or "general"
        if verdict:
            log_event(self.PROTOCOL, peer, event, attack_type=verdict, severity=severity, raw=data)
        else:
            log_event(self.PROTOCOL, peer, event, raw=data)
        opaque = request["opaque"]
        if name == "version":
            reply = _binary_reply(opcode, opaque, value=b"1.6.22")
        elif name in ("stat", "noop", "flush"):
            # For `stat` this is the terminating frame of a statistics reply: no key, no value.
            reply = _binary_reply(opcode, opaque)
        elif phase == "get" or name == "delete":
            reply = _binary_reply(opcode, opaque, status=0x0001, value=b"Not found")
        elif phase == "write":
            reply = _binary_reply(opcode, opaque)
        else:
            reply = _binary_reply(opcode, opaque, status=0x0081, value=b"Unknown command")
        writer.write(reply)
        await writer.drain()
        return True

    async def handle_connection(self, reader, writer, peer):
        commands_received = []
        opening = True

        try:
            while True:
                first = b""
                try:
                    if opening:
                        # One byte before a line: a binary request has no line ending, and
                        # `readline` on it waits out its whole timeout while the client
                        # waits for an answer.
                        first = await asyncio.wait_for(reader.read(1), timeout=30)
                        if first == b"\x80":
                            # One request per connection: the first frame is what names the
                            # sender's intent, and the text loop below cannot frame a second.
                            await self._binary(reader, writer, peer, first)
                            return
                        if not first:
                            break
                    line = first + await asyncio.wait_for(reader.readline(), timeout=30)
                except TimeoutError:
                    break
                if not line:
                    break

                if opening:
                    # The opening of the stream decides whether this is memcached at all.
                    # Until 2026-11-25 "GET / HTTP/1.1" was the command ``get`` with the keys
                    # "/" and "HTTP/1.1": all 157 MEMCACHED_READ rows of that day were HTTP.
                    defect = _not_memcached(line)
                    if defect:
                        await self._foreign(reader, peer, line, defect)
                        return

                cmd_line = _sanitize(line)
                if not cmd_line:
                    continue
                opening = False

                parts = cmd_line.split()
                cmd = parts[0].lower()
                commands_received.append(cmd_line[:200])

                # --- stats ---
                if cmd == "stats":
                    subcmd = parts[1].lower() if len(parts) > 1 else ""

                    if subcmd == "slabs":
                        log_event(
                            self.PROTOCOL,
                            peer,
                            {
                                "phase": "stats_slabs",
                                "dst_port": self.port,
                            },
                            attack_type="MEMCACHED_ENUM",
                            severity="LOW",
                        )
                        writer.write(_FAKE_STATS_SLABS.encode())

                    elif subcmd == "items":
                        log_event(
                            self.PROTOCOL,
                            peer,
                            {
                                "phase": "stats_items",
                                "dst_port": self.port,
                            },
                            attack_type="MEMCACHED_ENUM",
                            severity="MEDIUM",
                        )
                        writer.write(_FAKE_STATS_ITEMS.encode())

                    elif subcmd == "cachedump":
                        slab = parts[2] if len(parts) > 2 else "0"
                        limit = parts[3] if len(parts) > 3 else "0"
                        log_event(
                            self.PROTOCOL,
                            peer,
                            {
                                "phase": "cachedump",
                                "slab": slab,
                                "limit": limit,
                                "dst_port": self.port,
                            },
                            attack_type="MEMCACHED_DUMP",
                            severity="HIGH",
                        )
                        writer.write(b"END\r\n")

                    else:
                        log_event(
                            self.PROTOCOL,
                            peer,
                            {
                                "phase": "stats",
                                "section": subcmd or "general",
                                "dst_port": self.port,
                            },
                            attack_type="MEMCACHED_ENUM",
                            severity="MEDIUM",
                        )
                        writer.write(_FAKE_STATS.encode())

                # --- version ---
                elif cmd == "version":
                    log_event(
                        self.PROTOCOL,
                        peer,
                        {
                            "phase": "version",
                            "dst_port": self.port,
                        },
                        attack_type="MEMCACHED_ENUM",
                        severity="LOW",
                    )
                    writer.write(b"VERSION 1.6.22\r\n")

                # --- get ---
                elif cmd == "get" or cmd == "gets":
                    keys = parts[1:] if len(parts) > 1 else ["?"]
                    log_event(
                        self.PROTOCOL,
                        peer,
                        {
                            "phase": "get",
                            "keys": [k[:100] for k in keys[:10]],
                            "dst_port": self.port,
                        },
                        attack_type="MEMCACHED_READ",
                        severity="LOW",
                    )
                    writer.write(b"END\r\n")

                # --- set / add / replace / append / prepend ---
                elif cmd in ("set", "add", "replace", "append", "prepend"):
                    key = parts[1] if len(parts) > 1 else ""
                    # Read the data block (flags exptime bytes\r\ndata\r\n)
                    nbytes = 0
                    if len(parts) >= 5:
                        try:
                            nbytes = int(parts[4])
                        except (
                            ValueError
                        ) as exc:  # silent: expected from malformed memcached command
                            logging.getLogger(__name__).debug("ignored: %s", exc)
                    if 0 < nbytes < 65536:
                        try:
                            data = await asyncio.wait_for(
                                reader.readexactly(nbytes + 2), timeout=10
                            )
                            value = _sanitize(data[:nbytes], 200)
                        except (TimeoutError, ConnectionError):
                            value = ""
                    else:
                        value = ""

                    log_event(
                        self.PROTOCOL,
                        peer,
                        {
                            "phase": "write",
                            "command": cmd,
                            "key": key[:100],
                            "value": value[:200],
                            "bytes": nbytes,
                            "dst_port": self.port,
                        },
                        attack_type="MEMCACHED_WRITE",
                        severity="MEDIUM",
                    )
                    writer.write(b"STORED\r\n")

                # --- delete ---
                elif cmd == "delete":
                    key = parts[1] if len(parts) > 1 else ""
                    log_event(
                        self.PROTOCOL,
                        peer,
                        {
                            "phase": "delete",
                            "key": key[:100],
                            "dst_port": self.port,
                        },
                        attack_type="MEMCACHED_WRITE",
                        severity="MEDIUM",
                    )
                    writer.write(b"NOT_FOUND\r\n")

                # --- flush_all ---
                elif cmd == "flush_all":
                    log_event(
                        self.PROTOCOL,
                        peer,
                        {
                            "phase": "flush",
                            "dst_port": self.port,
                        },
                        attack_type="MEMCACHED_FLUSH",
                        severity="HIGH",
                    )
                    writer.write(b"OK\r\n")

                # --- quit ---
                elif cmd == "quit":
                    break

                # --- unknown ---
                else:
                    log_event(
                        self.PROTOCOL,
                        peer,
                        {
                            "phase": "unknown",
                            "command": cmd_line[:300],
                            "dst_port": self.port,
                        },
                    )
                    writer.write(b"ERROR\r\n")

                await writer.drain()

        except (
            TimeoutError,
            ConnectionError,
            BrokenPipeError,
        ) as exc:  # silent: expected normal client disconnect
            logging.getLogger(__name__).debug("ignored: %s", exc)

        if commands_received:
            log_event(
                self.PROTOCOL,
                peer,
                {
                    "phase": "session_end",
                    "commands": len(commands_received),
                    "command_list": commands_received[:20],
                    "dst_port": self.port,
                },
            )


if __name__ == "__main__":
    MemcachedHoneypot().run()
