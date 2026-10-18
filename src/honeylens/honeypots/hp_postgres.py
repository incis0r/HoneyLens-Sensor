#!/usr/bin/env python3
"""
honeypots/hp_postgres.py — PostgreSQL Honeypot
================================================
Simulates a PostgreSQL server. Handles the startup message (including
SSL negotiation), captures username/database, requests MD5 password
authentication, logs the hash, then sends an auth-failed error.

Run: python -m honeypots.hp_postgres
Service: sensor-hp-postgres (port 5432)
"""

from __future__ import annotations

import asyncio
import struct

from honeylens.honeypots._base import BaseHoneypot, log_event
from honeylens.honeypots.ics.foreign import (
    FOREIGN_PHASE,
    FOREIGN_VERDICT,
    foreign_event,
    read_rest,
)

_SSL_REQUEST = 80877103
_GSSENC_REQUEST = 80877104
# A startup packet is a length, a protocol version and a few name/value pairs. The server
# itself refuses anything above 10 kB before authentication.
_MAX_STARTUP = 10000


class _NotPostgres(Exception):
    """The stream is not a PostgreSQL startup. Carries the bytes read and the reason."""

    def __init__(self, data: bytes, defect: str) -> None:
        super().__init__(defect)
        self.data = data
        self.defect = defect


async def _read_startup(reader) -> tuple[int, bytes]:
    """One length-prefixed pre-authentication message: its request code and its body."""
    try:
        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=30)
    except asyncio.IncompleteReadError as exc:
        if exc.partial:
            raise _NotPostgres(exc.partial, "shorter than a length field") from None
        raise
    msg_len = struct.unpack(">I", hdr)[0]
    if not 8 <= msg_len <= _MAX_STARTUP:
        raise _NotPostgres(hdr, f"startup length {msg_len} out of range")
    try:
        body = await asyncio.wait_for(reader.readexactly(msg_len - 4), timeout=30)
    except asyncio.IncompleteReadError as exc:
        raise _NotPostgres(hdr + exc.partial, "stream ends inside the startup") from None
    code = struct.unpack(">I", body[:4])[0]
    if code not in (_SSL_REQUEST, _GSSENC_REQUEST) and code >> 16 != 3:
        raise _NotPostgres(hdr + body, f"unknown protocol or request code {code}")
    return code, body


class PostgresHoneypot(BaseHoneypot):
    PROTOCOL = "postgres"
    DEFAULT_PORT = 5432
    TTL_PROFILE = "linux"
    CONNECTION_TIMEOUT = 60

    async def handle_connection(self, reader, writer, peer):
        self.logger.info("[PG] Connection from %s:%d", peer[0], peer[1])

        try:
            # Read the startup message. Until 2026-11-25 any four bytes were a length and
            # whatever followed was a parameter list: 34 of 53 "startup" rows on one sensor
            # were not PostgreSQL, and a stream with a large "length" left no row at all.
            try:
                code, body = await _read_startup(reader)
                # libpq asks for GSS encryption and then for TLS on one connection, so two
                # refusals are a normal opening; a third request is not.
                for _ in range(2):
                    if code not in (_SSL_REQUEST, _GSSENC_REQUEST):
                        break
                    writer.write(b"N")  # refuse encryption; the client continues in clear
                    await writer.drain()
                    code, body = await _read_startup(reader)
                if code in (_SSL_REQUEST, _GSSENC_REQUEST):
                    raise _NotPostgres(body, "third encryption request")
            except _NotPostgres as exc:
                data = await read_rest(reader, exc.data)
                log_event(
                    self.PROTOCOL,
                    peer,
                    foreign_event(self.port, data, "PostgreSQL", exc.defect, phase=FOREIGN_PHASE),
                    attack_type=FOREIGN_VERDICT[0],
                    severity=FOREIGN_VERDICT[1],
                    raw=data,
                )
                return

            # Parse startup parameters (key\x00value\x00 pairs after 4-byte version)
            params = {}
            parts = body[4:].split(b"\x00")
            for i in range(0, len(parts) - 1, 2):
                k = parts[i].decode(errors="ignore")
                v = parts[i + 1].decode(errors="ignore") if i + 1 < len(parts) else ""
                if k:
                    params[k] = v

            username = params.get("user", "unknown")
            database = params.get("database", "unknown")

            log_event(
                self.PROTOCOL,
                peer,
                {
                    "dst_port": self.port,
                    "phase": "startup",
                    "rule": "pg_startup",
                    "username": username,
                    "database": database,
                    "params": params,
                    "payload": f"user={username} db={database}",
                },
            )
            self.logger.info("[PG] %s user=%s db=%s", peer[0], username, database)

            # Send AuthenticationMD5Password (type R, method=5, 4-byte salt)
            salt = b"\x01\x02\x03\x04"
            auth_msg = b"R" + struct.pack(">I", 12) + struct.pack(">I", 5) + salt
            writer.write(auth_msg)
            await writer.drain()

            # Read password message (tag 'p')
            await asyncio.wait_for(reader.readexactly(1), timeout=30)
            pw_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=30)
            pw_len = struct.unpack(">I", pw_hdr)[0]
            pw_body = await asyncio.wait_for(reader.readexactly(pw_len - 4), timeout=30)

            log_event(
                self.PROTOCOL,
                peer,
                {
                    "dst_port": self.port,
                    "phase": "auth",
                    "rule": "pg_auth",
                    "username": username,
                    "password_hash": pw_body.hex(),
                },
                attack_type="CREDENTIAL_CAPTURE",
                severity="HIGH",
            )

            # Send ErrorResponse — authentication failed
            err = b"SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed\x00\x00"
            writer.write(b"E" + struct.pack(">I", len(err) + 4) + err)
            await writer.drain()

        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass  # silent: expected normal client disconnect


if __name__ == "__main__":
    PostgresHoneypot().run()
