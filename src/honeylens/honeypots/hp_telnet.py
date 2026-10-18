"""
honeypots/hp_telnet.py — Modular Telnet honeypot service
=========================================================
Captures login credentials from Telnet connections. Sends IAC
negotiation bytes, presents a login prompt, and allows up to
3 authentication attempts before closing.

A client that types a loader's first words at a retry prompt (`enable`, `system`,
`shell`, `sh`, `/bin/busybox ...`) is not trying another account: it did not wait to
learn whether its login worked. Those lines are stored as what they are, and the
lines that follow them are read and stored too -- nothing is ever executed.

Run standalone:
    python -m honeypots.hp_telnet
    HP_TELNET_PORT=2323 python -m honeypots.hp_telnet
"""

from __future__ import annotations

import asyncio
import logging
import re

from honeylens.honeypots._base import BaseHoneypot, log_event


def _sanitize(text: str) -> str:
    """Strip control characters, null bytes, and IAC sequences."""
    text = text.replace("\x00", "").replace("\u0000", "")
    return re.sub(r"[\x00-\x1F\x7F]", "", text).strip()


# The first words a Mirai-family loader types once it believes it is logged in. Measured
# 2026-12-03: 5,069 retry rows in three days held these in the username and password
# fields -- one address sent `enable` and `system` after 2,016 of 2,018 logins -- and none
# carried a label, because a credential pair is not what they are. Exact words only: an
# account really is called `shell` on some devices, but nobody tries it as their SECOND
# guess on the same connection with `sh` as its password.
LOADER_WORDS = frozenset(
    {"enable", "system", "shell", "sh", "linuxshell", "start", "config terminal"}
)
LOADER_MAX_LINES = 12
LOADER_LINE_TIMEOUT = 20
_BUSYBOX_RE = re.compile(r"/bin/busybox\s+([A-Za-z0-9_.-]{1,32})\s*$")


def is_loader_word(line: str) -> bool:
    low = line.strip().lower()
    return low in LOADER_WORDS or low.startswith("/bin/busybox")


def loader_reply(line: str) -> bytes:
    """What a BusyBox shell prints for the line, for the one case a loader checks: an applet
    name it made up, which a real shell rejects by name. Everything else gets a prompt."""
    probe = _BUSYBOX_RE.search(line)
    if probe and probe.group(1).lower() not in ("sh", "ash", "wget", "tftp", "echo", "cat"):
        return f"{probe.group(1)}: applet not found\r\n# ".encode()
    return b"# "


class TelnetHoneypot(BaseHoneypot):
    """Low-interaction Telnet honeypot.

    Performs minimal IAC negotiation, presents a login banner, and
    captures username/password pairs across multiple retry attempts.
    """

    PROTOCOL = "telnet"
    DEFAULT_PORT = 23
    TTL_PROFILE = "linux"

    # ---- connection handler ------------------------------------------------

    async def handle_connection(self, reader, writer, peer):
        banner = self.profile.get("banner", "SwiftTrans Gateway")
        self.profile.get("hostname", "gateway")
        login_prompt = self.profile.get("login_prompt", "login: ")

        # Minimal IAC negotiation
        writer.write(
            b"\xff\xfd\x01"  # IAC DO ECHO
            b"\xff\xfd\x1f"  # IAC DO NAWS
            b"\xff\xfb\x01"  # IAC WILL ECHO
            b"\xff\xfb\x03"  # IAC WILL SGA
        )
        await writer.drain()

        writer.write(f"\r\n{banner}\r\n{login_prompt}".encode())
        await writer.drain()

        max_attempts = 3
        try:
            for attempt in range(max_attempts):
                username_raw = await asyncio.wait_for(reader.readline(), timeout=60)
                username = _sanitize(username_raw.decode(errors="ignore"))

                if attempt > 0 and is_loader_word(username):
                    await self._loader_lines(reader, writer, peer, username)
                    return

                writer.write(b"Password: ")
                await writer.drain()

                password_raw = await asyncio.wait_for(reader.readline(), timeout=60)
                password = _sanitize(password_raw.decode(errors="ignore"))

                phase = "auth" if attempt == 0 else "auth_retry"
                log_event(
                    self.PROTOCOL,
                    peer,
                    {
                        "phase": phase,
                        "username": username,
                        "password": password,
                        "attempt": attempt + 1,
                        "dst_port": self.port,
                    },
                    attack_type="CREDENTIAL_CAPTURE",
                    severity="MEDIUM",
                )

                self.logger.info(
                    "[Telnet] %s:%d auth(%d): %s / %s",
                    peer[0],
                    peer[1],
                    attempt + 1,
                    username,
                    password,
                )

                writer.write(b"\r\nLogin incorrect\r\n")
                await writer.drain()

                if attempt < max_attempts - 1:
                    writer.write(login_prompt.encode())
                    await writer.drain()

        except (TimeoutError, ConnectionError) as exc:  # silent: expected normal client disconnect
            logging.getLogger(__name__).debug("ignored: %s", exc)

    async def _loader_lines(self, reader, writer, peer, first: str) -> None:
        """Store the loader's lines, one event each, until it stops, hangs up or reaches the
        cap. The decoy answers with a prompt and runs nothing; a download line is evidence
        because it was typed, not because anything fetched it."""
        line = first
        for seq in range(1, LOADER_MAX_LINES + 1):
            log_event(
                self.PROTOCOL,
                peer,
                {
                    "phase": "loader",
                    "line": line[:1024],
                    "line_len": len(line),
                    "seq": seq,
                    "loader_word": is_loader_word(line),
                    "rule": "telnet_loader_preamble",
                    "dst_port": self.port,
                },
                attack_type="IOT_ATTACK",
                severity="MEDIUM",
            )
            self.logger.info("[Telnet] %s:%d loader(%d): %s", peer[0], peer[1], seq, line[:80])
            writer.write(loader_reply(line))
            await writer.drain()
            raw = await asyncio.wait_for(reader.readline(), timeout=LOADER_LINE_TIMEOUT)
            if not raw:
                return
            line = _sanitize(raw.decode(errors="ignore"))
            if not line:
                return


if __name__ == "__main__":
    TelnetHoneypot().run()
