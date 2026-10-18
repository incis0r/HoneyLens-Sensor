"""
honeypots/hp_cldap.py — CLDAP (LDAP over UDP 389): record everything, answer almost nothing
===========================================================================================
The same domain controller as ``hp_ldap``, on the transport where answering is dangerous. The
source address of a datagram is whatever its sender wrote, and a 50-byte RootDSE query draws
about 3,000 bytes from a real domain controller: a decoy that answers like one is a reflector
with a victim list it cannot see.

So:

* The only question answered is the netlogon ping (the "is there a domain controller for
  this domain" datagram), and only for the persona's own domain. A ping for another domain
  gets the 14-byte SearchResultDone a real DC sends. The domain a ping names is recorded
  either way: it is the domain the sender is looking for.
* ``HP_CLDAP_REPLIES=0`` turns every reply off: the decoy then only records. That is the
  setting for a sensor on somebody else's network, where no reflection risk is ours to take.
* A reply is sent only while it is at most ``MAX_AMPLIFICATION`` times the request, at most
  ``REPLIES_PER_SOURCE`` times per source address per ``WINDOW``, and ``REPLIES_GLOBAL`` times
  per window for the decoy as a whole.
* A RootDSE or directory search over UDP — the amplification vector — is recorded and never
  answered. So is every other operation, and every datagram that is not LDAP.
* The first datagram of a kind from a source is written at once; what the same source repeats
  during the window is counted and written as one ``repeated_datagrams`` row when the window
  closes. A sender cannot choose the size of the store.

Every row carries ``source_unverified``: on UDP the address is a claim, not an observation.

Run standalone:
    HP_CLDAP_PORT=10389 python -m honeylens.honeypots.hp_cldap
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from honeylens.honeypots import ldap_codec as ber
from honeylens.honeypots._base import log_event
from honeylens.honeypots.hp_ldap import LDAPHoneypot, _Session
from honeylens.honeypots.ics.foreign import guess_foreign, preview

WINDOW = 60.0
REPLIES_PER_SOURCE = 3
REPLIES_GLOBAL = 120
MAX_AMPLIFICATION = 3.0
MAX_WINDOWS = 2048
# Distinct questions from one source that get a row of their own per window. A different
# question is different evidence (the domain a ping names); past this many the rest of the
# window is counted into one overflow record.
MAX_DISTINCT_PER_SOURCE = 16

_PHASES = {
    0x60: "bind_request",
    0x63: "search_request",
    0x66: "modify_request",
    0x68: "add_request",
    0x4A: "delete_request",
    0x6C: "modify_dn_request",
    0x6E: "compare_request",
    0x77: "extended_request",
    0x50: "abandon_request",
    0x42: "unbind_request",
}


class _Window:
    __slots__ = (
        "addr",
        "bytes_total",
        "datagrams",
        "kind",
        "replies_sent",
        "replies_withheld",
        "started",
    )

    def __init__(self, addr: tuple, kind: str, started: float) -> None:
        self.addr = addr
        self.kind = kind
        self.started = started
        self.datagrams = 0  # after the one written at once
        self.bytes_total = 0
        self.replies_sent = 0
        self.replies_withheld = 0


class CLDAPProtocol(asyncio.DatagramProtocol):
    def __init__(self, honeypot: CLDAPHoneypot, clock: Callable[[], float] = time.time) -> None:
        self.hp = honeypot
        self.transport: Any = None
        self._clock = clock
        self.windows: OrderedDict[tuple[str, str, str], _Window] = OrderedDict()  # age order
        self._open_per_source: dict[str, int] = {}
        self._budget: dict[str, list[float]] = {}  # address -> [window start, replies]
        self._global = [0.0, 0]
        self.replies_enabled = os.environ.get("HP_CLDAP_REPLIES", "1").strip().lower() not in (
            "0",
            "false",
            "no",
            "off",
        )

    def connection_made(self, transport) -> None:
        self.transport = transport

    # ---- the reply budget -------------------------------------------------------------------

    def _may_reply(self, address: str, request_len: int, reply_len: int) -> str:
        """ "sent" when a reply of ``reply_len`` may go to ``address`` now, else why not."""
        if not self.replies_enabled:
            return "withheld_disabled"
        if reply_len > MAX_AMPLIFICATION * request_len:
            return "withheld_amplification"
        now = self._clock()
        if now - self._global[0] >= WINDOW:
            self._global = [now, 0]
        if self._global[1] >= REPLIES_GLOBAL:
            return "withheld_rate"
        slot = self._budget.get(address)
        if slot is None or now - slot[0] >= WINDOW:
            if slot is None and len(self._budget) >= MAX_WINDOWS:
                for key in [k for k, v in self._budget.items() if now - v[0] >= WINDOW]:
                    del self._budget[key]
                if len(self._budget) >= MAX_WINDOWS:
                    return "withheld_rate"  # no room to remember this source: say nothing
            slot = self._budget[address] = [now, 0]
        if slot[1] >= REPLIES_PER_SOURCE:
            return "withheld_rate"
        slot[1] += 1
        self._global[1] += 1
        return "sent"

    # ---- one row per source, kind and window ------------------------------------------------

    def flush_due(self) -> None:
        now = self._clock()
        for key in [k for k, w in self.windows.items() if now - w.started >= WINDOW]:
            self._close(key)

    def flush_all(self) -> None:
        for key in list(self.windows):
            self._close(key)

    def _close(self, key: tuple[str, str, str]) -> None:
        window = self.windows.pop(key, None)
        if window is not None:
            left = self._open_per_source.get(key[0], 1) - 1
            if left > 0:
                self._open_per_source[key[0]] = left
            else:
                self._open_per_source.pop(key[0], None)
        if window is None or window.datagrams == 0:
            return
        event = {
            "phase": "repeated_datagrams",
            "kind": window.kind,
            "datagrams": window.datagrams,
            "bytes_total": window.bytes_total,
            "replies_sent": window.replies_sent,
            "replies_withheld": window.replies_withheld,
            "window_seconds": round(self._clock() - window.started, 1),
            **({"distinct_overflow": True} if key[2] == "*" else {}),
            "transport": "udp",
            "source_unverified": True,
            "dst_port": self.hp.port,
            "rule": "cldap_repeated_datagrams",
        }
        log_event(self.hp.PROTOCOL, window.addr, event, attack_type="SCANNER", severity="LOW")

    def _arm(self) -> None:
        try:
            asyncio.get_running_loop().call_later(WINDOW + 0.1, self.flush_due)
        except RuntimeError:
            pass  # no loop (a test, a synchronous caller): closing stays lazy

    # ---- datagrams --------------------------------------------------------------------------

    def _decode(self, data: bytes) -> tuple[str, str, dict, tuple[str, str], bytes | None]:
        """(kind, phase, event fields, verdict, reply or None) for one datagram."""
        tag, body, _ = ber.read_element(data, 0)
        id_tag, id_bytes, offset = ber.read_element(body, 0) if tag == 0x30 else (0, b"", 0)
        op_tag, op_value, offset = ber.read_element(body, offset) if id_tag == 0x02 else (0, b"", 0)
        fields: dict[str, Any]
        if op_tag not in _PHASES:
            fields = {
                "foreign_guess": guess_foreign(data),
                "bytes_seen": len(data),
                "first_bytes_hex": data[:64].hex(),
                "preview": preview(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            return "foreign", "foreign_protocol", fields, ("SCANNER", "LOW"), None
        message_id = ber.read_int(id_bytes)
        phase = _PHASES[op_tag]
        # The question without its message id: a retry is the same question, another domain is not.
        variant = hashlib.sha256(bytes([op_tag]) + op_value).hexdigest()[:16]
        if op_tag == 0x63:
            controls_tag, controls, _ = ber.read_element(body, offset)
            reply: bytes | None
            fields, verdict, reply = self.hp._search(
                message_id, op_value, controls if controls_tag == 0xA0 else b""
            )
            intent = list(fields.get("intent") or [])
            kind = intent[0] if intent else "search"
            if kind != "netlogon_ping":
                # What a DC would send here is the amplification payload. Never built into a
                # reply; the row says the question was asked.
                reply = None
                fields |= {"amplification_probe": True, "entries_returned": 0}
                fields.pop("result_code", None)
            return (
                kind,
                phase,
                {**fields, "message_id": message_id, "_variant": variant},
                verdict,
                reply,
            )
        if op_tag == 0x60:
            fields, verdict, _ = self.hp._bind(_Session(), op_value)
        elif op_tag == 0x77:
            fields, verdict, _ = self.hp._extended(op_value)
        elif op_tag in (0x50, 0x42):
            fields, verdict = {}, ("LDAP_RECON", "LOW")
        else:
            phase, fields, verdict, _ = self.hp._write_or_compare(op_tag, op_value)
        return (
            phase,
            phase,
            {**fields, "message_id": message_id, "_variant": variant},
            verdict,
            None,
        )

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        try:
            self._handle(data, addr)
        except Exception as exc:  # one bad datagram must not take the socket down
            self.hp.logger.debug("datagram from %s not handled: %s", addr[0], exc)

    def _handle(self, data: bytes, addr: tuple) -> None:
        self.flush_due()
        kind, phase, fields, verdict, reply = self._decode(data)
        if reply is None:
            outcome = "withheld_amplification" if fields.get("amplification_probe") else "none"
        else:
            outcome = self._may_reply(addr[0], len(data), len(reply))
            if outcome == "sent" and self.transport is not None:
                self.transport.sendto(reply, addr)

        variant = fields.pop("_variant", "")
        key = (addr[0], kind, variant)
        if (
            key not in self.windows
            and self._open_per_source.get(addr[0], 0) >= MAX_DISTINCT_PER_SOURCE
        ):
            key = (addr[0], kind, "*")
        window = self.windows.get(key)
        if window is not None:
            window.datagrams += 1
            window.bytes_total += len(data)
            window.replies_sent += outcome == "sent"
            window.replies_withheld += outcome.startswith("withheld")
            return
        while len(self.windows) >= MAX_WINDOWS:
            self._close(next(iter(self.windows)))
        self.windows[key] = _Window(addr, kind, self._clock())
        self._open_per_source[addr[0]] = self._open_per_source.get(addr[0], 0) + 1
        self._arm()
        event = {
            "phase": phase,
            "transport": "udp",
            "source_unverified": True,
            "dst_port": self.hp.port,
            "rule": f"cldap_{phase}",
            "request_len": len(data),
            "reply": outcome,
            "reply_len": len(reply) if reply is not None and outcome == "sent" else 0,
            **{k: v for k, v in fields.items() if v is not None},
        }
        log_event(
            self.hp.PROTOCOL,
            addr,
            event,
            attack_type=verdict[0],
            severity=verdict[1],
            raw=data or None,
        )


class CLDAPHoneypot(LDAPHoneypot):
    PROTOCOL = "cldap"
    PROFILE_NAME = "ldap"
    DEFAULT_PORT = 389

    def run(self):
        logging.basicConfig(
            level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        )
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        transport, protocol = loop.run_until_complete(
            loop.create_datagram_endpoint(
                lambda: CLDAPProtocol(self), local_addr=("0.0.0.0", self.port)
            )
        )
        self.logger.info("CLDAP honeypot listening on 0.0.0.0:%d (UDP)", self.port)
        try:
            loop.run_forever()
        except KeyboardInterrupt:
            self.logger.info("Shutting down CLDAP honeypot")
        finally:
            protocol.flush_all()
            transport.close()
            loop.close()


if __name__ == "__main__":
    CLDAPHoneypot().run()
