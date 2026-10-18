"""What an industrial decoy does with a stream that is not its protocol.

One rule for the whole family: a stream that fails the decoy's own recognition is recorded
once, as ``foreign_on_ics_port`` with ``ics: False`` (so it stays out of ``ics_events``) and the
verdict ``SCANNER``/LOW, and is never parsed. A public port collects HTTP, TLS, RDP and SMB
whatever service it claims; a decoy that parses those as frames invents industrial events, and
one that drops them keeps no evidence that anything arrived.

The helpers build the event and leave the write to the caller, so each decoy logs under its
own name through its own ``log_event``.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from collections import OrderedDict
from collections.abc import Callable
from datetime import UTC, datetime

FOREIGN_VERDICT = ("SCANNER", "LOW")
DESYNC_VERDICT = ("ICS_RECON", "LOW")

# How much of a foreign stream is read after the bytes that failed recognition, and how long
# the decoy waits for it. Enough for a request line and headers or a ClientHello.
FOREIGN_READ = 4096
FOREIGN_WAIT = 2.0

_PREVIEW_CHARS = 200
_FIRST_BYTES = 64

_HTTP_START = re.compile(rb"[A-Za-z]{3,10} \S+ HTTP/\d", re.DOTALL)


def guess_foreign(data: bytes) -> str:
    """Name what a stream most likely is, from its first bytes. A label for the analyst, not
    a parser: ``text``, ``binary`` and ``empty`` are honest answers."""
    if not data:
        return "empty"
    if len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03:
        return "tls"
    if _HTTP_START.match(data) or data.startswith(b"PRI * HTTP/2"):
        return "http"
    if data.startswith(b"SSH-"):
        return "ssh"
    if data.startswith(b"fox ") or b"fox.version" in data[:256]:
        return "fox"
    if data[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "smb"
    if data[:2] == b"\x03\x00":
        # TPKT carries both ISO transport (S7, MMS) and RDP. An RDP client says so in the
        # connection request: a routing cookie, or an RDP negotiation request (type 1,
        # length 8) as the last eight bytes.
        if b"Cookie: mstshash=" in data[:128] or (
            len(data) >= 19 and data[5] == 0xE0 and data[-8] == 0x01 and data[-6:-4] == b"\x08\x00"
        ):
            return "rdp"
        return "tpkt"
    head = data[:256]
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    return "text" if printable / len(head) > 0.9 else "binary"


def preview(data: bytes) -> str:
    """The first bytes as text, every non-printable byte a dot."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:_PREVIEW_CHARS])


async def read_rest(reader, consumed: bytes) -> bytes:
    """``consumed`` plus whatever the peer has already sent; never raises."""
    try:
        rest = await asyncio.wait_for(reader.read(FOREIGN_READ), timeout=FOREIGN_WAIT)
    except (TimeoutError, ConnectionError, OSError):
        rest = b""
    return consumed + rest


def _evidence(port: int, data: bytes, defect: str) -> dict:
    return {
        "dst_port": port,
        "defect": defect,
        "foreign_protocol": guess_foreign(data),
        "client_bytes": len(data),
        "preview": preview(data),
        "first_bytes_hex": data[:_FIRST_BYTES].hex(),
    }


# The same record for a decoy outside the industrial family (memcached, rsync, PostgreSQL).
FOREIGN_PHASE = "foreign_protocol"


def foreign_event(
    port: int, data: bytes, label: str, defect: str, phase: str = "foreign_on_ics_port"
) -> dict:
    """The event for a stream that never was ``label``. Log it with ``FOREIGN_VERDICT``."""
    event = _evidence(port, data, defect)
    guess = event["foreign_protocol"]
    event.update(
        phase=phase,
        ics=False,
        rule=f"not {label}: {guess}",
        payload=f"non-{label} traffic on port {port}: {guess}, {len(data)} bytes",
    )
    return event


def desync_event(
    port: int, data: bytes, label: str, defect: str, frames: int, phase: str = "ics_desync"
) -> dict:
    """The event for a peer that framed ``label`` correctly ``frames`` times and then stopped:
    a fuzzer or a broken client. Log it with ``DESYNC_VERDICT``."""
    event = _evidence(port, data, defect)
    event.update(
        phase=phase,
        frames_before=frames,
        rule="malformed frame after a valid session",
        payload=f"{label} framing lost after {frames} frame(s): {defect}",
    )
    return event


# --- Datagrams -----------------------------------------------------------------------------
# UDP has no connection to hang one record on, and a datagram costs its sender nothing, so
# "one row per unrecognised datagram" lets the sender choose the size of the store (measured
# 2026-11-21: 16 empty datagrams from one address, 16 rows). The unit is the source in a window.

FOREIGN_WINDOW = 60.0
# Open windows kept at once. When the table is full the oldest window is flushed — written,
# not discarded — so the bound costs an earlier follow-up record and never a count.
FOREIGN_MAX_SOURCES = 1024
# Distinct openers remembered per window, for ``distinct_first_bytes``. A count that reaches
# the cap is reported as saturated rather than left looking exact.
DISTINCT_OPENERS_CAP = 256
_OPENER_BYTES = 16
# Distinct datagrams whose own bytes the follow-up record keeps: half are the first distinct
# ones of the window, half the most recent. Counting a datagram is not
# evidence of what it was: a sender who opens with noise and sends the datagram that matters
# inside the same window must not get it reduced to "+1". Past this many distinct openers the
# record says how many datagrams it could not show.
FOREIGN_SAMPLES = 8

Emit = Callable[[tuple, dict, bytes | None], object]


class _Window:
    __slots__ = (
        "addr",
        "bytes_total",
        "datagrams",
        "defect",
        "openers",
        "recent",
        "sample",
        "samples",
        "started",
    )

    def __init__(self, addr: tuple, started: float) -> None:
        self.addr = addr
        self.started = started
        self.datagrams = 0  # counted here, i.e. after the one written at once
        self.bytes_total = 0
        self.openers: set[bytes] = set()
        self.sample: bytes | None = None
        self.defect = ""
        # digest of the whole datagram -> [compact evidence, count]: the first distinct
        # datagrams, and a ring of the most recent distinct ones
        self.samples: dict[bytes, list] = {}
        self.recent: OrderedDict[bytes, list] = OrderedDict()


class ForeignDatagrams:
    """Accounting for the datagrams a UDP decoy does not recognise, per source address.

    The first one from a source is emitted at once as a plain ``foreign_event``: the evidence
    exists the moment it arrives. What the same address sends during the next ``window``
    seconds — from any source port — is counted, and emitted as one follow-up record when the
    window closes. A window closes when its time is up (a timer on the running event loop, and
    again lazily on every call, so it also works without a loop), when the table is full and
    it is the oldest, or at shutdown. Every datagram ends up in exactly one record.
    """

    def __init__(
        self,
        port: int,
        label: str,
        emit: Emit,
        *,
        window: float = FOREIGN_WINDOW,
        max_sources: int = FOREIGN_MAX_SOURCES,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.port = port
        self.label = label
        self._emit = emit
        self.window = window
        self.max_sources = max_sources
        self._clock = clock
        self._open: dict[str, _Window] = {}  # insertion order is age order

    def __len__(self) -> int:
        return len(self._open)

    def seen(self, addr: tuple, data: bytes, defect: str) -> None:
        """Account for one unrecognised datagram from ``addr``."""
        self.flush_due()
        key = addr[0]
        open_window = self._open.get(key)
        if open_window is None:
            while len(self._open) >= self.max_sources:
                self._close(next(iter(self._open)))
            self._open[key] = _Window(addr, self._clock())
            self._emit(addr, foreign_event(self.port, data, self.label, defect), data or None)
            self._arm(key)
            return
        if open_window.sample is None:
            open_window.sample, open_window.defect = data, defect
        open_window.datagrams += 1
        open_window.bytes_total += len(data)
        opener = bytes(data[:_OPENER_BYTES])
        if len(open_window.openers) < DISTINCT_OPENERS_CAP:
            open_window.openers.add(opener)
        # A sample is one datagram, identified by all of its bytes: two payloads behind the
        # same header are two samples. The first distinct ones fill ``samples``; after that
        # the most recent distinct ones rotate through ``recent``, so noise sent first cannot
        # crowd out what is sent last.
        digest = hashlib.sha256(data).digest()
        first, recent = open_window.samples, open_window.recent
        if digest in first:
            first[digest][1] += 1
        elif digest in recent:
            recent[digest][1] += 1
            recent.move_to_end(digest)
        else:
            # Kept in its compact form, never as the datagram: a window must not hold
            # eight 64 KB payloads for a minute because a sender chose to send them.
            evidence = _evidence(self.port, data, defect)
            del evidence["dst_port"]
            evidence["sha256"] = digest.hex()
            if len(first) < FOREIGN_SAMPLES - FOREIGN_SAMPLES // 2:
                first[digest] = [evidence, 1]
            else:
                if len(recent) >= FOREIGN_SAMPLES // 2:
                    recent.popitem(last=False)
                recent[digest] = [evidence, 1]

    def flush_due(self) -> None:
        """Close every window whose time is up."""
        now = self._clock()
        for key in [k for k, w in self._open.items() if now - w.started >= self.window]:
            self._close(key)

    def flush_all(self) -> None:
        """Close every window. For shutdown: nothing counted may be left behind."""
        for key in list(self._open):
            self._close(key)

    def _arm(self, key: str) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return  # no loop (a test, a synchronous caller): closing stays lazy
        loop.call_later(self.window, self.flush_due)

    def _close(self, key: str) -> None:
        window = self._open.pop(key, None)
        if window is None or window.datagrams == 0 or window.sample is None:
            return
        end = self._clock()
        event = foreign_event(self.port, window.sample, self.label, window.defect)
        distinct = len(window.openers)
        samples = []
        for evidence, count in (*window.samples.values(), *window.recent.values()):
            samples.append({**evidence, "datagrams": count})
        event.update(
            samples=samples,
            samples_omitted_datagrams=window.datagrams - sum(s["datagrams"] for s in samples),
            aggregated=True,
            datagrams=window.datagrams,
            bytes_total=window.bytes_total,
            distinct_first_bytes=distinct,
            window_start=datetime.fromtimestamp(window.started, UTC).isoformat(),
            window_end=datetime.fromtimestamp(end, UTC).isoformat(),
            window_seconds=round(self.window),
            payload=(
                f"{window.datagrams} more non-{self.label} datagram(s) on port {self.port} "
                f"from this source in {round(end - window.started)} s: "
                f"{event['foreign_protocol']}, {window.bytes_total} bytes"
            ),
        )
        if distinct >= DISTINCT_OPENERS_CAP:
            event["distinct_first_bytes_saturated"] = True
        self._emit(window.addr, event, window.sample or None)
