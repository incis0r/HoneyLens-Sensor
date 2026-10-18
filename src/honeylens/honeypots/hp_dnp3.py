#!/usr/bin/env python3
"""
honeypots/hp_dnp3.py — DNP3 (Distributed Network Protocol 3) Honeypot
======================================================================
Simulates a DNP3 outstation (RTU/RTAC). Responds to application-layer
requests and logs all ICS-relevant events.

Run: python -m honeypots.hp_dnp3
Service: sensor-hp-dnp3 (port 20000)
"""

from __future__ import annotations

import asyncio
import struct
import time
from collections import Counter

from honeylens.honeypots._base import BaseHoneypot, log_event
from honeylens.honeypots.body_capture import MAX_RAW_EVENT_BYTES
from honeylens.honeypots.ics.base import frame_hex
from honeylens.honeypots.ics.foreign import (
    DESYNC_VERDICT,
    FOREIGN_VERDICT,
    desync_event,
    foreign_event,
    read_rest,
)
from honeylens.honeypots.ics.verdict import verdict_for
from honeylens.ics import decode
from honeylens.ics.dnp3 import function_name, header_crc_ok, link_function_name

# ---------------------------------------------------------------------------
# DNP3 constants
# ---------------------------------------------------------------------------
DNP3_START = b"\x05\x64"
DL_HEADER_SIZE = 10  # start(2) + length(1) + control(1) + dst(2) + src(2) + crc(2)
# The length field counts control + destination + source (5) and the user data (0..250).
MIN_DL_LENGTH = 5


def check_link(header: bytes) -> str | None:
    """Why these ten bytes are not a DNP3 data link header, or ``None`` when they are one.

    The header CRC is deliberately not part of the answer: scanners send bad CRCs, the
    decoder reports rather than enforces it, and the decoy records it as ``header_crc_ok``.
    """
    if len(header) < DL_HEADER_SIZE:
        return f"{len(header)} byte(s) is not a data link header"
    if header[0:2] != DNP3_START:
        return f"the start bytes are 0x{header[0:2].hex()}, not 0x0564"
    if header[2] < MIN_DL_LENGTH:
        return f"length {header[2]} is below {MIN_DL_LENGTH}, the control and address bytes"
    return None


# CRC-16/DNP lookup table (polynomial 0x3D65, reflected)
_CRC_TABLE: list[int] = []


def _init_crc_table():
    poly = 0xA6BC  # reflected 0x3D65
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
        _CRC_TABLE.append(crc & 0xFFFF)


_init_crc_table()


def _crc16_dnp(data: bytes) -> int:
    """Compute CRC-16/DNP over *data*."""
    crc = 0x0000
    for b in data:
        crc = (_CRC_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)) & 0xFFFF
    return crc ^ 0xFFFF


def _build_dl_frame(length: int, control: int, dst: int, src: int, payload: bytes) -> bytes:
    """Build a complete Data Link Layer frame with CRC blocks."""
    # start(2) + length(1) + control(1) + dst(2 LE) + src(2 LE); addresses are unsigned.
    header = struct.pack("<2sBBHH", DNP3_START, length, control, dst, src)
    hdr_crc = _crc16_dnp(header)
    frame = header + struct.pack("<H", hdr_crc)

    # Payload is split into 16-byte blocks, each followed by a 2-byte CRC
    offset = 0
    while offset < len(payload):
        block = payload[offset : offset + 16]
        block_crc = _crc16_dnp(block)
        frame += block + struct.pack("<H", block_crc)
        offset += 16

    return frame


# ---------------------------------------------------------------------------
# Link-layer requests: what an outstation answers
# ---------------------------------------------------------------------------
_PRM = 0x40
_LINK_REPLY = {
    0x09: 0x0B,  # Request Link Status -> Link Status
    0x00: 0x00,  # Reset Link States   -> ACK
    0x02: 0x00,  # Test Link States    -> ACK
}
# Unconfirmed User Data from the outstation: DIR 0, PRM 1, function 4.
OUTSTATION_USER_DATA = 0x44


def link_reply(control: int, dst: int, src: int, station: int, crc_ok: bool) -> bytes | None:
    """The data link frame an outstation at ``station`` sends back to a link-layer request,
    or ``None`` when it sends nothing.

    An outstation answers only a primary frame addressed to itself whose header CRC holds.
    A frame for another address is not its business, broadcast (0xFFFD-0xFFFF) is never
    acknowledged, and a frame with a bad CRC is dropped as line noise — answering any of
    those is how a decoy gives itself away to the tool it wants to keep talking.
    """
    if not crc_ok or dst != station or not control & _PRM:
        return None
    reply_control = _LINK_REPLY.get(control & 0x0F)
    if reply_control is None:
        return None
    return _build_dl_frame(MIN_DL_LENGTH, reply_control, src, station, b"")


# ---------------------------------------------------------------------------
# Link-layer frames on one connection are one record
# ---------------------------------------------------------------------------
# Measured 2026-11-21: three senders put a 100 x 100 matrix of address pairs — 10,000
# link-status frames in about three seconds — down one connection, and one row per frame
# made 30,825 rows in fifteen hours on a decoy that had held nine. The observation is "this
# address swept us", so that is the record.
#
# The two bounds only decide how a record is *split*; every frame is counted in exactly one
# record, and a split record says so (``sweep_part``, ``flush_reason``).
#   * frames: 65,536 is one full pass over the 16-bit address space, the largest sweep that
#     is a single thing. It also bounds the two address sets at 64 Ki integers each.
#   * seconds: a record nobody has flushed is evidence nobody can see. The base class ends a
#     connection after CONNECTION_TIMEOUT (120 s), so 60 s puts a slow sweep's first half in
#     the store while it is still running, and the measured sweeps (3 s and 16 s) stay whole.
SWEEP_MAX_FRAMES = 65_536
SWEEP_MAX_SECONDS = 60.0


def _now() -> float:
    return time.monotonic()


class LinkSweep:
    """The link-layer-only frames of one connection, accumulated until something flushes them."""

    def __init__(self) -> None:
        self.part = 0
        self.verdict: tuple[str | None, str | None] = (None, None)
        self._reset()

    def _reset(self) -> None:
        self.frames = 0
        self.functions: Counter[str] = Counter()
        self.dst: set[int] = set()
        self.src: set[int] = set()
        self.answered = 0
        self.crc_bad = 0
        self.first: dict | None = None
        self.first_wire = b""
        self.last_wire = b""
        self.started = 0.0
        self.last_seen = 0.0

    def expired(self, now: float) -> bool:
        return self.frames > 0 and now - self.started > SWEEP_MAX_SECONDS

    def full(self) -> bool:
        return self.frames >= SWEEP_MAX_FRAMES

    def add(
        self,
        link: dict,
        name: str,
        wire: bytes,
        verdict: tuple[str | None, str | None],
        answered: bool,
        now: float,
    ) -> None:
        if self.frames == 0:
            # The record is judged as its first frame is: link-layer frames carry no
            # operation, so they all mean discovery.
            self.first, self.first_wire, self.started, self.verdict = link, wire, now, verdict
        self.frames += 1
        self.functions[name] += 1
        self.dst.add(link["dl_dst"])
        self.src.add(link["dl_src"])
        self.answered += answered
        self.crc_bad += not link["header_crc_ok"]
        self.last_wire, self.last_seen = wire, now

    def take(self, reason: str) -> dict | None:
        """The event for what has accumulated, or ``None`` when nothing has. Empties the sweep."""
        if self.frames == 0 or self.first is None:
            return None
        first, station = self.first, self.first["station_address"]
        top = self.functions.most_common(1)[0][0]
        if self.frames == 1 and self.part == 0:
            # One link frame is a probe, not a sweep: the row keeps the shape it had.
            event = {
                **first,
                "phase": "dnp3_link",
                "rule": top,
                "payload": (
                    f"link control=0x{first['dl_control']:02X} ({top}) "
                    f"dst_addr={first['dl_dst']} src_addr={first['dl_src']} user_data=0"
                ),
                "answered": self.answered,
            }
        else:
            self.part += 1
            dst_lo, dst_hi, src_lo, src_hi = (
                min(self.dst),
                max(self.dst),
                min(self.src),
                max(self.src),
            )
            event = {
                **first,
                "phase": "dnp3_link_sweep",
                "rule": f"link sweep: {top}",
                "payload": (
                    f"{self.frames} link frame(s) ({top}) dst_addr={dst_lo}-{dst_hi} "
                    f"({len(self.dst)} distinct) src_addr={src_lo}-{src_hi} "
                    f"({len(self.src)} distinct) answered={self.answered}"
                ),
                "frames": self.frames,
                "link_functions": dict(self.functions),
                "dst_min": dst_lo,
                "dst_max": dst_hi,
                "dst_distinct": len(self.dst),
                "dst_contiguous": len(self.dst) == dst_hi - dst_lo + 1,
                "src_min": src_lo,
                "src_max": src_hi,
                "src_distinct": len(self.src),
                "src_contiguous": len(self.src) == src_hi - src_lo + 1,
                "own_address_hit": station in self.dst,
                "answered": self.answered,
                "crc_bad": self.crc_bad,
                "first_frame_hex": frame_hex(self.first_wire),
                "last_frame_hex": frame_hex(self.last_wire),
                "duration_ms": max(0, round((self.last_seen - self.started) * 1000)),
                "sweep_part": self.part,
                "flush_reason": reason,
            }
        self._reset()
        return event


class DNP3Honeypot(BaseHoneypot):
    PROTOCOL = "dnp3"
    DEFAULT_PORT = 20000
    TTL_PROFILE = "plc"
    CONNECTION_TIMEOUT = 120

    def __init__(self):
        super().__init__()
        p = self.profile
        self.device_name = p.get("device_name", "SEL-3530 RTAC")
        self.vendor = p.get("vendor", "Schweitzer Engineering")
        self.firmware = p.get("firmware", "R136-V0")
        self.station_address = p.get("station_address", 10)

    # ------------------------------------------------------------------
    # Application-layer response builders
    # ------------------------------------------------------------------

    @staticmethod
    def _app_response(
        fc: int, seq: int, iin1: int = 0x80, iin2: int = 0x00, objects: bytes = b""
    ) -> bytes:
        """Build an application-layer response.

        *iin1* defaults to 0x80 (device restart bit set).
        """
        # Application control: FIR=1 FIN=1 CON=0 UNS=0 SEQ=seq
        app_ctrl = 0xC0 | (seq & 0x0F)
        # Response function code = 0x81
        return bytes([app_ctrl, 0x81, iin1, iin2]) + objects

    # ------------------------------------------------------------------
    # Connection handler
    # ------------------------------------------------------------------

    async def _read(self, reader, n: int, wait: float) -> tuple[bytes, bool]:
        """``n`` bytes and True, or what arrived before the stream ended and False. On a
        timeout the bytes stay in the reader, where ``read_rest`` finds them."""
        try:
            return await asyncio.wait_for(reader.readexactly(n), timeout=wait), True
        except asyncio.IncompleteReadError as exc:
            return bytes(exc.partial), False
        except TimeoutError:
            return b"", False

    def _flush(self, peer, sweep: LinkSweep, reason: str) -> None:
        """Write what the sweep has accumulated, if anything. Synchronous on purpose: it runs
        in ``finally``, where a cancelled handler may not await."""
        verdict = sweep.verdict
        event = sweep.take(reason)
        if event is None:
            return
        log_event(self.PROTOCOL, peer, event, *verdict)
        self.logger.info("[DNP3] %s %s", peer[0], event["payload"])

    async def _not_dnp3(
        self, reader, peer, consumed: bytes, defect: str, frames: int, sweep: LinkSweep
    ):
        """One event for a stream that is not (or is no longer) DNP3, then nothing more."""
        data = await read_rest(reader, consumed)
        # The link frames before the break come first; a peer that simply hung up between
        # frames ended its sweep, it did not lose framing.
        self._flush(peer, sweep, "stream_lost" if data else "connection_end")
        if not data:
            return  # the peer connected and left, or an idle session timed out
        if frames == 0:
            event, verdict = foreign_event(self.port, data, "DNP3", defect), FOREIGN_VERDICT
        else:
            event, verdict = desync_event(self.port, data, "DNP3", defect, frames), DESYNC_VERDICT
        log_event(self.PROTOCOL, peer, event, *verdict, raw=data[:MAX_RAW_EVENT_BYTES])
        self.logger.info("[DNP3] %s not DNP3 (%s): %s", peer[0], event["foreign_protocol"], defect)

    async def handle_connection(self, reader, writer, peer):
        self.logger.info("[DNP3] Connection from %s:%d", peer[0], peer[1])

        frames = 0
        sweep = LinkSweep()
        try:
            while True:
                # ---- Read Data Link Layer header (10 bytes) ----
                header, whole = await self._read(reader, DL_HEADER_SIZE, 60)
                if not whole:
                    await self._not_dnp3(
                        reader,
                        peer,
                        header,
                        "the stream ended inside the data link header",
                        frames,
                        sweep,
                    )
                    return
                defect = check_link(header)
                if defect:
                    await self._not_dnp3(reader, peer, header, defect, frames, sweep)
                    return

                dl_length = header[2]
                dl_control = header[3]
                dl_dst = struct.unpack("<H", header[4:6])[0]
                dl_src = struct.unpack("<H", header[6:8])[0]

                # Payload length: dl_length includes control + dst(2) + src(2) = 5
                payload_len = dl_length - MIN_DL_LENGTH

                # Read payload blocks: each 16-byte block has 2-byte CRC appended
                raw_payload = b""
                wire = bytes(header)  # the frame as it arrived, block CRCs included
                remaining = payload_len
                while remaining > 0:
                    block_size = min(remaining, 16)
                    # Read block data + 2-byte CRC
                    block_data, whole = await self._read(reader, block_size + 2, 30)
                    wire += block_data
                    if not whole:
                        cut = f"the stream ended inside {payload_len} byte(s) of user data"
                        await self._not_dnp3(reader, peer, wire, cut, frames, sweep)
                        return
                    raw_payload += block_data[:block_size]  # strip CRC
                    remaining -= block_size
                frames += 1

                # What the frame means, and so how it is judged, comes from the decoder:
                # this decoy keeps no function-code table.
                decoded = decode(self.PROTOCOL, wire)
                attack_type, severity = verdict_for(decoded)
                link = {
                    "dst_port": self.port,
                    "dl_dst": dl_dst,
                    "dl_src": dl_src,
                    "dl_control": dl_control,
                    "header_crc_ok": header_crc_ok(header),
                    "frame_hex": frame_hex(wire),
                    "station_address": self.station_address,
                }

                # ---- A frame with no user data: the link layer on its own ----
                # Link status, reset link, test link: how DNP3 is discovered and how a sweep
                # looks. Answered when it is addressed to this outstation, and accumulated —
                # one connection's link frames are one record, not one row each.
                if not raw_payload:
                    now = _now()
                    if sweep.expired(now):
                        self._flush(peer, sweep, "time_bound")
                    reply = link_reply(
                        dl_control, dl_dst, dl_src, self.station_address, link["header_crc_ok"]
                    )
                    if reply:
                        writer.write(reply)
                        await writer.drain()
                    sweep.add(
                        link,
                        link_function_name(dl_control),
                        wire,
                        (attack_type, severity),
                        reply is not None,
                        now,
                    )
                    if sweep.full():
                        self._flush(peer, sweep, "frame_bound")
                    continue

                # Anything with user data is its own row, after the link frames before it.
                self._flush(peer, sweep, "application_frame")

                # ---- User data too short to hold an application header ----
                # It is DNP3 and it is evidence, so it is a row; there is nothing to answer.
                if len(raw_payload) < 3:
                    link_name = link_function_name(dl_control)
                    event_data = {
                        **link,
                        "phase": "dnp3_link",
                        "rule": link_name,
                        "payload": (
                            f"link control=0x{dl_control:02X} ({link_name}) "
                            f"dst_addr={dl_dst} src_addr={dl_src} user_data={len(raw_payload)}"
                        ),
                    }
                    log_event(self.PROTOCOL, peer, event_data, attack_type, severity)
                    self.logger.info(
                        "[DNP3] %s link %s dst=%d src=%d", peer[0], link_name, dl_dst, dl_src
                    )
                    continue

                # ---- Transport Layer ----
                transport_hdr = raw_payload[0]
                # FIN bit = 0x80, FIR bit = 0x40, sequence = 0x3F
                tp_seq = transport_hdr & 0x3F

                # ---- Application Layer ----
                app_data = raw_payload[1:]
                app_ctrl = app_data[0]
                app_seq = app_ctrl & 0x0F
                fc = app_data[1]
                app_objects = app_data[2:]

                fc_name = function_name(fc) or f"FC_{fc}"

                event_data = {
                    **link,
                    "phase": "dnp3_request",
                    "rule": fc_name,
                    "payload": (f"FC=0x{fc:02X} ({fc_name}) dst_addr={dl_dst} src_addr={dl_src}"),
                    "fc": fc,
                    "fc_name": fc_name,
                    # app_objects_hex starts after the function code; frame_hex is the frame
                    # the decoder reads (data link header, then CRC-interleaved blocks).
                    "app_objects_hex": app_objects.hex() if app_objects else "",
                }
                if decoded.code is None and decoded.tail_reason:
                    # The decoder did not place an application layer (a continuation
                    # segment, a secondary frame): the byte in ``fc`` is not a function code.
                    event_data["decode_note"] = decoded.tail_reason

                log_event(self.PROTOCOL, peer, event_data, attack_type, severity)

                if severity in ("CRITICAL", "HIGH"):
                    self.logger.warning(
                        "[DNP3] %s %s FC=0x%02X (%s) dst=%d src=%d",
                        peer[0],
                        severity,
                        fc,
                        fc_name,
                        dl_dst,
                        dl_src,
                    )
                else:
                    self.logger.info(
                        "[DNP3] %s FC=0x%02X (%s) dst=%d src=%d",
                        peer[0],
                        fc,
                        fc_name,
                        dl_dst,
                        dl_src,
                    )

                # ---- Build response ----
                if fc == 0x00:
                    # Confirm — no response needed
                    continue

                resp_objects = b""
                iin1 = 0x80  # restart bit
                iin2 = 0x00

                if fc in (0x0D, 0x0E):
                    # Cold/Warm restart — respond with time delay object
                    # g51v1: Time Delay Fine — Object header + 2-byte ms value
                    resp_objects = bytes(
                        [
                            0x34,
                            0x02,  # group 52, variation 2 (Time Delay Fine)
                            0x07,
                            0x01,  # qualifier 0x07 (1-byte count), count 1
                            0xE8,
                            0x03,  # 1000 ms delay (little-endian)
                        ]
                    )

                app_resp = self._app_response(fc, app_seq, iin1, iin2, resp_objects)

                # Transport layer: FIN=1 FIR=1 SEQ=tp_seq
                transport_byte = 0xC0 | (tp_seq & 0x3F)
                tp_payload = bytes([transport_byte]) + app_resp

                # Data link: respond with src/dst swapped
                # DL length = 5 (ctrl+dst+src) + len(tp_payload)
                resp_dl_length = 5 + len(tp_payload)
                # Unconfirmed user data from the outstation. Control 0x00 would be a
                # secondary ACK, under which a master's link layer discards the user data.
                resp_dl_control = OUTSTATION_USER_DATA

                frame = _build_dl_frame(
                    resp_dl_length,
                    resp_dl_control,
                    dl_src,
                    self.station_address,
                    tp_payload,
                )
                writer.write(frame)
                await writer.drain()

        except (TimeoutError, ConnectionError):
            pass  # silent: expected normal client disconnect
        finally:
            # Also reached when the base class cancels the handler at CONNECTION_TIMEOUT:
            # the frames counted so far are evidence and must not go with the task.
            self._flush(peer, sweep, "connection_end")


if __name__ == "__main__":
    DNP3Honeypot().run()
