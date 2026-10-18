"""Shared helpers for the ICS honeypot family — classification taxonomy,
device-profile access, and TPKT/COTP (RFC 1006 / ISO 8073) framing."""

from __future__ import annotations

import struct

# kind -> (attack_type, severity). Uppercase to match the rest of the ICS vocabulary
# (verdict.py's ICS_RECON / MODBUS_RECON and the classifier's ICS_ATTACK) and the fleet-wide
# upper-snake convention for attack_types. The four kinds stay distinct — enumeration / recon /
# write / command carry more meaning than a single ICS_RECON. Historical rows written before
# 2026-12-08 carry the former lowercase spellings; the attack-type drill-down matches a
# candidate set (name / upper / lower), so both reach the same events — see
# routes.classifier._attack_type_candidates and tests/test_attack_type_routes.py.
_TAXONOMY = {
    "enumeration": ("ICS_ENUMERATION", "LOW"),
    "recon": ("ICS_RECON_FUNCTION_CODE", "MEDIUM"),
    "write": ("ICS_WRITE_ATTEMPT", "HIGH"),
    "command": ("ICS_COMMAND_WITH_INTENT", "CRITICAL"),
}


# The most bytes of one received frame a decoy keeps in an event's metadata. Industrial
# request frames are tens of bytes; 1 KiB covers every header the decoders read and bounds a
# scanner that sends a megabyte. Hex doubles it, so the metadata stays under ~2 KiB per frame.
FRAME_CAP = 1024


def frame_hex(data: bytes) -> str:
    """The frame exactly as it arrived on the wire, as hex, cut to ``FRAME_CAP`` bytes.

    Every ICS decoy stores its frame under ``frame_hex`` in this shape (the first byte the
    peer sent, not the first byte the decoy chose to keep) because ``honeylens.ics`` decodes
    what the wire carried. A decoy that stores a slice after its own parse stores a shape no
    decoder reads.
    """
    return bytes(data[:FRAME_CAP]).hex()


def classify(kind: str):
    """Map an interaction kind to (attack_type, severity)."""
    return _TAXONOMY.get(kind, _TAXONOMY["enumeration"])


# --- TPKT (RFC 1006) ---
def pack_tpkt(payload: bytes) -> bytes:
    return b"\x03\x00" + struct.pack(">H", len(payload) + 4) + payload


def check_tpkt(head: bytes) -> str | None:
    """Why four bytes are not a TPKT header, or ``None`` when they are one.

    RFC 1006: version 3, a reserved zero, then the packet length including these four bytes.
    The shortest packet that carries a TPDU is seven bytes (a COTP data header).
    """
    if len(head) < 4:
        return f"{len(head)} byte(s) are not a 4-byte TPKT header"
    if head[0] != 0x03:
        return f"TPKT version is 0x{head[0]:02x}, not 3"
    if head[1] != 0x00:
        return f"the TPKT reserved byte is 0x{head[1]:02x}, not 0"
    total = (head[2] << 8) | head[3]
    if total < 7:
        return f"TPKT length {total} is too short to carry a TPDU"
    return None


def parse_tpkt(buf: bytes):
    """Return (payload, rest). Raises ValueError on a malformed/short header."""
    if len(buf) < 4 or buf[0] != 0x03:
        raise ValueError("not a TPKT")
    total = struct.unpack(">H", buf[2:4])[0]
    if total < 4 or len(buf) < total:
        raise ValueError("short TPKT")
    return buf[4:total], buf[total:]


# --- COTP (ISO 8073) ---
def cotp_connection_confirm(cr: bytes) -> bytes:
    """Build a COTP CC echoing the CR's src-ref as the CC dst-ref."""
    # CR layout after TPKT: len(1), 0xE0, dst-ref(2), src-ref(2), class(1), [params]
    src_ref = cr[4:6] if len(cr) >= 6 else b"\x00\x01"
    body = bytes([0xD0]) + src_ref + b"\x00\x01" + b"\x00"  # CC, dst=src_ref, src=1, class0
    return bytes([len(body)]) + body


def cotp_data(payload: bytes) -> bytes:
    """Wrap payload in a COTP DT TPDU (EOT set)."""
    return bytes([0x02, 0xF0, 0x80]) + payload


def cotp_dt_payload(tpdu: bytes):
    """Return the payload of a COTP DT TPDU, or None if not a DT."""
    if len(tpdu) >= 3 and tpdu[1] == 0xF0:
        return tpdu[3:]
    return None
