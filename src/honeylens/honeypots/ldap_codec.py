"""BER, LDAP and NTLM pieces of the LDAP decoy: decoding what arrived, encoding what goes back.

Everything here is pure (bytes in, values out) and must never raise on hostile input: a decoder
that throws on a malformed filter turns the most interesting request of the day into a closed
connection with no row. Truncated elements decode to what is there; nesting is bounded.
"""

from __future__ import annotations

import struct
import time

MAX_FILTER_DEPTH = 32
MAX_FILTER_TEXT = 4096
MAX_LIST_ITEMS = 256
MAX_STRING = 1024

# ---- BER ------------------------------------------------------------------------------------


def read_element(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """One TLV at ``offset``: (tag, value, next offset). At or past the end: (0, b"", offset).
    A length that runs past the buffer yields the bytes that exist."""
    if offset >= len(data):
        return 0, b"", offset
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        return tag, b"", offset
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            return tag, b"", len(data)
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = min(offset + length, len(data))
    return tag, data[offset:end], end


def children(data: bytes, limit: int = MAX_LIST_ITEMS) -> list[tuple[int, bytes]]:
    """The elements of a constructed value, at most ``limit`` of them."""
    out: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data) and len(out) < limit:
        tag, value, new_offset = read_element(data, offset)
        if new_offset <= offset:
            break
        out.append((tag, value))
        offset = new_offset
    return out


def encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def wrap(tag: int, value: bytes = b"") -> bytes:
    return bytes([tag]) + encode_length(len(value)) + value


def encode_int(value: int, tag: int = 0x02) -> bytes:
    return wrap(tag, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def read_int(value: bytes) -> int:
    return int.from_bytes(value[:8], "big", signed=True) if value else 0


def text(value: bytes, limit: int = MAX_STRING) -> str:
    return value[:limit].decode("utf-8", errors="replace")


# ---- search filters (RFC 4511 section 4.5.1, text form RFC 4515) ----------------------------

_COMPARE = {0xA3: "=", 0xA5: ">=", 0xA6: "<=", 0xA8: "~="}
_SET = {0xA0: "&", 0xA1: "|"}


def _escape(value: bytes) -> str:
    """An assertion value as RFC 4515 text. Bytes that are not UTF-8 are hex-escaped, so the
    text is lossless for anything a filter can carry."""
    try:
        chars = value.decode("utf-8")
    except UnicodeDecodeError:
        return "".join(
            chr(b) if 0x20 <= b < 0x7F and b not in b"*()\\" else f"\\{b:02x}" for b in value
        )
    return "".join(f"\\{ord(c):02x}" if c in "*()\\\x00" else c for c in chars)


def _filter(tag: int, value: bytes, depth: int) -> str:
    if depth > MAX_FILTER_DEPTH:
        return "(<too deep>)"
    if tag in _SET:
        return "(" + _SET[tag] + "".join(_filter(t, v, depth + 1) for t, v in children(value)) + ")"
    if tag == 0xA2:
        inner_tag, inner, _ = read_element(value, 0)
        return "(!" + _filter(inner_tag, inner, depth + 1) + ")"
    if tag in _COMPARE:
        parts = children(value, 2)
        if len(parts) < 2:
            return "(<malformed>)"
        return f"({text(parts[0][1])}{_COMPARE[tag]}{_escape(parts[1][1])})"
    if tag == 0x87:
        return f"({text(value)}=*)"
    if tag == 0xA4:
        parts = children(value, 2)
        if len(parts) < 2:
            return "(<malformed>)"
        initial, middle, final = "", [], ""
        for t, v in children(parts[1][1]):
            if t == 0x80:
                initial = _escape(v)
            elif t == 0x82:
                final = _escape(v)
            else:
                middle.append(_escape(v))
        return f"({text(parts[0][1])}={'*'.join([initial, *middle, final])})"
    if tag == 0xA9:
        rule = attr = match = ""
        dn = False
        for t, v in children(value, 4):
            if t == 0x81:
                rule = text(v)
            elif t == 0x82:
                attr = text(v)
            elif t == 0x83:
                match = _escape(v)
            elif t == 0x84:
                dn = bool(v and v[0])
        return f"({attr}{':dn' if dn else ''}{':' + rule if rule else ''}:={match})"
    return f"(<unknown filter 0x{tag:02x}>)"


def filter_text(encoded: bytes) -> str:
    """The filter element (tag included) as RFC 4515 text; "" for no bytes. Never raises."""
    if not encoded:
        return ""
    try:
        tag, value, _ = read_element(encoded, 0)
        return _filter(tag, value, 0)[:MAX_FILTER_TEXT]
    except (RecursionError, ValueError, IndexError):  # pragma: no cover - belt and braces
        return "(<malformed>)"


def filter_assertions(encoded: bytes, limit: int = 32) -> dict[str, bytes]:
    """The equality assertions of a filter as ``{attribute lower-cased: raw value}``, from any
    depth. A netlogon ping carries its whole question this way (DnsDomain, Host, User, NtVer)."""
    found: dict[str, bytes] = {}

    def walk(tag: int, value: bytes, depth: int) -> None:
        if depth > MAX_FILTER_DEPTH or len(found) >= limit:
            return
        if tag in (0xA0, 0xA1, 0xA2):
            for t, v in children(value):
                walk(t, v, depth + 1)
        elif tag == 0xA3:
            parts = children(value, 2)
            if len(parts) == 2:
                found.setdefault(text(parts[0][1], 64).lower(), parts[1][1][:MAX_STRING])

    if encoded:
        tag, value, _ = read_element(encoded, 0)
        walk(tag, value, 0)
    return found


def string_list(value: bytes) -> list[str]:
    return [text(v) for _, v in children(value)]


# ---- controls -------------------------------------------------------------------------------

PAGED_RESULTS = "1.2.840.113556.1.4.319"


def parse_controls(value: bytes) -> tuple[list[str], int | None]:
    """(control OIDs, requested page size or None) from the [0] Controls element's value."""
    oids: list[str] = []
    page_size = None
    for _, control in children(value, 32):
        parts = children(control, 3)
        if not parts:
            continue
        oid = text(parts[0][1], 128)
        oids.append(oid)
        if oid == PAGED_RESULTS:
            for tag, v in parts[1:]:
                if tag == 0x04:
                    _, seq, _ = read_element(v, 0)
                    inner = children(seq, 2)
                    if inner and inner[0][0] == 0x02:
                        page_size = read_int(inner[0][1])
    return oids, page_size


# ---- LDAP replies ---------------------------------------------------------------------------


def ldap_message(message_id: int, operation: bytes) -> bytes:
    return wrap(0x30, encode_int(message_id) + operation)


def ldap_result(
    tag: int, code: int, matched: bytes = b"", diagnostic: bytes = b"", extra: bytes = b""
) -> bytes:
    """An LDAPResult-shaped operation: resultCode, matchedDN, diagnosticMessage, then ``extra``."""
    return wrap(
        tag, wrap(0x0A, bytes([code])) + wrap(0x04, matched) + wrap(0x04, diagnostic) + extra
    )


def search_entry(dn: str, attributes: list[tuple[str, list[str]]]) -> bytes:
    body = b"".join(
        wrap(
            0x30,
            wrap(0x04, name.encode())
            + wrap(0x31, b"".join(wrap(0x04, v.encode()) for v in values)),
        )
        for name, values in attributes
    )
    return wrap(0x64, wrap(0x04, dn.encode()) + wrap(0x30, body))


# ---- netlogon (MS-ADTS 6.3.1.9, NETLOGON_SAM_LOGON_RESPONSE_EX) ------------------------------

# PDC, GC, LDAP, DS, KDC, TIMESERV, CLOSEST, WRITABLE, GOOD_TIMESERV, FULL_SECRET_DOMAIN_6, WS,
# DS_8, DS_9, DS_10, DNS_CONTROLLER, DNS_DOMAIN, DNS_FOREST.
_NETLOGON_FLAGS = 0xE001F3FD


def _dns_names(names: list[str], base: int) -> bytes:
    """``names`` as RFC 1035 names with suffix compression; pointers count from the start of
    the structure, ``base`` bytes before this block."""
    out = bytearray()
    seen: dict[tuple[str, ...], int] = {}
    for name in names:
        labels = tuple(label for label in name.split(".") if label)
        for i in range(len(labels)):
            suffix = tuple(label.lower() for label in labels[i:])
            if suffix in seen:
                out += (0xC000 | seen[suffix]).to_bytes(2, "big")
                break
            if base + len(out) < 0x4000:
                seen[suffix] = base + len(out)
            raw = labels[i].encode("utf-8")[:63]
            out += bytes([len(raw)]) + raw
        else:
            out.append(0)
    return bytes(out)


def netlogon_response(
    domain_guid: bytes,
    dns_domain: str,
    dns_host: str,
    netbios_domain: str,
    netbios_host: str,
    site: str,
) -> bytes:
    """What a domain controller puts in the ``netlogon`` attribute for a version-5EX ping."""
    head = struct.pack("<HHI", 23, 0, _NETLOGON_FLAGS) + domain_guid[:16].ljust(16, b"\x00")
    names = _dns_names(
        [dns_domain, dns_domain, dns_host, netbios_domain, netbios_host, "", site, site], len(head)
    )
    return head + names + struct.pack("<IHH", 5, 0xFFFF, 0xFFFF)


# ---- NTLM -----------------------------------------------------------------------------------

NTLM_SIGNATURE = b"NTLMSSP\x00"
_CHALLENGE_FLAGS = 0xE2898215
_NTLMSSP_OID = bytes.fromhex("2b06010401823702020a")
_KERBEROS_OID = bytes.fromhex("2a864886f712010202")


def ntlm_find(blob: bytes) -> tuple[int, bytes]:
    """(message type, NTLM message) for the NTLMSSP message inside ``blob`` — bare or wrapped in
    SPNEGO — or (0, b"")."""
    at = blob.find(NTLM_SIGNATURE)
    if at < 0 or len(blob) < at + 12:
        return 0, b""
    return struct.unpack_from("<I", blob, at + 8)[0], blob[at:]


def looks_like_kerberos(blob: bytes) -> bool:
    return _KERBEROS_OID in blob[:64]


def ntlm_challenge(
    challenge: bytes, netbios_domain: str, netbios_host: str, dns_domain: str, dns_host: str
) -> bytes:
    """An NTLM CHALLENGE (type 2) message the way a domain controller builds one."""

    def av(kind: int, value: str) -> bytes:
        raw = value.encode("utf-16-le")
        return struct.pack("<HH", kind, len(raw)) + raw

    filetime = int((time.time() + 11644473600) * 10_000_000)
    info = (
        av(2, netbios_domain)
        + av(1, netbios_host)
        + av(4, dns_domain)
        + av(3, dns_host)
        + av(5, dns_domain)
        + struct.pack("<HHQ", 7, 8, filetime)
        + struct.pack("<HH", 0, 0)
    )
    target = netbios_domain.encode("utf-16-le")
    header_len = 56
    return (
        NTLM_SIGNATURE
        + struct.pack("<I", 2)
        + struct.pack("<HHI", len(target), len(target), header_len)
        + struct.pack("<I", _CHALLENGE_FLAGS)
        + challenge
        + b"\x00" * 8
        + struct.pack("<HHI", len(info), len(info), header_len + len(target))
        + bytes([10, 0])
        + struct.pack("<H", 17763)
        + b"\x00\x00\x00\x0f"
        + target
        + info
    )


def spnego_challenge(ntlm_message: bytes) -> bytes:
    """``ntlm_message`` inside a SPNEGO negTokenResp (accept-incomplete, mechanism NTLMSSP)."""
    inner = (
        wrap(0xA0, wrap(0x0A, b"\x01"))
        + wrap(0xA1, wrap(0x06, _NTLMSSP_OID))
        + wrap(0xA2, wrap(0x04, ntlm_message))
    )
    return wrap(0xA1, wrap(0x30, inner))


def _ntlm_field(message: bytes, at: int) -> bytes:
    if len(message) < at + 8:
        return b""
    length, _, offset = struct.unpack_from("<HHI", message, at)
    return message[offset : offset + length]


def _ntlm_text(raw: bytes, unicode: bool) -> str:
    return raw[: MAX_STRING * 2].decode("utf-16-le" if unicode else "latin-1", errors="replace")


def ntlm_negotiate_info(message: bytes) -> dict:
    """What an NTLM NEGOTIATE (type 1) gives away: flags, and the client's domain and
    workstation when it chose to supply them."""
    if len(message) < 16:
        return {}
    flags = struct.unpack_from("<I", message, 12)[0]
    info: dict = {"ntlm_flags": f"0x{flags:08x}"}
    if flags & 0x1000:
        info["ntlm_domain"] = _ntlm_text(_ntlm_field(message, 16), False)
    if flags & 0x2000:
        info["ntlm_workstation"] = _ntlm_text(_ntlm_field(message, 24), False)
    return info


def ntlm_authenticate_info(message: bytes, server_challenge: bytes | None) -> dict:
    """User, domain, workstation and the response of an NTLM AUTHENTICATE (type 3), the response
    in the form password crackers read (hashcat 5600 for NetNTLMv2, 5500 for NetNTLMv1). The
    hash needs the challenge this connection was given; without one it is left out."""
    if len(message) < 64:
        return {}
    flags = struct.unpack_from("<I", message, 60)[0]
    unicode = bool(flags & 0x1)
    lm, nt = _ntlm_field(message, 12), _ntlm_field(message, 20)
    user = _ntlm_text(_ntlm_field(message, 36), unicode)
    domain = _ntlm_text(_ntlm_field(message, 28), unicode)
    info: dict = {
        "ntlm_user": user,
        "ntlm_domain": domain,
        "ntlm_workstation": _ntlm_text(_ntlm_field(message, 44), unicode),
        "ntlm_flags": f"0x{flags:08x}",
        "ntlm_response_len": len(nt),
    }
    if not user and not nt:
        info["ntlm_version"] = "anonymous"
        return info
    info["ntlm_version"] = "NetNTLMv1" if len(nt) == 24 else "NetNTLMv2"
    if server_challenge and 24 <= len(nt) <= 4096:
        challenge = server_challenge.hex()
        if len(nt) == 24:
            info["ntlm_hash"] = f"{user}::{domain}:{lm.hex()}:{nt.hex()}:{challenge}"
        else:
            info["ntlm_hash"] = f"{user}::{domain}:{challenge}:{nt[:16].hex()}:{nt[16:].hex()}"
    return info
