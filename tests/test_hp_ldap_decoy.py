"""The LDAP decoy answers like a domain controller and records what it was asked.

Before 2026-11-23 it refused anonymous binds, returned no RootDSE and dropped every operation
other than bind and search without a row, so every conversation ended at the first question:
30 days of fleet data held 371 searches, all of them RootDSE, and no SASL bind at all.

The requests here are built with a BER encoder local to this file, so a defect in the decoy's
own encoder cannot hide behind a matching defect in the test.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

import honeylens.honeypots.hp_ldap as m
from honeylens.honeypots import ldap_codec as codec
from honeylens.honeypots.hp_ldap import LDAPHoneypot

BASE_DN = "DC=corp,DC=example,DC=com"

# ---- a test-local BER encoder ---------------------------------------------------------------


def tlv(tag: int, value: bytes = b"") -> bytes:
    n = len(value)
    if n < 0x80:
        return bytes([tag, n]) + value
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + value


def integer(n: int) -> bytes:
    return tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def enum(n: int) -> bytes:
    return tlv(0x0A, bytes([n]))


def octets(s: str | bytes) -> bytes:
    return tlv(0x04, s.encode() if isinstance(s, str) else s)


def message(msg_id: int, op: bytes, controls: bytes = b"") -> bytes:
    return tlv(0x30, integer(msg_id) + op + controls)


def bind_simple(msg_id: int, dn: str, password: str, version: int = 3) -> bytes:
    return message(msg_id, tlv(0x60, integer(version) + octets(dn) + tlv(0x80, password.encode())))


def bind_auth(msg_id: int, auth: bytes, dn: str = "") -> bytes:
    return message(msg_id, tlv(0x60, integer(3) + octets(dn) + auth))


def present(attr: str) -> bytes:
    return tlv(0x87, attr.encode())


def equality(attr: str, value: str) -> bytes:
    return tlv(0xA3, octets(attr) + octets(value))


def search(
    msg_id: int,
    base: str,
    scope: int,
    filt: bytes,
    attrs: tuple[str, ...] = (),
    size_limit: int = 0,
    controls: bytes = b"",
) -> bytes:
    body = (
        octets(base)
        + enum(scope)
        + enum(0)
        + integer(size_limit)
        + integer(0)
        + tlv(0x01, b"\x00")
        + filt
        + tlv(0x30, b"".join(octets(a) for a in attrs))
    )
    return message(msg_id, tlv(0x63, body), controls)


# ---- reading the decoy's replies ------------------------------------------------------------


def read_tlv(data: bytes, off: int) -> tuple[int, bytes, int]:
    tag = data[off]
    first = data[off + 1]
    off += 2
    if first < 0x80:
        n = first
    else:
        k = first & 0x7F
        n = int.from_bytes(data[off : off + k], "big")
        off += k
    return tag, data[off : off + n], off + n


def replies(sent: bytes) -> list[dict]:
    """Every LDAPMessage the decoy wrote: id, op tag, and the op's children."""
    out, off = [], 0
    while off < len(sent):
        tag, body, off = read_tlv(sent, off)
        assert tag == 0x30
        _, mid, p = read_tlv(body, 0)
        op_tag, op, _ = read_tlv(body, p)
        children, q = [], 0
        while q < len(op):
            t, v, q = read_tlv(op, q)
            children.append((t, v))
        out.append({"id": int.from_bytes(mid, "big"), "op": op_tag, "children": children})
    return out


def result_of(reply: dict) -> tuple[int, bytes, bytes]:
    """(resultCode, matchedDN, diagnosticMessage) of an LDAPResult-shaped reply."""
    (_, code), (_, matched), (_, diag) = reply["children"][:3]
    return code[0], matched, diag


def entry_attrs(reply: dict) -> dict[str, list[bytes]]:
    assert reply["op"] == 0x64
    attrs: dict[str, list[bytes]] = {}
    seq, off = reply["children"][1][1], 0
    while off < len(seq):
        _, one, off = read_tlv(seq, off)
        _, name, p = read_tlv(one, 0)
        _, vals, _ = read_tlv(one, p)
        got, q = [], 0
        while q < len(vals):
            _, v, q = read_tlv(vals, q)
            got.append(v)
        attrs[name.decode()] = got
    return attrs


# ---- harness --------------------------------------------------------------------------------


class Reader:
    def __init__(self, data: bytes = b""):
        self._buf = bytearray(data)

    async def readexactly(self, n: int) -> bytes:
        if len(self._buf) < n:
            partial = bytes(self._buf)
            self._buf.clear()
            raise asyncio.IncompleteReadError(partial, n)
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk

    async def read(self, n: int = -1) -> bytes:
        chunk = bytes(self._buf if n < 0 else self._buf[:n])
        del self._buf[: len(chunk)]
        return chunk


class Writer:
    def __init__(self):
        self.sent = bytearray()

    def write(self, data: bytes) -> None:
        self.sent.extend(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    def get_extra_info(self, name: str, default=None):
        return default


def run_session(data: bytes, monkeypatch) -> tuple[list[dict], list[dict], bytes]:
    """Feed ``data`` to one connection. Returns (events, replies, raw bytes written)."""
    events: list[dict] = []

    def fake_log_event(protocol, peer, event, attack_type=None, severity=None, **kw):
        events.append({**event, "_attack_type": attack_type, "_severity": severity, "_kw": kw})

    monkeypatch.setattr(m, "log_event", fake_log_event)
    hp = LDAPHoneypot()
    writer = Writer()
    asyncio.run(hp.handle_connection(Reader(data), writer, ("203.0.113.50", 55000)))
    sent = bytes(writer.sent)
    try:
        parsed = replies(sent)
    except (AssertionError, IndexError):
        parsed = []
    return events, parsed, sent


# ---- bind -----------------------------------------------------------------------------------


def test_an_anonymous_bind_succeeds_and_is_recon_not_an_attack(monkeypatch):
    events, out, _ = run_session(bind_simple(1, "", ""), monkeypatch)

    assert out[0]["op"] == 0x61 and out[0]["id"] == 1
    assert result_of(out[0])[0] == 0
    assert events[0]["phase"] == "bind_request"
    assert events[0]["bind_kind"] == "anonymous"
    assert events[0]["_attack_type"] == "LDAP_RECON"
    assert events[0]["_severity"] == "LOW"


def test_a_simple_bind_with_a_password_is_rejected_the_way_active_directory_rejects_it(
    monkeypatch,
):
    events, out, _ = run_session(
        bind_simple(7, "CN=svc_backup,CN=Users," + BASE_DN, "Winter2026!"), monkeypatch
    )

    code, _, diag = result_of(out[0])
    assert code == 49
    assert b"AcceptSecurityContext error, data 52e" in diag
    ev = events[0]
    assert ev["bind_kind"] == "simple"
    assert ev["bind_dn"] == "CN=svc_backup,CN=Users," + BASE_DN
    assert ev["password"] == "Winter2026!"
    assert ev["password_len"] == 11
    assert ev["version"] == 3
    assert ev["_attack_type"] == "CREDENTIAL"


def test_a_long_password_is_stored_capped_with_its_true_length(monkeypatch):
    events, _, _ = run_session(bind_simple(1, "cn=a", "A" * 5000), monkeypatch)

    assert events[0]["password_len"] == 5000
    assert len(events[0]["password"]) == m.MAX_PASSWORD_CAPTURE


def test_a_name_with_an_empty_password_is_an_unauthenticated_bind(monkeypatch):
    events, out, _ = run_session(bind_simple(1, "CN=admin," + BASE_DN, ""), monkeypatch)

    assert result_of(out[0])[0] == 0
    assert events[0]["bind_kind"] == "unauthenticated"
    assert events[0]["_attack_type"] == "LDAP_RECON"


def test_a_probe_that_sends_the_same_string_as_name_and_password_is_marked(monkeypatch):
    events, _, _ = run_session(
        bind_simple(1, "qwertyuiopasdfghjklz", "qwertyuiopasdfghjklz"), monkeypatch
    )

    assert events[0]["bind_shape"] == "dn_equals_password"


# ---- RootDSE --------------------------------------------------------------------------------


def test_rootdse_returns_an_entry_built_from_the_profile(monkeypatch):
    events, out, _ = run_session(
        bind_simple(1, "", "") + search(2, "", 0, present("objectClass")), monkeypatch
    )

    entry, done = out[1], out[2]
    assert entry["op"] == 0x64 and entry["id"] == 2
    assert entry["children"][0][1] == b""  # objectName of the RootDSE is empty
    attrs = entry_attrs(entry)
    assert attrs["defaultNamingContext"] == [BASE_DN.encode()]
    assert BASE_DN.encode() in attrs["namingContexts"]
    assert b"CN=Configuration," + BASE_DN.encode() in attrs["namingContexts"]
    assert attrs["dnsHostName"] == [b"DC01.corp.example.com"]
    assert b"GSS-SPNEGO" in attrs["supportedSASLMechanisms"]
    assert attrs["supportedLDAPVersion"] == [b"3", b"2"]
    assert b"1.2.840.113556.1.4.319" in attrs["supportedControl"]  # paged results
    assert b"1.2.840.113556.1.4.800" in attrs["supportedCapabilities"]  # Active Directory
    assert attrs["currentTime"][0].endswith(b".0Z")
    assert done["op"] == 0x65 and result_of(done)[0] == 0

    ev = events[1]
    assert ev["phase"] == "search_request"
    assert ev["filter"] == "(objectClass=*)"
    assert ev["intent"] == ["rootdse"]
    assert ev["entries_returned"] == 1
    assert ev["_attack_type"] == "LDAP_RECON" and ev["_severity"] == "LOW"


def test_rootdse_is_served_without_any_bind(monkeypatch):
    _, out, _ = run_session(search(1, "", 0, present("objectclass")), monkeypatch)

    assert out[0]["op"] == 0x64 and "defaultNamingContext" in entry_attrs(out[0])


def test_rootdse_honours_the_requested_attribute_list(monkeypatch):
    events, out, _ = run_session(
        search(
            1, "", 0, present("objectClass"), attrs=("SUPPORTEDsaslMECHANISMS", "namingcontexts")
        ),
        monkeypatch,
    )

    assert sorted(entry_attrs(out[0])) == ["namingContexts", "supportedSASLMechanisms"]
    assert events[0]["attributes"] == ["SUPPORTEDsaslMECHANISMS", "namingcontexts"]


# ---- directory searches ---------------------------------------------------------------------


def test_a_directory_search_without_a_bind_gets_active_directorys_refusal(monkeypatch):
    kerberoast = tlv(
        0xA0,
        equality("objectCategory", "person")
        + present("servicePrincipalName")
        + tlv(
            0xA2,
            tlv(
                0xA9,
                tlv(0x81, b"1.2.840.113556.1.4.803")
                + tlv(0x82, b"userAccountControl")
                + tlv(0x83, b"2"),
            ),
        ),
    )
    events, out, _ = run_session(
        search(
            3,
            BASE_DN,
            2,
            kerberoast,
            attrs=("sAMAccountName", "servicePrincipalName"),
            size_limit=1000,
        ),
        monkeypatch,
    )

    assert [r["op"] for r in out] == [0x65]
    code, _, diag = result_of(out[0])
    assert code == 1
    assert b"a successful bind must be completed on the connection" in diag

    ev = events[0]
    assert ev["filter"] == (
        "(&(objectCategory=person)(servicePrincipalName=*)"
        "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
    )
    assert ev["base_dn"] == BASE_DN and ev["scope"] == 2 and ev["size_limit"] == 1000
    assert ev["attributes"] == ["sAMAccountName", "servicePrincipalName"]
    assert "kerberoast" in ev["intent"]
    assert ev["entries_returned"] == 0
    assert ev["_attack_type"] == "LDAP_RECON" and ev["_severity"] == "MEDIUM"


@pytest.mark.parametrize(
    ("filt", "attrs", "expected"),
    [
        (
            tlv(
                0xA9,
                tlv(0x81, b"1.2.840.113556.1.4.803")
                + tlv(0x82, b"userAccountControl")
                + tlv(0x83, b"4194304"),
            ),
            (),
            "asreproast",
        ),
        (present("objectClass"), ("ms-Mcs-AdmPwd",), "laps"),
        (equality("adminCount", "1"), (), "admin_enum"),
        (equality("objectClass", "trustedDomain"), (), "trusts"),
        (equality("objectClass", "pKICertificateTemplate"), (), "adcs"),
        (present("objectClass"), (), "dump_all"),
    ],
)
def test_search_intent_is_read_from_filter_and_attributes(filt, attrs, expected, monkeypatch):
    events, _, _ = run_session(search(1, BASE_DN, 2, filt, attrs=attrs), monkeypatch)

    assert expected in events[0]["intent"]


def test_filter_text_follows_rfc_4515():
    substrings = tlv(
        0xA4, octets("cn") + tlv(0x30, tlv(0x80, b"ab") + tlv(0x81, b"cd") + tlv(0x82, b"ef"))
    )
    assert codec.filter_text(substrings) == "(cn=ab*cd*ef)"
    assert codec.filter_text(tlv(0xA5, octets("uSNChanged") + octets("100"))) == "(uSNChanged>=100)"
    assert codec.filter_text(tlv(0xA6, octets("pwdLastSet") + octets("9"))) == "(pwdLastSet<=9)"
    assert codec.filter_text(tlv(0xA8, octets("cn") + octets("jon"))) == "(cn~=jon)"
    assert (
        codec.filter_text(tlv(0xA1, equality("a", "1") + tlv(0xA2, equality("b", "2"))))
        == "(|(a=1)(!(b=2)))"
    )
    # A value that would change the meaning of the text is escaped, not copied.
    assert codec.filter_text(equality("cn", "a*(b)\\\x00")) == "(cn=a\\2a\\28b\\29\\5c\\00)"


def test_a_malformed_or_hostile_filter_never_raises():
    nested = present("x")
    for _ in range(200):
        nested = tlv(0xA2, nested)

    assert "<too deep>" in codec.filter_text(nested)
    assert codec.filter_text(b"\xa3\x7f\x04").startswith("(")
    assert codec.filter_text(b"") == ""


def test_controls_are_recorded_with_the_requested_page_size(monkeypatch):
    paged = tlv(
        0xA0,
        tlv(
            0x30,
            octets("1.2.840.113556.1.4.319")
            + tlv(0x01, b"\xff")
            + octets(tlv(0x30, integer(500) + octets(""))),
        ),
    )
    events, _, _ = run_session(
        search(1, BASE_DN, 2, present("objectClass"), controls=paged), monkeypatch
    )

    assert events[0]["controls"] == ["1.2.840.113556.1.4.319"]
    assert events[0]["page_size"] == 500


# ---- NTLM -----------------------------------------------------------------------------------

NTLM_TYPE1 = b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", 0xE2088297) + b"\x00" * 16


def ntlm_type3(user: str, domain: str, workstation: str, nt_response: bytes) -> bytes:
    fields = [b"\x00" * 24, nt_response] + [
        s.encode("utf-16-le") for s in (domain, user, workstation)
    ]
    header_len = 8 + 4 + 8 * 6 + 4
    blob, table, off = b"", b"", header_len
    for f in fields:
        table += struct.pack("<HHI", len(f), len(f), off)
        blob += f
        off += len(f)
    table += struct.pack("<HHI", 0, 0, off)  # session key
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + table + struct.pack("<I", 0xE2888215) + blob


def test_sicily_ntlm_gets_a_challenge_and_the_response_is_stored_crackable(monkeypatch):
    nt_response = bytes(range(16)) + b"\x01\x01" + b"\xaa" * 40
    data = (
        bind_auth(1, tlv(0x89))
        + bind_auth(2, tlv(0x8A, NTLM_TYPE1), dn="NTLM")
        + bind_auth(3, tlv(0x8B, ntlm_type3("svc_sql", "CORP", "KALI", nt_response)))
    )
    events, out, _ = run_session(data, monkeypatch)

    assert result_of(out[0])[:2] == (0, b"NTLM")  # package discovery
    code, challenge_msg, _ = result_of(out[1])
    assert code == 0
    assert challenge_msg[:12] == b"NTLMSSP\x00" + struct.pack("<I", 2)
    server_challenge = challenge_msg[24:32]
    assert server_challenge != b"\x00" * 8
    assert result_of(out[2])[0] == 49

    assert [e["bind_kind"] for e in events] == [
        "sicily_discovery",
        "sicily_negotiate",
        "sicily_response",
    ]
    ev = events[2]
    assert (ev["ntlm_user"], ev["ntlm_domain"], ev["ntlm_workstation"]) == (
        "svc_sql",
        "CORP",
        "KALI",
    )
    assert ev["ntlm_version"] == "NetNTLMv2"
    assert ev["ntlm_hash"] == (
        f"svc_sql::CORP:{server_challenge.hex()}:{nt_response[:16].hex()}:{nt_response[16:].hex()}"
    )
    assert ev["_attack_type"] == "CREDENTIAL"
    assert events[1]["_attack_type"] == "LDAP_RECON"


def test_two_connections_get_different_challenges(monkeypatch):
    data = bind_auth(1, tlv(0x8A, NTLM_TYPE1))
    _, first, _ = run_session(data, monkeypatch)
    _, second, _ = run_session(data, monkeypatch)

    assert result_of(first[0])[1][24:32] != result_of(second[0])[1][24:32]


def test_sasl_gss_spnego_with_ntlm_is_continued_not_rejected(monkeypatch):
    sasl = tlv(0xA3, octets("GSS-SPNEGO") + octets(NTLM_TYPE1))
    events, out, _ = run_session(bind_auth(1, sasl), monkeypatch)

    code = out[0]["children"][0][1][0]
    assert code == 14  # saslBindInProgress
    server_creds = [v for t, v in out[0]["children"] if t == 0x87]
    assert server_creds and server_creds[0][:12] == b"NTLMSSP\x00" + struct.pack("<I", 2)
    assert events[0]["bind_kind"] == "sasl"
    assert events[0]["sasl_mechanism"] == "GSS-SPNEGO"
    assert events[0]["ntlm_message_type"] == 1


def test_sasl_plain_gives_up_its_credentials(monkeypatch):
    sasl = tlv(0xA3, octets("PLAIN") + octets(b"\x00jsmith\x00Hunter2"))
    events, out, _ = run_session(bind_auth(1, sasl), monkeypatch)

    assert result_of(out[0])[0] == 49
    assert events[0]["sasl_mechanism"] == "PLAIN"
    assert events[0]["username"] == "jsmith" and events[0]["password"] == "Hunter2"
    assert events[0]["_attack_type"] == "CREDENTIAL"


def test_an_unadvertised_sasl_mechanism_is_refused_as_unsupported(monkeypatch):
    sasl = tlv(0xA3, octets("SCRAM-SHA-256") + octets(b"n,,n=user,r=abcdef"))
    events, out, _ = run_session(bind_auth(1, sasl), monkeypatch)

    assert result_of(out[0])[0] == 7  # authMethodNotSupported
    assert events[0]["sasl_mechanism"] == "SCRAM-SHA-256"
    assert events[0]["sasl_credentials_len"] == 18


# ---- everything that used to end the connection without a row -------------------------------


def test_starttls_is_answered_and_recorded(monkeypatch):
    ext = tlv(0x77, tlv(0x80, b"1.3.6.1.4.1.1466.20037"))
    events, out, _ = run_session(message(1, ext) + bind_simple(2, "", ""), monkeypatch)

    assert out[0]["op"] == 0x78 and result_of(out[0])[0] == 52
    assert events[0]["phase"] == "extended_request"
    assert events[0]["ext_oid"] == "1.3.6.1.4.1.1466.20037" and events[0]["ext_name"] == "starttls"
    # The conversation continues in clear, as it would against a DC with no certificate.
    assert out[1]["op"] == 0x61


def test_whoami_answers_as_anonymous(monkeypatch):
    events, out, _ = run_session(
        message(1, tlv(0x77, tlv(0x80, b"1.3.6.1.4.1.4203.1.11.3"))), monkeypatch
    )

    assert out[0]["op"] == 0x78 and result_of(out[0])[0] == 0
    assert events[0]["ext_name"] == "whoami"


def test_a_password_modify_request_is_an_attack_and_keeps_what_it_carried(monkeypatch):
    value = tlv(
        0x30,
        tlv(0x80, b"CN=admin," + BASE_DN.encode()) + tlv(0x81, b"old-one") + tlv(0x82, b"new-one"),
    )
    ext = tlv(0x77, tlv(0x80, b"1.3.6.1.4.1.4203.1.11.1") + tlv(0x81, value))
    events, out, _ = run_session(message(1, ext), monkeypatch)

    assert result_of(out[0])[0] == 1
    ev = events[0]
    assert ev["ext_name"] == "password_modify"
    assert ev["target_dn"] == "CN=admin," + BASE_DN
    assert ev["old_password"] == "old-one" and ev["new_password"] == "new-one"
    assert ev["_attack_type"] == "LDAP_ATTACK" and ev["_severity"] == "HIGH"


def _modify() -> bytes:
    change = tlv(
        0x30,
        enum(2) + tlv(0x30, octets("msDS-KeyCredentialLink") + tlv(0x31, octets(b"B:828:0002"))),
    )
    return tlv(0x66, octets("CN=DC01,OU=Domain Controllers," + BASE_DN) + tlv(0x30, change))


def _add() -> bytes:
    attrs = tlv(0x30, octets("objectClass") + tlv(0x31, octets("computer"))) + tlv(
        0x30, octets("sAMAccountName") + tlv(0x31, octets("EVIL$"))
    )
    return tlv(0x68, octets("CN=EVIL,CN=Computers," + BASE_DN) + tlv(0x30, attrs))


@pytest.mark.parametrize(
    ("op", "phase", "reply_tag", "target", "attrs", "verdict"),
    [
        (
            _modify(),
            "modify_request",
            0x67,
            "CN=DC01,OU=Domain Controllers," + BASE_DN,
            ["msDS-KeyCredentialLink"],
            "LDAP_ATTACK",
        ),
        (
            _add(),
            "add_request",
            0x69,
            "CN=EVIL,CN=Computers," + BASE_DN,
            ["objectClass", "sAMAccountName"],
            "LDAP_ATTACK",
        ),
        (
            tlv(0x4A, b"CN=jsmith,CN=Users," + BASE_DN.encode()),
            "delete_request",
            0x6B,
            "CN=jsmith,CN=Users," + BASE_DN,
            None,
            "LDAP_ATTACK",
        ),
        (
            tlv(0x6C, octets("CN=a," + BASE_DN) + octets("CN=b") + tlv(0x01, b"\xff")),
            "modify_dn_request",
            0x6D,
            "CN=a," + BASE_DN,
            None,
            "LDAP_ATTACK",
        ),
        (
            tlv(
                0x6E,
                octets("CN=admin," + BASE_DN) + tlv(0x30, octets("userPassword") + octets("guess")),
            ),
            "compare_request",
            0x6F,
            "CN=admin," + BASE_DN,
            ["userPassword"],
            "LDAP_RECON",
        ),
    ],
)
def test_write_and_compare_operations_are_recorded_and_refused(
    op, phase, reply_tag, target, attrs, verdict, monkeypatch
):
    events, out, _ = run_session(message(4, op), monkeypatch)

    assert out[0]["op"] == reply_tag and out[0]["id"] == 4
    assert result_of(out[0])[0] == 1
    ev = events[0]
    assert ev["phase"] == phase and ev["target_dn"] == target
    if attrs is not None:
        assert ev["attributes"] == attrs
    assert ev["_attack_type"] == verdict


def test_a_shadow_credentials_write_is_named(monkeypatch):
    events, _, _ = run_session(message(1, _modify()), monkeypatch)

    assert events[0]["intent"] == ["shadow_credentials"]
    assert events[0]["changes"] == [
        {"op": "replace", "attribute": "msDS-KeyCredentialLink", "values": 1}
    ]


def test_an_unknown_operation_leaves_a_row(monkeypatch):
    events, out, _ = run_session(message(1, tlv(0x7F, b"\x01\x02\x03")), monkeypatch)

    assert out == []
    assert events[0]["phase"] == "unknown_operation" and events[0]["op_tag"] == "0x7f"


def test_abandon_is_recorded_and_unbind_is_not(monkeypatch):
    events, _, _ = run_session(message(1, tlv(0x50, b"\x05")) + message(2, tlv(0x42)), monkeypatch)

    assert [e["phase"] for e in events] == ["abandon_request"]
    assert events[0]["abandoned_id"] == 5


@pytest.mark.parametrize(
    ("data", "guess"),
    [
        (b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x11" * 64, "tls"),
        (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "http"),
        (b"\x00\x00\x00\x85\xffSMBr" + b"\x00" * 32, "smb"),
    ],
)
def test_a_foreign_protocol_is_recorded_once_and_never_parsed(data, guess, monkeypatch):
    events, _, sent = run_session(data, monkeypatch)

    assert sent == b""
    assert len(events) == 1
    ev = events[0]
    assert ev["phase"] == "foreign_protocol" and ev["foreign_guess"] == guess
    assert ev["bytes_seen"] == len(data)
    assert ev["first_bytes_hex"] == data[:64].hex()
    assert (ev["_attack_type"], ev["_severity"]) == ("SCANNER", "LOW")


def test_a_sequence_tag_with_an_absurd_length_is_foreign_not_a_message(monkeypatch):
    events, _, _ = run_session(b"\x30\x84\x7f\xff\xff\xff" + b"A" * 20, monkeypatch)

    assert events[0]["phase"] == "foreign_protocol"


def test_a_connection_that_says_nothing_still_leaves_one_row(monkeypatch):
    events, _, _ = run_session(b"", monkeypatch)

    assert [e["phase"] for e in events] == ["connect_only"]
    assert events[0]["_attack_type"] == "SCANNER"


def test_a_bare_unbind_is_not_a_silent_connection(monkeypatch):
    events, _, _ = run_session(message(1, tlv(0x42)), monkeypatch)

    assert events == []


def test_a_message_cut_short_is_recorded_with_what_arrived(monkeypatch):
    whole = bind_simple(1, "cn=admin", "secret")
    events, _, _ = run_session(whole[:-4], monkeypatch)

    assert events[0]["phase"] == "truncated_message"
    assert events[0]["bytes_seen"] == len(whole) - 4


def test_every_row_of_a_connection_shares_a_session_id_and_counts_up(monkeypatch):
    data = (
        bind_simple(1, "", "")
        + search(2, "", 0, present("objectClass"))
        + search(3, BASE_DN, 2, present("cn"))
    )
    events, _, _ = run_session(data, monkeypatch)
    other, _, _ = run_session(bind_simple(1, "", ""), monkeypatch)

    assert len({e["session_id"] for e in events}) == 1
    assert [e["seq"] for e in events] == [1, 2, 3]
    assert [e["message_id"] for e in events] == [1, 2, 3]
    assert other[0]["session_id"] != events[0]["session_id"]
    assert all(e["dst_port"] == 389 for e in events)


def test_the_request_bytes_travel_with_the_event(monkeypatch):
    req = search(2, BASE_DN, 2, present("cn"))
    events, _, _ = run_session(req, monkeypatch)

    assert events[0]["_kw"]["raw"] == req


# ---- a real client --------------------------------------------------------------------------


def test_a_real_ldap_client_reads_the_rootdse_and_fails_a_password_bind(monkeypatch):
    ldap3 = pytest.importorskip("ldap3")
    events: list[dict] = []
    monkeypatch.setattr(
        m,
        "log_event",
        lambda protocol, peer, event, attack_type=None, severity=None, **kw: events.append(
            {**event, "_attack_type": attack_type}
        ),
    )

    def client(port: int) -> dict:
        server = ldap3.Server("127.0.0.1", port=port, get_info=ldap3.DSA, connect_timeout=5)
        anon = ldap3.Connection(server, receive_timeout=5)
        anon_ok = anon.bind()
        naming = server.info.other.get("defaultNamingContext")
        mechs = list(server.info.supported_sasl_mechanisms or [])
        anon.search(
            BASE_DN, "(&(objectClass=user)(servicePrincipalName=*))", attributes=["sAMAccountName"]
        )
        search_result = anon.result["description"]
        anon.unbind()
        cred = ldap3.Connection(
            server, user="CN=admin," + BASE_DN, password="Passw0rd!", receive_timeout=5
        )
        cred_ok = cred.bind()
        return {
            "anon_ok": anon_ok,
            "naming": naming,
            "mechs": mechs,
            "search": search_result,
            "cred_ok": cred_ok,
            "cred_result": cred.result["description"],
        }

    async def scenario() -> dict:
        hp = LDAPHoneypot()
        try:
            srv = await asyncio.start_server(hp._handler, "127.0.0.1", 0)
        except OSError as exc:  # a sandbox without loopback sockets
            pytest.skip(f"cannot listen on loopback: {exc}")
        async with srv:
            return await asyncio.to_thread(client, srv.sockets[0].getsockname()[1])

    got = asyncio.run(scenario())

    assert got["anon_ok"] is True
    assert got["naming"] == [BASE_DN]
    assert "GSS-SPNEGO" in got["mechs"]
    assert got["search"] == "operationsError"
    assert got["cred_ok"] is False and got["cred_result"] == "invalidCredentials"
    filters = [e.get("filter") for e in events if e["phase"] == "search_request"]
    assert "(&(objectClass=user)(servicePrincipalName=*))" in filters
    assert any(e.get("password") == "Passw0rd!" for e in events)


# ---- stage 2: netlogon ping, TLS ports, StartTLS ----------------------------------------------


def dns_names(blob: bytes, offset: int, count: int) -> tuple[list[str], int]:
    """``count`` RFC 1035 names (compression pointers relative to ``blob``) from ``offset``."""
    names = []
    for _ in range(count):
        labels, pos, end = [], offset, None
        while True:
            n = blob[pos]
            if n == 0:
                pos += 1
                break
            if n & 0xC0 == 0xC0:
                if end is None:
                    end = pos + 2
                pos = ((n & 0x3F) << 8) | blob[pos + 1]
                continue
            labels.append(blob[pos + 1 : pos + 1 + n].decode())
            pos += 1 + n
        offset = end if end is not None else pos
        names.append(".".join(labels))
    return names, offset


def netlogon_ping(msg_id: int, domain: str | None, ntver: bytes = b"\x06\x00\x00\x20") -> bytes:
    parts = (equality("DnsDomain", domain) if domain else b"") + tlv(
        0xA3, octets("NtVer") + octets(ntver)
    )
    return search(msg_id, "", 0, tlv(0xA0, parts), attrs=("netlogon",))


def test_a_netlogon_ping_for_our_domain_gets_a_domain_controllers_answer(monkeypatch):
    events, out, _ = run_session(netlogon_ping(1, "CORP.example.com"), monkeypatch)

    blob = entry_attrs(out[0])["netlogon"][0]
    opcode, _, flags = struct.unpack_from("<HHI", blob, 0)
    assert opcode == 23  # LOGON_SAM_LOGON_RESPONSE_EX
    assert flags & 0x1 and flags & 0x8 and flags & 0x20  # PDC, LDAP, KDC
    names, off = dns_names(blob, 24, 8)
    assert names[:5] == [
        "corp.example.com",
        "corp.example.com",
        "DC01.corp.example.com",
        "CORP",
        "DC01",
    ]
    assert names[5] == "" and names[6] == names[7] == "Default-First-Site-Name"
    assert struct.unpack_from("<IHH", blob, off) == (5, 0xFFFF, 0xFFFF)
    assert off + 8 == len(blob)
    assert out[1]["op"] == 0x65

    ev = events[0]
    assert ev["intent"] == ["netlogon_ping"]
    assert ev["netlogon_dns_domain"] == "CORP.example.com"
    assert ev["netlogon_ntver"] == "06000020"
    assert ev["netlogon_answered"] is True


def test_a_netlogon_ping_without_a_domain_is_answered_for_the_default_one(monkeypatch):
    events, out, _ = run_session(netlogon_ping(1, None), monkeypatch)

    assert "netlogon" in entry_attrs(out[0])
    assert events[0]["netlogon_answered"] is True


def test_a_netlogon_ping_for_someone_elses_domain_gets_no_entry_and_names_the_domain(monkeypatch):
    events, out, _ = run_session(netlogon_ping(1, "victim.example.org"), monkeypatch)

    assert [r["op"] for r in out] == [0x65]
    assert events[0]["netlogon_dns_domain"] == "victim.example.org"
    assert events[0]["netlogon_answered"] is False


def test_the_decoy_listens_on_ldap_ldaps_and_both_global_catalog_ports():
    assert LDAPHoneypot().listen_ports() == [(30389, 389), (30636, 636), (3268, 3268), (3269, 3269)]


def test_a_custom_port_means_one_plain_listener(monkeypatch):
    monkeypatch.setenv("HP_LDAP_PORT", "1389")

    assert LDAPHoneypot().listen_ports() == [(1389, 389)]


def _tls_context(tmp_path):
    from honeylens.honeypots.cli import ensure_self_signed

    cert, key = tmp_path / "ldap.crt", tmp_path / "ldap.key"
    ensure_self_signed(cert, key, "DC01.corp.example.com")
    return m.build_tls_context(str(cert), str(key))


def _serve_and_run(hp, protocol_port, client, monkeypatch):
    """Start one listener of ``hp`` for ``protocol_port`` on loopback and run ``client(port)``
    in a thread. Returns (client result, events)."""
    events: list[dict] = []
    monkeypatch.setattr(
        m,
        "log_event",
        lambda protocol, peer, event, attack_type=None, severity=None, **kw: events.append(
            {**event, "_attack_type": attack_type}
        ),
    )

    async def scenario():
        try:
            servers = await hp.serve("127.0.0.1", [(0, protocol_port)])
        except OSError as exc:
            pytest.skip(f"cannot listen on loopback: {exc}")
        try:
            result = await asyncio.to_thread(client, servers[0].sockets[0].getsockname()[1])
            await asyncio.sleep(0.2)  # let the handler write its last row
            return result
        finally:
            for s in servers:
                s.close()

    return asyncio.run(scenario()), events


def test_ldaps_completes_tls_and_records_it_on_every_row(tmp_path, monkeypatch):
    import socket
    import ssl

    hp = LDAPHoneypot()
    hp.tls_context = _tls_context(tmp_path)

    def client(port):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", port), 5) as raw:
            with ctx.wrap_socket(raw, server_hostname="dc01.corp.example.com") as tls:
                tls.sendall(bind_simple(1, "CN=admin," + BASE_DN, "Tls-only-secret"))
                return tls.recv(4096), tls.getpeercert(binary_form=True) is not None

    (reply, has_cert), events = _serve_and_run(hp, 636, client, monkeypatch)

    assert result_of(replies(reply)[0])[0] == 49
    assert has_cert
    ev = events[0]
    assert ev["password"] == "Tls-only-secret"
    assert ev["dst_port"] == 636
    assert ev["tls"] is True and ev["tls_version"].startswith("TLSv1")
    assert ev["tls_sni"] == "dc01.corp.example.com"


def test_something_that_is_not_tls_on_the_tls_port_leaves_a_row(tmp_path, monkeypatch):
    import socket

    hp = LDAPHoneypot()
    hp.tls_context = _tls_context(tmp_path)

    def client(port):
        with socket.create_connection(("127.0.0.1", port), 5) as raw:
            raw.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            raw.settimeout(3)
            try:
                return raw.recv(100)
            except OSError:
                return b""

    _, events = _serve_and_run(hp, 636, client, monkeypatch)

    assert [e["phase"] for e in events] == ["tls_handshake_failed"]
    assert events[0]["dst_port"] == 636 and events[0]["error"]
    assert events[0]["_attack_type"] == "SCANNER"


def test_starttls_upgrades_the_connection_when_the_decoy_has_a_certificate(tmp_path, monkeypatch):
    ldap3 = pytest.importorskip("ldap3")
    import ssl

    hp = LDAPHoneypot()
    hp.tls_context = _tls_context(tmp_path)

    def client(port):
        tls = ldap3.Tls(validate=ssl.CERT_NONE)
        server = ldap3.Server(
            "127.0.0.1", port=port, tls=tls, get_info=ldap3.NONE, connect_timeout=5
        )
        conn = ldap3.Connection(
            server, user="CN=admin," + BASE_DN, password="After-starttls", receive_timeout=5
        )
        conn.open()
        started = conn.start_tls()
        return started, conn.bind(), conn.result["description"]

    (started, bound, description), events = _serve_and_run(hp, 389, client, monkeypatch)

    assert started is True
    assert bound is False and description == "invalidCredentials"
    ext, bind = events[0], events[1]
    assert (
        ext["ext_name"] == "starttls"
        and ext["starttls_offered"] is True
        and ext.get("tls") is not True
    )
    assert (
        bind["password"] == "After-starttls"
        and bind["tls"] is True
        and bind["tls_via"] == "starttls"
    )
    assert ext["session_id"] == bind["session_id"]
