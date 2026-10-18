"""CLDAP (LDAP over UDP 389): record everything, answer almost nothing.

A UDP service that answers is a reflector: the "source" of a datagram is whatever the sender
wrote, and a RootDSE query of 50 bytes draws about 3,000 from a real domain controller. The
decoy therefore answers only the netlogon ping, only while the answer stays small against the
request, and only a few times per source per window. Everything else is recorded and gets
silence. One source that repeats itself costs one row and one follow-up row, not a row per
datagram.
"""

from __future__ import annotations

import pytest

import honeylens.honeypots.hp_cldap as c
from tests.test_hp_ldap_decoy import (
    BASE_DN,
    bind_simple,
    entry_attrs,
    netlogon_ping,
    present,
    replies,
    search,
)


class Transport:
    def __init__(self):
        self.sent: list[tuple[bytes, tuple]] = []

    def sendto(self, data: bytes, addr: tuple) -> None:
        self.sent.append((data, addr))


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def decoy(monkeypatch):
    events: list[dict] = []

    def fake_log_event(protocol, peer, event, attack_type=None, severity=None, **kw):
        events.append({**event, "_protocol": protocol, "_peer": peer, "_attack_type": attack_type})

    monkeypatch.setattr(c, "log_event", fake_log_event)
    clock = Clock()
    protocol = c.CLDAPProtocol(c.CLDAPHoneypot(), clock=clock)
    transport = Transport()
    protocol.connection_made(transport)
    return protocol, transport, events, clock


A = ("198.51.100.7", 40000)
B = ("198.51.100.8", 40001)


def test_a_netlogon_ping_is_answered_and_recorded(decoy):
    protocol, transport, events, _ = decoy
    request = netlogon_ping(9, "corp.example.com")

    protocol.datagram_received(request, A)

    ((reply, addr),) = transport.sent
    assert addr == A
    out = replies(reply)
    assert [r["op"] for r in out] == [0x64, 0x65] and out[0]["id"] == 9
    assert entry_attrs(out[0])["netlogon"][0][:2] == b"\x17\x00"
    ev = events[0]
    assert ev["_protocol"] == "cldap"
    assert ev["phase"] == "search_request" and ev["transport"] == "udp"
    assert ev["intent"] == ["netlogon_ping"] and ev["netlogon_dns_domain"] == "corp.example.com"
    assert (
        ev["reply"] == "sent"
        and ev["reply_len"] == len(reply)
        and ev["request_len"] == len(request)
    )
    assert ev["source_unverified"] is True
    assert ev["dst_port"] == 389
    assert ev["_attack_type"] == "LDAP_RECON"


def test_the_netlogon_answer_stays_small_against_the_request(decoy):
    protocol, transport, _, _ = decoy
    request = netlogon_ping(1, "corp.example.com")

    protocol.datagram_received(request, A)

    assert len(transport.sent[0][0]) <= c.MAX_AMPLIFICATION * len(request)


def test_a_reply_that_would_amplify_is_withheld(decoy, monkeypatch):
    protocol, transport, events, _ = decoy
    monkeypatch.setattr(c, "MAX_AMPLIFICATION", 1.0)

    protocol.datagram_received(netlogon_ping(1, "corp.example.com"), A)

    assert transport.sent == []
    assert events[0]["reply"] == "withheld_amplification"


def test_replies_can_be_switched_off_for_a_sensor_on_someone_elses_network(monkeypatch):
    events: list[dict] = []
    monkeypatch.setattr(c, "log_event", lambda protocol, peer, event, **kw: events.append(event))
    monkeypatch.setenv("HP_CLDAP_REPLIES", "0")
    protocol = c.CLDAPProtocol(c.CLDAPHoneypot())
    transport = Transport()
    protocol.connection_made(transport)

    protocol.datagram_received(netlogon_ping(1, "corp.example.com"), A)

    assert transport.sent == []
    assert (
        events[0]["reply"] == "withheld_disabled"
        and events[0]["netlogon_dns_domain"] == "corp.example.com"
    )


def test_a_rootdse_query_over_udp_is_recorded_and_never_answered(decoy):
    protocol, transport, events, _ = decoy

    protocol.datagram_received(search(1, "", 0, present("objectClass")), A)

    assert transport.sent == []
    ev = events[0]
    assert ev["intent"] == ["rootdse"] and ev["filter"] == "(objectClass=*)"
    assert ev["reply"] == "withheld_amplification"
    assert ev["amplification_probe"] is True


def test_a_ping_for_another_domain_gets_only_the_short_done(decoy):
    protocol, transport, events, _ = decoy
    request = netlogon_ping(1, "victim.example.org")

    protocol.datagram_received(request, A)

    out = replies(transport.sent[0][0])
    assert [r["op"] for r in out] == [0x65]
    assert len(transport.sent[0][0]) < len(request)
    assert events[0]["netlogon_answered"] is False


def test_one_source_gets_a_few_replies_per_window_and_one_follow_up_row(decoy):
    protocol, transport, events, clock = decoy
    request = netlogon_ping(1, "corp.example.com")

    for _ in range(50):
        protocol.datagram_received(request, A)
    assert len(transport.sent) == c.REPLIES_PER_SOURCE
    assert len(events) == 1  # the first one, at once

    clock.now += c.WINDOW + 1
    protocol.flush_due()

    assert len(events) == 2
    follow = events[1]
    assert follow["phase"] == "repeated_datagrams"
    assert follow["kind"] == "netlogon_ping"
    assert follow["datagrams"] == 49 and follow["bytes_total"] == 49 * len(request)
    assert follow["replies_sent"] == c.REPLIES_PER_SOURCE - 1
    assert follow["replies_withheld"] == 50 - c.REPLIES_PER_SOURCE
    assert follow["_peer"][0] == A[0]


def test_the_reply_budget_is_per_address_whatever_the_source_port(decoy):
    protocol, transport, _, _ = decoy

    for port in range(20):
        protocol.datagram_received(netlogon_ping(1, "corp.example.com"), (A[0], 50000 + port))

    assert len(transport.sent) == c.REPLIES_PER_SOURCE


def test_another_source_has_its_own_budget_and_a_new_window_refills_it(decoy):
    protocol, transport, events, clock = decoy
    request = netlogon_ping(1, "corp.example.com")
    for _ in range(10):
        protocol.datagram_received(request, A)

    protocol.datagram_received(request, B)
    assert transport.sent[-1][1] == B

    clock.now += c.WINDOW + 1
    protocol.datagram_received(request, A)
    assert transport.sent[-1][1] == A
    assert [e["phase"] for e in events].count("search_request") == 3


def test_the_decoy_as_a_whole_has_a_reply_ceiling(decoy, monkeypatch):
    protocol, transport, _, _ = decoy
    monkeypatch.setattr(c, "REPLIES_GLOBAL", 5)

    for i in range(40):
        protocol.datagram_received(netlogon_ping(1, "corp.example.com"), (f"203.0.113.{i}", 4000))

    assert len(transport.sent) == 5


def test_different_questions_from_one_source_are_separate_rows(decoy):
    protocol, _, events, _ = decoy

    protocol.datagram_received(netlogon_ping(1, "corp.example.com"), A)
    protocol.datagram_received(search(2, "", 0, present("objectClass")), A)
    protocol.datagram_received(search(3, BASE_DN, 2, present("cn")), A)

    assert [e["phase"] for e in events] == ["search_request"] * 3
    assert events[2]["reply"] == "withheld_amplification"


def test_a_second_ping_for_another_domain_is_a_row_of_its_own(decoy):
    """Measured 2026-11-24 from a Windows client: a ping for a second domain inside the window
    was folded into the repeat count and the domain it named was lost."""
    protocol, _, events, _ = decoy

    protocol.datagram_received(netlogon_ping(1, "corp.example.com"), A)
    protocol.datagram_received(netlogon_ping(2, "victim.example.org"), A)
    protocol.datagram_received(netlogon_ping(3, "victim.example.org"), A)  # a retry: same question

    assert [e.get("netlogon_dns_domain") for e in events] == [
        "corp.example.com",
        "victim.example.org",
    ]
    protocol.flush_all()
    assert [e["datagrams"] for e in events if e["phase"] == "repeated_datagrams"] == [1]


def test_one_source_cannot_buy_unlimited_rows_by_varying_the_question(decoy):
    protocol, _, events, _ = decoy

    for i in range(100):
        protocol.datagram_received(netlogon_ping(1, f"d{i}.example.org"), A)
    protocol.flush_all()

    written_at_once = [e for e in events if e["phase"] == "search_request"]
    assert len(written_at_once) == c.MAX_DISTINCT_PER_SOURCE + 1  # the last one opens the overflow
    follow = [e for e in events if e["phase"] == "repeated_datagrams"]
    assert len(written_at_once) + sum(e["datagrams"] for e in follow) == 100
    assert follow[-1]["distinct_overflow"] is True


def test_a_bind_over_udp_is_recorded_without_a_reply(decoy):
    protocol, transport, events, _ = decoy

    protocol.datagram_received(bind_simple(1, "cn=admin", "secret"), A)

    assert transport.sent == []
    assert events[0]["phase"] == "bind_request" and events[0]["password"] == "secret"
    assert events[0]["reply"] == "none" and events[0]["_attack_type"] == "CREDENTIAL"


def test_a_datagram_that_is_not_ldap_is_recorded_once_per_source_and_window(decoy):
    protocol, transport, events, clock = decoy

    for _ in range(30):
        protocol.datagram_received(b"\x00\x01\x02\x03 not ldap", A)
    clock.now += c.WINDOW + 1
    protocol.flush_due()

    assert transport.sent == []
    assert [e["phase"] for e in events] == ["foreign_protocol", "repeated_datagrams"]
    assert events[0]["first_bytes_hex"].startswith("00010203")
    assert events[0]["_attack_type"] == "SCANNER"
    assert events[1]["datagrams"] == 29 and events[1]["kind"] == "foreign"


def test_an_empty_datagram_does_not_raise(decoy):
    protocol, transport, events, _ = decoy

    protocol.datagram_received(b"", A)

    assert transport.sent == [] and events[0]["phase"] == "foreign_protocol"


def test_shutdown_writes_what_was_counted(decoy):
    protocol, _, events, _ = decoy
    for _ in range(3):
        protocol.datagram_received(netlogon_ping(1, "corp.example.com"), A)

    protocol.flush_all()

    assert events[-1]["phase"] == "repeated_datagrams" and events[-1]["datagrams"] == 2


def test_the_table_of_open_windows_is_bounded_and_loses_no_count(decoy, monkeypatch):
    protocol, _, events, _ = decoy
    monkeypatch.setattr(c, "MAX_WINDOWS", 4)

    for i in range(10):
        for _ in range(2):
            protocol.datagram_received(b"\x01junk", (f"203.0.113.{i}", 1))
    protocol.flush_all()

    assert len(protocol.windows) == 0
    assert sum(e.get("datagrams", 0) for e in events if e["phase"] == "repeated_datagrams") == 10
    assert [e["phase"] for e in events].count("foreign_protocol") == 10


def test_the_manifest_runs_cldap_as_its_own_udp_decoy():
    from honeylens.honeypots import manifest

    hp = manifest.get("cldap")
    assert hp.udp and hp.ports == (389,) and hp.port_map == [(30389, 389)]
    assert hp.ttl_profile == "windows" and hp.profile == "services"
    assert hp.runtime_env["HP_CLDAP_PORT"] == "30389"
    ldap = manifest.get("ldap")
    assert ldap.ports == (389, 636, 3268, 3269) and not ldap.udp
    assert ldap.identity == "ldap" and "HP_LDAP_CERT" in ldap.runtime_env
