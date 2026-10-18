"""Unrecognised datagrams from one source are one record per window, not one row each.

Measured 2026-11-21, the first fifteen hours of the UDP decoys that record what they do not
recognise: 16 empty datagrams from one address to the BACnet port were 16
``foreign_on_ics_port`` rows. A datagram costs its sender nothing and UDP has no connection to
hang a record on, so one row per datagram hands the size of the store to whoever sends.

The unit is the source in a window. The first unrecognised datagram from a source is written
at once, exactly as before — the evidence exists the moment it arrives. Everything else that
source sends in the next minute is counted and written as one follow-up record when the window
closes. Nothing is dropped: when the table of open windows is full the oldest one is flushed,
not discarded. And an unrecognised datagram still gets no reply.
"""

from __future__ import annotations

import pytest

from honeylens.honeypots.ics import foreign
from honeylens.honeypots.ics.foreign import ForeignDatagrams

A = ("203.0.113.9", 40000)
B = ("198.51.100.7", 5353)
TLS = bytes.fromhex("1603010200010001fc0303") + bytes(range(64))


class Clock:
    def __init__(self):
        self.t = 1_795_000_000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def table():
    clock = Clock()
    rows: list[tuple[tuple, dict, bytes | None]] = []
    agg = ForeignDatagrams(
        47808, "BACnet/IP", lambda addr, event, raw: rows.append((addr, event, raw)), clock=clock
    )
    return agg, rows, clock


def test_the_first_datagram_is_written_at_once_in_the_shape_it_had(table):
    agg, rows, _ = table

    agg.seen(A, TLS, "BVLC type is 0x16, not 0x81")

    assert len(rows) == 1
    addr, event, raw = rows[0]
    assert addr == A and raw == TLS
    assert event == foreign.foreign_event(47808, TLS, "BACnet/IP", "BVLC type is 0x16, not 0x81")
    assert "datagrams" not in event


def test_sixteen_empty_datagrams_are_two_records_not_sixteen(table):
    agg, rows, clock = table

    for _ in range(16):
        agg.seen(A, b"", "0 byte(s) is not a BVLC header")
        clock.t += 1
    assert len(rows) == 1  # the follow-up waits for the window

    clock.t += 60
    agg.flush_due()

    assert len(rows) == 2
    addr, event, _ = rows[1]
    assert addr == A
    assert event["phase"] == "foreign_on_ics_port" and event["ics"] is False
    assert event["aggregated"] is True
    assert event["datagrams"] == 15
    assert event["bytes_total"] == 0
    assert event["distinct_first_bytes"] == 1
    assert event["window_seconds"] == 60
    assert event["window_start"] < event["window_end"]
    assert "15" in event["payload"] and "BACnet/IP" in event["payload"]


def test_the_follow_up_counts_bytes_and_distinct_openers(table):
    agg, rows, clock = table

    agg.seen(A, TLS, "x")
    agg.seen(A, TLS, "x")
    agg.seen(A, b"GET / HTTP/1.1\r\n\r\n", "x")
    agg.seen(A, b"\x00" * 40, "x")
    clock.t += 61
    agg.flush_due()

    event = rows[1][1]
    assert event["datagrams"] == 3
    assert event["bytes_total"] == len(TLS) + 18 + 40
    assert event["distinct_first_bytes"] == 3
    assert rows[1][2] == TLS  # the sample kept is the first datagram counted


def test_a_lone_datagram_leaves_no_follow_up(table):
    agg, rows, clock = table

    agg.seen(A, TLS, "x")
    clock.t += 3600
    agg.flush_due()
    agg.flush_all()

    assert len(rows) == 1


def test_each_source_has_its_own_window_whatever_port_it_sends_from(table):
    agg, rows, clock = table

    agg.seen(A, TLS, "x")
    agg.seen((A[0], 40001), TLS, "x")  # same address, another source port
    agg.seen(B, TLS, "x")
    clock.t += 61
    agg.flush_due()

    assert [(addr[0], event.get("datagrams")) for addr, event, _ in rows] == [
        (A[0], None),
        (B[0], None),
        (A[0], 1),
    ]


def test_a_window_that_has_closed_starts_again_with_a_full_row(table):
    agg, rows, clock = table

    agg.seen(A, TLS, "x")
    agg.seen(A, TLS, "x")
    clock.t += 61
    agg.seen(A, TLS, "x")  # closes the old window on the way in

    assert [event.get("datagrams") for _, event, _ in rows] == [None, 1, None]


def test_a_full_table_flushes_the_oldest_window_and_discards_nothing(table):
    _, rows, clock = table
    agg = ForeignDatagrams(
        47808, "BACnet/IP", lambda a, e, r: rows.append((a, e, r)), clock=clock, max_sources=2
    )

    agg.seen(("192.0.2.1", 1), TLS, "x")
    agg.seen(("192.0.2.1", 1), TLS, "x")
    agg.seen(("192.0.2.1", 1), TLS, "x")
    clock.t += 1
    agg.seen(("192.0.2.2", 1), TLS, "x")
    clock.t += 1
    agg.seen(("192.0.2.3", 1), TLS, "x")  # third source: the oldest window must go

    counted = [(addr[0], event["datagrams"]) for addr, event, _ in rows if "datagrams" in event]
    assert counted == [("192.0.2.1", 2)]
    assert len(agg) == 2

    agg.flush_all()
    assert len(agg) == 0
    # every one of the five datagrams is in exactly one record: 3 immediate rows + 2 counted
    assert len(rows) == 4
    assert sum(event.get("datagrams", 1) for _, event, _ in rows) == 5


def test_the_distinct_opener_count_says_when_it_saturated(table):
    agg, rows, _ = table

    for i in range(foreign.DISTINCT_OPENERS_CAP + 50):
        agg.seen(A, i.to_bytes(4, "big"), "x")
    agg.flush_all()

    event = rows[1][1]
    assert event["datagrams"] == foreign.DISTINCT_OPENERS_CAP + 49
    assert event["distinct_first_bytes"] == foreign.DISTINCT_OPENERS_CAP
    assert event["distinct_first_bytes_saturated"] is True


# --- the two UDP decoys use it, and still answer nothing ------------------------------


class Transport:
    def __init__(self):
        self.sent: list[bytes] = []

    def sendto(self, data, addr=None):
        self.sent.append(data)


def _decoy(monkeypatch, which: str):
    events: list[tuple[dict, str | None, str | None]] = []

    def _log(protocol, peer, data, attack_type=None, severity=None, **_kw):
        events.append((data, attack_type, severity))
        return {}

    if which == "bacnet":
        from honeylens.honeypots import hp_bacnet as module

        proto = module.BACnetProtocol(module.BACnetHoneypot())
    else:
        from honeylens.honeypots.honeypots_config import get_profile
        from honeylens.honeypots.ics import profinet as module

        proto = module.ProfinetDatagramProtocol(profile=get_profile("profinet"))
    monkeypatch.setattr(module, "log_event", _log)
    transport = Transport()
    proto.connection_made(transport)
    return proto, events, transport


@pytest.mark.parametrize("which", ["bacnet", "profinet"])
def test_a_decoy_writes_two_records_for_a_burst_and_answers_none_of_it(monkeypatch, which):
    proto, events, transport = _decoy(monkeypatch, which)

    for _ in range(16):
        proto.datagram_received(b"", A)
    assert len(events) == 1

    proto.connection_lost(None)  # shutdown flushes what is still open

    assert transport.sent == []
    assert [(d["phase"], d.get("ics"), at, sev) for d, at, sev in events] == [
        ("foreign_on_ics_port", False, "SCANNER", "LOW"),
        ("foreign_on_ics_port", False, "SCANNER", "LOW"),
    ]
    assert events[1][0]["datagrams"] == 15


@pytest.mark.parametrize("which", ["bacnet", "profinet"])
def test_a_recognised_datagram_is_not_counted_as_foreign(monkeypatch, which):
    proto, events, _ = _decoy(monkeypatch, which)
    real = (
        bytes.fromhex("810b000c0120ffff00ff1008")
        if which == "bacnet"
        else bytes([4, 0]) + bytes(78)
    )

    proto.datagram_received(b"", A)
    proto.datagram_received(real, A)
    proto.datagram_received(real, A)
    proto.connection_lost(None)

    phases = [d["phase"] for d, *_ in events]
    assert phases.count("foreign_on_ics_port") == 1
    assert len(phases) == 3


# --- What the follow-up record keeps of each distinct datagram --------------------------------
# Review finding, 2026-11-21: the follow-up kept the bytes of one datagram only. A sender could
# open with noise (written in full), wait for nothing, and send the datagram that matters inside
# the same minute: it was counted, and its bytes were gone. Counting is not evidence.


def test_a_different_datagram_inside_the_window_keeps_its_own_bytes(table):
    agg, rows, clock = table
    exploit = b"\xde\xad\xbe\xef" + b"real payload after the decoy noise"

    agg.seen(A, b"noise", "x")
    agg.seen(A, b"noise", "x")
    agg.seen(A, b"noise", "x")
    agg.seen(A, exploit, "y")
    clock.t += 61
    agg.flush_due()

    samples = rows[1][1]["samples"]
    assert [s["datagrams"] for s in samples] == [2, 1]
    assert samples[1]["first_bytes_hex"] == exploit[: foreign._FIRST_BYTES].hex()
    assert samples[1]["client_bytes"] == len(exploit)
    assert samples[1]["defect"] == "y"
    assert samples[1]["foreign_protocol"] == foreign.guess_foreign(exploit)
    assert rows[1][1]["samples_omitted_datagrams"] == 0


def test_the_sample_list_is_bounded_and_says_what_it_left_out(table):
    agg, rows, clock = table

    agg.seen(A, b"first", "x")
    for i in range(foreign.FOREIGN_SAMPLES + 5):
        agg.seen(A, bytes([i]) * 20, "x")
    agg.seen(A, bytes([0]) * 20, "x")  # a repeat of a sampled opener is counted on its sample
    clock.t += 61
    agg.flush_due()

    event = rows[1][1]
    assert len(event["samples"]) == foreign.FOREIGN_SAMPLES
    assert event["samples"][0]["datagrams"] == 2
    assert event["samples_omitted_datagrams"] == 5
    assert event["datagrams"] == foreign.FOREIGN_SAMPLES + 6


def test_two_datagrams_that_share_their_first_bytes_are_two_samples(table):
    # A sample is one datagram, not one opener: a shared header must not merge two payloads.
    agg, rows, clock = table
    head = b"\x81\x0a\x00\x30" + b"\x00" * 28

    agg.seen(A, b"first", "x")
    agg.seen(A, head + b"benign", "x")
    agg.seen(A, head + b"exploit", "x")
    clock.t += 61
    agg.flush_due()

    samples = rows[1][1]["samples"]
    assert [s["client_bytes"] for s in samples] == [len(head) + 6, len(head) + 7]
    assert [s["datagrams"] for s in samples] == [1, 1]
    assert samples[0]["sha256"] != samples[1]["sha256"]


def test_leading_noise_cannot_crowd_out_the_last_datagram(table):
    # Half the samples are the first distinct datagrams, half are the most recent ones.
    agg, rows, clock = table
    last = b"the datagram sent after the noise"

    agg.seen(A, b"first", "x")
    for i in range(200):
        agg.seen(A, bytes([i]) * 24, "x")
    agg.seen(A, last, "y")
    clock.t += 61
    agg.flush_due()

    event = rows[1][1]
    assert len(event["samples"]) == foreign.FOREIGN_SAMPLES
    assert event["samples"][0]["first_bytes_hex"] == (bytes([0]) * 24).hex()
    assert event["samples"][-1]["preview"] == last.decode()
    assert event["samples"][-1]["defect"] == "y"
    assert event["samples_omitted_datagrams"] == 201 - foreign.FOREIGN_SAMPLES
