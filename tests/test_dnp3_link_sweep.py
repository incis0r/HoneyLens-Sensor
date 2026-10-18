"""A DNP3 address sweep is one record, and the outstation answers when it is found.

Measured 2026-11-21, the first fifteen hours of the decoy that records link-layer frames:
`honeypot-dnp3` went from 9 rows in 30 days to **30,825**. The frames are real and were
invisible before — `Request Link Status` is how DNP3 is discovered — but the unit was wrong.
Scanners send it to destination addresses 0-99 down one connection (100 or 101 rows each), and
three senders, one per sensor, sent a 100 x 100 matrix of address pairs: exactly 10,000 frames
in about three seconds, 10,000 rows from one connection. One row per frame turns a single
observation ("this address swept us") into a flood that buries every other row of the decoy.

And the decoy never answered. A sweep that hits the outstation's own address learns nothing,
so it sweeps on and leaves. The one sender that did learn our address — `185.180.141.48`, from
the reply to a Delay Measurement — immediately swept master addresses against it and issued a
device-attribute Read: the only sender on any industrial decoy whose next step used our answer.

So: link-layer-only frames on one connection are one `dnp3_link_sweep` record that counts every
frame; a link request addressed to our outstation gets the reply an outstation sends; and the
user-data reply goes out as unconfirmed user data (0x44), not under a secondary ACK (0x00) that
a conforming master discards.
"""

from __future__ import annotations

import asyncio
import logging

import pytest

from honeylens.honeypots import hp_dnp3 as hp
from honeylens.ics.dnp3 import header_crc_ok
from tests.ics_fakes import FakeReader, FakeWriter
from tests.test_ics_decode_dnp3 import app, frame

PEER = ("203.0.113.9", 4000)
OURS = 10
HTTP = b"GET / HTTP/1.1\r\nHost: scanner.example\r\n\r\n"

LINK_STATUS = 0xC9  # DIR, PRM, function 9
RESET_LINK = 0xC0  # DIR, PRM, function 0
TEST_LINK = 0xF2  # DIR, PRM, FCB, FCV, function 2


def status(dst: int, src: int = 0, bad_crc: bool = False) -> bytes:
    return frame(b"", control=LINK_STATUS, dst=dst, src=src, bad_crc=bad_crc)


def _decoy():
    decoy = hp.DNP3Honeypot.__new__(hp.DNP3Honeypot)
    decoy.profile = {}
    decoy.port = 20000
    decoy.logger = logging.getLogger("test-dnp3-sweep")
    decoy.station_address = OURS
    return decoy


@pytest.fixture
def run(monkeypatch):
    events: list[tuple[dict, str | None, str | None]] = []

    def _log(protocol, peer, data, attack_type=None, severity=None, proto=None, raw=None):
        events.append((data, attack_type, severity))
        return {}

    monkeypatch.setattr(hp, "log_event", _log)

    def _run(stream: bytes):
        writer = FakeWriter()
        asyncio.run(_decoy().handle_connection(FakeReader(stream), writer, PEER))
        return events, bytes(writer.sent)

    return _run


# --- A. One record per sweep ----------------------------------------------------------


def test_a_hundred_address_sweep_is_one_record(run):
    stream = b"".join(status(dst) for dst in range(100))

    events, _ = run(stream)

    assert len(events) == 1
    data, attack_type, severity = events[0]
    assert (attack_type, severity) == ("ICS_RECON", "LOW")
    assert data["phase"] == "dnp3_link_sweep"
    assert data["frames"] == 100
    assert data["link_functions"] == {"Request Link Status": 100}
    assert (data["dst_min"], data["dst_max"], data["dst_distinct"]) == (0, 99, 100)
    assert data["dst_contiguous"] is True
    assert (data["src_min"], data["src_max"], data["src_distinct"]) == (0, 0, 1)
    assert data["own_address_hit"] is True
    assert data["first_frame_hex"] == status(0).hex()
    assert data["last_frame_hex"] == status(99).hex()
    assert data["flush_reason"] == "connection_end"
    assert data["duration_ms"] >= 0
    assert "100" in data["payload"] and "Request Link Status" in data["rule"]


def test_the_sweep_record_still_carries_a_frame_the_ingest_can_decode(run):
    events, _ = run(status(0) + status(1))

    data = events[0][0]
    assert data["frame_hex"] == status(0).hex()
    assert data["dst_port"] == 20000 and data["station_address"] == OURS
    assert data["dl_control"] == LINK_STATUS and data["dl_dst"] == 0 and data["dl_src"] == 0
    assert data["header_crc_ok"] is True


def test_the_ten_thousand_frame_matrix_is_one_record(run):
    """100 x 100 address pairs down one connection: 10,000 rows on each of three sensors."""
    stream = b"".join(status(dst, src) for src in range(100) for dst in range(100))

    events, _ = run(stream)

    assert len(events) == 1
    data = events[0][0]
    assert data["frames"] == 10_000
    assert (data["dst_distinct"], data["src_distinct"]) == (100, 100)
    assert data["dst_contiguous"] is True and data["src_contiguous"] is True
    assert (data["src_min"], data["src_max"]) == (0, 99)


def test_a_sweep_with_holes_is_not_called_contiguous(run):
    events, _ = run(status(1) + status(5) + status(9))

    data = events[0][0]
    assert (data["dst_min"], data["dst_max"], data["dst_distinct"]) == (1, 9, 3)
    assert data["dst_contiguous"] is False
    assert data["own_address_hit"] is False


def test_a_single_link_frame_keeps_the_shape_it_had(run):
    events, _ = run(status(1, 1024))

    assert len(events) == 1
    data = events[0][0]
    assert data["phase"] == "dnp3_link"
    assert data["rule"] == "Request Link Status"
    assert data["dl_control"] == LINK_STATUS and data["dl_dst"] == 1 and data["dl_src"] == 1024
    assert data["frame_hex"] == status(1, 1024).hex()
    assert "frames" not in data


def test_mixed_link_functions_are_counted_by_name(run):
    stream = frame(b"", control=RESET_LINK) + status(1) + status(2)

    data = run(stream)[0][0][0]

    assert data["frames"] == 3
    assert data["link_functions"] == {"Reset Link States": 1, "Request Link Status": 2}


def test_an_application_frame_flushes_the_sweep_first(run):
    read = frame(app(1, bytes([1, 2, 6])), dst=OURS, src=3)

    events, _ = run(status(1) + status(2) + read + status(3) + status(4) + status(5))

    assert [d["phase"] for d, *_ in events] == [
        "dnp3_link_sweep",
        "dnp3_request",
        "dnp3_link_sweep",
    ]
    assert [d.get("frames") for d, *_ in events] == [2, None, 3]
    assert events[0][0]["flush_reason"] == "application_frame"
    assert events[2][0]["flush_reason"] == "connection_end"


def test_a_sweep_that_loses_framing_is_recorded_before_the_desync(run):
    events, _ = run(status(1) + status(2) + HTTP)

    assert [d["phase"] for d, *_ in events] == ["dnp3_link_sweep", "ics_desync"]
    assert events[0][0]["frames"] == 2
    assert events[1][0]["frames_before"] == 2


def test_the_frame_bound_splits_a_record_and_loses_no_frame(run, monkeypatch):
    monkeypatch.setattr(hp, "SWEEP_MAX_FRAMES", 10)

    events, _ = run(b"".join(status(dst) for dst in range(25)))

    assert [d["frames"] for d, *_ in events] == [10, 10, 5]
    assert [d["sweep_part"] for d, *_ in events] == [1, 2, 3]
    assert [d["flush_reason"] for d, *_ in events] == [
        "frame_bound",
        "frame_bound",
        "connection_end",
    ]
    assert sum(d["frames"] for d, *_ in events) == 25
    assert [(d["dst_min"], d["dst_max"]) for d, *_ in events] == [(0, 9), (10, 19), (20, 24)]


def test_the_time_bound_splits_a_record(run, monkeypatch):
    ticks = iter([0.0, 1.0, 2.0, 100.0, 101.0, 102.0, 103.0, 104.0, 105.0, 106.0])
    monkeypatch.setattr(hp, "_now", lambda: next(ticks))

    events, _ = run(b"".join(status(dst) for dst in range(4)))

    assert [d.get("frames", 1) for d, *_ in events] == [3, 1]
    assert events[0][0]["flush_reason"] == "time_bound"
    assert sum(d.get("frames", 1) for d, *_ in events) == 4


def test_a_cancelled_connection_still_leaves_its_sweep(monkeypatch):
    """The base class cancels a handler at CONNECTION_TIMEOUT; the record must survive that."""
    events: list[dict] = []
    monkeypatch.setattr(hp, "log_event", lambda _p, _peer, data, *a, **k: events.append(data))

    class ThenSilence(FakeReader):
        async def readexactly(self, n: int) -> bytes:
            if len(self._buf) < n:
                await asyncio.sleep(30)
            return await super().readexactly(n)

    async def go():
        handler = _decoy().handle_connection(
            ThenSilence(status(1) + status(2) + status(3)), FakeWriter(), PEER
        )
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(handler, timeout=0.05)

    asyncio.run(go())

    assert [e["phase"] for e in events] == ["dnp3_link_sweep"]
    assert events[0]["frames"] == 3


# --- B. The outstation answers when it is addressed -----------------------------------


def _fields(reply: bytes) -> tuple[int, int, int, int]:
    assert reply[:2] == b"\x05\x64" and len(reply) == 10
    assert header_crc_ok(reply)
    return (
        reply[2],
        reply[3],
        int.from_bytes(reply[4:6], "little"),
        int.from_bytes(reply[6:8], "little"),
    )


def test_a_link_status_request_to_our_address_gets_link_status(run):
    events, sent = run(status(OURS, src=3))

    length, control, dst, src = _fields(sent)
    assert (length, control) == (5, 0x0B)  # DIR 0, PRM 0, function 11: Link Status
    assert (dst, src) == (3, OURS)
    assert events[0][0]["answered"] == 1


@pytest.mark.parametrize("control", [RESET_LINK, TEST_LINK], ids=["reset-link", "test-link"])
def test_reset_and_test_link_to_our_address_get_an_ack(run, control):
    _, sent = run(frame(b"", control=control, dst=OURS, src=7))

    length, reply_control, dst, src = _fields(sent)
    assert (length, reply_control) == (5, 0x00)
    assert (dst, src) == (7, OURS)


@pytest.mark.parametrize("dst", [0, 9, 11, 1024, 0xFFFD, 0xFFFE, 0xFFFF])
def test_a_link_request_to_another_address_or_broadcast_is_not_answered(run, dst):
    """An outstation ignores a frame that is not addressed to it, and never answers broadcast."""
    events, sent = run(status(dst, src=3))

    assert sent == b""
    assert events[0][0]["answered"] == 0


def test_a_sweep_gets_exactly_one_answer_at_our_address(run):
    events, sent = run(b"".join(status(dst, src=3) for dst in range(100)))

    assert len(sent) == 10
    assert _fields(sent)[1:] == (0x0B, 3, OURS)
    assert events[0][0]["answered"] == 1 and events[0][0]["own_address_hit"] is True


def test_a_link_request_with_a_bad_crc_is_counted_and_not_answered(run):
    """A real outstation drops a frame whose header CRC fails; answering it gives us away."""
    events, sent = run(status(OURS, src=3, bad_crc=True) + status(1))

    assert sent == b""
    data = events[0][0]
    assert data["frames"] == 2 and data["crc_bad"] == 1 and data["answered"] == 0


@pytest.mark.parametrize("control", [0x0B, 0x00, 0x8B], ids=["status", "ack", "status-from-master"])
def test_a_secondary_frame_is_never_answered(run, control):
    events, sent = run(frame(b"", control=control, dst=OURS, src=3))

    assert sent == b""
    assert events[0][0]["answered"] == 0


def test_a_primary_function_the_outstation_does_not_implement_is_not_answered(run):
    _, sent = run(frame(b"", control=0xC1, dst=OURS, src=3))

    assert sent == b""


def test_user_data_goes_out_as_unconfirmed_user_data(run):
    """Control 0x00 is a secondary ACK; a master's link layer discards user data under it."""
    _, sent = run(frame(app(1, bytes([1, 2, 6])), dst=OURS, src=3))

    assert sent[:2] == b"\x05\x64" and header_crc_ok(sent[:10])
    assert sent[3] == 0x44  # DIR 0, PRM 1, function 4: Unconfirmed User Data
    assert int.from_bytes(sent[4:6], "little") == 3
    assert int.from_bytes(sent[6:8], "little") == OURS
