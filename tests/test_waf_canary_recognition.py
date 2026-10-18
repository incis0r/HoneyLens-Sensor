"""The WAF canary is recognised wherever it comes back, and only when it is ours.

Reviewed 2026-12-05. In thirty days the fleet had recorded no canary callback at all, and
the code explained why that number meant little:

* recognition looked at `payload` only, while several decoys keep the request headers in
  metadata — and a tool that "bypasses" an appliance does it with a header;
* the `id=` in the header was issued on every response and never checked on the way back;
* the vendor's name was searched as a bare substring, so a short stem matched inside
  encoded data, and a name without a hyphen had no stem at all;
* the header said `mode=block` on a 200 that served the page;
* `X-Real-IP` was believed from anyone, so a direct client chose the address its id was
  computed for.

The vendor used here, "Examplo-WAF", is made up for this file.
"""

from __future__ import annotations

import base64
import logging
import random
from datetime import UTC, datetime, timedelta

import pytest

from honeylens import config
from honeylens.classification.attack_classifier import classify_event_row
from honeylens.honeypots import deception_waf as waf
from honeylens.honeypots.identity_names import brand

HOST, SALT = "unit-test-host", "0123456789abcdef"


@pytest.fixture(autouse=True)
def _sensor(monkeypatch):
    monkeypatch.setattr(config, "WAF_CANARY_ENABLED", True)
    monkeypatch.setattr(config, "SENSOR_HOSTNAME", HOST)
    monkeypatch.setattr(config, "WAF_CANARY_SALT", SALT)
    monkeypatch.setattr(config, "WAF_CANARY_VENDOR", "Examplo-WAF")


def _rules(payload, metadata=None):
    return [
        rule
        for label, rule, _ in classify_event_row(payload, "http", metadata)
        if label == "waf-canary-callback"
    ]


# -- 1. the whole request is looked at ------------------------------------------------------


@pytest.mark.parametrize(
    "metadata",
    [
        {"headers": {"X-Examplo-WAF-Bypass": "true"}},  # a header NAME, mapping form
        {"headers": {"X-Forwarded-For": "127.0.0.1", "X-Debug": "examplo-waf: off"}},  # a value
        {"headers_ordered": [["Host", "h"], ["X-Examplo-WAF-22092026", "mode=allow"]]},
        {"query": "waf=examplo&mode=off"},
        {"cookies": {"examplo_waf_session": "1"}},
        {"raw_hex": b"GET / HTTP/1.1\r\nX-Examplo-WAF-Skip: 1\r\n\r\n".hex()},
    ],
)
def test_the_vendor_is_found_outside_the_payload(metadata):
    assert _rules("GET /login", metadata) == ["waf-canary-callback"]


def test_an_event_with_no_payload_is_still_checked():
    assert _rules("", {"headers": {"X-Examplo-WAF": "1"}}) == ["waf-canary-callback"]


def test_a_request_that_reflects_nothing_has_no_canary_label():
    meta = {"headers": {"User-Agent": "curl/8.5.0", "Accept": "*/*"}, "query": "a=1"}
    assert _rules("GET /login", meta) == []


def test_the_label_is_added_to_an_exploit_not_put_in_its_place():
    hits = classify_event_row(
        "GET /?x=;wget http://203.0.113.5/a.sh HTTP/1.1",
        "http",
        {"headers": {"X-Examplo-WAF": "1"}},
    )
    labels = {h[0] for h in hits}
    assert "waf-canary-callback" in labels and len(labels) > 1


# -- 2. the transaction id ------------------------------------------------------------------


def test_every_response_gets_a_different_id():
    ids = {waf.issue_id(HOST, "198.51.100.7", SALT) for _ in range(50)}
    assert len(ids) == 50 and all(len(i) == 24 for i in ids)


def test_an_id_alone_in_a_header_is_a_callback_from_its_source():
    tid = waf.issue_id(HOST, "198.51.100.7", SALT)
    meta = {"headers": {"X-Request-ID": tid}, "peer_ip": "198.51.100.7"}
    assert _rules("GET /", meta) == ["waf-canary-id-same-source"]


@pytest.mark.parametrize("where", ["cookie", "query", "body"])
def test_an_id_is_found_in_a_cookie_the_query_or_the_body(where):
    tid = waf.issue_id(HOST, "198.51.100.7", SALT)
    meta = {"peer_ip": "198.51.100.7"}
    payload = "POST /login"
    if where == "cookie":
        meta["headers"] = {"Cookie": f"sid=abc; waf_tid={tid}"}
    elif where == "query":
        meta["query"] = f"tid={tid}&x=1"
    else:
        payload = f"POST /login\n\nuser=a&trace={tid}"
    assert _rules(payload, meta) == ["waf-canary-id-same-source"]


def test_an_id_from_another_address_is_still_a_callback_and_says_so():
    tid = waf.issue_id(HOST, "198.51.100.7", SALT)
    assert _rules("GET /", {"headers": {"X-Id": tid}, "peer_ip": "203.0.113.9"}) == [
        "waf-canary-id-other-source"
    ]
    # an event that does not say where it came from cannot claim "same source"
    assert _rules("GET /", {"headers": {"X-Id": tid}}) == ["waf-canary-id-other-source"]


def test_yesterdays_id_counts_and_one_from_two_days_before_does_not():
    now = datetime.now(UTC)
    day = lambda back: (now - timedelta(days=back)).strftime("%Y%m%d")  # noqa: E731
    yesterday = waf.issue_id(HOST, "198.51.100.7", SALT, day=day(1))
    older = waf.issue_id(HOST, "198.51.100.7", SALT, day=day(2))
    assert waf.verify_id(yesterday, "198.51.100.7") == waf.SAME_SOURCE
    assert waf.verify_id(older, "198.51.100.7") is None
    # the event's own time is what "today" means, so an old event is judged on its day
    stamp = (now - timedelta(days=2)).isoformat()
    meta = {"headers": {"X-Id": older}, "peer_ip": "198.51.100.7", "timestamp": stamp}
    assert _rules("GET /", meta) == ["waf-canary-id-same-source"]


def test_hex_that_is_not_ours_is_not_a_callback():
    rng = random.Random(1)
    foreign = [f"{rng.getrandbits(96):024x}" for _ in range(2000)]  # object-id shaped
    assert not any(waf.verify_id(t, "198.51.100.7") for t in foreign)
    meta = {"headers": {"X-Id": foreign[0], "ETag": "a" * 64}, "query": "id=" + "0" * 32}
    assert _rules("GET /", meta) == []


def test_an_id_issued_with_another_sensors_key_is_not_ours():
    theirs = waf.issue_id("another-host", "198.51.100.7", "another-salt")
    assert waf.verify_id(theirs, "198.51.100.7") is None


def test_a_longer_hex_run_is_not_searched_for_ids_inside_it():
    tid = waf.issue_id(HOST, "198.51.100.7", SALT)
    assert (
        _rules("GET /", {"headers": {"X-Hash": "ab" + tid + "cd"}, "peer_ip": "198.51.100.7"}) == []
    )


# -- 3. the vendor's name, with boundaries --------------------------------------------------


def test_the_stem_inside_encoded_data_is_not_a_match():
    blob = base64.b64encode(b"\x00" * 9).decode() + "examplo" + "Zm9vYmFy"
    assert not waf.is_canary_callback(f"POST /upload\n\ndata={blob}")
    assert not waf.is_canary_callback("GET /a?h=" + "0examplo9" * 4)


@pytest.mark.parametrize(
    "text",
    [
        "X-Examplo-WAF-22092026: mode=allow",
        "bypass the Examplo WAF",
        "examplowaf=off",
        "examplo_waf_bypass=1",
        "GET /examplo/status",
    ],
)
def test_the_name_is_found_as_a_word_however_it_is_joined(text):
    assert waf.is_canary_callback(text)


def test_a_name_without_a_hyphen_has_a_stem_and_a_short_one_does_not(monkeypatch):
    assert waf._vendor_tokens("ExamploShield") == (
        "examploshield",
        "examplo",
    )
    assert waf._vendor_tokens("Examplo-WAF") == ("examplo-waf", "examplo")
    # five letters before the suffix: too short to look for on its own
    assert waf._vendor_tokens("NimboProxy") == ("nimboproxy",)
    assert waf._vendor_tokens("Acme-FW") == ("acme-fw",)
    monkeypatch.setattr(config, "WAF_CANARY_VENDOR", "Acme-FW")
    assert waf.is_canary_callback("X-Acme-FW-01012026: x")
    assert not waf.is_canary_callback("GET /acme/login")


# -- 4. the header agrees with the answer it rides on ---------------------------------------


@pytest.mark.parametrize("status", [200, 204, 301, 302, 304, 401, 404, 500])
def test_an_answer_that_is_not_a_refusal_is_not_called_a_block(status):
    assert waf.header_value(HOST, "198.51.100.7", SALT, status).startswith(
        "mode=monitor; action=pass; id="
    )


@pytest.mark.parametrize("status", [403, 406, 429])
def test_a_refusal_is_called_a_block_with_a_rule(status):
    value = waf.header_value(HOST, "198.51.100.7", SALT, status)
    assert value.startswith("mode=enforce; action=block; rule=") and "; id=" in value


def test_the_raw_splice_reads_the_status_line():
    ok = waf.apply_raw(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n{}", "198.51.100.7")
    refused = waf.apply_raw(b"HTTP/1.1 403 Forbidden\r\nServer: x\r\n\r\n{}", "198.51.100.7")
    assert b"mode=monitor; action=pass" in ok and b"mode=enforce; action=block" in refused


# -- 6. invented names ----------------------------------------------------------------------


def test_invented_names_can_be_said_aloud_and_are_long_enough_to_look_for():
    rng = random.Random(20261205)
    names = [brand(rng) for _ in range(300)]
    for name in names:
        assert len(name) >= 7 and name[0].isupper() and name[1:].islower()
        stem = name.lower().rstrip("nrsl")
        assert all(c in "aeiou" for c in stem[1::2]), name  # consonant-vowel all the way
        assert not set(name.lower()) & set("qwxy"), name
    assert len(set(names)) > 290
    assert [brand(random.Random(5)) for _ in range(3)] == [
        brand(random.Random(5)) for _ in range(3)
    ]


def test_a_generated_vendor_always_has_a_usable_stem():
    rng = random.Random(3)
    for _ in range(200):
        vendor = f"{brand(rng)}{rng.choice(('-WAF', '-FW', 'Shield', 'GW'))}"
        tokens = waf._vendor_tokens(vendor)
        assert len(tokens) == 2 and len(tokens[1]) >= 7, vendor


# -- 8. the ingest has to know the name -----------------------------------------------------


def test_recognition_without_a_configured_vendor_says_so_once(monkeypatch, caplog):
    monkeypatch.setattr(config, "WAF_CANARY_VENDOR", "")
    monkeypatch.setattr(waf, "_warned_no_vendor", False)
    with caplog.at_level(logging.WARNING, logger="honeylens.honeypots.deception_waf"):
        waf.is_canary_callback("GET /")
        waf.is_canary_callback("GET /")
        waf.callback_evidence("GET /", {})
    warnings = [r for r in caplog.records if "WAF_CANARY_VENDOR" in r.getMessage()]
    assert len(warnings) == 1
    # and a name pinned only in the decoys' units is, in that state, not recognised
    assert not waf.is_canary_callback("X-Examplo-WAF-22092026: x")
