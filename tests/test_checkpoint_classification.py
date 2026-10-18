"""Check Point requests and the Chisel-server probe get a verdict on whatever decoy they hit.

Measured 2026-11-24, 30 days, six sensors, after a published intrusion campaign against Check
Point management servers: the fleet presents no Check Point product, so its scanners landed on
the nginx, NetScaler, PAN-OS, SharePoint and Kubernetes decoys. `/sslvpn/Login/Login` and
`/Login/Login` arrived on all six sensors and were unlabelled almost everywhere (`PANOS_PROBE`
where the PAN-OS decoy happened to answer). A `GET /` carrying
`Sec-WebSocket-Protocol: chisel-v3` — a search for somebody's Chisel tunnel server — reached
six decoys on two sensors from more than a dozen addresses with no verdict at all.

What was requested is in the request, not in which port answered.
"""

from __future__ import annotations

import pytest

from honeylens.classification.attack_classifier import classify_event_row
from honeylens.classification.rules import register_all
from honeylens.classification.text_rules import compile_rule


@pytest.fixture(scope="module")
def rules():
    out = {}

    def add(attack_type, name, pattern, flags=0, *, min_count=None):
        out[name] = (attack_type, compile_rule(pattern, flags, min_count=min_count))

    register_all(add)
    return out


def fired(rules, text):
    return {name for name, (_at, rx) in rules.items() if rx.search(text)}


@pytest.mark.parametrize(
    ("text", "rule", "verdict"),
    [
        ("GET /sslvpn/Login/Login HTTP/1.1", "checkpoint_sslvpn_portal_probe", "VPN_RECON"),
        ("GET /Login/Login HTTP/1.1", "checkpoint_portal_login_probe", "VPN_RECON"),
        ("GET /cgi-bin/login.tcl HTTP/1.1", "checkpoint_gaia_portal_probe", "VPN_RECON"),
        ("POST /web_api/login HTTP/1.1", "checkpoint_mgmt_api_probe", "VPN_RECON"),
        ("POST /web_api/v1.9/show-hosts HTTP/1.1", "checkpoint_mgmt_api_probe", "VPN_RECON"),
        ("POST /web_api/run-script HTTP/1.1", "checkpoint_mgmt_api_run_script", "RCE"),
        ("POST /web_api/v2/run-script HTTP/1.1", "checkpoint_mgmt_api_run_script", "RCE"),
        ("POST /cpmws/UpgradeSvcRemote HTTP/1.1", "checkpoint_cpm_service_probe", "VPN_RECON"),
        (
            "POST /clients/MyCRL HTTP/1.1\r\n\r\naCSHELL/../../../etc/passwd",
            "checkpoint_cve_2024_24919_mycrl",
            "LFI",
        ),
        ("GET / HTTP/1.1\r\nSec-WebSocket-Protocol: chisel-v3", "chisel_server_probe", "SCANNER"),
        ("GET / HTTP/1.1\r\nsec-websocket-protocol: chisel-v3", "chisel_server_probe", "SCANNER"),
    ],
)
def test_the_request_names_its_own_target(rules, text, rule, verdict):
    assert rule in fired(rules, text)
    assert rules[rule][0] == verdict


@pytest.mark.parametrize(
    "text",
    [
        "GET /login/login HTTP/1.1",  # a generic lower-case login path, sent by other scanners
        "GET /Css/Pictures/Login/Login-logo.png HTTP/1.1",
        "GET /Directory/Login/Login.aspx HTTP/1.1",
        "GET /cgi-bin/login/login HTTP/1.1",
        "GET /console/login/LoginForm.jsp HTTP/1.1",
        "GET /api/web_api_docs HTTP/1.1",
        "GET /checkpoint HTTP/1.1",
        "GET /.langgraph/checkpoint.sqlite HTTP/1.1",
        "GET / HTTP/1.1\r\nSec-WebSocket-Protocol: graphql-ws",
    ],
)
def test_lookalikes_measured_on_the_fleet_do_not_fire(rules, text):
    new = {
        "checkpoint_sslvpn_portal_probe", "checkpoint_portal_login_probe", "checkpoint_gaia_portal_probe",
        "checkpoint_mgmt_api_probe", "checkpoint_mgmt_api_run_script", "checkpoint_cpm_service_probe",
        "checkpoint_cve_2024_24919_mycrl", "chisel_server_probe",
    }  # fmt: skip
    assert not (fired(rules, text) & new)


def test_the_chisel_probe_is_labelled_from_a_stored_header_map():
    """The header arrives in `metadata.headers`, in the sender's letter case, not in the payload."""
    hits = classify_event_row(
        payload="GET / HTTP/1.1",
        protocol="HTTP",
        metadata={
            "method": "GET",
            "path": "/",
            "headers": {"sec-websocket-protocol": "chisel-v3", "Upgrade": "websocket"},
        },
    )

    assert ("SCANNER", "chisel_server_probe") in {(h[0], h[1]) for h in hits}


def test_a_check_point_path_is_labelled_from_a_stored_path():
    hits = classify_event_row(
        payload="GET /sslvpn/Login/Login body_len=0",
        protocol="HTTP",
        metadata={"method": "GET", "path": "/sslvpn/Login/Login", "headers": {"User-Agent": "x"}},
    )

    assert ("VPN_RECON", "checkpoint_sslvpn_portal_probe") in {(h[0], h[1]) for h in hits}


def test_the_history_these_rules_cover_has_an_additive_backfill_profile():
    """New rules label new rows only. The stored month gets its verdicts from a profile of the
    additive backfill, not from the nightly authoritative reprocess."""
    from honeylens.tools import backfill_rule_profile as tool

    profile = tool.PROFILES["checkpoint-and-chisel"]
    assert len(profile.rules) == 8 and "chisel_server_probe" in profile.rules
    # two day offsets plus the profile's own arguments, one per placeholder
    assert profile.slice_sql.count("%s") == 2 + len(tool._SLICE_ARGS[profile.name])
