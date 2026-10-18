"""An alert on our listener's answer is about the peer, not about us (ingest/suricata.py).

Measured 2026-12-03: every Suricata row classed `own_infra` on one sensor (361,642) and
`internal` on another (324,638) had the sensor's own address as `src_ip` and a decoy's service
port as `src_port`. 10,199 of them were refused `sa` logins.
"""

from honeylens.ingest.suricata import attribute_alert, classify_attack

PEER = "203.0.113.7"
SENSOR = "198.51.100.10"


def _reply(**over):
    alert = {
        "src_ip": SENSOR,
        "src_port": 3389,
        "dest_ip": PEER,
        "dest_port": 57747,
        "direction": "to_client",
        "flow": {"src_ip": PEER, "dest_ip": SENSOR, "src_port": 57747, "dest_port": 3389},
    }
    alert.update(over)
    return alert


def test_a_reply_is_attributed_to_the_peer_on_the_service_port():
    assert attribute_alert(_reply()) == (PEER, 57747, 3389, True)


def test_a_request_keeps_the_packet_addresses():
    alert = {
        "src_ip": PEER,
        "src_port": 57747,
        "dest_ip": SENSOR,
        "dest_port": 3389,
        "direction": "to_server",
        "flow": {"src_ip": PEER, "dest_ip": SENSOR, "src_port": 57747, "dest_port": 3389},
    }
    assert attribute_alert(alert) == (PEER, 57747, 3389, False)


def test_an_answer_to_a_flow_we_opened_stays_ours():
    # Our own lookup: the service answers us. The initiator is the sensor, so nothing external
    # may be named as the source of our own traffic.
    alert = {
        "src_ip": "192.0.2.50",
        "src_port": 443,
        "dest_ip": SENSOR,
        "dest_port": 40000,
        "direction": "to_client",
        "flow": {"src_ip": SENSOR, "dest_ip": "192.0.2.50", "src_port": 40000, "dest_port": 443},
    }
    assert attribute_alert(alert) == (SENSOR, 40000, 443, True)


def test_our_own_outbound_request_stays_ours():
    alert = {
        "src_ip": SENSOR,
        "src_port": 40000,
        "dest_ip": "192.0.2.50",
        "dest_port": 443,
        "direction": "to_server",
        "flow": {"src_ip": SENSOR, "dest_ip": "192.0.2.50", "src_port": 40000, "dest_port": 443},
    }
    assert attribute_alert(alert) == (SENSOR, 40000, 443, False)


def test_without_flow_information_nothing_is_guessed():
    alert = _reply()
    del alert["flow"]
    assert attribute_alert(alert) == (SENSOR, 3389, 57747, False)
    assert attribute_alert(_reply(direction="")) == (SENSOR, 3389, 57747, False)


def test_a_flow_that_does_not_match_the_packet_is_not_used():
    alert = _reply(flow={"src_ip": PEER, "dest_ip": "192.0.2.99", "src_port": 1, "dest_port": 2})
    assert attribute_alert(alert) == (SENSOR, 3389, 57747, False)


def test_the_echo_of_our_listener_is_not_a_scanner_verdict():
    sig = "ET INFO RDP - Response To External Host"
    assert classify_attack(sig, "Misc activity") == "SERVICE_REPLY"
