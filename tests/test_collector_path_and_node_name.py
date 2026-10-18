"""Two things the round of 2026-12-06 found.

* A client that had read the header note on one sensor asked a *different* sensor — one that
  never sends the note — for the collector path, with that sensor's id. The request reached a
  plain HTTP decoy and was stored without a label. The path exists nowhere but in our header,
  so a request for it is evidence that the header was read, on any decoy, with or without an
  id that verifies here.
* The Kubernetes decoy called its node `honeypot-node-01`, in every pod and in the kubelet
  metrics, and a sender used the name.
"""

from __future__ import annotations

import json

import pytest

from honeylens import config
from honeylens.classification.attack_classifier import classify_event_row
from honeylens.honeypots import deception_waf as waf
from honeylens.honeypots import honeypot_k8s as k8s


@pytest.fixture(autouse=True)
def _sensor(monkeypatch):
    monkeypatch.setattr(config, "WAF_CANARY_ENABLED", True)
    monkeypatch.setattr(config, "SENSOR_HOSTNAME", "unit-test-host")
    monkeypatch.setattr(config, "WAF_CANARY_SALT", "0123456789abcdef")
    monkeypatch.setattr(config, "WAF_CANARY_VENDOR", "Examplo-WAF")
    monkeypatch.setattr(config, "WAF_CANARY_CALLBACK_URL", "")


FOREIGN_ID = "c7ac301733a319989faa846b"  # the shape of an id; not one this sensor issued


@pytest.mark.parametrize(
    "path",
    [
        f"/waf-canary-collector/{FOREIGN_ID}",
        "/waf-canary-collector/",
        "/waf-canary-collector",
        "/waf-canary-collector/x?debug=1",
        "/waf-canary-collector/../etc/passwd",
        "/WAF-Canary-Collector/abc",
        "/some/site/waf-canary-collector/abc",
    ],
)
def test_the_collector_path_is_evidence_on_any_decoy(path):
    assert waf.collector_path_requested(path)
    rules = [rule for rule, _ in waf.callback_evidence(f"GET {path} HTTP/1.1", {"path": path})]
    assert "waf-canary-collector-path" in rules


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/version",
        "/waf-canary",
        "/waf-canary-collectors/abc",
        "/x?next=/waf-canary-collector/a",
        "",
    ],
)
def test_other_paths_are_not(path):
    assert not waf.collector_path_requested(path)
    assert waf.callback_evidence(f"GET {path or '/'} HTTP/1.1", {"path": path}) == []


def test_the_path_is_read_from_the_request_line_when_metadata_has_none():
    rules = [
        r for r, _ in waf.callback_evidence(f"GET /waf-canary-collector/{FOREIGN_ID} HTTP/1.1", {})
    ]
    assert rules == ["waf-canary-collector-path"]


def test_a_configured_collector_url_sets_the_path(monkeypatch):
    monkeypatch.setattr(
        config, "WAF_CANARY_CALLBACK_URL", "http://198.51.100.7:28080/edge-telemetry/ack/"
    )
    assert waf.collector_path() == "/edge-telemetry/ack"
    assert waf.collector_path_requested("/edge-telemetry/ack/abc")
    assert not waf.collector_path_requested("/waf-canary-collector/abc")


def test_a_collector_at_the_root_of_a_host_falls_back_to_the_documented_path(monkeypatch):
    monkeypatch.setattr(config, "WAF_CANARY_CALLBACK_URL", "http://198.51.100.7:28080")
    assert waf.collector_path() == "/waf-canary-collector"
    assert not waf.collector_path_requested("/")


def test_the_classifier_labels_the_request_on_a_decoy_that_is_not_the_collector():
    path = f"/waf-canary-collector/{FOREIGN_ID}"
    hits = classify_event_row(f"GET {path} HTTP/1.1", "http", {"method": "GET", "path": path})
    assert ("waf-canary-callback", "waf-canary-collector-path") in {(h[0], h[1]) for h in hits}


def test_nothing_the_kubernetes_decoy_serves_names_what_it_is():
    served = [
        json.dumps(k8s.k8s_pods_response()),
        json.dumps(k8s.kubelet_spec_response()),
        k8s.kubelet_metrics_response(),
        k8s.CLUSTER_NAME,
        k8s.NODE_NAME,
    ]
    for text in served:
        low = text.lower()
        for word in ("honeypot", "honeylens", "decoy", "canary"):
            assert word not in low, word


def test_pods_run_on_a_node_the_api_lists():
    assert k8s.NODE_NAME in {node["name"] for node in k8s.FAKE_NODES}
