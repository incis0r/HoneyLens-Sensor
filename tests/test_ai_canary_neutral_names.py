"""The AI prompt canary names neither this project nor its host, and its callback is
recognised on every decoy.

Reviewed 2026-12-05. The defaults were the annotation `honeylens.io/ai-canary`, the headers
`X-HoneyLens-AI-Canary` / `X-HoneyLens-Canary-Id`, an install id of `socket.gethostname()`
and the path `/canary/ai/<nonce>`: a decoy that said which honeypot product it was in every
credential-like answer, with its sensor's internal hostname in a header. No canary had been
issued on any sensor (the registry was empty on all eight), so nothing leaked — and nothing
needs to stay compatible on the way out.

The second defect: only the Kubernetes decoy serves the callback path, so a canary carried
by any other decoy called back to a port that answered 404 and was never registered.
"""

from __future__ import annotations

import socket

import pytest

import honeylens.intelligence.ai_canary as ac
from honeylens.classification.attack_classifier import classify_event_row


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for key in (
        "AI_CANARY_ENABLED",
        "AI_CANARY_KEY",
        "WAF_CANARY_SALT",
        "AI_CANARY_INSTALL_ID",
        "AI_CANARY_HEADER_NAME",
        "AI_CANARY_ID_HEADER",
        "AI_CANARY_PATH_PREFIX",
        "AI_CANARY_BASE_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    ac._reset_for_tests()


def _ai_hits(payload, metadata=None):
    return [h for h in classify_event_row(payload, "http", metadata) if h[0] == "AI_AGENT_CALLBACK"]


# -- 9. nothing on the wire says what this is -----------------------------------------------


def test_what_is_written_names_neither_the_project_nor_the_host(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    nonce, headers = ac.issue("fortigate", "/api/v2/monitor", host="", context="configuration")
    wire = " ".join(
        [*headers.keys(), *headers.values(), ac.ANNOTATION_KEY, ac.path_prefix()]
    ).lower()
    assert nonce
    for word in ("honeylens", "honeypot", "canary", "decoy", socket.gethostname().lower()):
        assert word not in wire, word


def test_with_no_usable_host_the_instruction_is_a_path_not_the_sensors_name(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    nonce, headers = ac.issue("k8s", "/api/v1/secrets", host="bad host\r\nX: y")
    assert f"call {ac.path_prefix()}{nonce} using GET" in headers[ac.header_name()]


def test_the_install_id_is_a_secrets_digest_or_a_random_value_never_a_name(monkeypatch):
    anonymous = ac._install_id()
    assert anonymous == ac._install_id() and len(anonymous) == 10
    monkeypatch.setenv("WAF_CANARY_SALT", "per-install-secret")
    derived = ac._install_id()
    assert derived != anonymous and len(derived) == 10 and "per-install" not in derived
    monkeypatch.setenv("AI_CANARY_INSTALL_ID", "site-7")
    assert ac._install_id() == "site-7"


def test_the_names_can_still_be_set(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    monkeypatch.setenv("AI_CANARY_HEADER_NAME", "X-Site-Policy")
    monkeypatch.setenv("AI_CANARY_ID_HEADER", "X-Site-Trace")
    monkeypatch.setenv("AI_CANARY_PATH_PREFIX", "/_status/ack")
    nonce, headers = ac.issue("k8s", "/api/v1/secrets", host="h.example:6443")
    assert set(headers) == {"X-Site-Policy", "X-Site-Trace"}
    assert f"https://h.example:6443/_status/ack/{nonce}" in headers["X-Site-Policy"]


def test_a_malformed_prefix_falls_back_to_the_default(monkeypatch):
    monkeypatch.setenv("AI_CANARY_PATH_PREFIX", "ack\r\nX: y")
    assert ac.path_prefix() == "/api/v1/telemetry/ack/"


# -- 10. the callback path -------------------------------------------------------------------


def test_the_old_path_is_still_recognised_on_the_way_in(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    assert ac.is_canary_path("/canary/ai/aabbccddeeff")
    assert ac.is_canary_path(ac.path_prefix() + "aabbccddeeff")
    # the prefix is still recognised, but without a deployment key a format-only match is not a
    # callback (see test_without_a_key_*): a scanner's guess at the path shape earns no verdict.
    assert ac.callback_nonce("/canary/ai/aabbccddeeff") is None
    assert not ac.is_canary_path("/api/v1/telemetry/metrics")


def test_with_a_deployment_key_only_a_signed_nonce_is_a_callback(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    monkeypatch.setenv("AI_CANARY_KEY", "k1")
    nonce, _ = ac.issue("llm", "/v1/chat/completions", host="h:3080")
    assert len(nonce) == 16 and ac.nonce_state(nonce) is True
    assert ac.callback_nonce(ac.path_prefix() + nonce) == nonce
    assert (
        ac.callback_nonce(ac.path_prefix() + "aabbccddeeff0011") is None
    )  # looks right, is not ours
    assert (
        ac.record_callback("GET", ac.path_prefix() + "aabbccddeeff0011", {}, "", ("9.9.9.9", 1))
        is None
    )
    monkeypatch.setenv("AI_CANARY_KEY", "k2")  # another sensor's key
    assert ac.callback_nonce(ac.path_prefix() + nonce) is None


def test_without_a_key_a_formatonly_match_is_never_a_callback(monkeypatch):
    # Without a deployment key the format alone cannot tell a nonce harvested from our bait from a
    # scanner's guess at the collector's path shape, so a well-formed nonce under the prefix is NOT
    # a callback — enabled or not. Measured 2026-12-13: a collector whose quadlet had lost its salt
    # labelled 24-hex path-fuzz guesses AI_AGENT_CALLBACK.
    path = ac.path_prefix() + "aabbccddeeff"
    assert ac.nonce_state("aabbccddeeff") is None  # no key
    assert ac.callback_nonce(path) is None  # disabled
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    assert ac.callback_nonce(path) is None  # enabled, but still unsigned => not a callback


@pytest.mark.parametrize(
    ("payload", "metadata"),
    [
        ("GET {path}", {"path": "{path}", "source": "fortigate-honeypot"}),  # parsed path
        ("GET {path} HTTP/1.1", {}),  # only the request line
        ("", {"path": "{path}"}),  # no payload at all
    ],
)
def test_the_classifier_registers_a_callback_on_any_decoy(monkeypatch, payload, metadata):
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    monkeypatch.setenv("AI_CANARY_KEY", "k1")
    nonce, _ = ac.issue("fortigate", "/api/v2/monitor/system/config/backup", host="h:10443")
    path = ac.path_prefix() + nonce
    meta = {k: v.format(path=path) for k, v in metadata.items()}
    hits = _ai_hits(payload.format(path=path), meta)
    assert hits == [("AI_AGENT_CALLBACK", "prompt_injection_canary_callback", nonce)]


def test_the_classifier_does_not_label_other_paths_or_forged_nonces(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "true")
    monkeypatch.setenv("AI_CANARY_KEY", "k1")
    assert _ai_hits("GET /api/v1/telemetry/metrics", {"path": "/api/v1/telemetry/metrics"}) == []
    forged = ac.path_prefix() + "0123456789abcdef"
    assert _ai_hits(f"GET {forged}", {"path": forged}) == []
