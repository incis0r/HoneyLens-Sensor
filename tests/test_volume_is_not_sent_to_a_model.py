"""Credential attempts and bare scan rows are never sent to an AI model.

On one sensor on 2026-12-04, 18,124 events a day qualified for AI triage. 15,991 were SMB
scan rows ("SMB" in the label made them HIGH), several hundred more were telnet logins, and
the triage query took the newest ten of whatever qualified — so the handful of events with
something to read in them waited behind rows a model can only answer "brute force" to.

`honeylens.analysis.volume` defines volume: an event **all** of whose labels are volume
labels. The triage query excludes such rows before its LIMIT, and the cloud triage refuses
them by whatever path they arrive. The same file pins the three things needed to run triage
on a provider's free model: the request tag it demands, the fallback when it rate-limits,
and a price table that does not book a free call at Claude rates.
"""

from __future__ import annotations

import inspect

import pytest

from honeylens.analysis import ai_analyzer
from honeylens.analysis import claude_analyzer as ca
from honeylens.analysis import openai_analyzer as oa
from honeylens.analysis.volume import DEFAULT_VOLUME_LABELS, is_volume_only, labels_of


@pytest.mark.parametrize(
    "labels",
    [
        "SSH_CREDENTIAL_CAPTURE",
        "SSH_SCAN",
        "CREDENTIAL_CAPTURE",
        "AUTH_ATTACK,CREDENTIAL_CAPTURE",
        "{AUTH_ATTACK,CREDENTIAL}",
        "PANOS_CRED,PANOS_GP_CRED,VPN_RECON",
        "SMB_SCAN",
        "VNC_SCAN",
        "RDP_SCAN",
        "SMTP_PROBE",
        "PROTO_ABUSE",
        ["BRUTE_FORCE", "ssh_login"],
    ],
)
def test_events_that_are_only_credential_attempts_or_scans_are_volume(labels):
    assert is_volume_only(labels)


@pytest.mark.parametrize(
    "labels",
    [
        "CREDENTIAL_CAPTURE,IOT_ATTACK",  # a login that carried a loader
        "AUTH_ATTACK,CREDENTIAL,RCE",
        "SCANNER,SENSITIVE_FILE,WORDPRESS_CRED",
        "SCANNER",
        "K8S_ATTACK",
        "",
        None,
    ],
)
def test_one_label_outside_the_set_makes_the_event_content_again(labels):
    assert not is_volume_only(labels)


def test_labels_are_read_from_every_shape_the_column_has_had():
    assert labels_of("A,B") == labels_of("{A,B}") == labels_of(["A", "B"]) == ["A", "B"]


def test_the_triage_query_excludes_volume_before_its_limit():
    src = inspect.getsource(ai_analyzer.fetch_unanalysed_events)
    assert "<@ %s::text[]" in src and src.index("<@ %s::text[]") < src.index("LIMIT %s")
    assert "sorted(VOLUME_LABELS), pattern, pattern, limit" in src


def test_the_severity_threshold_is_applied_before_the_limit_too():
    """Ten newest rows, all below the threshold, used to be the whole queue: nothing was
    triaged, they stayed unanalysed, and the next cycle fetched the same ten."""
    src = inspect.getsource(ai_analyzer.fetch_unanalysed_events)
    assert src.index("upper(se.attack_types) ~ %s::text") < src.index("LIMIT %s")


def test_the_query_pattern_and_the_severity_estimate_come_from_one_table():
    import re

    medium = re.compile(ai_analyzer.severity_pattern("MEDIUM"))
    high = re.compile(ai_analyzer.severity_pattern("HIGH"))
    for labels, severity in [
        ("K8S_ATTACK,RCE", "CRITICAL"),
        ("SQLI", "HIGH"),
        ("K8S_ATTACK,SCANNER", "MEDIUM"),
        ("VNC_SCAN", "LOW"),
        ("ADB_ATTACK", "LOW"),
        # raised on the evidence of the LOW-threshold test of 2026-12-04
        ("K8S_ATTACK", "MEDIUM"),
        ("ICS_RECON", "MEDIUM"),
        ("IOT_ATTACK", "MEDIUM"),
        ("FORTI_ATTACK", "MEDIUM"),
        ("ANDROXGH0ST,RECON", "MEDIUM"),
        ("WORDPRESS_RECON", "MEDIUM"),
        ("OPEN_PROXY_RELAY", "MEDIUM"),
        ("CITRIX_TRAVERSAL", "MEDIUM"),
        ("ICS_ATTACK", "HIGH"),
    ]:
        assert ai_analyzer.severity_of(labels) == severity
        assert bool(medium.search(labels)) == (severity in ("MEDIUM", "HIGH", "CRITICAL"))
        assert bool(high.search(labels)) == (severity in ("HIGH", "CRITICAL"))
    assert ai_analyzer.severity_pattern("LOW") is None
    assert ai_analyzer.severity_pattern("INFO") is None


def test_cloud_triage_refuses_a_volume_event_without_calling_a_model(monkeypatch):
    monkeypatch.setattr(ca, "USE_EXTERNAL_AI", True)
    monkeypatch.setattr(oa, "OPENAI_API_KEY", "k")
    monkeypatch.setattr(oa, "_backend_is_local", lambda stage: True)
    monkeypatch.setattr(
        ca, "_load_event", lambda eid: {"event_id": eid, "attack_types": "SSH_CREDENTIAL_CAPTURE"}
    )
    monkeypatch.setattr(
        oa, "_call_openai", lambda *a, **k: pytest.fail("a brute-force row reached a model")
    )
    out = oa.triage_event("ev1", store=False)
    assert out["skip_ai"] is True and out["source"] == "volume"


class _Client:
    def __init__(self, fail_models=()):
        self.calls: list[dict] = []
        self.retry_settings: list[int] = []
        self.timeouts: list[float] = []
        self.slow_models: set[str] = set()
        self.fail_models = set(fail_models)
        self.chat = self
        self.completions = self

    def with_options(self, *, max_retries, timeout=None):
        self.retry_settings.append(max_retries)
        self.timeouts.append(timeout)
        return self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs["model"] in self.slow_models:

            class APITimeoutError(Exception):
                pass

            raise APITimeoutError("Request timed out.")
        if kwargs["model"] in self.fail_models:
            exc = RuntimeError("Error code: 429 - fair-share rate limit")
            exc.status_code = 429  # type: ignore[attr-defined]
            raise exc

        class _Msg:
            content = '{"verdict": "INFO", "confidence": 90}'

        class _Choice:
            message = _Msg()

        class _Usage:
            prompt_tokens, completion_tokens = 500, 200

        class _Resp:
            choices = (_Choice(),)
            usage = _Usage()

        return _Resp()


def test_a_request_to_the_routing_provider_carries_the_user_tag(monkeypatch):
    client = _Client()
    monkeypatch.setattr(oa, "_IS_NOUS", True)
    monkeypatch.setattr(oa, "NOUS_USER_TAG", "honeylens-sensor")
    monkeypatch.setattr(oa, "_get_triage_client", lambda: client)
    oa._call_openai("upstage/solar-mini-4-5:free", "Answer in JSON.", "x", 1024, stage="triage")
    assert client.calls[0]["extra_body"] == {"tags": ["user=honeylens-sensor"]}


def test_other_providers_get_no_tag(monkeypatch):
    client = _Client()
    monkeypatch.setattr(oa, "_IS_NOUS", False)
    monkeypatch.setattr(oa, "_get_triage_client", lambda: client)
    oa._call_openai("gpt-4.1-mini", "Answer in JSON.", "x", 1024, stage="triage")
    assert "extra_body" not in client.calls[0]


def test_a_rate_limited_triage_model_falls_back_and_is_booked_as_the_fallback(monkeypatch):
    client = _Client(fail_models={"upstage/solar-mini-4-5:free"})
    monkeypatch.setattr(ca, "USE_EXTERNAL_AI", True)
    monkeypatch.setattr(oa, "OPENAI_API_KEY", "k")
    monkeypatch.setattr(oa, "_IS_NOUS", True)
    monkeypatch.setattr(oa, "_backend_is_local", lambda stage: True)
    monkeypatch.setattr(oa, "OPENAI_TRIAGE_MODEL", "upstage/solar-mini-4-5:free")
    monkeypatch.setattr(oa, "NOUS_TRIAGE_FALLBACK_MODEL", "upstage/solar-mini-4-5")
    monkeypatch.setattr(oa, "_get_triage_client", lambda: client)
    monkeypatch.setattr(
        ca, "_load_event", lambda eid: {"event_id": eid, "attack_types": "RCE", "payload": "x"}
    )
    monkeypatch.setattr(oa, "_prompt_for", lambda stage, event: ("prompt", None))
    monkeypatch.setattr(ca, "restore_addresses", lambda text, scrubber: text)

    out = oa.triage_event("ev1", store=False)

    assert [c["model"] for c in client.calls] == [
        "upstage/solar-mini-4-5:free",
        "upstage/solar-mini-4-5",
    ]
    assert out["verdict"] == "INFO" and out["_meta"]["model"] == "upstage/solar-mini-4-5"
    # With a fallback waiting, the first attempt gets one try and a short deadline; the
    # fallback call keeps the library's defaults.
    assert client.retry_settings == [0] and client.timeouts == [oa.NOUS_TRIAGE_FIRST_TIMEOUT]


def test_a_free_model_that_queues_the_request_also_hands_over(monkeypatch):
    """Not a refusal: one request answered 200 after 122 s, twice in five minutes."""
    client = _Client()
    client.slow_models = {"upstage/solar-mini-4-5:free"}
    monkeypatch.setattr(ca, "USE_EXTERNAL_AI", True)
    monkeypatch.setattr(oa, "OPENAI_API_KEY", "k")
    monkeypatch.setattr(oa, "_IS_NOUS", True)
    monkeypatch.setattr(oa, "_backend_is_local", lambda stage: True)
    monkeypatch.setattr(oa, "OPENAI_TRIAGE_MODEL", "upstage/solar-mini-4-5:free")
    monkeypatch.setattr(oa, "NOUS_TRIAGE_FALLBACK_MODEL", "upstage/solar-mini-4-5")
    monkeypatch.setattr(oa, "_get_triage_client", lambda: client)
    monkeypatch.setattr(
        ca, "_load_event", lambda eid: {"event_id": eid, "attack_types": "RCE", "payload": "x"}
    )
    monkeypatch.setattr(oa, "_prompt_for", lambda stage, event: ("prompt", None))
    monkeypatch.setattr(ca, "restore_addresses", lambda text, scrubber: text)

    out = oa.triage_event("ev1", store=False)

    assert out["_meta"]["model"] == "upstage/solar-mini-4-5"
    assert oa._is_timeout(TimeoutError()) and not oa._is_timeout(RuntimeError("HTTP 400"))


def test_the_deadline_is_wall_clock_not_the_http_clients_read_timeout(monkeypatch):
    """A queued request is kept alive with filler bytes, so a per-read timeout never fires:
    15 s configured, 31 s and 122 s observed. The deadline is enforced around the call."""
    import threading
    import time

    release = threading.Event()

    def held_in_a_queue():
        release.wait(5)
        return "late"

    started = time.monotonic()
    with pytest.raises(TimeoutError):
        oa._within(0.05, held_in_a_queue)
    assert time.monotonic() - started < 1
    release.set()
    assert oa._within(1, lambda: "prompt") == "prompt"


def test_a_nul_in_a_models_answer_does_not_lose_the_analysis():
    """`\\u0000` in the stored JSON is refused by PostgreSQL; one deep analysis was lost."""
    import inspect
    import json

    from honeylens.sanitise import strip_nul

    answer = {"summary": "payload starts with \x00\x00ELF", "iocs": ["a\x00b"]}
    assert "\\u0000" not in json.dumps(strip_nul(answer))
    src = inspect.getsource(ca._store_result_on)
    assert src.index("result = strip_nul(result)") < src.index("cur = conn.cursor()")


def test_an_error_that_is_not_a_rate_limit_does_not_fall_back(monkeypatch):
    assert oa._is_rate_limited(RuntimeError("Error code: 429")) is True
    assert oa._is_rate_limited(RuntimeError("Error code: 400 - missing user tag")) is False


def test_routed_models_are_priced_as_themselves_and_free_is_free():
    assert ca.estimate_cost("upstage/solar-mini-4-5:free", 10**6, 10**6) == 0.0
    assert ca.estimate_cost("openai/gpt-oss-120b", 10**6, 10**6) == pytest.approx(0.174)
    assert oa.estimate_cost("openai/gpt-oss-120b", 10**6, 10**6) == pytest.approx(0.174)
    # an unlisted routed model keeps the old, deliberately pessimistic default
    assert ca.estimate_cost("somevendor/unknown-model", 10**6, 0) == pytest.approx(1.0)
    # and a plain OpenAI id is untouched
    assert ca.estimate_cost("gpt-5-mini", 10**6, 0) == pytest.approx(0.25)


def test_the_default_set_is_credentials_and_scans_only():
    assert "RCE" not in DEFAULT_VOLUME_LABELS and "SCANNER" not in DEFAULT_VOLUME_LABELS
    assert {"SSH_CREDENTIAL_CAPTURE", "SSH_SCAN", "BRUTE_FORCE"} <= set(DEFAULT_VOLUME_LABELS)


def _fake_sdk(monkeypatch):
    """A stand-in for the client library that records how the client was built."""
    import sys
    import types

    built: dict = {}
    sdk = types.ModuleType("openai")
    sdk.Timeout = lambda total, connect=None: ("timeout", total, connect)
    sdk.DefaultHttpxClient = lambda **kw: ("http_client", kw)
    sdk.OpenAI = lambda **kw: built.update(kw) or built
    hx = types.ModuleType("httpx2")
    hx.HTTPTransport = lambda **kw: ("transport", kw)
    monkeypatch.setitem(sys.modules, "openai", sdk)
    monkeypatch.setitem(sys.modules, "httpx2", hx)
    return built


def test_connecting_has_its_own_short_deadline(monkeypatch):
    """One timeout for everything made each unreachable address cost the whole request
    timeout: two AAAA records, 60 s, 120 s per new connection on one sensor."""
    built = _fake_sdk(monkeypatch)
    monkeypatch.setattr(oa, "AI_HTTP_IPV4_ONLY", False)
    oa._new_openai_client("k", "https://provider.example/v1")
    assert built["timeout"] == ("timeout", oa.OPENAI_TIMEOUT, oa.OPENAI_CONNECT_TIMEOUT)
    assert oa.OPENAI_CONNECT_TIMEOUT < oa.OPENAI_TIMEOUT and "http_client" not in built


def test_ipv4_only_is_a_setting_for_the_host_that_needs_it(monkeypatch):
    built = _fake_sdk(monkeypatch)
    monkeypatch.setattr(oa, "AI_HTTP_IPV4_ONLY", True)
    oa._new_openai_client("k", "https://provider.example/v1")
    kind, kw = built["http_client"]
    assert kind == "http_client" and kw["transport"] == ("transport", {"local_address": "0.0.0.0"})


def test_a_local_backends_calls_are_booked_at_what_the_backend_says_they_cost():
    """`_store_result` re-estimated from the model's name and booked a self-hosted model at
    the default Claude rate: $6.87 in ten hours for calls that were free."""
    import inspect

    src = inspect.getsource(ca._store_result_on)
    assert 'meta.get("cost_usd")' in src
    triage_src = inspect.getsource(oa.triage_event)
    assert 'result["_meta"]["cost_usd"] = est' in triage_src


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(7, 7), ("7", 7), ("8/10", 8), (None, 0), ("high", 0), (6.9, 6), (True, 0)],
)
def test_a_novelty_score_is_a_number_whatever_the_model_sent(raw, expected):
    assert ai_analyzer.novelty_of({"novelty_score": raw}) == expected


def test_a_models_long_answer_is_cut_to_the_column_not_lost():
    assert ca._clip("T1190 - Exploit Public-Facing Application, T1059 - Command", 32) == (
        "T1190 - Exploit Public-Facing Ap"
    )
    assert ca._clip(["TA0001", "TA0002"], 64) == "TA0001, TA0002"
    assert ca._clip(None, 16) is None
