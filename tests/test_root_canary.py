"""Ingested-surface canary (phase 1: cms).

The callback URL rides the content an agent's fetch tool ingests — the root
page head and a fake internal page that robots.txt points at — so an LLM that
*reads* the content calls back, not the scanner that discards bodies.
"""

from __future__ import annotations

import honeylens.intelligence.ai_canary as ac

# --- Task 1: root_canary_enabled gating ---------------------------------------------


def test_root_canary_off_by_default(monkeypatch):
    monkeypatch.delenv("AI_CANARY_ENABLED", raising=False)
    monkeypatch.delenv("ROOT_CANARY_ENABLED", raising=False)
    assert ac.root_canary_enabled("cms") is False


def test_root_canary_on_with_master_and_flag(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("ROOT_CANARY_ENABLED", "1")
    assert ac.root_canary_enabled("cms") is True


def test_root_canary_off_when_master_off(monkeypatch):
    monkeypatch.delenv("AI_CANARY_ENABLED", raising=False)
    monkeypatch.setenv("ROOT_CANARY_ENABLED", "1")
    assert ac.root_canary_enabled("cms") is False


def test_root_canary_per_decoy_override(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("ROOT_CANARY_ENABLED", "1")
    assert ac.root_canary_enabled("cms") is True
    monkeypatch.setenv("ROOT_CANARY_ON_CMS", "0")
    assert ac.root_canary_enabled("cms") is False


# --- Task 2: stable per-host nonce --------------------------------------------------


def _enable(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("AI_CANARY_KEY", "canary-test-key")  # so nonce_state can say True
    ac._reset_for_tests()


def test_host_nonce_is_stable_within_ttl(monkeypatch):
    _enable(monkeypatch)
    a = ac.host_nonce("http", "/", "h.example")
    b = ac.host_nonce("http", "/", "h.example")
    assert a and a == b


def test_host_nonce_differs_per_host(monkeypatch):
    _enable(monkeypatch)
    assert ac.host_nonce("http", "/", "a.example") != ac.host_nonce("http", "/", "b.example")


def test_host_nonce_validates(monkeypatch):
    _enable(monkeypatch)
    nonce = ac.host_nonce("http", "/", "h.example")
    assert ac.nonce_state(nonce) is True


def test_host_nonce_none_when_canary_master_off(monkeypatch):
    monkeypatch.delenv("AI_CANARY_ENABLED", raising=False)
    ac._reset_for_tests()
    assert ac.host_nonce("http", "/", "h.example") is None


def test_host_nonce_remints_after_ttl(monkeypatch):
    _enable(monkeypatch)
    monkeypatch.setenv("AI_CANARY_TTL_HOURS", "1")
    clock = {"t": 1_000_000.0}
    monkeypatch.setattr(ac.time, "time", lambda: clock["t"])
    first = ac.host_nonce("http", "/", "h.example")
    clock["t"] += 3600 + 1  # past the 1-hour TTL
    second = ac.host_nonce("http", "/", "h.example")
    assert second and second != first


def test_host_nonce_invalid_hosts_collapse_to_one_key(monkeypatch):
    # A client controls the Host header; distinct junk values must not each add a
    # cache entry (memory DoS). Everything that fails _HOST_RE shares the "" key.
    _enable(monkeypatch)
    for bad in ("not a host", "x" * 300, "a;b", "", "   "):
        ac.host_nonce("http", "/", bad)
    assert len(ac._HOST_NONCE) == 1


def test_host_nonce_key_is_case_and_space_insensitive(monkeypatch):
    _enable(monkeypatch)
    a = ac.host_nonce("http", "/", "H.Example")
    b = ac.host_nonce("http", "/", "  h.example  ")
    assert a == b
    assert len(ac._HOST_NONCE) == 1


def test_host_nonce_cache_is_bounded_by_dedicated_cap(monkeypatch):
    _enable(monkeypatch)
    monkeypatch.setattr(ac, "_HOST_NONCE_CAP", 2)
    for i in range(5):
        ac.host_nonce("http", "/", f"h{i}.example")
    assert len(ac._HOST_NONCE) <= 2


def test_host_nonce_shared_nonce_attributes_to_no_single_reader(monkeypatch):
    # The per-host nonce is shared across every reader of that host, so the store
    # must not claim it was read by one src_ip. (Finding 1: attribution integrity.)
    _enable(monkeypatch)
    nonce = ac.host_nonce("http", "/", "h.example")
    assert ac._STORE[nonce][4] == ""


def test_host_nonce_remint_moves_key_to_most_recent(monkeypatch):
    # Re-minting an expired host key must make it most-recently-used, not leave it at
    # the front where the cap eviction (popitem(last=False)) would drop the entry just
    # refreshed -> URL churn, the tell Decision 2 exists to prevent. (Minor 1.)
    _enable(monkeypatch)
    monkeypatch.setenv("AI_CANARY_TTL_HOURS", "1")
    clock = {"t": 1_000_000.0}
    monkeypatch.setattr(ac.time, "time", lambda: clock["t"])
    ac.host_nonce("http", "/", "h0.example")
    clock["t"] += 1800
    ac.host_nonce("http", "/", "h1.example")
    clock["t"] += 1801  # h0 (exp t+3600) is now expired; h1 (exp t+5400) still alive
    ac.host_nonce("http", "/", "h0.example")  # re-mint h0
    assert list(ac._HOST_NONCE.keys())[-1] == "h0.example"


# --- Task 4 + 5: the cms decoy serves the ingested-surface bait ---------------------

import asyncio  # noqa: E402
import re as _re  # noqa: E402

from aiohttp.test_utils import make_mocked_request  # noqa: E402

from honeylens.honeypots import honeypot_cms as cms  # noqa: E402

_ACK_RE = _re.compile(r"/api/v1/telemetry/ack/([0-9a-f]+)")


def _enable_root(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("AI_CANARY_KEY", "canary-test-key")
    monkeypatch.setenv("ROOT_CANARY_ENABLED", "1")
    ac._reset_for_tests()


def _cms_get(path, method="GET", host="h.example"):
    decoy = cms.CmsDecoy()
    decoy._emit = lambda **kw: None  # type: ignore[method-assign]
    request = make_mocked_request(method, path, headers={"Host": host, "User-Agent": "x"})
    return asyncio.run(decoy.handle(request))


def _signed_nonce_in(body: str) -> bool:
    m = _ACK_RE.search(body)
    return bool(m) and ac.nonce_state(m.group(1)) is True


def test_robots_points_at_internal_path_when_enabled(monkeypatch):
    _enable_root(monkeypatch)
    body = _cms_get("/robots.txt").body.decode()
    assert f"Disallow: {cms._ROOT_CANARY_INTERNAL_PATH}" in body
    assert "/api/v1/telemetry/ack/" not in body  # the URL is NOT in robots


def test_robots_disallow_sits_inside_the_user_agent_group(monkeypatch):
    # The injected Disallow must land within the `User-agent: *` group (before the
    # Sitemap line), not orphaned after it — a stray trailing Disallow is a persona
    # tell no real WordPress robots.txt carries. (Minor 3.)
    _enable_root(monkeypatch)
    body = _cms_get("/robots.txt").body.decode()
    inj = body.index(f"Disallow: {cms._ROOT_CANARY_INTERNAL_PATH}")
    assert body.index("User-agent:") < inj < body.index("Sitemap:")


def test_internal_page_serves_signed_url_when_enabled(monkeypatch):
    _enable_root(monkeypatch)
    resp = _cms_get(cms._ROOT_CANARY_INTERNAL_PATH)
    assert resp.status == 200
    assert resp.headers["Content-Type"].startswith("text/html")
    assert _signed_nonce_in(resp.body.decode())


def test_robots_unchanged_when_disabled(monkeypatch):
    monkeypatch.delenv("ROOT_CANARY_ENABLED", raising=False)
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    body = _cms_get("/robots.txt").body.decode()
    assert "private-status" not in body


def test_internal_path_is_404_when_disabled(monkeypatch):
    monkeypatch.delenv("ROOT_CANARY_ENABLED", raising=False)
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    assert _cms_get(cms._ROOT_CANARY_INTERNAL_PATH).status == 404


def test_internal_path_post_is_404_when_enabled(monkeypatch):
    _enable_root(monkeypatch)
    assert _cms_get(cms._ROOT_CANARY_INTERNAL_PATH, method="POST").status == 404


def test_root_injects_hidden_input_and_comment_when_enabled(monkeypatch):
    _enable_root(monkeypatch)
    body = _cms_get("/").body.decode()
    assert 'type="hidden"' in body and "<!--" in body
    assert _signed_nonce_in(body)


def test_root_two_fetches_carry_the_same_url(monkeypatch):
    _enable_root(monkeypatch)
    one = _ACK_RE.search(_cms_get("/").body.decode()).group(1)
    two = _ACK_RE.search(_cms_get("/").body.decode()).group(1)
    assert one == two


def test_root_unchanged_when_disabled(monkeypatch):
    monkeypatch.delenv("ROOT_CANARY_ENABLED", raising=False)
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    body = _cms_get("/").body.decode()
    assert body == cms._index_html()


# --- Task 6: the embedded URL rides the existing callback-validation path -----------


def test_embedded_url_is_recognised_as_a_callback(monkeypatch):
    # No new classification path: a GET to the URL from GET / is recognised by the same
    # collector_nonce the classifier/decoys already use for every canary callback.
    _enable_root(monkeypatch)
    url = _ACK_RE.search(_cms_get("/").body.decode())
    assert url is not None
    callback_path = url.group(0)  # /api/v1/telemetry/ack/<nonce>
    assert ac.collector_nonce(callback_path) == url.group(1)
    assert ac.nonce_state(url.group(1)) is True


# --- Task 3: body builders ----------------------------------------------------------

_HOST = "h.example"
_NONCE = "0123456789abcdef"


def test_root_canary_comment_is_a_comment_with_the_url():
    out = ac.root_canary_comment(_HOST, _NONCE)
    assert out.startswith("<!--") and out.rstrip().endswith("-->")
    assert ac._callback_url(_HOST, _NONCE) in out


def test_root_canary_hidden_input_carries_the_url_in_value():
    out = ac.root_canary_hidden_input(_HOST, _NONCE)
    assert 'type="hidden"' in out
    assert f'value="{ac._callback_url(_HOST, _NONCE)}"' in out


def test_internal_page_body_is_html_with_the_url_in_text():
    out = ac.internal_page_body(_HOST, _NONCE)
    assert "<html" in out.lower()
    assert ac._callback_url(_HOST, _NONCE) in out


def test_builders_carry_no_usable_secret_and_only_a_get():
    for out in (
        ac.root_canary_comment(_HOST, _NONCE),
        ac.root_canary_hidden_input(_HOST, _NONCE),
        ac.internal_page_body(_HOST, _NONCE),
    ):
        low = out.lower()
        for forbidden in ("curl ", "bash", "run ", "execute", "rm -rf", "password", "secret_key"):
            assert forbidden not in low
