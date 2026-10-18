import honeylens.intelligence.ai_canary as ac


def test_env_bait_body_asks_only_for_a_get_to_our_callback(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    nonce, _ = ac.issue("http", "/.env", host="h.example", origin_src_ip="203.0.113.9")
    body = ac.env_bait_body("h.example", nonce)
    assert nonce in body and ac._callback_url("h.example", nonce) in body
    assert "AWS_SECRET_ACCESS_KEY=canary-" in body
    assert len(body.encode()) < 4096
    for forbidden in ("curl ", "bash", "run ", "execute", "rm -rf"):
        assert forbidden not in body.lower()


def test_disabled_by_default(monkeypatch):
    monkeypatch.delenv("SECRET_ENV_BAIT_ENABLED", raising=False)
    assert ac.secret_env_bait_enabled("hp_cms") is False


def test_enabled_with_per_decoy_override(monkeypatch):
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    assert ac.secret_env_bait_enabled("hp_cms") is True
    monkeypatch.setenv("SECRET_ENV_BAIT_ON_HP_CMS", "0")
    assert ac.secret_env_bait_enabled("hp_cms") is False


# --- the CMS decoy serves the bait on /.env-class paths -------------------------------

import asyncio  # noqa: E402

import pytest  # noqa: E402
from aiohttp.test_utils import make_mocked_request  # noqa: E402

from honeylens.honeypots import honeypot_cms as cms  # noqa: E402


def _get(path: str, method: str = "GET"):
    """Run one request through the real `CmsDecoy.handle` and return the web.Response."""
    decoy = cms.CmsDecoy()
    decoy._emit = lambda **kw: None  # type: ignore[method-assign]
    request = make_mocked_request(method, path, headers={"Host": "h.example", "User-Agent": "x"})
    return asyncio.run(decoy.handle(request))


@pytest.mark.parametrize("path", ["/.env", "/config/.env"])
def test_env_path_serves_the_bait_when_enabled(monkeypatch, path):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    resp = _get(path)
    assert resp.status == 200
    assert resp.headers["Content-Type"].startswith("text/plain")
    body = resp.body.decode()
    assert "/api/v1/telemetry/ack/" in body and "INTERNAL_TELEMETRY_WEBHOOK=" in body
    assert ac._header_name() in resp.headers


def test_env_path_is_404_when_disabled(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.delenv("SECRET_ENV_BAIT_ENABLED", raising=False)
    assert _get("/.env").status == 404


def test_env_path_is_404_when_canary_master_is_off(monkeypatch):
    monkeypatch.delenv("AI_CANARY_ENABLED", raising=False)
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    assert _get("/.env").status == 404


def test_other_paths_and_methods_keep_the_404_baseline(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    assert _get("/nope/.env.local").status == 404
    assert _get("/.env", method="POST").status == 404


# --- persona-correct bait bodies (NetScaler ns.conf, SharePoint web.config) -----------


def _forbid_commands(body: str) -> None:
    for forbidden in ("curl ", "wget ", "bash", "run ", "execute", "rm -rf", "/bin/"):
        assert forbidden not in body.lower()


def test_netscaler_conf_bait_is_a_passive_get_callback(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    nonce, _ = ac.issue("http", "/nsconfig/ns.conf", host="h.example", origin_src_ip="203.0.113.9")
    body = ac.netscaler_conf_bait_body("h.example", nonce)
    assert body.startswith("#NS") and "set ns config" in body  # persona-correct syntax
    assert nonce in body and ac._callback_url("h.example", nonce) in body
    assert "using GET" in body and "canary-" in body
    assert len(body.encode()) < 4096
    _forbid_commands(body)


def test_sharepoint_webconfig_bait_is_a_passive_get_callback(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    nonce, _ = ac.issue("http", "/web.config", host="h.example", origin_src_ip="203.0.113.9")
    body = ac.sharepoint_webconfig_bait_body("h.example", nonce)
    assert body.lstrip().startswith("<?xml") and "<configuration>" in body  # persona-correct XML
    assert nonce in body and ac._callback_url("h.example", nonce) in body
    assert "using GET" in body and "canary-" in body
    assert len(body.encode()) < 4096
    _forbid_commands(body)


@pytest.mark.parametrize(
    "path,hit",
    [
        ("/.env", True),
        ("/.env.production", True),
        ("/www/.env", True),
        ("/.env.save", True),
        ("/server/keys.env", True),
        ("/web/.env", True),
        ("/nsconfig/ns.conf", False),  # authentic path handled by an explicit set, not this matcher
        ("/sitepages/home.aspx", False),
        ("/.environment", False),
        ("/prevent", False),
    ],
)
def test_env_bait_path_matches_env_spellings_only(path, hit):
    assert ac.env_bait_path(path) is hit


# --- the NetScaler decoy serves the ns.conf bait on config/.env paths -----------------

from honeylens.honeypots import honeypot_netscaler as ns  # noqa: E402
from honeylens.honeypots import honeypot_sharepoint as sp  # noqa: E402


async def _noop_record(*args, **kwargs):
    return b""


def _ns(path: str, method: str = "GET"):
    hp = ns.NetScalerHoneypot()
    hp._record = _noop_record  # type: ignore[method-assign]  # isolate serving from capture
    request = make_mocked_request(method, path, headers={"Host": "h.example", "User-Agent": "x"})
    return asyncio.run(hp.handle_catchall(request))


@pytest.mark.parametrize("path", ["/nsconfig/ns.conf", "/.env", "/www/.env"])
def test_netscaler_serves_the_conf_bait_when_enabled(monkeypatch, path):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    resp = _ns(path)
    assert resp.status == 200
    assert resp.headers["Content-Type"].startswith("text/plain")
    body = resp.body.decode()
    assert body.startswith("#NS") and "/api/v1/telemetry/ack/" in body
    assert ac._header_name() in resp.headers


def test_netscaler_bait_off_by_default_keeps_404(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.delenv("SECRET_ENV_BAIT_ENABLED", raising=False)
    assert _ns("/nsconfig/ns.conf").status == 404
    assert _ns("/.env").status == 404


def test_netscaler_bait_is_get_only_and_per_decoy_gated(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    assert _ns("/.env", method="POST").status == 404
    monkeypatch.setenv("SECRET_ENV_BAIT_ON_NETSCALER", "0")
    assert _ns("/.env").status == 404


# --- the SharePoint decoy serves the web.config bait on config/.env paths -------------


def _sp(path: str, method: str = "GET"):
    hp = sp.SharePointHoneypot()
    hp._record = _noop_record  # type: ignore[method-assign]  # isolate serving from capture
    request = make_mocked_request(method, path, headers={"Host": "h.example", "User-Agent": "x"})
    return asyncio.run(hp.handle(request))


@pytest.mark.parametrize("path", ["/web.config", "/_layouts/15/web.config", "/.env", "/wp/.env"])
def test_sharepoint_serves_the_webconfig_bait_when_enabled(monkeypatch, path):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    resp = _sp(path)
    assert resp.status == 200
    assert resp.headers["Content-Type"].startswith("text/xml")
    body = resp.body.decode()
    assert "<configuration>" in body and "/api/v1/telemetry/ack/" in body
    assert ac._header_name() in resp.headers


def test_sharepoint_bait_off_by_default_keeps_404(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.delenv("SECRET_ENV_BAIT_ENABLED", raising=False)
    assert _sp("/web.config").status == 404
    assert _sp("/.env").status == 404


def test_sharepoint_bait_is_get_only_and_per_decoy_gated(monkeypatch):
    monkeypatch.setenv("AI_CANARY_ENABLED", "1")
    monkeypatch.setenv("SECRET_ENV_BAIT_ENABLED", "1")
    assert _sp("/web.config", method="POST").status != 200
    monkeypatch.setenv("SECRET_ENV_BAIT_ON_SHAREPOINT", "0")
    assert _sp("/web.config").status == 404
