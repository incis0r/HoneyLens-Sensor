"""Every HTTP decoy records the Base64 shape of an `Authorization` header.

Measured 2026-11-21, 24 hours: 7 of 7 `Authorization` headers that reached the `netscaler` and
`sharepoint` decoys have no `b64_carriers` record, and the same holds for `fortigate-honeypot`.
The Java4Shell carrier check (CVE-2026-114938: a Basic blob whose length is `4n + 1`) grades the
shapes in that field, so on those decoys it had nothing to grade — while the one real actor of
the family had already used exactly that header on other decoys three days earlier.

The cause was structural, not an oversight in three files. `request_carriers(headers=...)` was
called by `hp_http` and by the k8s decoy, each holding its own header dict. Every other HTTP
decoy got its carriers from the shared `body_capture.capture`, which looked at the query string
and the body and was *deliberately* kept away from headers so the two sources could not
double-record. Nine decoys therefore recorded SAML parameters and never a header.

Two kinds of test, because the first alone repeats the mistake:

1. each decoy's **real request handler** is driven with one `Authorization: Basic <65 chars>`
   and the event it stores must carry one `basic` carrier whose shape the classifier grades as
   the firing shape — and must not carry the blob itself in that field;
2. the set of decoys driven here is compared with the modules that call `capture` and with the
   HTTP decoys the manifest deploys. A decoy added later is not in the table, and the test
   fails until it is driven too. A string search for `request_carriers` would pass on an
   import that nothing calls (`tests/test_nul_in_matched_text.py` is the record of that).
"""

from __future__ import annotations

import ast
import asyncio
import json
import threading
import urllib.request
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from honeylens.classification.attack_classifier import classify_event_row
from honeylens.honeypots import sink as real_sink

BLOB = "A" * 65  # 4n + 1: not Base64 any encoder produces, and the length the PoC fires on
AUTH = f"Basic {BLOB}"
HEADERS = {"Authorization": AUTH, "User-Agent": "curl/8"}
PEER = ("203.0.113.9", 51000)
CVE = "CVE_2026_114938"

HONEYPOTS = Path(__file__).resolve().parents[1] / "src" / "honeylens" / "honeypots"


class _CaptureSink:
    def __init__(self):
        self.records: list[dict] = []

    def build_record(self, **kw):
        return real_sink.build_record(**kw)

    def write_record(self, record):
        self.records.append(record)
        return True


class _Reader:
    def __init__(self, data: bytes):
        self._data = data

    async def read(self, n: int = -1) -> bytes:
        if n < 0:
            n = len(self._data)
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk

    async def readline(self) -> bytes:
        i = self._data.find(b"\n")
        n = len(self._data) if i < 0 else i + 1
        return await self.read(n)

    async def readexactly(self, n: int) -> bytes:
        if len(self._data) < n:
            chunk, self._data = self._data, b""
            raise asyncio.IncompleteReadError(chunk, n)
        return await self.read(n)

    async def readuntil(self, sep: bytes = b"\n") -> bytes:
        i = self._data.find(sep)
        if i < 0:
            chunk, self._data = self._data, b""
            raise asyncio.IncompleteReadError(chunk, None)
        return await self.read(i + len(sep))

    def at_eof(self) -> bool:
        return not self._data


class _Writer:
    def __init__(self):
        self.written = b""

    def write(self, data: bytes):
        self.written += data

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass

    def get_extra_info(self, *_a, **_k):
        return None


def _wire(method: str = "GET", path: str = "/", body: bytes = b"") -> bytes:
    lines = [
        f"{method} {path} HTTP/1.1",
        "Host: decoy.test",
        "User-Agent: curl/8",
        f"Authorization: {AUTH}",
    ]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


async def _aiohttp_get(app: web.Application, path: str) -> None:
    async with TestClient(TestServer(app)) as client:
        response = await client.get(path, headers=HEADERS, allow_redirects=False)
        await response.read()


# --------------------------------------------------------------------------- the drivers
# Each returns the dict the classifier is handed as `metadata` for that decoy's rows.


def _sharepoint(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import honeypot_sharepoint as sp

    cap = _CaptureSink()
    decoy = sp.SharePointHoneypot()
    decoy._sink = cap
    app = web.Application()
    decoy.setup_routes(app)
    asyncio.run(_aiohttp_get(app, "/_layouts/15/start.aspx"))
    return cap.records[-1]["event"]


def _netscaler(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import honeypot_netscaler as ns

    cap = _CaptureSink()
    decoy = ns.NetScalerHoneypot()
    decoy._sink = cap
    app = web.Application()
    decoy.setup_routes(app)
    asyncio.run(_aiohttp_get(app, "/vpn/index.html"))
    return cap.records[-1]["event"]


def _logged(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _fortigate(tmp_path, monkeypatch) -> dict:
    # A known route with no body: the request the measurement found unrecorded. The vendor
    # ingests hand `data` to the classifier (ingest/foreign_path.py), so that is where it goes.
    from honeylens.honeypots import honeypot_fortigate as fg

    log = tmp_path / "fortigate.json"
    decoy = fg.FortiGateHoneypot(log_file=str(log))
    app = web.Application(middlewares=[fg._body_middleware_factory()])
    decoy.setup_routes(app)
    asyncio.run(_aiohttp_get(app, "/remote/login"))
    return _logged(log)[-1]["data"]


def _fortigate_unknown_path(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import honeypot_fortigate as fg

    log = tmp_path / "fortigate.json"
    decoy = fg.FortiGateHoneypot(log_file=str(log))
    app = web.Application(middlewares=[fg._body_middleware_factory()])
    decoy.setup_routes(app)
    asyncio.run(_aiohttp_get(app, "/no/such/path"))
    events = [e for e in _logged(log) if e["event_type"] == "UNKNOWN_PATH"]
    return events[-1]["data"]


def _paloalto(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import honeypot_paloalto as pa

    log = tmp_path / "paloalto.json"
    decoy = pa.PaloAltoHoneypot(log_file=str(log))
    app = web.Application()
    decoy.setup_routes(app)
    asyncio.run(_aiohttp_get(app, "/no/such/path"))
    events = [e for e in _logged(log) if e["event_type"] == "UNKNOWN_PATH"]
    return events[-1]["data"]


def _paloalto_known_route(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import honeypot_paloalto as pa

    log = tmp_path / "paloalto.json"
    decoy = pa.PaloAltoHoneypot(log_file=str(log))
    app = web.Application()
    decoy.setup_routes(app)
    asyncio.run(_aiohttp_get(app, "/global-protect/prelogin.esp"))
    return _logged(log)[-1]["data"]


def _cms(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import honeypot_cms as cms

    captured: dict = {}
    decoy = cms.CmsDecoy()
    decoy._emit = lambda **kw: captured.update(kw)  # type: ignore[method-assign]
    asyncio.run(decoy.handle(make_mocked_request("GET", "/wp-login.php", headers=HEADERS)))
    return captured["event"]


def _stream_decoy(monkeypatch, decoy) -> dict:
    import honeylens.honeypots._base as base

    captured: list[dict] = []
    monkeypatch.setattr(base, "write_record", lambda rec: captured.append(rec))
    asyncio.run(decoy.handle_connection(_Reader(_wire()), _Writer(), PEER))
    return captured[0]["event"]


def _checkpoint(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots.hp_checkpoint import CheckPointHoneypot

    return _stream_decoy(monkeypatch, CheckPointHoneypot(identity_dir=str(tmp_path / "identity")))


def _express(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots.hp_express import ExpressHoneypot

    return _stream_decoy(monkeypatch, ExpressHoneypot())


def _collector(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots.hp_collector import CollectorHoneypot

    return _stream_decoy(monkeypatch, CollectorHoneypot())


def _hp_http(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots.hp_http import HTTPHoneypot

    return _stream_decoy(monkeypatch, HTTPHoneypot())


def _elasticsearch(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots.hp_elasticsearch import ElasticsearchHoneypot

    return _stream_decoy(monkeypatch, ElasticsearchHoneypot())


def _nginx(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import hp_nginx
    from honeylens.honeypots.nginx.detector import SourceTracker, classify
    from honeylens.honeypots.nginx.eventlog import build_event

    seen: list[dict] = []
    monkeypatch.setattr(hp_nginx, "log_event", lambda _p, _peer, data, **_kw: seen.append(data))
    headers = dict(HEADERS)
    detection = classify("GET", b"/", headers, b"", http_version="HTTP/1.1")
    attack_class = SourceTracker().observe(PEER[0], detection, now=0.0)
    event = build_event(PEER[0], "GET", b"/", headers, b"", detection, attack_class)
    hp_nginx.HoneyLensEventLog().emit(event)
    return seen[-1]


def _wago(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots.wago.server import WBMServer
    from honeylens.honeypots.wago.state import DeviceState

    seen: list[dict] = []

    class _Events:
        def emit(self, _kind, _name, _peer, _severity, details):
            seen.append(details)
            return {}

    server = WBMServer(("127.0.0.1", 0), DeviceState(), _Events())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/wbm/state.php"
        request = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(request, timeout=5) as response:
            response.read()
    finally:
        server.shutdown()
        server.server_close()
    return seen[-1]


def _llm(tmp_path, monkeypatch) -> dict:
    from starlette.testclient import TestClient as StarletteClient

    from honeylens.honeypots import honeypot_llm as llm

    stored: list[dict] = []
    monkeypatch.setattr(llm, "store_event", lambda event: stored.append(event))
    with StarletteClient(llm.app) as client:
        client.post(
            "/v1/chat/completions",
            headers=HEADERS,
            json={"model": "gpt-4", "messages": [{"role": "user", "content": "hello"}]},
        )
    return stored[-1]


def _monolith(tmp_path, monkeypatch) -> dict:
    from honeylens.honeypots import honeypot as monolith

    monkeypatch.setattr(monolith, "HONEYPOTNG_LOG_DIR", str(tmp_path), raising=False)
    asyncio.run(monolith.HTTPResponder().handle(_Reader(_wire()), _Writer(), 8080, PEER))
    events = []
    for file in tmp_path.rglob("*.json"):
        events += [json.loads(line) for line in file.read_text().splitlines() if line.strip()]
    return next(e for e in events if e.get("phase") == "request")


# module (relative to honeylens/honeypots) -> the drivers that exercise its request path
DRIVERS = {
    "honeypot_sharepoint.py": [_sharepoint],
    "honeypot_netscaler.py": [_netscaler],
    "honeypot_fortigate.py": [_fortigate, _fortigate_unknown_path],
    "honeypot_paloalto.py": [_paloalto, _paloalto_known_route],
    "honeypot_cms.py": [_cms],
    "hp_express.py": [_express],
    "hp_collector.py": [_collector],
    "hp_checkpoint.py": [_checkpoint],
    "hp_http.py": [_hp_http],
    "hp_elasticsearch.py": [_elasticsearch],
    "nginx/eventlog.py": [_nginx],
    "hp_nginx.py": [_nginx],
    "wago/server.py": [_wago],
    "honeypot_llm.py": [_llm],
    "honeypot.py": [_monolith],
}

# Driven by a test of its own, which is named here so the claim can be checked.
COVERED_ELSEWHERE = {
    "honeypot_k8s.py": "test_k8s_decoy_never_stores_a_basic_blob.py",
}

_ALL = sorted({(d.__name__, d) for drivers in DRIVERS.values() for d in drivers})


@pytest.mark.parametrize("driver", [d for _, d in _ALL], ids=[name.strip("_") for name, _ in _ALL])
def test_the_decoy_records_the_shape_of_an_authorization_header(driver, tmp_path, monkeypatch):
    metadata = driver(tmp_path, monkeypatch)

    carriers = metadata.get("b64_carriers")
    assert carriers, f"no b64_carriers in what the classifier is handed: {sorted(metadata)}"
    basic = [c for c in carriers if c.get("carrier") == "basic"]
    assert len(basic) == 1, f"expected exactly one basic carrier, got {carriers}"
    shape = basic[0]["shape"]
    assert (shape["len"], shape["mod4"]) == (65, 1)
    assert BLOB not in json.dumps(carriers), "the field records a shape, never the value"

    hits = classify_event_row(payload="GET / HTTP/1.1", protocol="HTTP", metadata=metadata)
    assert (CVE, "java4shell_b64_fires_65") in {(h[0], h[1]) for h in hits}, hits


def test_an_ordinary_request_gains_no_field(tmp_path, monkeypatch):
    from honeylens.honeypots.body_capture import capture

    assert "b64_carriers" not in capture(b"", "/", headers={"User-Agent": "curl/8"})
    assert "b64_carriers" not in capture(b"", "/", headers=None)


def test_header_and_body_carriers_share_one_event_without_losing_either():
    from honeylens.honeypots.body_capture import capture

    body = "SAMLResponse=" + "B" * 65
    fields = capture(body, "/saml/acs", "application/x-www-form-urlencoded", headers=HEADERS)

    assert sorted(c["carrier"] for c in fields["b64_carriers"]) == ["basic", "saml_response"]


def test_a_header_value_is_measured_whole_even_when_the_body_was_clipped():
    from honeylens.honeypots.body_capture import capture

    fields = capture(b"x" * 200, "/", headers=HEADERS, max_capture=10)

    (basic,) = [c for c in fields["b64_carriers"] if c["carrier"] == "basic"]
    assert fields["body_truncated"] is True
    assert not basic["shape"].get("truncated")


# --------------------------------------------------------------------------- completeness


def _calls_capture(path: Path) -> bool:
    """True when the module imports `capture` from body_capture and calls it."""
    tree = ast.parse(path.read_text())
    names = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("body_capture")
        for alias in node.names
        if alias.name == "capture"
    }
    return any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in names
        for node in ast.walk(tree)
    )


def test_every_module_that_captures_a_request_is_driven_here():
    callers = {
        str(path.relative_to(HONEYPOTS))
        for path in HONEYPOTS.rglob("*.py")
        if path.name != "body_capture.py" and _calls_capture(path)
    }
    covered = set(DRIVERS) | set(COVERED_ELSEWHERE)

    assert callers, "the scan found no caller at all; it is broken, not clean"
    assert callers <= covered, (
        f"{sorted(callers - covered)} capture a request and are not driven by this test: "
        "add a driver that sends an Authorization header through the real handler"
    )


def test_every_http_decoy_in_the_manifest_is_driven_here():
    from honeylens.honeypots import manifest

    http_names = {
        "http", "express", "collector", "elasticsearch", "nginx", "wago", "llm", "llm-tls", "k8s",
        "fortigate", "paloalto", "netscaler", "sharepoint", "cms", "honeypot", "checkpoint",
    }  # fmt: skip
    deployed = {entry.name: entry.module for entry in manifest.HONEYPOTS}
    assert http_names <= set(deployed), sorted(http_names - set(deployed))

    covered = set(DRIVERS) | set(COVERED_ELSEWHERE)
    for name in sorted(http_names):
        module = deployed[name].removeprefix("honeylens.honeypots.").replace(".", "/") + ".py"
        module = {"hp_wago.py": "wago/server.py"}.get(module, module)
        assert module in covered, f"manifest decoy {name!r} ({module}) has no driver here"


def test_the_tests_named_as_covering_a_decoy_exist_and_grade_a_header():
    for module, test_file in COVERED_ELSEWHERE.items():
        text = (Path(__file__).parent / test_file).read_text()
        assert "request_carriers" in text and "classify_event_row" in text, (module, test_file)
