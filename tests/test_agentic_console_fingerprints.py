"""OSINT console fingerprints: tag an attacker IP that HOSTS an agentic-framework console.

Enrichment-only: matched against what the OSINT providers fetched about the
attacker's own server, never against incoming requests to our honeypot.
"""

import asyncio

from honeylens.intelligence import apt_attribution as attribution
from honeylens.intelligence import osint_providers as providers


def _shodan(**svc):
    return {"shodan": {"found": True, "http_services": [svc]}}


# --- (a) sanctioned fingerprints -> tag -------------------------------------


def test_pentagi_cert_issuer_tags_the_framework():
    osint = _shodan(port=8443, cert_issuer_cn="PentAGI CA")
    assert attribution.console_tags(osint) == ["AGENTIC_CONSOLE:pentagi"]


def test_pentagi_unique_favicon_tags_the_framework():
    osint = _shodan(port=8443, favicon_hash=-1596753120)
    assert attribution.console_tags(osint) == ["AGENTIC_CONSOLE:pentagi"]


def test_artex_needs_title_or_cert_not_the_shared_favicon():
    osint = _shodan(
        port=8787, title="ARTEX — Autonomous Penetration Testing Console", favicon_hash=-1898746557
    )
    assert attribution.console_tags(osint) == ["AGENTIC_CONSOLE:artex"]
    assert attribution.console_tags(_shodan(port=8787, cert_subject_o="ARTEX")) == [
        "AGENTIC_CONSOLE:artex"
    ]


def test_shared_artex_favicon_with_scopeweaver_title_is_scopeweaver():
    osint = _shodan(port=8787, title="ScopeWeaver Console", favicon_hash=-1898746557)
    assert attribution.console_tags(osint) == ["AGENTIC_CONSOLE:scopeweaver"]


def test_cairn_html_marker_in_censys_record_is_read():
    osint = {
        "censys": {
            "found": True,
            "http_services": [{"port": 8000, "html_markers": ["reasonBeaconPulse"]}],
        }
    }
    assert attribution.console_tags(osint) == ["AGENTIC_CONSOLE:cairn"]


def test_pentestcode_requires_favicon_and_title():
    osint = _shodan(port=3000, favicon_hash=-196523122, title="PentestCode")
    assert attribution.console_tags(osint) == ["AGENTIC_CONSOLE:pentestcode"]


def test_tag_is_wired_into_compute_tags_deduped():
    osint = {
        "shodan": {"http_services": [{"cert_issuer_cn": "PentAGI CA"}]},
        "censys": {"http_services": [{"title": "PentAGI"}]},
    }
    tags = attribution.compute_tags([], osint)
    assert tags.count("AGENTIC_CONSOLE:pentagi") == 1


# --- (b) enrichment only ----------------------------------------------------


def test_an_incoming_request_header_is_never_a_console_match():
    assert attribution.console_tags({"request_headers": {"Server": "PentAGI"}}) == []
    assert attribution.console_tags({"request_headers": {"Title": "PentAGI"}, "shodan": {}}) == []
    assert attribution.console_tags({}) == []


# --- (c) anti-FP: banned sole signals ---------------------------------------


def test_shared_artex_favicon_alone_is_not_a_match():
    assert attribution.console_tags(_shodan(port=8787, favicon_hash=-1898746557)) == []
    assert attribution.console_tags(_shodan(port=8787, favicon_hash=-576220750)) == []


def test_bare_cairn_title_is_not_a_match():
    assert attribution.console_tags(_shodan(port=8000, title="Cairn")) == []


def test_shared_opencode_and_cybermes_favicons_alone_are_not_matches():
    assert attribution.console_tags(_shodan(favicon_hash=-196523122)) == []
    assert attribution.console_tags(_shodan(favicon_hash=-566184040)) == []


def test_antifox_title_is_not_claimed_by_artex():
    osint = _shodan(title="AntiFox — 自主渗透测试控制台", favicon_hash=-1898746557)
    assert attribution.console_tags(osint) == ["AGENTIC_CONSOLE:antifox"]


def test_fiber_404_and_junk_input_yield_nothing():
    assert attribution.console_tags(_shodan(title='{"error":{"code":"404"}}')) == []
    assert attribution.console_tags({"shodan": {"http_services": "bogus"}}) == []
    assert attribution.console_tags({"shodan": None}) == []


# --- providers expose the console fields ------------------------------------


class _Resp:
    status = 200

    def __init__(self, payload):
        self._payload = payload

    async def json(self):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _Session:
    def __init__(self, payload):
        self.payload = payload
        self.params = None

    def get(self, url, params=None, **kw):
        self.params = params
        return _Resp(self.payload)


def test_shodan_provider_drops_minify_and_exposes_console_fields():
    payload = {
        "ports": [8443],
        "data": [
            {
                "port": 8443,
                "http": {
                    "title": "PentAGI",
                    "favicon": {"hash": -1596753120},
                    "html": "<x>" + "A" * 5000 + "reasonBeaconPulse",
                },
                "ssl": {
                    "cert": {"issuer": {"CN": "PentAGI CA"}, "subject": {"CN": "h", "O": "ARTEX"}}
                },
            }
        ],
    }
    session = _Session(payload)
    out = asyncio.run(providers.ShodanProvider("k").lookup("1.2.3.4", session))
    assert "minify" not in session.params
    svc = out["http_services"][0]
    assert svc["port"] == 8443
    assert svc["title"] == "PentAGI"
    assert svc["favicon_hash"] == -1596753120
    assert svc["cert_issuer_cn"] == "PentAGI CA"
    assert svc["cert_subject_o"] == "ARTEX"
    assert svc["html_markers"] == ["reasonBeaconPulse"]
    assert "html" not in svc  # raw HTML is never copied into the record
    assert attribution.console_tags({"shodan": out}) == [
        "AGENTIC_CONSOLE:artex",
        "AGENTIC_CONSOLE:cairn",
        "AGENTIC_CONSOLE:pentagi",
    ]


def test_censys_provider_exposes_console_fields():
    payload = {
        "result": {
            "services": [
                {
                    "port": 8000,
                    "http": {
                        "response": {
                            "html_title": "Cairn",
                            "favicons": [{"shodan_hash": 762324858}],
                            "body": "x intentChipGlow y",
                        }
                    },
                    "tls": {
                        "certificates": {
                            "leaf_data": {
                                "issuer": {"common_name": ["ca"]},
                                "subject": {"common_name": ["h"], "organization": ["Org"]},
                            }
                        }
                    },
                }
            ]
        }
    }
    out = asyncio.run(providers.CensysProvider("i", "s").lookup("1.2.3.4", _Session(payload)))
    svc = out["http_services"][0]
    assert svc["title"] == "Cairn"
    assert svc["favicon_hash"] == 762324858
    assert svc["cert_subject_o"] == "Org"
    assert svc["html_markers"] == ["intentChipGlow"]
    assert attribution.console_tags({"censys": out}) == ["AGENTIC_CONSOLE:cairn"]
