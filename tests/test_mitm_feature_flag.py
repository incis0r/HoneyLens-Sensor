"""MITM_ENABLED is the API-side master switch for the MiTM feature (added 2026-12-07).

On a host where no detector runs, the empty mitm_events table still made /mitm/summary report
`enabled: True`, and /mitm/arp-cache fell back to scraping /proc/net/arp — serving the host's
local ARP table to any API caller. With the flag off, both endpoints stand down before any DB or
/proc access, so the feature reads nothing and exposes nothing.
"""

from __future__ import annotations

from types import SimpleNamespace

import honeylens.config as config
from honeylens.routes.intelligence import mitm_arp_cache, mitm_summary


def _req():
    # A non-HTML request: wants_html() is false, so the endpoints return their JSON payloads.
    return SimpleNamespace(url=SimpleNamespace(path="/mitm/arp-cache"), headers={}, query_params={})


def test_arp_cache_reads_nothing_when_disabled(monkeypatch):
    monkeypatch.setattr(config, "MITM_ENABLED", False)
    # Make any /proc/net/arp read blow up — the point is that it is never attempted.
    import pathlib

    def _boom(*a, **k):
        raise AssertionError("/proc/net/arp must not be read when MITM is disabled")

    monkeypatch.setattr(pathlib.Path, "open", _boom)
    assert mitm_arp_cache(_req()) == []


def test_summary_reports_disabled_without_touching_db(monkeypatch):
    monkeypatch.setattr(config, "MITM_ENABLED", False)
    # Any DB access would be a bug: the flag check comes first.
    import honeylens.routes.intelligence as intel

    def _boom(*a, **k):
        raise AssertionError("DB must not be touched when MITM is disabled")

    monkeypatch.setattr(intel, "db_cursor", _boom)
    out = mitm_summary(_req())
    assert out == {"enabled": False, "message": "MiTM detection disabled"}
