"""The SOC map looks addresses up after its transaction has ended, not inside it.

`_soc_map_data` returns up to 500 attackers and geolocates each. Without a local MaxMind file
the lookup is an HTTP request per address to a rate-limited service, five seconds each when it
does not answer. The lookups ran under the handler's cursor, so one request for the map held a
pooled connection `idle in transaction` for as long as they took — over ten minutes, measured
on one sensor on 2026-12-04 by a read-only smoke test that then had to be stopped by hand.
"""

from __future__ import annotations

from honeylens.routes import hunting


class _Cursor:
    def __init__(self, state):
        self.state = state
        self.description = [("ip",), ("events",), ("last_seen",)]
        self._last = ""

    def execute(self, sql, params=None):
        self._last = sql

    def fetchall(self):
        if "information_schema" in self._last:
            return [("country",), ("asn",)]
        return [("198.51.100.7", 3, None), ("203.0.113.9", 1, None)]

    def fetchone(self):
        return (2, 4)


class _DbCursor:
    def __init__(self, state):
        self.state = state

    def __call__(self, *a, **k):
        return self

    def __enter__(self):
        self.state["open"] += 1
        return _Cursor(self.state)

    def __exit__(self, *exc):
        self.state["open"] -= 1
        return False


def test_no_cursor_is_open_while_addresses_are_looked_up(monkeypatch):
    state = {"open": 0, "lookups": []}
    monkeypatch.setattr(hunting, "db_cursor", _DbCursor(state))
    monkeypatch.setattr(hunting, "_soc_profile_cols", lambda cur: {"country", "asn"})

    def lookup(ip):
        state["lookups"].append((ip, state["open"]))
        return {"country_code": "ZZ", "latitude": 1.0, "longitude": 2.0}

    monkeypatch.setattr("honeylens.geoip.lookup_ip", lookup)

    data = hunting._soc_map_data("24h", "", "ACTIVE", "", "", "")

    assert [ip for ip, _ in state["lookups"]] == ["198.51.100.7", "203.0.113.9"]
    assert all(open_cursors == 0 for _, open_cursors in state["lookups"]), (
        "the location lookup ran while the database transaction was still open"
    )
    assert data["kpis"]["attackers"] == 2 and len(data["attackers"]) == 2
    assert data["attackers"][0]["lat"] == 1.0
