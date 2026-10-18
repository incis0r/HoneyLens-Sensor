"""`/ics/events` runs the page query and nothing else.

The handler used to build a second, counting query by replacing the SELECT list in the text
of the first — matching it character for character, indentation included — and then threw
the count away: the response has never carried a total. When the handler's body was indented
under `with db_cursor()` the SQL moved four spaces and the replacement stopped matching, so
the "count" became the whole unbounded SELECT, run once more per request, and
`cur.fetchone()[0]` raised TypeError on a sensor whose `ics_events` is empty. Found by the
read-only smoke test on the one sensor with no ICS rows, 2026-12-04, hours after the change.
"""

from __future__ import annotations

from honeylens.routes import ics


class _Cursor:
    def __init__(self):
        self.executed: list[str] = []

    def __call__(self, *a, **k):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append(sql)

    def fetchall(self):
        return []

    def fetchone(self):
        return None  # what an empty result gives; indexing it was the crash


def test_an_empty_table_is_an_empty_page_from_one_bounded_query(monkeypatch):
    cur = _Cursor()
    monkeypatch.setattr(ics, "db_cursor", cur)
    monkeypatch.setattr(ics, "_ics_table_exists", lambda: True)
    monkeypatch.setattr(ics, "wants_html", lambda request: False)

    assert ics.ics_events(request=None) == {"events": [], "count": 0}
    assert len(cur.executed) == 1
    assert "LIMIT %s OFFSET %s" in cur.executed[0]
