"""Dropping a month of archive is the loudest thing retention says.

`drop_old_partitions` removes an `archive_events_YYYY_MM` table with one DROP TABLE and has
always logged it at INFO, by name only. When October's archive went (3.6 million rows on one
sensor) the question "when, and how much?" had no answer on two sensors: their journal keeps
less than a day. The drop is now a WARNING with the rows and bytes that went, the same fact
goes to `maintenance_log`, and the week before says it is coming.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

from honeylens.db import maintenance_log
from honeylens.tools import db_archive as da


def _render(composed) -> str:
    """A psycopg2 `sql.Composed` as text, without a live connection to quote against."""
    from psycopg2 import sql

    out = []
    for part in composed.seq if isinstance(composed, sql.Composed) else [composed]:
        if isinstance(part, sql.Identifier):
            out.append(".".join(f'"{name}"' for name in part.strings))
        elif isinstance(part, sql.Literal):
            out.append(f"'{part.wrapped}'")
        else:
            out.append(part.string)
    return "".join(out)


class _Conn:
    def __init__(self, tables):
        self.tables = tables  # name -> (rows, bytes)
        self.statements: list[str] = []
        self._rows: list = []

    def cursor(self):
        return self

    def execute(self, statement, params=None):
        text = statement if isinstance(statement, str) else _render(statement)
        self.statements.append(text)
        if "information_schema.tables" in text:
            self._rows = [(t,) for t in sorted(self.tables)]
        elif text.startswith("SELECT count(*)"):
            name = next(t for t in self.tables if f'"{t}"' in text)
            self._rows = [self.tables[name]]

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0]

    def commit(self):
        pass

    def rollback(self):
        pass


def _month_table(d: date) -> str:
    return f"archive_events_{d.year}_{d.month:02d}"


def test_a_drop_is_a_warning_with_what_went_and_is_recorded(monkeypatch, caplog):
    recorded = []
    monkeypatch.setattr(maintenance_log, "record", lambda *a, **k: recorded.append((a, k)))
    old = _month_table(datetime.now(UTC).date() - timedelta(days=120))
    conn = _Conn({old: (3_600_000, 2_147_483_648)})

    with caplog.at_level("INFO", logger="db_archive"):
        assert da.drop_old_partitions(conn, retention_days=30) == [old]

    line = next(r for r in caplog.records if "DROPPED" in r.getMessage())
    assert line.levelname == "WARNING"
    assert "3,600,000 rows" in line.getMessage() and "2,048 MB" in line.getMessage()
    assert any(s.startswith("DROP TABLE") for s in conn.statements)
    (args, kwargs) = recorded[0]
    assert args == ("db-retention", "drop-partition", old)
    assert kwargs["rows"] == 3_600_000 and kwargs["size_bytes"] == 2_147_483_648


def test_a_dry_run_sizes_the_partition_but_drops_and_records_nothing(monkeypatch):
    monkeypatch.setattr(
        maintenance_log,
        "record",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("a dry run recorded a drop")),
    )
    old = _month_table(datetime.now(UTC).date() - timedelta(days=120))
    conn = _Conn({old: (10, 8192)})
    assert da.drop_old_partitions(conn, retention_days=30, dry_run=True) == [old]
    assert not any(s.startswith("DROP TABLE") for s in conn.statements)


def test_the_week_before_a_drop_says_so(caplog):
    today = datetime.now(UTC).date()
    # A month that ended 28 days ago is dropped once its end is more than 30 days back:
    # in three days.
    ended = today - timedelta(days=28)
    table = _month_table(ended)
    month_end = (date(ended.year + (ended.month == 12), ended.month % 12 + 1, 1)) - timedelta(1)
    due = da._partition_drop_date(table, 30)
    assert due == month_end + timedelta(days=31)
    assert da._partition_is_expired(table, 30, due) is True
    assert da._partition_is_expired(table, 30, due - timedelta(days=1)) is False

    conn = _Conn({table: (1, 1)})
    with caplog.at_level("WARNING", logger="db_archive"):
        dropped = da.drop_old_partitions(conn, retention_days=30)
    days_left = (due - today).days
    if 0 < days_left <= da.DROP_NOTICE_DAYS:
        assert dropped == [] and f"will be DROPPED on {due.isoformat()}" in caplog.text
    else:  # the month boundary fell so that it is not within the notice week today
        assert "will be DROPPED" not in caplog.text
